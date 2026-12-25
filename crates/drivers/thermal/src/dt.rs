// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resolve a `DtThermal` into a `Thermal`.
//!
//! A zone is dropped when its sensor does not resolve.
//! An unknown trip type is dropped along with every map that names it.
//!
//! `cooling-device = <&cpuN min max>` is a CPU, numbered by its slot in
//! `DtThermal::cpus` after [`cpus_by_logical`] (boot CPU first). The domain is
//! the mask that holds that bit. State 0 is the full OPP table.
//! `THERMAL_NO_LIMIT` is 0 at the minimum and the deepest step at the maximum.
//! A bound past the table is clamped. CPUs that share a domain collapse to one
//! map. An unknown CPU, a CPU in no domain, or an unknown trip is counted and
//! dropped.
//!
//! With `fan`, missing `cooling-levels` means off and full. An interrupt means
//! a tachometer (`pulses-per-revolution`, or 2 when the property is absent).
//! A `regulator-fixed` GPIO `fan-supply` is a switched supply. Fan states clamp
//! to the fan's table. A falling duty table drops that fan and every map that
//! names it. A bad map leaves the zone, so `critical` still applies.
//!
//! The firmware wrote the tree, so what it may ask for is bounded ([`Bounds`]):
//! no trip, delay or missing trip in it turns the protection off.

use azos_dtb::{
    DtThermal, DtTrip, DtZone, DT_THERMAL_NO_LIMIT, DT_TRIP_ACTIVE, DT_TRIP_CRITICAL, DT_TRIP_HOT, DT_TRIP_PASSIVE,
};
use azos_energy::model::EnergyModel;
use azos_energy::thermal::{CoolingMap, Thermal, ThermalFault, Trip, TripKind, Zone, MAX_TRIPS};
#[cfg(feature = "fan")]
use azos_energy::fan::{FanSpec, DUTY_FULL, MAX_FANS};
#[cfg(feature = "fan")]
use azos_energy::thermal::FanMap;
#[cfg(feature = "fan")]
use azos_dtb::{DtFan, DT_FANS};

#[cfg(feature = "fan")]
const _: () = assert!(DT_FANS == MAX_FANS);

/// Fans [`build`] kept, and which `pwm-fan` node each one came from.
#[cfg(feature = "fan")]
struct Fans {
    spec: [FanSpec; MAX_FANS],
    n: usize,
    of_node: [Option<u8>; DT_FANS],
}

/// The least a tree may give as a critical trip, milli-degrees: under it a machine at a normal
/// temperature would power off at every boot. The x86_64 package's Kconfig trip has the same floor.
pub const CRITICAL_MIN_MDEG: i32 = 60_000;

/// The critical trip of a SoC with no maker's figure in this tree, milli-degrees.
pub const CRITICAL_MAX_DEFAULT_MDEG: i32 = 125_000;

/// The most a tree may ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Highest trip temperature, and the critical trip of a zone with none, milli-degrees.
    pub critical_max_mdeg: i32,
    /// Longest time between two reads, milliseconds (Kconfig `THERMAL_POLL_MAX_MS`).
    pub poll_max_ms: u32,
}

/// What [`build`] kept, and the counts of what it left out.
pub struct Built {
    /// Zones that made it in.
    pub thermal: Thermal,
    /// Zones with no sensor, or no room in [`Thermal`].
    pub zones_dropped: u8,
    /// Trips whose `type` was not one of the four the framework knows, or that [`trip_of`] refuses.
    pub trips_dropped: u8,
    /// Temperatures and delays cut to the [`Bounds`].
    pub bounded: u8,
    /// Zones given a critical trip because the tree had none to use.
    pub criticals_added: u8,
    /// Cooling entries naming an unknown CPU, a CPU in no domain, or an unknown trip.
    pub coolers_dropped: u8,
    /// The DTB reader, or a zone, ran out of room.
    pub truncated: bool,
    /// `pwm-fan` nodes whose duty table falls, or runs past [`azos_energy::fan::MAX_LEVELS`].
    #[cfg(feature = "fan")]
    pub fans_dropped: u8,
    /// For each fan in the [`Thermal`], its index in `DtThermal::fans`.
    #[cfg(feature = "fan")]
    pub fan_nodes: [u8; MAX_FANS],
}

#[cfg(feature = "fan")]
fn fan_spec(f: &DtFan) -> Option<FanSpec> {
    if f.truncated {
        return None;
    }
    let ppr = if !f.tach {
        0
    } else if f.ppr == 0 {
        2
    } else {
        u8::try_from(f.ppr).ok()?
    };
    let levels: &[u8] = if f.n_levels == 0 { &[0, DUTY_FULL] } else { f.levels() };
    FanSpec::new(levels, ppr, f.supply_gpio.is_some()).ok()
}

fn kind(k: u8) -> Option<TripKind> {
    match k {
        DT_TRIP_PASSIVE => Some(TripKind::Passive),
        DT_TRIP_ACTIVE => Some(TripKind::Active),
        DT_TRIP_HOT => Some(TripKind::Hot),
        DT_TRIP_CRITICAL => Some(TripKind::Critical),
        _ => None,
    }
}

/// Point `dt.cpus[n]` at logical CPU `n`. Zero when no node is that CPU.
///
/// `logical` maps a node's `reg`. Document order is not logical order: the
/// boot CPU is 0, and a disabled node still holds a slot. Call once,
/// before [`build`].
pub fn cpus_by_logical(dt: &mut DtThermal, logical: &dyn Fn(u64) -> Option<usize>) {
    let mut by = [0u32; azos_dtb::MAX_CPU_REG];
    let mut n = 0usize;
    for (&phandle, &reg) in dt.cpus().iter().zip(&dt.cpu_regs) {
        if let Some(l) = logical(reg).filter(|&l| l < by.len()) {
            by[l] = phandle;
            n = n.max(l + 1);
        }
    }
    dt.cpus = by;
    dt.cpu_regs = [0; azos_dtb::MAX_CPU_REG];
    dt.n_cpus = n as u8;
}

/// `t` as the zone takes it, before the cut to [`Bounds`]. `None`: an unknown type, a hysteresis that reaches
/// under 0 degrees and would never let go, or a critical trip under [`CRITICAL_MIN_MDEG`].
fn trip_of(t: &DtTrip) -> Option<Trip> {
    let kind = kind(t.kind)?;
    let low = kind == TripKind::Critical && t.temp_mdeg < CRITICAL_MIN_MDEG;
    let sticks = i64::from(t.hyst_mdeg) > i64::from(t.temp_mdeg);
    (!low && !sticks).then_some(Trip { temp_mdeg: t.temp_mdeg, hyst_mdeg: t.hyst_mdeg, kind })
}

/// `v`, or `max` and one more in `cut`.
fn at_most<T: Ord>(v: T, max: T, cut: &mut u8) -> T {
    if v <= max {
        return v;
    }
    *cut = cut.saturating_add(1);
    max
}

fn cpu_of(dt: &DtThermal, phandle: u32) -> Option<usize> {
    if phandle == 0 {
        return None;
    }
    dt.cpus().iter().position(|&p| p == phandle)
}

/// Zones of `dt` over `model`, inside `bounds`. `resolve(sensor_phandle, cell)` is the board's sensor index.
pub fn build(dt: &DtThermal, model: &EnergyModel, bounds: &Bounds, resolve: impl Fn(u32, u32) -> Option<u8>) -> Built {
    let mut b = Built {
        thermal: Thermal::new(),
        zones_dropped: 0,
        trips_dropped: 0,
        bounded: 0,
        criticals_added: 0,
        coolers_dropped: 0,
        truncated: dt.truncated,
        #[cfg(feature = "fan")]
        fans_dropped: 0,
        #[cfg(feature = "fan")]
        fan_nodes: [0; MAX_FANS],
    };
    #[cfg(feature = "fan")]
    let fans = {
        let mut fans = Fans { spec: [FanSpec::EMPTY; MAX_FANS], n: 0, of_node: [None; DT_FANS] };
        for (i, f) in dt.fans().iter().enumerate() {
            match fan_spec(f).map(|spec| (spec, b.thermal.push_fan(spec))) {
                Some((spec, Ok(n))) => {
                    fans.spec[n as usize] = spec;
                    fans.n = n as usize + 1;
                    fans.of_node[i] = Some(n);
                    b.fan_nodes[n as usize] = i as u8;
                }
                _ => b.fans_dropped = b.fans_dropped.saturating_add(1),
            }
        }
        fans
    };
    for dz in dt.zones() {
        b.truncated |= dz.truncated;
        let Some(sensor) = resolve(dz.sensor, dz.sensor_cell).filter(|_| dz.sensor != 0) else {
            b.zones_dropped = b.zones_dropped.saturating_add(1);
            continue;
        };
        let zone = zone_of(
            dt,
            dz,
            model,
            bounds,
            sensor,
            &mut b,
            #[cfg(feature = "fan")]
            &fans,
        );
        if b.thermal.push_zone(zone).is_err() {
            b.zones_dropped = b.zones_dropped.saturating_add(1);
        }
    }
    b
}

fn zone_of(
    dt: &DtThermal,
    dz: &DtZone,
    model: &EnergyModel,
    bounds: &Bounds,
    sensor: u8,
    b: &mut Built,
    #[cfg(feature = "fan")] fans: &Fans,
) -> Zone {
    let mut zone = Zone::new(dz.name(), sensor);
    zone.poll_passive_ms = at_most(dz.poll_passive_ms, bounds.poll_max_ms, &mut b.bounded);
    zone.poll_ms = at_most(dz.poll_ms, bounds.poll_max_ms, &mut b.bounded);

    // First, so a full table drops one of the tree's trips and not this one.
    if !dz.trips().iter().filter_map(trip_of).any(|t| t.kind == TripKind::Critical) {
        let _ = zone.push_trip(Trip { temp_mdeg: bounds.critical_max_mdeg, hyst_mdeg: 0, kind: TripKind::Critical });
        b.criticals_added = b.criticals_added.saturating_add(1);
    }

    // `None`: that DT trip was dropped.
    let mut index = [None::<u8>; MAX_TRIPS];
    for (i, t) in dz.trips().iter().enumerate() {
        let pushed = trip_of(t).and_then(|t| {
            let temp_mdeg = at_most(t.temp_mdeg, bounds.critical_max_mdeg, &mut b.bounded);
            zone.push_trip(Trip { temp_mdeg, ..t }).ok()
        });
        match pushed {
            Some(n) => index[i] = Some(n),
            None => b.trips_dropped = b.trips_dropped.saturating_add(1),
        }
    }
    for m in dz.maps() {
        let trip = dz
            .trips()
            .iter()
            .position(|t| t.phandle != 0 && t.phandle == m.trip)
            .and_then(|i| index[i]);
        for c in m.coolers() {
            #[cfg(feature = "fan")]
            if let Some(i) = dt.fans().iter().position(|f| c.phandle != 0 && f.phandle == c.phandle) {
                if !fan_map(&mut zone, trip, fans.of_node[i], c, fans) {
                    b.coolers_dropped = b.coolers_dropped.saturating_add(1);
                }
                continue;
            }
            let placed = (|| {
                let trip = trip?;
                let cpu = cpu_of(dt, c.phandle)?;
                // Masks are 64 bits (`config/limits/Kconfig.limits`). A higher CPU sits in no domain.
                let bit = u32::try_from(cpu).ok().and_then(|c| 1u64.checked_shl(c))?;
                let dom = model.domains().iter().position(|d| d.cpus & bit != 0)?;
                let deepest = model.domains()[dom].opps().len().checked_sub(1)? as u32;
                let min = if c.min == DT_THERMAL_NO_LIMIT { 0 } else { c.min.min(deepest) };
                let max = if c.max == DT_THERMAL_NO_LIMIT { deepest } else { c.max.min(deepest) };
                let map = CoolingMap { trip, domain: dom as u8, min_state: min.min(max) as u8, max_state: max as u8 };
                Some(map)
            })();
            match placed {
                // One domain under one trip is a single cap, already recorded.
                Some(map) if zone.maps().iter().any(|x| x.trip == map.trip && x.domain == map.domain) => {}
                Some(map) => match zone.push_map(map, model) {
                    Ok(()) => {}
                    Err(ThermalFault::TooManyMaps) | Err(_) => {
                        b.coolers_dropped = b.coolers_dropped.saturating_add(1);
                    }
                },
                None => b.coolers_dropped = b.coolers_dropped.saturating_add(1),
            }
        }
    }
    zone
}

/// False when the trip or the fan was dropped, or the zone has no room left.
#[cfg(feature = "fan")]
fn fan_map(zone: &mut Zone, trip: Option<u8>, fan: Option<u8>, c: &azos_dtb::DtCooler, fans: &Fans) -> bool {
    let (Some(trip), Some(fan)) = (trip, fan) else {
        return false;
    };
    let deepest = fans.spec[fan as usize].max_state() as u32;
    let min = if c.min == DT_THERMAL_NO_LIMIT { 0 } else { c.min.min(deepest) };
    let max = if c.max == DT_THERMAL_NO_LIMIT { deepest } else { c.max.min(deepest) };
    let map = FanMap { trip, fan, min_state: min.min(max) as u8, max_state: max as u8 };
    zone.fan_maps().iter().any(|x| x.trip == map.trip && x.fan == map.fan)
        || zone.push_fan_map(map, &fans.spec[..fans.n]).is_ok()
}
