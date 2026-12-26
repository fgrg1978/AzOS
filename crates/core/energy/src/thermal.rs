// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Thermal zones, trips, and cooling by capping OPPs. `azos_thermal` owns the sensors. A zone is one sensor, its trips, and its cooling maps.
//!
//! A cooling state counts steps below the fastest OPP. The step governor keeps no trend. The sensor is polled, so the sign of the last delta is noise. At or above the trip the state rises one step, clamped to `min`/`max`. Inside hysteresis it holds. Below hysteresis it falls one step. A domain's cap is the largest state among the maps that name it.
//!
//! [`Thermal::limit`] is `max(min(want, cap), floor)`, with the deadline floor (I1) and the WCET floor (I6). Heat does not undercut an admitted guarantee. When the cap would, the domain is floor-bound. In [`Thermal::settle`], floor-bound or an active passive trip without an OPP cooling map maps to cautious, a `hot` trip or a lost sensor maps to slow, and `critical` maps to contained with [`Settled::shutdown`] latched. A lost sensor forces its maps to `max_state`. With feature `fan`, a refused command or a stall holds the level at least at cautious.

use crate::governor::{deadline_floor_opp, safety_floor_opp};
use crate::model::{EnergyModel, PerfDomain, MAX_DOMAINS};
#[cfg(feature = "fan")]
use crate::fan::{FanOut, FanSpec, MAX_FANS};
#[cfg(feature = "fan-tach")]
use crate::fan::{Tach, TachChange};

/// Zones one [`Thermal`] holds. Same count the device-tree reader records.
pub const MAX_ZONES: usize = 8;
const _: () = assert!(MAX_ZONES == azos_dtb::DT_THERMAL_ZONES);
/// Trips per zone.
pub const MAX_TRIPS: usize = 6;
/// Cooling maps per zone.
pub const MAX_MAPS: usize = 6;
/// Bytes of a zone name.
pub const ZONE_NAME_LEN: usize = 16;
/// Fan cooling maps per zone.
#[cfg(feature = "fan")]
pub const MAX_FAN_MAPS: usize = 4;
/// Records kept (the most recent).
pub const LOG_LEN: usize = 16;
/// Failed reads in a row before a sensor counts as lost.
pub const SENSOR_FAIL_LIMIT: u8 = 3;
/// Reads in a row of a hot trip before the heat lasts ([`Thermal::heat_lasts`]): one wrong read is no heat.
pub const HEAT_READS: u8 = 3;
/// Poll interval of a zone that declares none, milliseconds.
pub const DEFAULT_POLL_MS: u32 = 1_000;

/// `Envelope::Cautious` / `DEGRADE_LEVEL_CAUTIOUS`.
pub const LEVEL_CAUTIOUS: u8 = 1;
/// `Envelope::Slow` / `DEGRADE_LEVEL_SLOW`.
pub const LEVEL_SLOW: u8 = 2;
/// `Envelope::Contained` / `DEGRADE_LEVEL_CONTAINED`.
pub const LEVEL_CONTAINED: u8 = 3;

/// What firing a trip means. Comes from the `type` property of the trip node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TripKind {
    /// Cool by capping the clock (cooling maps apply).
    Passive = 0,
    /// A fan or something like it. Recorded either way. With feature `fan` the fan maps apply. The trip itself does not move a clock.
    Active = 1,
    /// Capping the clock was not enough. The machine drops to [`LEVEL_SLOW`].
    Hot = 2,
    /// The silicon is in danger. Ask for an orderly shutdown.
    Critical = 3,
}

/// One trip point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trip {
    /// Temperature at which the trip fires, milli-degrees Celsius.
    pub temp_mdeg: i32,
    /// Stays active until the reading falls below `temp_mdeg - hyst_mdeg`.
    pub hyst_mdeg: u32,
    /// What it means.
    pub kind: TripKind,
}

impl Trip {
    const EMPTY: Self = Self { temp_mdeg: 0, hyst_mdeg: 0, kind: TripKind::Passive };
}

/// While `trip` is active, hold `domain` between `min_state` and `max_state`. States count steps below its fastest OPP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoolingMap {
    /// Index into the zone's trips.
    pub trip: u8,
    /// Index into the energy model's domains.
    pub domain: u8,
    /// Lowest state while the trip is active.
    pub min_state: u8,
    /// Highest state the map may reach.
    pub max_state: u8,
}

impl CoolingMap {
    const EMPTY: Self = Self { trip: 0, domain: 0, min_state: 0, max_state: 0 };
}

/// While `trip` is active, run `fan` between `min_state` and `max_state`.
#[cfg(feature = "fan")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FanMap {
    /// Index into the zone's trips.
    pub trip: u8,
    /// Index into the [`Thermal`]'s fans.
    pub fan: u8,
    /// Lowest state while the trip is active.
    pub min_state: u8,
    /// Highest state the map may reach.
    pub max_state: u8,
}

#[cfg(feature = "fan")]
impl FanMap {
    const EMPTY: Self = Self { trip: 0, fan: 0, min_state: 0, max_state: 0 };
}

/// One step up at or above the trip. Hold while the trip is still inside hysteresis. One step down once it has cleared.
fn step(s: u8, min: u8, max: u8, at_or_above: bool, active: bool) -> u8 {
    if at_or_above {
        (s + 1).clamp(min, max)
    } else if !active {
        s.saturating_sub(1)
    } else {
        s
    }
}

/// Why a zone or a map was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThermalFault {
    /// More than [`MAX_ZONES`].
    TooManyZones,
    /// More than [`MAX_TRIPS`] in a zone.
    TooManyTrips,
    /// More than [`MAX_MAPS`] in a zone.
    TooManyMaps,
    /// A zone with no trip. It would have nothing to do.
    NoTrips,
    /// A trip this zone does not have, or a critical trip. Critical shuts the machine down. It does not cool.
    BadMapTrip,
    /// A map names a domain the model does not have.
    BadMapDomain,
    /// `min_state > max_state`, or `max_state` past the OPP or duty table.
    BadMapStates,
    /// More than [`MAX_FANS`].
    #[cfg(feature = "fan")]
    TooManyFans,
    /// More than [`MAX_FAN_MAPS`] in a zone.
    #[cfg(feature = "fan")]
    TooManyFanMaps,
    /// A fan map names a fan the [`Thermal`] does not have.
    #[cfg(feature = "fan")]
    BadMapFan,
}

/// One thermal zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zone {
    name: [u8; ZONE_NAME_LEN],
    name_len: u8,
    /// The sensor that reads it (an index the runtime resolves).
    pub sensor: u8,
    /// Poll period, in ms, while a passive or hot trip is active. 0 means use [`Zone::poll_ms`].
    pub poll_passive_ms: u32,
    /// Interval between reads otherwise, ms (0 = [`DEFAULT_POLL_MS`]).
    pub poll_ms: u32,
    trips: [Trip; MAX_TRIPS],
    n_trips: u8,
    maps: [CoolingMap; MAX_MAPS],
    n_maps: u8,
    #[cfg(feature = "fan")]
    fan_maps: [FanMap; MAX_FAN_MAPS],
    #[cfg(feature = "fan")]
    n_fan_maps: u8,
}

impl Zone {
    const EMPTY: Self = Self {
        name: [0; ZONE_NAME_LEN],
        name_len: 0,
        sensor: 0,
        poll_passive_ms: 0,
        poll_ms: 0,
        trips: [Trip::EMPTY; MAX_TRIPS],
        n_trips: 0,
        maps: [CoolingMap::EMPTY; MAX_MAPS],
        n_maps: 0,
        #[cfg(feature = "fan")]
        fan_maps: [FanMap::EMPTY; MAX_FAN_MAPS],
        #[cfg(feature = "fan")]
        n_fan_maps: 0,
    };

    /// A zone named `name`, truncated to [`ZONE_NAME_LEN`], read by `sensor`. No trips yet.
    pub fn new(name: &[u8], sensor: u8) -> Self {
        let mut z = Self { sensor, ..Self::EMPTY };
        let n = name.len().min(ZONE_NAME_LEN);
        z.name[..n].copy_from_slice(&name[..n]);
        z.name_len = n as u8;
        z
    }

    /// The name's bytes.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
    /// The trips, in declaration order.
    pub fn trips(&self) -> &[Trip] {
        &self.trips[..self.n_trips as usize]
    }
    /// The cooling maps, in declaration order.
    pub fn maps(&self) -> &[CoolingMap] {
        &self.maps[..self.n_maps as usize]
    }

    /// Append a trip; returns its index.
    pub fn push_trip(&mut self, t: Trip) -> Result<u8, ThermalFault> {
        if self.n_trips as usize >= MAX_TRIPS {
            return Err(ThermalFault::TooManyTrips);
        }
        self.trips[self.n_trips as usize] = t;
        self.n_trips += 1;
        Ok(self.n_trips - 1)
    }

    /// Append a cooling map, checked against the zone's trips and `model`.
    pub fn push_map(&mut self, m: CoolingMap, model: &EnergyModel) -> Result<(), ThermalFault> {
        if self.n_maps as usize >= MAX_MAPS {
            return Err(ThermalFault::TooManyMaps);
        }
        match self.trips().get(m.trip as usize) {
            Some(t) if t.kind != TripKind::Critical => {}
            _ => return Err(ThermalFault::BadMapTrip),
        }
        let Some(d) = model.domains().get(m.domain as usize) else {
            return Err(ThermalFault::BadMapDomain);
        };
        if m.min_state > m.max_state || m.max_state as usize >= d.opps().len() {
            return Err(ThermalFault::BadMapStates);
        }
        self.maps[self.n_maps as usize] = m;
        self.n_maps += 1;
        Ok(())
    }

    /// The fan maps, in declaration order.
    #[cfg(feature = "fan")]
    pub fn fan_maps(&self) -> &[FanMap] {
        &self.fan_maps[..self.n_fan_maps as usize]
    }

    /// Append a fan map, checked against this zone's trips and `fans`.
    #[cfg(feature = "fan")]
    pub fn push_fan_map(&mut self, m: FanMap, fans: &[FanSpec]) -> Result<(), ThermalFault> {
        if self.n_fan_maps as usize >= MAX_FAN_MAPS {
            return Err(ThermalFault::TooManyFanMaps);
        }
        match self.trips().get(m.trip as usize) {
            Some(t) if t.kind != TripKind::Critical => {}
            _ => return Err(ThermalFault::BadMapTrip),
        }
        let Some(f) = fans.get(m.fan as usize) else {
            return Err(ThermalFault::BadMapFan);
        };
        if m.min_state > m.max_state || m.max_state > f.max_state() {
            return Err(ThermalFault::BadMapStates);
        }
        self.fan_maps[self.n_fan_maps as usize] = m;
        self.n_fan_maps += 1;
        Ok(())
    }

    /// Milliseconds between reads. A passive period, when one was declared, is used while `cooling` is set.
    pub fn interval_ms(&self, cooling: bool) -> u32 {
        let idle = if self.poll_ms == 0 { DEFAULT_POLL_MS } else { self.poll_ms };
        if cooling && self.poll_passive_ms != 0 {
            self.poll_passive_ms
        } else {
            idle
        }
    }
}

/// What a [`Record`] says happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    /// Trip `arg` became active.
    TripUp = 1,
    /// Trip `arg` became inactive.
    TripDown = 2,
    /// Domain `arg` stayed above the cap: a floor, or a clock that would not move.
    Uncooled = 3,
    /// Domain `arg` is no longer held up.
    Cooled = 4,
    /// The degrade level became `arg`.
    Level = 5,
    /// A critical trip fired. An orderly shutdown has been requested.
    Shutdown = 6,
    /// The zone's sensor missed [`SENSOR_FAIL_LIMIT`] reads in a row.
    SensorLost = 7,
    /// The zone's sensor answered again.
    SensorBack = 8,
    // Present in every build, so a `match` does not grow or shrink with crate features. Only `fan` records these. `fan-tach` records the last two.
    /// Fan `arg`'s duty went to 0 and its supply was cut.
    FanOff = 9,
    /// Fan `arg`'s supply was switched back on.
    FanOn = 10,
    /// Fan `arg` was asked to turn and its command was refused.
    FanRefused = 11,
    /// Fan `arg` takes its commands again.
    FanAccepted = 12,
    /// Fan `arg` was driven and gave no tachometer pulse for the stall time.
    FanStall = 13,
    /// Fan `arg`, stalled, turns again.
    FanSpin = 14,
    /// Fan `arg` was stalled and then commanded off. The stall is no longer held.
    FanStallCleared = 15,
}

/// One entry of the event ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// When, milliseconds on the caller's clock.
    pub now_ms: u64,
    /// Which zone.
    pub zone: u8,
    /// What.
    pub event: Event,
    /// Trip, domain, level or fan, per [`Event`].
    pub arg: u8,
    /// The reading that caused it (0 for a sensor event).
    pub temp_mdeg: i32,
}

const NO_RECORD: Record = Record { now_ms: 0, zone: 0, event: Event::TripUp, arg: 0, temp_mdeg: 0 };

/// Trips that changed state in one [`Thermal::update`], one bit per trip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneUpdate {
    /// Became active.
    pub up: u8,
    /// Became inactive.
    pub down: u8,
}

/// The situation after an evaluation ([`Thermal::settle`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    /// The degrade level the power service should hold (0 = none).
    pub level: u8,
    /// A critical trip has fired. Stays set until the machine restarts.
    pub shutdown: bool,
}

/// What [`Thermal::limit`] answers for one domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limited {
    /// The OPP to run at.
    pub opp: usize,
    /// The highest OPP the heat allows (the fastest when nothing is capped).
    pub cap: usize,
    /// The floor: the larger of the deadline and safety floors.
    pub floor: usize,
    /// Heat asked for a slower OPP than the floor allows.
    pub bound: bool,
}

#[derive(Clone, Copy)]
struct ZoneState {
    /// Bit `i`: trip `i` is active.
    active: u8,
    /// Current cooling state of each map.
    steps: [u8; MAX_MAPS],
    /// Consecutive failed reads.
    fails: u8,
    /// Consecutive reads that found a hot trip active.
    hot_reads: u8,
    /// When the zone was last read, or last failed to be read. `None` until the first attempt.
    polled_ms: Option<u64>,
    /// Current state of each fan map.
    #[cfg(feature = "fan")]
    fan_steps: [u8; MAX_FAN_MAPS],
}

impl ZoneState {
    const EMPTY: Self = Self {
        active: 0,
        steps: [0; MAX_MAPS],
        fails: 0,
        hot_reads: 0,
        polled_ms: None,
        #[cfg(feature = "fan")]
        fan_steps: [0; MAX_FAN_MAPS],
    };
}

/// The fans and what became of their last commands.
#[cfg(feature = "fan")]
struct Fans {
    spec: [FanSpec; MAX_FANS],
    n: u8,
    /// Per fan, the supply state last applied (`None`: never commanded).
    power: [Option<bool>; MAX_FANS],
    /// Fans whose command was refused in the evaluation under way.
    refused: u8,
    /// Fans that refused a command in the previous evaluation.
    refused_seen: u8,
    #[cfg(feature = "fan-tach")]
    tach: [Tach; MAX_FANS],
}

#[cfg(feature = "fan")]
impl Fans {
    const EMPTY: Self = Self {
        spec: [FanSpec::EMPTY; MAX_FANS],
        n: 0,
        power: [None; MAX_FANS],
        refused: 0,
        refused_seen: 0,
        #[cfg(feature = "fan-tach")]
        tach: [Tach::NEW; MAX_FANS],
    };

    /// Some fan was asked to cool and is not.
    fn failing(&self) -> bool {
        #[cfg(feature = "fan-tach")]
        if self.tach[..self.n as usize].iter().any(|t| t.stalled()) {
            return true;
        }
        self.refused_seen != 0
    }
}

/// The thermal state of the machine: zones, their live state and the ring.
pub struct Thermal {
    zones: [Zone; MAX_ZONES],
    n_zones: u8,
    st: [ZoneState; MAX_ZONES],
    /// Domains found floor-bound in the evaluation under way.
    bound: u8,
    /// Domains found floor-bound in the previous one.
    bound_seen: u8,
    level: u8,
    shutdown: bool,
    log: [Record; LOG_LEN],
    logged: u32,
    #[cfg(feature = "fan")]
    fans: Fans,
}

impl Thermal {
    /// No zone.
    pub const fn new() -> Self {
        Self {
            zones: [Zone::EMPTY; MAX_ZONES],
            n_zones: 0,
            st: [ZoneState::EMPTY; MAX_ZONES],
            bound: 0,
            bound_seen: 0,
            level: 0,
            shutdown: false,
            log: [NO_RECORD; LOG_LEN],
            logged: 0,
            #[cfg(feature = "fan")]
            fans: Fans::EMPTY,
        }
    }

    /// Add a zone and return its index. A zone with no trip is refused.
    pub fn push_zone(&mut self, z: Zone) -> Result<usize, ThermalFault> {
        if self.n_zones as usize >= MAX_ZONES {
            return Err(ThermalFault::TooManyZones);
        }
        if z.trips().is_empty() {
            return Err(ThermalFault::NoTrips);
        }
        self.zones[self.n_zones as usize] = z;
        self.n_zones += 1;
        Ok(self.n_zones as usize - 1)
    }

    /// The zones.
    pub fn zones(&self) -> &[Zone] {
        &self.zones[..self.n_zones as usize]
    }

    /// Add a fan and return its index. Fans have to exist before a zone map names them.
    #[cfg(feature = "fan")]
    pub fn push_fan(&mut self, f: FanSpec) -> Result<u8, ThermalFault> {
        let n = self.fans.n as usize;
        if n >= MAX_FANS {
            return Err(ThermalFault::TooManyFans);
        }
        self.fans.spec[n] = f;
        self.fans.n += 1;
        Ok(n as u8)
    }

    /// The fans.
    #[cfg(feature = "fan")]
    pub fn fans(&self) -> &[FanSpec] {
        &self.fans.spec[..self.fans.n as usize]
    }

    fn push_record(&mut self, r: Record) {
        self.log[self.logged as usize % LOG_LEN] = r;
        self.logged = self.logged.wrapping_add(1);
    }

    /// Records written so far (the ring keeps the last [`LOG_LEN`]).
    pub fn logged(&self) -> u32 {
        self.logged
    }

    /// The `i`-th most recent record (0 = newest).
    pub fn record(&self, i: usize) -> Option<Record> {
        if i >= (self.logged as usize).min(LOG_LEN) {
            return None;
        }
        Some(self.log[(self.logged as usize - 1 - i) % LOG_LEN])
    }

    /// Is zone `z` due for a read at `now_ms`?
    pub fn due(&self, z: usize, now_ms: u64) -> bool {
        let (Some(zone), Some(st)) = (self.zones().get(z), self.st.get(z)) else {
            return false;
        };
        match st.polled_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= zone.interval_ms(self.cooling(z)) as u64,
        }
    }

    /// Is any non-critical trip of zone `z` active?
    fn cooling(&self, z: usize) -> bool {
        let zone = &self.zones[z];
        zone.trips().iter().enumerate().any(|(i, t)| {
            t.kind != TripKind::Critical && self.st[z].active & (1 << i) != 0
        })
    }

    /// Zone `z` read `temp_mdeg`. Steps every trip and cooling map once.
    pub fn update(&mut self, z: usize, temp_mdeg: i32, now_ms: u64) -> ZoneUpdate {
        let none = ZoneUpdate { up: 0, down: 0 };
        if z >= self.n_zones as usize {
            return none;
        }
        let zone = self.zones[z];
        if self.st[z].fails >= SENSOR_FAIL_LIMIT {
            self.push_record(Record { now_ms, zone: z as u8, event: Event::SensorBack, arg: 0, temp_mdeg: 0 });
        }
        self.st[z].fails = 0;
        self.st[z].polled_ms = Some(now_ms);

        let mut upd = none;
        let mut at_or_above = 0u8;
        for (i, t) in zone.trips().iter().enumerate() {
            let bit = 1u8 << i;
            let was = self.st[z].active & bit != 0;
            let hot = temp_mdeg >= t.temp_mdeg;
            // Remains active down through `temp - hyst`, not only while the reading is above the trip.
            let now = hot || (was && (temp_mdeg as i64) >= t.temp_mdeg as i64 - t.hyst_mdeg as i64);
            if hot {
                at_or_above |= bit;
            }
            if now && !was {
                self.st[z].active |= bit;
                upd.up |= bit;
                self.push_record(Record { now_ms, zone: z as u8, event: Event::TripUp, arg: i as u8, temp_mdeg });
            } else if !now && was {
                self.st[z].active &= !bit;
                upd.down |= bit;
                self.push_record(Record { now_ms, zone: z as u8, event: Event::TripDown, arg: i as u8, temp_mdeg });
            }
        }
        let active = self.st[z].active;
        let hot = zone.trips().iter().enumerate().any(|(i, t)| t.kind == TripKind::Hot && active & (1 << i) != 0);
        self.st[z].hot_reads = if hot { self.st[z].hot_reads.saturating_add(1) } else { 0 };
        for (k, m) in zone.maps().iter().enumerate() {
            let bit = 1u8 << m.trip;
            let s = &mut self.st[z].steps[k];
            *s = step(*s, m.min_state, m.max_state, at_or_above & bit != 0, active & bit != 0);
        }
        #[cfg(feature = "fan")]
        for (k, m) in zone.fan_maps().iter().enumerate() {
            let bit = 1u8 << m.trip;
            let held = if cfg!(feature = "fan-hyst-canary") { at_or_above } else { active };
            let s = &mut self.st[z].fan_steps[k];
            *s = step(*s, m.min_state, m.max_state, at_or_above & bit != 0, held & bit != 0);
        }
        upd
    }

    /// Zone `z` could not be read. After [`SENSOR_FAIL_LIMIT`] misses it is treated as blind: its maps sit at their deepest state, and [`Thermal::settle`] holds the slow level, until a read succeeds.
    pub fn sensor_failed(&mut self, z: usize, now_ms: u64) {
        if z >= self.n_zones as usize {
            return;
        }
        self.st[z].polled_ms = Some(now_ms);
        let f = &mut self.st[z].fails;
        *f = f.saturating_add(1);
        if *f == SENSOR_FAIL_LIMIT {
            self.push_record(Record { now_ms, zone: z as u8, event: Event::SensorLost, arg: 0, temp_mdeg: 0 });
        }
    }

    /// The shutdown of a critical trip stands, a hot trip stood over [`HEAT_READS`] reads, or a sensor is lost. As of the last [`Thermal::settle`].
    pub fn heat_lasts(&self) -> bool {
        self.shutdown || self.st[..self.n_zones as usize].iter().any(|s| s.hot_reads >= HEAT_READS || s.fails >= SENSOR_FAIL_LIMIT)
    }

    /// Largest cooling state among maps that name `domain`. A lost sensor counts as `max_state`. The floors in [`Thermal::limit`] still win.
    pub fn cap_state(&self, domain: usize) -> u8 {
        let mut s = 0;
        for z in 0..self.n_zones as usize {
            let blind = self.st[z].fails >= SENSOR_FAIL_LIMIT;
            for (k, m) in self.zones[z].maps().iter().enumerate() {
                if m.domain as usize == domain {
                    s = s.max(if blind { m.max_state } else { self.st[z].steps[k] });
                }
            }
        }
        s
    }

    /// Largest state of every fan map naming `fan`. A lost sensor counts at `max_state`, as in [`Thermal::cap_state`].
    #[cfg(feature = "fan")]
    pub fn fan_state(&self, fan: usize) -> u8 {
        let mut s = 0;
        for z in 0..self.n_zones as usize {
            let blind = self.st[z].fails >= SENSOR_FAIL_LIMIT;
            for (k, m) in self.zones[z].fan_maps().iter().enumerate() {
                if m.fan as usize == fan {
                    let v = if blind { m.max_state } else { self.st[z].fan_steps[k] };
                    s = if cfg!(feature = "fan-curve-canary") { v } else { s.max(v) };
                }
            }
        }
        s
    }

    /// Duty for fan `fan`'s current state. A switched supply is cut at duty 0. `None` when the fan is unknown.
    #[cfg(feature = "fan")]
    pub fn fan_output(&self, fan: usize) -> Option<FanOut> {
        Some(self.fans().get(fan)?.output(self.fan_state(fan)))
    }

    /// `out` was applied to fan `fan` at `now_ms`. A supply cut, and the later restore, are recorded.
    #[cfg(feature = "fan")]
    pub fn fan_applied(&mut self, fan: usize, out: FanOut, now_ms: u64) {
        let Some(spec) = self.fans().get(fan).copied() else {
            return;
        };
        let was = self.fans.power[fan].replace(out.power);
        if spec.supply && was != Some(out.power) && (was.is_some() || !out.power) {
            let event = if out.power { Event::FanOn } else { Event::FanOff };
            self.push_record(Record { now_ms, zone: 0, event, arg: fan as u8, temp_mdeg: 0 });
        }
    }

    /// Fan `fan` refused a command that would have driven it. Same effect on the level as a domain whose clock would not move ([`Thermal::unactuated`]).
    #[cfg(feature = "fan")]
    pub fn fan_unactuated(&mut self, fan: usize) {
        if fan < self.fans.n as usize {
            self.fans.refused |= 1 << fan;
        }
    }

    /// `pulses` since the last read, while the fan was `driven`. A stall and its end are recorded. See [`crate::fan::Tach::sample`].
    #[cfg(feature = "fan-tach")]
    pub fn fan_tach(&mut self, fan: usize, driven: bool, pulses: u32, now_ms: u64, stall_ms: u32) {
        let Some(ppr) = self.fans().get(fan).map(|f| f.ppr).filter(|&p| p != 0) else {
            return;
        };
        let event = match self.fans.tach[fan].sample(driven, pulses, ppr, now_ms, stall_ms) {
            TachChange::None => return,
            TachChange::Stalled => Event::FanStall,
            TachChange::Spinning => Event::FanSpin,
            TachChange::Cleared => Event::FanStallCleared,
        };
        self.push_record(Record { now_ms, zone: 0, event, arg: fan as u8, temp_mdeg: 0 });
    }

    /// Fan `fan`'s speed over its last tachometer window.
    #[cfg(feature = "fan-tach")]
    pub fn fan_rpm(&self, fan: usize) -> Option<u32> {
        self.fans.tach.get(fan).filter(|_| fan < self.fans.n as usize)?.rpm()
    }

    /// Fan `fan` is stalled.
    #[cfg(feature = "fan-tach")]
    pub fn fan_stalled(&self, fan: usize) -> bool {
        fan < self.fans.n as usize && self.fans.tach[fan].stalled()
    }

    /// OPP domain `dom` is allowed to run. `want` is the governor's choice, or the current OPP when no governor is running. `admitted_ppm` is the density on the busiest hart. The floors beat the cap.
    pub fn limit(&mut self, d: &PerfDomain, dom: usize, want: usize, admitted_ppm: u32) -> Limited {
        let top = d.opps().len().saturating_sub(1);
        let cap = top.saturating_sub(self.cap_state(dom) as usize);
        let floor = deadline_floor_opp(d, admitted_ppm).max(safety_floor_opp(d));
        let capped = want.min(cap);
        let opp = if cfg!(feature = "thermal-floor-canary") { capped } else { capped.max(floor) };
        let bound = floor > cap;
        if bound && dom < MAX_DOMAINS {
            self.bound |= 1 << dom;
        }
        Limited { opp, cap, floor, bound }
    }

    /// The clock on `domain` would not take the cap heat asked for. That counts the same as a floor holding the domain up.
    pub fn unactuated(&mut self, domain: usize) {
        if domain < MAX_DOMAINS {
            self.bound |= 1 << domain;
        }
    }

    /// Call after every zone has been updated and every domain limited. Returns the degrade level and whether shutdown is latched, and records what changed.
    pub fn settle(&mut self, now_ms: u64) -> Settled {
        let mut hot = false;
        let mut uncooled = false;
        let mut crit = None;
        for z in 0..self.n_zones as usize {
            if self.st[z].fails >= SENSOR_FAIL_LIMIT {
                hot = true;
            }
            for (i, t) in self.zones[z].trips().iter().enumerate() {
                if self.st[z].active & (1 << i) == 0 {
                    continue;
                }
                match t.kind {
                    TripKind::Hot => hot = true,
                    TripKind::Critical => crit = crit.or(Some(z as u8)),
                    TripKind::Passive => uncooled |= !self.cooled(z, i),
                    TripKind::Active => {}
                }
            }
        }
        if let (Some(z), false) = (crit, self.shutdown) {
            self.shutdown = true;
            self.push_record(Record { now_ms, zone: z, event: Event::Shutdown, arg: 0, temp_mdeg: 0 });
        }
        let level = if self.shutdown {
            LEVEL_CONTAINED
        } else if hot {
            LEVEL_SLOW
        } else if self.bound != 0 || uncooled {
            LEVEL_CAUTIOUS
        } else {
            0
        };
        for dom in 0..MAX_DOMAINS as u8 {
            let (was, is) = (self.bound_seen & (1 << dom) != 0, self.bound & (1 << dom) != 0);
            if is != was {
                let event = if is { Event::Uncooled } else { Event::Cooled };
                self.push_record(Record { now_ms, zone: 0, event, arg: dom, temp_mdeg: 0 });
            }
        }
        self.bound_seen = self.bound;
        self.bound = 0;
        #[cfg(feature = "fan")]
        let level = self.settle_fans(level, now_ms);
        if level != self.level {
            self.level = level;
            self.push_record(Record { now_ms, zone: 0, event: Event::Level, arg: level, temp_mdeg: 0 });
        }
        Settled { level, shutdown: self.shutdown }
    }

    /// Something is mapped to answer trip `trip` of zone `z`: a clock that can step down or a fan that can turn. A fan that
    /// fails raises the level by itself ([`Thermal::settle_fans`]).
    fn cooled(&self, z: usize, trip: usize) -> bool {
        #[cfg(feature = "fan")]
        if self.zones[z].fan_maps().iter().any(|m| m.trip as usize == trip && self.fans.spec[m.fan as usize].output(m.max_state).on()) {
            return true;
        }
        self.zones[z].maps().iter().any(|m| m.trip as usize == trip && m.max_state != 0)
    }

    /// Record fans whose refusal started or ended. A fan that was asked to cool and does not lifts `level` to at least cautious.
    #[cfg(feature = "fan")]
    fn settle_fans(&mut self, level: u8, now_ms: u64) -> u8 {
        for fan in 0..self.fans.n {
            let bit = 1u8 << fan;
            let (was, is) = (self.fans.refused_seen & bit != 0, self.fans.refused & bit != 0);
            if is != was {
                let event = if is { Event::FanRefused } else { Event::FanAccepted };
                self.push_record(Record { now_ms, zone: 0, event, arg: fan, temp_mdeg: 0 });
            }
        }
        self.fans.refused_seen = self.fans.refused;
        self.fans.refused = 0;
        if self.fans.failing() {
            level.max(LEVEL_CAUTIOUS)
        } else {
            level
        }
    }

    /// Active trips of zone `z`, one bit per trip.
    pub fn active(&self, z: usize) -> u8 {
        self.st.get(z).map_or(0, |s| s.active)
    }

    /// The degrade level as of the last [`Thermal::settle`].
    pub fn level(&self) -> u8 {
        self.level
    }
}

impl Default for Thermal {
    fn default() -> Self {
        Self::new()
    }
}
