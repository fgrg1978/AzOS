// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// Zones [`dtb_thermal`] keeps. `azos_energy::thermal::MAX_ZONES` is asserted equal to this.
pub const DT_THERMAL_ZONES: usize = 8;
pub const DT_THERMAL_TRIPS: usize = 6;
pub const DT_THERMAL_MAPS: usize = 6;
pub const DT_THERMAL_COOLERS: usize = 2;
pub const DT_THERMAL_NAME: usize = 16;
/// `type = "passive"`.
pub const DT_TRIP_PASSIVE: u8 = 0;
/// `type = "active"`.
pub const DT_TRIP_ACTIVE: u8 = 1;
/// `type = "hot"`.
pub const DT_TRIP_HOT: u8 = 2;
/// `type = "critical"`.
pub const DT_TRIP_CRITICAL: u8 = 3;
/// A `type` string this reader does not know.
pub const DT_TRIP_UNKNOWN: u8 = u8::MAX;
/// `THERMAL_NO_LIMIT` in a `cooling-device` cell: no bound.
pub const DT_THERMAL_NO_LIMIT: u32 = u32::MAX;
pub const DT_FANS: usize = 4;
pub const DT_FAN_LEVELS: usize = 8;

/// One `pwm-fan` node: a PWM-channel fan a zone's `cooling-maps` may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtFan {
    /// Phandle a `cooling-device` entry names.
    pub phandle: u32,
    /// `pwms` controller phandle, 0 if absent.
    pub pwm: u32,
    /// Channel from `pwms`, by the controller's `#pwm-cells` (one cell is the period alone, so channel 0).
    pub pwm_channel: u32,
    /// Period from `pwms`, in ns. 0 when the specifier has none.
    pub period_ns: u32,
    /// First `reg` address of the PWM controller, 0 if that node is not in the tree.
    pub pwm_base: u64,
    /// Switched supply's GPIO: `fan-supply` names a `regulator-fixed` whose `gpio` is on a controller in the tree.
    pub supply_gpio: Option<DtGpioLine>,
    /// Tachometer line, when the interrupt parent is a GPIO controller in the tree.
    pub tach_gpio: Option<DtGpioLine>,
    /// `cooling-levels`, each clamped to 255.
    pub levels: [u8; DT_FAN_LEVELS],
    pub n_levels: u8,
    /// `pulses-per-revolution`, 0 if absent.
    pub ppr: u32,
    /// The node has `interrupts` or `interrupts-extended`.
    pub tach: bool,
    /// `fan-supply` phandle, 0 if none.
    pub supply: u32,
    /// More `cooling-levels` than fit.
    pub truncated: bool,
}

/// A GPIO line of a controller in the tree, as a specifier names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtGpioLine {
    /// First `reg` address of the controller.
    pub ctrl_base: u64,
    /// Specifier cells (`#gpio-cells`, or the interrupt specifier), at most three.
    pub cells: [u32; 3],
    pub n_cells: u8,
    /// On when driven high. A `regulator-fixed` defaults to active low unless `enable-active-high` is set.
    pub active_high: bool,
}

impl DtGpioLine {
    pub fn cells(&self) -> &[u32] {
        &self.cells[..self.n_cells as usize]
    }
}

const DT_FAN_PROVIDERS: usize = 8;

#[derive(Clone, Copy)]
struct Provider {
    phandle: u32,
    base: u64,
    /// `#pwm-cells`, 0 if none.
    pwm_cells: u32,
    gpio_controller: bool,
    regulator: bool,
    /// A regulator's `gpio`/`gpios`: the controller phandle, then the cells.
    gpio: [u32; 4],
    gpio_len: u8,
    active_high: bool,
}

impl Provider {
    const EMPTY: Self = Self {
        phandle: 0,
        base: 0,
        pwm_cells: 0,
        gpio_controller: false,
        regulator: false,
        gpio: [0; 4],
        gpio_len: 0,
        active_high: false,
    };
}

#[derive(Clone, Copy)]
struct FanRaw {
    pwms: [u32; 4],
    pwms_len: u8,
    irq_parent: u32,
    irq: [u32; 3],
    irq_len: u8,
}

impl FanRaw {
    const EMPTY: Self = Self { pwms: [0; 4], pwms_len: 0, irq_parent: 0, irq: [0; 3], irq_len: 0 };
}

fn resolve_fan(f: &mut DtFan, raw: &FanRaw, providers: &[Provider]) {
    let by = |ph: u32| providers.iter().find(|p| ph != 0 && p.phandle == ph);
    let cells = &raw.pwms[1..raw.pwms_len.max(1) as usize];
    let ctrl = by(f.pwm).filter(|p| p.pwm_cells != 0);
    let (channel, period) = match (ctrl.map(|p| p.pwm_cells), cells) {
        (Some(1), [period, ..]) => (0, *period),
        (_, [ch, period, ..]) => (*ch, *period),
        (_, [ch]) => (*ch, 0),
        _ => (0, 0),
    };
    f.pwm_channel = channel;
    f.period_ns = period;
    f.pwm_base = ctrl.map_or(0, |p| p.base);
    f.supply_gpio = by(f.supply).filter(|r| r.regulator && r.gpio_len >= 2).and_then(|r| {
        let c = by(r.gpio[0]).filter(|c| c.gpio_controller)?;
        let n = (r.gpio_len - 1).min(3);
        let mut cells = [0; 3];
        cells[..n as usize].copy_from_slice(&r.gpio[1..1 + n as usize]);
        Some(DtGpioLine { ctrl_base: c.base, cells, n_cells: n, active_high: r.active_high })
    });
    f.tach_gpio = by(raw.irq_parent).filter(|c| c.gpio_controller && f.tach && raw.irq_len != 0).map(|c| {
        DtGpioLine { ctrl_base: c.base, cells: raw.irq, n_cells: raw.irq_len, active_high: true }
    });
}

impl DtFan {
    pub fn levels(&self) -> &[u8] {
        &self.levels[..self.n_levels as usize]
    }
}

/// One node of a zone's `trips`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtTrip {
    /// Phandle a cooling map's `trip` names.
    pub phandle: u32,
    /// `temperature`, milli-degrees Celsius.
    pub temp_mdeg: i32,
    /// `hysteresis`, milli-degrees.
    pub hyst_mdeg: u32,
    /// `type`, one of the `DT_TRIP_*`.
    pub kind: u8,
}

/// One `cooling-device` entry: `<&cpu min max>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtCooler {
    /// Phandle of the cooled node.
    pub phandle: u32,
    /// Lowest cooling state, or [`DT_THERMAL_NO_LIMIT`].
    pub min: u32,
    /// Highest cooling state, or [`DT_THERMAL_NO_LIMIT`].
    pub max: u32,
}

/// One node of a zone's `cooling-maps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtMap {
    /// Phandle of the trip it applies to.
    pub trip: u32,
    /// `cooling-device` entries, three cells each (`#cooling-cells = <2>`).
    pub coolers: [DtCooler; DT_THERMAL_COOLERS],
    pub n_coolers: u8,
}

/// One child of `/thermal-zones`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtZone {
    /// Node name, truncated.
    pub name: [u8; DT_THERMAL_NAME],
    pub name_len: u8,
    /// `polling-delay-passive`, ms.
    pub poll_passive_ms: u32,
    /// `polling-delay`, ms.
    pub poll_ms: u32,
    /// Phandle of the first `thermal-sensors` entry, 0 if none.
    pub sensor: u32,
    /// Sensor specifier cell after that phandle (which channel), 0 if none.
    pub sensor_cell: u32,
    /// Trips, document order.
    pub trips: [DtTrip; DT_THERMAL_TRIPS],
    pub n_trips: u8,
    /// Cooling maps, document order.
    pub maps: [DtMap; DT_THERMAL_MAPS],
    pub n_maps: u8,
    /// A trip or a map did not fit and was dropped.
    pub truncated: bool,
}

/// Everything [`dtb_thermal`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtThermal {
    /// Zones not marked `status = "disabled"`, document order.
    pub zones: [DtZone; DT_THERMAL_ZONES],
    pub n_zones: u8,
    /// Phandle of every `device_type = "cpu"` node, document order (0 if it has none). The index is the node's place, not the logical CPU: `azos_thermal::dt::cpus_by_logical` reorders it by `cpu_regs`.
    pub cpus: [u32; MAX_CPU_REG],
    /// `reg` of each node in `cpus` (hart id, MPIDR).
    pub cpu_regs: [u64; MAX_CPU_REG],
    pub n_cpus: u8,
    /// `pwm-fan` nodes not marked disabled, document order.
    pub fans: [DtFan; DT_FANS],
    pub n_fans: u8,
    /// A zone, a CPU or a fan did not fit and was dropped.
    pub truncated: bool,
}

impl DtThermal {
    const EMPTY_TRIP: DtTrip = DtTrip { phandle: 0, temp_mdeg: 0, hyst_mdeg: 0, kind: DT_TRIP_UNKNOWN };
    const EMPTY_MAP: DtMap = DtMap {
        trip: 0,
        coolers: [DtCooler { phandle: 0, min: 0, max: 0 }; DT_THERMAL_COOLERS],
        n_coolers: 0,
    };
    const EMPTY_ZONE: DtZone = DtZone {
        name: [0; DT_THERMAL_NAME],
        name_len: 0,
        poll_passive_ms: 0,
        poll_ms: 0,
        sensor: 0,
        sensor_cell: 0,
        trips: [Self::EMPTY_TRIP; DT_THERMAL_TRIPS],
        n_trips: 0,
        maps: [Self::EMPTY_MAP; DT_THERMAL_MAPS],
        n_maps: 0,
        truncated: false,
    };
    const EMPTY_FAN: DtFan = DtFan {
        phandle: 0,
        pwm: 0,
        pwm_channel: 0,
        period_ns: 0,
        pwm_base: 0,
        supply_gpio: None,
        tach_gpio: None,
        levels: [0; DT_FAN_LEVELS],
        n_levels: 0,
        ppr: 0,
        tach: false,
        supply: 0,
        truncated: false,
    };
    pub const EMPTY: Self = Self {
        zones: [Self::EMPTY_ZONE; DT_THERMAL_ZONES],
        n_zones: 0,
        cpus: [0; MAX_CPU_REG],
        cpu_regs: [0; MAX_CPU_REG],
        n_cpus: 0,
        fans: [Self::EMPTY_FAN; DT_FANS],
        n_fans: 0,
        truncated: false,
    };

    pub fn fans(&self) -> &[DtFan] {
        &self.fans[..self.n_fans as usize]
    }

    pub fn zones(&self) -> &[DtZone] {
        &self.zones[..self.n_zones as usize]
    }
    pub fn cpus(&self) -> &[u32] {
        &self.cpus[..self.n_cpus as usize]
    }
}

impl DtZone {
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
    pub fn trips(&self) -> &[DtTrip] {
        &self.trips[..self.n_trips as usize]
    }
    pub fn maps(&self) -> &[DtMap] {
        &self.maps[..self.n_maps as usize]
    }
}

impl DtMap {
    pub fn coolers(&self) -> &[DtCooler] {
        &self.coolers[..self.n_coolers as usize]
    }
}

/// Where a node sits under `thermal-zones`. The binding gives these nodes no `compatible`, so the parent and the name decide.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThermalKind {
    Other,
    Zones,
    Zone,
    Trips,
    Trip,
    Maps,
    Map,
}

#[derive(Clone, Copy)]
struct ThermalNode {
    kind: ThermalKind,
    is_cpu: bool,
    is_fan: bool,
    fan: DtFan,
    fan_raw: FanRaw,
    prov: Provider,
    regulator: bool,
    /// `#address-cells` for a child's `reg`. 2 when the property is absent.
    addr_cells: u8,
    disabled: bool,
    phandle: u32,
    reg: u64,
    name: [u8; DT_THERMAL_NAME],
    name_len: u8,
    zone: DtZone,
    trip: DtTrip,
    map: DtMap,
}

impl ThermalNode {
    const EMPTY: Self = Self {
        kind: ThermalKind::Other,
        is_cpu: false,
        is_fan: false,
        fan: DtThermal::EMPTY_FAN,
        fan_raw: FanRaw::EMPTY,
        prov: Provider::EMPTY,
        regulator: false,
        addr_cells: 2,
        disabled: false,
        phandle: 0,
        reg: 0,
        name: [0; DT_THERMAL_NAME],
        name_len: 0,
        zone: DtThermal::EMPTY_ZONE,
        trip: DtThermal::EMPTY_TRIP,
        map: DtThermal::EMPTY_MAP,
    };
}

/// Read `/thermal-zones` by position (these nodes have no `compatible`): zones, their trips and cooling-maps, every CPU phandle and `reg`, and every `pwm-fan`. Phandles stay unresolved.
/// Not read: `thermal-sensors` past the first entry, `contribution`, `coefficients`, `sustainable-power`, and `cooling-device` entries past the second of a map.
/// `None` only when the blob cannot be read. No `thermal-zones` node yields an empty [`DtThermal`].
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_thermal(ptr: *const u8) -> Option<DtThermal> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut out = DtThermal::EMPTY;
    let mut st = [ThermalNode::EMPTY; ENERGY_SCAN_DEPTH];
    let mut depth = 0usize;
    let mut providers = [Provider::EMPTY; DT_FAN_PROVIDERS];
    let mut n_providers = 0usize;
    let mut raws = [FanRaw::EMPTY; DT_FANS];
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= ENERGY_SCAN_DEPTH {
                    break;
                }
                let name = unsafe { c.node_name() };
                let mut n = ThermalNode::EMPTY;
                n.kind = match st[depth - 1].kind {
                    ThermalKind::Zones => ThermalKind::Zone,
                    ThermalKind::Zone if name == b"trips" => ThermalKind::Trips,
                    ThermalKind::Zone if name == b"cooling-maps" => ThermalKind::Maps,
                    ThermalKind::Trips => ThermalKind::Trip,
                    ThermalKind::Maps => ThermalKind::Map,
                    ThermalKind::Other if name == b"thermal-zones" => ThermalKind::Zones,
                    _ => ThermalKind::Other,
                };
                let k = name.len().min(DT_THERMAL_NAME);
                n.name[..k].copy_from_slice(&name[..k]);
                n.name_len = k as u8;
                st[depth] = n;
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let n = st[depth];
                match n.kind {
                    // The zone is two levels up: zone, then trips or cooling-maps, then this node.
                    ThermalKind::Trip | ThermalKind::Map if depth >= 2 => {
                        let z = &mut st[depth - 2].zone;
                        if n.kind == ThermalKind::Trip {
                            if (z.n_trips as usize) < DT_THERMAL_TRIPS {
                                let mut t = n.trip;
                                t.phandle = n.phandle;
                                z.trips[z.n_trips as usize] = t;
                                z.n_trips += 1;
                            } else {
                                z.truncated = true;
                            }
                        } else if (z.n_maps as usize) < DT_THERMAL_MAPS {
                            z.maps[z.n_maps as usize] = n.map;
                            z.n_maps += 1;
                        } else {
                            z.truncated = true;
                        }
                    }
                    ThermalKind::Zone if !n.disabled => {
                        if (out.n_zones as usize) < DT_THERMAL_ZONES {
                            let mut z = n.zone;
                            z.name = n.name;
                            z.name_len = n.name_len;
                            out.zones[out.n_zones as usize] = z;
                            out.n_zones += 1;
                        } else {
                            out.truncated = true;
                        }
                    }
                    _ => {}
                }
                let mut p = n.prov;
                p.regulator = n.regulator;
                if n.phandle != 0 && (p.pwm_cells != 0 || p.gpio_controller || p.regulator) {
                    if n_providers < DT_FAN_PROVIDERS {
                        p.phandle = n.phandle;
                        providers[n_providers] = p;
                        n_providers += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                if n.is_fan && !n.disabled {
                    if (out.n_fans as usize) < DT_FANS {
                        let mut f = n.fan;
                        f.phandle = n.phandle;
                        raws[out.n_fans as usize] = n.fan_raw;
                        out.fans[out.n_fans as usize] = f;
                        out.n_fans += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                if n.is_cpu {
                    if (out.n_cpus as usize) < MAX_CPU_REG {
                        out.cpus[out.n_cpus as usize] = n.phandle;
                        out.cpu_regs[out.n_cpus as usize] = n.reg;
                        out.n_cpus += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= ENERGY_SCAN_DEPTH {
                    continue;
                }
                let parent_cells = st[depth - 1].addr_cells;
                let n = &mut st[depth];
                unsafe {
                    if c.name_is(name, b"device_type") {
                        n.is_cpu = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"cpu"[..]);
                    } else if c.name_is(name, b"compatible") {
                        let mut list = c.bytes(off, len).split(|&b| b == 0);
                        n.is_fan = list.clone().any(|s| s == b"pwm-fan");
                        n.regulator = list.any(|s| s == b"regulator-fixed");
                    } else if len >= 4 && len % 4 == 0 && c.name_is(name, b"pwms") {
                        let k = (len / 4).min(4);
                        for i in 0..k {
                            n.fan_raw.pwms[i] = c.be32(off, i);
                        }
                        n.fan_raw.pwms_len = k as u8;
                        n.fan.pwm = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"#pwm-cells") {
                        n.prov.pwm_cells = c.be32(off, 0);
                    } else if c.name_is(name, b"gpio-controller") {
                        n.prov.gpio_controller = true;
                    } else if c.name_is(name, b"enable-active-high") {
                        n.prov.active_high = true;
                    } else if len >= 8 && len % 4 == 0 && (c.name_is(name, b"gpio") || c.name_is(name, b"gpios")) {
                        let k = (len / 4).min(4);
                        for i in 0..k {
                            n.prov.gpio[i] = c.be32(off, i);
                        }
                        n.prov.gpio_len = k as u8;
                    } else if len == 4 && c.name_is(name, b"interrupt-parent") {
                        n.fan_raw.irq_parent = c.be32(off, 0);
                    } else if len % 4 == 0 && c.name_is(name, b"cooling-levels") {
                        let k = (len / 4).min(DT_FAN_LEVELS);
                        for i in 0..k {
                            n.fan.levels[i] = c.be32(off, i).min(255) as u8;
                        }
                        n.fan.n_levels = k as u8;
                        n.fan.truncated = len / 4 > DT_FAN_LEVELS;
                    } else if len == 4 && c.name_is(name, b"pulses-per-revolution") {
                        n.fan.ppr = c.be32(off, 0);
                    } else if len >= 4 && len % 4 == 0 && c.name_is(name, b"interrupts") {
                        n.fan.tach = true;
                        let k = (len / 4).min(3);
                        for i in 0..k {
                            n.fan_raw.irq[i] = c.be32(off, i);
                        }
                        n.fan_raw.irq_len = k as u8;
                    } else if len >= 8 && len % 4 == 0 && c.name_is(name, b"interrupts-extended") {
                        n.fan.tach = true;
                        n.fan_raw.irq_parent = c.be32(off, 0);
                        let k = (len / 4 - 1).min(3);
                        for i in 0..k {
                            n.fan_raw.irq[i] = c.be32(off, 1 + i);
                        }
                        n.fan_raw.irq_len = k as u8;
                    } else if len == 4 && c.name_is(name, b"fan-supply") {
                        n.fan.supply = c.be32(off, 0);
                    } else if c.name_is(name, b"status") {
                        n.disabled = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"disabled"[..]);
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.phandle = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"#address-cells") {
                        n.addr_cells = c.be32(off, 0).min(2) as u8;
                    } else if c.name_is(name, b"reg") && len >= 4 {
                        // First address, sized by the parent's `#address-cells`. A fan's provider is matched on it.
                        n.prov.base = if parent_cells == 2 && len >= 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else {
                            c.be32(off, 0) as u64
                        };
                        // Kept on every node and read only for a CPU. `reg` can precede `device_type` (JH7110 CPU nodes).
                        if len == 4 || len == 8 {
                            n.reg = if len == 8 {
                                ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                            } else {
                                c.be32(off, 0) as u64
                            };
                        }
                    } else if len == 4 && c.name_is(name, b"polling-delay-passive") {
                        n.zone.poll_passive_ms = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"polling-delay") {
                        n.zone.poll_ms = c.be32(off, 0);
                    } else if len >= 4 && c.name_is(name, b"thermal-sensors") {
                        n.zone.sensor = c.be32(off, 0);
                        n.zone.sensor_cell = if len >= 8 { c.be32(off, 1) } else { 0 };
                    } else if len == 4 && c.name_is(name, b"temperature") {
                        n.trip.temp_mdeg = c.be32(off, 0) as i32;
                    } else if len == 4 && c.name_is(name, b"hysteresis") {
                        n.trip.hyst_mdeg = c.be32(off, 0);
                    } else if c.name_is(name, b"type") {
                        n.trip.kind = match c.bytes(off, len).split(|&b| b == 0).next() {
                            Some(b"passive") => DT_TRIP_PASSIVE,
                            Some(b"active") => DT_TRIP_ACTIVE,
                            Some(b"hot") => DT_TRIP_HOT,
                            Some(b"critical") => DT_TRIP_CRITICAL,
                            _ => DT_TRIP_UNKNOWN,
                        };
                    } else if len == 4 && c.name_is(name, b"trip") {
                        n.map.trip = c.be32(off, 0);
                    } else if len >= 12 && len % 12 == 0 && c.name_is(name, b"cooling-device") {
                        let k = (len / 12).min(DT_THERMAL_COOLERS);
                        for i in 0..k {
                            n.map.coolers[i] = DtCooler {
                                phandle: c.be32(off, 3 * i),
                                min: c.be32(off, 3 * i + 1),
                                max: c.be32(off, 3 * i + 2),
                            };
                        }
                        n.map.n_coolers = k as u8;
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    for (f, raw) in out.fans[..out.n_fans as usize].iter_mut().zip(&raws) {
        resolve_fan(f, raw, &providers[..n_providers]);
    }
    Some(out)
}
