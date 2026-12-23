// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bus Master Enable under a build that fails closed.

use super::*;

const NIC: u32 = 0x020000;
const BRIDGE: u32 = 0x060400;

fn bus_with_master_on(class: u32, header_type: u8) -> (FakeBus, FunctionInfo) {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1000);
    f.write_u8(OFF_HEADER_TYPE, header_type);
    f.write_u16(OFF_COMMAND, CMD_BUS_MASTER | CMD_MEM_SPACE);
    bus.put(3, f);
    let bdf = Bdf::new(0, 3, 0);
    let mut info = probe_function(&mut bus, bdf).unwrap();
    info.class = class;
    (bus, info)
}

fn command(bus: &FakeBus) -> u16 {
    bus.funcs[3].as_ref().unwrap().command()
}

const UNHELD: Standing = Standing { unit: true, confined: false, bound: true };

/// Before a driver binds a failing-closed boot clears the bit; the General posture with no IOMMU leaves it. Memory decode stays: only the DMA goes.
/// Canary: `master-left-on-canary`.
#[test]
fn master_cleared_when_closed() {
    let (mut bus, info) = bus_with_master_on(NIC, 0);
    assert!(!close_master(&mut bus, &info, false, MasterGate::Before, Standing { unit: false, ..UNHELD }), "no unit, General");
    assert_eq!(command(&bus) & CMD_BUS_MASTER, CMD_BUS_MASTER);
    assert!(close_master(&mut bus, &info, true, MasterGate::Before, UNHELD));
    assert_eq!(command(&bus), CMD_MEM_SPACE);
    assert!(!close_master(&mut bus, &info, true, MasterGate::Before, UNHELD), "already off: nothing to record");
}

/// A bridge keeps the bit: what sits behind it needs it to reach memory at all.
#[test]
fn a_bridge_keeps_its_master() {
    for header_type in [1, 2] {
        let (mut bus, info) = bus_with_master_on(BRIDGE, header_type);
        assert!(!close_master(&mut bus, &info, true, MasterGate::Before, UNHELD), "header type {header_type}");
        assert_eq!(command(&bus) & CMD_BUS_MASTER, CMD_BUS_MASTER);
    }
}

/// The header type decides, not the class: a host bridge or other bridge function of header type 0 is an endpoint.
#[test]
fn bridge_class_endpoint_is_cleared() {
    for class in [0x060000, 0x060100, 0x068000] {
        let (mut bus, info) = bus_with_master_on(class, 0);
        assert!(close_master(&mut bus, &info, true, MasterGate::Before, UNHELD), "class {class:#x}");
        assert_eq!(command(&bus), CMD_MEM_SPACE);
    }
}

/// After the drivers settled: a function the unit holds keeps what its driver set; one the unit refused, or with no
/// unit and no driver, is cleared; with no unit a bound driver keeps its function.
#[test]
fn after_settle_only_unheld_clears() {
    let s = |unit, confined, bound| Standing { unit, confined, bound };
    for (st, off) in [
        (s(true, true, true), false),
        (s(true, false, true), true),
        (s(true, false, false), true),
        (s(false, false, false), true),
        (s(false, false, true), false),
    ] {
        let (mut bus, info) = bus_with_master_on(NIC, 0);
        assert_eq!(close_master(&mut bus, &info, true, MasterGate::After, st), off, "{st:?}");
        assert_eq!(command(&bus) & CMD_BUS_MASTER == 0, off, "{st:?}");
    }
}

/// The boot's pass: a bridge and a function `standing` skips keep their bit, an endpoint loses it and is reported once.
/// Canary: `master-left-on-canary`.
#[test]
fn boot_pass_clears_endpoints_only() {
    let mut bus = FakeBus::new();
    let mut funcs = [None; 3];
    for (i, class) in [NIC, BRIDGE, NIC].into_iter().enumerate() {
        let mut f = FakeFunction::new();
        f.set_header(0x1af4, 0x1000);
        f.write_u16(OFF_COMMAND, CMD_BUS_MASTER);
        f.write_u8(OFF_HEADER_TYPE, (class == BRIDGE) as u8);
        bus.put(i as u8 + 1, f);
        funcs[i] = probe_function(&mut bus, Bdf::new(0, i as u8 + 1, 0));
        funcs[i].as_mut().unwrap().class = class;
    }
    let mut said = 0;
    close_all(&mut bus, &funcs, true, MasterGate::Before, |f| (f.bdf.device != 3).then_some(UNHELD), |_| said += 1);
    let on = |i: usize| bus.funcs[i].as_ref().unwrap().command() & CMD_BUS_MASTER != 0;
    assert!(!on(1) && on(2) && on(3), "endpoint cleared, bridge and skipped function kept");
    assert_eq!(said, 1);
}

/// An IOMMU makes every posture fail closed; without one, or under IOMMU_BYPASS, the build's choice does.
/// Canary: `unit-fails-open-canary`.
#[test]
fn a_unit_closes_every_posture() {
    let gates = |hardened, unit, bypass| {
        let st = Standing::new((unit, false), true, bypass);
        [MasterGate::Before, MasterGate::After].map(|g| master_off(hardened, g, st))
    };
    let table = [
        ((false, true, false), [true, true]),
        ((false, false, false), [false, false]),
        ((false, true, true), [false, false]),
        ((true, true, false), [true, true]),
        ((true, false, false), [true, false]),
        ((true, true, true), [true, false]),
    ];
    for ((hardened, unit, bypass), want) in table {
        assert_eq!(gates(hardened, unit, bypass), want, "hardened={hardened} unit={unit} bypass={bypass}");
    }
}

/// What the gates left mastering with nothing to confine it is told, once each: not a bridge, a function the unit holds, one
/// that does not master, nor one `standing` skips.
#[test]
fn unconfined_masters_are_told() {
    let mut bus = FakeBus::new();
    let mut funcs = [None; 5];
    for i in 0..funcs.len() as u8 {
        let mut f = FakeFunction::new();
        f.set_header(0x1af4, 0x1000);
        f.write_u16(OFF_COMMAND, if i == 2 { CMD_MEM_SPACE } else { CMD_BUS_MASTER });
        f.write_u8(OFF_HEADER_TYPE, (i == 1) as u8);
        bus.put(i + 1, f);
        funcs[i as usize] = probe_function(&mut bus, Bdf::new(0, i + 1, 0));
    }
    let standing = |f: &FunctionInfo| match f.bdf.device {
        4 => Some(Standing { unit: true, confined: true, bound: true }),
        5 => None,
        _ => Some(Standing { unit: false, confined: false, bound: true }),
    };
    let mut told = Vec::new();
    unconfined_masters(&bus, &funcs, standing, |f, s| told.push((f.bdf.device, s.bits())));
    assert_eq!(told, [(1, 0b100)]);
}

/// The `standing` word of a decision record (`Rule::DmaGate`, Documentation/observability.md) does not move.
#[test]
fn standing_bits_stay_documented() {
    let s = |unit, confined, bound| Standing { unit, confined, bound }.bits();
    assert_eq!([s(true, false, false), s(false, true, false), s(false, false, true), s(true, true, true)], [1, 2, 4, 7]);
}

/// IOMMU_BYPASS passes every function through, but the gates still cut as with no unit: every endpoint before the
/// drivers, after them one no driver bound. **Mutation.** Keeping `unit` under bypass cuts a bound function's master.
#[test]
fn bypass_gates_as_no_unit() {
    let held = (true, false);
    for (bound, off) in [(true, false), (false, true)] {
        let st = Standing::new(held, bound, true);
        assert!(master_off(true, MasterGate::Before, st));
        assert_eq!(master_off(true, MasterGate::After, st), off, "bound={bound}");
    }
    assert_eq!(Standing::new((true, true), true, false), Standing { unit: true, confined: true, bound: true });
}

/// A space whose two contexts share one Command register: every update goes through `update_command`, which it can lock.
struct Counting<'a> {
    bus: &'a mut FakeBus,
    updates: u32,
}

impl ConfigSpace for Counting<'_> {
    fn read32(&self, bdf: Bdf, offset: u16) -> u32 {
        self.bus.read32(bdf, offset)
    }
    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32) {
        self.bus.write32(bdf, offset, val)
    }
    fn update_command(&mut self, bdf: Bdf, set: u16, clear: u16) {
        self.updates += 1;
        rmw_command(self, bdf, set, clear)
    }
}

/// Clearing the master, setting INTx Disable and clearing it again all take the one path, and none touches another bit.
/// Canary: `command-rmw-direct-canary`.
#[test]
fn command_writers_share_one_path() {
    let (mut bus, info) = bus_with_master_on(NIC, 0);
    let mut cfg = Counting { bus: &mut bus, updates: 0 };
    assert!(close_master(&mut cfg, &info, true, MasterGate::Before, UNHELD));
    set_command_bits(&mut cfg, info.bdf, CMD_INTX_DISABLE);
    clear_command_bits(&mut cfg, info.bdf, CMD_INTX_DISABLE);
    assert_eq!(cfg.updates, 3);
    assert_eq!(command(&bus), CMD_MEM_SPACE);
}
