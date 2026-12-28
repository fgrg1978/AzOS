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

/// DMA_MASTER_NEEDS_IOMMU: with no unit driven nothing is probed, and the build's fail-closed answer then cuts every
/// endpoint before the drivers and, nothing being bound, after them too; behind a unit the rule stays out of the way.
/// **Mutation.** Dropping `!unit_up` refuses every driver behind a unit; dropping `needs_unit` refuses them on every board.
/// **Mutant** `pci-needs-unit-kernel-unwired`: red.
// covers: CONFIG_DMA_MASTER_NEEDS_IOMMU test
#[test]
fn a_required_unit_that_is_absent_refuses_the_drivers() {
    let table = [((true, false), true), ((true, true), false), ((false, false), false), ((false, true), false)];
    for ((needs, up), want) in table {
        assert_eq!(needs_absent_unit(needs, up), want, "needs={needs} up={up}");
    }
    let unbound = Standing::new((false, false), false, false);
    assert!([MasterGate::Before, MasterGate::After].iter().all(|&g| master_off(needs_absent_unit(true, false), g, unbound)));
    let boot = include_str!("../../../../kernel/src/boot/dma.rs");
    assert!(boot.contains("needs_absent_unit(azos_limits::DMA_MASTER_NEEDS_IOMMU, up) && refuse_unconfined()"), "the boot asks something else");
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

/// Only registers the function decodes, at an address somebody gave it, can be in the firmware's hands.
#[test]
fn live_bar_needs_decode() {
    let probe = |address: u64, command: u16| {
        let mut bus = FakeBus::new();
        let mut f = FakeFunction::new();
        f.set_header(0x8086, 0xa0ed);
        f.configure_mem_bar(0, true, false, address, 0x1_0000);
        f.configure_io_bar(2, 0x3000, 0x20, false);
        f.write_u16(OFF_COMMAND, command);
        bus.put(3, f);
        let info = probe_function(&mut bus, Bdf::new(0, 3, 0)).unwrap();
        (live_bar(&bus, &info, 0).map(|b| (b.address, b.size)), live_bar(&bus, &info, 2))
    };
    assert_eq!(probe(0x60_1000_0000, CMD_MEM_SPACE | CMD_IO_SPACE), (Some((0x60_1000_0000, 0x1_0000)), None));
    assert_eq!(probe(0x60_1000_0000, CMD_IO_SPACE).0, None, "not decoded");
    assert_eq!(probe(0, CMD_MEM_SPACE).0, None, "never placed");
}

/// One Express endpoint: its transactions end after `pending` reads of Device Status, or at a reset when `reset_ends` them.
struct Endpoint {
    command: u16,
    header: u8,
    express: bool,
    flr: bool,
    control: u16,
    pending: std::cell::Cell<u32>,
    reset_ends: bool,
    bars: [u32; 6],
    resets: u32,
    /// Transactions still pending when it was reset.
    cut: u32,
    gone: bool,
}

const EXP: u16 = 0x40;

impl Endpoint {
    fn new(pending: u32) -> Endpoint {
        Endpoint {
            command: CMD_BUS_MASTER | CMD_MEM_SPACE, header: 0, express: true, flr: true, control: 0x2810,
            pending: pending.into(), reset_ends: true, bars: [0x4000_000c, 1, 0x5000_0000, 0, 0, 0], resets: 0, cut: 0, gone: false,
        }
    }
    fn stop(&mut self, may_reset: bool) -> Stop {
        let wait = |us: u32, done: &mut dyn FnMut() -> bool| (0..us / 1000).any(|_| done());
        stop_function(self, Bdf::new(0, 1, 0), 10_000, may_reset, &wait)
    }
}

impl ConfigSpace for Endpoint {
    fn read32(&self, _: Bdf, offset: u16) -> u32 {
        match offset {
            _ if self.gone => u32::MAX,
            0 => 0x1000_1af4,
            OFF_COMMAND => (STATUS_CAP_LIST as u32) << 16 | self.command as u32,
            0x0c => (self.header as u32) << 16,
            o if (OFF_BAR0..OFF_BAR0 + 24).contains(&o) => self.bars[(o - OFF_BAR0) as usize / 4],
            OFF_CAP_PTR => EXP as u32,
            EXP => if self.express { CAP_ID_PCI_EXPRESS as u32 } else { CAP_ID_MSI as u32 },
            0x44 => (self.flr as u32) << 28,
            0x48 => {
                let left = self.pending.get();
                self.pending.set(left.saturating_sub((left != u32::MAX) as u32));
                ((left != 0) as u32) << 21 | self.control as u32
            }
            _ => 0,
        }
    }
    fn write32(&mut self, _: Bdf, offset: u16, val: u32) {
        match offset {
            OFF_COMMAND => self.command = val as u16,
            0x48 if val & 1 << 15 != 0 => {
                (self.command, self.control, self.bars) = (0, 0, [0; 6]);
                self.resets += 1;
                self.cut = self.pending.get();
                if self.reset_ends {
                    self.pending.set(0);
                }
            }
            0x48 => self.control = val as u16,
            o if (OFF_BAR0..OFF_BAR0 + 24).contains(&o) => self.bars[(o - OFF_BAR0) as usize / 4] = val,
            _ => {}
        }
    }
}

/// A function is reset once none of its transactions is on its way, and comes back at its addresses with its bus mastering off.
/// Canary: `stop-no-pending-wait-canary`.
#[test]
fn pending_transactions_are_waited_for() {
    let mut f = Endpoint::new(5);
    let bars = f.bars;
    assert_eq!(f.stop(true), Stop::Confirmed);
    assert_eq!((f.resets, f.cut), (1, 0), "reset, with nothing on its way");
    assert_eq!((f.bars, f.command, f.control), (bars, CMD_MEM_SPACE, 0x2810));
}

/// One that never ends them is reset all the same.
#[test]
fn stuck_function_is_reset() {
    let mut f = Endpoint::new(u32::MAX);
    assert_eq!((f.stop(true), f.resets), (Stop::Confirmed, 1));
}

/// Nothing is taken as ended without a reset that worked: one the caller cannot wait for, one not offered (idle or not: it keeps
/// the queues it had), one that changed nothing; nor a function with no Express capability to ask, a bridge, or one that left
/// the bus. **Mutation.** Any early `Confirmed`.
#[test]
fn unproven_stop_is_not_confirmed() {
    let mut idle = Endpoint::new(0);
    assert_eq!((idle.stop(false), idle.command), (Stop::NotConfirmed, CMD_MEM_SPACE), "off, but it keeps its queues");
    assert_eq!(Endpoint { flr: false, ..Endpoint::new(0) }.stop(true), Stop::NotConfirmed);
    let mut deaf = Endpoint { reset_ends: false, ..Endpoint::new(u32::MAX) };
    assert_eq!((deaf.stop(true), deaf.resets), (Stop::NotConfirmed, 1), "a reset it ignored");
    let mut plain = Endpoint { express: false, ..Endpoint::new(0) };
    assert_eq!((plain.stop(true), plain.command), (Stop::NotConfirmed, CMD_MEM_SPACE), "off, though not shown");
    let mut bridge = Endpoint { header: HEADER_TYPE_BRIDGE, ..Endpoint::new(0) };
    assert_eq!(bridge.stop(true), Stop::NotConfirmed);
    assert_eq!(bridge.command & CMD_BUS_MASTER, CMD_BUS_MASTER, "what sits behind it needs the bit");
    assert_eq!(Endpoint { gone: true, ..Endpoint::new(0) }.stop(true), Stop::NotConfirmed);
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
