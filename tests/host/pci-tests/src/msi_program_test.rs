// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `azos_pci::program_msi`: the single-vector MSI capability
//! the Intel e1000e family uses (no MSI-X table).

#![cfg(test)]

use crate::{FakeBus, FakeFunction};
use azos_drvkit::fake::FakePci;
use azos_pci::*;
use std::cell::{Cell, RefCell};

const CAP: u16 = 0x50;

/// Returns a function whose MSI capability is at `CAP`. Bit 7 of `ctrl` is
/// 64-bit addressing and bit 8 is per-vector masking.
fn bus_with_msi(ctrl: u16) -> (FakeBus, Bdf, MsiInfo) {
    bus_with_msi_at(0, ctrl)
}

/// This is [`bus_with_msi`] with the function at device `dev`.
fn bus_with_msi_at(dev: u8, ctrl: u16) -> (FakeBus, Bdf, MsiInfo) {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x8086, 0x10d3);
    f.write_u8(CAP, CAP_ID_MSI);
    f.write_u8(CAP + 1, 0);
    f.write_u16(CAP + 2, ctrl);
    // Poison every register the programming must overwrite.
    for off in (CAP + 4..CAP + 0x18).step_by(4) {
        f.write_u32(off, 0xdead_beef);
    }
    f.set_cap_list(CAP as u8);
    bus.put(dev, f);
    let bdf = Bdf::new(0, dev, 0);
    let cap = walk_capabilities(&bus, bdf).find(CAP_ID_MSI).expect("MSI cap");
    let msi = parse_msi(&bus, bdf, cap);
    (bus, bdf, msi)
}

/// 64-bit MSI: address low at +4, high at +8, data at +12, and one vector
/// enabled even if the device asked for four. A write of data at +8 leaves
/// +12 poisoned and clobbers the high half; a forgotten MME clear asks for four.
#[test]
fn msi_64bit_layout_lands_and_enables_one_vector() {
    let (mut bus, bdf, msi) = bus_with_msi(1 << 7 | 2 << 4); // 64-bit, MME = 4 vectors
    assert!(msi.addr64_capable && !msi.per_vector_masking);
    assert!(program_msi(&mut bus, bdf, &msi, 0x0000_0012_3456_7000, 0x2a));
    assert_eq!(bus.read32(bdf, CAP + 4), 0x3456_7000);
    assert_eq!(bus.read32(bdf, CAP + 8), 0x12);
    assert_eq!(bus.read32(bdf, CAP + 12) & 0xffff, 0x2a);
    let ctrl = bus.read16(bdf, CAP + 2);
    assert_eq!(ctrl & MSGCTRL_MSI_ENABLE, 1);
    assert_eq!(ctrl & MSGCTRL_MSI_MME_MASK, 0, "one vector");
    assert_eq!(ctrl & 1 << 7, 1 << 7, "capability bits survive");
    assert!(msi_is_enabled(&mut bus, bdf, &msi));
}

/// The 32-bit layout puts data at +8 and has no address high half, so +12 must stay untouched.
#[test]
fn msi_32bit_layout_puts_data_at_offset_8() {
    let (mut bus, bdf, msi) = bus_with_msi(0);
    assert!(!msi.addr64_capable);
    assert!(program_msi(&mut bus, bdf, &msi, 0xfee0_1000, 0x41));
    assert_eq!(bus.read32(bdf, CAP + 4), 0xfee0_1000);
    assert_eq!(bus.read32(bdf, CAP + 8) & 0xffff, 0x41);
    assert_eq!(bus.read32(bdf, CAP + 12), 0xdead_beef, "+12 is not ours in this layout");
    assert!(msi_is_enabled(&mut bus, bdf, &msi));
}

/// Per-vector masking clears the mask at +16 in the 64-bit layout, or the one vector stays masked.
#[test]
fn msi_per_vector_mask_is_cleared() {
    let (mut bus, bdf, msi) = bus_with_msi(1 << 7 | 1 << 8);
    assert!(msi.per_vector_masking);
    assert!(program_msi(&mut bus, bdf, &msi, 0xfee0_0000, 0x30));
    assert_eq!(bus.read32(bdf, CAP + 16), 0);
}

/// MSI on sets Command Interrupt Disable and keeps the decode and bus-master
/// bits. A refused message leaves INTx as it was (the pin still serves).
/// **Canary:** `program_msi` without the `CMD_INTX_DISABLE` write.
#[test]
fn msi_on_turns_intx_off() {
    let (mut bus, bdf, msi) = bus_with_msi(0);
    set_command_bits(&mut bus, bdf, CMD_MEM_SPACE | CMD_BUS_MASTER);
    assert!(!program_msi(&mut bus, bdf, &msi, 1 << 32, 1));
    assert_eq!(bus.read16(bdf, OFF_COMMAND) & CMD_INTX_DISABLE, 0, "refused: INTx untouched");
    assert!(program_msi(&mut bus, bdf, &msi, 0xfee0_1000, 0x41));
    assert_eq!(bus.read16(bdf, OFF_COMMAND), CMD_MEM_SPACE | CMD_BUS_MASTER | CMD_INTX_DISABLE);
}

/// A space whose Command register another context writes too: the handler of a shared line sets Interrupt Disable of the function, and
/// a hot-plug stop clears its bus master. One that comes between a read and its write-back is undone by it; `update_command` is
/// the lock that keeps both out.
struct Contended {
    bus: RefCell<FakeBus>,
    /// What the other writer clears at the first look at the register outside the lock.
    waiting: Cell<u16>,
    locked: u32,
}

impl ConfigSpace for Contended {
    fn read32(&self, bdf: Bdf, off: u16) -> u32 {
        let mut bus = self.bus.borrow_mut();
        let was = bus.read32(bdf, off);
        if off == OFF_COMMAND {
            rmw_command(&mut *bus, bdf, 0, self.waiting.take());
        }
        was
    }
    fn write32(&mut self, bdf: Bdf, off: u16, val: u32) {
        self.bus.get_mut().write32(bdf, off, val)
    }
    fn update_command(&mut self, bdf: Bdf, set: u16, clear: u16) {
        self.locked += 1;
        rmw_command(self.bus.get_mut(), bdf, set, clear);
        // The other writer had to wait for the lock.
        rmw_command(self.bus.get_mut(), bdf, 0, self.waiting.take());
    }
}

/// A message is set up while a stop of the same function runs: the master the stop cleared stays off, through a view and through a
/// view of a view. **Mutants** `pci-msi-setup-unlocked`, `pci-view-unlocked` and `pci-nested-view-unlocked`.
#[test]
fn msi_setup_undoes_no_stop() {
    for nested in [false, true] {
        let (mut bus, bdf, msi) = bus_with_msi(0);
        set_command_bits(&mut bus, bdf, CMD_MEM_SPACE | CMD_BUS_MASTER);
        let mut cfg = Contended { bus: RefCell::new(bus), waiting: Cell::new(CMD_BUS_MASTER), locked: 0 };
        let mut view = Function::new(&mut cfg, bdf);
        let set = if nested { program_msi_on(&mut &mut view, &msi, 0xfee0_1000, 0x41) } else { program_msi_on(&mut view, &msi, 0xfee0_1000, 0x41) };
        assert!(set);
        assert_eq!(cfg.locked, 1, "nested {nested}: the Command register was written past the lock");
        assert_eq!(cfg.bus.get_mut().read16(bdf, OFF_COMMAND), CMD_MEM_SPACE | CMD_INTX_DISABLE, "nested {nested}: the stop was undone");
    }
}

/// A message that does not fit is refused and nothing is written: data above
/// 16 bits, or an address of 4 GiB or more on a function with only the low half.
/// A version that truncates writes a wrong doorbell.
#[test]
fn msi_message_that_does_not_fit_is_refused_untouched() {
    let (bus, bdf, msi) = bus_with_msi(MSGCTRL_MSI_ENABLE);
    let mut fake = FakePci::new();
    fake.poke32(CAP, bus.read32(bdf, CAP));
    for (addr, data) in [(1 << 32, 1), (0xfee0_0000, 0x1_0000)] {
        assert!(!program_msi_on(&mut fake, &msi, addr, data));
        assert!(fake.take_writes().is_empty(), "rejected MSI ({addr:#x}, {data:#x}) wrote config space");
    }
}

/// `Function` (the kernel's `azos_drvkit::PciConfig`) programs its message as
/// the bus call does, and the kit's fake agrees register for register. Canary
/// `function-is-dev0-canary`: the view reaches device 0, so device 3's
/// capability is never written.
#[test]
fn function_view_matches_fake() {
    use azos_drvkit::PciConfig as _;
    let (mut bus, bdf, msi) = bus_with_msi_at(3, 1 << 7 | 1 << 8);
    let mut fake = FakePci::new();
    for off in (0..CAP + 0x18).step_by(4) {
        fake.poke32(off, bus.read32(bdf, off));
    }
    let (addr, data) = (0x0000_0001_fee0_0000, 0x41);
    assert!(program_msi_on(&mut Function::new(&mut bus, bdf), &msi, addr, data));
    assert!(program_msi_on(&mut fake, &msi, addr, data));
    for off in (0..CAP + 0x18).step_by(4) {
        // Status (the high half at 0x04) is RW1C on the bus model, plain in the fake.
        let m = if off == OFF_COMMAND { 0xffff } else { !0 };
        assert_eq!(bus.read32(bdf, off) & m, fake.read32(off) & m, "config dword {off:#x}");
    }
    assert_eq!(bus.read32(bdf, CAP + 12) & 0xffff, data, "the message reached device 3");
    assert!(msi_is_enabled_on(&Function::new(&mut bus, bdf), &msi));
    assert!(msi_is_enabled_on(&fake, &msi));
}
