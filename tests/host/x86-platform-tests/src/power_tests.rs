// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which registers power-off and reset write, and in what order. `find_s5` reads the AML those firmwares emit.

use super::acpi::{self, Fadt, Gas, FADT_HW_REDUCED, FADT_RESET_REG_SUP};
use super::acpi_tests::sdt;
use super::power::{self, PowerIo, Refused};
use std::collections::HashMap;

fn s5(body: &[u8]) -> Option<(u8, u8)> {
    acpi::find_s5(&sdt(b"DSDT", body))
}

/// `Name (_S5, Package (n) { ... })` with a one-byte PkgLength.
fn name_s5(elems: &[u8], n: u8) -> Vec<u8> {
    let mut b = vec![0x08, b'_', b'S', b'5', b'_', 0x12, (2 + elems.len()) as u8, n];
    b.extend_from_slice(elems);
    b
}

#[test]
fn s5_reads_the_plain_name_package() {
    // QEMU pc/q35: Package (0x04) { Zero, Zero, Zero, Zero }.
    assert_eq!(s5(&name_s5(&[0, 0, 0, 0], 4)), Some((0, 0)));
    // QEMU microvm: { 0x05 (BytePrefix), Zero, Zero, Zero }.
    assert_eq!(s5(&name_s5(&[0x0A, 5, 0, 0, 0], 4)), Some((5, 0)));
    // An Intel board: { 0x07, 0x07, Zero, Zero }; AMD: { 0x05, Zero }.
    assert_eq!(s5(&name_s5(&[0x0A, 7, 0x0A, 7, 0, 0], 4)), Some((7, 7)));
    assert_eq!(s5(&name_s5(&[0x0A, 5, 0], 2)), Some((5, 0)));
    // One (OneOp), a WordPrefix and a DWordPrefix constant.
    assert_eq!(s5(&name_s5(&[0x01, 0x0B, 3, 0], 2)), Some((1, 3)));
    assert_eq!(s5(&name_s5(&[0x0C, 6, 0, 0, 0], 1)), Some((6, 0)), "one element: SLP_TYPb 0");
    // The root-prefixed name: Name (\_S5, ...).
    let mut b = name_s5(&[0x0A, 5, 0], 2);
    b.insert(1, b'\\');
    assert_eq!(s5(&b), Some((5, 0)));
    // A two-byte PkgLength (lead byte bits 7:6 = 1), as a long package has.
    assert_eq!(s5(&[0x08, b'_', b'S', b'5', b'_', 0x12, 0x40 | 5, 0x00, 2, 0x0A, 5, 0]), Some((5, 0)));
    // Behind other AML: the scan finds it anywhere in the body.
    let mut b = vec![0x10, 0x05, b'_', b'S', b'B', b'_', 0x5B];
    b.extend(name_s5(&[0x0A, 5, 0], 2));
    assert_eq!(s5(&b), Some((5, 0)));
}

#[test]
fn s5_refuses_what_needs_aml() {
    // Method (_S5, 0) { Return (Package ...) }: MethodOp, not NameOp.
    assert_eq!(s5(&[0x14, 0x0A, b'_', b'S', b'5', b'_', 0x00, 0xA4, 0x12, 0x04, 0x02, 0x0A, 5, 0]), None);
    // The bytes in a string, not after a NameOp.
    assert_eq!(s5(&[0x0D, b'_', b'S', b'5', b'_', 0x12, 0x04, 0x02, 0x0A, 5, 0]), None);
    // An element that is a name (Package () { SS5A, Zero }).
    assert_eq!(s5(&name_s5(&[b'S', b'S', b'5', b'A', 0], 2)), None);
    // DefVarPackage (0x13), an empty package, a value past SLP_TYP's 3 bits.
    let mut b = name_s5(&[0x0A, 5, 0], 2);
    b[5] = 0x13;
    assert_eq!(s5(&b), None);
    assert_eq!(s5(&name_s5(&[], 0)), None);
    assert_eq!(s5(&name_s5(&[0x0A, 8, 0], 2)), None);
    // Cut short anywhere: no value and no panic.
    let full = name_s5(&[0x0A, 5, 0x0A, 5], 2);
    for n in 0..full.len() {
        assert_eq!(s5(&full[..n]), None, "cut at {n}");
    }
    // No DSDT body at all.
    assert_eq!(acpi::find_s5(&[0; 20]), None);
    // A refused shape first, then the plain package: the plain one is read.
    let mut b = vec![0x14, 0x0A, b'_', b'S', b'5', b'_', 0x00, 0xA4];
    b.extend(name_s5(&[0x0A, 5, 0], 2));
    assert_eq!(s5(&b), Some((5, 0)));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Outb(u16, u8),
    Outw(u16, u16),
    Outl(u16, u32),
    Write8(u64, u8),
}

#[derive(Default)]
struct Machine {
    ops: Vec<Op>,
    /// What a PM1 control read returns; SCI_EN turns on once ACPI_ENABLE
    /// reaches `smi`, when `enables` is set.
    pm1: u16,
    smi: u16,
    enables: bool,
    /// Polls of the 8042 status that still say "input buffer full".
    kbc_busy: u32,
    delays: u64,
}

impl PowerIo for Machine {
    fn inb(&mut self, port: u16) -> u8 {
        if port == 0x64 && self.kbc_busy > 0 {
            self.kbc_busy -= 1;
            return 0x02;
        }
        if port == 0xCF9 { 0xF1 } else { 0 }
    }
    fn outb(&mut self, port: u16, v: u8) {
        if port == self.smi && self.enables {
            self.pm1 |= 1;
        }
        self.ops.push(Op::Outb(port, v));
    }
    fn inw(&mut self, _port: u16) -> u16 {
        self.pm1
    }
    fn outw(&mut self, port: u16, v: u16) {
        self.ops.push(Op::Outw(port, v));
    }
    fn outl(&mut self, port: u16, v: u32) {
        self.ops.push(Op::Outl(port, v));
    }
    fn write8(&mut self, pa: u64, v: u8) {
        self.ops.push(Op::Write8(pa, v));
    }
    fn delay_us(&mut self, us: u64) {
        self.delays += us;
    }
}

fn q35() -> Fadt {
    Fadt {
        revision: 3,
        pm1a_cnt: 0x604,
        smi_cmd: 0xB2,
        acpi_enable: 2,
        iapc_boot_arch: 0b11,
        flags: FADT_RESET_REG_SUP,
        reset: Gas { space: Gas::IO, addr: 0xCF9 },
        reset_value: 6,
        s5: Some((0, 0)),
        ..Fadt::default()
    }
}

fn microvm() -> Fadt {
    Fadt {
        revision: 5,
        flags: FADT_HW_REDUCED | FADT_RESET_REG_SUP,
        sleep_ctl: Gas { space: Gas::MEMORY, addr: 0xFEA0_0000 },
        reset: Gas { space: Gas::MEMORY, addr: 0xFEA0_0002 },
        reset_value: 0x42,
        s5: Some((5, 0)),
        ..Fadt::default()
    }
}

#[test]
fn s5_on_a_pc_writes_slp_typ_then_slp_en() {
    let mut m = Machine { pm1: 1 | 0x1C00 | 0x0100, ..Machine::default() };
    let f = Fadt { pm1b_cnt: 0x684, s5: Some((5, 6)), ..q35() };
    assert_eq!(power::power_off(Some(&f), &mut m), Refused::StillOn);
    let a = 1 | 0x0100 | 5 << 10;
    let b = 1 | 0x0100 | 6 << 10;
    assert_eq!(m.ops, [Op::Outw(0x604, a), Op::Outw(0x684, b), Op::Outw(0x604, a | 1 << 13), Op::Outw(0x684, b | 1 << 13)]);
}

#[test]
fn s5_in_legacy_mode_enables_acpi_first() {
    let mut m = Machine { smi: 0xB2, enables: true, ..Machine::default() };
    power::power_off(Some(&q35()), &mut m);
    assert_eq!(m.ops[0], Op::Outb(0xB2, 2));
    assert_eq!(m.ops[1..], [Op::Outw(0x604, 1), Op::Outw(0x604, 1 | 1 << 13)]);
    // Already in ACPI mode: no SMI.
    let mut m = Machine { pm1: 1, smi: 0xB2, ..Machine::default() };
    power::power_off(Some(&q35()), &mut m);
    assert!(!m.ops.contains(&Op::Outb(0xB2, 2)));
    // SCI_EN never comes: about 3 s of polls, then the write all the same.
    let mut m = Machine { smi: 0xB2, ..Machine::default() };
    power::power_off(Some(&q35()), &mut m);
    assert!((3_000_000..=3_100_000).contains(&m.delays), "{} us", m.delays);
    assert_eq!(m.ops.last(), Some(&Op::Outw(0x604, 1 << 13)));
}

#[test]
fn s5_on_a_hardware_reduced_platform_writes_sleep_control() {
    let mut m = Machine::default();
    assert_eq!(power::power_off(Some(&microvm()), &mut m), Refused::StillOn);
    assert_eq!(m.ops, [Op::Write8(0xFEA0_0000, 5 << 2 | 1 << 5)]);
}

#[test]
fn s5_refuses_without_a_sleep_type_or_a_register() {
    let refused = |f: Option<Fadt>| {
        let mut m = Machine::default();
        let r = power::power_off(f.as_ref(), &mut m);
        assert!(m.ops.is_empty(), "{r:?} wrote {:?}", m.ops);
        r
    };
    assert_eq!(refused(None), Refused::NoFadt);
    assert_eq!(refused(Some(Fadt { s5: None, ..q35() })), Refused::NoS5);
    assert_eq!(refused(Some(Fadt { pm1a_cnt: 0, ..q35() })), Refused::NoRegister);
    assert_eq!(refused(Some(Fadt { sleep_ctl: Gas::default(), ..microvm() })), Refused::NoRegister);
    assert_eq!(refused(Some(Fadt { sleep_ctl: Gas { space: 3, addr: 0x10 }, ..microvm() })), Refused::Space(3));
}

#[test]
fn reset_tries_reset_reg_then_cf9_then_the_8042() {
    let mut m = Machine::default();
    let f = Fadt { reset: Gas { space: Gas::IO, addr: 0x123 }, ..q35() };
    power::reset(Some(&f), &mut m);
    assert_eq!(m.ops, [Op::Outb(0x123, 6), Op::Outb(0xCF9, 0xF1 | 2), Op::Outb(0xCF9, 0xF1 | 0x0E), Op::Outb(0x64, 0xFE)]);
}

#[test]
fn reset_follows_what_the_fadt_says() {
    let ops = |f: Option<Fadt>| {
        let mut m = Machine::default();
        power::reset(f.as_ref(), &mut m);
        m.ops
    };
    let cf9 = [Op::Outb(0xCF9, 0xF1 | 2), Op::Outb(0xCF9, 0xF1 | 0x0E)];
    assert_eq!(ops(Some(Fadt { flags: 0, ..q35() }))[..2], cf9, "RESET_REG_SUP clear: not written");
    assert_eq!(ops(None), [cf9[0], cf9[1], Op::Outb(0x64, 0xFE)], "no FADT: a PC AT");
    assert_eq!(ops(Some(microvm())), [Op::Write8(0xFEA0_0002, 0x42), cf9[0], cf9[1]], "no 8042");
    // PCI configuration space, bus 0 device 0x1F function 0 register 0x44.
    let pci = Fadt { reset: Gas { space: Gas::PCI_CONFIG, addr: 0x1F << 32 | 0x44 }, reset_value: 0x0E, ..q35() };
    assert_eq!(ops(Some(pci))[..2], [Op::Outl(0xCF8, 1 << 31 | 0x1F << 11 | 0x44), Op::Outb(0xCFC, 0x0E)]);
    // A space this does not drive: skipped, the ladder goes on.
    assert_eq!(ops(Some(Fadt { reset: Gas { space: 0x7F, addr: 1 }, ..q35() }))[..2], cf9);
}

#[test]
fn reset_waits_for_the_8042_input_buffer() {
    let mut m = Machine { kbc_busy: 3, ..Machine::default() };
    power::reset(None, &mut m);
    assert_eq!(m.ops.last(), Some(&Op::Outb(0x64, 0xFE)));
    assert_eq!(m.kbc_busy, 0);
    let mut m = Machine { kbc_busy: u32::MAX, ..Machine::default() };
    power::reset(None, &mut m);
    assert_eq!(m.ops.last(), Some(&Op::Outb(0x64, 0xFE)), "a stuck controller is still asked");
}

#[test]
fn the_memory_registers_are_the_ones_mapped() {
    let mut v = Vec::new();
    power::for_each_mmio_register(Some(&microvm()), |pa| v.push(pa));
    assert_eq!(v, [0xFEA0_0002, 0xFEA0_0000]);
    v.clear();
    power::for_each_mmio_register(Some(&q35()), |pa| v.push(pa));
    power::for_each_mmio_register(None, |pa| v.push(pa));
    assert!(v.is_empty());
}

#[test]
fn the_fadt_names_the_power_registers() {
    let mut t = sdt(b"FACP", &vec![0; 276 - 36]);
    t[8] = 6;
    t[40..44].copy_from_slice(&0x1000u32.to_le_bytes());
    t[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
    t[52] = 0xA0;
    t[64..68].copy_from_slice(&0x404u32.to_le_bytes());
    t[68..72].copy_from_slice(&0x484u32.to_le_bytes());
    t[112..116].copy_from_slice(&(FADT_RESET_REG_SUP).to_le_bytes());
    t[116] = 1;
    t[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
    t[128] = 6;
    t[140..148].copy_from_slice(&0x2000u64.to_le_bytes());
    // X_PM1a_CNT_BLK in I/O wins; X_PM1b_CNT_BLK in memory does not.
    t[172] = 1;
    t[176..184].copy_from_slice(&0x1804u64.to_le_bytes());
    t[184] = 0;
    t[188..196].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
    t[244] = 0;
    t[248..256].copy_from_slice(&0xFEA0_0000u64.to_le_bytes());
    super::acpi_tests::fix_checksum(&mut t);
    let f = acpi::parse_fadt(&t).unwrap();
    assert_eq!((f.smi_cmd, f.acpi_enable, f.pm1a_cnt, f.pm1b_cnt), (0xB2, 0xA0, 0x1804, 0x484));
    assert_eq!((f.reset, f.reset_value), (Gas { space: Gas::IO, addr: 0xCF9 }, 6));
    assert_eq!(f.sleep_ctl, Gas { space: Gas::MEMORY, addr: 0xFEA0_0000 });
    assert_eq!(f.dsdt, 0x2000, "X_DSDT wins");
    assert_eq!(f.s5, None, "filled by `parse` from the DSDT, not by the FADT");
    // An ACPI 1.0-sized table: the legacy DSDT field, no RESET_REG, no
    // sleep control.
    let f = acpi::parse_fadt(&t[..116]).unwrap();
    assert_eq!((f.dsdt, f.reset, f.sleep_ctl), (0x1000, Gas::default(), Gas::default()));
}

#[test]
fn the_power_ports_are_the_ones_reserved() {
    let mut got = Vec::new();
    let f = Fadt { pm1b_cnt: 0x684, ..q35() };
    power::for_each_io_port(Some(&f), |a, b| got.push((a, b)));
    assert_eq!(got, [(0x604, 0x605), (0x684, 0x685), (0xB2, 0xB2), (0xCF9, 0xCF9), (0xCF9, 0xCF9), (0x92, 0x92), (0x70, 0x71), (0xCF8, 0xCFF), (0x64, 0x64)]);
    got.clear();
    let f = Fadt { pm1b_evt: 0x680, pm2_cnt: (0x650, 1), pm_tmr_port: 0x608, gpe: [(0x620, 16), (0x630, 8)], ..with_button() };
    power::for_each_io_port(Some(&f), |a, b| got.push((a, b)));
    for block in [(STS, EN + 1), (0x680, 0x683), (0x650, 0x650), (0x608, 0x60B), (0x630, 0x637)] {
        assert!(got.contains(&block), "{block:x?} in {got:x?}");
    }
    assert!(!got.iter().any(|&(a, _)| a == 0x620), "block 0 is offered by name or reserved at the offer");
    got.clear();
    let m = Fadt { iapc_boot_arch: 0, ..microvm() };
    power::for_each_io_port(Some(&m), |a, b| got.push((a, b)));
    assert!(got.contains(&(0xCF9, 0xCF9)) && !got.iter().any(|&(a, _)| a == 0x64 || a == 0x604), "{got:?}");
}

/// PM1 as the hardware has it: a status bit goes when 1 is written to it.
#[derive(Default)]
struct Pm1 {
    regs: HashMap<u16, u16>,
    /// The SMI port that raises SCI_EN, 0 for a firmware that never does.
    smi: u16,
}

const STS: u16 = 0x600;
const EN: u16 = 0x602;
const CNT: u16 = 0x604;
const PWRBTN: u16 = 1 << 8;

impl PowerIo for Pm1 {
    fn inb(&mut self, port: u16) -> u8 { self.regs.get(&port).copied().unwrap_or(0) as u8 }
    fn outb(&mut self, port: u16, v: u8) {
        if port == self.smi && self.smi != 0 {
            *self.regs.entry(CNT).or_default() |= 1;
        }
        self.regs.insert(port, v.into());
    }
    fn inw(&mut self, port: u16) -> u16 { self.regs.get(&port).copied().unwrap_or(0) }
    fn outw(&mut self, port: u16, v: u16) {
        let r = self.regs.entry(port).or_default();
        *r = if port == STS { *r & !v } else { v };
    }
    fn outl(&mut self, _: u16, _: u32) {}
    fn write8(&mut self, _: u64, _: u8) {}
    fn delay_us(&mut self, _: u64) {}
}

fn with_button() -> Fadt {
    Fadt { sci_int: 9, pm1a_evt: STS.into(), pm1_evt_len: 4, gpe: [(0x620, 16), (0, 0)], ..q35() }
}

#[test]
fn power_key_arms_alone() {
    let f = with_button();
    let key = power::power_key(&f).unwrap();
    assert_eq!(key.ports().collect::<Vec<_>>(), [(STS, EN + 1)]);
    let mut m = Pm1 { smi: 0xB2, ..Pm1::default() };
    m.regs.extend([(STS, 0x8131), (EN, 0x0421), (0x628, 0xFF)]);
    assert!(power::arm_power_key(&f, &key, &mut m));
    assert_eq!((m.regs[&STS], m.regs[&EN]), (0, PWRBTN), "no status left, one source");
    assert!((0x628..0x630).all(|p| m.regs[&p] == 0), "every GPE is off");
    m.regs.insert(STS, PWRBTN);
    assert!(power::take_power_key(&key, &mut m));
    assert_eq!(m.regs[&STS], 0, "the line falls");
    assert!(!power::take_power_key(&key, &mut m), "one press is one press");
}

/// The line falls although nobody served the event, and what fired can still be read.
#[test]
fn fired_event_is_turned_off() {
    let gpe = power::Gpe::of(&with_button()).unwrap();
    assert_eq!((gpe.first, gpe.half), (0x620, 8));
    let mut m = Pm1::default();
    m.regs.extend([(0x620, 0x80), (0x628, 0x01), (0x621, 0x06), (0x629, 0x0C), (0x62A, 0xFF)]);
    assert!(gpe.take(&mut m));
    assert_eq!((m.regs[&0x621], m.regs[&0x629]), (0x06, 0), "off, its status kept");
    assert_eq!((m.regs[&0x628], m.regs[&0x62A]), (0x01, 0xFF), "a register with nothing pending is left alone");
    assert!(!gpe.take(&mut m), "the line is another's");
}

#[test]
fn event_block_is_whole_pairs() {
    let of = |blk, len| power::Gpe::of(&Fadt { gpe: [(blk, len), (0, 0)], ..with_button() });
    assert!(of(0, 16).is_none() && of(0x620, 0).is_none() && of(0x620, 3).is_none() && of(0xFFF8, 16).is_none());
    assert_eq!(of(0xFFF0, 16).map(|g| (g.half, g.last())), Some((8, 0xFFFF)));
    assert!(power::Gpe::of(&Fadt { flags: FADT_HW_REDUCED, ..with_button() }).is_none());
}

/// A table that puts its events over another register is believed about neither: nobody is given the block, and the kernel does not write zeros to the SMI port.
#[test]
fn events_over_another_register() {
    let at = |blk, len| Fadt { pm2_cnt: (0x650, 1), pm_tmr_port: 0x608, gpe: [(blk, len), (0, 0)], ..with_button() };
    for (blk, len) in [(0xB0, 4), (0xCF8, 8), (0xCF6, 4), (0x92, 2), (0x70, 2), (0x5FE, 4), (0x604, 2), (0x60A, 4), (0x650, 2)] {
        let f = at(blk, len);
        assert!(power::Gpe::of(&f).is_none(), "{blk:#x}+{len}");
        let mut m = Pm1 { smi: 0xB2, ..Pm1::default() };
        assert!(!power::arm_power_key(&f, &power::power_key(&f).unwrap(), &mut m), "{blk:#x}+{len}");
        assert!(m.regs.is_empty(), "nothing was written");
    }
    for (blk, len) in [(0x40, 4), (0x20, 2), (0xA0, 4), (0xFE, 4), (0x3F8, 8), (0x3F6, 4), (0x3FE, 4)] {
        for gpe in [[(blk, len), (0, 0)], [(0x620, 16), (blk, len)]] {
            let f = Fadt { gpe, ..with_button() };
            let mut m = Pm1 { smi: 0xB2, ..Pm1::default() };
            assert!(!power::arm_power_key(&f, &power::power_key(&f).unwrap(), &mut m), "{blk:#x}+{len}");
            assert!(m.regs.is_empty(), "the timer, the interrupt controllers and the console are not written");
        }
    }
    assert!(power::Gpe::of(&at(0x400, 4)).is_some() && power::Gpe::of(&at(0x100, 4)).is_some());
    let both = |b1| power::Gpe::of(&Fadt { gpe: [(0x620, 16), b1], ..with_button() });
    assert!(both((0x62F, 2)).is_none() && both((0x630, 2)).is_some(), "the two blocks are apart");
}

#[test]
fn unwanted_button_is_silent() {
    let f = with_button();
    let mut key = power::fixed_events(&f).unwrap();
    key.button = false;
    let mut m = Pm1 { smi: 0xB2, ..Pm1::default() };
    assert!(power::arm_power_key(&f, &key, &mut m));
    assert_eq!(m.regs[&EN], 0);
    m.regs.insert(STS, PWRBTN);
    assert!(!power::take_power_key(&key, &mut m));
    assert_eq!(m.regs[&STS], 0, "a stray status is cleared all the same");
    let control_method = Fadt { flags: acpi::FADT_PWR_BUTTON, ..f };
    assert!(power::fixed_events(&control_method).is_some_and(|k| !k.button), "the registers are there, the button is not");
}

#[test]
fn legacy_firmware_keeps_the_key() {
    let f = with_button();
    let mut m = Pm1::default();
    m.regs.extend([(STS, 1), (EN, 0x0421)]);
    assert!(!power::arm_power_key(&f, &power::power_key(&f).unwrap(), &mut m));
    assert_eq!((m.regs[&STS], m.regs[&EN]), (1, 0x0421));
}

#[test]
fn power_key_needs_fixed_hardware() {
    let none = |f: Fadt| power::power_key(&f).is_none();
    assert!(none(Fadt { flags: FADT_HW_REDUCED, ..with_button() }));
    assert!(none(Fadt { flags: acpi::FADT_PWR_BUTTON, ..with_button() }), "a control-method button");
    assert!(none(Fadt { sci_int: 0, ..with_button() }));
    assert!(none(Fadt { pm1a_evt: 0, ..with_button() }));
    assert!(none(Fadt { pm1_evt_len: 2, ..with_button() }));
    assert!(none(Fadt { pm1a_evt: 0xFFFE, ..with_button() }), "past the port space");
    assert!(none(Fadt { pm1a_evt: u32::MAX, ..with_button() }));
    assert!(none(Fadt { pm1a_evt: 0x40, ..with_button() }), "over the interval timer");
    assert!(none(Fadt { pm1a_evt: 0x3FC, ..with_button() }), "over the console");
}

#[test]
fn fadt_names_the_event_blocks() {
    let mut t = sdt(b"FACP", &vec![0; 244 - 36]);
    t[46..48].copy_from_slice(&9u16.to_le_bytes());
    t[56..60].copy_from_slice(&0x600u32.to_le_bytes());
    t[80..84].copy_from_slice(&0x620u32.to_le_bytes());
    (t[88], t[92]) = (4, 16);
    let f = acpi::parse_fadt(&t).unwrap();
    assert_eq!((f.sci_int, f.pm1a_evt, f.pm1b_evt, f.pm1_evt_len, f.gpe), (9, 0x600, 0, 4, [(0x620, 16), (0, 0)]));
    t[148] = Gas::IO;
    t[152..160].copy_from_slice(&0x1800u64.to_le_bytes());
    assert_eq!(acpi::parse_fadt(&t).unwrap().pm1a_evt, 0x1800, "the X_ form wins");
}

#[test]
fn sci_line_follows_its_override() {
    assert_eq!(acpi::sci_line(None, 9), (9, true, true));
    let mut m = Box::new(acpi::Madt::EMPTY);
    m.isos[0] = acpi::Iso { bus: 0, source: 9, gsi: 20, flags: 0b1101 };
    m.n_isos = 1;
    assert_eq!(acpi::sci_line(Some(&m), 9), (20, true, false), "QEMU q35: level, active high");
    m.isos[0].flags = 0;
    assert_eq!(acpi::sci_line(Some(&m), 9), (20, true, true), "an override that says nothing");
}
