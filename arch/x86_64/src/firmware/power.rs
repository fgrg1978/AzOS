// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! S5 writes `SLP_TYP`, then `SLP_EN`. Reset tries RESET_REG, port `0xCF9`, then the 8042. The caller triple-faults if the CPU is still running.

use super::acpi::{Fadt, Gas, FADT_HW_REDUCED, FADT_RESET_REG_SUP};

pub trait PowerIo {
    fn inb(&mut self, port: u16) -> u8;
    fn outb(&mut self, port: u16, v: u8);
    fn inw(&mut self, port: u16) -> u16;
    fn outw(&mut self, port: u16, v: u16);
    fn outl(&mut self, port: u16, v: u32);
    fn write8(&mut self, pa: u64, v: u8);
    fn delay_us(&mut self, us: u64);
}

/// PM1 control: SCI_EN is bit 0, SLP_TYP is bits 12:10, SLP_EN is bit 13.
const PM1_SCI_EN: u16 = 1 << 0;
const PM1_SLP_TYP_SHIFT: u16 = 10;
const PM1_SLP_TYP: u16 = 7 << PM1_SLP_TYP_SHIFT;
const PM1_SLP_EN: u16 = 1 << 13;
/// Sleep-control register: SLP_TYP is bits 4:2, SLP_EN is bit 5.
const SLEEP_CTL_SLP_TYP_SHIFT: u8 = 2;
const SLEEP_CTL_SLP_EN: u8 = 1 << 5;
const SCI_EN_WAIT_MS: u64 = 3000;
const STEP_WAIT_US: u64 = 50_000;

/// Reset control on a PC chipset (Intel PCH, AMD FCH).
/// Bit 1 is SYS_RST, bit 2 RST_CPU, bit 3 FULL_RST.
const CF9: u16 = 0xCF9;
const CF9_SYS_RST: u8 = 1 << 1;
const CF9_RESET: u8 = 0x0E;
/// 8042 status and command port. Bit 1 means the input buffer is full.
/// `0xFE` pulses the reset line.
const KBC_PORT: u16 = 0x64;
const KBC_IBF: u8 = 1 << 1;
const KBC_PULSE_RESET: u8 = 0xFE;
const KBC_WAIT_POLLS: u32 = 10_000;
/// PCI configuration mechanism #1, for a RESET_REG that lives in config space.
const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NoFadt,
    /// No `\_S5` readable without an AML interpreter. `SLP_TYP` is not guessed.
    NoS5,
    NoRegister,
    Space(u8),
    StillOn,
}

fn write_gas8(io: &mut impl PowerIo, g: Gas, v: u8) -> bool {
    match g.space {
        _ if g.addr == 0 => false,
        Gas::MEMORY => {
            io.write8(g.addr, v);
            true
        }
        Gas::IO if g.addr <= 0xFFFF => {
            io.outb(g.addr as u16, v);
            true
        }
        // Bus 0 only (ACPI §5.2.3.2). Device is bits 47:32, function 31:16, register 15:0.
        Gas::PCI_CONFIG => {
            let (dev, func, reg) = ((g.addr >> 32) & 0x1F, (g.addr >> 16) & 0x7, g.addr & 0xFF);
            io.outl(PCI_CONFIG_ADDRESS, 1 << 31 | (dev as u32) << 11 | (func as u32) << 8 | (reg as u32 & 0xFC));
            io.outb(PCI_CONFIG_DATA + (reg as u16 & 3), v);
            true
        }
        _ => false,
    }
}

pub fn power_off(fadt: Option<&Fadt>, io: &mut impl PowerIo) -> Refused {
    let Some(f) = fadt else { return Refused::NoFadt };
    let Some((typ_a, typ_b)) = f.s5 else { return Refused::NoS5 };
    if f.flags & FADT_HW_REDUCED != 0 {
        if f.sleep_ctl.addr == 0 {
            return Refused::NoRegister;
        }
        if !write_gas8(io, f.sleep_ctl, typ_a << SLEEP_CTL_SLP_TYP_SHIFT | SLEEP_CTL_SLP_EN) {
            return Refused::Space(f.sleep_ctl.space);
        }
    } else {
        if f.pm1a_cnt == 0 || f.pm1a_cnt > 0xFFFF {
            return Refused::NoRegister;
        }
        let a = f.pm1a_cnt as u16;
        let b = (f.pm1b_cnt != 0 && f.pm1b_cnt <= 0xFFFF).then_some(f.pm1b_cnt as u16);
        if io.inw(a) & PM1_SCI_EN == 0 && f.smi_cmd != 0 && f.smi_cmd <= 0xFFFF && f.acpi_enable != 0 {
            io.outb(f.smi_cmd as u16, f.acpi_enable);
            for _ in 0..SCI_EN_WAIT_MS {
                if io.inw(a) & PM1_SCI_EN != 0 {
                    break;
                }
                io.delay_us(1000);
            }
        }
        // Same order as Linux `acpi_hw_legacy_sleep`: SLP_TYP, then SLP_EN,
        // PM1a before PM1b. Every other bit stays as the machine left it.
        let typed = |cur: u16, typ: u8| cur & !(PM1_SLP_TYP | PM1_SLP_EN) | (typ as u16 & 7) << PM1_SLP_TYP_SHIFT;
        let va = typed(io.inw(a), typ_a);
        let vb = b.map(|b| (b, typed(io.inw(b), typ_b)));
        io.outw(a, va);
        if let Some((b, v)) = vb {
            io.outw(b, v);
        }
        io.outw(a, va | PM1_SLP_EN);
        if let Some((b, v)) = vb {
            io.outw(b, v | PM1_SLP_EN);
        }
    }
    io.delay_us(STEP_WAIT_US);
    Refused::StillOn
}

pub fn reset(fadt: Option<&Fadt>, io: &mut impl PowerIo) {
    if let Some(f) = fadt.filter(|f| f.flags & FADT_RESET_REG_SUP != 0) {
        if write_gas8(io, f.reset, f.reset_value) {
            io.delay_us(STEP_WAIT_US);
        }
    }
    // Same order as Linux `reboot=pci`: SYS_RST alone, then the full reset.
    let cf9 = io.inb(CF9) & !CF9_RESET;
    io.outb(CF9, cf9 | CF9_SYS_RST);
    io.delay_us(50);
    io.outb(CF9, cf9 | CF9_RESET);
    io.delay_us(STEP_WAIT_US);
    // ACPI 1.0, or no FADT at all, means a PC AT. The 8042 is present.
    if fadt.map_or(true, Fadt::has_8042) {
        for _ in 0..KBC_WAIT_POLLS {
            if io.inb(KBC_PORT) & KBC_IBF == 0 {
                break;
            }
            io.delay_us(10);
        }
        io.outb(KBC_PORT, KBC_PULSE_RESET);
        io.delay_us(STEP_WAIT_US);
    }
}

/// Boot reserves these ports. A ring-3 grant must not be able to reset the machine or power it off.
pub fn for_each_io_port(fadt: Option<&Fadt>, mut f: impl FnMut(u16, u16)) {
    let port = |p: u32| (p != 0 && p <= 0xFFFF).then_some(p as u16);
    if let Some(fadt) = fadt {
        if fadt.flags & FADT_HW_REDUCED == 0 {
            for p in [fadt.pm1a_cnt, fadt.pm1b_cnt].into_iter().filter_map(port) {
                f(p, p.saturating_add(1));
            }
            if let Some(p) = port(fadt.smi_cmd) {
                f(p, p);
            }
        }
        if fadt.flags & FADT_RESET_REG_SUP != 0 && fadt.reset.space == Gas::IO {
            if fadt.reset.addr != 0 && fadt.reset.addr <= 0xFFFF {
                f(fadt.reset.addr as u16, fadt.reset.addr as u16);
            }
        }
    }
    f(CF9, CF9);
    if fadt.map_or(true, Fadt::has_8042) {
        f(KBC_PORT, KBC_PORT);
    }
}

/// Mapped with the other device windows, so the write still works after the identity map is gone.
pub fn for_each_mmio_register(fadt: Option<&Fadt>, mut f: impl FnMut(u64)) {
    let Some(fadt) = fadt else { return };
    for g in [fadt.reset, fadt.sleep_ctl] {
        if g.space == Gas::MEMORY && g.addr != 0 {
            f(g.addr);
        }
    }
}
