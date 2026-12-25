// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! S5 writes `SLP_TYP`, then `SLP_EN`. Reset tries RESET_REG, port `0xCF9`, then the 8042. The caller triple-faults if the CPU is still running.

use super::acpi::{Fadt, Gas, FADT_HW_REDUCED, FADT_PWR_BUTTON, FADT_RESET_REG_SUP};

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
const SYSTEM_CONTROL_A: u16 = 0x92;
const CMOS_INDEX: u16 = 0x70;
/// Address and data: the configuration space of every function, and so its BARs and bus mastering.
const PCI_CONFIG: u16 = 0xCF8;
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
/// The PC AT gives the ports below to the system board: interrupt and DMA controllers, interval timer, keyboard controller, CMOS.
const EXPANSION_PORTS: u16 = 0x100;
const COM1_LAST: u16 = crate::cpu::COM1 + 7;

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

/// The firmware hands the fixed hardware over by raising SCI_EN in PM1a control, `cnt`. Whether it is up.
fn enter_acpi_mode(f: &Fadt, cnt: u16, io: &mut impl PowerIo) -> bool {
    if io.inw(cnt) & PM1_SCI_EN != 0 {
        return true;
    }
    if f.smi_cmd == 0 || f.smi_cmd > 0xFFFF || f.acpi_enable == 0 {
        return false;
    }
    io.outb(f.smi_cmd as u16, f.acpi_enable);
    for _ in 0..SCI_EN_WAIT_MS {
        if io.inw(cnt) & PM1_SCI_EN != 0 {
            return true;
        }
        io.delay_us(1000);
    }
    false
}

/// PWRBTN_STS and PWRBTN_EN.
const PM1_PWRBTN: u16 = 1 << 8;

/// The PM1 event blocks: `[a, b]`, b 0 for none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerKey {
    status: [u16; 2],
    enable: [u16; 2],
    /// Whether the power button is here and wanted. Without it every fixed event stays off.
    pub button: bool,
}

impl PowerKey {
    fn blocks(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.status.iter().copied().zip(self.enable).filter(|&(s, _)| s != 0)
    }

    /// Port ranges, first and last, that are the kernel's.
    pub fn ports(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.blocks().map(|(s, e)| (s, e + 1))
    }
}

/// `None`: no fixed button (hardware-reduced ACPI, or a control-method button), which only AML describes, or no usable block.
pub fn power_key(f: &Fadt) -> Option<PowerKey> {
    fixed_events(f).filter(|k| k.button)
}

/// `None`: no fixed event hardware, so no system control interrupt the kernel can quieten.
pub fn fixed_events(f: &Fadt) -> Option<PowerKey> {
    let half = u16::from(f.pm1_evt_len / 2);
    if f.flags & FADT_HW_REDUCED != 0 || f.sci_int == 0 || half < 2 {
        return None;
    }
    let block = |p: u32| {
        let last = p.checked_add(2 * u32::from(half) - 1).filter(|&l| p != 0 && l <= 0xFFFF && !legacy_port(p as u16, l as u16));
        last.map_or(0, |_| p as u16)
    };
    let status = [block(f.pm1a_evt), block(f.pm1b_evt)];
    if status[0] == 0 || f.pm1a_cnt == 0 || f.pm1a_cnt > 0xFFFF {
        return None;
    }
    let enable = status.map(|s| if s == 0 { 0 } else { s + half });
    Some(PowerKey { status, enable, button: f.flags & FADT_PWR_BUTTON == 0 })
}

/// The general-purpose event block 0: `half` status registers of 8 events from `first`, then as many enable registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gpe {
    pub first: u16,
    pub half: u16,
}

impl Gpe {
    /// Block 0. `None`: no block, or one the kernel must not touch and nobody may be given ([`Gpe::block`]).
    pub fn of(f: &Fadt) -> Option<Gpe> {
        Gpe::block(f, 0)
    }

    /// Whole pairs of ports, none of them another register: a FADT that puts its events over the SMI port, the PCI ports or the interval timer would have
    /// the kernel write them.
    fn block(f: &Fadt, n: usize) -> Option<Gpe> {
        let (blk, len) = f.gpe[n];
        let whole = blk != 0 && len >= 2 && len % 2 == 0 && u64::from(blk) + u64::from(len) <= 0x1_0000;
        if !whole || f.flags & FADT_HW_REDUCED != 0 {
            return None;
        }
        let (first, last) = (blk as u16, (blk + u32::from(len) - 1) as u16);
        let mut clear = !legacy_port(first, last);
        let mut other = |a: u16, b: u16| clear &= b < first || last < a;
        for_each_fixed_port(Some(f), &mut other);
        if let Some((a, b)) = span(f.gpe[1 - n]) {
            other(a, b);
        }
        clear.then_some(Gpe { first, half: u16::from(len / 2) })
    }

    pub fn last(&self) -> u16 {
        self.first + (2 * self.half - 1)
    }

    /// In the SCI: turn off every register of 8 events with one pending, so the line falls and no other interrupt on it waits for the service. The status
    /// stays: it is how the service knows which event it was. Whether one was pending.
    pub fn take(&self, io: &mut impl PowerIo) -> bool {
        let mut pending = false;
        for i in 0..self.half {
            let enable = self.first + self.half + i;
            if io.inb(self.first + i) & io.inb(enable) != 0 {
                io.outb(enable, 0);
                pending = true;
            }
        }
        pending
    }
}

/// Leave the button as the only source of the SCI, or none: every other fixed event and GPE is disabled, and no status is left from before, or the line would never fall.
/// `false`: the firmware keeps the hardware, or its table is wrong about the events, and nothing was changed.
pub fn arm_power_key(f: &Fadt, key: &PowerKey, io: &mut impl PowerIo) -> bool {
    let events = [0, 1].map(|n| (span(f.gpe[n]).is_some(), Gpe::block(f, n)));
    // Events that cannot be turned off would hold the line up.
    if events.iter().any(|(named, block)| *named && block.is_none()) || !enter_acpi_mode(f, f.pm1a_cnt as u16, io) {
        return false;
    }
    for g in events.iter().filter_map(|(_, block)| *block) {
        for i in 0..g.half {
            io.outb(g.first + g.half + i, 0);
        }
    }
    for (_, enable) in key.blocks() {
        io.outw(enable, 0);
    }
    for (status, enable) in key.blocks() {
        // A status bit is cleared by writing 1 to it.
        let left = io.inw(status);
        io.outw(status, left);
        io.outw(enable, if key.button { PM1_PWRBTN } else { 0 });
    }
    true
}

/// In the SCI: clear what is pending, or a level line fires again at once. Whether the button was pressed.
pub fn take_power_key(key: &PowerKey, io: &mut impl PowerIo) -> bool {
    let mut pressed = false;
    for (status, _) in key.blocks() {
        let pending = io.inw(status);
        io.outw(status, pending);
        pressed |= key.button && pending & PM1_PWRBTN != 0;
    }
    pressed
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
        enter_acpi_mode(f, a, io);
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
    for_each_fixed_port(fadt, &mut f);
    // Nobody serves the events of block 1.
    if let Some((first, last)) = fadt.filter(|t| t.flags & FADT_HW_REDUCED == 0).and_then(|t| span(t.gpe[1])) {
        f(first, last);
    }
}

/// Whether `first..=last` reaches a device every PC has at a fixed port. ACPI registers there are taken for a wrong table.
fn legacy_port(first: u16, last: u16) -> bool {
    first < EXPANSION_PORTS || (first <= COM1_LAST && crate::cpu::COM1 <= last)
}

/// The ports of a register block, `(first, last)`. `None` for none; one that runs past the port space ends with it.
pub fn span((blk, len): (u32, u8)) -> Option<(u16, u16)> {
    let first = u16::try_from(blk).ok().filter(|&p| p != 0 && len != 0)?;
    Some((first, first.saturating_add(u16::from(len) - 1)))
}

/// Every port of [`for_each_io_port`] but the general-purpose events.
fn for_each_fixed_port(fadt: Option<&Fadt>, mut f: impl FnMut(u16, u16)) {
    let port = |p: u32| (p != 0 && p <= 0xFFFF).then_some(p as u16);
    if let Some(fadt) = fadt {
        if fadt.flags & FADT_HW_REDUCED == 0 {
            for p in [fadt.pm1a_cnt, fadt.pm1b_cnt].into_iter().filter_map(port) {
                f(p, p.saturating_add(1));
            }
            if let Some(p) = port(fadt.smi_cmd) {
                f(p, p);
            }
            let timer = (u32::from(fadt.pm_tmr_port), 4);
            for block in [(fadt.pm1a_evt, fadt.pm1_evt_len), (fadt.pm1b_evt, fadt.pm1_evt_len), fadt.pm2_cnt, timer] {
                if let Some((first, last)) = span(block) {
                    f(first, last);
                }
            }
        }
        if fadt.flags & FADT_RESET_REG_SUP != 0 && fadt.reset.space == Gas::IO {
            if fadt.reset.addr != 0 && fadt.reset.addr <= 0xFFFF {
                f(fadt.reset.addr as u16, fadt.reset.addr as u16);
            }
        }
    }
    f(CF9, CF9);
    // Whatever drives them, and whether or not anything does: 0x92 resets the CPU, and bit 7 of 0x70 masks NMI.
    f(SYSTEM_CONTROL_A, SYSTEM_CONTROL_A);
    f(CMOS_INDEX, CMOS_INDEX + 1);
    f(PCI_CONFIG, PCI_CONFIG + 7);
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
