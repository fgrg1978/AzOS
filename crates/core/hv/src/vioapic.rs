// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtual IOAPIC (Intel 82093AA, version 0x20 with the EOI register):
//! redirection entries, edge and level lines, and the EOI that clears a level
//! entry's remote IRR.
//!
//! Pure model. [`Vioapic::set_irq`] is the pin, [`Vioapic::mmio_read`] /
//! [`Vioapic::mmio_write`] the window, [`deliver_effect`] a vLAPIC
//! [`Effect::Eoi`]. What it sends is a [`Msgs`] batch of [`Ipi`]s.

use crate::vlapic::{route, Delivery, Effect, Fault, Ipi, Shorthand, Vlapic};

/// Where the IOAPIC window sits on a PC.
pub const IOAPIC_DEFAULT_BASE: u64 = 0xFEC0_0000;
/// Bytes of the window: `IOREGSEL`, `IOWIN` and the EOI register.
pub const IOAPIC_WINDOW: u64 = 0x1000;
/// Interrupt inputs.
pub const PINS: usize = 24;

const REG_SEL: u64 = 0x00;
const REG_WIN: u64 = 0x10;
const REG_EOI: u64 = 0x40;

/// `IOAPICVER`: version 0x20 (the EOI register exists), the highest
/// redirection entry in bits 23:16.
const VERSION: u32 = 0x20 | (PINS as u32 - 1) << 16;

const RTE_LOGICAL: u64 = 1 << 11;
const RTE_LOW_POLARITY: u64 = 1 << 13;
const RTE_LEVEL: u64 = 1 << 15;
const RTE_MASKED: u64 = 1 << 16;
const RTE_REMOTE_IRR: u64 = 1 << 14;
/// Writable bits of the low dword. Delivery status and remote IRR are read-only.
const RTE_LOW_WRITABLE: u64 = 0xFF | 7 << 8 | RTE_LOGICAL | RTE_LOW_POLARITY | RTE_LEVEL | RTE_MASKED;

const NO_MSG: Ipi = Ipi {
    vector: 0,
    delivery: Delivery::Fixed,
    logical: false,
    level: false,
    assert: true,
    dest: 0,
    broadcast: false,
    shorthand: Shorthand::None,
};

/// The messages one IOAPIC operation produced: at most one per pin.
#[derive(Clone, Copy, Debug)]
pub struct Msgs {
    buf: [Ipi; PINS],
    n: usize,
}

impl Msgs {
    pub const fn new() -> Msgs {
        Msgs { buf: [NO_MSG; PINS], n: 0 }
    }

    fn push(&mut self, m: Ipi) {
        // One message per pin per operation: a batch cannot overflow.
        self.buf[self.n] = m;
        self.n += 1;
    }

    pub fn as_slice(&self) -> &[Ipi] {
        &self.buf[..self.n]
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

impl PartialEq for Msgs {
    fn eq(&self, o: &Msgs) -> bool {
        self.as_slice() == o.as_slice()
    }
}

impl Eq for Msgs {}

impl Default for Msgs {
    fn default() -> Msgs {
        Msgs::new()
    }
}

/// One VM's IOAPIC.
#[derive(Clone, Debug)]
pub struct Vioapic {
    base: u64,
    id: u8,
    sel: u8,
    rte: [u64; PINS],
    /// The physical level of each input, before polarity.
    line: [bool; PINS],
    /// Remote IRR of each level-triggered entry: delivered, not yet EOI'd.
    rirr: u32,
    /// Level pins [`Vioapic::pulse`] latched until the message is sent.
    latched: u32,
}

impl Vioapic {
    /// An IOAPIC at `base` with every entry masked (the reset state).
    pub fn new(id: u8, base: u64) -> Vioapic {
        Vioapic { base, id: id & 0xF, sel: 0, rte: [RTE_MASKED; PINS], line: [false; PINS], rirr: 0, latched: 0 }
    }

    pub fn mmio_base(&self) -> u64 {
        self.base
    }

    fn masked(&self, pin: usize) -> bool {
        self.rte[pin] & RTE_MASKED != 0
    }

    fn level_triggered(&self, pin: usize) -> bool {
        self.rte[pin] & RTE_LEVEL != 0
    }

    /// Whether the line is in its active state (polarity applied).
    fn asserted(&self, pin: usize) -> bool {
        self.line[pin] ^ (self.rte[pin] & RTE_LOW_POLARITY != 0) || self.latched >> pin & 1 != 0
    }

    /// Send the entry's message. A level-triggered one stays outstanding
    /// (remote IRR) until that vector's EOI.
    fn fire(&mut self, pin: usize, out: &mut Msgs) {
        let e = self.rte[pin];
        let Some(delivery) = Delivery::from_bits((e >> 8 & 7) as u32) else { return };
        let logical = e & RTE_LOGICAL != 0;
        let dest = (e >> 56) as u32;
        let level = e & RTE_LEVEL != 0;
        self.latched &= !(1 << pin);
        if level && matches!(delivery, Delivery::Fixed | Delivery::LowestPriority) {
            self.rirr |= 1 << pin;
        }
        out.push(Ipi {
            vector: e as u8,
            delivery,
            logical,
            level,
            assert: true,
            dest,
            broadcast: !logical && dest == 0xFF,
            shorthand: Shorthand::None,
        });
    }

    /// Drive input `pin` to `level`. An edge sends on the rising active edge; a
    /// level sends while active and no message is outstanding. A masked entry
    /// drops an edge and holds a level until unmasked.
    pub fn set_irq(&mut self, pin: usize, level: bool) -> Msgs {
        let mut out = Msgs::new();
        if pin >= PINS {
            return out;
        }
        let was = self.asserted(pin);
        self.line[pin] = level;
        let now = self.asserted(pin);
        if self.masked(pin) {
            return out;
        }
        if self.level_triggered(pin) {
            if now && self.rirr >> pin & 1 == 0 {
                self.fire(pin, &mut out);
            }
        } else if now && !was {
            self.fire(pin, &mut out);
        }
        out
    }

    /// Raise `pin` once, with no line to lower (`Vcpu::inject`). An edge is one
    /// edge. A level stays active until its message goes out, so two events
    /// before the EOI are one interrupt and neither is lost.
    pub fn pulse(&mut self, pin: usize) -> Msgs {
        let mut out = Msgs::new();
        if pin >= PINS {
            return out;
        }
        if self.level_triggered(pin) {
            self.latched |= 1 << pin;
            if !self.masked(pin) && self.rirr >> pin & 1 == 0 {
                self.fire(pin, &mut out);
            }
            return out;
        }
        out = self.set_irq(pin, true);
        self.set_irq(pin, false);
        out
    }

    /// A vLAPIC EOI of level-triggered `vector`: those entries are no longer
    /// outstanding, and one whose line is still active sends again.
    pub fn eoi(&mut self, vector: u8) -> Msgs {
        let mut out = Msgs::new();
        for pin in 0..PINS {
            if self.rirr >> pin & 1 != 0 && self.rte[pin] as u8 == vector {
                self.rirr &= !(1 << pin);
                if self.level_triggered(pin) && !self.masked(pin) && self.asserted(pin) {
                    self.fire(pin, &mut out);
                }
            }
        }
        out
    }

    fn reg_read(&self, idx: u8) -> u32 {
        match idx {
            0x00 => (self.id as u32) << 24,
            0x01 => VERSION,
            // Arbitration ID.
            0x02 => (self.id as u32) << 24,
            0x10..=0x3F => {
                let pin = (idx as usize - 0x10) / 2;
                if pin >= PINS {
                    return 0;
                }
                let e = self.rte[pin] | if self.rirr >> pin & 1 != 0 { RTE_REMOTE_IRR } else { 0 };
                if idx & 1 == 0 { e as u32 } else { (e >> 32) as u32 }
            }
            _ => 0,
        }
    }

    fn reg_write(&mut self, idx: u8, val: u32) -> Msgs {
        let mut out = Msgs::new();
        match idx {
            0x00 => self.id = (val >> 24) as u8 & 0xF,
            0x10..=0x3F => {
                let pin = (idx as usize - 0x10) / 2;
                if pin >= PINS {
                    return out;
                }
                if idx & 1 == 0 {
                    self.rte[pin] = self.rte[pin] & !0xFFFF_FFFF | val as u64 & RTE_LOW_WRITABLE;
                    if !self.level_triggered(pin) {
                        // Becoming edge-triggered clears an outstanding level.
                        self.rirr &= !(1 << pin);
                        self.latched &= !(1 << pin);
                    } else if !self.masked(pin) && self.asserted(pin) && self.rirr >> pin & 1 == 0 {
                        // Unmasking a level entry whose line is active.
                        self.fire(pin, &mut out);
                    }
                } else {
                    self.rte[pin] = self.rte[pin] & 0x00FF_FFFF_FFFF_FFFF | (val as u64 & 0xFF00_0000) << 32;
                }
            }
            // Version and arbitration are read-only.
            _ => {}
        }
        out
    }

    fn offset(&self, gpa: u64, size: u8) -> Result<u64, Fault> {
        if gpa < self.base || gpa >= self.base + IOAPIC_WINDOW || size != 4 {
            return Err(Fault);
        }
        Ok(gpa - self.base)
    }

    /// An `Exit::Mmio` read inside the window (32-bit accesses only).
    pub fn mmio_read(&self, gpa: u64, size: u8) -> Result<u32, Fault> {
        Ok(match self.offset(gpa, size)? {
            REG_SEL => self.sel as u32,
            REG_WIN => self.reg_read(self.sel),
            _ => 0,
        })
    }

    /// An `Exit::Mmio` write inside the window. Writing an entry can send.
    pub fn mmio_write(&mut self, gpa: u64, size: u8, val: u32) -> Result<Msgs, Fault> {
        Ok(match self.offset(gpa, size)? {
            REG_SEL => {
                self.sel = val as u8;
                Msgs::new()
            }
            REG_WIN => self.reg_write(self.sel, val),
            REG_EOI => self.eoi(val as u8),
            _ => Msgs::new(),
        })
    }
}

/// Route `msgs` to the VM's vCPUs. Mask of vCPUs that received any.
pub fn deliver_all(apics: &mut [Vlapic], msgs: &Msgs) -> u64 {
    msgs.as_slice().iter().fold(0, |hit, m| hit | route(apics, None, m))
}

/// Pulse each set bit of `lines` (bit `n` is pin `n`, as `GuestCtx::irqs`)
/// and route what that sends. Mask of vCPUs that received a message.
pub fn pulse_lines(apics: &mut [Vlapic], ioapic: &mut Vioapic, lines: u64) -> u64 {
    let mut hit = 0;
    for pin in (0..PINS).filter(|&p| lines >> p & 1 != 0) {
        let msgs = ioapic.pulse(pin);
        hit |= deliver_all(apics, &msgs);
    }
    hit
}

/// Apply vCPU `src`'s [`Effect`]: send an IPI, or broadcast a level EOI and
/// send what that releases. [`Effect::Remapped`] is the handler's (the window
/// moved) and does nothing here. Mask of vCPUs that received a message.
pub fn deliver_effect(apics: &mut [Vlapic], ioapic: &mut Vioapic, src: usize, e: Effect) -> u64 {
    match e {
        Effect::None | Effect::Remapped => 0,
        Effect::Ipi(ipi) => route(apics, Some(src), &ipi),
        Effect::Eoi(v) => {
            let msgs = ioapic.eoi(v);
            deliver_all(apics, &msgs)
        }
    }
}
