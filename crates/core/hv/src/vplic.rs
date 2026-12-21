// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtual PLIC (`sifive,plic-1.0.0`). Context `n` is vCPU `n`, S-level only. The DTB lists `<&cpuN_intc 9>` and no M-level entry.
//! Level-triggered, per the PLIC spec. Where the spec is silent, follow QEMU `sifive_plic`. Priority 0 never interrupts. Claim closes the gateway until complete.

use crate::vlapic::Fault;

/// Where the PLIC window sits on the `virt` machine.
pub const PLIC_DEFAULT_BASE: u64 = 0x0C00_0000;
pub const PLIC_WINDOW: u64 = 0x40_0000;
/// Interrupt sources, `1..=SOURCES` (id 0 means "none").
pub const SOURCES: usize = 63;
/// Highest priority (3 bits).
pub const PRIO_MAX: u8 = 7;
pub const CONTEXTS: usize = crate::vm::MAX_VCPUS;
/// `hvip` bit a context's external line drives: `VSEIP`.
pub const EXTERNAL_LINE: u32 = 10;

const PENDING: u64 = 0x00_1000;
const ENABLE: u64 = 0x00_2000;
const ENABLE_STRIDE: u64 = 0x80;
const CONTEXT: u64 = 0x20_0000;
const CONTEXT_STRIDE: u64 = 0x1000;
const CLAIM: u64 = 4;
/// Bit 0 of the 64-bit source bitmaps is source 0, which does not exist.
const VALID: u64 = !1;

/// External lines that changed, as masks of contexts (vCPUs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// Went low to high: pend `VSEIP` on these vCPUs and kick them.
    pub raised: u64,
    /// Went high to low: un-pend it.
    pub lowered: u64,
}

impl Change {
    pub const NONE: Change = Change { raised: 0, lowered: 0 };

    pub fn is_none(&self) -> bool {
        self.raised | self.lowered == 0
    }
}

#[derive(Clone, Debug)]
pub struct Vplic {
    base: u64,
    nctx: usize,
    prio: [u8; SOURCES + 1],
    /// The level each device drives, by source.
    line: u64,
    pending: u64,
    /// Claimed and not completed: the gateway is closed.
    claimed: u64,
    enable: [u64; CONTEXTS],
    threshold: [u8; CONTEXTS],
    /// Edge sources from [`Vplic::pulse`]. A claim consumes the edge. So does a completion that pends it again.
    pulse: u64,
    /// The external line of each context, as last reported.
    eip: u64,
}

impl Vplic {
    pub fn new(base: u64, contexts: usize) -> Vplic {
        Vplic {
            base,
            nctx: contexts.min(CONTEXTS),
            prio: [0; SOURCES + 1],
            line: 0,
            pending: 0,
            claimed: 0,
            enable: [0; CONTEXTS],
            threshold: [0; CONTEXTS],
            pulse: 0,
            eip: 0,
        }
    }

    pub fn mmio_base(&self) -> u64 {
        self.base
    }

    pub fn line(&self, ctx: usize) -> bool {
        ctx < CONTEXTS && self.eip >> ctx & 1 != 0
    }

    /// Every context's external line, one bit each.
    pub fn lines(&self) -> u64 {
        self.eip
    }

    /// Pending, enabled, above the threshold. Highest priority, lowest id on a tie.
    fn best(&self, ctx: usize) -> Option<usize> {
        let mut ready = self.pending & self.enable[ctx] & VALID;
        let mut best: Option<(u8, usize)> = None;
        while ready != 0 {
            let s = ready.trailing_zeros() as usize;
            ready &= ready - 1;
            let p = self.prio[s];
            if p > self.threshold[ctx] && best.map_or(true, |(bp, _)| p > bp) {
                best = Some((p, s));
            }
        }
        best.map(|(_, s)| s)
    }

    fn settle(&mut self) -> Change {
        let mut now = 0u64;
        for ctx in 0..self.nctx {
            if self.best(ctx).is_some() {
                now |= 1 << ctx;
            }
        }
        let was = core::mem::replace(&mut self.eip, now);
        Change { raised: now & !was, lowered: was & !now }
    }

    /// Asserted pends `src` while the gateway is open. Dropped clears it. Ids outside `1..=63` are ignored.
    pub fn set_irq(&mut self, src: usize, level: bool) -> Change {
        if !(1..=SOURCES).contains(&src) {
            return Change::NONE;
        }
        let bit = 1u64 << src;
        if level {
            self.line |= bit;
            if self.claimed & bit == 0 {
                self.pending |= bit;
            }
        } else {
            self.line &= !bit;
            self.pulse &= !bit;
            self.pending &= !bit;
        }
        self.settle()
    }

    /// An edge on `src`. The caller never reports the fall. An edge while claimed waits, then pends at completion. The gateway holds only one.
    pub fn pulse(&mut self, src: usize) -> Change {
        if !(1..=SOURCES).contains(&src) {
            return Change::NONE;
        }
        self.pulse |= 1 << src;
        self.set_irq(src, true)
    }

    fn claim(&mut self, ctx: usize) -> (u32, Change) {
        let Some(s) = self.best(ctx) else { return (0, Change::NONE) };
        let bit = 1u64 << s;
        self.pending &= !bit;
        self.claimed |= bit;
        // Claiming consumes the edge that made it pending.
        if self.pulse & bit != 0 {
            self.pulse &= !bit;
            self.line &= !bit;
        }
        (s as u32, self.settle())
    }

    fn complete(&mut self, ctx: usize, id: u32) -> Change {
        let id = id as usize;
        if !(1..=SOURCES).contains(&id) {
            return Change::NONE;
        }
        let bit = 1u64 << id;
        if self.enable[ctx] & bit == 0 || self.claimed & bit == 0 {
            return Change::NONE;
        }
        self.claimed &= !bit;
        if self.line & bit != 0 {
            self.pending |= bit;
            // Pending the source spends an edge that waited out the claim.
            if self.pulse & bit != 0 {
                self.pulse &= !bit;
                self.line &= !bit;
            }
        }
        self.settle()
    }

    fn offset(&self, gpa: u64, size: u8) -> Result<u64, Fault> {
        if gpa < self.base || gpa >= self.base + PLIC_WINDOW || size != 4 || gpa & 3 != 0 {
            return Err(Fault);
        }
        Ok(gpa - self.base)
    }

    /// Context for `off`, and the register inside that context's page.
    fn context_reg(&self, off: u64) -> Option<(usize, u64)> {
        let rel = off.checked_sub(CONTEXT)?;
        let ctx = (rel / CONTEXT_STRIDE) as usize;
        (ctx < self.nctx).then_some((ctx, rel % CONTEXT_STRIDE))
    }

    /// Context for `off`, and which half of the enable bitmap.
    fn enable_reg(&self, off: u64) -> Option<(usize, u32)> {
        let rel = off.checked_sub(ENABLE)?;
        let ctx = (rel / ENABLE_STRIDE) as usize;
        let word = (rel % ENABLE_STRIDE / 4) as u32;
        (ctx < self.nctx && word < 2).then_some((ctx, word))
    }

    /// Load value (0 for a store) and which lines moved, when `a` is in this window. `None` is some other window.
    /// An access that is not one aligned 32-bit word reads 0, and the store is dropped.
    pub fn serve(&mut self, a: &azos_arch_api::MmioAccess, value: u64) -> Option<(u64, Change)> {
        if a.gpa < self.base || a.gpa - self.base >= PLIC_WINDOW {
            return None;
        }
        Some(if a.write {
            (0, self.mmio_write(a.gpa, a.size, value as u32).unwrap_or(Change::NONE))
        } else {
            self.mmio_read(a.gpa, a.size).map_or((0, Change::NONE), |(v, c)| (v as u64, c))
        })
    }

    /// A 32-bit read in the window. Reading claim claims, and the [`Change`] comes back with the value.
    pub fn mmio_read(&mut self, gpa: u64, size: u8) -> Result<(u32, Change), Fault> {
        let off = self.offset(gpa, size)?;
        let none = |v: u32| Ok((v, Change::NONE));
        match off {
            o if o < PENDING => none(self.prio.get((o / 4) as usize).map_or(0, |&p| p as u32)),
            o if o < PENDING + 8 => none((self.pending >> ((o - PENDING) / 4 * 32)) as u32),
            o if o < CONTEXT => match self.enable_reg(o) {
                Some((c, w)) => none((self.enable[c] >> (w * 32)) as u32),
                None => none(0),
            },
            o => match self.context_reg(o) {
                Some((c, 0)) => none(self.threshold[c] as u32),
                Some((c, CLAIM)) => Ok(self.claim(c)),
                _ => none(0),
            },
        }
    }

    /// A write in the window. Priority, enable, and threshold can move a line. Writing claim completes.
    pub fn mmio_write(&mut self, gpa: u64, size: u8, val: u32) -> Result<Change, Fault> {
        let off = self.offset(gpa, size)?;
        Ok(match off {
            o if o < PENDING => {
                let s = (o / 4) as usize;
                // Source 0 does not exist: its priority reads and stays 0.
                if (1..=SOURCES).contains(&s) {
                    self.prio[s] = val as u8 & PRIO_MAX;
                    self.settle()
                } else {
                    Change::NONE
                }
            }
            // The pending bits are read-only.
            o if o < ENABLE => Change::NONE,
            o if o < CONTEXT => match self.enable_reg(o) {
                Some((c, w)) => {
                    let keep = !(0xFFFF_FFFFu64 << (w * 32));
                    self.enable[c] = (self.enable[c] & keep | (val as u64) << (w * 32)) & VALID;
                    self.settle()
                }
                None => Change::NONE,
            },
            o => match self.context_reg(o) {
                Some((c, 0)) => {
                    self.threshold[c] = val as u8 & PRIO_MAX;
                    self.settle()
                }
                Some((c, CLAIM)) => self.complete(c, val),
                _ => Change::NONE,
            },
        })
    }
}
