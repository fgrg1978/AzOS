// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Claim, mask, and complete a ring-3 line before queueing delivery or waking the driver.
//! A line goes to one ready hart. A later bind moves it. Task migration does not.
//! An APLIC MSI already pending on the old hart may still be delivered there.
//! Ring 3 cannot bind a line the kernel owns.

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use azos_percpu::{AtomicCpuMask, CpuMask, CpuSet};

use crate::IrqChip as _;

/// Written once at boot. Kernel lines and the ring-3 fallback both route here.
/// UART and virtio MSI handlers run on the boot hart.
static EXT_HART: AtomicU32 = AtomicU32::new(0);

/// The harts that may receive a routed line, by logical CPU.
static EXT_READY: AtomicCpuMask = AtomicCpuMask::new();

/// No hart, for the route and first-delivery tables.
const NO_HART: u16 = u16::MAX;
const _: () = assert!(azos_percpu::NR_CPUS < NO_HART as usize, "a hart index must fit the route tables");

/// Lines the tables hold (Kconfig `IRQ_LINES_MAX`). What the controller has, found at boot, bounds ring 3 below this ([`limit`]).
const LINES: usize = azos_limits::IRQ_LINES_MAX;
const WORDS: usize = LINES.div_ceil(32);
const _: () = assert!(LINES <= 1 << crate::lines::IRQ_LINE_BITS, "a line index must fit a binding capability");

/// The tables of `L` lines held in `W` words of 32.
pub struct LineTable<const L: usize, const W: usize> {
    kernel: [AtomicU32; W],
    /// Lock-free. The handler reads ownership on every external interrupt.
    user: [AtomicU32; W],
    /// Kept across release so the next bind can clear the old enable.
    route: [AtomicU16; L],
    /// Hart that last took the line. Cleared on bind.
    taken: [AtomicU16; L],
    /// First delivery since this bind has already been reported.
    reported: [AtomicU32; W],
    /// Device-tree triggers. Only APLIC reads them. PLIC has no trigger configuration.
    dtb_described: [AtomicU32; W],
    dtb_edge: [AtomicU32; W],
}

fn set(map: &[AtomicU32], irq: u32) {
    if let Some(w) = map.get((irq / 32) as usize) {
        w.fetch_or(1 << (irq % 32), Ordering::AcqRel);
    }
}

fn clear(map: &[AtomicU32], irq: u32) {
    if let Some(w) = map.get((irq / 32) as usize) {
        w.fetch_and(!(1 << (irq % 32)), Ordering::AcqRel);
    }
}

fn test(map: &[AtomicU32], irq: u32) -> bool {
    match map.get((irq / 32) as usize) {
        Some(w) => w.load(Ordering::Acquire) & (1 << (irq % 32)) != 0,
        None => false,
    }
}

/// A hart as the route tables store it. One they cannot hold reads back as no route.
fn slot(hart: u32) -> u16 {
    if cfg!(feature = "irq-route-u8-canary") {
        return hart.min(u8::MAX as u32 - 1) as u16;
    }
    u16::try_from(hart).ok().filter(|h| *h != NO_HART).unwrap_or(NO_HART)
}

impl<const L: usize, const W: usize> LineTable<L, W> {
    const FITS: () = assert!(L <= W * 32, "L lines need L.div_ceil(32) words");

    pub const fn new() -> Self {
        let () = Self::FITS;
        LineTable {
            kernel: [const { AtomicU32::new(0) }; W],
            user: [const { AtomicU32::new(0) }; W],
            route: [const { AtomicU16::new(NO_HART) }; L],
            taken: [const { AtomicU16::new(NO_HART) }; L],
            reported: [const { AtomicU32::new(0) }; W],
            dtb_described: [const { AtomicU32::new(0) }; W],
            dtb_edge: [const { AtomicU32::new(0) }; W],
        }
    }

    pub fn note_dtb_trigger(&self, irq: u32, edge: bool) {
        set(&self.dtb_described, irq);
        if edge {
            set(&self.dtb_edge, irq);
        } else {
            clear(&self.dtb_edge, irq);
        }
    }

    pub fn dtb_trigger(&self, irq: u32) -> Option<bool> {
        if test(&self.dtb_described, irq) {
            Some(test(&self.dtb_edge, irq))
        } else {
            None
        }
    }

    pub fn mark_kernel(&self, irq: u32) {
        set(&self.kernel, irq);
    }

    pub fn unmark_kernel(&self, irq: u32) {
        clear(&self.kernel, irq);
    }

    /// Nonzero, under `limit` and the table, and not kept by the kernel.
    pub fn bindable(&self, irq: u32, limit: u32) -> bool {
        irq != 0 && irq < limit.min(L as u32) && !test(&self.kernel, irq)
    }

    #[inline]
    pub fn owned(&self, irq: u32) -> bool {
        test(&self.user, irq)
    }

    pub fn mark(&self, irq: u32, limit: u32) -> bool {
        if !self.bindable(irq, limit) {
            return false;
        }
        set(&self.user, irq);
        true
    }

    /// `false` if it was free.
    pub fn unmark(&self, irq: u32) -> bool {
        if !self.owned(irq) {
            return false;
        }
        clear(&self.user, irq);
        true
    }

    /// Hart the line is routed to, or `None` if it has never been bound.
    pub fn routed_hart(&self, irq: u32) -> Option<u32> {
        match self.route.get(irq as usize).map(|r| r.load(Ordering::Acquire)) {
            Some(h) if h != NO_HART => Some(h as u32),
            _ => None,
        }
    }

    /// Publish the route after the controller accepts it, and clear the first-delivery observation.
    pub fn set_route(&self, irq: u32, hart: u32) {
        if let Some(r) = self.route.get(irq as usize) {
            r.store(slot(hart), Ordering::Release);
        }
        if let Some(t) = self.taken.get(irq as usize) {
            t.store(NO_HART, Ordering::Relaxed);
        }
        clear(&self.reported, irq);
    }

    /// From the external-interrupt handler, and only for a line ring 3 owns.
    #[inline]
    pub fn note_taken(&self, irq: u32, hart: u32) {
        if let Some(t) = self.taken.get(irq as usize) {
            t.store(slot(hart), Ordering::Relaxed);
        }
    }

    /// First delivery hart of this bind, once. `None` before that delivery and after it has been read.
    pub fn first_delivery(&self, irq: u32) -> Option<u32> {
        let h = self.taken.get(irq as usize)?.load(Ordering::Relaxed);
        if h == NO_HART {
            return None;
        }
        let w = self.reported.get((irq / 32) as usize)?;
        if w.fetch_or(1 << (irq % 32), Ordering::AcqRel) & (1 << (irq % 32)) != 0 {
            return None;
        }
        Some(h as u32)
    }
}

static TABLE: LineTable<LINES, WORDS> = LineTable::new();

/// Lines ring 3 may bind: what the controller has, at most the table.
fn limit() -> u32 {
    crate::CHIP.line_limit().min(LINES as u32)
}

/// Numbers a derived line may have: a binding needs a descriptor too.
const DERIVABLE: u32 = (if LINES < crate::lines::WIRED_LINES { LINES } else { crate::lines::WIRED_LINES }) as u32;

/// The line [`derive_line`] made. 0 is none.
static DERIVED: AtomicU32 = AtomicU32::new(0);

/// A line no controller has, for the kernel to raise on behalf of a source it demultiplexes itself (`irq_dispatch`). `wired` says which numbers are taken: the lines the
/// controllers have, and the vectors messages use where they share the numbers.
/// One for the machine: the second call answers the first's. `None` when every line of the table is wired. It may be past what the
/// controller has ([`limit`]), which no other line of ring 3 is.
pub fn derive_line(wired: impl Fn(u32) -> bool) -> Option<u32> {
    let made = DERIVED.load(Ordering::Acquire);
    if made != 0 {
        return Some(made);
    }
    let line = (1..DERIVABLE).rev().find(|&l| !wired(l) && TABLE.bindable(l, DERIVABLE) && !owned(l))?;
    DERIVED.store(line, Ordering::Release);
    Some(line)
}

pub fn derived(irq: u32) -> bool {
    irq != 0 && irq == DERIVED.load(Ordering::Acquire)
}

/// What bounds `irq`: the controller's count, or the table's for the derived line.
fn bound_of(irq: u32) -> u32 {
    if derived(irq) { DERIVABLE } else { limit() }
}

/// Device-tree trigger for `irq`, recorded at boot.
pub fn note_dtb_trigger(irq: u32, edge: bool) {
    TABLE.note_dtb_trigger(irq, edge);
}

/// `Some(true)` is edge, `Some(false)` level, `None` if the device tree never described it.
pub fn dtb_trigger(irq: u32) -> Option<bool> {
    TABLE.dtb_trigger(irq)
}

/// Kernel owns the line, so ring 3 cannot bind it.
pub fn mark_kernel(irq: u32) {
    TABLE.mark_kernel(irq);
}

/// Kernel gives the line up. Ring 3 may bind it afterwards.
pub fn unmark_kernel(irq: u32) {
    TABLE.unmark_kernel(irq);
}

/// Nonzero, under the controller's count, and not kept by the kernel.
pub fn bindable(irq: u32) -> bool {
    TABLE.bindable(irq, bound_of(irq))
}

#[inline]
pub fn owned(irq: u32) -> bool {
    TABLE.owned(irq)
}

/// Ring-3 ownership without touching the controller. Host tests only.
pub fn mark(irq: u32) -> bool {
    TABLE.mark(irq, bound_of(irq))
}

/// Drop ring-3 ownership without touching the controller. `false` if it was free. Host tests only.
pub fn unmark(irq: u32) -> bool {
    TABLE.unmark(irq)
}

/// A ready pinned hart, else the current hart, else `boot`. No pin means the current hart.
pub fn route_for<const W: usize, const N: usize>(pin: Option<u32>, current: u32, ready: &CpuSet<W, N>, boot: u32) -> u32 {
    let want = pin.unwrap_or(current);
    if ready.test(want as usize) && !(cfg!(feature = "ext-ready-u32-canary") && want >= 32) {
        want
    } else {
        boot
    }
}

pub fn target_hart(pin: Option<u32>, current: u32) -> u32 {
    route_for(pin, current, &EXT_READY.load(), boot_hart())
}

/// Ready bit only. Kernel callers use [`hart_ready`], which also prepares the controller.
pub fn note_hart_ready(hart: u32) {
    EXT_READY.set(hart as usize);
}

/// The harts [`note_hart_ready`] published.
pub fn ready_mask() -> CpuMask {
    EXT_READY.load()
}

/// Hart the line is routed to, or `None` if it has never been bound.
pub fn routed_hart(irq: u32) -> Option<u32> {
    TABLE.routed_hart(irq)
}

/// Publish the route after the controller accepts it, and clear the first-delivery observation.
pub fn set_route(irq: u32, hart: u32) {
    TABLE.set_route(irq, hart);
}

/// From the external-interrupt handler, and only for a line ring 3 owns.
#[inline]
pub fn note_taken(irq: u32, hart: u32) {
    TABLE.note_taken(irq, hart);
}

/// First delivery hart of this bind, once. `None` before that delivery and after it has been read.
pub fn first_delivery(irq: u32) -> Option<u32> {
    TABLE.first_delivery(irq)
}

/// Record the boot hart and mark it ready. Call from that hart.
pub fn set_boot_hart(hart: u32) {
    EXT_HART.store(hart, Ordering::Release);
    hart_ready(hart);
}

/// On `hart`, once its controller is up. A hart that can take no line is left not ready.
pub fn hart_ready(hart: u32) {
    if crate::CHIP.open_cpu(hart, limit()) {
        note_hart_ready(hart);
    }
}

pub fn boot_hart() -> u32 {
    EXT_HART.load(Ordering::Acquire)
}

/// Take `irq` for ring 3 and give it to `hart`: `route` programs the controller, given the hart the line went to before.
/// A rebind opens a line left masked. A refusal leaves the recorded route as it was and drops the ownership.
/// The derived line has no controller to program.
pub fn bind(irq: u32, hart: u32, route: impl FnOnce(Option<u32>) -> bool) -> bool {
    if !mark(irq) {
        return false;
    }
    if !derived(irq) && !route(routed_hart(irq)) {
        let _ = unmark(irq);
        return false;
    }
    set_route(irq, hart);
    true
}

/// Last binding: `mask`, then drop ownership. Leave an unowned line alone.
pub fn release(irq: u32, mask: impl FnOnce()) {
    if !owned(irq) {
        return;
    }
    mask();
    let _ = unmark(irq);
}
