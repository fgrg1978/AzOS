// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Longest interrupts-masked and preemption-disabled windows per hart (`lat-trace`).
//! [`open`] on a track that is already open drops that window into `unpaired` instead of extending it.
//! Each hart writes only its own track, with `Relaxed` atomics.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};

/// The same ceiling as `MAX_HARTS` and `azos_sync::preempt::SLOTS`.
pub const HARTS: usize = azos_limits::NR_CPUS;
/// A full table evicts its shortest entry, so the longest sites stay.
pub const SITES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Interrupts masked on the hart (`sstatus.SIE` clear / `DAIF.I` set).
    Irq = 0,
    /// Preemption disabled (`azos_sync::preempt` depth above zero).
    Preempt = 1,
}

struct SiteSlot {
    site: AtomicUsize,
    max: AtomicU64,
    end: AtomicUsize,
    count: AtomicU32,
}

impl SiteSlot {
    const fn new() -> Self {
        Self { site: AtomicUsize::new(0), max: AtomicU64::new(0),
               end: AtomicUsize::new(0), count: AtomicU32::new(0) }
    }
}

#[repr(align(64))]
struct Track {
    open: AtomicBool,
    t0: AtomicU64,
    site0: AtomicUsize,
    max: AtomicU64,
    max_start: AtomicUsize,
    max_end: AtomicUsize,
    windows: AtomicU64,
    unpaired: AtomicU32,
    sites_full: AtomicU32,
    sites: [SiteSlot; SITES],
}

impl Track {
    const fn new() -> Self {
        Self {
            open: AtomicBool::new(false),
            t0: AtomicU64::new(0),
            site0: AtomicUsize::new(0),
            max: AtomicU64::new(0),
            max_start: AtomicUsize::new(0),
            max_end: AtomicUsize::new(0),
            windows: AtomicU64::new(0),
            unpaired: AtomicU32::new(0),
            sites_full: AtomicU32::new(0),
            sites: [const { SiteSlot::new() }; SITES],
        }
    }
}

/// `(kind, hart, length, open site, close site)`.
pub type NewMaxHook = fn(Kind, usize, u64, usize, usize);

azos_common::ro_hook! {
    /// A function address, not a dependency. This crate sits below the tracer. Unset means none.
    static NEW_MAX_HOOK: NewMaxHook;
}

pub fn set_new_max_hook(f: NewMaxHook) {
    NEW_MAX_HOOK.set(f);
}

static TRACKS: [[Track; 2]; HARTS] = [const { [const { Track::new() }, const { Track::new() }] }; HARTS];

#[inline]
fn track(kind: Kind, hart: usize) -> Option<&'static Track> {
    TRACKS.get(hart).map(|t| &t[kind as usize])
}

/// The site value the bookkeeping stores for a `Location`.
#[inline(always)]
pub fn site(loc: &'static core::panic::Location<'static>) -> usize {
    loc as *const core::panic::Location<'static> as usize
}

/// Record IRQ transitions using the processor's CPU and clock readers.
#[macro_export]
macro_rules! lat_irq_hooks {
    ($hart:ident, $now:ident) => {
        /// Record an IRQ window just after masking.
        #[inline(never)]
        pub fn irq_off(loc: &'static core::panic::Location<'static>) {
            $crate::lat::open($crate::lat::Kind::Irq, $hart(), $now(), $crate::lat::site(loc));
        }

        /// Close an IRQ window while interrupts are still masked.
        #[inline(never)]
        pub fn irq_on(loc: &'static core::panic::Location<'static>) {
            $crate::lat::close($crate::lat::Kind::Irq, $hart(), $now(), $crate::lat::site(loc));
        }
    };
}

/// An already-open window is counted in `unpaired` and dropped, not extended.
#[inline]
pub fn open(kind: Kind, hart: usize, now: u64, site: usize) {
    let Some(t) = track(kind, hart) else { return };
    if t.open.load(Relaxed) {
        t.unpaired.fetch_add(1, Relaxed);
    }
    t.t0.store(now, Relaxed);
    t.site0.store(site, Relaxed);
    t.open.store(true, Relaxed);
}

pub fn close(kind: Kind, hart: usize, now: u64, site: usize) {
    let Some(t) = track(kind, hart) else { return };
    if !t.open.load(Relaxed) {
        return;
    }
    t.open.store(false, Relaxed);
    let len = now.saturating_sub(t.t0.load(Relaxed));
    let start = t.site0.load(Relaxed);
    t.windows.fetch_add(1, Relaxed);
    if len > t.max.load(Relaxed) {
        t.max.store(len, Relaxed);
        t.max_start.store(start, Relaxed);
        t.max_end.store(site, Relaxed);
        if let Some(f) = NEW_MAX_HOOK.get_relaxed() {
            f(kind, hart, len, start, site);
        }
    }
    // Open addressing. The probe stops at its own slot or the first empty one.
    let h = start.wrapping_mul(0x9E37_79B9_7F4A_7C15_u64 as usize) >> 7;
    let mut shortest = 0usize;
    for i in 0..SITES {
        let k = (h.wrapping_add(i)) % SITES;
        let s = &t.sites[k];
        let cur = s.site.load(Relaxed);
        if cur == start || cur == 0 {
            if cur == 0 {
                s.site.store(start, Relaxed);
            }
            s.count.fetch_add(1, Relaxed);
            if len > s.max.load(Relaxed) {
                s.max.store(len, Relaxed);
                s.end.store(site, Relaxed);
            }
            return;
        }
        if s.max.load(Relaxed) < t.sites[shortest].max.load(Relaxed) {
            shortest = k;
        }
    }
    // A longer window replaces the shortest. The evicted count is lost. Its maximum was below every one kept.
    t.sites_full.fetch_add(1, Relaxed);
    let s = &t.sites[shortest];
    if len > s.max.load(Relaxed) {
        s.site.store(start, Relaxed);
        s.max.store(len, Relaxed);
        s.end.store(site, Relaxed);
        s.count.store(1, Relaxed);
    }
}

pub fn is_open(kind: Kind, hart: usize) -> bool {
    track(kind, hart).map(|t| t.open.load(Relaxed)).unwrap_or(false)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Counter ticks.
    pub max: u64,
    pub max_start: usize,
    pub max_end: usize,
    pub windows: u64,
    pub unpaired: u32,
    /// The start site found the table full. It evicted the shortest entry, or it was not kept.
    pub sites_full: u32,
}

pub fn summary(kind: Kind, hart: usize) -> Summary {
    let Some(t) = track(kind, hart) else { return Summary::default() };
    Summary {
        max: t.max.load(Relaxed),
        max_start: t.max_start.load(Relaxed),
        max_end: t.max_end.load(Relaxed),
        windows: t.windows.load(Relaxed),
        unpaired: t.unpaired.load(Relaxed),
        sites_full: t.sites_full.load(Relaxed),
    }
}

/// One start site, merged over every hart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SiteRecord {
    /// The site that opened the windows.
    pub site: usize,
    /// Longest window it opened, in counter ticks, on any hart.
    pub max: u64,
    /// The site that closed that longest window.
    pub end: usize,
    /// Windows it opened, all harts.
    pub count: u32,
}

/// Fill `out` with the start sites of `kind`, longest window first. Returns
/// how many entries were written (at most `out.len()`).
pub fn top_sites(kind: Kind, out: &mut [SiteRecord]) -> usize {
    let mut n = 0usize;
    for h in 0..HARTS {
        let t = &TRACKS[h][kind as usize];
        for s in t.sites.iter() {
            let site = s.site.load(Relaxed);
            if site == 0 {
                continue;
            }
            let rec = SiteRecord { site, max: s.max.load(Relaxed),
                                   end: s.end.load(Relaxed), count: s.count.load(Relaxed) };
            if let Some(e) = out[..n].iter_mut().find(|e| e.site == site) {
                e.count = e.count.saturating_add(rec.count);
                if rec.max > e.max {
                    e.max = rec.max;
                    e.end = rec.end;
                }
                continue;
            }
            if n < out.len() {
                out[n] = rec;
                n += 1;
            } else if let Some(min_i) = (0..n).min_by_key(|&i| out[i].max) {
                if rec.max > out[min_i].max {
                    out[min_i] = rec;
                }
            }
        }
    }
    out[..n].sort_unstable_by(|a, b| b.max.cmp(&a.max));
    n
}

/// Open windows stay open, so the one in progress is still measured.
pub fn reset() {
    for h in TRACKS.iter() {
        for t in h.iter() {
            t.max.store(0, Relaxed);
            t.max_start.store(0, Relaxed);
            t.max_end.store(0, Relaxed);
            t.windows.store(0, Relaxed);
            t.unpaired.store(0, Relaxed);
            t.sites_full.store(0, Relaxed);
            for s in t.sites.iter() {
                s.site.store(0, Relaxed);
                s.max.store(0, Relaxed);
                s.end.store(0, Relaxed);
                s.count.store(0, Relaxed);
            }
        }
    }
}
