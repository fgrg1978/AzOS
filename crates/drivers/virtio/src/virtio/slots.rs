// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The virtio-mmio transports of this machine, as the firmware lists them. A slot is a transport's place by address.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// QEMU `virt` on aarch64 has 32, the most of the machines known.
pub const MAX: usize = if super::VIRTIO_MMIO_COUNT > 32 { super::VIRTIO_MMIO_COUNT } else { 32 };

/// The registers and the first bytes of the device's configuration: a shorter window is no transport.
const MIN_BYTES: usize = 0x200;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub base: usize,
    pub size: usize,
    /// PLIC or APLIC source, GIC INTID or IOAPIC GSI. 0: the firmware names none.
    pub line: u32,
    pub coherent: bool,
}

struct Slot {
    /// 0: no transport.
    base: AtomicUsize,
    size: AtomicUsize,
    line: AtomicU32,
    coherent: AtomicBool,
}

/// The transports of one machine.
pub struct Slots {
    s: [Slot; MAX],
}

impl Default for Slots {
    fn default() -> Self {
        Self::new()
    }
}

impl Slots {
    pub const fn new() -> Self {
        Slots {
            s: [const { Slot { base: AtomicUsize::new(0), size: AtomicUsize::new(0), line: AtomicU32::new(0), coherent: AtomicBool::new(false) } }; MAX],
        }
    }

    /// Before any driver binds. Sorts `found`; what is no transport is left out, and so is a second one at the same address.
    /// Returns how many are kept.
    pub fn publish(&self, found: &mut [Window]) -> usize {
        found.sort_unstable_by_key(|w| w.base);
        let mut n = 0;
        let mut last = 0;
        // Rounded out to whole pages, of 64 KiB at most, it must not wrap.
        let fits = |w: &Window| w.base.checked_add(w.size).is_some_and(|end| end.checked_next_multiple_of(1 << 16).is_some());
        for w in found.iter().filter(|w| w.base != 0 && w.size >= MIN_BYTES && fits(w)) {
            let Some(s) = self.s.get(n).filter(|_| w.base != last) else { continue };
            s.size.store(w.size, Ordering::Relaxed);
            s.line.store(w.line, Ordering::Relaxed);
            s.coherent.store(w.coherent, Ordering::Relaxed);
            s.base.store(w.base, Ordering::Release);
            (n, last) = (n + 1, w.base);
        }
        n
    }

    pub fn get(&self, slot: usize) -> Option<Window> {
        let s = self.s.get(slot)?;
        let base = s.base.load(Ordering::Acquire);
        (base != 0).then(|| Window {
            base,
            size: s.size.load(Ordering::Relaxed),
            line: s.line.load(Ordering::Relaxed),
            coherent: s.coherent.load(Ordering::Relaxed),
        })
    }

    /// `(slot, window)` of each transport.
    pub fn iter(&self) -> impl Iterator<Item = (usize, Window)> + '_ {
        (0..MAX).filter_map(|i| Some((i, self.get(i)?)))
    }

    /// The slot whose registers start at `base`.
    pub fn at(&self, base: usize) -> Option<usize> {
        self.iter().find(|(_, w)| w.base == base).map(|(i, _)| i)
    }

    /// The transports in `[start, end)` are not reachable: no driver may read them.
    pub fn forget(&self, start: usize, end: usize) {
        for s in &self.s {
            if (start..end).contains(&s.base.load(Ordering::Relaxed)) {
                s.base.store(0, Ordering::Release);
            }
        }
    }

    /// Hands `map` each run of whole pages the transports are on, `(start, bytes)`; those of a run it refuses are forgotten.
    pub fn for_each_run(&self, page: usize, mut map: impl FnMut(usize, usize) -> bool) {
        let whole = |w: &Window| (w.base & !(page - 1), (w.base + w.size).next_multiple_of(page));
        let mut run: Option<(usize, usize)> = None;
        let mut take = |(start, end): (usize, usize)| {
            if !map(start, end - start) {
                self.forget(start, end);
            }
        };
        for (start, end) in self.iter().map(|(_, w)| whole(&w)) {
            run = match run {
                Some((s, e)) if start <= e => Some((s, e.max(end))),
                Some(done) => {
                    take(done);
                    Some((start, end))
                }
                None => Some((start, end)),
            };
        }
        if let Some(done) = run {
            take(done);
        }
    }
}

pub static SLOTS: Slots = Slots::new();
