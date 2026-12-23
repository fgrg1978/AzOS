// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The allocator behind every [`MsiDomain`](crate::MsiDomain): blocks of consecutive message identities out of the range the
//! controller reports, handed back as blocks. A returned block is not reissued until every file or table that held it has
//! confirmed it quiet, so a device that still writes the old message never reaches the next holder.

use azos_sync::SpinLock;

use crate::{MsiDomain, MsiRange};

struct State<const W: usize> {
    first: u32,
    count: u32,
    /// Identities handed out, a returned block's included until it is quiet.
    used: [u64; W],
    /// The first identity of each block handed out.
    head: [u64; W],
    /// Returned, waiting to be quiet.
    retiring: [u64; W],
    /// Returned, and its identities are still being switched off: not quiet whatever `quiet` says.
    closing: [u64; W],
}

fn bit<const W: usize>(map: &[u64; W], i: u32) -> bool {
    map.get((i / 64) as usize).is_some_and(|w| w & (1 << (i % 64)) != 0)
}

fn put<const W: usize>(map: &mut [u64; W], i: u32, on: bool) {
    if let Some(w) = map.get_mut((i / 64) as usize) {
        if on {
            *w |= 1 << (i % 64);
        } else {
            *w &= !(1 << (i % 64));
        }
    }
}

/// The offset of `first` in the pool when `first..first + n` is one block handed out and not returned.
fn whole_block<const W: usize>(s: &State<W>, first: u32, n: u32) -> Option<u32> {
    let at = first.checked_sub(s.first)?;
    let end = at.saturating_add(n);
    if n == 0 || end > s.count || !bit(&s.head, at) {
        return None;
    }
    if (at + 1..end).any(|i| bit(&s.head, i)) || (at..end).any(|i| !bit(&s.used, i) || bit(&s.retiring, i)) || (end < s.count && bit(&s.used, end) && !bit(&s.head, end) && !bit(&s.retiring, end)) {
        return None;
    }
    Some(at)
}

/// `W * 64` identities at most, from the range [`open`](Self::open) names.
pub struct IdPool<const W: usize>(SpinLock<State<W>>);

impl<const W: usize> IdPool<W> {
    pub const fn new() -> Self {
        IdPool(SpinLock::new(State { first: 0, count: 0, used: [0; W], head: [0; W], retiring: [0; W], closing: [0; W] }))
    }

    /// Identities `first..first + count`, cut to what the tables hold. Once, when the controller is known.
    pub fn open(&self, first: u32, count: u32) {
        let mut s = self.0.lock_irqsave();
        s.first = first;
        s.count = count.min(W as u32 * 64);
    }

    /// The first of `n` consecutive identities, `None` when no run of `n` is free. A returned block comes back once `quiet(id)`
    /// holds for each of its identities.
    pub fn alloc(&self, n: u32, quiet: impl Fn(u32) -> bool) -> Option<u32> {
        let mut s = self.0.lock_irqsave();
        for i in 0..s.count {
            if bit(&s.retiring, i) && !bit(&s.closing, i) && quiet(s.first + i) {
                put(&mut s.retiring, i, false);
                put(&mut s.used, i, false);
            }
        }
        if n == 0 || n > s.count {
            return None;
        }
        let mut run = 0;
        for i in 0..s.count {
            run = if bit(&s.used, i) { 0 } else { run + 1 };
            if run == n {
                let at = i + 1 - n;
                if !cfg!(feature = "msi-domain-double-alloc-canary") {
                    for k in at..=i {
                        put(&mut s.used, k, true);
                    }
                }
                put(&mut s.head, at, true);
                return Some(s.first + at);
            }
        }
        None
    }

    /// Give back the block `first..first + n` exactly as [`alloc`](Self::alloc) handed it out. `false` for anything else: a part
    /// of a block, a block already returned, an identity never handed out. The block stays held until it is quiet.
    pub fn free(&self, first: u32, n: u32) -> bool {
        self.free_with(first, n, |_| {})
    }

    /// [`free`](Self::free), then `off(id)` for each identity of the block. The block is retired before anything is switched off and
    /// cannot be reissued until the last `off` has returned, so a second return of the same block, or a wrong range, disables
    /// nothing and a reissued block is never disabled by its previous holder.
    pub fn free_with(&self, first: u32, n: u32, mut off: impl FnMut(u32)) -> bool {
        let at = {
            let mut s = self.0.lock_irqsave();
            let Some(at) = whole_block(&s, first, n) else { return false };
            put(&mut s.head, at, false);
            for i in at..at + n {
                put(&mut s.retiring, i, true);
                if !cfg!(feature = "msi-domain-early-reissue-canary") {
                    put(&mut s.closing, i, true);
                }
            }
            at
        };
        for id in first..first + n {
            off(id);
        }
        let mut s = self.0.lock_irqsave();
        for i in at..at + n {
            put(&mut s.closing, i, false);
        }
        true
    }

    /// How many identities are in blocks handed out and not returned.
    pub fn held_count(&self) -> u32 {
        let s = self.0.lock_irqsave();
        (0..W).map(|w| (s.used[w] & !s.retiring[w]).count_ones()).sum()
    }

    /// Whether `id` is in a block handed out and not returned.
    pub fn held(&self, id: u32) -> bool {
        let s = self.0.lock_irqsave();
        id.checked_sub(s.first).is_some_and(|i| i < s.count && bit(&s.used, i) && !bit(&s.retiring, i))
    }
}

/// The pool of a controller and the facts only it knows: the interrupt number of identity 0, where a CPU's messages go, and whether an
/// identity is quiet at the controller. An identity whose last kernel handler is still running somewhere is not quiet either.
pub struct PoolDomain<const W: usize> {
    pub pool: IdPool<W>,
    hwirq: u32,
    target: fn(u32) -> Option<u64>,
    quiet: fn(u32) -> bool,
}

impl<const W: usize> PoolDomain<W> {
    pub const fn new(hwirq: u32, target: fn(u32) -> Option<u64>, quiet: fn(u32) -> bool) -> Self {
        PoolDomain { pool: IdPool::new(), hwirq, target, quiet }
    }
}

impl<const W: usize> MsiDomain for PoolDomain<W> {
    fn alloc(&self, n: u32, _owner: u32) -> Option<MsiRange> {
        self.pool.alloc(n, |id| crate::desc::settled(self.hwirq + id) && (self.quiet)(id)).map(|first| MsiRange { first, count: n })
    }

    fn target(&self, cpu: u32) -> Option<u64> {
        (self.target)(cpu)
    }

    fn free(&self, range: MsiRange) -> bool {
        self.pool.free(range.first, range.count)
    }
}
