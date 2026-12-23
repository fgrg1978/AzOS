// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The window of identities ring-3 MSI handlers hold, and which IMSIC files may hold each enabled.
//! An identity is reissued only once every file that had it enabled has applied the disable.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_percpu::{CpuSet, MASK_WORDS, NR_CPUS};
use azos_sync::SpinLock;

/// Identities in the window.
pub const IDS: u32 = 32;

/// The window for the harts the build can name.
pub type UserMsi = UserMsiOf<MASK_WORDS, NR_CPUS>;

/// The window over `W` words of hart ids below `N`.
pub struct UserMsiOf<const W: usize, const N: usize> {
    /// First identity of the window, 0 until [`alloc`](Self::alloc) takes it.
    first: AtomicU32,
    /// One bit per identity handed out. Written under `held`; the interrupt handler reads it without.
    used: AtomicU32,
    held: SpinLock<Held<W, N>>,
}

#[derive(Clone, Copy)]
struct Held<const W: usize, const N: usize> {
    /// One bit per identity freed whose disable no file has confirmed yet.
    retiring: u32,
    /// Per identity, the harts whose file may hold it enabled.
    files: [CpuSet<W, N>; IDS as usize],
}

impl<const W: usize, const N: usize> Held<W, N> {
    /// The retiring identities whose files have all applied their disable.
    fn settled(&self, first: u32, pending: &impl Fn(u32, u32) -> bool) -> u32 {
        (0..IDS)
            .filter(|&b| self.retiring & (1 << b) != 0)
            .filter(|&b| {
                cfg!(feature = "msi-free-reissue-pending-disable-canary")
                    || self.files[b as usize].iter().all(|hart| !pending(hart as u32, first + b))
            })
            .fold(0, |m, b| m | 1 << b)
    }
}

impl<const W: usize, const N: usize> UserMsiOf<W, N> {
    pub const fn new() -> Self {
        UserMsiOf {
            first: AtomicU32::new(0),
            used: AtomicU32::new(0),
            held: SpinLock::new(Held { retiring: 0, files: [CpuSet::EMPTY; IDS as usize] }),
        }
    }

    fn bit(&self, id: u32) -> Option<u32> {
        let first = self.first.load(Ordering::Acquire);
        (first != 0 && id >= first && id - first < IDS).then(|| id - first)
    }

    /// Whether `id` is handed out.
    #[inline]
    pub fn owned(&self, id: u32) -> bool {
        self.bit(id).is_some_and(|b| self.used.load(Ordering::Acquire) & (1 << b) != 0)
    }

    /// An identity for a ring-3 handler. `window` takes the first of [`IDS`] consecutive identities on first use. `pending(hart, id)`
    /// says whether `hart` has still to apply a request for `id`. `None` when the window is spent or could not be taken.
    pub fn alloc(&self, window: impl FnOnce() -> Option<u32>, pending: impl Fn(u32, u32) -> bool) -> Option<u32> {
        let mut held = self.held.lock_irqsave();
        if self.first.load(Ordering::Acquire) == 0 {
            self.first.store(window()?, Ordering::Release);
        }
        let first = self.first.load(Ordering::Acquire);
        // Canary `msi-settle-unlocked-canary`: another bind runs between the look and what it decides.
        let settled = if cfg!(feature = "msi-settle-unlocked-canary") {
            let seen = *held;
            drop(held);
            let settled = seen.settled(first, &pending);
            held = self.held.lock_irqsave();
            settled
        } else {
            held.settled(first, &pending)
        };
        for b in (0..IDS).filter(|b| settled & (1 << b) != 0) {
            held.files[b as usize] = CpuSet::EMPTY;
        }
        held.retiring &= !settled;
        let bit = (!(self.used.load(Ordering::Acquire) | held.retiring)).trailing_zeros();
        if bit >= IDS {
            return None;
        }
        self.used.fetch_or(1 << bit, Ordering::AcqRel);
        Some(first + bit)
    }

    /// `id` is enabled in `hart`'s file. The harts whose file may still hold it from before: the caller disables each.
    /// `None` when `id` is not handed out, or is being handed back.
    pub fn place(&self, id: u32, hart: u32) -> Option<CpuSet<W, N>> {
        let bit = self.bit(id)?;
        let h = hart as usize;
        let mut held = self.held.lock_irqsave();
        if h >= CpuSet::<W, N>::CAPACITY || self.used.load(Ordering::Acquire) & !held.retiring & (1 << bit) == 0 {
            return None;
        }
        let mut stale = held.files[bit as usize];
        held.files[bit as usize].set(h);
        stale.clear(h);
        Some(stale)
    }

    /// Hand `id` back. `disable(hart, id)` asks each file that may hold it. The identity stays out of [`alloc`](Self::alloc) until
    /// the files have applied that. An id outside the window, or not handed out, is ignored.
    pub fn free(&self, id: u32, mut disable: impl FnMut(u32, u32)) {
        let Some(bit) = self.bit(id) else { return };
        let files = {
            let mut held = self.held.lock_irqsave();
            if self.used.load(Ordering::Acquire) & !held.retiring & (1 << bit) == 0 {
                return;
            }
            held.retiring |= 1 << bit;
            held.files[bit as usize]
        };
        // Still `used` while the disables are asked: `alloc` cannot take it before each is on a hart's mailbox or done.
        for hart in files.iter() {
            disable(hart as u32, id);
        }
        let _held = self.held.lock_irqsave();
        self.used.fetch_and(!(1 << bit), Ordering::AcqRel);
    }
}
