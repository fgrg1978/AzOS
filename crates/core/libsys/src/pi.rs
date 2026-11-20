// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`PiLock`]: a lock between the threads of this process that lends its
//! holder the priority of whoever waits for it (`SYS_FUTEX_WAIT` /
//! `SYS_FUTEX_WAKE` with the `FUTEX_OP_PI_*` operations).
//!
//! The word holds its holder's name, which only the kernel makes: a thread
//! learns its own once ([`PiSelf::learn`]) and writes it with a
//! compare-exchange from free, so a lock nobody else wants costs no system
//! call either way. The kernel is entered only when the word is held (the
//! waiter sleeps and the holder is boosted) or someone waits (the release
//! hands the word over). The kernel looks a name up in this process only.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::error::Status;

/// The owner field of a PI word (the rest are the kernel's flags).
const OWNER: u32 = 0x3FFF_FFFF;

/// The calling thread's name in native PI words. Learned by the thread
/// itself; another thread's is of no use to it (an unlock with it is refused,
/// a lock with it takes the word for that thread).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PiSelf(u32);

impl PiSelf {
    /// Ask the kernel: it writes the caller's name when it takes a free word
    /// for it, so a trylock on a word of this frame answers it. One system
    /// call; keep the answer for the thread's life.
    pub fn learn() -> Result<PiSelf, Status> {
        let w = AtomicU32::new(0);
        crate::status_of(crate::futex_trylock_pi_addr(w.as_ptr() as usize))?;
        // Nobody else can see the word, so the kernel keeps no state for it.
        Ok(PiSelf(w.load(Ordering::Relaxed) & OWNER))
    }

    /// The name as the word holds it.
    pub const fn name(self) -> u32 {
        self.0
    }
}

/// A priority-inheriting lock word; `const`-constructible for a static.
pub struct PiLock {
    word: AtomicU32,
}

impl Default for PiLock {
    fn default() -> Self {
        Self::new()
    }
}

impl PiLock {
    pub const fn new() -> Self {
        PiLock { word: AtomicU32::new(0) }
    }

    /// The word, for a waiter's diagnostics.
    pub fn word(&self) -> u32 {
        self.word.load(Ordering::Relaxed)
    }

    fn take(&self, me: PiSelf) -> bool {
        !cfg!(feature = "pi-lock-no-fast-path-canary")
            && self.word.compare_exchange(0, me.0, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    /// Take the lock, sleeping while another thread holds it; that thread
    /// runs at least at this one's attribute until it lets go. A holder that
    /// ended holding it hands it to its top waiter. `Deadlock` when `me`
    /// holds it already, or the wait would close a cycle of owners or put
    /// `me` behind more than Kconfig `PI_MAX_DEPTH` of them.
    pub fn lock(&self, me: PiSelf) -> Result<(), Status> {
        if self.take(me) {
            return Ok(());
        }
        crate::status_of(crate::futex_lock_pi_addr(self.word.as_ptr() as usize, 0))
    }

    /// Take the lock if nobody holds it (`Again` otherwise).
    pub fn try_lock(&self, me: PiSelf) -> Result<(), Status> {
        if self.take(me) {
            return Ok(());
        }
        crate::status_of(crate::futex_trylock_pi_addr(self.word.as_ptr() as usize))
    }

    /// Let the lock go; its top waiter, if any, gets it. `NotOwner` when the
    /// word does not hold `me`.
    pub fn unlock(&self, me: PiSelf) -> Result<(), Status> {
        if !cfg!(feature = "pi-lock-no-fast-path-canary")
            && self.word.compare_exchange(me.0, 0, Ordering::Release, Ordering::Relaxed).is_ok()
        {
            return Ok(());
        }
        crate::status_of(crate::futex_unlock_pi_addr(self.word.as_ptr() as usize))
    }
}
