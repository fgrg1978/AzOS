// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Priority-inheriting lock for threads of this process (`FUTEX_OP_PI_*`). The kernel mints the owner's name and looks it up here only. An uncontended take or drop does not enter the kernel.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::error::Status;

/// The owner field of a PI word (the rest are the kernel's flags).
const OWNER: u32 = 0x3FFF_FFFF;

/// This thread's name in a native PI word. An unlock with another thread's is refused. A lock with it takes the word for that thread.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PiSelf(u32);

impl PiSelf {
    /// The kernel writes the caller's name when it takes a free word, so one trylock on a private word learns it. Keep the answer for the thread's life.
    pub fn learn() -> Result<PiSelf, Status> {
        let w = AtomicU32::new(0);
        crate::status_of(crate::futex_trylock_pi_addr(w.as_ptr() as usize))?;
        // Nobody else can see the word, so the kernel keeps no state for it.
        Ok(PiSelf(w.load(Ordering::Relaxed) & OWNER))
    }

    pub const fn name(self) -> u32 {
        self.0
    }
}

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

    pub fn word(&self) -> u32 {
        self.word.load(Ordering::Relaxed)
    }

    fn take(&self, me: PiSelf) -> bool {
        !cfg!(feature = "pi-lock-no-fast-path-canary")
            && self.word.compare_exchange(0, me.0, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    /// Sleep while another thread holds it. That thread runs at least at this one's attribute until it lets go, and a holder that ended holding it hands the word to its top waiter.
    /// `Deadlock` when `me` holds it already, or the wait would close a cycle of owners or put `me` behind more than Kconfig `PI_MAX_DEPTH` of them.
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

    /// Let the lock go. Its top waiter, if any, gets it. `NotOwner` when the word does not hold `me`.
    pub fn unlock(&self, me: PiSelf) -> Result<(), Status> {
        if !cfg!(feature = "pi-lock-no-fast-path-canary")
            && self.word.compare_exchange(me.0, 0, Ordering::Release, Ordering::Relaxed).is_ok()
        {
            return Ok(());
        }
        crate::status_of(crate::futex_unlock_pi_addr(self.word.as_ptr() as usize))
    }
}
