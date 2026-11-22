// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One owner of console input, claimed atomically.
//!
//! The UART fills one RX ring. Two readers of that ring steal bytes from
//! each other: a byte the kernel shell's `readline` takes is a byte the user
//! shell never sees. The user shell claims it with its first
//! `LOG_CONSOLE_WAIT`. The recovery console claims it as [`RX_OWNER_KERNEL`]
//! before its first `readline`. A second claim is refused (`Busy` for ring 3,
//! and the recovery console stays parked). The owner's exit releases it,
//! from the kernel's task-exit hook.
//!
//! Core atomics only. `tests/host/drivers-tests` pulls this file in with
//! `#[path]`.

use core::sync::atomic::{AtomicU32, Ordering};

/// No owner yet: the next claim wins.
pub const RX_OWNER_NONE: u32 = 0;
/// The recovery console. A kernel task, named by this marker rather than a
/// TID, so a ring-3 TID can never compare equal to it.
pub const RX_OWNER_KERNEL: u32 = u32::MAX;

/// Result of trying to claim console input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// This call took ownership.
    Got,
    /// The caller already held it.
    Already,
    /// Held by someone else. The value is their identity.
    Busy(u32),
}

/// Who owns console input, and which task that owner has lent it to.
pub struct RxOwner(AtomicU32, AtomicU32);

impl RxOwner {
    pub const fn new() -> Self {
        Self(AtomicU32::new(RX_OWNER_NONE), AtomicU32::new(0))
    }

    /// `owner` lends input to task `to`, its foreground Linux job. Refused
    /// unless `owner` holds input and nothing is already lent.
    pub fn lend(&self, owner: u32, to: u32) -> bool {
        to != 0
            && owner != RX_OWNER_NONE
            && self.owner() == owner
            && self.1.compare_exchange(0, to, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Task input is lent to, or 0 when it is not lent.
    pub fn lendee(&self) -> u32 {
        self.1.load(Ordering::Acquire)
    }

    /// Clear the lend when `who` holds it. That is what `who`'s exit does.
    /// True when this call cleared it.
    pub fn end_lend(&self, who: u32) -> bool {
        who != 0 && self.1.compare_exchange(who, 0, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Claim input for `who`, a TID or [`RX_OWNER_KERNEL`]. `who` must not be
    /// [`RX_OWNER_NONE`].
    pub fn claim(&self, who: u32) -> Claim {
        if who == RX_OWNER_NONE {
            return Claim::Busy(self.owner());
        }
        match self.0.compare_exchange(RX_OWNER_NONE, who, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Claim::Got,
            Err(cur) if cur == who => Claim::Already,
            Err(cur) => Claim::Busy(cur),
        }
    }

    /// Drop ownership when `who` holds it. True when the owner changed.
    pub fn release(&self, who: u32) -> bool {
        let r = who != RX_OWNER_NONE
            && self.0.compare_exchange(who, RX_OWNER_NONE, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if r {
            // The lend does not outlive its owner.
            self.1.store(0, Ordering::Release);
        }
        r
    }

    /// Current owner, or [`RX_OWNER_NONE`].
    pub fn owner(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }
}

impl Default for RxOwner {
    fn default() -> Self {
        Self::new()
    }
}
