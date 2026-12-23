// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One owner of console input. A second reader would steal bytes from the first, so another claim is refused until the owner exits.

use core::sync::atomic::{AtomicU32, Ordering};

pub const RX_OWNER_NONE: u32 = 0;
/// Recovery console. A marker, not a TID, so a ring-3 TID never compares equal to it.
pub const RX_OWNER_KERNEL: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Got,
    Already,
    /// Held by someone else. The value is their identity.
    Busy(u32),
}

/// The console program's image, as the volume answers for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleImage {
    Present,
    Absent,
    /// The volume cannot say: a failed medium is not a machine without a shell.
    Unreadable,
}

/// May the recovery console take input nobody holds? `waited`: the start timeout is over.
pub const fn recovery_may_take(image: ConsoleImage, waited: bool) -> bool {
    match image {
        ConsoleImage::Absent => true,
        ConsoleImage::Present => waited,
        ConsoleImage::Unreadable => waited && cfg!(feature = "console-unread-image-canary"),
    }
}

pub struct RxOwner(AtomicU32, AtomicU32);

impl RxOwner {
    pub const fn new() -> Self {
        Self(AtomicU32::new(RX_OWNER_NONE), AtomicU32::new(0))
    }

    /// `owner` lends input to task `to`. Refused unless `owner` holds it and nothing is already lent.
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

    /// Clear the lend when `who` holds it. True when this call cleared it.
    pub fn end_lend(&self, who: u32) -> bool {
        who != 0 && self.1.compare_exchange(who, 0, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Claim input for `who`, a TID or [`RX_OWNER_KERNEL`]. `who` must not be [`RX_OWNER_NONE`].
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

    pub fn owner(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }
}

impl Default for RxOwner {
    fn default() -> Self {
        Self::new()
    }
}
