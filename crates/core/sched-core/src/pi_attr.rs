// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Order of scheduling attributes: what the wait graph compares and what the
//! priority ceiling computes an effective priority with. No statics, locks,
//! or limits.

/// What the wait graph compares. Most urgent first: `Stop > Dl > Rt > Fair > Idle`.
/// Inside `Dl`, the earlier deadline; inside `Rt` and `Fair`, the lower priority
/// number (for `Fair`, the heavier EEVDF weight a waiter lends its owner).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiAttr {
    Idle,
    /// Fair (EEVDF) priority level, lower number heavier weight.
    Fair { prio: u8 },
    /// Real-time priority, lower number more urgent.
    Rt { prio: u8 },
    /// Deadline class, absolute deadline in nanoseconds of the monotonic clock.
    /// A boosted owner inherits this deadline.
    Dl { deadline_ns: u64 },
    Stop,
}

impl PiAttr {
    const fn rank(self) -> u8 {
        match self {
            PiAttr::Idle => 0,
            PiAttr::Fair { .. } => 1,
            PiAttr::Rt { .. } => 2,
            PiAttr::Dl { .. } => 3,
            PiAttr::Stop => 4,
        }
    }

    /// The more urgent of `self` and `o` (the effective-attribute rule).
    #[inline]
    pub fn max_urgent(self, o: PiAttr) -> PiAttr {
        if o > self { o } else { self }
    }

    /// Integer for the lock-free quiet test ([`quiet_le`]): `rank << 8`, plus
    /// `255 - prio` in `Rt` and `Fair`, so non-`Dl` order matches [`Ord`].
    /// `Dl` is [`QUIET_DL`]: its order is the deadline, read on the
    /// reservation's hart, and [`quiet_le`] never treats either side as quiet.
    #[inline]
    pub const fn quiet_key(self) -> u32 {
        match self {
            PiAttr::Dl { .. } => QUIET_DL,
            PiAttr::Rt { prio } | PiAttr::Fair { prio } => ((self.rank() as u32) << 8) | (255 - prio as u32),
            _ => (self.rank() as u32) << 8,
        }
    }
}

/// [`PiAttr::quiet_key`] of any `Dl` attribute.
pub const QUIET_DL: u32 = u32::MAX;

/// `waiter <= owner` on two [`PiAttr::quiet_key`]s; false if either is `Dl`.
/// `owner + 1` wraps to 0 for a `Dl` owner; a `Dl` waiter (`u32::MAX`) is
/// below no `owner + 1` (`Stop` is 1024).
#[inline(always)]
pub const fn quiet_le(waiter: u32, owner: u32) -> bool {
    waiter < owner.wrapping_add(1)
}

impl Ord for PiAttr {
    /// `a > b` iff `a` is more urgent than `b`.
    fn cmp(&self, o: &Self) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        match self.rank().cmp(&o.rank()) {
            Ordering::Equal => match (*self, *o) {
                (PiAttr::Rt { prio: a }, PiAttr::Rt { prio: b }) => b.cmp(&a),
                (PiAttr::Fair { prio: a }, PiAttr::Fair { prio: b }) => b.cmp(&a),
                (PiAttr::Dl { deadline_ns: a }, PiAttr::Dl { deadline_ns: b }) => b.cmp(&a),
                _ => Ordering::Equal,
            },
            r => r,
        }
    }
}

impl PartialOrd for PiAttr {
    fn partial_cmp(&self, o: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
