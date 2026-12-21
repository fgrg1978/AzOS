// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Most urgent first: `Stop > Dl > Rt > Fair > Idle`.
//! Inside `Dl`, the earlier deadline. Inside `Rt` and `Fair`, the smaller `prio`.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiAttr {
    Idle,
    Fair { prio: u8 },
    Rt { prio: u8 },
    /// Absolute deadline, nanoseconds of the monotonic clock.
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

    #[inline]
    pub fn max_urgent(self, o: PiAttr) -> PiAttr {
        if o > self { o } else { self }
    }

    /// High byte is the rank, low byte is `255 - prio` for `Rt` and `Fair`. Same order as [`Ord`].
    /// `Dl` encodes as [`QUIET_DL`]. The deadline is known only on the reservation's hart, and [`quiet_le`] does not treat a `Dl` as quiet.
    #[inline]
    pub const fn quiet_key(self) -> u32 {
        match self {
            PiAttr::Dl { .. } => QUIET_DL,
            PiAttr::Rt { prio } | PiAttr::Fair { prio } => ((self.rank() as u32) << 8) | (255 - prio as u32),
            _ => (self.rank() as u32) << 8,
        }
    }
}

pub const QUIET_DL: u32 = u32::MAX;

/// Quiet-key `<=`. False when either side is `Dl`.
/// A `Dl` owner wraps `owner + 1` to 0. A `Dl` waiter is `u32::MAX`, and `owner + 1` never reaches it (`Stop` is 1024).
#[inline(always)]
pub const fn quiet_le(waiter: u32, owner: u32) -> bool {
    waiter < owner.wrapping_add(1)
}

impl Ord for PiAttr {
    /// Greater means more urgent.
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
