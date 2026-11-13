// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PWM channels a kernel service holds for itself: a fan's channel, which the
//! thermal framework drives from its cooling state. A `Pwm` endpoint never
//! reaches a claimed channel, whatever capability its holder has: the
//! service's board object is the one writer.
//!
//! A claim is made once, at probe, and never released (the service lives as
//! long as the kernel).

use core::sync::atomic::{AtomicU32, Ordering};

static CLAIMED: AtomicU32 = AtomicU32::new(0);

/// Claim channel `ch`. `false` when it is past the mask or claimed already
/// (two fans named the same channel: the second gets nothing).
pub fn claim(ch: u32) -> bool {
    let Some(bit) = 1u32.checked_shl(ch) else {
        return false;
    };
    CLAIMED.fetch_or(bit, Ordering::AcqRel) & bit == 0
}

/// The channels claimed, one bit each.
pub fn claimed_mask() -> u32 {
    CLAIMED.load(Ordering::Acquire)
}

/// Is channel `ch` claimed?
pub fn claimed(ch: u32) -> bool {
    1u32.checked_shl(ch).is_some_and(|bit| claimed_mask() & bit != 0)
}
