// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pins of the board's controller a kernel service holds for itself: a fan's
//! supply switch and its tachometer input, which the thermal framework drives
//! and reads. A `Gpio` endpoint's acting op never reaches a claimed pin,
//! whatever capability its holder has.
//!
//! A claim is made once, at probe, and never released.

use core::sync::atomic::{AtomicU64, Ordering};

static CLAIMED: AtomicU64 = AtomicU64::new(0);

/// Claim pin `pin`. `false` when it is past the mask or claimed already.
pub fn claim(pin: u32) -> bool {
    let Some(bit) = 1u64.checked_shl(pin) else {
        return false;
    };
    CLAIMED.fetch_or(bit, Ordering::AcqRel) & bit == 0
}

/// Is pin `pin` claimed?
pub fn claimed(pin: u32) -> bool {
    1u64.checked_shl(pin).is_some_and(|bit| CLAIMED.load(Ordering::Acquire) & bit != 0)
}
