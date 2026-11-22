// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pins the board controller keeps for the kernel. Thermal drives the fan
//! supply and reads the tachometer. A `Gpio` endpoint never reaches a claimed
//! pin, whatever capability its holder has.
//!
//! Claimed once, at probe, and not given back.

use core::sync::atomic::{AtomicU64, Ordering};

static CLAIMED: AtomicU64 = AtomicU64::new(0);

/// Take `pin`. `false` if it does not fit in the mask, or someone already has it.
pub fn claim(pin: u32) -> bool {
    let Some(bit) = 1u64.checked_shl(pin) else {
        return false;
    };
    CLAIMED.fetch_or(bit, Ordering::AcqRel) & bit == 0
}

/// Whether a kernel service already holds `pin`.
pub fn claimed(pin: u32) -> bool {
    1u64.checked_shl(pin).is_some_and(|bit| CLAIMED.load(Ordering::Acquire) & bit != 0)
}
