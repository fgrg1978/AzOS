// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A claimed channel stays claimed. A `Pwm` endpoint never writes one.

use core::sync::atomic::{AtomicU32, Ordering};

static CLAIMED: AtomicU32 = AtomicU32::new(0);

pub fn claim(ch: u32) -> bool {
    let Some(bit) = 1u32.checked_shl(ch) else {
        return false;
    };
    CLAIMED.fetch_or(bit, Ordering::AcqRel) & bit == 0
}

pub fn claimed_mask() -> u32 {
    CLAIMED.load(Ordering::Acquire)
}

pub fn claimed(ch: u32) -> bool {
    1u32.checked_shl(ch).is_some_and(|bit| claimed_mask() & bit != 0)
}
