// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU8, Ordering};

static LEVEL: AtomicU8 = AtomicU8::new(0);

pub fn shim_set_level(l: u8) { LEVEL.store(l, Ordering::Relaxed); }

pub mod cap {
    use super::*;
    pub fn degrade_level() -> u8 { LEVEL.load(Ordering::Relaxed) }
    pub const DEGRADE_LEVEL_FULL: u8 = 0; // `azos_caps::cap` level numbers, which `safety.rs` checks against `azos_degrade_policy` at compile time
    pub const DEGRADE_LEVEL_CAUTIOUS: u8 = 1;
    pub const DEGRADE_LEVEL_SLOW: u8 = 2;
    pub const DEGRADE_LEVEL_CONTAINED: u8 = 3;
    pub const DEGRADE_LEVEL_MAX: u8 = DEGRADE_LEVEL_CONTAINED;
}
