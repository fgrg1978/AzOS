// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Armed and off the ground, in one word: a disarm that must not cut a flight looks and disarms in one step.

use core::sync::atomic::{AtomicU8, Ordering};

const REST: u8 = 0;
const GROUNDED: u8 = 1;
const AIRBORNE: u8 = 2;

pub struct ArmState(AtomicU8);

impl ArmState {
    pub const fn new() -> Self {
        Self(AtomicU8::new(REST))
    }

    pub fn is_armed(&self) -> bool {
        self.0.load(Ordering::Acquire) != REST
    }

    pub fn is_airborne(&self) -> bool {
        self.0.load(Ordering::Acquire) == AIRBORNE
    }

    /// Armed, on the ground. `false`: it was armed already, and nothing changed.
    pub fn arm(&self) -> bool {
        self.0.compare_exchange(REST, GROUNDED, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// The throttle left the ground's range. Whether the vehicle is in the air now: not when a disarm came first.
    pub fn take_off(&self) -> bool {
        !matches!(self.0.compare_exchange(GROUNDED, AIRBORNE, Ordering::AcqRel, Ordering::Acquire), Err(REST))
    }

    pub fn disarm(&self) {
        self.0.store(REST, Ordering::Release);
    }

    /// Disarm unless the vehicle is in the air. `false`: it is, and it flies on.
    pub fn disarm_grounded(&self) -> bool {
        !matches!(self.0.compare_exchange(GROUNDED, REST, Ordering::AcqRel, Ordering::Acquire), Err(AIRBORNE))
    }
}
