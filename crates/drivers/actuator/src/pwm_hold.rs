// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `pwm_set_duty_pct_panic` writes with no lock. The stop holds the channel at its duty until the operator's signed [`ChanHold::release`]. A command at the held duty is allowed.
//! The stop publishes the hold, fences, then writes. A writer checks, writes, fences, and checks again, putting the held duty back if the hold arrived in between.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_common::order::device_mb;

use crate::pwm::PWM_MAX_CHANNELS;

const FREE: u32 = u32::MAX;

pub struct ChanHold {
    pct: [AtomicU32; PWM_MAX_CHANNELS],
}

impl ChanHold {
    pub const fn new() -> ChanHold {
        ChanHold { pct: [const { AtomicU32::new(FREE) }; PWM_MAX_CHANNELS] }
    }

    /// Store `pct` clamped to 100, then fence. Write the duty after this returns. Caller passes an in-range `ch`.
    pub fn hold(&self, ch: u32, pct: u32) {
        self.pct[ch as usize].store(pct.min(100), Ordering::SeqCst);
        device_mb();
    }

    /// Lift the hold on `ch`. The duty stays until a later command.
    pub fn release(&self, ch: u32) {
        if let Some(c) = self.pct.get(ch as usize) {
            c.store(FREE, Ordering::SeqCst);
        }
    }

    pub fn held(&self, ch: u32) -> Option<u32> {
        match self.pct.get(ch as usize)?.load(Ordering::SeqCst) {
            FREE => None,
            p => Some(p),
        }
    }

    pub fn refuses(&self, ch: u32, pct: u32) -> bool {
        matches!(self.held(ch), Some(h) if h != pct.min(100))
    }

    /// Fence, then any hold that landed after the caller's checks. The caller writes that duty back.
    pub fn held_after(&self, ch: u32) -> Option<u32> {
        device_mb();
        self.held(ch)
    }
}
