// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Channels the kernel's stop holds, for the PWM backends whose duty write is
//! one store (the simulation and the VF2 module). The K1 keeps the same state
//! in `pwm_k1::ChanState`, next to its cached configuration.
//!
//! `pwm_set_duty_pct_panic` (the panic handler and the motor safe-state drive)
//! writes the duty with no lock. A writer that has already passed its checks
//! can store its own duty afterwards and drive the actuator again. The stop
//! holds the channel at its duty. A command that would change it is refused
//! until [`ChanHold::release`] (the operator's signed release). A command at
//! the held duty is allowed.
//!
//! Same close as `azos_drv_gpio::hold`. The stop publishes the hold, fences,
//! then writes. A writer checks, writes, fences, and checks again, putting
//! the held duty back if the hold arrived in between.

use core::sync::atomic::{fence, AtomicU32, Ordering};

use crate::pwm::PWM_MAX_CHANNELS;

/// A channel that is not held.
const FREE: u32 = u32::MAX;

/// Duty percent each channel is held at, or [`FREE`].
pub struct ChanHold {
    pct: [AtomicU32; PWM_MAX_CHANNELS],
}

impl ChanHold {
    pub const fn new() -> ChanHold {
        ChanHold { pct: [const { AtomicU32::new(FREE) }; PWM_MAX_CHANNELS] }
    }

    /// Hold `ch` at `pct` percent (clamped to 100), then fence. The caller
    /// writes the duty after this returns. `ch` is in range.
    pub fn hold(&self, ch: u32, pct: u32) {
        self.pct[ch as usize].store(pct.min(100), Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Lift the hold on `ch`. The duty stays until a later command.
    pub fn release(&self, ch: u32) {
        if let Some(c) = self.pct.get(ch as usize) {
            c.store(FREE, Ordering::SeqCst);
        }
    }

    /// Duty percent `ch` is held at. `None` when it is free.
    pub fn held(&self, ch: u32) -> Option<u32> {
        match self.pct.get(ch as usize)?.load(Ordering::SeqCst) {
            FREE => None,
            p => Some(p),
        }
    }

    /// Would `pct` percent move a held `ch`?
    pub fn refuses(&self, ch: u32, pct: u32) -> bool {
        matches!(self.held(ch), Some(h) if h != pct.min(100))
    }

    /// Fence, then the duty a stop held `ch` at if one landed after the
    /// caller's checks. The caller writes that duty back.
    pub fn held_after(&self, ch: u32) -> Option<u32> {
        fence(Ordering::SeqCst);
        self.held(ch)
    }
}
