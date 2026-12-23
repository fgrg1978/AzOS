// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The hardware watchdog while the machine goes down: the timer interrupt stops kicking it, a power-off stops the count,
//! and a power-off the firmware refuses starts it again.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub struct PowerDown {
    closing: AtomicBool,
    kicking: AtomicBool,
    rearm_ms: AtomicU32,
}

/// Looks at a kick under way on hart 0 before [`PowerDown::close`] goes on without it: a few register writes there.
pub const KICK_LOOKS: u32 = 100_000;

impl PowerDown {
    pub const fn new() -> Self {
        Self { closing: AtomicBool::new(false), kicking: AtomicBool::new(false), rearm_ms: AtomicU32::new(0) }
    }

    /// Hart 0's timer interrupt. Not run once the machine goes down, whichever CPU asked for it.
    #[inline(always)]
    pub fn kick(&self, kick: impl FnOnce()) {
        self.kicking.store(true, Ordering::SeqCst);
        if !self.closing.load(Ordering::SeqCst) {
            kick();
        }
        self.kicking.store(false, Ordering::Release);
    }

    /// No kick runs after this: a reset that hangs is ended by the watchdog, and a kick does not start one that was stopped.
    pub fn close(&self, mut wait: impl FnMut()) {
        self.closing.store(true, Ordering::SeqCst);
        for _ in 0..KICK_LOOKS {
            if !self.kicking.load(Ordering::SeqCst) {
                break;
            }
            wait();
        }
    }

    /// The power goes: stop a count armed for `armed_ms`, and keep that for [`Self::refused`].
    pub fn stop(&self, armed_ms: u32, disarm: impl FnOnce()) {
        if armed_ms != 0 {
            self.rearm_ms.store(armed_ms, Ordering::Release);
            disarm();
        }
    }

    /// The firmware did not cut the power. Nothing kicks the count, so it ends the machine that stayed on.
    pub fn refused(&self, arm: impl FnOnce(u32)) {
        match self.rearm_ms.swap(0, Ordering::AcqRel) {
            0 => {}
            ms => arm(ms),
        }
    }
}
