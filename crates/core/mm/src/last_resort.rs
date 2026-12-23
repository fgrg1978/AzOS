// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's last resort when the pressure service is late or dead: one fixed rule, no score.
//! Pressure is on while a live Domain of the service's list is at `Critical`. Once it has been on for the
//! deadline and the service has neither asked a Domain to shrink nor ended one for as long, the kernel ends
//! the listed Domain with the largest stalled share, the most expendable first on a tie, and then waits a
//! whole deadline again. A Domain off the list is never a candidate: the caller passes listed ones only.

use core::sync::atomic::{AtomicU64, Ordering};

/// One live Domain of the list, in the list's order (most expendable first).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Victim {
    /// Its level is `Critical`.
    pub critical: bool,
    /// The stalled share of its last window, per mille.
    pub stall: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// No listed Domain is pressed.
    Quiet,
    /// Pressed, and the service still has time.
    Wait,
    /// End the victim at this index of the slice.
    End(usize),
}

/// Ticks of the clock the caller uses; 0 is "never".
static SERVICE_ACT: AtomicU64 = AtomicU64::new(0);

/// The pressure service asked a Domain to shrink or ended one at `now`.
pub fn note_service_act(now: u64) {
    SERVICE_ACT.fetch_max(now, Ordering::AcqRel);
}

pub fn last_service_act() -> u64 {
    SERVICE_ACT.load(Ordering::Acquire)
}

/// The deadline in ms: the configured one, never shorter than the service's own wait plus one look of the
/// kernel, since a live service is silent for `trim_wait_ms` between asking and ending.
#[must_use]
pub fn deadline_ms(configured: u32, trim_wait_ms: u32, poll_ms: u32) -> u64 {
    u64::from(configured).max(u64::from(trim_wait_ms) + u64::from(poll_ms))
}

/// The state between looks.
#[derive(Debug, Default)]
pub struct Watch {
    pressed_since: Option<u64>,
    ended_at: u64,
    last_look: u64,
}

impl Watch {
    pub const fn new() -> Self {
        Self { pressed_since: None, ended_at: 0, last_look: 0 }
    }

    /// The service cannot answer now (the machine is frozen for a suspend): the silence so far does not count, and the deadline starts over at the next look that finds pressure.
    pub fn hold(&mut self) {
        if !cfg!(feature = "last-resort-hold-noop-canary") {
            self.pressed_since = None;
        }
    }

    /// One look at `now`. `service_act` is [`last_service_act`]; `deadline` is in the same ticks. A gap between looks of more than two deadlines (the machine slept, or this task was not run) restarts the deadline: the kernel cannot tell the service's silence from its own.
    pub fn look(&mut self, now: u64, deadline: u64, service_act: u64, victims: &[Victim]) -> Step {
        let gap = now.saturating_sub(core::mem::replace(&mut self.last_look, now));
        if gap > deadline.saturating_mul(2) && !cfg!(feature = "last-resort-gap-ignored-canary") {
            self.pressed_since = None;
        }
        if !victims.iter().any(|v| v.critical) {
            self.pressed_since = None;
            return Step::Quiet;
        }
        let since = *self.pressed_since.get_or_insert(now);
        let quiet_from = if cfg!(feature = "kernel-kills-while-service-alive-canary") { since } else { since.max(service_act) };
        if now.saturating_sub(quiet_from.max(self.ended_at)) < deadline {
            return Step::Wait;
        }
        let mut pick = 0;
        for (i, v) in victims.iter().enumerate() {
            if v.stall > victims[pick].stall {
                pick = i;
            }
        }
        self.ended_at = now;
        Step::End(pick)
    }
}
