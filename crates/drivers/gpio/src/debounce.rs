// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Leading-edge debounce for the e-stop. The latch is fail-safe and the switch cannot clear it, so the first active sample is a press with no wait. A release has to stay inactive for the whole window before another press. A spike already gone at the sample is not one. `now` and the window are the caller's unit.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Released and stable: the next active sample is a press.
    Released,
    Pressed,
    /// Inactive since `since`, but not yet for the whole window.
    Releasing { since: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Quiet,
    /// A new press: the caller stops and records.
    Press,
}

#[derive(Clone, Copy, Debug)]
pub struct Debounce {
    window: u64,
    state: State,
}

impl Debounce {
    /// Start released. `window` is how long a release must stay quiet before another press counts.
    /// A switch already held on the first sample is still a press. There is no edge to wait for, and arming it should stop.
    pub const fn new(window: u64) -> Self {
        Self { window, state: State::Released }
    }

    pub fn observe(&mut self, now: u64, active: bool) -> Step {
        match (self.state, active) {
            (State::Released, true) => {
                self.state = State::Pressed;
                Step::Press
            }
            (State::Released, false) => Step::Quiet,
            // Same press. Still held, or it bounced before the window elapsed.
            (State::Pressed, true) | (State::Releasing { .. }, true) => {
                self.state = State::Pressed;
                Step::Quiet
            }
            (State::Pressed, false) => {
                self.state = if self.window == 0 { State::Released } else { State::Releasing { since: now } };
                Step::Quiet
            }
            (State::Releasing { since }, false) => {
                if now.wrapping_sub(since) >= self.window {
                    self.state = State::Released;
                }
                Step::Quiet
            }
        }
    }

    /// When to sample next. A release finishes only if a sample lands at or after the end of its window. `None` when nothing is pending.
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Releasing { since } => Some(since.wrapping_add(self.window)),
            _ => None,
        }
    }

    /// Pressed, including a release that has not finished its quiet window.
    pub fn pressed(&self) -> bool {
        !matches!(self.state, State::Released)
    }
}

/// Kill-switch line. Polarity comes from the tree.
#[derive(Clone, Copy, Debug)]
pub struct Switch {
    active_low: bool,
    debounce: Debounce,
}

impl Switch {
    /// Start released. Low is the press when `active_low` is set, otherwise high. `window` is the quiet time between two presses.
    pub const fn new(active_low: bool, window: u64) -> Self {
        Self { active_low, debounce: Debounce::new(window) }
    }

    /// Level at `now`. Only `0` and `1` count. A negative value is a refused read, not a sample.
    pub fn sample(&mut self, now: u64, level: i32) -> Step {
        if level < 0 {
            return Step::Quiet;
        }
        self.debounce.observe(now, (level == 0) == self.active_low)
    }

    /// End of an open release window. `None` when the line is idle or still held.
    pub fn deadline(&self) -> Option<u64> {
        self.debounce.deadline()
    }

    pub fn pressed(&self) -> bool {
        self.debounce.pressed()
    }
}
