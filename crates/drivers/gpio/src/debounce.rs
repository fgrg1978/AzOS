// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Leading-edge debounce for a switch sampled on its edges.
//!
//! The first active sample is a press, with no wait. The e-stop latch this
//! feeds is fail-safe, and the switch cannot clear it, so delaying the press
//! by a debounce window would only add latency. Linux `gpio-keys` does wait
//! out `debounce-interval` (5 ms when the tree omits it) before it reports a
//! key. The window here is on the way back to idle. After a press the line
//! has to read inactive for the whole window, with no active sample in
//! between, before a later active sample is a new press. Bounce on release,
//! or chatter while the button is held, stays one press.
//!
//! The sample is what kills a glitch. The caller reads the level while
//! handling the edge, so a spike that is already over looks inactive and is
//! not a press. An e-stop latches mechanically, and a real press is still
//! down long after the edge.
//!
//! `now` is the caller's monotonic unit. The kernel passes timebase ticks.
//! The window is in that same unit.

/// Where the switch is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Released and stable: the next active sample is a press.
    Released,
    /// Pressed: active on the last sample.
    Pressed,
    /// Read inactive since `since`, not yet for the whole window.
    Releasing { since: u64 },
}

/// What one sample meant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// Nothing new: the line is where it was, or a bounce.
    Quiet,
    /// A new press: the caller stops and records.
    Press,
}

/// The debounce state of one line.
#[derive(Clone, Copy, Debug)]
pub struct Debounce {
    window: u64,
    state: State,
}

impl Debounce {
    /// Start released. `window` is how long a release must stay quiet, in the
    /// caller's unit, before another press counts. Already active on the
    /// first sample is a press. A switch that is held down has no edge to
    /// wait for, and arming it should still stop.
    pub const fn new(window: u64) -> Self {
        Self { window, state: State::Released }
    }

    /// Fold in a sample taken at `now`.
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

    /// When to sample again even though no edge arrived. A release only
    /// completes on a sample at or after the end of its window. `None` if
    /// nothing is pending.
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Releasing { since } => Some(since.wrapping_add(self.window)),
            _ => None,
        }
    }

    /// Counts as pressed. That includes a release that has not yet stayed
    /// quiet for the whole window.
    pub fn pressed(&self) -> bool {
        !matches!(self.state, State::Released)
    }
}

/// Kill-switch line. Polarity comes from the tree. The task feeds samples here.
#[derive(Clone, Copy, Debug)]
pub struct Switch {
    active_low: bool,
    debounce: Debounce,
}

impl Switch {
    /// Start released. Low is the press when `active_low` is set, otherwise
    /// high. `window` is the quiet time required between two presses.
    pub const fn new(active_low: bool, window: u64) -> Self {
        Self { active_low, debounce: Debounce::new(window) }
    }

    /// Level sampled at `now`. `0` or `1` counts. A negative value means the
    /// controller refused the read, and that is not a sample.
    pub fn sample(&mut self, now: u64, level: i32) -> Step {
        if level < 0 {
            return Step::Quiet;
        }
        self.debounce.observe(now, (level == 0) == self.active_low)
    }

    /// End of an in-progress release window. `None` if the line is idle or held.
    pub fn deadline(&self) -> Option<u64> {
        self.debounce.deadline()
    }

    /// Down, or still inside the quiet time after a release.
    pub fn pressed(&self) -> bool {
        self.debounce.pressed()
    }
}
