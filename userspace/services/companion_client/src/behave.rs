// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which layer drives, and at what speed. No syscalls. The kernel's safety cap and RC override are not here.
//! L2 while the companion command is fresh, else L3 while the session is up. L1 only limits those. If nothing asks, nothing is published, and the drivetrain watchdog stops the wheels.

/// A reading closer than this stops the robot, in mm.
pub const OBSTACLE_STOP_MM: u16 = 150;
/// Closer than this, L1 limits the command to a right turn, in mm.
pub const OBSTACLE_TURN_MM: u16 = 400;
/// L1's turn limit: left wheel forward, right wheel slow, percent.
pub const TURN: (i32, i32) = (60, 20);
/// Exploring: slow and straight, percent per wheel.
pub const EXPLORE: (i32, i32) = (30, 30);
/// How long a companion command still drives, in ms.
pub const REMOTE_MAX_AGE_MS: u64 = 2_000;
/// Differential-drive actuator type (`companion_protocol::ACT_DIFF_DRIVE`).
pub const ACTUATOR_DIFF_DRIVE: u8 = 0;
/// How long a prediction of the next command still biases L1, in ms.
pub const PREDICT_MAX_AGE_MS: u64 = 500;
/// Predictions below this confidence are ignored.
pub const PREDICT_MIN_CONFIDENCE: u8 = 128;
/// Extra turn-away distance when the prediction is a stop or a reverse, in mm.
pub const PREDICT_OBSTACLE_MARGIN_MM: u16 = 300;
/// Extra turn-away distance when the wheels differ by at least [`PREDICT_TURN_DELTA`], in mm.
pub const PREDICT_TURN_MARGIN_MM: u16 = 150;
/// Wheel-percent gap that makes a prediction a turn.
pub const PREDICT_TURN_DELTA: i32 = 30;

/// Layers CONFIG.INI enables (`behavior_l1_enabled` through `_l3_`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layers {
    pub avoid: bool,
    pub remote: bool,
    pub explore: bool,
}

impl Layers {
    /// Every layer on. Host tests use this.
    #[cfg(test)]
    pub const ALL: Layers = Layers { avoid: true, remote: true, explore: true };
    /// Kernel switches unreadable: only the layer that brakes or limits, so nothing drives.
    pub const AVOID_ONLY: Layers = Layers { avoid: true, remote: false, explore: false };
}

/// A verdict that had been arriving, then missing for [`crate::containment::VERDICT_LOSS_MS`].
/// A model that never answered is a stop, not a loss. Fires once per stretch.
#[derive(Clone, Copy, Debug, Default)]
pub struct VerdictWatch {
    had: bool,
    missing_since: Option<u64>,
    reported: bool,
}

impl VerdictWatch {
    pub const fn new() -> Self {
        Self { had: false, missing_since: None, reported: false }
    }

    /// `true` once the verdict has been missing long enough.
    pub fn step(&mut self, ml: Ml, now_ms: u64) -> bool {
        if ml != Ml::Missing {
            self.had |= matches!(ml, Ml::Go | Ml::Turn | Ml::Stop);
            self.missing_since = None;
            self.reported = false;
            return false;
        }
        if !self.had {
            return false;
        }
        let since = *self.missing_since.get_or_insert(now_ms);
        let lost = !self.reported && now_ms.saturating_sub(since) >= crate::containment::VERDICT_LOSS_MS;
        self.reported |= lost;
        lost
    }
}

/// Nothing arrived since `last_rx_ms`: the session is lost. An open socket is not a session.
pub fn rx_silent(now_ms: u64, last_rx_ms: u64) -> bool {
    if cfg!(feature = "rx-silence-canary") {
        return false;
    }
    now_ms.saturating_sub(last_rx_ms) > crate::containment::LINK_RX_SILENCE_MS
}

/// The companion's latest drive command, and when it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Remote {
    pub left: i32,
    pub right: i32,
    pub at_ms: u64,
}

impl Remote {
    /// A stop at `now_ms` after an e-stop. Clearing the latch does not resume the old command.
    pub const fn stop(now_ms: u64) -> Remote {
        Remote { left: 0, right: 0, at_ms: now_ms }
    }
}

/// The inference verdict for this cycle, as L1 acts on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ml {
    /// No model is asked: no inference endpoint, or no rangefinder reading to build an input from.
    #[default]
    Off,
    Go,
    Turn,
    Stop,
    /// A verdict was due and none came. L1 stops.
    Missing,
}

/// The companion's prediction of its next command, and how sure it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Predict {
    pub left: i32,
    pub right: i32,
    pub confidence: u8,
    pub at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bias {
    None,
    Obstacle,
    Turn,
}

impl Predict {
    /// A `PKT_PREDICT` payload: diff-drive percents plus one confidence byte. `None` otherwise, including an emergency (`flags & 0x01`).
    pub fn decode(payload: &[u8], now_ms: u64) -> Option<Predict> {
        let n = *payload.get(1)? as usize;
        let flags = *payload.get(2)?;
        if payload[0] != ACTUATOR_DIFF_DRIVE || n < 2 || payload.len() != 3 + 2 * n + 1 || flags & 0x01 != 0 {
            return None;
        }
        let wheel = |k: usize| i16::from_le_bytes([payload[3 + 2 * k], payload[4 + 2 * k]]) as i32;
        Some(Predict { left: wheel(0), right: wheel(1), confidence: payload[payload.len() - 1], at_ms: now_ms })
    }

    fn bias(&self, now_ms: u64) -> Bias {
        if self.confidence < PREDICT_MIN_CONFIDENCE || now_ms.saturating_sub(self.at_ms) > PREDICT_MAX_AGE_MS {
            return Bias::None;
        }
        if self.left <= 0 && self.right <= 0 {
            Bias::Obstacle
        } else if self.left > 0 && self.right > 0 && (self.left - self.right).abs() >= PREDICT_TURN_DELTA {
            Bias::Turn
        } else {
            Bias::None
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inputs {
    pub now_ms: u64,
    /// Front rangefinder, mm. `None` when this cycle has no reading.
    pub front_mm: Option<u16>,
    pub right_mm: Option<u16>,
    pub remote: Option<Remote>,
    pub session_up: bool,
    pub ml: Ml,
    pub predict: Option<Predict>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Winner {
    Avoid,
    Remote,
    Explore,
}

/// Percent per wheel, and the layer that chose it. `None` when nothing was asked.
/// L1 only bounds an upstream command: no faster, and never the other way. It never starts motion on its own.
#[cfg(test)]
pub fn arbitrate(layers: Layers, i: &Inputs) -> Option<((i32, i32), Winner)> {
    decide(layers, i).command
}

pub struct Decision {
    pub limit: Option<(i32, i32)>,
    pub command: Option<((i32, i32), Winner)>,
}

pub fn decide(layers: Layers, i: &Inputs) -> Decision {
    let source = upstream(layers, i);
    let bias = i.predict.map_or(Bias::None, |p| p.bias(i.now_ms));
    let limit = layers.avoid.then(|| avoid(i, bias)).flatten();
    if cfg!(feature = "l1-start-canary") && source.is_none() {
        return Decision { limit, command: layers.avoid.then(|| avoid(i, Bias::None)).flatten().map(|c| (c, Winner::Avoid)) };
    }
    let command = source.map(|(asked, winner)| {
        let cmd = match limit {
            Some(limit) if cfg!(feature = "l1-raise-canary") => limit,
            Some(limit) => bounded(limit, asked),
            None => asked,
        };
        (cmd, if cmd == asked { winner } else { Winner::Avoid })
    });
    Decision { limit, command }
}

/// A wheel that would reverse stops the whole command. A spin must not become motion forward.
fn bounded(limit: (i32, i32), asked: (i32, i32)) -> (i32, i32) {
    let reverses = |f: i32, b: i32| f != 0 && b != 0 && (f > 0) != (b > 0);
    if reverses(limit.0, asked.0) || reverses(limit.1, asked.1) {
        return (0, 0);
    }
    (under(limit.0, asked.0), under(limit.1, asked.1))
}

fn under(limit: i32, asked: i32) -> i32 {
    if limit == 0 || asked == 0 || (limit > 0) != (asked > 0) {
        0
    } else {
        limit.signum() * limit.abs().min(asked.abs())
    }
}

/// The companion's fresh command, or exploring while the session is up.
fn upstream(layers: Layers, i: &Inputs) -> Option<((i32, i32), Winner)> {
    if layers.remote {
        if let Some(r) = i.remote {
            if i.now_ms.saturating_sub(r.at_ms) <= REMOTE_MAX_AGE_MS {
                return Some(((r.left.clamp(-100, 100), r.right.clamp(-100, 100)), Winner::Remote));
            }
        }
    }
    if layers.explore && i.session_up {
        return Some((EXPLORE, Winner::Explore));
    }
    None
}

/// The more cautious of the rangefinders and the model's verdict. A stop beats a turn. A bound, not a command.
fn avoid(i: &Inputs, bias: Bias) -> Option<(i32, i32)> {
    let near = [i.front_mm, i.right_mm].into_iter().flatten().min();
    let margin = match bias {
        Bias::None => 0,
        Bias::Obstacle => PREDICT_OBSTACLE_MARGIN_MM,
        Bias::Turn => PREDICT_TURN_MARGIN_MM,
    };
    let turn_below = OBSTACLE_TURN_MM.saturating_add(margin);
    if matches!(i.ml, Ml::Stop | Ml::Missing) || near.is_some_and(|d| d < OBSTACLE_STOP_MM) {
        return Some((0, 0));
    }
    if i.ml == Ml::Turn || i.front_mm.is_some_and(|f| f < turn_below) {
        return Some(TURN);
    }
    None
}

/// A reading this cycle may act on. A failed read leaves the last distance, which is not a reading. 0 is none.
pub fn range_reading(raw: u16, fresh: bool) -> Option<u16> {
    if cfg!(feature = "range-stale-canary") {
        return (raw != 0).then_some(raw);
    }
    (fresh && raw != 0).then_some(raw)
}
