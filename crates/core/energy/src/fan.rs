// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Duty comes from a `cooling-levels` table, 0..=255. The supply switch and the tachometer are optional. Trip maps name a state. The step governor moves that state, and hysteresis applies only on the way down. A lost sensor forces the deepest mapped state.
//! Duty 0 cuts a switched supply. PWM at 0% still powers the board, and many 4-wire fans keep a minimum speed. RPM is `pulses * 60000 / (ppr * window_ms)`. No pulse for `stall_ms` while the fan is driven is a stall, and degrade stays at least cautious. Pulses, or a command that turns the fan off, clear it.

/// Fans one [`crate::thermal::Thermal`] holds.
pub const MAX_FANS: usize = 4;
/// Entries of a duty table.
pub const MAX_LEVELS: usize = 8;
/// The duty of a fan at full speed (the `cooling-levels` scale).
pub const DUTY_FULL: u8 = 255;

/// Why a duty table was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FanFault {
    /// An empty table.
    NoLevels,
    /// More than [`MAX_LEVELS`] entries.
    TooManyLevels,
    /// A higher state with a lower duty: more heat would slow the fan.
    Falling,
}

/// Duty table, tachometer, and whether the supply can be switched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FanSpec {
    levels: [u8; MAX_LEVELS],
    n_levels: u8,
    /// Tachometer pulses per revolution; 0 = no tachometer.
    pub ppr: u8,
    /// The fan's supply is switched (cut while the duty is 0).
    pub supply: bool,
}

/// Duty to apply, and whether the supply stays on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FanOut {
    /// Duty, 0..=[`DUTY_FULL`].
    pub duty: u8,
    /// Supply on. Always true for a fan without a switched supply.
    pub power: bool,
}

impl FanOut {
    /// True when the fan is actually driven: nonzero duty, and the supply is on.
    pub const fn on(&self) -> bool {
        self.duty != 0 && self.power
    }
}

impl FanSpec {
    /// No table.
    pub const EMPTY: Self = Self { levels: [0; MAX_LEVELS], n_levels: 0, ppr: 0, supply: false };

    /// A fan whose state `i` runs at duty `levels[i]`.
    pub fn new(levels: &[u8], ppr: u8, supply: bool) -> Result<Self, FanFault> {
        if levels.is_empty() {
            return Err(FanFault::NoLevels);
        }
        if levels.len() > MAX_LEVELS {
            return Err(FanFault::TooManyLevels);
        }
        if levels.windows(2).any(|w| w[1] < w[0]) {
            return Err(FanFault::Falling);
        }
        let mut s = Self { ppr, supply, ..Self::EMPTY };
        s.levels[..levels.len()].copy_from_slice(levels);
        s.n_levels = levels.len() as u8;
        Ok(s)
    }

    /// The duty table.
    pub fn levels(&self) -> &[u8] {
        &self.levels[..self.n_levels as usize]
    }

    /// The deepest state.
    pub fn max_state(&self) -> u8 {
        self.n_levels.saturating_sub(1)
    }

    /// Command for `state`, clamped into the table.
    pub fn output(&self, state: u8) -> FanOut {
        let duty = self.levels().get(state.min(self.max_state()) as usize).copied().unwrap_or(0);
        let power = !self.supply || duty != 0 || cfg!(feature = "fan-powercut-canary");
        FanOut { duty, power }
    }
}

/// RPM from `pulses` over `window_ms` at `ppr` pulses per revolution. `None` if there is no tachometer or the window is empty.
#[cfg(feature = "fan-tach")]
pub fn rpm(pulses: u32, ppr: u8, window_ms: u64) -> Option<u32> {
    if ppr == 0 || window_ms == 0 {
        return None;
    }
    let per_rev = if cfg!(feature = "fan-tach-canary") { 1 } else { ppr as u64 };
    Some((pulses as u64 * 60_000 / (per_rev * window_ms)).min(u32::MAX as u64) as u32)
}

/// What a tachometer read changed.
#[cfg(feature = "fan-tach")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TachChange {
    /// Nothing.
    None,
    /// The fan was driven and gave no pulse for the stall time.
    Stalled,
    /// A stalled fan gave pulses again.
    Spinning,
    /// A stalled fan was commanded off. Silence is then expected, so the stall is dropped.
    Cleared,
}

/// A fan's tachometer state between reads.
#[cfg(feature = "fan-tach")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tach {
    last_ms: Option<u64>,
    /// Start of the run of driven windows with no pulse.
    quiet_since: Option<u64>,
    rpm: Option<u32>,
    stalled: bool,
}

#[cfg(feature = "fan-tach")]
impl Tach {
    /// Never read.
    pub const NEW: Self = Self { last_ms: None, quiet_since: None, rpm: None, stalled: false };

    /// `pulses` since the previous read, for a fan that was `driven`. The first call only opens the window.
    pub fn sample(&mut self, driven: bool, pulses: u32, ppr: u8, now_ms: u64, stall_ms: u32) -> TachChange {
        let Some(last) = self.last_ms.replace(now_ms) else {
            return TachChange::None;
        };
        self.rpm = rpm(pulses, ppr, now_ms.saturating_sub(last));
        if pulses != 0 {
            self.quiet_since = None;
            if self.stalled {
                self.stalled = false;
                return TachChange::Spinning;
            }
            return TachChange::None;
        }
        if !driven {
            // Powered off, so silence is normal. The stall timer starts over once the fan is driven again.
            self.quiet_since = None;
            if self.stalled {
                self.stalled = false;
                return TachChange::Cleared;
            }
            return TachChange::None;
        }
        let since = *self.quiet_since.get_or_insert(last);
        let stall = !cfg!(feature = "fan-stall-canary") && now_ms.saturating_sub(since) >= stall_ms as u64;
        if stall && !self.stalled {
            self.stalled = true;
            return TachChange::Stalled;
        }
        TachChange::None
    }

    /// The speed over the last window, if any was measured.
    pub fn rpm(&self) -> Option<u32> {
        self.rpm
    }

    /// Stalled since the last [`TachChange::Stalled`].
    pub fn stalled(&self) -> bool {
        self.stalled
    }
}
