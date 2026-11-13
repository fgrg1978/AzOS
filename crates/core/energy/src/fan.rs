// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fans as cooling devices of the thermal zones: a duty table, an optional
//! supply switch and an optional tachometer.
//!
//! A fan is a cooling device as a performance domain is: a zone's trips name it in
//! their cooling maps (`<&fan min max>`, [`crate::thermal::FanMap`]) and the
//! step governor of [`crate::thermal`] moves its **state**; the state indexes
//! the duty table (the device tree's `cooling-levels`, 0..=255 of the PWM
//! period). Several `active` trips at rising temperatures, each mapping a
//! higher state, are the temperature-to-duty curve, and each trip's hysteresis
//! is the curve's on the way down. A zone whose sensor is lost runs its fans at
//! the deepest state its maps allow.
//!
//! * **Supply.** A fan with a switched supply (`fan-supply`) has it cut while
//!   its duty is 0: a stopped fan then draws nothing, where a PWM held at 0 %
//!   still powers the fan's electronics (and many 4-wire fans keep a minimum
//!   speed at 0 %). Every cut and every restore is a record.
//! * **Tachometer** (cargo feature `fan-tach`). RPM is the pulses counted over
//!   the window between two reads, `pulses * 60000 / (ppr * window_ms)`. A fan
//!   commanded on that gives no pulse for `stall_ms` is **stalled**: recorded,
//!   and the degrade level holds at least cautious until it spins again (the
//!   cooling the active trip asked for is not there). Pulses clear a stall,
//!   and so does commanding the fan off (duty 0, or its supply cut: no pulse
//!   is expected then); driven again, the stall time starts over.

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

/// What a fan is: its duty table, its tachometer and its supply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FanSpec {
    levels: [u8; MAX_LEVELS],
    n_levels: u8,
    /// Tachometer pulses per revolution; 0 = no tachometer.
    pub ppr: u8,
    /// The fan's supply is switched (cut while the duty is 0).
    pub supply: bool,
}

/// What a fan is told: a duty and whether its supply is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FanOut {
    /// Duty, 0..=[`DUTY_FULL`].
    pub duty: u8,
    /// Supply on. Always true for a fan without a switched supply.
    pub power: bool,
}

impl FanOut {
    /// The fan is driven: some duty, and power.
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

    /// What the fan is told in `state` (clamped to the table).
    pub fn output(&self, state: u8) -> FanOut {
        let duty = self.levels().get(state.min(self.max_state()) as usize).copied().unwrap_or(0);
        let power = !self.supply || duty != 0 || cfg!(feature = "fan-powercut-canary");
        FanOut { duty, power }
    }
}

/// Revolutions per minute from `pulses` counted over `window_ms` by a
/// tachometer giving `ppr` pulses per revolution. `None` with no tachometer
/// or no window.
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
    /// A stalled fan was commanded off: the stall is no longer known.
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

    /// A read at `now_ms`: `pulses` since the last one, during which the fan
    /// was `driven` (some duty and power). The first read only opens the
    /// window.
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
            // Off: no pulse is expected, so a stall says nothing more. Driven
            // again, the stall time starts over.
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
