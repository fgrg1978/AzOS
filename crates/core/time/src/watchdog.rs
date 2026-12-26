// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which watchdog guards this boot: one decision, told by the boot line and by the power view
//! (`POLICY_STATE_WATCHDOG`). No hardware.

use azos_abi::power::{WATCHDOG_HARDWARE, WATCHDOG_NONE, WATCHDOG_SIMULATED};

/// The watchdog in force. A timeout is the armed one, after the backend's clamp, never the request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Armed {
    /// Nothing resets a hung machine: only the software watchdog runs.
    None,
    /// A hardware block, armed for this many ms.
    Hardware(u32),
    /// No hardware; a `wdt-sim` build keeps the keepalive of this timeout.
    Simulated(u32),
}

impl Armed {
    /// `hardware_ms` is what the backends armed (`None` when none was found); a backend that armed 0 ms armed nothing.
    pub fn decide(hardware_ms: Option<u32>, simulated: bool, timeout_ms: u32) -> Armed {
        match hardware_ms {
            Some(ms) if ms != 0 => Armed::Hardware(ms),
            _ if simulated && timeout_ms != 0 => Armed::Simulated(timeout_ms),
            _ => Armed::None,
        }
    }

    /// Armed timeout in ms, 0 for [`Armed::None`].
    pub fn ms(self) -> u32 {
        match self {
            Armed::None => 0,
            Armed::Hardware(ms) | Armed::Simulated(ms) => ms,
        }
    }

    /// The power view's word: `timeout_ms | kind << 32`, kind one of `WATCHDOG_*`.
    pub fn word(self) -> u64 {
        let kind = match self {
            Armed::None => WATCHDOG_NONE,
            Armed::Hardware(_) => WATCHDOG_HARDWARE,
            Armed::Simulated(_) => WATCHDOG_SIMULATED,
        };
        self.ms() as u64 | kind << 32
    }

    /// The inverse of [`Armed::word`]; an unknown kind or a zero timeout reads as [`Armed::None`].
    pub fn from_word(w: u64) -> Armed {
        match (w >> 32, w as u32) {
            (_, 0) => Armed::None,
            (WATCHDOG_HARDWARE, ms) => Armed::Hardware(ms),
            (WATCHDOG_SIMULATED, ms) => Armed::Simulated(ms),
            _ => Armed::None,
        }
    }
}
