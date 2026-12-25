// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whether the barometer's answers can be used, kept by the host between reads. A faulty one gives no reading, and the
//! first fault of an episode is recorded (`Rule::SensorFault`).

use super::chip::{BaroData, Fault};
use azos_decision::{Rule, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Good,
    /// The last reading was outside what the part measures. The next one inside clears it.
    OutOfRange,
    /// The calibration cannot be the part's: no reading until the chip is probed again, whatever it computes to.
    Uncalibrated,
}

impl Health {
    /// Take one conversion of the chip at `place` (bus and address): the reading a consumer may see.
    pub fn admit(&mut self, r: Result<BaroData, Fault>, place: u32) -> Option<BaroData> {
        let (next, why, value) = match r {
            _ if *self == Health::Uncalibrated => return None,
            Ok(d) => {
                *self = Health::Good;
                return Some(d);
            }
            Err(Fault::Calibration) => (Health::Uncalibrated, 1, 0),
            Err(Fault::OutOfRange(pa)) => (Health::OutOfRange, 2, pa),
        };
        if *self != next {
            *self = next;
            azos_decision::record(Rule::SensorFault, Verdict::Refuse, place, [why, value as u64, 0]);
        }
        None
    }
}
