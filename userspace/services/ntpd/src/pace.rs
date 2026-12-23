// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How long to wait between rounds: the poll interval once a round gave a measurement, else a retry that starts at
//! [`RETRY_FIRST_S`] and doubles up to the interval.

pub const RETRY_FIRST_S: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    failed_wait_s: u64,
}

impl Pace {
    pub const fn new() -> Self {
        Pace { failed_wait_s: RETRY_FIRST_S }
    }

    /// Seconds to wait after a round that did (`true`) or did not give a measurement.
    pub fn after(&mut self, measured: bool, interval_s: u64) -> u64 {
        if measured {
            self.failed_wait_s = RETRY_FIRST_S;
            return interval_s;
        }
        let wait = self.failed_wait_s.min(interval_s);
        self.failed_wait_s = self.failed_wait_s.saturating_mul(2).min(interval_s);
        wait
    }
}
