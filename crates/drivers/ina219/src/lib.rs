// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! INA219 power monitor, one source for both placements.

#![no_std]
#![forbid(unsafe_code)]

pub mod board;
pub mod chip;

pub use azos_devif::i2c::Row;
pub use chip::{Bus, Calibration, Ina219, INA219_POLL_HZ, POWER_DATA_SIZE};

// `SOURCE_HASH` / `SOURCE_MARKER`: fingerprint of this crate's source, printed by each host at start.
include!(concat!(env!("OUT_DIR"), "/chip_source.rs"));

use azos_devif::powermon::{self, PowerMon, PowerStats};
use azos_devif::{outcome, Out, Sample};

/// Published chip state for `PowerMon`. `acq_ns` is the host clock read right after the first register read behind it.
pub struct Monitor<'a> {
    pub chip: &'a Ina219,
    pub acq_ns: u64,
}

impl PowerMon for Monitor<'_> {
    /// `NOT_READY` while unconfigured: no data, never a fabricated battery.
    fn read(&mut self) -> Out<Sample> {
        let mut rec = [0u8; POWER_DATA_SIZE];
        if self.chip.read_power(&mut rec) != POWER_DATA_SIZE {
            return Out::err(outcome::NOT_READY);
        }
        Out::ok(powermon::sample(&rec, self.acq_ns))
    }

    fn stats(&mut self) -> Out<PowerStats> {
        Out::ok(PowerStats {
            samples: self.chip.sample_count(),
            failures: self.chip.read_failures(),
            configured: self.chip.is_initialized(),
            charge_ma_us: self.chip.charge_ma_us(),
        })
    }
}
