// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use std::time::{SystemTime, UNIX_EPOCH};

use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;

pub const CLOCK_SET_AFTER_SECS: u64 = 1_767_225_600;

#[derive(Debug)]
pub struct DeviceTime;

impl TimeProvider for DeviceTime {
    fn current_time(&self) -> Option<UnixTime> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        (now.as_secs() >= CLOCK_SET_AFTER_SECS).then(|| UnixTime::since_unix_epoch(now))
    }
}
