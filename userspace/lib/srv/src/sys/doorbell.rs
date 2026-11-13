// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A doorbell source: the consumer side of a shared ring.

use super::Port;
use azos_abi::call_error::PortError;
use azos_abi::cap::{targets::Shm, CapRef};
use azos_libsys as sys;

impl Port {
    /// Report the wakes of the word at `offset` of the region `region`.
    pub fn bind_doorbell(&self, region: CapRef<'_, Shm>, offset: u32, key: u64) -> Result<(), PortError> {
        sys::port::bind(self.cap.as_ref(), sys::port::Source::Doorbell { region, offset }, key)
    }
}
