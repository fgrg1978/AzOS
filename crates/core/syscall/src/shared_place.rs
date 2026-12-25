// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The place programs of a Linux layer share in an open file (`FILE_CURSOR`, `NODE_SEEK`), for the runtime that hosts
//! one: a thread that registered a foreign entry. A native program keeps its own place and is told the call is not served.

use super::Place;
const NOT_SERVED: i64 = azos_abi::error::Status::Unsupported.to_syscall_ret();

/// Gate canary `shared-place-native-canary`: any caller is served.
pub fn served() -> bool {
    #[cfg(feature = "personality-foreign")]
    if azos_sched::foreign::current_entry() != 0 {
        return true;
    }
    cfg!(feature = "shared-place-native-canary")
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub use crate::linux_place::{read, seek, write};
#[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
pub fn read(_: u32, _: impl FnOnce(u64) -> i64) -> i64 { NOT_SERVED }
#[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
pub fn write(_: u32, _: impl FnOnce(Place) -> i64) -> i64 { NOT_SERVED }
#[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
pub fn seek(_: u32, _: i64, _: u32) -> i64 { NOT_SERVED }

/// `place` as the caller may name it, or the answer.
pub fn admit(place: Place) -> Result<Place, i64> {
    if place == Place::Cursor && !served() { Err(NOT_SERVED) } else { Ok(place) }
}
