// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only the kernel calls the ring-3 chip endpoint and records sets before writing. Other tasks use `Clock`.
//! UTC seconds from 1970. Lost time: `NOT_READY`. Chip or bus failure: `FAULT`. Unrepresentable time: `BAD_ARGUMENT`.

use crate::outcome::Out;
use azos_idl::azos_interface;

/// The interface id (ASCII "RTCD").
pub const RTC_CHIP_ID: u32 = 0x5254_4344;

/// The endpoint a topology row declares for this object.
pub const ENDPOINT: &str = "endpoint.rtc";

/// The endpoint grant without its `endpoint.` prefix.
pub const ENDPOINT_NAME: &str = "rtc";

#[azos_interface(id = 0x5254_4344, level = 1, words = 4)]
pub trait RtcChip {
    /// The chip's time. The chip's own verdict when it has none to give.
    #[idempotent]
    fn read(&mut self) -> Out<u64>;
    /// Set the chip; it counts on from the instant of the write.
    #[idempotent]
    fn set(&mut self, unix_secs: u64) -> Out<()>;
}

/// Named reads are declared observing for the kernel's containment check.
/// New and unlisted operations default to acting.
pub const OBSERVING_OPS: &[&str] = &["read"];

/// Treat a request as observational only when it names RTC_CHIP_ID and an op from [`OBSERVING_OPS`].
pub fn request_observes(h: u64) -> bool {
    azos_idl::header_id(h) == RTC_CHIP_ID
        && RtcChipIdl::OPS.iter().any(|o| o.op == azos_idl::header_op(h) && OBSERVING_OPS.contains(&o.name))
}
