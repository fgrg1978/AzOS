// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signals as native stops, shared by in-kernel `kill` and the ring-3 runtime.
//! `SIGKILL` cannot be caught, so it forces. Every other signal asks.
//! `SIGTERM` and `SIGKILL` stay untagged. Any other signal stores its number
//! in the reason tag, and the reverse map reads that tag back out.

use crate::sig::{SIGKILL, SIGTERM};
use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST};

/// `KILL_FORCE` for `SIGKILL`, `KILL_REQUEST` for every other signal.
pub const fn how_of(sig: u64) -> u64 {
    if sig == SIGKILL { KILL_FORCE } else { KILL_REQUEST }
}

/// Stop reason for `sig`. Callers pass 1..=64.
pub const fn reason_of(sig: u64) -> StopReason {
    if sig == SIGKILL || sig == SIGTERM {
        StopReason::OPERATOR
    } else {
        StopReason::OPERATOR.with_tag(sig as u8)
    }
}

/// Signal reported for `reason`. A nonzero tag is the signal. Tag 0 is
/// `SIGKILL` when `forced`, and `SIGTERM` when the stop was only a request.
pub const fn signal_of(reason: StopReason, forced: bool) -> u32 {
    match reason.tag() {
        0 if forced => SIGKILL as u32,
        0 => SIGTERM as u32,
        t => t as u32,
    }
}
