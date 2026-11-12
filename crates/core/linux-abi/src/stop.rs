// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signals as native stops, and back: the one table the in-kernel `kill` and
//! the ring-3 runtime both use. `SIGKILL` cannot be caught, so it forces; every
//! other signal asks. `SIGTERM` and `SIGKILL` are the operator's plain request
//! and force; any other signal is an operator's stop with its number in the
//! reason's tag, so the way back finds it.

use crate::sig::{SIGKILL, SIGTERM};
use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST};

/// The `how` of the native stop for signal `sig`.
pub const fn how_of(sig: u64) -> u64 {
    if sig == SIGKILL { KILL_FORCE } else { KILL_REQUEST }
}

/// The reason of the native stop for signal `sig` (1..=64).
pub const fn reason_of(sig: u64) -> StopReason {
    if sig == SIGKILL || sig == SIGTERM {
        StopReason::OPERATOR
    } else {
        StopReason::OPERATOR.with_tag(sig as u8)
    }
}

/// The signal a Linux task is told for a stop with `reason`: the tag when it
/// carries one, else `SIGKILL` for a forced stop and `SIGTERM` for a request.
pub const fn signal_of(reason: StopReason, forced: bool) -> u32 {
    match reason.tag() {
        0 if forced => SIGKILL as u32,
        0 => SIGTERM as u32,
        t => t as u32,
    }
}
