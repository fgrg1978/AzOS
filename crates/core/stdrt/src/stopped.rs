// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `std` calls again what was interrupted. A request to stop stays with the program, so each wait it makes after it ends at once: without
//! a rest between two calls the program would spin until it is forced to end.

use azos_abi::error::Status;

/// The rest after a wait that a stop cut. What the program waits for is seen this much later at most.
pub const REST_NS: u64 = 10_000_000;

/// `status` as it is. One that says a stop cut the wait is told after a `rest`, of `limit_ns` when that is shorter.
pub fn heard(status: Status, limit_ns: u64, rest: impl FnOnce(u64)) -> Status {
    if status == Status::Interrupted {
        rest(REST_NS.min(limit_ns));
    }
    status
}
