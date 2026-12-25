// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Asking again for the mixer's reservation. A thread that ended may leave its share booked until the end of its period
//! (`crates/core/sched/src/rt/owed.rs`), and until then admission answers `Busy`.

use azos_abi::call_error::SchedError;

/// The longest period of a thread that may end, ns: `RNGDRV_RT` (`crates/core/topology/src/builder.rs`). The kernel sets no ceiling, so
/// a thread of another topology may name a longer one.
pub const LONGEST_PERIOD_NS: u64 = 1_000_000_000;

/// How long to sleep before the next request, ns, after `refused` with `waited_ns` slept so far. `None`: the refusal is final.
/// Each wait is one `period_ns` longer than all before it, so few refusals reach the kernel's log.
pub fn ask_again(refused: SchedError, waited_ns: u64, period_ns: u64) -> Option<u64> {
    (matches!(refused, SchedError::Busy) && waited_ns < LONGEST_PERIOD_NS).then(|| waited_ns + period_ns)
}
