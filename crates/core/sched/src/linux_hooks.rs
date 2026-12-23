// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the scheduler asks of the Linux personality without naming its crate.
//! The kernel installs the points once at boot; until then each one answers as a kernel with no personality.

use azos_abi::ushell::StopReason;

/// Which Linux rows this kernel spawns: `runs`, and whether the in-kernel table translates them (else the ring-3 runtime hosts them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxRuns {
    pub runs: bool,
    pub in_kernel_table: bool,
}

impl LinuxRuns {
    pub const NONE: Self = Self { runs: false, in_kernel_table: false };
}

pub struct LinuxHooks {
    pub runs: fn() -> LinuxRuns,
    /// The signal a graceful stop is posted as.
    pub stop_signal: fn(StopReason) -> u32,
    /// `(process, slot, list head, tid)`: the exiting thread's robust list, before its clear-tid word.
    pub robust_exit: fn(u32, usize, u64, u32),
}

azos_common::ro_hook! { static RUNS: fn() -> LinuxRuns; }
azos_common::ro_hook! { static STOP_SIGNAL: fn(StopReason) -> u32; }
azos_common::ro_hook! { static ROBUST_EXIT: fn(u32, usize, u64, u32); }

/// Once, during boot, before the seal.
pub fn install(h: &'static LinuxHooks) {
    RUNS.set(h.runs);
    STOP_SIGNAL.set(h.stop_signal);
    ROBUST_EXIT.set(h.robust_exit);
}

pub(crate) fn runs() -> LinuxRuns {
    RUNS.get().map_or(LinuxRuns::NONE, |f| f())
}

pub(crate) fn stop_signal(reason: StopReason) -> Option<u32> {
    STOP_SIGNAL.get().map(|f| f(reason))
}

pub(crate) fn robust_exit(proc_id: u32, idx: usize, head: u64, tid: u32) {
    if let Some(f) = ROBUST_EXIT.get() {
        f(proc_id, idx, head, tid);
    }
}
