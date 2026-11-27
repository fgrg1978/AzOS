// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which CPUs count user mode as an extended quiescent state. No atomics, no hardware.
//! A tickless CPU (NOHZ_FULL) takes no quiescent-state report at tick return, so seconds of user code would hold every grace period. User mode is quiescent by itself: leave at kernel entry, enter at return.
//! The set is RCU_NOCBS_CPUS plus `isolcpus`, not "tick stopped right now". That flips between trap entry and return, and a guard that entered with the rule off would return with it on and leave the CPU in the kernel while it runs user mode.

/// `nocbs` is RCU_NOCBS_CPUS. `tickless` is what the scheduler published.
#[inline(always)]
pub const fn user_is_eqs(nocbs: usize, tickless: u64, cpu: usize) -> bool {
    crate::qsbr_core::cpu_in_mask(nocbs, cpu) || crate::qsbr_core::cpu_in_mask(tickless as usize, cpu)
}
