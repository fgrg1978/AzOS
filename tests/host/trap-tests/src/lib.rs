// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The policy is the kernel's. The frames and the services are fakes, one register convention per ISA.

#[path = "../../../../crates/core/sched/src/domain.rs"]
pub mod domain;

/// `domain.rs` takes the table size from `crate::task`.
pub mod task {
    pub use azos_limits::MAX_TASKS;
}

pub mod trap;

#[cfg(test)]
mod fakes;

#[cfg(test)]
mod case_tests;
#[cfg(test)]
mod crashdump_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(all(test, feature = "personality-foreign"))]
mod foreign_tests;
#[cfg(test)]
mod irq_tests;
#[cfg(test)]
mod pledge;
#[cfg(test)]
mod syscall_tests;
