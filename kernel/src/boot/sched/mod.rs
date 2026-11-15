// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scheduler wiring: the hook table, the task-exit
//! resource release, and the system watchdog task.

mod canaries;
mod exit;
pub(crate) mod kthreads;
mod task;
pub(super) use canaries::{install_ipc_runtime, install_sched_runtime};
pub(super) use task::{install_task_hooks, install_ushell_hooks, preempt_deferred};
#[cfg(feature = "ktest")]
mod ktests;
