// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Capabilities: the typed handles every authority is held by, and the
//! per-image syscall filter. The contract is in `Documentation/capabilities.md`
//! ("The `azos_caps` contract").
#![no_std]

pub mod cap;
pub use cap::objref;
pub mod cap_store;
pub mod authority_policy;
pub mod file_cap;
pub mod seccomp;
pub mod spawn_policy;

// The scheduler modules under the names `seccomp.rs` and `spawn_policy.rs`
// use; the host suites that mount those files give the same names.
use azos_sched::{filter, scheduler, task};
