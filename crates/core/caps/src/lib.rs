// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

pub mod cap;
pub use cap::objref;
pub mod cap_store;
pub mod authority_policy;
pub mod file_cap;
pub mod seccomp;
pub mod spawn_policy;
pub mod swap_cap;

use azos_sched::{filter, scheduler, task};
