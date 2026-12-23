// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Names the real capability modules the way the syscall sources do. The ipc stand-in mounts them as `crate::cap`.

pub use azos_ipc::{authority_policy, cap, cap_store, file_cap, swap_cap};
pub use azos_ipc::cap::objref;
pub use azos_sched::seccomp;
