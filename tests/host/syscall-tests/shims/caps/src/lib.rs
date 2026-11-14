// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_caps`, used only by `tests/host/syscall-tests`.
//!
//! The real files, mounted once: the capability modules by the `azos_ipc`
//! stand-in (`endpoint.rs`, `port.rs` and the other ipc files it mounts name
//! them `crate::cap`), the seccomp table by the `azos_sched` one. This crate
//! gives them the names the syscall sources use.

pub use azos_ipc::{authority_policy, cap, cap_store, file_cap};
pub use azos_ipc::cap::objref;
pub use azos_sched::seccomp;
