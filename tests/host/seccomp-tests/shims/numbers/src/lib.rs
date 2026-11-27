// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `seccomp.rs` cannot depend on `azos_syscall` (that crate depends on `azos_sched`), so it redeclares the numbers. This shim is the real table, for the comparison.
#![allow(dead_code)]

#[path = "../../../../../../crates/core/syscall/src/numbers.rs"]
pub mod numbers;
