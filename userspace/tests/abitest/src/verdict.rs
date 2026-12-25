// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Judgements over words the kernel answered, with no call of their own (`tests/host/libsys-tests`, `verdict_tests`).

use azos_abi::exit_note::{BreachKind, ExitNote};

/// Whether `note` is the end of a task for issuing call `nr` outside its profile, and for no other call.
pub fn refused_call(note: i32, nr: u64) -> bool {
    matches!(ExitNote::from_code(note), ExitNote::Breach { kind: BreachKind::Syscall, what } if u64::from(what) == nr)
}
