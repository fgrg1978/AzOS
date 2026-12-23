// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux view of a native exit note (`azos_abi::exit_note::ExitNote`):
//! the signal a parent is told, the `128 + n` a shell shows, and the
//! `wait4` status word. The only place a note becomes a Linux number.
//! The native side never sees one.

use crate::stop;
use azos_abi::exit_note::{BreachKind, ExitNote, FaultKind};

const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGABRT: u32 = 6;
const SIGBUS: u32 = 7;
const SIGKILL: u32 = 9;
const SIGSEGV: u32 = 11;
const SIGSYS: u32 = 31;

/// Death signal for `note`. `None` on a normal exit, and for a note this
/// layer does not name.
pub const fn signal_of(note: ExitNote) -> Option<u32> {
    Some(match note {
        ExitNote::Exited(_) => return None,
        ExitNote::Stopped { forced, reason } => stop::signal_of(reason, forced),
        ExitNote::Faulted(FaultKind::Access) => SIGSEGV,
        ExitNote::Faulted(FaultKind::Instruction) => SIGILL,
        ExitNote::Faulted(FaultKind::Debug) => SIGTRAP,
        ExitNote::Faulted(FaultKind::Alignment) => SIGBUS,
        ExitNote::Faulted(FaultKind::Kernel) => SIGABRT,
        ExitNote::Breach { kind: BreachKind::Syscall | BreachKind::Iface | BreachKind::Op, .. } => SIGSYS,
        ExitNote::Limit(_) => SIGKILL,
        _ => return None,
    })
}

/// Shell `$?` for an exit note's `code`. An exit contributes its low 8 bits.
/// A signal contributes `128 + n`. A word no exit produces is its own low 8 bits.
pub const fn shell_code(code: i32) -> i32 {
    match ExitNote::from_code(code) {
        ExitNote::Exited(c) => (c & 0xff) as i32,
        ExitNote::Other(_) => code & 0xff,
        n => match signal_of(n) {
            Some(s) => 128 + s as i32,
            None => 0,
        },
    }
}

/// `wait4` status for an exit note's `code`. `WIFEXITED` carries the low 8
/// bits of the exit code. `WIFSIGNALED` carries the signal the child died of.
pub const fn wait_status(code: i32) -> i32 {
    match ExitNote::from_code(code) {
        ExitNote::Exited(c) => ((c & 0xff) as i32) << 8,
        ExitNote::Other(_) => (code & 0xff) << 8,
        n => match signal_of(n) {
            Some(s) => crate::wait_status_signalled(s),
            None => 0,
        },
    }
}
