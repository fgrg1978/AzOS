// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux faces of a native exit note (`azos_abi::exit_note::ExitNote`):
//! the signal a Linux parent is told a child died of, the `128 + n` a shell
//! shows for it, and the `wait4` status word. The one place a note becomes a
//! Linux number; the native side never sees one.

use crate::stop;
use azos_abi::exit_note::{BreachKind, ExitNote, FaultKind};

/// `SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGKILL`, `SIGSEGV`, `SIGSYS`.
const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGABRT: u32 = 6;
const SIGBUS: u32 = 7;
const SIGKILL: u32 = 9;
const SIGSEGV: u32 = 11;
const SIGSYS: u32 = 31;

/// The signal a task that ended with `note` died of; `None` for an exit and
/// for a note this layer does not name.
pub const fn signal_of(note: ExitNote) -> Option<u32> {
    Some(match note {
        ExitNote::Exited(_) => return None,
        ExitNote::Stopped { forced, reason } => stop::signal_of(reason, forced),
        ExitNote::Faulted(FaultKind::Segv) => SIGSEGV,
        ExitNote::Faulted(FaultKind::Ill) => SIGILL,
        ExitNote::Faulted(FaultKind::Trap) => SIGTRAP,
        ExitNote::Faulted(FaultKind::Align) => SIGBUS,
        ExitNote::Faulted(FaultKind::Kernel) => SIGABRT,
        ExitNote::Breach { kind: BreachKind::Syscall | BreachKind::Iface | BreachKind::Op, .. } => SIGSYS,
        ExitNote::Limit(_) => SIGKILL,
        _ => return None,
    })
}

/// What a shell's `$?` reads for `code` (an exit note's `i32`): the exit
/// code's low 8 bits, or `128 +` the signal. A word no exit produces reads as
/// its own low 8 bits.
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

/// The Linux wait status of a child that ended with `code` (an exit note's
/// `i32`): `WIFEXITED` with the exit code's low 8 bits, or `WIFSIGNALED` with
/// the signal it died of.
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
