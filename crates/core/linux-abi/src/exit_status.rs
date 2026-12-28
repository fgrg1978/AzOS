// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux view of a native exit note (`azos_abi::exit_note::ExitNote`):
//! the signal a parent is told, the `128 + n` a shell shows, and the
//! `wait4` status word. The only place a note becomes a Linux number.
//! The native side never sees one.

use crate::{stop, Arch};
use azos_abi::exit_note::{fault_class, BreachKind, ExitNote, FaultClass, FaultKind};

const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGABRT: u32 = 6;
const SIGBUS: u32 = 7;
const SIGFPE: u32 = 8;
const SIGKILL: u32 = 9;
const SIGSEGV: u32 = 11;
const SIGSYS: u32 = 31;

/// Linux gives a missed landing pad the ISA's own signal: SIGILL for an aarch64 BTI fault, SIGSEGV for the x86_64 and
/// riscv64 control-flow checks. `native` is [`Arch::native`] of the target.
pub const fn landing_pad_signal(native: Option<Arch>) -> u32 {
    if matches!(native, Some(Arch::Aarch64)) { SIGILL } else { SIGSEGV }
}

/// Death signal for `note`. `None` on an exit alone: whatever else a word says, the task did not end by its own `exit`, and a
/// parent must not read success. A note this layer does not name is told by its class, else as `SIGKILL`.
pub const fn signal_of(note: ExitNote) -> Option<u32> {
    Some(match note {
        ExitNote::Exited(_) => return None,
        ExitNote::Stopped { forced, reason } => stop::signal_of(reason, forced),
        ExitNote::Faulted(FaultKind::Access | FaultKind::TagCheck | FaultKind::ShadowStack) => SIGSEGV,
        ExitNote::Faulted(FaultKind::LandingPad) => landing_pad_signal(Arch::native()),
        ExitNote::Faulted(FaultKind::Arithmetic) => SIGFPE,
        ExitNote::Faulted(FaultKind::Instruction | FaultKind::PointerAuth) => SIGILL,
        ExitNote::Faulted(FaultKind::Debug) => SIGTRAP,
        ExitNote::Faulted(FaultKind::Alignment | FaultKind::HardwareError) => SIGBUS,
        ExitNote::Faulted(FaultKind::Kernel) => SIGABRT,
        ExitNote::Breach { kind: BreachKind::Syscall | BreachKind::Iface | BreachKind::Op, .. } => SIGSYS,
        ExitNote::Limit(_) => SIGKILL,
        ExitNote::Faulted(k) => unnamed_fault(k as u8),
        ExitNote::Other(w) if w >> 28 == 2 => unnamed_fault((w >> 16) as u8),
        _ => SIGKILL,
    })
}

const fn unnamed_fault(detail: u8) -> u32 {
    match fault_class(detail) {
        FaultClass::Hardware => SIGBUS,
        _ => SIGSEGV,
    }
}

/// Shell `$?` for an exit note's `code`: an exit's low 8 bits, else `128 + n` of its signal.
pub const fn shell_code(code: i32) -> i32 {
    match signal_of(ExitNote::from_code(code)) {
        Some(s) => 128 + s as i32,
        None => code & 0xff,
    }
}

/// `wait4` status for an exit note's `code`. `WIFEXITED` carries the low 8
/// bits of the exit code. `WIFSIGNALED` carries the signal the child died of.
pub const fn wait_status(code: i32) -> i32 {
    match signal_of(ExitNote::from_code(code)) {
        Some(s) => crate::wait_status_signalled(s),
        None => (code & 0xff) << 8,
    }
}
