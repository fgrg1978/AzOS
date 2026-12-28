// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupts stay on during the call. The trap return masks them again before it touches `sepc`, `ELR` or `RCX`.
//! Seccomp is first. `SYSCALL_VDSO_ONLY` means the trap must be that number's vDSO entry.
//! A Linux number has no native case, so it is counted in slot 0 and judged by bit 0 of the pledge mask. `exit` and `thread_exit` are in every mask.

use azos_abi::error::Status;
use azos_abi::invoke::pledge_bit;
use azos_abi::syscall_nr::{syscall_case, unused_args_zero, SYS_CAP_REVOKE};

use super::Frame;
use azos_syscall_api::services::{EntryKind, SyscallServices};

/// `false` means the pledge mask refuses the call, so it must not run. A Linux number has no case.
#[inline(always)]
pub fn prologue<S: SyscallServices<F>, F: Frame>(frame: &F, num: u64, kind: EntryKind) -> bool {
    if S::trace_on() {
        S::trace_enter(num, frame.syscall_arg(0), frame.syscall_arg(1));
    }
    let foreign = kind == EntryKind::Personality;
    S::domain_entry(num, if foreign { 0 } else { syscall_case(num) }, pledge_bit(num, frame.syscall_arg(1), foreign))
}

/// `false` means a register the call does not name is set. The two fast calls name every register but
/// `a1`, which their register form wants zero, so the fast branch costs one compare.
#[inline(always)]
fn args_ok<F: Frame, const FAST: bool>(frame: &F, num: u64) -> bool {
    // Canary `stale-words-served-canary`: a revoke is served whatever its reserved words hold.
    if cfg!(feature = "stale-words-served-canary") && num == SYS_CAP_REVOKE {
        return true;
    }
    (FAST && frame.syscall_arg(1) == 0) || unused_args_zero(num, &core::array::from_fn(|n| frame.syscall_arg(n)), 64)
}

/// A syscall from user mode: everything between the trap and the return to
/// user mode. Returns the address-space word to install before the return, 0
/// to keep the one in force (an `exec` swaps it). `FAST`: the lean entry's IPC
/// branch, entered only for the two IPC fast calls (none of the register-only
/// calls can match): the fast path in this frame, and on a miss the ordinary
/// dispatch with the verdict already taken.
#[inline(always)]
pub fn enter<S: SyscallServices<F>, F: Frame, const FAST: bool>(frame: &mut F) -> u64 {
    let num = frame.syscall_number();
    S::interrupts_on();
    S::census_enter();
    let entry = S::verdict(num);
    let kind = S::kind(&entry);
    // The call site before anything else runs: a native trap that is not its
    // number's vDSO entry (SYSCALL_VDSO_ONLY) is answered and recorded, and
    // still stepped over. A personality's traps are its own ABI.
    let result = if kind == EntryKind::Native && !S::call_site_ok(num, frame.pc()) {
        S::call_site_refused(num, frame.pc())
    } else if !prologue::<S, F>(frame, num, kind) {
        if cfg!(feature = "personality-refusal-native-word-canary") {
            Status::Denied.to_syscall_ret()
        } else {
            S::refused()
        }
    } else if kind == EntryKind::Native && !args_ok::<F, FAST>(frame, num) {
        Status::Invalid.to_syscall_ret()
    } else {
        match kind {
            _ if FAST => S::fast_or_dispatch(frame, num, entry),
            EntryKind::Native => match S::shortcut(num) {
                Some(r) => r,
                None => S::dispatch(frame, num, entry),
            },
            EntryKind::Personality => S::dispatch(frame, num, entry),
        }
    };
    frame.set_syscall_return(result);
    if S::trace_on() {
        S::trace_exit(num, result);
    }
    frame.skip_syscall();
    if S::work_word() != 0 {
        return work_return::<S, F>(frame);
    }
    S::census_exit();
    0
}

/// Some task has work for a return: the new image after an `exec`, signal and foreign work, the freezer's safe point. Each hook decides whether it is this one's, and what it takes leaves the word.
#[cold]
#[inline(never)]
fn work_return<S: SyscallServices<F>, F: Frame>(frame: &mut F) -> u64 {
    // Gate canary `syscall-work-skip-exec-canary`: the exec hand-off is not looked at, so the task goes on in the old image.
    if !cfg!(feature = "syscall-work-skip-exec-canary") {
        if let Some(ctx) = S::take_exec() {
            S::census_exit();
            return S::exec_enter(frame, ctx);
        }
    }
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    {
        if S::return_work_pending() {
            S::return_work(frame);
        }
    }
    // Gate canary `syscall-work-skip-freeze-canary`: a frozen row's return does not wait.
    if !cfg!(feature = "syscall-work-skip-freeze-canary") {
        S::freeze_point();
    }
    S::census_exit();
    0
}
