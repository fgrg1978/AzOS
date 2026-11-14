// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native thread calls (THREADS): `SYS_THREAD_CREATE`,
//! `SYS_THREAD_EXIT`. The futex calls are `crate::vdso_notify`'s.
//! See `azos_abi::syscall_nr` for the ABI and `azos_sched::group` for
//! what a thread group shares. The Linux personality's `clone` (thread
//! shape), `futex`, `exit` and `set_tid_address` reach the same kernel code.

/// `SYS_THREAD_CREATE(entry, stack, arg, ctid, tls)`: the new thread's `Cap<Thread>`.
pub fn sys_thread_create(
    entry: u64,
    stack: u64,
    arg: u64,
    ctid: u64,
    tls: u64,
    regs: &azos_sched::UserRegs,
) -> i64 {
    // The argument reaches the thread in its third argument register
    // (`thread_create_impl` writes it: aarch64 hands this call no snapshot).
    if stack == 0 || stack & 15 != 0 || ctid & 3 != 0 {
        return -1;
    }
    // The thread starts with exactly `tls`, 0 included, on every ISA: a 0
    // is a thread with no thread pointer, never the creator's (riscv64 used
    // to copy the creator's `tp` from its frame; aarch64 and x86_64 gave 0).
    // Every native caller that passes 0 sets the register itself (relibc's
    // thread shim) or has no use for it (azos_stdrt, libsys threads). Gate
    // canary `thread-tls-zero-canary`: the old rule, 0 keeps the creator's.
    let tls = if cfg!(feature = "thread-tls-zero-canary") { (tls != 0).then_some(tls) } else { Some(tls) };
    // The handle is minted before the thread can run, so a full table refuses
    // the create instead of leaving a thread nobody can name.
    let me = azos_sched::current_task_tid();
    let (mut asked, mut minted) = (false, None);
    let r = azos_sched::process::thread_create_impl(entry, stack, tls, ctid, regs, Some(arg), &mut |child| {
        asked = true;
        minted = crate::thread_cap::mint(me, child);
        minted.is_some()
    });
    match minted {
        Some(h) if r > 0 => i64::from(h.as_raw()),
        Some(h) => {
            crate::thread_cap::unmint(me, h);
            r
        }
        None if asked => azos_abi::error::Status::TableFull.to_syscall_ret(),
        None => r,
    }
}

/// `SYS_THREAD_EXIT(code)`.
pub fn sys_thread_exit(code: u64) -> ! {
    azos_sched::scheduler::thread_exit(azos_abi::exit_note::ExitNote::exited(code).code())
}
