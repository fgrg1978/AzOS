// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_THREAD_CREATE` and `SYS_THREAD_EXIT`. Linux `clone`, `futex`, `exit` and `set_tid_address` reach the same code.

pub fn sys_thread_create(
    entry: u64,
    stack: u64,
    arg: u64,
    ctid: u64,
    tls: u64,
    regs: &azos_sched::UserRegs,
) -> i64 {
    // `arg` is written into the third argument register. aarch64 hands this call no snapshot.
    if stack == 0 || stack & 15 != 0 || ctid & 3 != 0 {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    // 0 is a thread with no thread pointer, on every ISA. Gate canary `thread-tls-zero-canary`: 0 keeps the creator's.
    let tls = if cfg!(feature = "thread-tls-zero-canary") { (tls != 0).then_some(tls) } else { Some(tls) };
    // Mint before the thread can run. A full table refuses the create.
    let me = azos_sched::current_task_tid();
    let (mut asked, mut minted) = (false, None);
    let r = azos_sched::process::thread_create_impl(entry, stack, tls, ctid, regs, Some(arg), &mut |child| {
        asked = true;
        azos_ipc::endpoint::label::descend(me, child);
        minted = crate::thread_cap::mint(me, child);
        minted.is_some()
    });
    match minted {
        Some(h) if r > 0 => crate::caps::seal_ret(me, h),
        Some(h) => {
            crate::thread_cap::unmint(me, h);
            r
        }
        None if asked => azos_abi::error::Status::TableFull.to_syscall_ret(),
        None => r,
    }
}

pub fn sys_thread_exit(code: u64) -> ! {
    azos_sched::scheduler::thread_exit(azos_abi::exit_note::ExitNote::exited(code).code())
}
