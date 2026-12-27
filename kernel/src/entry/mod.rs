// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod aarch64;
// arch-only: x86_64 takes a stack overflow on its IST double-fault stack.
#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
pub mod kstack_overflow;
pub mod riscv64;
pub mod x86_64;

/// One saved-context slot per possible CPU, kept for good. `None` when the heap cannot hold them: then no resume entry
/// is set and no state that loses the context is entered.
pub(crate) fn resume_slots<T>(empty: impl Fn() -> T) -> Option<&'static mut [T]> {
    let mut v = alloc::vec::Vec::new();
    v.try_reserve_exact(crate::MAX_HARTS).ok()?;
    v.extend((0..crate::MAX_HARTS).map(|_| empty()));
    Some(alloc::boxed::Box::leak(v.into_boxed_slice()))
}

pub(crate) fn ipc_resume_stub() -> usize {
    #[cfg(target_arch = "riscv64")]
    let pc = riscv64::ipc_resume_stub();
    #[cfg(target_arch = "aarch64")]
    let pc = aarch64::trap::ipc_resume_stub();
    #[cfg(target_arch = "x86_64")]
    let pc = x86_64::trap::ipc_resume_stub();
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
    compile_error!("entry::ipc_resume_stub: no resume stub for this ISA");
    pc
}

/// The one line a kernel stack overflow prints before its report, on every ISA: the report runs on a stack of its own that may
/// not hold it (x86_64's #DF stack is `X86_IST_STACK_SIZE_KB`). No lock, no allocation; the running task is the one that ran
/// out, read from this CPU's slot of the task table.
pub(crate) fn say_stack_overflow(slot: usize, pc: usize, sp: usize) {
    let mut line = [0u8; 160];
    let n = azos_recovery::panicmsg::overflow_line(
        &mut line, azos_sched::current_task_tid(), azos_sched::current_task_name(), slot, pc, sp);
    if let Ok(s) = core::str::from_utf8(&line[..n]) {
        azos_console::uart::puts("\n");
        azos_console::uart::puts(s);
        azos_console::uart::puts("\n");
    }
}
