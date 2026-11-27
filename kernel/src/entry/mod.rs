// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod aarch64;
// arch-only: x86_64 takes a stack overflow on its IST double-fault stack.
#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
pub mod kstack_overflow;
pub mod riscv64;
pub mod x86_64;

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
