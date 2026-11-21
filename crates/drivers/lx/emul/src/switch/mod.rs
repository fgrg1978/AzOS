// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Stack switching for [`crate::sched`]'s cooperative tasks. One file per ISA.
//!
//! `switch(save, load, ctx)` pushes the callee-saved registers, stores the
//! stack pointer in `*save`, loads `load` and pops. `ctx` is unread: passing
//! the [`crate::Env`] pointer makes the compiler treat the environment as
//! clobbered. `prepare` writes the frame a first switch pops: a trampoline
//! that calls `entry(ctx, arg)`, which never returns.
//!
//! Only callee-saved registers are saved (caller-saved are already dead).
//! Floating-point callee-saved registers are saved when `target_feature`
//! says the build has them. The functions are naked, so the same source
//! assembles as ELF and as Mach-O.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
use aarch64 as isa;
#[cfg(target_arch = "riscv64")]
mod riscv64;
#[cfg(target_arch = "riscv64")]
use riscv64 as isa;
#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
use x86_64 as isa;
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "x86_64")))]
compile_error!("lx_emul: no task switch for this ISA (switch/<isa>.rs)");

pub(crate) use isa::switch;

/// First function on a new stack. Must not return: there is no frame below it.
pub(crate) type Entry = extern "C" fn(*mut u8, usize) -> !;

/// Word at the low end of every task stack. A change means the task ran past it.
pub(crate) const CANARY: u64 = 0x6c78_5354_4143_4b21;

/// Stack alignment every ISA's ABI asks for at a call.
pub(crate) const ALIGN: usize = 16;

/// Prepare `[base, base + len)` so the first [`switch`] runs `entry(ctx, arg)`, and write [`CANARY`] at `base`.
///
/// # Safety
///
/// Writable and unused until the task exits, `base` 8-byte aligned, and `len` at least [`crate::sched::MIN_STACK`].
pub(crate) unsafe fn prepare(base: usize, len: usize, entry: Entry, ctx: *mut u8, arg: usize) -> usize {
    // SAFETY: the caller hands over [base, base + len), 8-byte aligned.
    unsafe {
        (base as *mut u64).write(CANARY);
        isa::prepare((base + len) & !(ALIGN - 1), entry, ctx, arg)
    }
}

/// Whether the canary at `base` is intact.
///
/// # Safety
///
/// `base` must be the base of a stack given to [`prepare`].
pub(crate) unsafe fn canary_intact(base: usize) -> bool {
    // SAFETY: the caller passes a prepared stack's base.
    unsafe { (base as *const u64).read_volatile() == CANARY }
}
