// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring-3 image may be compiled for here, as the `e_flags` of the RISC-V ELF psABI.

use core::sync::atomic::{AtomicU32, Ordering};

/// Compressed instructions.
pub const EF_RISCV_RVC: u32 = 0x1;
/// The float-ABI field (`0x6`) at `double`: floats passed in F/D registers. Single is 2, quad 6, soft 0.
pub const EF_RISCV_FLOAT_ABI_DOUBLE: u32 = 0x4;
/// Compiled for the Ztso memory model.
pub const EF_RISCV_TSO: u32 = 0x10;

/// The kernel itself is rv64imac: C is there before anything is read.
static FLAGS: AtomicU32 = AtomicU32::new(EF_RISCV_RVC);

pub const fn flags(fd: bool, ztso: bool) -> u32 {
    EF_RISCV_RVC | if fd { EF_RISCV_FLOAT_ABI_DOUBLE } else { 0 } | if ztso { EF_RISCV_TSO } else { 0 }
}

/// Once, on the boot hart, from what every hart has.
pub fn publish(fd: bool, ztso: bool) {
    FLAGS.store(flags(fd, ztso), Ordering::Relaxed);
}

pub fn elf_flags() -> u32 {
    FLAGS.load(Ordering::Relaxed)
}

/// Does every hart have the F/D file? Without it `sstatus.FS` stays 0 and the kernel's own save would trap.
#[inline]
pub fn has_fd() -> bool {
    elf_flags() & EF_RISCV_FLOAT_ABI_DOUBLE != 0
}
