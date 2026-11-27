// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two calls so a ring-3 runtime can host another OS's syscall ABI. The kernel keeps no foreign syscall number.

use crate::syscall_nr::{SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME};

const _: () = assert!(SYS_FOREIGN_ENTRY + 1 == SYS_FOREIGN_RESUME);

/// riscv: `xn` (`gpr[0]` ignored, `sp` = 2, number `a7` = 17, args `a0..a5` = 10..16, result 10). aarch64: `xn` for 0..=30, `sp` = 31 (number `x8`, result 0). x86: `gpr[0..16]` = `rax rcx rdx rbx rsp rbp rsi rdi r8..r15` (number `rax`, args `rdi rsi rdx r10 r8 r9`, result `rax`).
/// `pc` is the instruction after the trap. `flags` is aarch64 `PSTATE` or x86 `RFLAGS`, and only [`FLAGS_USER_MASK`] is taken. riscv writes 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForeignFrame {
    pub gpr: [u64; 32],
    pub pc: u64,
    pub flags: u64,
}

impl ForeignFrame {
    pub const ZERO: ForeignFrame = ForeignFrame { gpr: [0; 32], pc: 0, flags: 0 };
}

pub const FOREIGN_FRAME_SIZE: usize = core::mem::size_of::<ForeignFrame>();
const _: () = assert!(FOREIGN_FRAME_SIZE == 34 * 8);

/// Past the vDSO code page, in its 2 MiB slot, clear of the mmap area so a fork copies the runtime.
pub const RUNTIME_BASE: usize = crate::vdso::VDSO_USER_BASE + 0x2_0000;
pub const RUNTIME_LIMIT: usize = crate::vdso::VDSO_USER_BASE + 0x10_0000;

pub const FOREIGN_FRAME_ALIGN: u64 = 16;

/// Bytes below `sp` the foreign ABI uses without moving it. Only x86_64 has one.
pub const FOREIGN_RED_ZONE: u64 = if cfg!(target_arch = "x86_64") { 128 } else { 0 };

/// Below the red zone, 16-byte aligned. `None` if the stack has no room.
pub const fn frame_base(sp: u64) -> Option<u64> {
    let Some(below) = sp.checked_sub(FOREIGN_RED_ZONE + FOREIGN_FRAME_SIZE as u64) else { return None };
    Some(below & !(FOREIGN_FRAME_ALIGN - 1))
}

/// aarch64: N, Z, C, V (bits 31..28). x86_64: CF, PF, AF, ZF, SF, DF, OF (`0x0cd5`). riscv64: none.
pub const FLAGS_USER_MASK: u64 = if cfg!(target_arch = "aarch64") {
    0xf000_0000
} else if cfg!(target_arch = "x86_64") {
    0x0cd5
} else {
    0
};

pub const REG_NUMBER: usize = if cfg!(target_arch = "aarch64") {
    8
} else if cfg!(target_arch = "x86_64") {
    0
} else {
    17
};

pub const REG_RESULT: usize = if cfg!(target_arch = "aarch64") {
    0
} else if cfg!(target_arch = "x86_64") {
    0
} else {
    10
};

/// Native first-argument register: where the kernel puts the frame address on entry to the runtime.
pub const REG_FIRST_ARG: usize = if cfg!(target_arch = "aarch64") {
    0
} else if cfg!(target_arch = "x86_64") {
    7
} else {
    10
};

pub const REG_SP: usize = if cfg!(target_arch = "aarch64") {
    31
} else if cfg!(target_arch = "x86_64") {
    4
} else {
    2
};
