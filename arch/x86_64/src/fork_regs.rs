// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 context a forked child inherits. The XSAVE image travels with the child. The parent may have moved on.

/// Indices into the 15-register file, in the trap frame's order.
pub mod gpr {
    pub const RAX: usize = 0;
    pub const RBX: usize = 1;
    pub const RCX: usize = 2;
    pub const RDX: usize = 3;
    pub const RSI: usize = 4;
    pub const RDI: usize = 5;
    pub const RBP: usize = 6;
    pub const R8: usize = 7;
    pub const R9: usize = 8;
    pub const R10: usize = 9;
    pub const R11: usize = 10;
    pub const R12: usize = 11;
    pub const R13: usize = 12;
    pub const R14: usize = 13;
    pub const R15: usize = 14;
    pub const COUNT: usize = 15;
}

/// `rcx` and `r11`. `sysret` loads them with RIP and RFLAGS. The `iretq` fallback zeroes them.
pub const SYSCALL_CLOBBERED: [usize; 2] = [gpr::RCX, gpr::R11];

/// [`ForkRegs`] at `X86_XSAVE_AREA_BYTES`. Kernel builds only.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub type TaskForkRegs = ForkRegs<{ azos_limits::X86_XSAVE_AREA_BYTES }>;
/// Host stub: no XSAVE image.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub type TaskForkRegs = ForkRegs<0>;


#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct ForkRegs<const FP: usize> {
    /// 64-byte aligned at offset 0. The asm indexes from the struct base.
    pub fp: [u8; FP],
    pub gpr: [u64; gpr::COUNT],
    pub rsp: u64,
    pub rflags: u64,
    pub fs_base: u64,
    pub gs_base: u64,
}

impl<const FP: usize> Default for ForkRegs<FP> {

    fn default() -> Self {
        let mut r = ForkRegs { fp: [0; FP], gpr: [0; gpr::COUNT], rsp: 0, rflags: 0, fs_base: 0, gs_base: 0 };
        if FP >= crate::fp::LEGACY_BYTES {
            crate::fp::init_area(&mut r.fp);
        }
        r
    }
}
