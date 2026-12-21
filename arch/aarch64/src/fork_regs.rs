// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 `fork()` hand-off: the EL0 context a child resumes with, captured
//! at the parent's `svc` and replayed by `sret_to_user_forked`.
//!
//! `SP_EL0` is banked, not one of `x0..x30`, and `SPSR_EL1`, `TPIDR_EL0` and
//! the NEON/FP file are not GPRs either. `fpstate` is [`crate::fp::FpState`],
//! the same layout as the lazy-FP save areas.

use crate::fp::FpState;

/// GPRs in the snapshot: `x0..x30`. `x31` is `SP_EL0`, stored separately.
pub const NUM_GPR: usize = 31;

/// GPRs a native `svc` neither stores nor restores (returned zero): x10–x17
/// (Kconfig `SYSCALL_LEAN_ENTRY`). The contract clobbers x7–x17; x7–x9 stay
/// because each `stp`/`ldp` pairs them with a register the path stores.
/// A native parent's fork snapshot clears these.
pub const SYSCALL_CLOBBERED: [usize; 8] = [10, 11, 12, 13, 14, 15, 16, 17];

/// EL0 context captured from the parent's `TrapFrame` at `SYS_FOREIGN_FORK`.
///
/// Does not carry `ELR_EL1`: the child's PC is `sret_to_user_forked`'s
/// `entry` argument. The ARM ARM leaves `ELR_EL1` past the `svc` (RISC-V's
/// `sepc` points at the `ecall`); the caller computes the next instruction.
///
/// Fields past `gpr` are indexed with `offset_of!`. `gpr[i]` is `i * 8` from
/// the struct base: a homogeneous stride, not a hand-counted field offset.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub struct ForkRegs {
    /// `x0..x30` at the parent's `svc`. The child gets `x0 = 0` in
    /// `sret_to_user_forked`, so this stays the parent's snapshot.
    pub gpr: [u64; NUM_GPR],
    /// `SP_EL0`. Banked, so it is not in `gpr`.
    pub sp_el0: u64,
    /// `SPSR_EL1` at the `svc`: the PSTATE `eret` restores.
    pub spsr_el1: u64,
    /// `TPIDR_EL0`. A switch saves and restores it for the same task; a
    /// forked child is a new task, so only this snapshot carries it.
    pub tpidr_el0: u64,
    /// Parent NEON/FP file at the `svc`. A zeroed file would drop live
    /// vector state.
    pub fpstate: FpState,
}

impl ForkRegs {
    pub(crate) fn set_spawn_regs(&mut self, user_sp: u64, startup: u64, seed_word: u64) {
        self.sp_el0 = user_sp;
        self.gpr[1] = startup;
        self.gpr[2] = seed_word;
    }
}

// `gpr` stays at offset 0: `sret_to_user_forked` indexes x1..x30 as `i * 8`
// from the struct base.
const _: () = assert!(
    core::mem::offset_of!(ForkRegs, gpr) == 0,
    "ForkRegs::gpr must stay the first field — sret_to_user_forked's asm \
     indexes x1..x30 as i*8 from the struct base",
);
const _: () = assert!(
    core::mem::size_of::<ForkRegs>() == 800,
    "ForkRegs changed size: update this assert (and re-check \
     sret_to_user_forked's aarch64 arm still reads every field it expects)",
);
const _: () = assert!(
    core::mem::align_of::<ForkRegs>() == 16,
    "ForkRegs must be 16-byte aligned: it embeds FpState, which stp/ldp q \
     instructions require to be 16-byte aligned",
);
