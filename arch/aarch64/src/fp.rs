// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! FP/SIMD save and restore, and the scalar `dot_f32` behind `Vector`.
//!
//! Two NEON tasks corrupt each other unless Q0–Q31, FPSR and FPCR are
//! saved across the switch. Lazy FP (trap on first EL0 use) is built on
//! these helpers; `context_switch.S` carries the same save layout. SVE
//! state is not saved.

use core::mem::{size_of, align_of};

/// Q0..Q31 (512 B), FPSR at 512, FPCR at 516, 8 B pad. 16-byte aligned.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct FpState(pub [u8; 528]);

impl FpState {
    pub const fn zero() -> Self {
        FpState([0u8; 528])
    }
}

/// Manual: `Default` for `[T; N]` stops at N = 32, and `TrapFrame` derives
/// `Default` through this.
impl Default for FpState {
    fn default() -> Self {
        Self::zero()
    }
}

/// Save NEON, FPSR and FPCR into `area`.
///
/// # Safety
/// `area` must be writable. `repr(align(16))` satisfies `stp`.
#[cfg(target_arch = "aarch64")]
#[inline(never)] // own symbol: the FP-free lint allows it by name
pub unsafe fn save_fp_state(area: &mut FpState) {
    unsafe {
        core::arch::asm!(
            // Soft-float target: the assembler must be told these are intended.
            ".arch_extension fp",
            ".arch_extension simd",
            "stp q0,  q1,  [{p}, #0  * 16]",
            "stp q2,  q3,  [{p}, #2  * 16]",
            "stp q4,  q5,  [{p}, #4  * 16]",
            "stp q6,  q7,  [{p}, #6  * 16]",
            "stp q8,  q9,  [{p}, #8  * 16]",
            "stp q10, q11, [{p}, #10 * 16]",
            "stp q12, q13, [{p}, #12 * 16]",
            "stp q14, q15, [{p}, #14 * 16]",
            "stp q16, q17, [{p}, #16 * 16]",
            "stp q18, q19, [{p}, #18 * 16]",
            "stp q20, q21, [{p}, #20 * 16]",
            "stp q22, q23, [{p}, #22 * 16]",
            "stp q24, q25, [{p}, #24 * 16]",
            "stp q26, q27, [{p}, #26 * 16]",
            "stp q28, q29, [{p}, #28 * 16]",
            "stp q30, q31, [{p}, #30 * 16]",
            "mrs {t1}, FPSR",
            "mrs {t2}, FPCR",
            "str {t1:w}, [{p}, #512]",
            "str {t2:w}, [{p}, #516]",
            p  = in(reg) area.0.as_mut_ptr(),
            t1 = out(reg) _,
            t2 = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
}

/// Restore NEON, FPSR and FPCR. A zeroed `area` is a clean file.
///
/// # Safety
/// `area` is 16-byte aligned and holds a snapshot from [`save_fp_state`].
#[cfg(target_arch = "aarch64")]
#[inline(never)] // own symbol: the FP-free lint allows it by name
pub unsafe fn restore_fp_state(area: &FpState) {
    unsafe {
        core::arch::asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "ldr {t1:w}, [{p}, #512]",
            "ldr {t2:w}, [{p}, #516]",
            "msr FPSR, {t1}",
            "msr FPCR, {t2}",
            "ldp q0,  q1,  [{p}, #0  * 16]",
            "ldp q2,  q3,  [{p}, #2  * 16]",
            "ldp q4,  q5,  [{p}, #4  * 16]",
            "ldp q6,  q7,  [{p}, #6  * 16]",
            "ldp q8,  q9,  [{p}, #8  * 16]",
            "ldp q10, q11, [{p}, #10 * 16]",
            "ldp q12, q13, [{p}, #12 * 16]",
            "ldp q14, q15, [{p}, #14 * 16]",
            "ldp q16, q17, [{p}, #16 * 16]",
            "ldp q18, q19, [{p}, #18 * 16]",
            "ldp q20, q21, [{p}, #20 * 16]",
            "ldp q22, q23, [{p}, #22 * 16]",
            "ldp q24, q25, [{p}, #24 * 16]",
            "ldp q26, q27, [{p}, #26 * 16]",
            "ldp q28, q29, [{p}, #28 * 16]",
            "ldp q30, q31, [{p}, #30 * 16]",
            p  = in(reg) area.0.as_ptr(),
            t1 = out(reg) _,
            t2 = out(reg) _,
            options(nostack, preserves_flags, readonly),
        );
    }
}

/// Zero V0-V31, FPSR and FPCR: the registers hold no task's values.
#[cfg(target_arch = "aarch64")]
#[inline(never)] // own symbol: the FP-free lint allows it by name
pub fn zero_fp_state() {
    // SAFETY: registers only; the kernel holds nothing in them.
    unsafe {
        core::arch::asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "movi v0.2d, #0",
            "movi v1.2d, #0",
            "movi v2.2d, #0",
            "movi v3.2d, #0",
            "movi v4.2d, #0",
            "movi v5.2d, #0",
            "movi v6.2d, #0",
            "movi v7.2d, #0",
            "movi v8.2d, #0",
            "movi v9.2d, #0",
            "movi v10.2d, #0",
            "movi v11.2d, #0",
            "movi v12.2d, #0",
            "movi v13.2d, #0",
            "movi v14.2d, #0",
            "movi v15.2d, #0",
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "movi v20.2d, #0",
            "movi v21.2d, #0",
            "movi v22.2d, #0",
            "movi v23.2d, #0",
            "movi v24.2d, #0",
            "movi v25.2d, #0",
            "movi v26.2d, #0",
            "movi v27.2d, #0",
            "movi v28.2d, #0",
            "movi v29.2d, #0",
            "movi v30.2d, #0",
            "movi v31.2d, #0",
            "msr FPSR, xzr",
            "msr FPCR, xzr",
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn save_fp_state(_area: &mut FpState) {}
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn restore_fp_state(_area: &FpState) {}
#[cfg(not(target_arch = "aarch64"))]
pub fn zero_fp_state() {}

const _: () = {
    if size_of::<FpState>() != 528 {
        panic!("FpState must be 528 bytes (32 × Q16 + FPSR + FPCR + pad)");
    }
    if align_of::<FpState>() != 16 {
        panic!("FpState must be 16-byte aligned for stp/ldp");
    }
};

// Soft-float kernel: `dot_f32` is the scalar loop. This file is also
// `#[path]`-included by `tests/host/arch-api-tests`; a new `use crate::…`
// has to resolve there too.

/// `Vector::dot_f32` on aarch64: the f32 dot product, left to right.
pub fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut acc: f32 = 0.0;
    for i in 0..n {
        acc += a[i] * b[i];
    }
    acc
}
