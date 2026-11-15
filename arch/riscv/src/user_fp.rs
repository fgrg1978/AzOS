// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The riscv64 F/D register file, `f0..f31` then `fcsr`, moved to and from a
//! 33-word area. Each routine turns `sstatus.FS` to Dirty for its own
//! instructions and puts the caller's value back, so the kernel's own
//! `FS = Off` is never visible to the instructions and the file's dirty
//! state is left as the user's code made it.

pub unsafe fn fd_save(a: *mut u64) {
    unsafe {
        core::arch::asm!(
        ".option push",
        ".option arch, +d",
        "csrr {t}, sstatus",
        "li {m}, 0x6000",
        "or {u}, {t}, {m}",
        "csrw sstatus, {u}",
        "fsd f0, 0({a})",
        "fsd f1, 8({a})",
        "fsd f2, 16({a})",
        "fsd f3, 24({a})",
        "fsd f4, 32({a})",
        "fsd f5, 40({a})",
        "fsd f6, 48({a})",
        "fsd f7, 56({a})",
        "fsd f8, 64({a})",
        "fsd f9, 72({a})",
        "fsd f10, 80({a})",
        "fsd f11, 88({a})",
        "fsd f12, 96({a})",
        "fsd f13, 104({a})",
        "fsd f14, 112({a})",
        "fsd f15, 120({a})",
        "fsd f16, 128({a})",
        "fsd f17, 136({a})",
        "fsd f18, 144({a})",
        "fsd f19, 152({a})",
        "fsd f20, 160({a})",
        "fsd f21, 168({a})",
        "fsd f22, 176({a})",
        "fsd f23, 184({a})",
        "fsd f24, 192({a})",
        "fsd f25, 200({a})",
        "fsd f26, 208({a})",
        "fsd f27, 216({a})",
        "fsd f28, 224({a})",
        "fsd f29, 232({a})",
        "fsd f30, 240({a})",
        "fsd f31, 248({a})",
        "frcsr {u}",
        "sd {u}, 256({a})",
        "csrw sstatus, {t}",
        ".option pop",
        a = in(reg) a, t = out(reg) _, m = out(reg) _, u = out(reg) _,
        );
    }
}

pub unsafe fn fd_load(a: *const u64) {
    unsafe {
        core::arch::asm!(
        ".option push",
        ".option arch, +d",
        "csrr {t}, sstatus",
        "li {m}, 0x6000",
        "or {u}, {t}, {m}",
        "csrw sstatus, {u}",
        "fld f0, 0({a})",
        "fld f1, 8({a})",
        "fld f2, 16({a})",
        "fld f3, 24({a})",
        "fld f4, 32({a})",
        "fld f5, 40({a})",
        "fld f6, 48({a})",
        "fld f7, 56({a})",
        "fld f8, 64({a})",
        "fld f9, 72({a})",
        "fld f10, 80({a})",
        "fld f11, 88({a})",
        "fld f12, 96({a})",
        "fld f13, 104({a})",
        "fld f14, 112({a})",
        "fld f15, 120({a})",
        "fld f16, 128({a})",
        "fld f17, 136({a})",
        "fld f18, 144({a})",
        "fld f19, 152({a})",
        "fld f20, 160({a})",
        "fld f21, 168({a})",
        "fld f22, 176({a})",
        "fld f23, 184({a})",
        "fld f24, 192({a})",
        "fld f25, 200({a})",
        "fld f26, 208({a})",
        "fld f27, 216({a})",
        "fld f28, 224({a})",
        "fld f29, 232({a})",
        "fld f30, 240({a})",
        "fld f31, 248({a})",
        "ld {u}, 256({a})",
        "fscsr {u}",
        "csrw sstatus, {t}",
        ".option pop",
        a = in(reg) a, t = out(reg) _, m = out(reg) _, u = out(reg) _,
        );
    }
}

pub unsafe fn fd_zero() {
    unsafe {
        core::arch::asm!(
        ".option push",
        ".option arch, +d",
        "csrr {t}, sstatus",
        "li {m}, 0x6000",
        "or {u}, {t}, {m}",
        "csrw sstatus, {u}",
        "fmv.d.x f0, zero",
        "fmv.d.x f1, zero",
        "fmv.d.x f2, zero",
        "fmv.d.x f3, zero",
        "fmv.d.x f4, zero",
        "fmv.d.x f5, zero",
        "fmv.d.x f6, zero",
        "fmv.d.x f7, zero",
        "fmv.d.x f8, zero",
        "fmv.d.x f9, zero",
        "fmv.d.x f10, zero",
        "fmv.d.x f11, zero",
        "fmv.d.x f12, zero",
        "fmv.d.x f13, zero",
        "fmv.d.x f14, zero",
        "fmv.d.x f15, zero",
        "fmv.d.x f16, zero",
        "fmv.d.x f17, zero",
        "fmv.d.x f18, zero",
        "fmv.d.x f19, zero",
        "fmv.d.x f20, zero",
        "fmv.d.x f21, zero",
        "fmv.d.x f22, zero",
        "fmv.d.x f23, zero",
        "fmv.d.x f24, zero",
        "fmv.d.x f25, zero",
        "fmv.d.x f26, zero",
        "fmv.d.x f27, zero",
        "fmv.d.x f28, zero",
        "fmv.d.x f29, zero",
        "fmv.d.x f30, zero",
        "fmv.d.x f31, zero",
        "fscsr zero",
        "csrw sstatus, {t}",
        ".option pop",
        t = out(reg) _, m = out(reg) _, u = out(reg) _,
        );
    }
}

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::api_impl::Riscv64;
use azos_arch_api::{FpFirstUse, UserFp};

/// `f0..f31` then `fcsr`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct FdState(pub [u64; 33]);

/// Per hart: the address of the area whose F/D state the registers hold, or 0.
static FP_LIVE: [AtomicUsize; azos_percpu::NR_CPUS] = [const { AtomicUsize::new(0) }; azos_percpu::NR_CPUS];

impl UserFp for Riscv64 {
    type State = FdState;
    const ZERO_STATE: FdState = FdState([0; 33]);
    const FIRST_USE: FpFirstUse = FpFirstUse::Trap;

    #[inline]
    fn fp_init(&self, s: &mut FdState) {
        *s = FdState([0; 33]);
    }
    #[inline]
    unsafe fn fp_save(&self, s: *mut FdState) {
        unsafe { fd_save(s as *mut u64) }
    }
    #[inline]
    unsafe fn fp_load(&self, s: *const FdState) {
        unsafe { fd_load(s as *const u64) }
    }
    #[inline]
    fn fp_live(&self, cpu: usize) -> usize {
        FP_LIVE.get(cpu).map_or(0, |w| w.load(Ordering::Relaxed))
    }
    #[inline]
    fn fp_set_live(&self, cpu: usize, area: usize) {
        if let Some(w) = FP_LIVE.get(cpu) {
            w.store(area, Ordering::Relaxed);
        }
    }
    #[inline]
    fn fp_user_enable(&self) {}
    #[inline]
    fn fp_user_disable(&self) {}
    #[inline]
    fn fp_without_task(&self) -> bool {
        false
    }
}
