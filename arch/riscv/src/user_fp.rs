// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The riscv64 F/D register file, `f0..f31` then `fcsr`, moved to and from a
//! 33-word area. Each routine turns `sstatus.FS` to Dirty for its own
//! instructions and puts the caller's `sstatus` back, so the kernel's own
//! `FS = Off` is never visible to the instructions.

/// Store `f0..f31` and `fcsr` into the 33 words at `a`.
///
/// # Safety
/// `a` is writable and 8-byte aligned.
#[inline(never)]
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

/// Load `f0..f31` and `fcsr` from the 33 words at `a`.
///
/// # Safety
/// `a` is readable, 8-byte aligned and holds a state `fd_save` wrote or zeroes.
#[inline(never)]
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

use core::mem::offset_of;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::api_impl::Riscv64;
use crate::trap::TrapFrame;
use azos_arch_api::{FpFirstUse, UserFp};

/// `f0..f31` then `fcsr`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct FdState(pub [u64; 33]);

/// The `sstatus.FS` field and its values: Off (the first F/D instruction is an
/// illegal-instruction trap), Clean (the registers equal the saved state),
/// Dirty (user code wrote them; the hardware sets it).
pub const SSTATUS_FS_MASK: u64 = 3 << 13;
pub const SSTATUS_FS_INITIAL: u64 = 1 << 13;
pub const SSTATUS_FS_CLEAN: u64 = 2 << 13;
pub const SSTATUS_FS_DIRTY: u64 = 3 << 13;

static ZERO: FdState = FdState([0; 33]);

/// Per hart: the address of the area whose F/D state the registers hold, or 0.
static FP_LIVE: [AtomicUsize; azos_percpu::NR_CPUS] = [const { AtomicUsize::new(0) }; azos_percpu::NR_CPUS];

/// The `sstatus` word of the user trap frame at `frame`: what the return to
/// user mode loads, so the FS state a task runs with is decided there.
fn frame_sstatus(frame: usize) -> *mut u64 {
    (frame + offset_of!(TrapFrame, sstatus)) as *mut u64
}

impl UserFp for Riscv64 {
    type State = FdState;
    const ZERO_STATE: FdState = FdState([0; 33]);
    const FIRST_USE: FpFirstUse = FpFirstUse::BeforeUserReturn;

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
    /// `FS = Clean` in the frame: the registers equal the area just loaded.
    /// The frame is the task's, parked or trapped in the kernel.
    #[inline]
    fn fp_user_enable(&self, frame: usize) {
        if frame != 0 {
            // SAFETY: the user trap frame of the task running here.
            unsafe { *frame_sstatus(frame) = *frame_sstatus(frame) & !SSTATUS_FS_MASK | SSTATUS_FS_CLEAN };
        }
    }
    /// Nothing: the frame keeps FS on, and the task's state is loaded again
    /// before it next runs (`LazyFp::acquire`).
    #[inline]
    fn fp_user_disable(&self, _frame: usize) {}
    /// A task that has not used the file runs with `FS = Off` on whatever the
    /// leaver left, so the registers are zeroed.
    #[inline]
    fn fp_scrub(&self) {
        // SAFETY: `ZERO` is 33 readable, aligned words.
        unsafe { fd_load(ZERO.0.as_ptr()) }
    }
    /// The hardware sets `FS = Dirty` on a write; the trap entry stored it in the frame.
    #[inline]
    fn fp_dirty(&self, frame: usize) -> bool {
        // SAFETY: the user trap frame of the task being switched away from,
        // which is still on its stack.
        frame == 0 || !cfg!(feature = "riscv-fp-clean-canary") && unsafe { *frame_sstatus(frame) } & SSTATUS_FS_MASK == SSTATUS_FS_DIRTY
    }
    #[inline]
    fn fp_without_task(&self) -> bool {
        false
    }
}
