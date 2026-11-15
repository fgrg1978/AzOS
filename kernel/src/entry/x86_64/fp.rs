// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 ring-3 FP/SIMD state: one XSAVE area per task slot (Kconfig
//! `X86_XSAVE_AREA_BYTES`), saved when a context switch leaves it live and
//! restored on the way back to ring 3. Never a #NM trap
//! (`azos_arch::fp`'s module doc: LazyFP).
//!
//! `PerCpu::fp_live` (`%gs:` in the asm) names the area whose state is in
//! this CPU's registers, 0 when none (the state machine is
//! `azos_arch_api::lazy_fp`, the primitives `arch/x86_64/src/user_fp.rs`):
//!
//! * `context_switch.S`: live and an outgoing task -> `x86_64_fp_save`
//!   into that area; live is cleared either way.
//! * `trap_entry.S`, every return to ring 3 with live == 0 ->
//!   [`x86_64_fp_restore`]: the current task's area (its initial image the
//!   first time) into the registers, live = that area.
//!
//! The kernel is soft-float, so between those two points nothing touches
//! the registers, and a switch to a kernel task and back costs one save and
//! one restore, no more than an eager pair would.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch::fp;
use azos_arch::ARCH;
use azos_arch::user_fp::{build_initial_image, XsaveImage, AREA_BYTES};
use azos_sched::fp::USER_FP;

/// Restores done on the way to ring 3 (diagnostics).
pub static RESTORES: AtomicU64 = AtomicU64::new(0);

/// Interrupts masked for the guard's lifetime.
struct IrqMask(azos_arch::InterruptState);
impl IrqMask {
    fn new() -> Self {
        use azos_arch::Interrupts;
        IrqMask(azos_arch::ARCH.disable_all())
    }
}
impl Drop for IrqMask {
    fn drop(&mut self) {
        use azos_arch::Interrupts;
        azos_arch::ARCH.restore(self.0);
    }
}

fn cpu() -> usize {
    azos_arch::cpu::percpu_id()
}

/// The current task's slot as the scheduler holds it, not its TID looked
/// up again (`idx_for_tid`: the hint, a fence and the re-check, on every
/// lazy restore and save of a switch).
fn current() -> Option<(usize, u32)> {
    azos_sched::current_task_slot()
}

/// Enable FP/SIMD for ring 3 on this CPU and pick the save format; the
/// boot CPU prints the choice.
pub fn init_cpu(cpu: usize) {
    let xsaveopt = azos_arch_api::isa::x86_64::XSAVEOPT.allowed();
    match fp::init_cpu(AREA_BYTES, xsaveopt) {
        Ok(mode) if cpu == 0 => azos_drv_sys::kprintln!(
            "[FPU] {:?}, XCR0 {:#x}, {} of {} B per task (X86_XSAVE_AREA_BYTES)",
            mode, fp::xcr0(), fp::area_bytes(), AREA_BYTES),
        Ok(_) => {}
        Err(e) => panic!("x86_64: FP/SIMD state cannot be saved: {e:?}"),
    }
    if cpu == 0 {
        build_initial_image();
    }
}

/// `context_switch.S`: save the live state into `area` (the outgoing
/// task's). Interrupts are masked (the scheduler switches with them off).
///
/// # Safety
/// `area` is the `fp_live` value of this CPU: an area of the task being
/// switched out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn x86_64_fp_save(area: *mut u8) {
    // SAFETY: per the caller; 64-byte aligned, AREA_BYTES long.
    unsafe { fp::save_eager(area) };
}

/// `trap_entry.S`, on a return to ring 3 with nothing live: load the
/// current task's state (its initial image if the slot holds another
/// task's or none) and mark it live. Interrupts are masked.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_fp_restore() {
    // SAFETY: the caller's `cli`; the task running on this CPU.
    if unsafe { USER_FP.make_live(&ARCH, cpu(), current(), 0) } {
        RESTORES.fetch_add(1, Ordering::Relaxed);
    }
}

/// A fresh image (exec): the next return to ring 3 starts from the
/// initial FP state.
pub fn discard_current() {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.discard(&ARCH, cpu(), current()) };
}

/// The current task's ring-3 FP state, for a fork: from the registers when
/// live, else from its area, else the initial image.
pub fn snapshot_current(out: &mut [u8; AREA_BYTES]) {
    // `ForkRegs::fp` sits at offset 0 of an align(64) struct.
    debug_assert!(out.as_ptr() as usize % 64 == 0);
    // SAFETY: `XsaveImage` is `[u8; AREA_BYTES]` at 64-byte alignment, which
    // `out` has there.
    let img = unsafe { &mut *(out.as_mut_ptr() as *mut XsaveImage) };
    // Runtime canary: the child starts from the initial image instead.
    if canary!("x86-fork-fp-skip") {
        fp::init_area(&mut img.0);
        return;
    }
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.snapshot(&ARCH, cpu(), current(), false, img) };
}

/// A forked child's first entry: `state` becomes its saved state, loaded
/// on the way to ring 3.
pub fn adopt(state: &[u8; AREA_BYTES]) {
    let _m = IrqMask::new();
    debug_assert!(state.as_ptr() as usize % 64 == 0);
    // SAFETY: as `snapshot_current`: the same layout, read.
    let img = unsafe { &*(state.as_ptr() as *const XsaveImage) };
    // SAFETY: IRQs masked.
    unsafe { USER_FP.adopt(&ARCH, cpu(), current(), img) };
}
