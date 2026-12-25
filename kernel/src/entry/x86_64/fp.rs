// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One XSAVE area per task. Save when a switch leaves it live, restore on the way back to ring 3. Never a #NM (LazyFP).
//! The kernel is soft-float, so nothing touches the registers between those points.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch::fp;
use azos_arch::ARCH;
use azos_arch::user_fp::{build_initial_image, XsaveImage, AREA_BYTES};
use azos_sched::fp::USER_FP;

pub static RESTORES: AtomicU64 = AtomicU64::new(0);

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

fn current() -> Option<(usize, u32)> {
    azos_sched::current_task_slot()
}

pub fn init_cpu(cpu: usize) {
    use azos_arch_api::isa::x86_64 as p;
    let allowed = fp::allowed_xcr0(p::XSAVE.allowed(), p::AVX.allowed(), p::AVX512F.allowed());
    match fp::init_cpu(AREA_BYTES, allowed, p::XSAVEOPT.allowed(), cpu == 0) {
        Ok(mode) if cpu == 0 => azos_records::kprintln!(
            "[FPU] {:?}, XCR0 {:#x}, {} of {} B per task (X86_XSAVE_AREA_BYTES)",
            mode, fp::xcr0(), fp::area_bytes(), AREA_BYTES),
        Ok(_) => {}
        Err(e) => panic!("x86_64: FP/SIMD state cannot be saved: {e:?}"),
    }
    if cpu == 0 {
        build_initial_image();
    }
}

/// # Safety
/// `area` is the `fp_live` value of this CPU: an area of the task being
/// switched out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn x86_64_fp_save(area: *mut u8) {
    // SAFETY: `area` is this CPU's `fp_live`, 64-byte aligned, `AREA_BYTES` long.
    unsafe { fp::save_eager(area) };
}

#[unsafe(no_mangle)]
pub extern "C" fn x86_64_fp_restore() {
    // SAFETY: the caller's `cli`; the task running on this CPU.
    if unsafe { USER_FP.make_live(&ARCH, cpu(), current(), 0) } {
        RESTORES.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn discard_current() {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.discard(&ARCH, cpu(), current()) };
}

pub fn snapshot_current(out: &mut [u8; AREA_BYTES]) {
    // `ForkRegs::fp` sits at offset 0 of an align(64) struct.
    debug_assert!(out.as_ptr() as usize % 64 == 0);
    // SAFETY: `XsaveImage` is `[u8; AREA_BYTES]` at 64-byte alignment, which `out` has there.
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

pub fn adopt(state: &[u8; AREA_BYTES]) {
    let _m = IrqMask::new();
    debug_assert!(state.as_ptr() as usize % 64 == 0);
    // SAFETY: as `snapshot_current`: the same layout, read.
    let img = unsafe { &*(state.as_ptr() as *const XsaveImage) };
    // SAFETY: IRQs masked.
    unsafe { USER_FP.adopt(&ARCH, cpu(), current(), img) };
}
