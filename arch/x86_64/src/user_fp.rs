// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`UserFp`] for x86_64: ring-3 FP/SIMD state through XSAVE, never a `#NM`
//! trap (`fp`'s module doc). `PerCpu::fp_live` is the live word the switch asm
//! and the return-to-ring-3 asm read with one `%gs:` access.

use core::cell::UnsafeCell;

use crate::fp;
use crate::X86_64;
use azos_arch_api::lazy_fp::Area;
use azos_arch_api::{FpFirstUse, UserFp};

/// Bytes of one area (Kconfig `X86_XSAVE_AREA_BYTES`).
pub const AREA_BYTES: usize = azos_limits::X86_XSAVE_AREA_BYTES;
const _: () = assert!(AREA_BYTES % fp::AREA_ALIGN == 0, "X86_XSAVE_AREA_BYTES must be a multiple of 64");
const _: () = assert!(AREA_BYTES >= fp::LEGACY_BYTES + fp::XSAVE_HEADER_BYTES);

/// One task's XSAVE image, 64-byte aligned.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct XsaveImage(pub [u8; AREA_BYTES]);

// `context_switch.S` hands `x86_64_fp_save` the live word: the area's address.
const _: () = assert!(core::mem::offset_of!(Area<XsaveImage>, state) == 0);

/// What a return to ring 3 loads when there is no current task's area:
/// [`fp::init_area`], built once by the boot CPU ([`build_initial_image`]).
struct Initial(UnsafeCell<XsaveImage>);
// SAFETY: written once, by the boot CPU before any other CPU starts or any
// task reaches ring 3; only read afterwards.
unsafe impl Sync for Initial {}
static INITIAL: Initial = Initial(UnsafeCell::new(XsaveImage([0; AREA_BYTES])));

/// Boot CPU, after [`fp::init_cpu`] chose the format and before any task runs.
pub fn build_initial_image() {
    // SAFETY: see `Initial`.
    fp::init_area(unsafe { &mut (*INITIAL.0.get()).0 });
}

impl UserFp for X86_64 {
    type State = XsaveImage;
    const ZERO_STATE: XsaveImage = XsaveImage([0; AREA_BYTES]);
    const FIRST_USE: FpFirstUse = FpFirstUse::BeforeUserReturn;

    #[inline]
    fn fp_init(&self, s: &mut XsaveImage) {
        fp::init_area(&mut s.0);
    }
    #[inline]
    unsafe fn fp_save(&self, s: *mut XsaveImage) {
        unsafe { fp::save_eager(s as *mut u8) }
    }
    #[inline]
    unsafe fn fp_load(&self, s: *const XsaveImage) {
        unsafe { fp::restore_eager(s as *const u8) }
    }
    #[inline]
    fn fp_live(&self, cpu: usize) -> usize {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: that CPU's own area; a plain word.
        unsafe {
            (&raw const (*crate::cpu::percpu_area(cpu)).fp_live).read_volatile() as usize
        }
        #[cfg(not(target_arch = "x86_64"))]
        todo!("x86_64: PerCpu::fp_live of CPU {cpu}")
    }
    #[inline]
    fn fp_set_live(&self, cpu: usize, area: usize) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: as `fp_live`.
        unsafe {
            (&raw mut (*crate::cpu::percpu_area(cpu)).fp_live).write_volatile(area as u64)
        }
        #[cfg(not(target_arch = "x86_64"))]
        todo!("x86_64: PerCpu::fp_live of CPU {cpu} = {area}")
    }
    #[inline]
    fn fp_user_enable(&self, _frame: usize) {}
    #[inline]
    fn fp_user_disable(&self, _frame: usize) {}
    /// Nothing: no trap guards the registers, and every return to ring 3 loads
    /// the task's state or the initial image first.
    #[inline]
    fn fp_scrub(&self) {}
    /// `xsaveopt` leaves out what is unmodified, so the save is always asked.
    #[inline]
    fn fp_dirty(&self, _frame: usize) -> bool {
        true
    }
    /// Ring 3 must not run on the registers the previous task left (the
    /// switch saves them, it does not scrub them): load the initial image.
    /// Nothing is marked live, so the next return to ring 3 asks again.
    #[inline]
    fn fp_without_task(&self) -> bool {
        // SAFETY: `INITIAL` is built, 64-byte aligned and AREA_BYTES long;
        // the caller has interrupts masked.
        unsafe { fp::restore_eager((*INITIAL.0.get()).0.as_ptr()) };
        true
    }
}
