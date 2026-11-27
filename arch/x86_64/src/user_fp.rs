// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 XSAVE, never a `#NM`. `PerCpu::fp_live` is one `%gs:` word the switch asm reads.

use core::cell::UnsafeCell;

use crate::fp;
use crate::X86_64;
use azos_arch_api::lazy_fp::Area;
use azos_arch_api::{FpFirstUse, UserFp};

pub const AREA_BYTES: usize = azos_limits::X86_XSAVE_AREA_BYTES;
const _: () = assert!(AREA_BYTES % fp::AREA_ALIGN == 0, "X86_XSAVE_AREA_BYTES must be a multiple of 64");
const _: () = assert!(AREA_BYTES >= fp::LEGACY_BYTES + fp::XSAVE_HEADER_BYTES);

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct XsaveImage(pub [u8; AREA_BYTES]);

// `context_switch.S` hands `x86_64_fp_save` the live word: the area's address.
const _: () = assert!(core::mem::offset_of!(Area<XsaveImage>, state) == 0);

/// Loaded on return to ring 3 when no task area is live.
struct Initial(UnsafeCell<XsaveImage>);
// SAFETY: written once by the boot CPU before any other CPU or ring-3 task; only read after.
unsafe impl Sync for Initial {}
static INITIAL: Initial = Initial(UnsafeCell::new(XsaveImage([0; AREA_BYTES])));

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
    /// No trap guards the registers. Every return to ring 3 loads state first.
    #[inline]
    fn fp_scrub(&self) {}
    /// `xsaveopt` skips unmodified state, so the save is always asked.
    #[inline]
    fn fp_dirty(&self, _frame: usize) -> bool {
        true
    }
    /// The switch saves the previous task's registers and does not scrub them.
    #[inline]
    fn fp_without_task(&self) -> bool {
        // SAFETY: `INITIAL` is built, 64-byte aligned and AREA_BYTES long; interrupts are masked.
        unsafe { fp::restore_eager((*INITIAL.0.get()).0.as_ptr()) };
        true
    }
}
