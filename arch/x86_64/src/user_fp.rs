// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 XSAVE, never a `#NM`. `PerCpu::fp_live` is one `%gs:` word the switch asm reads.

use core::cell::UnsafeCell;

use crate::cpu::cfi;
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

// `ext/hv/hw.rs` saves through the live word: the area's address.
const _: () = assert!(core::mem::offset_of!(Area<XsaveImage>, state) == 0);

/// The task's `IA32_U_CET` and SSP, in the bytes of the legacy region that FXSAVE and XSAVE leave to software (SDM vol. 1, 10.5.1 and 13.4.1).
/// A fresh image has 0 there: no check.
const CFI_WORDS: usize = 464;
const _: () = assert!(CFI_WORDS + 16 <= fp::LEGACY_BYTES);

fn cfi_words(image: *mut XsaveImage) -> *mut [u64; 2] {
    image.cast::<u8>().wrapping_add(CFI_WORDS).cast()
}

/// `IA32_U_CET` in a saved image.
pub fn cfi_word_of(image: &[u8; AREA_BYTES]) -> u64 {
    u64::from_le_bytes(core::array::from_fn(|i| image[CFI_WORDS + i]))
}

/// What the registers hold while no task's state is live.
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
        unsafe {
            fp::save_eager(s as *mut u8);
            cfi_words(s).write(cfi::user_words());
        }
    }
    #[inline]
    unsafe fn fp_load(&self, s: *const XsaveImage) {
        unsafe {
            fp::restore_eager(s as *const u8);
            cfi::load_user_words(cfi_words(s.cast_mut()).read());
        }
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
    /// The kernel runs soft-float over whatever the registers hold, and a speculative read needs no permission.
    #[inline]
    fn fp_scrub(&self) {
        // SAFETY: `INITIAL` is built, 64-byte aligned and AREA_BYTES long; interrupts are masked.
        unsafe { fp::restore_eager((*INITIAL.0.get()).0.as_ptr()) }
    }
    /// `xsaveopt` skips unmodified state, so the save is always asked.
    #[inline]
    fn fp_dirty(&self, _frame: usize) -> bool {
        true
    }
    #[inline]
    fn fp_without_task(&self) -> bool {
        self.fp_scrub();
        cfi::load_user_words([0; 2]);
        true
    }
}
