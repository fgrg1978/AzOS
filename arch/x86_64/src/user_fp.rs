// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 XSAVE, never a `#NM`. `PerCpu::fp_live` is one `%gs:` word the switch asm reads.

use crate::cpu::cfi;
use crate::fp;
use crate::X86_64;
use azos_arch_api::lazy_fp::Area;
use azos_arch_api::{FpFirstUse, UserFp};
use azos_common::cell::{SetOnce, TryCell};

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

/// What the registers hold while no task's state is live. Held for good once built: only `xrstor` reads it, by [`INITIAL`].
static IMAGE: TryCell<XsaveImage> = TryCell::new(XsaveImage([0; AREA_BYTES]));
static INITIAL: SetOnce<usize> = SetOnce::new();

/// Once, on the boot CPU, before a ring-3 task.
pub fn build_initial_image() {
    let mut image = IMAGE.try_lock().expect("x86_64: the initial XSAVE image is built once");
    fp::init_area(&mut image.0);
    INITIAL.put(image.keep().as_ptr().expose_provenance());
}

/// A scrub before the image exists would leave the last task's registers, so it stops the CPU instead.
fn initial_image() -> *const u8 {
    core::ptr::with_exposed_provenance(INITIAL.get().expect("x86_64: FP scrub before the initial XSAVE image"))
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
        // SAFETY: the kept image is 64-byte aligned, AREA_BYTES long and never written again; interrupts are masked.
        unsafe { fp::restore_eager(initial_image()) }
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
