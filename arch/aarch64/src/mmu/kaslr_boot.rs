// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, on the boot CPU, after the identity map and before the upper-half jump.
//! Pointer words still hold link-time values, so this path takes physical addresses from `boot.S` and must not panic.

use azos_arch_api::kaslr::{self as shared, Failure, SEED_DT, SEED_HW};

use super::kaslr::{run_plan, set_image_bias};
use super::KERNEL_VA_OFFSET;

/// `ID_AA64ISAR0_EL1.RNDR` (bits 63:60): FEAT_RNG.
#[inline(always)]
fn has_rng() -> bool {
    let isar0: u64;
    // SAFETY: an ID register read, legal at EL1 on every Armv8 core.
    unsafe { core::arch::asm!("mrs {0}, ID_AA64ISAR0_EL1", out(reg) isar0, options(nomem, nostack, preserves_flags)) };
    (isar0 >> 60) & 0xF != 0
}

/// `None` when `A64_RNG` is off, the core has no FEAT_RNG, or the source stays empty for `ENTROPY_CPU_RETRIES` tries.
#[inline(always)]
fn rndrrs() -> Option<u64> {
    if !azos_arch_api::isa::aarch64::RNG.gate(has_rng()) {
        return None;
    }
    let mut tries = 0u32;
    loop {
        let (v, ok): (u64, u64);
        // SAFETY: FEAT_RNG was just probed, so RNDRRS is readable at EL1. No data sets NZCV.Z and the read writes NZCV.
        unsafe {
            core::arch::asm!(
                "mrs {v}, S3_3_C2_C4_1",
                "cset {ok}, ne",
                v = out(reg) v, ok = out(reg) ok,
                options(nostack, nomem),
            );
        }
        if ok != 0 {
            return Some(v);
        }
        if tries >= azos_arch_api::entropy::RETRIES {
            return None;
        }
        tries += 1;
    }
}

/// `dtb_bytes` is how much of the tree the identity map covers. A tree whose `totalsize` overlaps `[img, img_end)` is not read.
///
/// # Safety
/// `dtb` is readable and writable for `dtb_bytes` bytes when `dtb_bytes` is not 0.
unsafe fn seed(dtb: u64, dtb_bytes: usize, img: u64, img_end: u64) -> (Option<u64>, u64) {
    let hw = rndrrs();
    // QEMU puts the Image inside the window the tree was given, so use the header's `totalsize`.
    // SAFETY: the caller's contract.
    let dt_len = if dtb_bytes != 0 { unsafe { shared::fdt_size(dtb as *const u8, dtb_bytes) } } else { None };
    let dt = match dt_len {
        Some(n) if !shared::overlaps(dtb, n as u64, img, img_end.wrapping_sub(img)) => {
            // SAFETY: the caller's contract; the tree is `n` bytes, all inside the window.
            unsafe { shared::take_dt_seed(dtb as *mut u8, n) }
        }
        _ => None,
    };
    // A zero seed is an erased property, not a source.
    let dt = match dt { Some(0) => None, other => other };
    let sources = (hw.is_some() as u64) * SEED_HW | (dt.is_some() as u64) * SEED_DT;
    (shared::mix(hw, dt), sources)
}

/// `img`/`img_end` are `_start` and `_kernel_end` as the loader placed them. The slide is from `KERNEL_VA_OFFSET | img`, not from the link address.
///
/// # Safety
/// Boot CPU, EL1, identity map live, before any relocation and before the upper-half jump.
pub unsafe fn boot(
    dtb: u64,
    dtb_bytes: usize,
    img: u64,
    img_end: u64,
    rela: u64,
    rela_end: u64,
    link_pa: u64,
) -> Result<(), Failure> {
    // SAFETY: the caller's contract.
    let (entropy, sources) = unsafe { seed(dtb, dtb_bytes, img, img_end) };
    let bytes = img_end.wrapping_sub(img);
    let link_va = KERNEL_VA_OFFSET | link_pa;
    let (plan, delta) = run_plan(link_va, img, bytes, entropy);
    // Delta 0 still walks: a RELA target is left zero and must become its link-time value. The walk also runs before a refusal is reported.
    // SAFETY: `rela..rela_end` lies inside the image (checked), which the
    // identity map maps writable and the caller owns; nothing else runs.
    let applied = unsafe {
        shared::relocate_image(img, img_end, rela, rela_end, link_va, delta, shared::R_AARCH64_RELATIVE)
    };
    if let Err(e) = applied {
        return Err(Failure::Relocation(e));
    }
    let plan = match plan {
        Ok(p) => p,
        Err(c) => return Err(Failure::Refused(c)),
    };
    // `boot.S` and every secondary read the bias after the walk.
    set_image_bias(plan.image_va.wrapping_sub(img), plan.bits, sources);
    Ok(())
}
