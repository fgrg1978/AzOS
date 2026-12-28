// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, on the boot CPU, after the identity map and before the upper-half jump.
//! `boot.S` gave every relocated word the physical address it has now. `relocate_image` moves them to the upper half, which is not mapped
//! yet: nothing after it may load one, so no `panic!` here (it loads its `Location`).

use azos_arch_api::kaslr::{self as shared, Failure, SEED_DT, SEED_HW};

use super::kaslr::{run_plan, set_image_bias, BOOT_SEED};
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

fn seed(dt: Option<u64>) -> (Option<u64>, u64) {
    let hw = rndrrs();
    let sources = (hw.is_some() as u64) * SEED_HW | (dt.is_some() as u64) * SEED_DT;
    (shared::mix(hw, dt), sources)
}

/// `img`/`img_end` are `_start` and `_kernel_end` as the loader placed them. The slide is from `KERNEL_VA_OFFSET | img`, not from the link address.
///
/// # Safety
/// Boot CPU, EL1, identity map live, before the image has been slid and before the upper-half jump.
pub unsafe fn boot(
    dt: Option<u64>,
    img: u64,
    img_end: u64,
    rela: u64,
    rela_end: u64,
    link_pa: u64,
) -> Result<(), Failure> {
    let (entropy, sources) = seed(dt);
    let bytes = img_end.wrapping_sub(img);
    let link_va = KERNEL_VA_OFFSET | link_pa;
    // Refused before the walk: the refusal's text may be reached through a relocated word.
    let (plan, delta) = match run_plan(link_va, img, bytes, entropy) {
        Ok(p) => p,
        Err(c) => return Err(Failure::Refused(c)),
    };
    // SAFETY: `rela..rela_end` lies inside the image (checked), which the
    // identity map maps writable and the caller owns; nothing else runs.
    let applied = unsafe {
        shared::relocate_image(img, img_end, rela, rela_end, link_va, delta, shared::R_AARCH64_RELATIVE)
    };
    if let Err(e) = applied {
        return Err(Failure::Relocation(e));
    }
    // `boot.S` and every secondary read the bias after the walk.
    set_image_bias(plan.image_va.wrapping_sub(img), plan.bits, sources);
    BOOT_SEED.keep(entropy);
    Ok(())
}
