// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, `satp` = 0, before any relocated pointer is loaded. No `panic!`: that path loads a `Location` the relocations have not fixed. Addresses come from `boot.S` or `&raw` of a `static` here.

use azos_arch_api::kaslr::{self as shared, Cause, Failure, SEED_DT, SEED_HW};
use azos_arch_api::isa::ExtPolicy;

use super::kaslr::{boot_satp, fill_boot_root, fill_linear, set_image_bias, LAYOUT, LINEAR_OFFSET, BOOT_SEED};

#[repr(C, align(4096))]
struct Table([u64; 512]);

static mut BOOT_ROOT: Table = Table([0; 512]);
static mut BOOT_L1: Table = Table([0; 512]);

/// Linux caps a flattened tree at 2 MiB. The cap also bounds the in-place erase.
const DT_CAP: usize = 2 << 20;

fn zkr_word() -> Option<u64> {
    if !azos_arch_api::isa::riscv64::ZKR.allowed() {
        return None;
    }
    let mut acc = 0u64;
    let mut words = 0u32;
    let mut tries = 0u32;
    while words < 4 {
        match crate::seed::read() {
            azos_arch_api::entropy::Draw::Bytes { word, len } if len >= 2 => {
                acc = acc << 16 | (word & 0xFFFF);
                words += 1;
                tries = 0;
            }
            azos_arch_api::entropy::Draw::Dead => return None,
            _ => {
                if tries >= azos_arch_api::entropy::RETRIES {
                    return None;
                }
                tries += 1;
            }
        }
    }
    Some(acc)
}

/// A device tree whose own size overlaps `[img, img_end)` is not read: the seed is erased in place.
///
/// # Safety
/// `dtb` must be readable and writable for [`DT_CAP`] bytes when it is not 0
/// (RAM, with satp = 0).
unsafe fn seed(dtb: u64, img: u64, img_end: u64) -> (Option<u64>, u64) {
    let hw = zkr_word();
    // The tree's own size, not the cap: firmware may place it just behind the image.
    // SAFETY: the caller's contract.
    let dt_len = if dtb != 0 { unsafe { shared::fdt_size(dtb as *const u8, DT_CAP) } } else { None };
    let dt = match dt_len {
        Some(n) if !shared::overlaps(dtb, n as u64, img, img_end.wrapping_sub(img)) => {
            // SAFETY: the caller's contract; the tree is `n` bytes.
            unsafe { shared::take_dt_seed(dtb as *mut u8, n) }
        }
        _ => None,
    };
    let sources = (hw.is_some() as u64) * SEED_HW | (dt.is_some() as u64) * SEED_DT;
    (shared::mix(hw, dt), sources)
}

/// `img`/`img_end` are the physical `_start` and `_kernel_end`, `rela`/`rela_end` the relocation table, `dtb` 0 for none.
///
/// # Safety
/// Boot hart, `satp` = 0, before any relocation has been applied.
pub unsafe fn boot(dtb: u64, img: u64, img_end: u64, rela: u64, rela_end: u64) -> Result<(), Failure> {
    // SAFETY: the caller's contract.
    let (entropy, sources) = unsafe { seed(dtb, img, img_end) };
    let bytes = img_end.wrapping_sub(img);
    // With RAM mapped elsewhere the image cannot stay at its load address: without a seed `probe` takes the first slot.
    let forced = LINEAR_OFFSET != 0 && entropy.is_none() && !matches!(shared::POLICY, ExtPolicy::Require);
    let plan = shared::plan(&LAYOUT, img, img, bytes, if forced { Some(0) } else { entropy });
    // Delta 0 still walks: a RELA target is left zero and must become its link-time value, including before a refusal is printed.
    let delta = match &plan { Ok(p) => p.delta, Err(_) => 0 };
    // SAFETY: `rela..rela_end` lies inside the image (checked), which is RAM the caller owns, mapped by nothing yet; nothing else runs.
    let applied =
        unsafe { shared::relocate_image(img, img_end, rela, rela_end, img, delta, shared::R_RISCV_RELATIVE) };
    if let Err(e) = applied {
        return Err(Failure::Relocation(e));
    }
    let plan = match plan {
        Ok(p) => p,
        Err(c) => return Err(Failure::Refused(c)),
    };
    BOOT_SEED.keep(entropy);
    if plan.bits == 0 {
        if LINEAR_OFFSET != 0 {
            return Err(Failure::Refused(Cause::NoSlot));
        }
        set_image_bias(0, 0, 0, sources);
        return Ok(());
    }

    let root = &raw mut BOOT_ROOT;
    let l1 = &raw mut BOOT_L1;
    let (va_block, pa_block, blocks) = shared::image_blocks(&LAYOUT, plan.image_va, img, bytes);
    // SAFETY: boot hart, nothing maps these yet; they are statics of the image, so their addresses (PC-relative) are physical. `no_cross` keeps the image inside one root entry, so one level-1 table maps all of it.
    unsafe {
        fill_boot_root(&mut (*root).0, &mut (*l1).0, l1 as u64, va_block, pa_block, blocks);
        fill_linear(&mut (*root).0, LINEAR_OFFSET);
    }
    let satp = boot_satp(root as u64);
    set_image_bias(plan.image_va.wrapping_sub(img), satp, if forced { 0 } else { plan.bits }, sources);
    Ok(())
}

/// A failure prints on SBI's legacy console and parks the hart: no kernel console exists yet.
///
/// # Safety
/// As [`boot`]; the C ABI is `boot.S`'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn riscv64_early_kaslr(dtb: u64, img: u64, img_end: u64, rela: u64, rela_end: u64) {
    // SAFETY: this function's contract.
    if let Err(f) = unsafe { boot(dtb, img, img_end, rela, rela_end) } {
        early_say(f.text());
        loop {
            // SAFETY: `wfi` has no side effect on memory.
            unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
        }
    }
}

fn early_say(msg: &[u8]) {
    let mut i = 0usize;
    while i < msg.len() {
        // SAFETY: i < len.
        let c = unsafe { *msg.as_ptr().add(i) } as usize;
        let _ = crate::firmware::sbi_call(crate::firmware::EXT_LEGACY_PUTCHAR, 0, [c, 0, 0, 0, 0, 0]);
        i += 1;
    }
}
