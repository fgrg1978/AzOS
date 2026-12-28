// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, `satp` = 0. `boot.S` gave every relocated word its link-time value; after `relocate_image` slid them, nothing here may load one
//! (a `panic!` loads its `Location`): the slid addresses are not mapped yet. Addresses come from `boot.S` or `&raw` of a `static` here.

use azos_arch_api::kaslr::{self as shared, Cause, Failure, SEED_DT, SEED_HW};
use azos_arch_api::isa::ExtPolicy;
use azos_arch_api::{BootTable, BootToken};

use super::kaslr::{boot_satp, fill_boot_root, fill_linear, set_image_bias, LAYOUT, LINEAR_OFFSET, BOOT_SEED};

#[repr(C, align(4096))]
struct Table([u64; 512]);

static BOOT_ROOT: BootTable<Table> = BootTable::new(Table([0; 512]));
static BOOT_L1: BootTable<Table> = BootTable::new(Table([0; 512]));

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

fn seed(dt: Option<u64>) -> (Option<u64>, u64) {
    let hw = zkr_word();
    let sources = (hw.is_some() as u64) * SEED_HW | (dt.is_some() as u64) * SEED_DT;
    (shared::mix(hw, dt), sources)
}

/// `img`/`img_end` are the physical `_start` and `_kernel_end`, `rela`/`rela_end` the relocation table.
///
/// # Safety
/// Boot hart, `satp` = 0, before the image has been slid.
unsafe fn boot(held: &mut BootToken, dt: Option<u64>, img: u64, img_end: u64, rela: u64, rela_end: u64) -> Result<(), Failure> {
    let (entropy, sources) = seed(dt);
    let bytes = img_end.wrapping_sub(img);
    // With RAM mapped elsewhere the image cannot stay at its load address: without a seed `probe` takes the first slot.
    let forced = LINEAR_OFFSET != 0 && entropy.is_none() && !matches!(shared::POLICY, ExtPolicy::Require);
    let plan = shared::plan(&LAYOUT, img, img, bytes, if forced { Some(0) } else { entropy });
    // Delta 0 still walks: a table `boot.S` could not apply whole is refused here.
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

    // Statics of the image, so with satp = 0 their PC-relative addresses are physical.
    let root_pa = BOOT_ROOT.as_ptr() as u64;
    let l1_pa = BOOT_L1.as_ptr() as u64;
    let (va_block, pa_block, blocks) = shared::image_blocks(&LAYOUT, plan.image_va, img, bytes);
    // `no_cross` keeps the image inside one root entry, so one level-1 table maps all of it.
    let Some((root, l1)) = held.pair(&BOOT_ROOT, &BOOT_L1) else { park(b"\r\n[KASLR] FATAL: one boot table named twice; halting\r\n") };
    fill_boot_root(&mut root.0, &mut l1.0, l1_pa, va_block, pa_block, blocks);
    fill_linear(&mut root.0, LINEAR_OFFSET);
    let satp = boot_satp(root_pa);
    set_image_bias(plan.image_va.wrapping_sub(img), satp, if forced { 0 } else { plan.bits }, sources);
    Ok(())
}

/// A failure prints on SBI's legacy console and parks the hart: no kernel console exists yet.
///
/// # Safety
/// As [`boot`].
pub unsafe fn boot_or_park(dt: Option<u64>, img: u64, img_end: u64, rela: u64, rela_end: u64) {
    let Some(mut held) = BootToken::take() else { park(b"\r\n[KASLR] FATAL: the boot tables are already held; halting\r\n") };
    // SAFETY: this function's contract.
    if let Err(f) = unsafe { boot(&mut held, dt, img, img_end, rela, rela_end) } {
        park(f.text());
    }
}

fn park(msg: &[u8]) -> ! {
    early_say(msg);
    loop {
        // SAFETY: `wfi` has no side effect on memory.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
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
