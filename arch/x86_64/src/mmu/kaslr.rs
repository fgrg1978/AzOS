// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtual KASLR. `-mcmodel=kernel` plus a 1 GiB AP map puts the window in the first GiB of the top 2 GiB, in 2 MiB steps.
//! Only the virtual base slides. A virtual slide of `s` is recorded as `-s`. Policy `n` folds every function to the old arithmetic.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch_api::kaslr::Layout;

use super::{IMAGE_WINDOW, KERNEL_VA_OFFSET};

pub const ENABLED: bool = azos_arch_api::kaslr::ENABLED;

/// One page directory: one PDPT entry.
pub const LAYOUT: Layout = Layout {
    window_start: KERNEL_VA_OFFSET,
    window_bytes: IMAGE_WINDOW,
    align: 2 << 20,
    no_cross: IMAGE_WINDOW,
};
const _: () = assert!(LAYOUT.is_valid());

pub const IMAGE_REGION_BASE: u64 = LAYOUT.window_start;

static SLIDE_BITS: AtomicU64 = AtomicU64::new(0);

/// [`azos_arch_api::kaslr::SEED_HW`] | [`azos_arch_api::kaslr::SEED_DT`].
static SEED_SOURCES: AtomicU64 = AtomicU64::new(0);

pub const HW_SOURCE: &str = "rdseed/rdrand";

#[inline(always)]
pub fn image_slid() -> bool {
    ENABLED && slide_bits() != 0
}

pub static BOOT_SEED: azos_arch_api::kaslr::BootSeed = azos_arch_api::kaslr::BootSeed::new();

/// Boot CPU only. The slide itself is [`super::set_image_slide`]'s.
#[inline(always)]
pub fn set_boot_result(bits: u32, sources: u64) {
    SLIDE_BITS.store(bits as u64, Ordering::Relaxed);
    SEED_SOURCES.store(sources, Ordering::Relaxed);
}

/// 0 means the image did not slide.
pub fn slide_bits() -> u32 {
    SLIDE_BITS.load(Ordering::Relaxed) as u32
}

pub fn seed_sources() -> u64 {
    SEED_SOURCES.load(Ordering::Relaxed)
}

/// `image_phys = va - KERNEL_VA_OFFSET + slide`, and the slide stored here is the negation of the virtual move.
#[inline(always)]
pub const fn recorded_slide(virtual_slide: u64) -> u64 {
    0u64.wrapping_sub(virtual_slide)
}

/// PD index from [`IMAGE_REGION_BASE`], and the physical address of that 2 MiB block.
#[inline(always)]
pub const fn first_block(image_va: u64, image_pa: u64) -> (usize, u64) {
    let mask = LAYOUT.align - 1;
    (((image_va & !mask) - IMAGE_REGION_BASE) as usize >> 21, image_pa & !mask)
}

/// No NX and no user bit, like the rest of the boot map. Panic-free: the boot runs this while a slid word names an address that is not mapped yet. An entry past the table is skipped.
#[inline(always)]
pub fn fill_image_pd(pd: &mut [u64; 512], first: usize, pa_block: u64, blocks: u64) -> u64 {
    const P: u64 = 1;
    const RW: u64 = 1 << 1;
    const PS: u64 = 1 << 7;
    let mut k = 0u64;
    while k < blocks {
        if let Some(e) = pd.get_mut(first + k as usize) {
            *e = (pa_block + k * LAYOUT.align) | P | RW | PS;
        } else {
            break;
        }
        k += 1;
    }
    k
}
