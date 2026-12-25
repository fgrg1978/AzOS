// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Image window above the linear map. An image VA is not `pa | KERNEL_VA_OFFSET`.
//! Policy `n`: [`ENABLED`] is false and the bias stays `KERNEL_VA_OFFSET`.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch_api::kaslr::Layout;

use super::{Granule, GRANULE, KERNEL_VA_OFFSET};

/// Kconfig `KASLR` is not `n`.
pub const ENABLED: bool = azos_arch_api::kaslr::ENABLED;

/// Upper half of the upper half, stepped by one level-2 block, inside one level-1 root entry.
pub const fn layout_for(g: Granule) -> Layout {
    let bytes = 1u64 << (g.va_bits - 1);
    Layout {
        window_start: g.kernel_va_offset() + bytes,
        window_bytes: bytes,
        align: g.level_size(1) as u64,
        no_cross: g.level_size(2) as u64,
    }
}

pub const LAYOUT: Layout = layout_for(GRANULE);
const _: () = assert!(LAYOUT.is_valid());

pub const IMAGE_REGION_BASE: u64 = LAYOUT.window_start;
/// RAM above this has no linear alias.
pub const LINEAR_MAP_BYTES: u64 = LAYOUT.window_bytes;
const _: () = assert!(IMAGE_REGION_BASE == KERNEL_VA_OFFSET + LINEAR_MAP_BYTES);

/// A refused `require` still returns the distance to the home, so the message's pointers move.
pub const fn run_plan(link_va: u64, img_pa: u64, bytes: u64, entropy: Option<u64>) -> (Result<azos_arch_api::kaslr::Plan, azos_arch_api::kaslr::Cause>, u64) {
    let home_va = KERNEL_VA_OFFSET | img_pa;
    let plan = azos_arch_api::kaslr::plan(&LAYOUT, home_va, img_pa, bytes, entropy);
    let run_va = match &plan { Ok(p) => p.image_va, Err(_) => home_va };
    (plan, run_va.wrapping_sub(link_va))
}

/// Run VA minus PA. `boot.S` loads this with `ldr` before the upper-half jump, and so does every secondary.
#[unsafe(no_mangle)]
pub static AZOS_IMAGE_BIAS: AtomicU64 = AtomicU64::new(KERNEL_VA_OFFSET);

static SLIDE_BITS: AtomicU64 = AtomicU64::new(0);

static SEED_SOURCES: AtomicU64 = AtomicU64::new(0);

pub const HW_SOURCE: &str = "rndrrs";

#[inline(always)]
pub fn image_bias() -> u64 {
    if ENABLED { AZOS_IMAGE_BIAS.load(Ordering::Relaxed) } else { KERNEL_VA_OFFSET }
}

#[inline(always)]
pub fn image_slid() -> bool {
    ENABLED && image_bias() != KERNEL_VA_OFFSET
}

#[inline(always)]
pub fn is_image_va(va: u64) -> bool {
    ENABLED && va >= IMAGE_REGION_BASE
}

#[inline(always)]
pub fn image_phys(va: u64) -> u64 {
    va.wrapping_sub(image_bias())
}

#[inline(always)]
pub const fn kva_to_pa_for(g: Granule, va: u64, bias: u64) -> u64 {
    if va >= layout_for(g).window_start { va.wrapping_sub(bias) } else { va & !g.kernel_va_offset() }
}

/// Image addresses subtract the bias. Anything else clears the offset bits, including an address already physical.
#[inline(always)]
pub fn kva_to_pa(va: u64) -> u64 {
    if ENABLED { kva_to_pa_for(GRANULE, va, image_bias()) } else { va & !KERNEL_VA_OFFSET }
}

pub static BOOT_SEED: azos_arch_api::kaslr::BootSeed = azos_arch_api::kaslr::BootSeed::new();

/// Boot CPU only, before the first conversion of an image address.
pub fn set_image_bias(bias: u64, bits: u32, sources: u64) {
    AZOS_IMAGE_BIAS.store(bias, Ordering::Release);
    SLIDE_BITS.store(bits as u64, Ordering::Relaxed);
    SEED_SOURCES.store(sources, Ordering::Relaxed);
}

pub fn slide_bits() -> u32 {
    SLIDE_BITS.load(Ordering::Relaxed) as u32
}

pub fn seed_sources() -> u64 {
    SEED_SOURCES.load(Ordering::Relaxed)
}
