// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The image slides in the upper half of Sv39. The low-half alias is not executable, and `phys_to_virt` adds [`LINEAR_OFFSET`].
//! With `KASLR` off the bias is 0 and every function here is the identity.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch_api::isa::riscv64::LINEAR_HIGH;
use azos_arch_api::kaslr::Layout;

pub const ENABLED: bool = azos_arch_api::kaslr::ENABLED;

pub const LAYOUT: Layout = Layout {
    window_start: if LINEAR_HIGH { LINEAR_OFFSET + LINEAR_BYTES } else { UPPER_HALF },
    window_bytes: if LINEAR_HIGH { UPPER_HALF.wrapping_neg() - LINEAR_BYTES } else { UPPER_HALF.wrapping_neg() },
    // One level-1 entry maps 2 MiB (a megapage)...
    align: 2 << 20,
    // ...and one root entry spans 1 GiB, one level-1 table for the image.
    no_cross: 1 << 30,
};
const _: () = assert!(LAYOUT.is_valid());
const _: () = assert!(LAYOUT.window_start.wrapping_add(LAYOUT.window_bytes) == 0);

/// Start of Sv39's upper half, 256 GiB. The same address is in the upper half of Sv48 and Sv57.
pub const UPPER_HALF: u64 = 0xFFFF_FFC0_0000_0000;

/// Where RAM is mapped, above its physical address: the start of the upper half (Kconfig `RV_LINEAR_HIGH`), or 0 for the identity.
pub const LINEAR_OFFSET: u64 = if LINEAR_HIGH { UPPER_HALF } else { 0 };
/// The upper half's share for RAM; the image slides in the 64 GiB above it.
pub const LINEAR_BYTES: u64 = 192 << 30;

/// The first physical address no map of RAM reaches. The identity map ends below the kernel stacks at the top of the low half;
/// the high one leaves a gigapage under the image, where the text patcher's alias goes.
pub const fn ram_ceiling(kstack_window: usize) -> usize {
    if LINEAR_HIGH { (LINEAR_BYTES - (1 << 30)) as usize } else { super::KSTACK_WINDOW_END - kstack_window }
}

pub const IMAGE_REGION_BASE: u64 = LAYOUT.window_start;
pub const BOOT_GIGAPAGES: usize = 256;

/// Run VA minus PA. Written before the first MMU-on instruction. `boot.S` loads this name.
#[unsafe(no_mangle)]
pub static AZOS_RV64_IMAGE_BIAS: AtomicU64 = AtomicU64::new(0);

/// `boot.S` installs this on every hart for the jump to the slid address. The boot hart leaves it at paging-on, a secondary right after the jump.
#[unsafe(no_mangle)]
pub static AZOS_RV64_BOOT_SATP: AtomicU64 = AtomicU64::new(0);

static SLIDE_BITS: AtomicU64 = AtomicU64::new(0);

static SEED_SOURCES: AtomicU64 = AtomicU64::new(0);

pub const HW_SOURCE: &str = "zkr";

#[inline(always)]
pub fn image_bias() -> u64 {
    if ENABLED { AZOS_RV64_IMAGE_BIAS.load(Ordering::Relaxed) } else { 0 }
}

#[inline(always)]
pub fn image_slid() -> bool {
    ENABLED && image_bias() != 0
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
pub fn phys_of(va: u64) -> u64 {
    if is_image_va(va) {
        image_phys(va)
    } else if va >= LINEAR_OFFSET {
        va - LINEAR_OFFSET
    } else {
        va
    }
}

pub static BOOT_SEED: azos_arch_api::kaslr::BootSeed = azos_arch_api::kaslr::BootSeed::new();

pub fn set_image_bias(bias: u64, satp: u64, bits: u32, sources: u64) {
    SLIDE_BITS.store(bits as u64, Ordering::Relaxed);
    SEED_SOURCES.store(sources, Ordering::Relaxed);
    AZOS_RV64_BOOT_SATP.store(satp, Ordering::Relaxed);
    AZOS_RV64_IMAGE_BIAS.store(bias, Ordering::Release);
}

pub fn slide_bits() -> u32 {
    SLIDE_BITS.load(Ordering::Relaxed) as u32
}

pub fn seed_sources() -> u64 {
    SEED_SOURCES.load(Ordering::Relaxed)
}

pub const BOOT_LEAF: u64 = 0xCF;
/// No X. A hart executes on the 1:1 map only between writing `satp` and jumping, and only inside the image's gigapage.
pub const BOOT_DATA_LEAF: u64 = 0xC7;
pub const PTE_V: u64 = 1;

pub const fn boot_gigapage(i: usize, exec: bool) -> u64 {
    // PPN = PA >> 12, stored from bit 10: PA = i << 30 -> i << 28.
    ((i as u64) << 28) | if exec { BOOT_LEAF } else { BOOT_DATA_LEAF }
}

pub const fn table_pte(pa: u64) -> u64 {
    ((pa >> 12) << 10) | PTE_V
}

pub const fn mega_pte(pa: u64) -> u64 {
    ((pa >> 12) << 10) | BOOT_LEAF
}

/// MODE is 8 (Sv39), ASID 0.
pub const fn boot_satp(root_pa: u64) -> u64 {
    (8u64 << 60) | (root_pa >> 12)
}

pub const fn vpn2(va: u64) -> usize {
    ((va >> 30) & 0x1FF) as usize
}
pub const fn vpn1(va: u64) -> usize {
    ((va >> 21) & 0x1FF) as usize
}

/// Panic-free: boot runs this while a slid word names an address that is not mapped yet.
pub fn fill_boot_root(
    root: &mut [u64; 512],
    l1: &mut [u64; 512],
    l1_pa: u64,
    va_block: u64,
    pa_block: u64,
    blocks: u64,
) -> u64 {
    let code_first = (pa_block >> 30) as usize;
    let code_last = ((pa_block + blocks * LAYOUT.align).wrapping_sub(1) >> 30) as usize;
    let mut i = 0usize;
    while i < BOOT_GIGAPAGES {
        root[i] = boot_gigapage(i, i >= code_first && i <= code_last);
        i += 1;
    }
    let first = vpn1(va_block);
    let mut k = 0u64;
    while k < blocks {
        if let Some(e) = l1.get_mut(first + k as usize) {
            *e = mega_pte(pa_block + k * LAYOUT.align);
        } else {
            break;
        }
        k += 1;
    }
    root[vpn2(va_block)] = table_pte(l1_pa);
    k
}

/// The boot root's RAM map at `offset`, [`LINEAR_BYTES`] of it (0: nothing to add to the 1:1 one). Panic-free, as [`fill_boot_root`].
pub fn fill_linear(root: &mut [u64; 512], offset: u64) {
    let mut gib = 0;
    while offset != 0 && gib < (LINEAR_BYTES >> 30) as usize {
        if let Some(e) = root.get_mut(vpn2(offset) + gib) {
            *e = boot_gigapage(gib, false);
        }
        gib += 1;
    }
}
