// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pool leaves carry overlay index [`POINDEX`]. `POR_EL1` denies writes except across the one store (FEAT_S1POE).
//! DAIF stays masked so an SError or a debug exception cannot run while the pool is writable.
//! The asm is not `nomem`: it is the barrier around that store.

/// Pool overlay index. Index 0 is every other kernel page and stays read-write-execute.
pub const POINDEX: u64 = 1;
pub const PTE_POINDEX_SHIFT: u32 = 60;
pub const PTE_POINDEX_MASK: u64 = 0b111 << PTE_POINDEX_SHIFT;
/// Stage-1 overlays apply to EL1 data accesses.
pub const TCR2_EL1_POE: u64 = 1 << 3;
pub const OVL_R: u64 = 0b001;
pub const OVL_X: u64 = 0b010;
pub const OVL_W: u64 = 0b100;
pub const POR_LOCKED: u64 = (OVL_R | OVL_X | OVL_W) | OVL_R << (4 * POINDEX);
/// EL1 may access `TCR2_EL1`. Without it the first write traps to EL2.
pub const HCRX_TCR2EN: u64 = 1 << 14;
/// `nPOR_EL1`: 1 lets EL1 access `POR_EL1`. Bit 59 is `nPOR_EL0`. The boot trampoline's immediate is this constant.
pub const HFGXTR_NPOR_EL1: u64 = 1 << 60;
const DAIF_SHIFT: u32 = 32;

pub const fn tag(word: u64) -> u64 {
    (word & !PTE_POINDEX_MASK) | POINDEX << PTE_POINDEX_SHIFT
}

pub const fn opened(por: u64) -> u64 {
    por | OVL_W << (4 * POINDEX)
}

pub const fn pack(por: u64, daif: u64) -> u64 {
    (por & 0xFFFF_FFFF) | daif << DAIF_SHIFT
}

pub const fn unpack(token: u64) -> (u64, u64) {
    (token & 0xFFFF_FFFF, token >> DAIF_SHIFT)
}

pub const fn denies_writes(tcr2: u64, por: u64) -> bool {
    tcr2 & TCR2_EL1_POE != 0 && por & 0xFFFF_FFFF == POR_LOCKED
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn lock_this_cpu() -> bool {
    // SAFETY: EL1; FEAT_S1POE and FEAT_TCR2 are present (the caller's probe) and EL2 let EL1 at the registers, so these accesses do not trap. PIE only when the boot CPU found FEAT_S1PIE.
    unsafe {
        core::arch::asm!("msr S3_0_C10_C2_4, {por}", por = in(reg) POR_LOCKED, options(nostack, preserves_flags));
        super::pie::write_tcr2(true, super::pie::on());
    }
    locked_this_cpu()
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn locked_this_cpu() -> bool {
    let (tcr2, por): (u64, u64);
    // SAFETY: reads of registers the lock programmed.
    unsafe {
        core::arch::asm!("mrs {0}, S3_0_C2_C0_3", "mrs {1}, S3_0_C10_C2_4",
            out(reg) tcr2, out(reg) por, options(nomem, nostack, preserves_flags));
    }
    denies_writes(tcr2, por)
}

/// Masks DAIF, then lifts the pool's write-deny. The token is for [`close`].
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
pub fn open() -> u64 {
    let (daif, por): (u64, u64);
    // SAFETY: `DAIFSet #0xf` masks D, A, I and F; `close` writes DAIF back. POR_EL1 exists (the lock ran).
    unsafe {
        core::arch::asm!("mrs {d}, DAIF", "msr DAIFSet, #0xf", "mrs {p}, S3_0_C10_C2_4",
            d = out(reg) daif, p = out(reg) por, options(nostack));
        core::arch::asm!("msr S3_0_C10_C2_4, {o}", "isb", o = in(reg) opened(por), options(nostack));
    }
    pack(por, daif)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(always)]
pub fn close(token: u64) {
    let (por, daif) = unpack(token);
    // SAFETY: puts back what `open` read.
    unsafe {
        core::arch::asm!("msr S3_0_C10_C2_4, {p}", "isb", "msr DAIF, {d}",
            p = in(reg) por, d = in(reg) daif, options(nostack));
    }
}
