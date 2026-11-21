// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EL2 stage-1 and the per-PE EL1 grant.
//!
//! The identity map is one level-1 table of 512 × 1 GiB blocks, a `const`: a
//! 1:1 map does not depend on the load address, so no PE builds it and no
//! pre-MMU atomic is needed. Gigabytes in [`DEVICE_GIBS`] are Device; the rest
//! are Normal write-back, inner-shareable. The entry stub loads the table.

use super::ptcheck::PeSlots;
use super::{MAX_PES, STACK_SIZE};
use azos_hyp_api::{INV_EL2_MMU, INV_HOST_S2, INV_PSCI};

/// 4 KiB TG0, 39-bit (T0SZ=25), inner WB cacheable + inner-shareable,
/// PS = 40-bit, EL2 RES1 at bits 23 and 31.
pub const TCR_EL2: u64 =
    25 | (1 << 8) | (1 << 10) | (3 << 12) | (0 << 14) | (2 << 16) | (1 << 23) | (1 << 31);

/// Gigabytes of the identity map that are Device (`CONFIG_HYP_MON_DEVICE_GIBS`).
/// The monitor's own gigabyte must not be one: exclusives need Normal memory.
pub const DEVICE_GIBS: u64 = azos_hyp_api::parse_gib_mask(env!("AZOS_HYP_MON_DEVICE_GIBS"));

const fn identity() -> [u64; 512] {
    let mut t = [0u64; 512];
    let mut i = 0usize;
    while i < 512 {
        t[i] = azos_hyp_api::identity_block(i as u64, DEVICE_GIBS);
        i += 1;
    }
    t
}

#[repr(align(4096))]
#[allow(dead_code)] // reason: the table walker reads it through TTBR0_EL2
struct L1([u64; 512]);

#[no_mangle]
static IDENTITY_L1: L1 = L1(identity());

/// EL2 stacks, one per PE, in `.bss`. The entry stub forms each stack top from
/// this symbol.
#[no_mangle]
pub static mut HYP_STACKS: [[u8; STACK_SIZE]; MAX_PES] = [[0; STACK_SIZE]; MAX_PES];

/// Stack slot by full affinity (`keys` first; the entry stub reads it) and the
/// context handed back on resume.
#[no_mangle]
static HYP_PE_SLOTS: PeSlots<MAX_PES> = PeSlots::new();

/// The slot table, PC-relative. The symbol is global, and rustc would reach it
/// through the GOT; this image never relocates, so that would be the link
/// address.
pub fn pe_slots() -> &'static PeSlots<MAX_PES> {
    let p: *const PeSlots<MAX_PES>;
    // SAFETY: the address of a static of this image.
    unsafe {
        core::arch::asm!(
            "adrp {t}, HYP_PE_SLOTS",
            "add {t}, {t}, :lo12:HYP_PE_SLOTS",
            t = out(reg) p,
            options(nomem, nostack, pure),
        );
        &*p
    }
}

/// After the entry stub has turned EL2 stage-1 on. Sets the vectors, HCR, and
/// the EL1 grants; the primary builds host stage-2 and every other entry
/// attaches it. `slot` is this PE's stack index. `primary` is set only for the
/// first entry of the boot PE: a return from power-down, including the boot
/// PE, enters as a secondary. Returns to the stub, which `eret`s into EL1.
///
/// # Safety
/// Called on every entry of a PE, from the entry stub, at EL2 with the MMU on.
#[no_mangle]
pub unsafe extern "C" fn hyp_el2_init(slot: u64, primary: u64) {
    let primary = primary != 0;

    if cfg!(feature = "hyp-no-secondary-init-canary") && !primary {
        // Canary `hyp-no-secondary-init-canary`: a secondary returns before init finishes, so `probe` sees fewer PEs.
        return;
    }

    unsafe {
        // VBAR_EL2: PC-relative, so the PA.
        core::arch::asm!(
            "adrp {t}, _hyp_vectors",
            "add {t}, {t}, :lo12:_hyp_vectors",
            "msr VBAR_EL2, {t}",
            "isb",
            t = out(reg) _,
        );
        // HCR_EL2: EL1 is AArch64, pointer auth is usable at EL1, and TSC traps
        // every SMC. Stage-2 adds VM. The `hyp-tsc-off-canary` drops TSC, so
        // SMCs pass through.
        let tsc: u64 = if cfg!(feature = "hyp-tsc-off-canary") { 0 } else { 1 << 19 };
        core::arch::asm!(
            "msr HCR_EL2, {v}",
            v = in(reg) (1u64 << 31) | (1u64 << 41) | (1u64 << 40) | tsc,
        );
        grant_el1();
    }
    // Stage-2 is per PE: each PE takes the live map before EL1 runs on it.
    if !primary {
        super::s2::attach_host_s2();
    }
    super::pin::init_pe();

    if primary {
        if !cfg!(feature = "hyp-mmu-off-canary") {
            crate::state::HYP.set_invariant(INV_EL2_MMU);
        }
        if !cfg!(feature = "hyp-tsc-off-canary") {
            crate::state::HYP.set_invariant(INV_PSCI);
        }
        // Permissive host stage-2; the monitor image is a hole.
        let (hole, len, top) = crate::arch::s2_hole();
        unsafe { super::s2::build_and_enable(hole, len, top) };
        let _ = INV_HOST_S2;
    }

    crate::hyp_cpu_up(slot, primary as u64);
}

/// EL1 grants, matching `_azos_drop_to_el1`: FP/SIMD, debug, and PMU untrapped,
/// the physical counter and (where present) the GICv3 system registers
/// reachable, and `SCTLR_EL1` with the MMU off (`boot.S` rewrites it before
/// EL1 compiled code) plus `CPACR_EL1`.
unsafe fn grant_el1() {
    unsafe {
        core::arch::asm!(
            "movz {t}, #0x22FF",
            "msr CPTR_EL2, {t}",
            "mov {t}, #0",
            "mrs {d}, ID_AA64DFR0_EL1",
            "sbfx {d}, {d}, #8, #4",
            "cmp {d}, #0",
            "b.le 2f",
            "mrs {t}, PMCR_EL0",
            "ubfx {t}, {t}, #11, #5",
            "2:",
            "msr MDCR_EL2, {t}",
            "mrs {t}, CNTHCTL_EL2",
            "orr {t}, {t}, #3",
            "msr CNTHCTL_EL2, {t}",
            "msr CNTVOFF_EL2, xzr",
            t = out(reg) _,
            d = out(reg) _,
        );
        core::arch::asm!(
            "mrs {t}, ID_AA64PFR0_EL1",
            "ubfx {t}, {t}, #24, #4",
            "cbz {t}, 1f",
            "mov {t}, #0x9",          // ICC_SRE_EL2: SRE | Enable
            "msr S3_4_C12_C9_5, {t}",
            "isb",
            "1:",
            t = out(reg) _,
        );
        core::arch::asm!(
            "movz {t}, #0x0800",
            "movk {t}, #0x30d0, lsl #16", // SCTLR_EL1: MMU off, RES1, SPAN
            "msr SCTLR_EL1, {t}",
            "movz {t}, #0x30, lsl #16",   // CPACR_EL1.FPEN = 0b11
            "msr CPACR_EL1, {t}",
            t = out(reg) _,
        );
    }
}
