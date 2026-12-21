// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! FEAT_S1PIE. UXN (54), PXN (53), DBM (51) and AP\[1\] (6) select the `PIR_EL1` / `PIRE0_EL1` nibble.
//! Writable leaves set DBM (`mmu::WRITE_DBM`) and `TCR_EL1.HD` stays clear, so the same word is valid with PIE off.
//! Bit 7 stays clear on every writable index this code builds.

use super::pte_fmt::{AP_EL0, AP_RO, DBM, PXN, UXN};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Index bits, low first: AP\[1\], DBM, PXN, UXN.
pub const PI_BITS: [u32; 4] = [6, 51, 53, 54];


pub const fn pi_index(word: u64) -> usize {
    let mut i = 0;
    let mut k = 0;
    while k < 4 {
        i |= (((word >> PI_BITS[k]) & 1) as usize) << k;
        k += 1;
    }
    i
}

/// `_O`: the permission overlay applies.
pub const PIE_NONE_O: u64 = 0x0;
pub const PIE_R_O: u64 = 0x1;
pub const PIE_X_O: u64 = 0x2;
pub const PIE_RX_O: u64 = 0x3;
pub const PIE_RW_O: u64 = 0x5;
pub const PIE_RWX_O: u64 = 0x7;
pub const PIE_R: u64 = 0x8;
/// GCS load/store, plain store refused. Reserved without FEAT_GCS.
pub const PIE_GCS: u64 = 0x9;
pub const PIE_RX: u64 = 0xa;
pub const PIE_RW: u64 = 0xc;
pub const PIE_RWX: u64 = 0xe;

/// PXN alone. The page-table code never produces this index.
pub const GCS_INDEX: usize = 0b0100;

/// `TCR2_EL1.PIE` (bit 1).
pub const TCR2_EL1_PIE: u64 = 1 << 1;
/// `nPIR_EL1` (bit 58) and `nPIRE0_EL1` (bit 57): 1 lets EL1 at the register.
pub const HFGXTR_NPIR_EL1: u64 = 1 << 58;
pub const HFGXTR_NPIRE0_EL1: u64 = 1 << 57;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rwx {
    pub r: bool,
    pub w: bool,
    pub x: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub el1: Rwx,
    pub el0: Rwx,
}

const fn bit(word: u64, b: u64) -> bool {
    word & b != 0
}

/// `TCR_EL1.HD` and `SCTLR_EL1.WXN` off, DBM ignored. EL1 never executes a page EL0 can write.
pub const fn direct(word: u64) -> Access {
    let (user, ro) = (bit(word, AP_EL0), bit(word, AP_RO));
    Access {
        el1: Rwx { r: true, w: !ro, x: !bit(word, PXN) && !(user && !ro) },
        el0: Rwx { r: user, w: user && !ro, x: !bit(word, UXN) },
    }
}

/// Kernel leaves: UXN, no AP\[1\]. User leaves: PXN and AP\[1\].
pub const fn produced(i: usize) -> bool {
    let (user, pxn, uxn) = (i & 1 != 0, i & 4 != 0, i & 8 != 0);
    (uxn && !user) || (pxn && user)
}

/// Writable when DBM is set, read-only when it is clear. [`direct`] reads that word to fill the registers.
pub const fn index_leaf(i: usize) -> u64 {
    let mut w = 0;
    let mut k = 0;
    while k < 4 {
        if (i >> k) & 1 != 0 {
            w |= 1 << PI_BITS[k];
        }
        k += 1;
    }
    if w & DBM == 0 { w | AP_RO } else { w }
}

/// `None` for write without read.
pub const fn encode(p: Rwx) -> Option<u64> {
    match (p.r, p.w, p.x) {
        (false, false, false) => Some(PIE_NONE_O),
        (true, false, false) => Some(PIE_R_O),
        (false, false, true) => Some(PIE_X_O),
        (true, false, true) => Some(PIE_RX_O),
        (true, true, false) => Some(PIE_RW_O),
        (true, true, true) => Some(PIE_RWX_O),
        _ => None,
    }
}

/// `(access, gcs, overlay applies)`. `None` for an encoding this kernel never writes.
pub const fn decode(n: u64) -> Option<(Rwx, bool, bool)> {
    const fn p(r: bool, w: bool, x: bool) -> Rwx {
        Rwx { r, w, x }
    }
    Some(match n {
        PIE_NONE_O => (p(false, false, false), false, true),
        PIE_R_O => (p(true, false, false), false, true),
        PIE_X_O => (p(false, false, true), false, true),
        PIE_RX_O => (p(true, false, true), false, true),
        PIE_RW_O => (p(true, true, false), false, true),
        PIE_RWX_O => (p(true, true, true), false, true),
        PIE_R => (p(true, false, false), false, false),
        PIE_GCS => (p(true, false, false), true, false),
        PIE_RX => (p(true, false, true), false, false),
        PIE_RW => (p(true, true, false), false, false),
        PIE_RWX => (p(true, true, true), false, false),
        _ => return None,
    })
}


pub const fn nibble(reg: u64, i: usize) -> u64 {
    (reg >> (4 * i)) & 0xF
}


pub const fn with_nibble(reg: u64, i: usize, n: u64) -> u64 {
    (reg & !(0xF << (4 * i))) | (n & 0xF) << (4 * i)
}

const fn build(el1: bool) -> u64 {
    let mut v = 0;
    let mut i = 0;
    while i < 16 {
        let n = if produced(i) {
            let a = direct(index_leaf(i));
            match encode(if el1 { a.el1 } else { a.el0 }) {
                Some(n) => n,
                None => panic!("a produced index has no encoding"),
            }
        } else if i == GCS_INDEX && el1 {
            PIE_GCS
        } else {
            PIE_NONE_O
        };
        v = with_nibble(v, i, n);
        i += 1;
    }
    v
}

/// Direct meaning of each produced index, GCS at [`GCS_INDEX`], nothing elsewhere.
pub const PIR_EL1_VALUE: u64 = build(true);
/// EL0. Kernel indices and the GCS page grant nothing.
pub const PIRE0_EL1_VALUE: u64 = build(false);
const _: () = assert!(!produced(GCS_INDEX));

/// `ndirty_removes_write`: bit 7 takes write away. No produced word depends on that.
pub const fn indirect(word: u64, pir: u64, pire0: u64, ndirty_removes_write: bool) -> Option<Access> {
    let i = pi_index(word);
    let (Some((mut el1, ..)), Some((mut el0, ..))) = (decode(nibble(pir, i)), decode(nibble(pire0, i))) else {
        return None;
    };
    if ndirty_removes_write && bit(word, AP_RO) {
        el1.w = false;
        el0.w = false;
    }
    Some(Access { el1, el0 })
}

/// PXN set. UXN, DBM, AP\[1\] and AP\[2\] clear. With PIE off that word is kernel RW which EL0 may execute. The window that uses it runs no EL0.
pub const fn gcs_leaf(rw: u64) -> u64 {
    (rw & !(UXN | DBM | AP_EL0 | AP_RO)) | PXN
}

/// The generic decoder reads this leaf read-only.
pub const fn is_gcs_leaf(word: u64) -> bool {
    pi_index(word) == GCS_INDEX
}

/// Other fields are 0: they are UNKNOWN out of reset and change what a descriptor means.
pub const fn tcr2_value(poe: bool, pie: bool) -> u64 {
    (if poe { super::ptwin::TCR2_EL1_POE } else { 0 }) | if pie { TCR2_EL1_PIE } else { 0 }
}

/// Boot CPU turned PIE on: every other CPU must, or stop.
static ON: AtomicBool = AtomicBool::new(false);
/// `PIR_EL1` the boot CPU installed ([`PIR_EL1_VALUE`] but under a gate
/// canary), for every other CPU.
static PIR_LIVE: AtomicU64 = AtomicU64::new(PIR_EL1_VALUE);


pub fn on() -> bool {
    ON.load(Ordering::Acquire)
}


pub fn pir_live() -> u64 {
    PIR_LIVE.load(Ordering::Relaxed)
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn wanted() -> bool {
    let regs = crate::cpu::features::read_id_regs();
    azos_arch_api::isa::aarch64::S1PIE.gate(regs.s1pie() && regs.tcr2())
}

/// `PIRE0_EL1` and `PIR_EL1` before `TCR2_EL1`: PIE must not take effect over UNKNOWN registers.
/// # Safety
/// EL1, FEAT_TCR2, EL2 granted the registers. FEAT_S1POE when `poe`, FEAT_S1PIE when `pie`. Live tables are [`produced`] indices, not the boot identity map.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn write_tcr2(poe: bool, pie: bool) {
    // SAFETY: the caller's contract above.
    unsafe {
        if pie {
            core::arch::asm!(
                "msr S3_0_C10_C2_2, {e0}", // PIRE0_EL1
                "msr S3_0_C10_C2_3, {e1}", // PIR_EL1
                e0 = in(reg) PIRE0_EL1_VALUE, e1 = in(reg) pir_live(),
                options(nostack, preserves_flags),
            );
        }
        core::arch::asm!("msr S3_0_C2_C0_3, {t}", "isb", t = in(reg) tcr2_value(poe, pie), options(nostack));
        if pie {
            core::arch::asm!("tlbi vmalle1", "dsb nsh", "isb", options(nostack, preserves_flags));
        }
    }
}

/// Only where FEAT_S1PIE is present and granted.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn read_this_cpu() -> (u64, u64, u64) {
    let (t, p, e): (u64, u64, u64);
    // SAFETY: reads of registers the caller's probe says exist.
    unsafe {
        core::arch::asm!("mrs {0}, S3_0_C2_C0_3", "mrs {1}, S3_0_C10_C2_3", "mrs {2}, S3_0_C10_C2_2",
            out(reg) t, out(reg) p, out(reg) e, options(nomem, nostack, preserves_flags));
    }
    (t, p, e)
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn active_this_cpu() -> bool {
    let (t, p, e) = read_this_cpu();
    t & TCR2_EL1_PIE != 0 && p == pir_live() && e == PIRE0_EL1_VALUE
}

/// Before any other CPU runs. `pir` is [`PIR_EL1_VALUE`] but under a gate canary.
/// True when the readback is on. POE is not on yet.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn enable_boot_cpu(pir: u64) -> bool {
    if !wanted() {
        return false;
    }
    PIR_LIVE.store(pir, Ordering::Relaxed);
    // SAFETY: `wanted` probed FEAT_S1PIE and FEAT_TCR2; the trampoline granted
    // the registers on such a core; the caller runs on the kernel's tables.
    unsafe { write_tcr2(false, true) };
    let ok = active_this_cpu();
    ON.store(ok, Ordering::Release);
    ok
}
