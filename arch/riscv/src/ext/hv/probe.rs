// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `misa` is M-mode only. cpu@0's device tree must declare `h`, then one trap-safe read-and-write-back of `hstatus` confirms S-mode can reach it.
//! Firmware may hide the extension. A hart that is itself a guest takes a virtual-instruction trap. Decided once, on the boot hart.

use core::sync::atomic::{AtomicBool, Ordering};

use super::csr;

static H_ON: AtomicBool = AtomicBool::new(false);

/// Policy, cpu@0's `h`, and the execution probe. The probe runs only then, so `n` and an undeclared `h` execute nothing.
pub fn select(policy_allows: bool, dt_declares_h: bool, probe: impl FnOnce() -> bool) -> bool {
    let on = policy_allows && dt_declares_h && probe();
    H_ON.store(on, Ordering::Release);
    #[cfg(target_arch = "riscv64")]
    if on {
        vmid_bits_cached();
    }
    on
}

#[inline]
pub fn available() -> bool {
    H_ON.load(Ordering::Acquire)
}

// `<sym>() -> usize`: 1 no trap, 0 trapped. Interrupts off, private `stvec`, both restored. The CSR is written back unchanged.
#[cfg(target_arch = "riscv64")]
macro_rules! csr_probe {
    ($sym:literal, $csr:expr) => {
        core::arch::global_asm!(
            concat!(".pushsection .text.", $sym, ", \"ax\""),
            concat!(".globl ", $sym),
            ".p2align 2",
            concat!($sym, ":"),
            "    csrrci t3, sstatus, 2",
            "    csrr   t1, stvec",
            "    la     t0, 1f",
            "    csrw   stvec, t0",
            "    li     a1, 1",
            "    csrr   t2, {csr}",
            "    csrw   {csr}, t2",
            "2:",
            "    csrw   stvec, t1",
            "    andi   t3, t3, 2",
            "    csrs   sstatus, t3",
            "    mv     a0, a1",
            "    ret",
            ".p2align 2",
            "1:",
            "    li     a1, 0",
            "    la     t0, 2b",
            "    csrw   sepc, t0",
            "    sret",
            ".popsection",
            csr = const $csr,
        );
    };
}

#[cfg(target_arch = "riscv64")]
csr_probe!("azos_hv_probe", csr::HSTATUS);
#[cfg(target_arch = "riscv64")]
csr_probe!("azos_hstateen_probe", csr::HSTATEEN0);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn azos_hv_probe() -> usize;
    fn azos_hstateen_probe() -> usize;
}

/// One `hstatus` access under a private trap vector. An illegal-instruction or virtual-instruction trap reads as absent.
#[cfg(target_arch = "riscv64")]
pub fn trap_probe() -> bool {
    // SAFETY: no memory operand; `hstatus` is written back unchanged; `stvec` and `sstatus.SIE` are restored.
    unsafe { azos_hv_probe() == 1 }
}

/// Can S-mode reach `hstateen0`? Same run as [`trap_probe`]. Call only when [`available`]: without H the access traps.
#[cfg(target_arch = "riscv64")]
pub fn smstateen_probe() -> bool {
    // SAFETY: as `trap_probe`, with `hstateen0`.
    unsafe { azos_hstateen_probe() == 1 }
}

/// `hgatp.VMID` bits (0..=14): write ones with a valid MODE (a Bare MODE asks software for zero elsewhere), read back, restore `hgatp`, fence. Call only when [`available`].
#[cfg(target_arch = "riscv64")]
pub fn vmid_bits() -> u32 {
    let old: u64;
    let back: u64;
    // SAFETY: only `hgatp` is touched, and nothing translates through it (the host runs with V=0); the old value is restored.
    unsafe {
        core::arch::asm!("csrr {o}, {hgatp}", o = out(reg) old, hgatp = const csr::HGATP,
            options(nomem, nostack));
        core::arch::asm!(
            "csrw {hgatp}, {w}",
            "csrr {b}, {hgatp}",
            "csrw {hgatp}, {o}",
            w = in(reg) csr::HGATP_MODE_SV39X4 << csr::HGATP_MODE_SHIFT | csr::HGATP_VMID_MASK,
            b = out(reg) back, o = in(reg) old, hgatp = const csr::HGATP, options(nomem, nostack));
    }
    super::gstage::hfence_gvma_all();
    vmid_bits_from_readback(back)
}

/// Width an all-ones `hgatp.VMID` read-back shows: the position of its highest set bit.
pub const fn vmid_bits_from_readback(hgatp: u64) -> u32 {
    let v = (hgatp & csr::HGATP_VMID_MASK) >> csr::HGATP_VMID_SHIFT;
    u64::BITS - v.leading_zeros()
}

/// [`vmid_bits`] of the hart that wired H, read once and taken for every hart's. Call only when [`available`].
#[cfg(target_arch = "riscv64")]
pub fn vmid_bits_cached() -> u32 {
    static BITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
    match BITS.load(Ordering::Relaxed) {
        u32::MAX => {
            let b = vmid_bits();
            BITS.store(b, Ordering::Relaxed);
            b
        }
        b => b,
    }
}
