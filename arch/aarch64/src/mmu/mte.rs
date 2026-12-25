// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Allocation tags for the kernel heap (Kconfig `KHEAP_MTE_SYNC` / `KHEAP_MTE_ASYNC`, FEAT_MTE2).
//!
//! RAM is mapped Tagged Normal (`MAIR_EL1` attribute `0xF0` at the index every cacheable leaf carries) on a CPU that will check tags. `TCR_EL1.TBI1` lets a pointer carry a tag in bits 59:56, and `TCR_EL1.TCMA1` leaves the tag `0xF` (what a kernel pointer has there) unchecked. `GCR_EL1` keeps tags 0 and 15 out of `IRG`. `SCTLR_EL1.ATA` allows the tag instructions and `TCF` picks the mode. Tag checks of EL0 accesses stay off (`TCF0`, `ATA0`).
//!
//! The decision is a function of the ID register and the Kconfig, taken the same way by every CPU before its MMU is on, so the attribute of every leaf agrees with the controls.

const SYNC: bool = azos_limits::KHEAP_MTE_SYNC;
const ASYNC: bool = azos_limits::KHEAP_MTE_ASYNC;

/// Normal, Inner and Outer Write-Back, Tagged. Valid in `MAIR_EL1` on every core; only a core with FEAT_MTE2 gets a leaf that selects it.
pub const MAIR_ATTR_NORMAL_TAGGED: u64 = 0xF0;
pub const TCR_TBI1: u64 = 1 << 38;
pub const TCR_TCMA1: u64 = 1 << 58;
pub const SCTLR_ATA: u64 = 1 << 43;
const TCF_SYNC: u64 = 0b01;
const TCF_ASYNC: u64 = 0b10;

const MODE_OFF: u8 = 0;
static MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(MODE_OFF);

/// `ID_AA64PFR1_EL1.MTE` (11:8) is 2 or more: tag checking, not only the instructions.
const fn checks(pfr1: u64) -> bool {
    (pfr1 >> 8) & 0xF >= 2
}

/// `MTE_frac` (43:40): `0xF` is a CPU that reports a failed check only synchronously (FEAT_MTE_ASYNC absent). Arm ARM, ID_AA64PFR1_EL1.
const fn async_reports(pfr1: u64) -> bool {
    (pfr1 >> 40) & 0xF != 0xF
}

/// The kernel heap's tags run on a CPU with this `ID_AA64PFR1_EL1`: the image asks for them, `A64_MTE` allows them, and the CPU checks.
pub const fn capable(pfr1: u64, policy_allows: bool) -> bool {
    (SYNC || ASYNC) && policy_allows && checks(pfr1)
}

/// `SCTLR_EL1.TCF` the CPU gets: asynchronous when the image asks for it and the CPU can, else synchronous.
pub const fn tcf(pfr1: u64) -> u64 {
    if ASYNC && async_reports(pfr1) { TCF_ASYNC } else { TCF_SYNC }
}

/// `MAIR_EL1` for a CPU with this `ID_AA64PFR1_EL1`: the Normal attribute is the Tagged one when the CPU will check tags.
pub const fn mair_value(pfr1: u64, policy_allows: bool) -> u64 {
    let idx = super::MAIR_IDX_NORMAL * 8;
    if capable(pfr1, policy_allows) {
        (super::MAIR_VALUE & !(0xFF << idx)) | (MAIR_ATTR_NORMAL_TAGGED << idx)
    } else {
        super::MAIR_VALUE
    }
}

/// The boot CPU turned the tags on and published them in `TCR_BOOT_VALUE`: a CPU without FEAT_MTE2 cannot follow it.
pub const fn missing(tcr: u64, pfr1: u64) -> bool {
    tcr & TCR_TCMA1 != 0 && !checks(pfr1)
}

/// The boot CPU's tags are on.
#[inline(always)]
pub fn on() -> bool {
    MODE.load(core::sync::atomic::Ordering::Relaxed) != MODE_OFF
}

/// Set once by the boot CPU when its tags are on, before any task: [`checks_resume`] acts.
pub static ENTRY_CHECKS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `PSTATE.TCO` = 0: this PE checks tags again. An exception entry sets TCO, so every entry to the kernel calls this.
#[inline(always)]
pub fn checks_resume() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    if (SYNC || ASYNC) && ENTRY_CHECKS.load(core::sync::atomic::Ordering::Relaxed) {
        // SAFETY: set only when the tags are on: the boot CPU and every CPU that runs (`missing` refuses the others) has FEAT_MTE2.
        unsafe { core::arch::asm!(".arch_extension memtag", "msr TCO, #0", options(nostack, preserves_flags)) };
    }
}

/// `PSTATE.TCO` reads 1: this PE's tag checks are suspended. Only when [`on`].
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn checks_suspended() -> bool {
    let v: u64;
    // SAFETY: a PSTATE read (`TCO`, S3_3_C4_C2_7), only when `on()`.
    unsafe { core::arch::asm!("mrs {0}, S3_3_C4_C2_7", out(reg) v, options(nostack, preserves_flags)) };
    v & (1 << 25) != 0
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod hw {
    use super::*;
    use azos_arch_api::isa::aarch64::MTE;
    use core::arch::asm;

    const TCF_SHIFT: u32 = 40;
    /// Tags 0 and 15 are never generated.
    const GCR_EXCLUDE: u64 = 0x8001;
    const GCR_RRND: u64 = 1 << 16;
    const TFSR_TF1: u64 = 1 << 1;
    const MODE_SYNC: u8 = 1;
    const MODE_ASYNC: u8 = 2;
    const UNDECIDED: u8 = 0;
    const UNTAGGED: u8 = 1;
    const TAGGED: u8 = 2;
    /// The boot CPU's choice of the `MAIR_EL1` attribute, read by the CPUs after it.
    static DECISION: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(UNDECIDED);

    /// `MAIR_EL1` this CPU must write before its MMU is on. The first caller is the boot CPU: it decides from its own ID register, and every CPU after it takes that attribute, since one page mapped Tagged by one CPU and Normal by another is a mismatched alias.
    pub fn mair() -> u64 {
        use core::sync::atomic::Ordering::{Acquire, Release};
        let mut d = DECISION.load(Acquire);
        if d == UNDECIDED {
            let f = crate::cpu::features::read_id_regs();
            d = if capable(f.pfr1, MTE.allowed()) { TAGGED } else { UNTAGGED };
            DECISION.store(d, Release);
        }
        if d == TAGGED { mair_value(u64::MAX, true) } else { super::super::MAIR_VALUE }
    }

    /// Turn the tags on for this CPU, after its MMU runs the kernel map. The boot CPU also sets `TBI1` and `TCMA1` and publishes `TCR_EL1` for the CPUs it starts later, and records the mode. Returns whether the tags are on.
    ///
    /// # Safety
    /// EL1, `MAIR_EL1` written by [`mair`], EL2 and EL3 let EL1 at the tag instructions (`HCR_EL2.ATA`, `SCR_EL3.ATA`).
    pub unsafe fn enable_this_cpu(boot_cpu: bool) -> bool {
        let f = crate::cpu::features::read_id_regs();
        if DECISION.load(core::sync::atomic::Ordering::Acquire) != TAGGED || !checks(f.pfr1) {
            return false;
        }
        let tcf = tcf(f.pfr1);
        unsafe {
            asm!("msr S3_0_C1_C0_6, {0}", in(reg) GCR_RRND | GCR_EXCLUDE, options(nostack, preserves_flags));
            asm!("msr S3_0_C5_C6_0, xzr", options(nostack, preserves_flags));
        }
        crate::sysregs::write_sctlr_el1(crate::sysregs::read_sctlr_el1() | SCTLR_ATA | (tcf << TCF_SHIFT));
        // SAFETY: FEAT_MTE2 (`checks` above). The checks start on, whatever TCO the firmware left.
        unsafe { asm!(".arch_extension memtag", "msr TCO, #0", options(nostack, preserves_flags)) };
        if boot_cpu {
            let tcr = crate::sysregs::read_tcr_el1() | TCR_TBI1 | TCR_TCMA1;
            crate::sysregs::write_tcr_el1(tcr);
            unsafe { asm!("isb", options(nomem, nostack)) };
            super::super::setup::TCR_BOOT_VALUE.store(crate::sysregs::read_tcr_el1(), core::sync::atomic::Ordering::Release);
            MODE.store(if tcf == TCF_ASYNC { MODE_ASYNC } else { MODE_SYNC }, core::sync::atomic::Ordering::Release);
        }
        true
    }

    /// The allocation tag of the granule at `p` (`on()`, granule-aligned, linear map). Reads tag memory, not the data.
    #[inline(always)]
    pub fn load(p: *const u8) -> u8 {
        let mut t = p as usize;
        // SAFETY: LDG reads the allocation tag of the granule at `p` into `t`; no data is touched. Tag access is on (`ATA`) once `on()`.
        unsafe {
            asm!(".arch_extension memtag", "ldg {t}, [{p}]", t = inout(reg) t, p = in(reg) p, options(nostack, preserves_flags));
        }
        ((t >> 56) & 0xF) as u8
    }

    /// Tag `[p, p + len)` with one random tag outside `avoid` and return `p` carrying it (`on()`, granule multiples, linear map). Writes tag memory, not the data.
    #[inline(always)]
    pub fn set(p: *mut u8, len: usize, avoid: u16) -> *mut u8 {
        let tagged: usize;
        // SAFETY: IRG makes a tag, STG writes it to the granules of `[p, p + len)`; no data is touched. A wrong range changes tags only, and the next access through a pointer of another tag fails its check.
        unsafe {
            asm!(".arch_extension memtag", "irg {t}, {p}, {x}", t = out(reg) tagged, p = in(reg) p, x = in(reg) avoid as u64, options(nostack, preserves_flags));
            let mut a = p as usize;
            let end = a + len;
            asm!(
                ".arch_extension memtag",
                "2:",
                "stg {t}, [{a}], #16",
                "cmp {a}, {end}",
                "b.lo 2b",
                t = in(reg) tagged, a = inout(reg) a, end = in(reg) end,
                options(nostack),
            );
            let _ = a;
        }
        tagged as *mut u8
    }

    /// An asynchronous check failed on this CPU since the last call (`TFSR_EL1.TF1`). The call clears it.
    #[inline]
    pub fn take_async_fault() -> bool {
        if MODE.load(core::sync::atomic::Ordering::Relaxed) != MODE_ASYNC {
            return false;
        }
        let t: u64;
        // SAFETY: the barriers order the fault the CPU noted before the read; TFSR_EL1 is `S3_0_C5_C6_0`.
        unsafe {
            asm!("dsb nsh", "isb", "mrs {0}, S3_0_C5_C6_0", out(reg) t, options(nostack, preserves_flags));
            if t & TFSR_TF1 != 0 {
                asm!("msr S3_0_C5_C6_0, xzr", "isb", options(nostack, preserves_flags));
            }
        }
        t & TFSR_TF1 != 0
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use hw::*;

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
mod host {
    /// A host build never has the tags on, so nothing below runs.
    pub fn load(_p: *const u8) -> u8 { 0 }
    pub fn set(p: *mut u8, _len: usize, _avoid: u16) -> *mut u8 { p }
    pub fn take_async_fault() -> bool { false }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
pub use host::*;
