// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per logical processor. CPUID reports the CPU that runs it, and nothing lets one CPU ask another.

use core::sync::atomic::{AtomicU8, Ordering};

use crate::cpu::features::Vendor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreKind {
    Uniform,
    Performance,
    Efficiency,
    /// Hybrid, and a type this decode does not know.
    Unrecognised,
}

/// A leaf above the CPU's maximum reads as zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HybridLeaves {
    pub vendor: Vendor,
    /// CPUID.(7,0):EDX. Bit 15 is hybrid on Intel.
    pub l7_edx: u32,
    /// CPUID.0x1A:EAX. Core type in bits 31:24 (Intel).
    pub l1a_eax: u32,
    /// CPUID.0x80000026:EAX. Bit 30 is heterogeneous cores (AMD).
    pub e26_eax: u32,
    /// CPUID.0x80000026:EBX. Core type in bits 31:28 (AMD): 0 performance, 1 efficiency.
    pub e26_ebx: u32,
}

const L7_EDX_HYBRID: u32 = 1 << 15;
const INTEL_ATOM: u32 = 0x20;
const INTEL_CORE: u32 = 0x40;
const E26_EAX_HETERO: u32 = 1 << 30;

pub const fn decode(l: &HybridLeaves) -> CoreKind {
    match l.vendor {
        Vendor::Intel => {
            if l.l7_edx & L7_EDX_HYBRID == 0 {
                return CoreKind::Uniform;
            }
            match l.l1a_eax >> 24 {
                INTEL_CORE => CoreKind::Performance,
                INTEL_ATOM => CoreKind::Efficiency,
                _ => CoreKind::Unrecognised,
            }
        }
        Vendor::Amd => {
            if l.e26_eax & E26_EAX_HETERO == 0 {
                return CoreKind::Uniform;
            }
            match l.e26_ebx >> 28 {
                0 => CoreKind::Performance,
                1 => CoreKind::Efficiency,
                _ => CoreKind::Unrecognised,
            }
        }
        // Hygon's Zen derivative has no hybrid part. An unknown vendor's leaves mean nothing.
        _ => CoreKind::Uniform,
    }
}

/// A host build returns zeros. A test process must not answer with the CPU it is running on.
pub fn read_this_cpu() -> HybridLeaves {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        use crate::cpu::features::{decode_ident, CpuidLeaves};
        use core::arch::x86_64::__cpuid_count;
        let l0 = __cpuid_count(0, 0);
        let max = l0.eax;
        let max_ext = __cpuid_count(0x8000_0000, 0).eax;
        let ident = CpuidLeaves { l0_vendor: [l0.ebx, l0.edx, l0.ecx], ..CpuidLeaves::ZERO };
        let mut r = HybridLeaves { vendor: decode_ident(&ident).vendor, ..HybridLeaves::default() };
        if max >= 7 {
            r.l7_edx = __cpuid_count(7, 0).edx;
        }
        if max >= 0x1A {
            r.l1a_eax = __cpuid_count(0x1A, 0).eax;
        }
        if max_ext >= 0x8000_0026 {
            let e26 = __cpuid_count(0x8000_0026, 0);
            (r.e26_eax, r.e26_ebx) = (e26.eax, e26.ebx);
        }
        r
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        HybridLeaves::default()
    }
}

pub const MAX_RECORDED: usize = 64;

/// 0 means this CPU has not recorded. Any other value is `kind + 1`.
static RECORDED: [AtomicU8; MAX_RECORDED] = [const { AtomicU8::new(0) }; MAX_RECORDED];

const fn code(k: CoreKind) -> u8 {
    match k {
        CoreKind::Uniform => 1,
        CoreKind::Performance => 2,
        CoreKind::Efficiency => 3,
        CoreKind::Unrecognised => 4,
    }
}

pub fn record(cpu: usize, kind: CoreKind) {
    if let Some(slot) = RECORDED.get(cpu) {
        slot.store(code(kind), Ordering::Release);
    }
}

pub fn record_this_cpu(cpu: usize) -> CoreKind {
    let kind = decode(&read_this_cpu());
    record(cpu, kind);
    kind
}

/// Nothing stored yet, or `cpu` is past [`MAX_RECORDED`].
pub fn recorded(cpu: usize) -> Option<CoreKind> {
    match RECORDED.get(cpu)?.load(Ordering::Acquire) {
        1 => Some(CoreKind::Uniform),
        2 => Some(CoreKind::Performance),
        3 => Some(CoreKind::Efficiency),
        4 => Some(CoreKind::Unrecognised),
        _ => None,
    }
}
