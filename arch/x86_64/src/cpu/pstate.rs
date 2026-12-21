// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An `rdmsr` of an MSR the CPU does not implement raises #GP, and there is no exception-table fixup, so nothing here tries one.
//! Intel RAPL has no feature bit, so the gate is vendor, family and model. A hypervisor (`CPUID.1:ECX[31]`) has none of these MSRs.

use super::features::{decode_ident, CpuIdent, CpuidLeaves, Vendor};

/// CPUID.1:ECX[31]: running under a hypervisor.
const L1_ECX_HYPERVISOR: u32 = 1 << 31;
/// CPUID.6:EAX[7]: hardware-controlled performance states.
const L6_EAX_HWP: u32 = 1 << 7;
/// CPUID.80000007:EDX[14]: AMD's RAPL.
const E7_EDX_RAPL: u32 = 1 << 14;
/// CPUID.80000008:EBX[27]: AMD's collaborative performance control.
const E8_EBX_CPPC: u32 = 1 << 27;

/// Zen 1, family 0x17. The first AMD family with CPPC and RAPL.
pub const AMD_ZEN_FAMILY: u16 = 0x17;
/// Haswell, the first family-6 display model whose package-energy MSRs need no quirk. Below it, only the Sandy Bridge and Ivy Bridge models in [`intel_rapl`] qualify.
const INTEL_HASWELL: u16 = 0x3C;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PstateCpuid {
    pub base: CpuidLeaves,
    /// CPUID.6:EAX.
    pub l6_eax: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Perf {
    None,
    Hwp,
    Cppc,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Meter {
    None,
    Intel,
    Amd,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caps {
    pub perf: Perf,
    pub meter: Meter,
}

impl Caps {
    pub const NONE: Self = Self { perf: Perf::None, meter: Meter::None };

    pub const fn any(&self) -> bool {
        !matches!(self.perf, Perf::None) || !matches!(self.meter, Meter::None)
    }
}

/// Family 6 package energy in the layout this board reads (`MSR_RAPL_POWER_UNIT`, `MSR_PKG_ENERGY_STATUS`). Silvermont, Airmont and Xeon Phi store the energy unit in a different field.
const fn intel_rapl(model: u16) -> bool {
    match model {
        0x2A | 0x2D | 0x3A | 0x3E => true,
        0x4A | 0x4C | 0x4D | 0x57 | 0x5A | 0x5D | 0x85 => false,
        m => m >= INTEL_HASWELL,
    }
}

pub const fn probe(c: &PstateCpuid) -> Caps {
    let id: CpuIdent = decode_ident(&c.base);
    if c.base.l1_ecx & L1_ECX_HYPERVISOR != 0 {
        return Caps::NONE;
    }
    match id.vendor {
        Vendor::Intel if id.family == 6 => Caps {
            perf: if c.l6_eax & L6_EAX_HWP != 0 { Perf::Hwp } else { Perf::None },
            meter: if intel_rapl(id.model) { Meter::Intel } else { Meter::None },
        },
        Vendor::Amd if id.family >= AMD_ZEN_FAMILY => Caps {
            perf: if c.base.e8_ebx & E8_EBX_CPPC != 0 { Perf::Cppc } else { Perf::None },
            meter: if c.base.e7_edx & E7_EDX_RAPL != 0 { Meter::Amd } else { Meter::None },
        },
        _ => Caps::NONE,
    }
}

/// Zeros when this is not bare-metal x86_64. Same rule as [`super::features::read_cpuid`].
pub fn read() -> PstateCpuid {
    #[allow(unused_mut, reason = "only the bare-metal cpuid read writes it")]
    let mut r = PstateCpuid { base: super::features::read_cpuid(), ..PstateCpuid::default() };
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        use core::arch::x86_64::__cpuid_count;
        if __cpuid_count(0, 0).eax >= 6 {
            r.l6_eax = __cpuid_count(6, 0).eax;
        }
    }
    r
}

pub fn detect() -> Caps {
    probe(&read())
}
