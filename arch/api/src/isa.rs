// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-ISA baseline plus an n / probe / require choice per extension, resolved at boot.
//!
//! A choice hidden by `if ARCH_*` reads as all-`n`, which is [`ExtPolicy::Probe`]. Nothing reads another ISA's table.

use core::fmt;

/// One extension's `make config` choice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExtPolicy {
    /// `n`: never used, even when the CPU has it.
    Never,
    /// `probe`: used only when the boot probe finds it.
    Probe,
    /// `require`: the boot refuses a CPU without it.
    Require,
}

impl ExtPolicy {
    /// `_PROBE` is the remaining case, and what an unset choice reads as.
    pub const fn from_kconfig(never: bool, require: bool) -> Self {
        if never {
            ExtPolicy::Never
        } else if require {
            ExtPolicy::Require
        } else {
            ExtPolicy::Probe
        }
    }

    pub const fn allowed(self) -> bool {
        !matches!(self, ExtPolicy::Never)
    }

    /// Hardware's answer, unless the policy is `n`.
    pub const fn gate(self, present: bool) -> bool {
        self.allowed() && present
    }

    pub const fn resolve(self, present: bool) -> ExtState {
        match (self, present) {
            (ExtPolicy::Never, _) => ExtState::Off,
            (ExtPolicy::Probe, true) => ExtState::Present,
            (ExtPolicy::Probe, false) => ExtState::Absent,
            (ExtPolicy::Require, true) => ExtState::Required,
            (ExtPolicy::Require, false) => ExtState::Missing,
        }
    }
}

/// An extension after the boot probe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExtState {
    /// Policy `n`.
    Off,
    /// `probe`, and the CPU has it.
    Present,
    /// `probe`, and the CPU lacks it.
    Absent,
    /// `require`, and the CPU has it.
    Required,
    /// `require`, and the CPU lacks it. The boot refuses.
    Missing,
}

impl ExtState {
    pub const fn label(self) -> &'static str {
        match self {
            ExtState::Off => "n",
            ExtState::Present => "probed-present",
            ExtState::Absent => "probed-absent",
            ExtState::Required => "required",
            ExtState::Missing => "MISSING",
        }
    }

    pub const fn in_use(self) -> bool {
        matches!(self, ExtState::Present | ExtState::Required)
    }
}

/// One row of an ISA's boot report.
#[derive(Clone, Copy, Debug)]
pub struct Ext {
    pub name: &'static str,
    pub symbol: &'static str,
    pub policy: ExtPolicy,
    pub present: bool,
}

impl Ext {
    pub const fn state(&self) -> ExtState {
        self.policy.resolve(self.present)
    }
}

pub fn first_missing(exts: &[Ext]) -> Option<&Ext> {
    exts.iter().find(|e| e.state() == ExtState::Missing)
}

/// The [`Ext`] rows that protect the kernel or a program from another. A row's place is its bit in the security log: add at the end, never move one.
pub const PROTECTIONS: [&str; 12] =
    ["smep", "smap", "pan", "umip", "cet-ibt", "cet-shstk", "e0pd", "pauth", "bti", "mte", "zicfiss", "zicfilp"];

/// One bit of [`PROTECTIONS`] for each that this build would use (`probe`) and the CPU lacks. `n` asked for none, and `require` refuses the boot.
pub fn lacking(exts: &[Ext]) -> u64 {
    exts.iter()
        .filter(|e| e.state() == ExtState::Absent)
        .filter_map(|e| PROTECTIONS.iter().position(|n| *n == e.name))
        .fold(0, |m, i| m | 1 << i)
}

/// The [`PROTECTIONS`] bits of `names`; a name that is no row adds none.
pub fn protection_bits<'a>(names: impl IntoIterator<Item = &'a str>) -> u64 {
    names.into_iter().filter_map(|n| PROTECTIONS.iter().position(|p| *p == n)).fold(0, |m, i| m | 1 << i)
}

/// `[ISA] baseline=<level> <name>=<state> ...`, no newline.
pub fn write_report<W: fmt::Write>(w: &mut W, baseline: &str, exts: &[Ext]) -> fmt::Result {
    write!(w, "[ISA] baseline={}", baseline)?;
    for e in exts {
        write!(w, " {}={}", e.name, e.state().label())?;
    }
    Ok(())
}

/// Bytes of one `.azos_patch` address (`__patchable_function_entries` or a registered site).
pub const PATCH_SITE_BYTES: usize = 8;

/// `[PATCH] pool=<KiB> sites=<n> entry_nops=<n>`, no newline. Sizes are the linker spans.
pub fn write_patch_line<W: fmt::Write>(
    w: &mut W,
    pool_bytes: usize,
    site_bytes: usize,
    entry_nops: usize,
) -> fmt::Result {
    write!(
        w,
        "[PATCH] pool={} sites={} entry_nops={}",
        pool_bytes / 1024,
        site_bytes / PATCH_SITE_BYTES,
        entry_nops
    )
}

pub fn write_refusal<W: fmt::Write>(w: &mut W, e: &Ext) -> fmt::Result {
    write!(w, "[ISA] FATAL: {} is `require` (Kconfig {}_REQUIRE) but this CPU does not \
               implement it; refusing to boot. Choose probe or n in make config, or \
               boot a CPU that has it.", e.name, e.symbol)
}

pub fn write_level_refusal<W: fmt::Write>(w: &mut W, level: &str, missing: &str) -> fmt::Result {
    write!(w, "[ISA] FATAL: the baseline is {} but this CPU lacks {}; refusing to boot. \
               Lower the level in make config, or boot a CPU that implements it.", level, missing)
}

macro_rules! ext_policy {
    ($never:ident, $require:ident) => {
        $crate::isa::ExtPolicy::from_kconfig(azos_limits::$never, azos_limits::$require)
    };
}

pub mod riscv64 {
    use super::ExtPolicy;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Level {
        Rv64Imac,
        Rv64Gc,
        Rv64Gcv,
        Rva22S64,
        Rva23S64,
    }

    impl Level {
        pub const fn name(self) -> &'static str {
            match self {
                Level::Rv64Imac => "rv64imac",
                Level::Rv64Gc => "rv64gc",
                Level::Rv64Gcv => "rv64gcv",
                Level::Rva22S64 => "rva22s64",
                Level::Rva23S64 => "rva23s64",
            }
        }

        /// Beyond `imac`: the device-tree tokens every hart must declare. Svinval has none (its policy probes it), and H is left to `RV_H`.
        pub const fn tokens(self) -> &'static [&'static str] {
            match self {
                Level::Rv64Imac => &[],
                Level::Rv64Gc => &["f", "d"],
                Level::Rv64Gcv => &["f", "d", "v"],
                Level::Rva22S64 => &["f", "d", "zba", "zbb", "zbs", "zihintpause", "zicbom", "zicboz", "zfhmin", "svpbmt"],
                Level::Rva23S64 => &["f", "d", "zba", "zbb", "zbs", "zihintpause", "zicbom", "zicboz", "zfhmin", "svpbmt",
                                     "v", "zawrs", "zicond", "zcb", "zfa", "svnapot", "sstc", "sscofpmf"],
            }
        }

        /// The level these Kconfig choices name; none of them is `rv64imac`.
        pub const fn from_kconfig(rva23: bool, rva22: bool, gcv: bool, gc: bool) -> Self {
            if rva23 {
                Level::Rva23S64
            } else if rva22 {
                Level::Rva22S64
            } else if gcv {
                Level::Rv64Gcv
            } else if gc {
                Level::Rv64Gc
            } else {
                Level::Rv64Imac
            }
        }

        /// The first token of the level `has` denies.
        pub fn lacks(self, has: impl Fn(&str) -> bool) -> Option<&'static str> {
            self.tokens().iter().copied().find(|t| !has(t))
        }
    }

    pub const LEVEL: Level = Level::from_kconfig(
        azos_limits::RISCV64_LEVEL_RVA23S64, azos_limits::RISCV64_LEVEL_RVA22S64, azos_limits::RISCV64_LEVEL_RV64GCV,
        azos_limits::RISCV64_LEVEL_RV64GC);

    pub const ZICBOZ: ExtPolicy = ext_policy!(RV_ZICBOZ_NEVER, RV_ZICBOZ_REQUIRE);
    pub const ZICBOM: ExtPolicy = ext_policy!(RV_ZICBOM_NEVER, RV_ZICBOM_REQUIRE);
    pub const SSTC: ExtPolicy = ext_policy!(RV_SSTC_NEVER, RV_SSTC_REQUIRE);
    pub const SVPBMT: ExtPolicy = ext_policy!(RV_SVPBMT_NEVER, RV_SVPBMT_REQUIRE);
    pub const SVNAPOT: ExtPolicy = ext_policy!(RV_SVNAPOT_NEVER, RV_SVNAPOT_REQUIRE);
    pub const SVADU: ExtPolicy = ext_policy!(RV_SVADU_NEVER, RV_SVADU_REQUIRE);
    pub const SVINVAL: ExtPolicy = ext_policy!(RV_SVINVAL_NEVER, RV_SVINVAL_REQUIRE);
    pub const ZBA: ExtPolicy = ext_policy!(RV_ZBA_NEVER, RV_ZBA_REQUIRE);
    pub const ZBB: ExtPolicy = ext_policy!(RV_ZBB_NEVER, RV_ZBB_REQUIRE);
    pub const ZBS: ExtPolicy = ext_policy!(RV_ZBS_NEVER, RV_ZBS_REQUIRE);
    pub const ZICFISS: ExtPolicy = ext_policy!(RV_ZICFISS_NEVER, RV_ZICFISS_REQUIRE);
    pub const ZICFILP: ExtPolicy = ext_policy!(RV_ZICFILP_NEVER, RV_ZICFILP_REQUIRE);
    pub const V: ExtPolicy = ext_policy!(RV_V_NEVER, RV_V_REQUIRE);
    pub const AIA: ExtPolicy = ext_policy!(RV_AIA_NEVER, RV_AIA_REQUIRE);
    /// IPIs and remote fences through the IMSIC. Needs [`AIA`].
    pub const IPI_IMSIC: ExtPolicy = ext_policy!(RV_IPI_IMSIC_NEVER, RV_IPI_IMSIC_REQUIRE);
    pub const ZAWRS: ExtPolicy = ext_policy!(RV_ZAWRS_NEVER, RV_ZAWRS_REQUIRE);
    pub const ZACAS: ExtPolicy = ext_policy!(RV_ZACAS_NEVER, RV_ZACAS_REQUIRE);
    pub const ZIHINTPAUSE: ExtPolicy = ext_policy!(RV_ZIHINTPAUSE_NEVER, RV_ZIHINTPAUSE_REQUIRE);
    /// RAM is mapped above the user half, not at its own address (Kconfig `RV_LINEAR_HIGH`).
    pub const LINEAR_HIGH: bool = azos_limits::RV_LINEAR_HIGH;
    /// The deepest `satp.MODE` the boot may select (Kconfig `RV_SATP_MAX`): 8 Sv39, 9 Sv48, 10 Sv57.
    pub const SATP_MAX: u8 = satp_max(azos_limits::RV_SATP_MAX_SV48, azos_limits::RV_SATP_MAX_SV57);
    /// Neither: Sv39, which every hart with an MMU has.
    pub const fn satp_max(sv48: bool, sv57: bool) -> u8 {
        if sv57 {
            10
        } else if sv48 {
            9
        } else {
            8
        }
    }
    pub const ZKR: ExtPolicy = ext_policy!(RV_ZKR_NEVER, RV_ZKR_REQUIRE);
    pub const H: ExtPolicy = ext_policy!(RV_H_NEVER, RV_H_REQUIRE);
    pub const SSQOSID: ExtPolicy = ext_policy!(RV_SSQOSID_NEVER, RV_SSQOSID_REQUIRE);
    pub const CBQRI: ExtPolicy = ext_policy!(RV_CBQRI_NEVER, RV_CBQRI_REQUIRE);
    pub const SENVCFG: ExtPolicy = ext_policy!(RV_SENVCFG_NEVER, RV_SENVCFG_REQUIRE);
    pub const PMU: ExtPolicy = ext_policy!(RV_PMU_NEVER, RV_PMU_REQUIRE);
    pub const SSCOFPMF: ExtPolicy = ext_policy!(RV_SSCOFPMF_NEVER, RV_SSCOFPMF_REQUIRE);
}

pub mod aarch64 {
    use super::ExtPolicy;

    /// Armv8 minor, 0..=5.
    pub const LEVEL_MINOR: u8 = if azos_limits::AARCH64_LEVEL_8_5 {
        5
    } else if azos_limits::AARCH64_LEVEL_8_4 {
        4
    } else if azos_limits::AARCH64_LEVEL_8_3 {
        3
    } else if azos_limits::AARCH64_LEVEL_8_2 {
        2
    } else if azos_limits::AARCH64_LEVEL_8_1 {
        1
    } else {
        0
    };
    pub const LEVEL: &str = ["armv8.0", "armv8.1", "armv8.2", "armv8.3", "armv8.4", "armv8.5"]
        [LEVEL_MINOR as usize];

    pub const LSE: ExtPolicy = ext_policy!(A64_LSE_NEVER, A64_LSE_REQUIRE);
    pub const PAN: ExtPolicy = ext_policy!(A64_PAN_NEVER, A64_PAN_REQUIRE);
    pub const CRC32: ExtPolicy = ext_policy!(A64_CRC32_NEVER, A64_CRC32_REQUIRE);
    pub const PAUTH: ExtPolicy = ext_policy!(A64_PAUTH_NEVER, A64_PAUTH_REQUIRE);
    pub const BTI: ExtPolicy = ext_policy!(A64_BTI_NEVER, A64_BTI_REQUIRE);
    pub const GCS: ExtPolicy = ext_policy!(A64_GCS_NEVER, A64_GCS_REQUIRE);
    pub const POE: ExtPolicy = ext_policy!(A64_POE_NEVER, A64_POE_REQUIRE);
    pub const S1PIE: ExtPolicy = ext_policy!(A64_S1PIE_NEVER, A64_S1PIE_REQUIRE);
    pub const MTE: ExtPolicy = ext_policy!(A64_MTE_NEVER, A64_MTE_REQUIRE);
    pub const SVE: ExtPolicy = ext_policy!(A64_SVE_NEVER, A64_SVE_REQUIRE);
    pub const AES: ExtPolicy = ext_policy!(A64_AES_NEVER, A64_AES_REQUIRE);
    pub const PMULL: ExtPolicy = ext_policy!(A64_PMULL_NEVER, A64_PMULL_REQUIRE);
    pub const SHA2: ExtPolicy = ext_policy!(A64_SHA2_NEVER, A64_SHA2_REQUIRE);
    pub const RNG: ExtPolicy = ext_policy!(A64_RNG_NEVER, A64_RNG_REQUIRE);
    pub const E0PD: ExtPolicy = ext_policy!(A64_E0PD_NEVER, A64_E0PD_REQUIRE);
    pub const WFXT: ExtPolicy = ext_policy!(A64_WFXT_NEVER, A64_WFXT_REQUIRE);
    pub const TLBIRANGE: ExtPolicy = ext_policy!(A64_TLBIRANGE_NEVER, A64_TLBIRANGE_REQUIRE);
    pub const HAFDBS: ExtPolicy = ext_policy!(A64_HAFDBS_NEVER, A64_HAFDBS_REQUIRE);
    pub const PMU: ExtPolicy = ext_policy!(A64_PMU_NEVER, A64_PMU_REQUIRE);
    pub const MPAM: ExtPolicy = ext_policy!(A64_MPAM_NEVER, A64_MPAM_REQUIRE);
    pub const SPECRES: ExtPolicy = ext_policy!(A64_SPECRES_NEVER, A64_SPECRES_REQUIRE);

    pub const MIT_SPECTRE_V2: ExtPolicy = ext_policy!(A64_MIT_SPECTRE_V2_NEVER, A64_MIT_SPECTRE_V2_REQUIRE);
    pub const MIT_SSB: ExtPolicy = ext_policy!(A64_MIT_SSB_NEVER, A64_MIT_SSB_REQUIRE);
    pub const MIT_BHB: ExtPolicy = ext_policy!(A64_MIT_BHB_NEVER, A64_MIT_BHB_REQUIRE);
    pub const MIT_MELTDOWN: ExtPolicy = ext_policy!(A64_MIT_MELTDOWN_NEVER, A64_MIT_MELTDOWN_REQUIRE);

    /// Generic-counter ticks one WFET step may sleep (Kconfig `A64_WFET_TICKS`).
    pub const WFET_TICKS: u64 = azos_limits::A64_WFET_TICKS as u64;
    /// Shortest shootdown that takes the range form (Kconfig `A64_TLBIRANGE_MIN_PAGES`).
    pub const TLBIRANGE_MIN_PAGES: usize = azos_limits::A64_TLBIRANGE_MIN_PAGES as usize;
}

pub mod x86_64 {
    use super::ExtPolicy;

    /// psABI level number, 1..=4.
    pub const LEVEL_NUM: u8 = if azos_limits::X86_64_LEVEL_V4 {
        4
    } else if azos_limits::X86_64_LEVEL_V3 {
        3
    } else if azos_limits::X86_64_LEVEL_V1 {
        1
    } else {
        2
    };
    pub const LEVEL: &str = ["x86-64", "x86-64-v2", "x86-64-v3", "x86-64-v4"][LEVEL_NUM as usize - 1];

    pub const SSE4_2: ExtPolicy = ext_policy!(X86_SSE4_2_NEVER, X86_SSE4_2_REQUIRE);
    pub const POPCNT: ExtPolicy = ext_policy!(X86_POPCNT_NEVER, X86_POPCNT_REQUIRE);
    pub const XSAVE: ExtPolicy = ext_policy!(X86_XSAVE_NEVER, X86_XSAVE_REQUIRE);
    pub const AVX: ExtPolicy = ext_policy!(X86_AVX_NEVER, X86_AVX_REQUIRE);
    pub const AVX2: ExtPolicy = ext_policy!(X86_AVX2_NEVER, X86_AVX2_REQUIRE);
    pub const BMI1: ExtPolicy = ext_policy!(X86_BMI1_NEVER, X86_BMI1_REQUIRE);
    pub const BMI2: ExtPolicy = ext_policy!(X86_BMI2_NEVER, X86_BMI2_REQUIRE);
    pub const FMA: ExtPolicy = ext_policy!(X86_FMA_NEVER, X86_FMA_REQUIRE);
    pub const MOVBE: ExtPolicy = ext_policy!(X86_MOVBE_NEVER, X86_MOVBE_REQUIRE);
    pub const AVX512F: ExtPolicy = ext_policy!(X86_AVX512F_NEVER, X86_AVX512F_REQUIRE);
    pub const AVX512BW: ExtPolicy = ext_policy!(X86_AVX512BW_NEVER, X86_AVX512BW_REQUIRE);
    pub const AVX512CD: ExtPolicy = ext_policy!(X86_AVX512CD_NEVER, X86_AVX512CD_REQUIRE);
    pub const AVX512DQ: ExtPolicy = ext_policy!(X86_AVX512DQ_NEVER, X86_AVX512DQ_REQUIRE);
    pub const AVX512VL: ExtPolicy = ext_policy!(X86_AVX512VL_NEVER, X86_AVX512VL_REQUIRE);
    pub const AES: ExtPolicy = ext_policy!(X86_AES_NEVER, X86_AES_REQUIRE);
    pub const PCLMULQDQ: ExtPolicy = ext_policy!(X86_PCLMULQDQ_NEVER, X86_PCLMULQDQ_REQUIRE);
    pub const SHA_NI: ExtPolicy = ext_policy!(X86_SHA_NI_NEVER, X86_SHA_NI_REQUIRE);
    pub const RDRAND: ExtPolicy = ext_policy!(X86_RDRAND_NEVER, X86_RDRAND_REQUIRE);
    pub const RDSEED: ExtPolicy = ext_policy!(X86_RDSEED_NEVER, X86_RDSEED_REQUIRE);
    pub const ADX: ExtPolicy = ext_policy!(X86_ADX_NEVER, X86_ADX_REQUIRE);
    pub const FSGSBASE: ExtPolicy = ext_policy!(X86_FSGSBASE_NEVER, X86_FSGSBASE_REQUIRE);
    pub const PCID: ExtPolicy = ext_policy!(X86_PCID_NEVER, X86_PCID_REQUIRE);
    pub const INVPCID: ExtPolicy = ext_policy!(X86_INVPCID_NEVER, X86_INVPCID_REQUIRE);
    pub const INVLPGB: ExtPolicy = ext_policy!(X86_INVLPGB_NEVER, X86_INVLPGB_REQUIRE);
    pub const SMEP: ExtPolicy = ext_policy!(X86_SMEP_NEVER, X86_SMEP_REQUIRE);
    pub const SMAP: ExtPolicy = ext_policy!(X86_SMAP_NEVER, X86_SMAP_REQUIRE);
    pub const UMIP: ExtPolicy = ext_policy!(X86_UMIP_NEVER, X86_UMIP_REQUIRE);
    pub const PKU: ExtPolicy = ext_policy!(X86_PKU_NEVER, X86_PKU_REQUIRE);
    pub const PKS: ExtPolicy = ext_policy!(X86_PKS_NEVER, X86_PKS_REQUIRE);
    pub const LA57: ExtPolicy = ext_policy!(X86_LA57_NEVER, X86_LA57_REQUIRE);
    pub const CET_IBT: ExtPolicy = ext_policy!(X86_CET_IBT_NEVER, X86_CET_IBT_REQUIRE);
    pub const CET_SHSTK: ExtPolicy = ext_policy!(X86_CET_SHSTK_NEVER, X86_CET_SHSTK_REQUIRE);
    pub const XSAVEOPT: ExtPolicy = ext_policy!(X86_XSAVEOPT_NEVER, X86_XSAVEOPT_REQUIRE);
    pub const XSAVES: ExtPolicy = ext_policy!(X86_XSAVES_NEVER, X86_XSAVES_REQUIRE);
    pub const X2APIC: ExtPolicy = ext_policy!(X86_X2APIC_NEVER, X86_X2APIC_REQUIRE);
    pub const TSC_DEADLINE: ExtPolicy = ext_policy!(X86_TSC_DEADLINE_NEVER, X86_TSC_DEADLINE_REQUIRE);
    pub const INVARIANT_TSC: ExtPolicy = ext_policy!(X86_INVARIANT_TSC_NEVER, X86_INVARIANT_TSC_REQUIRE);
    pub const GBPAGES: ExtPolicy = ext_policy!(X86_GBPAGES_NEVER, X86_GBPAGES_REQUIRE);
    pub const WAITPKG: ExtPolicy = ext_policy!(X86_WAITPKG_NEVER, X86_WAITPKG_REQUIRE);
    pub const SPLIT_LOCK: ExtPolicy = ext_policy!(X86_SPLIT_LOCK_NEVER, X86_SPLIT_LOCK_REQUIRE);
    pub const SVM: ExtPolicy = ext_policy!(X86_SVM_NEVER, X86_SVM_REQUIRE);
    pub const VMX: ExtPolicy = ext_policy!(X86_VMX_NEVER, X86_VMX_REQUIRE);
    pub const PMU: ExtPolicy = ext_policy!(X86_PMU_NEVER, X86_PMU_REQUIRE);
    pub const RDT: ExtPolicy = ext_policy!(X86_RDT_NEVER, X86_RDT_REQUIRE);
    pub const IBPB: ExtPolicy = ext_policy!(X86_IBPB_NEVER, X86_IBPB_REQUIRE);
    pub const L1D_FLUSH: ExtPolicy = ext_policy!(X86_L1D_FLUSH_NEVER, X86_L1D_FLUSH_REQUIRE);

    pub const MIT_MELTDOWN: ExtPolicy = ext_policy!(X86_MIT_MELTDOWN_NEVER, X86_MIT_MELTDOWN_REQUIRE);
    /// `Never` not built, `Probe` on the cores that need it, `Require` on every core.
    pub const ISOLATE_KERNEL: ExtPolicy = ext_policy!(X86_ISOLATE_KERNEL_NEVER, X86_ISOLATE_KERNEL_ALWAYS);
    pub const MIT_L1TF: ExtPolicy = ext_policy!(X86_MIT_L1TF_NEVER, X86_MIT_L1TF_REQUIRE);
    pub const MIT_MDS_TAA: ExtPolicy = ext_policy!(X86_MIT_MDS_TAA_NEVER, X86_MIT_MDS_TAA_REQUIRE);
    pub const MIT_RFDS: ExtPolicy = ext_policy!(X86_MIT_RFDS_NEVER, X86_MIT_RFDS_REQUIRE);
    pub const MIT_GDS: ExtPolicy = ext_policy!(X86_MIT_GDS_NEVER, X86_MIT_GDS_REQUIRE);
    pub const MIT_SPECTRE_V2: ExtPolicy = ext_policy!(X86_MIT_SPECTRE_V2_NEVER, X86_MIT_SPECTRE_V2_REQUIRE);
    pub const MIT_BHI: ExtPolicy = ext_policy!(X86_MIT_BHI_NEVER, X86_MIT_BHI_REQUIRE);
    pub const MIT_RETBLEED: ExtPolicy = ext_policy!(X86_MIT_RETBLEED_NEVER, X86_MIT_RETBLEED_REQUIRE);
    pub const MIT_SRSO: ExtPolicy = ext_policy!(X86_MIT_SRSO_NEVER, X86_MIT_SRSO_REQUIRE);
    pub const MIT_ZENBLEED: ExtPolicy = ext_policy!(X86_MIT_ZENBLEED_NEVER, X86_MIT_ZENBLEED_REQUIRE);
}
