// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Prefer a published architectural bit. The family/model table is only for a bug that has no such bit.
//! In the tree: eIBRS or AutoIBRS, otherwise retpoline; `BHI_DIS_S` (SPEC_CTRL bit 10), otherwise the BHB-clearing loop on syscall entry and VM exit; an RSB fill on VM exit (every entry for retpoline, one round for PBRSB on eIBRS) and after an IBPB that keeps return predictions; `verw` for MDS, TAA and RFDS; GDS left on; the Zenbleed `DE_CFG` bit.
//! L1TF is PTE inversion. A not-present PTE holds no frame address, and frame 0 is never allocated. Meltdown is a root of its own for ring 3 (`mmu::isolate`). The return thunk and safe-RET are not in the tree.

use azos_arch_api::isa::ExtPolicy;
use azos_arch_api::vuln::{open_mask, refusal, Label, Refusal, BEYOND_PLAN};

use crate::cpu::features::{decode_ident, CpuIdent, CpuidLeaves, Vendor};

/// Present when CPUID.(7,0):EDX[26] (Intel) or CPUID.80000008H:EBX[14] (AMD) is set. Intel SDM Vol. 4; AMD APM 3 §3.2.9.
pub const MSR_IA32_SPEC_CTRL: u32 = 0x48;
pub const SPEC_CTRL_IBRS: u64 = 1 << 0;
/// Intel BHI_DIS_S. CPUID.(7,2):EDX[4] says this bit exists.
pub const SPEC_CTRL_BHI_DIS_S: u64 = 1 << 10;
/// Gated by CPUID.(7,0):EDX[29]. A read without that bit is a #GP.
pub const MSR_IA32_ARCH_CAPABILITIES: u32 = 0x10A;
/// Present only with ARCH_CAPABILITIES.GDS_CTRL. No bit means the GDS microcode was never loaded.
pub const MSR_IA32_MCU_OPT_CTRL: u32 = 0x123;
/// MCU_OPT_CTRL bit 4. Set means the GDS mitigation is off.
pub const MCU_OPT_GDS_MITG_DIS: u64 = 1 << 4;
/// MCU_OPT_CTRL bit 5. Once set, bit 4 cannot change.
pub const MCU_OPT_GDS_MITG_LOCK: u64 = 1 << 5;
/// Intel's IA32_BIOS_SIGN_ID and AMD's patch-level MSR share this number.
/// Intel keeps the revision in the high half: write 0, execute CPUID.1, then read. AMD keeps it in the low half.
pub const MSR_AMD64_PATCH_LEVEL: u32 = 0x8B;
/// AMD decode-configuration MSR. Zenbleed's workaround bit lives here.
pub const MSR_AMD64_DE_CFG: u32 = 0xC001_1029;
/// DE_CFG bit 9, the Zen 2 FP-backup workaround (Zenbleed).
pub const DE_CFG_ZEN2_FP_BACKUP_FIX: u64 = 1 << 9;
/// EFER bit 21: AutoIBRS.
pub const EFER_AIBRS: u64 = 1 << 21;

/// IA32_ARCH_CAPABILITIES bits. Numbers match the SDM and Linux msr-index.h.
pub mod arch_cap {
    pub const RDCL_NO: u64 = 1 << 0;
    pub const IBRS_ALL: u64 = 1 << 1;
    pub const RSBA: u64 = 1 << 2;
    pub const MDS_NO: u64 = 1 << 5;
    pub const TSX_CTRL: u64 = 1 << 7;
    pub const TAA_NO: u64 = 1 << 8;
    pub const RRSBA: u64 = 1 << 19;
    pub const BHI_NO: u64 = 1 << 20;
    pub const PBRSB_NO: u64 = 1 << 24;
    pub const GDS_CTRL: u64 = 1 << 25;
    pub const GDS_NO: u64 = 1 << 26;
    pub const RFDS_NO: u64 = 1 << 27;
    pub const RFDS_CLEAR: u64 = 1 << 28;
}

// Bit index in the leaf named below, not a mask.
mod bit {
    // CPUID.1:ECX
    pub const HYPERVISOR: u32 = 31;
    // CPUID.1:ECX
    pub const AVX: u32 = 28;
    // CPUID.(7,0):EBX
    pub const RTM: u32 = 11;
    // CPUID.(7,0):EDX
    pub const MD_CLEAR: u32 = 10;
    pub const SPEC_CTRL: u32 = 26;
    pub const ARCH_CAPABILITIES: u32 = 29;
    // CPUID.(7,2):EDX
    pub const BHI_CTRL: u32 = 4;
    // CPUID.80000008H:EBX
    pub const AMD_IBRS: u32 = 14;
    pub const BTC_NO: u32 = 29;
    pub const IBPB_RET: u32 = 30;
    // CPUID.80000021H:EAX
    pub const AUTO_IBRS: u32 = 8;
    pub const SRSO_NO: u32 = 29;
    pub const SRSO_USER_KERNEL_NO: u32 = 30;
}

const fn has(word: u32, b: u32) -> bool {
    word & (1 << b) != 0
}


/// Everything `decide` reads, copied out as plain values.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Probe {
    pub ident: CpuIdent,
    /// CPUID.1:ECX[31]: running under a hypervisor.
    pub hypervisor: bool,
    /// CPUID.1:ECX[28]: AVX (Zenbleed is a vector-register bug).
    pub avx: bool,
    /// CPUID.(7,0):EBX[11]: TSX (RTM), the TAA precondition.
    pub rtm: bool,
    /// CPUID.(7,0):EDX[10]: `verw` clears the CPU's buffers.
    pub md_clear: bool,
    /// IA32_SPEC_CTRL exists: CPUID.(7,0):EDX[26], or AMD's CPUID.80000008H:EBX[14].
    pub spec_ctrl: bool,
    /// CPUID.(7,2):EDX[4]: SPEC_CTRL bit 10 (BHI_DIS_S) exists.
    pub bhi_ctrl: bool,
    /// CPUID.80000021H:EAX[8]: EFER.AIBRS exists.
    pub auto_ibrs: bool,
    /// CPUID.80000008H:EBX[29]: not affected by branch type confusion.
    pub btc_no: bool,
    /// CPUID.80000008H:EBX[30]: IBPB also clears the return address predictor.
    pub ibpb_ret: bool,
    /// CPUID.80000021H:EAX[29]: not affected by SRSO.
    pub srso_no: bool,
    /// CPUID.80000021H:EAX[30]: not affected by SRSO between user and kernel.
    pub srso_user_kernel_no: bool,
    /// CPUID.(7,0):EDX[29] was set, so [`Probe::arch_caps`] was read.
    pub has_arch_caps: bool,
    /// IA32_ARCH_CAPABILITIES (0 when the MSR is absent).
    pub arch_caps: u64,
    /// IA32_MCU_OPT_CTRL (0 unless ARCH_CAPABILITIES.GDS_CTRL).
    pub mcu_opt_ctrl: u64,
    /// The microcode revision (0 when not read).
    pub ucode_rev: u32,
}

impl Probe {
    /// MSR values the caller already read. Each read is allowed only when [`needs_arch_caps`], [`needs_mcu_opt_ctrl`] or [`needs_ucode_rev`] says that MSR exists.
    pub const fn new(r: &CpuidLeaves, arch_caps: Option<u64>, mcu_opt_ctrl: u64, ucode_rev: u32) -> Self {
        let has_arch_caps = arch_caps.is_some();
        Probe {
            ident: decode_ident(r),
            hypervisor: has(r.l1_ecx, bit::HYPERVISOR),
            avx: has(r.l1_ecx, bit::AVX),
            rtm: has(r.l7_ebx, bit::RTM),
            md_clear: has(r.l7_edx, bit::MD_CLEAR),
            spec_ctrl: has(r.l7_edx, bit::SPEC_CTRL) || has(r.e8_ebx, bit::AMD_IBRS),
            bhi_ctrl: has(r.l7_2_edx, bit::BHI_CTRL),
            auto_ibrs: has(r.e21_eax, bit::AUTO_IBRS),
            btc_no: has(r.e8_ebx, bit::BTC_NO),
            ibpb_ret: has(r.e8_ebx, bit::IBPB_RET),
            srso_no: has(r.e21_eax, bit::SRSO_NO),
            srso_user_kernel_no: has(r.e21_eax, bit::SRSO_USER_KERNEL_NO),
            has_arch_caps,
            arch_caps: match arch_caps {
                Some(v) => v,
                None => 0,
            },
            mcu_opt_ctrl,
            ucode_rev,
        }
    }

    fn cap(&self, bit: u64) -> bool {
        self.arch_caps & bit != 0
    }
    fn intel(&self) -> bool {
        self.ident.vendor == Vendor::Intel
    }
    /// AMD, or Hygon's Zen derivative.
    fn amd_like(&self) -> bool {
        matches!(self.ident.vendor, Vendor::Amd | Vendor::Hygon)
    }
    fn model(&self) -> u16 {
        self.ident.model
    }
    /// Intel family 6, and the display model is in `list`.
    fn intel_model_in(&self, list: &[u16]) -> bool {
        self.intel() && self.ident.family == 6 && list.contains(&self.model())
    }
    /// Intel eIBRS: ARCH_CAPABILITIES.IBRS_ALL, and SPEC_CTRL exists to write.
    pub fn eibrs(&self) -> bool {
        self.intel() && self.spec_ctrl && self.cap(arch_cap::IBRS_ALL)
    }

    /// eIBRS lets the last guest CALL predict the host's first unbalanced RET (post-barrier RSB predictions).
    fn pbrsb(&self) -> bool {
        !self.cap(arch_cap::PBRSB_NO) && !self.intel_model_in(INTEL_NO_PBRSB)
    }

    /// Return predictions survive IBPB (CVE-2022-23824) on a non-Intel core that does not report IBPB_RET.
    pub fn ibpb_leaves_returns(&self) -> bool {
        !self.intel() && !self.ibpb_ret
    }
}

/// CPUID.(7,0):EDX[29] is set, so IA32_ARCH_CAPABILITIES can be read.
pub const fn needs_arch_caps(r: &CpuidLeaves) -> bool {
    has(r.l7_edx, bit::ARCH_CAPABILITIES)
}

/// ARCH_CAPABILITIES.GDS_CTRL is set, so IA32_MCU_OPT_CTRL can be read.
pub const fn needs_mcu_opt_ctrl(arch_caps: u64) -> bool {
    arch_caps & arch_cap::GDS_CTRL != 0
}

/// Zen 2 only. The Zenbleed workaround depends on the microcode revision.
pub const fn needs_ucode_rev(ident: &CpuIdent) -> bool {
    matches!(ident.vendor, Vendor::Amd) && zen2_zenbleed_range(ident)
}


/// Bonnell and Saltwell Atoms. In order, so there is no speculation to attack.
const INTEL_NO_SPECULATION: &[u16] = &[0x1C, 0x26, 0x27, 0x35, 0x36];
/// Goldmont Atoms are not affected by MDS.
const INTEL_NO_MDS: &[u16] = &[0x5C, 0x5F, 0x7A];
/// Silvermont, Airmont, Goldmont, Knights Landing and Knights Mill are not affected by L1TF.
const INTEL_NO_L1TF: &[u16] = &[0x37, 0x4A, 0x4C, 0x4D, 0x5A, 0x5D, 0x5C, 0x5F, 0x7A, 0x57, 0x85];
/// Gather Data Sampling: Skylake through Rocket Lake.
const INTEL_GDS: &[u16] = &[
    0x55, 0x4E, 0x5E, 0x8E, 0x9E, 0x7E, 0x6C, 0x6A, 0xA5, 0xA6, 0x8C, 0x8D, 0xA7,
];
/// Atom cores affected by Register File Data Sampling.
const INTEL_RFDS: &[u16] = &[
    0x97, 0x9A, 0xB7, 0xBA, 0xBF, 0xBE, 0x96, 0x86, 0x9C, 0x5C, 0x5F, 0x7A,
];
/// Alder Lake and newer. The BHB is larger, so the clearing loop needs the long counts.
const INTEL_BHB_LONG: &[u16] = &[
    0x97, 0x9A, 0xBE, 0xB7, 0xBA, 0xBF, 0xAC, 0xAA, 0xC6, 0xC5, 0xB5, 0xBD, 0xCC, 0x8F, 0xCF, 0xAD, 0xAE, 0xAF, 0xB6,
];
/// Goldmont Plus and Tremont. They have eIBRS and do not speculate past a barrier into the RSB.
const INTEL_NO_PBRSB: &[u16] = &[0x7A, 0x86, 0x96, 0x9C];

/// BHB-clearing loop, (outer, inner), on cores before Alder Lake.
pub const BHB_SHORT: (u8, u8) = (5, 5);
/// Same pair order as [`BHB_SHORT`], for Alder Lake and newer.
pub const BHB_LONG: (u8, u8) = (12, 7);

/// VM-exit RSB fills, two CALLs each. 16 refills all 32 entries when the CPU has neither eIBRS nor AutoIBRS.
pub const RSB_FILL_ALL: u8 = 16;
/// One CALL pair, so a CALL retires before the first unbalanced RET. AutoIBRS already clears the RSB on VM exit.
pub const RSB_FILL_PBRSB: u8 = 1;

/// Retbleed: Skylake through Rocket Lake where eIBRS does not cover returns, plus Cannon Lake and Lakefield.
const INTEL_RETBLEED: &[u16] = &[0x55, 0x4E, 0x5E, 0x8E, 0x9E, 0x66, 0x7E, 0xA5, 0xA6, 0x8A, 0xA7];

/// Zen 2 models the Zenbleed erratum names. AMD family 17h.
const fn zen2_zenbleed_range(i: &CpuIdent) -> bool {
    i.family == 0x17
        && matches!(i.model, 0x30..=0x4F | 0x60..=0x7F | 0x90..=0x91 | 0xA0..=0xAF)
}

/// First microcode revision that fixes Zenbleed, by model. A missing model has no known fix.
const ZENBLEED_FIXED_UCODE: &[(u16, u32)] = &[
    (0x30, 0x0830_107A),
    (0x60, 0x0860_010B),
    (0x68, 0x0860_8105),
    (0x70, 0x0870_1032),
    (0xA0, 0x08A0_0008),
];


/// One field per `X86_MIT_*` choice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policies {
    pub meltdown: ExtPolicy,
    /// Kconfig `X86_ISOLATE_KERNEL`: how Meltdown is closed where `meltdown` is `probe`. `Require` isolates every core.
    pub isolate: ExtPolicy,
    pub l1tf: ExtPolicy,
    pub mds_taa: ExtPolicy,
    pub rfds: ExtPolicy,
    pub gds: ExtPolicy,
    pub spectre_v2: ExtPolicy,
    pub bhi: ExtPolicy,
    pub retbleed: ExtPolicy,
    pub srso: ExtPolicy,
    pub zenbleed: ExtPolicy,
}

impl Policies {
    pub const fn all(p: ExtPolicy) -> Self {
        Policies {
            meltdown: p, isolate: p, l1tf: p, mds_taa: p, rfds: p, gds: p, spectre_v2: p, bhi: p, retbleed: p,
            srso: p, zenbleed: p,
        }
    }

    pub fn any_required(&self) -> bool {
        [self.meltdown, self.l1tf, self.mds_taa, self.rfds, self.gds, self.spectre_v2, self.bhi, self.retbleed, self.srso, self.zenbleed]
            .contains(&ExtPolicy::Require)
    }
}

/// What the plan turns on for one bug.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    /// IA32_SPEC_CTRL.IBRS, written once. Intel eIBRS, not the per-entry form.
    Eibrs,
    /// EFER.AIBRS. AMD. This is not a SPEC_CTRL write.
    AutoIbrs,
    /// The retpoline thunk. The kernel is built with it.
    Retpoline,
    /// IA32_SPEC_CTRL bit 10, BHI_DIS_S.
    BhiDisS,
    /// BHB-clearing loop on syscall entry and VM exit. Used when the CPU has eIBRS but neither BHI_NO nor BHI_DIS_S.
    BhbClear,
    /// `verw` on the way back to ring 3. Clears the CPU's buffers.
    Verw,
    /// Microcode mitigation, left enabled.
    Microcode,
    /// DE_CFG bit 9, the Zenbleed workaround.
    DeCfg,
    /// L1TF: a not-present PTE holds no frame address.
    NoStaleFrame,
    /// Meltdown: the kernel is not mapped while ring 3 runs.
    Isolate,
}

impl Label for Method {
    fn label(self) -> &'static str {
        match self {
            Method::Eibrs => "eibrs",
            Method::AutoIbrs => "autoibrs",
            Method::Retpoline => "retpoline",
            Method::BhiDisS => "bhi-dis-s",
            Method::BhbClear => "bhb-clear",
            Method::Verw => "verw",
            Method::Microcode => "microcode",
            Method::DeCfg => "de-cfg",
            Method::NoStaleFrame => "pte-inversion",
            Method::Isolate => "isolate",
        }
    }
}

pub type Verdict = azos_arch_api::vuln::Verdict<Method>;

/// Every verdict, in the order the boot line prints.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub meltdown: Verdict,
    pub l1tf: Verdict,
    pub mds: Verdict,
    pub taa: Verdict,
    pub rfds: Verdict,
    pub gds: Verdict,
    pub spectre_v2: Verdict,
    pub bhi: Verdict,
    pub retbleed: Verdict,
    pub srso: Verdict,
    pub zenbleed: Verdict,
}

/// Body of the indirect-branch thunk in `super::retpoline`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThunkMode {
    /// A plain `jmp *%r11`. The CPU already restricts indirect-branch prediction.
    Direct = 0,
    /// The sequence the assembler emitted. It stays until the decision patches it.
    Retpoline = 1,
}

/// Bytes reserved for the thunk. The retpoline is padded out with `int3`.
pub const THUNK_BYTES: usize = 32;

/// Bytes to write for `mode`, or `None` when the assembled retpoline is already the body.
/// Direct mode is `jmp *%r11` (`41 FF E3`, REX.B FF /4), then `int3`, so nothing past the jump runs, even speculatively.
pub fn thunk_patch(mode: ThunkMode) -> Option<[u8; THUNK_BYTES]> {
    match mode {
        ThunkMode::Retpoline => None,
        ThunkMode::Direct => {
            let mut b = [0xCC; THUNK_BYTES];
            b[..3].copy_from_slice(&[0x41, 0xFF, 0xE3]);
            Some(b)
        }
    }
}

/// What each CPU does once the boot CPU has decided.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    /// Bits ORed into IA32_SPEC_CTRL. Zero leaves that MSR alone.
    pub spec_ctrl: u64,
    /// Write EFER.AIBRS. AMD only, and not a SPEC_CTRL bit.
    pub efer_aibrs: bool,
    pub thunk: ThunkMode,
    /// Run `verw` on every return to ring 3.
    pub verw_on_exit: bool,
    /// Run the BHB-clearing loop on syscall entry and on VM exit.
    pub bhb_clear: bool,
    /// Loop counts, (outer, inner).
    pub bhb_loops: (u8, u8),
    /// RSB fills after each VM exit. Zero means none.
    pub rsb_fill_on_exit: u8,
    /// Set DE_CFG bit 9.
    pub de_cfg_zenbleed: bool,
    /// Clear IA32_MCU_OPT_CTRL.GDS_MITG_DIS. Enabling the mitigation means clearing the disable bit.
    pub gds_enable: bool,
    /// Ring 3 runs on a root without the kernel.
    pub isolate: bool,
}

impl Plan {
    /// Nothing to write. Every choice was `n`, or no bug asked for a change.
    pub const NONE: Plan = Plan {
        spec_ctrl: 0,
        efer_aibrs: false,
        thunk: ThunkMode::Retpoline,
        verw_on_exit: false,
        bhb_clear: false,
        bhb_loops: BHB_SHORT,
        rsb_fill_on_exit: 0,
        de_cfg_zenbleed: false,
        gds_enable: false,
        isolate: false,
    };

    /// The `X86_USER_MIT` word. Bit 0 is `verw` on exit. Bytes 1 and 2 are the loop's inner and outer counts, or 0 when the loop is off. Byte 3 is the VM-exit RSB fill count.
    pub const fn user_mit(&self) -> u32 {
        let bhb = if self.bhb_clear { (self.bhb_loops.0 as u32) << 16 | (self.bhb_loops.1 as u32) << 8 } else { 0 };
        (self.rsb_fill_on_exit as u32) << 24 | bhb | self.verw_on_exit as u32
    }

    const RETPOLINE: u64 = 1 << 51;
    const ISOLATE: u64 = 1 << 52;

    /// The plan in one word, for [`Plan::beyond`]: [`Plan::user_mit`], the SPEC_CTRL bits from 32, the switches from 48.
    pub const fn word(&self) -> u64 {
        let retpoline = if matches!(self.thunk, ThunkMode::Retpoline) { Self::RETPOLINE } else { 0 };
        self.user_mit() as u64 | (self.spec_ctrl & 0xFFFF) << 32 | (self.efer_aibrs as u64) << 48 | (self.de_cfg_zenbleed as u64) << 49
            | (self.gds_enable as u64) << 50 | retpoline | if self.isolate { Self::ISOLATE } else { 0 }
    }

    /// Does the plan `mine` ask for something the plan `applied` does not do?
    pub const fn beyond(mine: u64, applied: u64) -> bool {
        const fn loops(w: u64) -> u64 { (w >> 16 & 0xFF) * (w >> 8 & 0xFF) }
        const FLAGS: u64 = !0xFFFF_FFFE;
        mine & FLAGS & !applied != 0 || mine >> 24 & 0xFF > applied >> 24 & 0xFF || loops(mine) > loops(applied)
    }
}

impl Report {
    /// Boot-line name and verdict, in print order.
    pub fn rows(&self) -> [(&'static str, Verdict); 11] {
        [
            ("meltdown", self.meltdown),
            ("l1tf", self.l1tf),
            ("mds", self.mds),
            ("taa", self.taa),
            ("rfds", self.rfds),
            ("gds", self.gds),
            ("spectre_v2", self.spectre_v2),
            ("bhi", self.bhi),
            ("retbleed", self.retbleed),
            ("srso", self.srso),
            ("zenbleed", self.zenbleed),
        ]
    }

    /// [`open_mask`] of a CPU that wants `mine` under a kernel that applies `applied`, and whether a `require`d choice is open.
    /// What the plan lacks is not traced to its choice: with any choice `require`d, a CPU the plan falls short of stays out. One that needs the isolation always does.
    pub fn exposure(&self, p: &Policies, mine: &Plan, applied: u64) -> (u64, bool) {
        // The thunk is retpoline in a plan that asks for nothing too: it counts only for a core that needs it.
        let unneeded = if self.spectre_v2 == Verdict::Mitigated(Method::Retpoline) { 0 } else { Plan::RETPOLINE };
        let beyond = Plan::beyond(mine.word() & !unneeded, applied);
        // Nothing on that CPU would stand between a program and the kernel's memory, and the boot CPU's roots are single: it stays out under any policy.
        let bare = mine.isolate && applied & Plan::ISOLATE == 0;
        (open_mask(self.rows()) | if beyond { BEYOND_PLAN } else { 0 }, self.refusal(p).is_some() || bare || (beyond && p.any_required()))
    }

    /// A `require` choice this CPU still leaves vulnerable.
    pub fn refusal(&self, p: &Policies) -> Option<Refusal> {
        refusal([
            ("meltdown", "X86_MIT_MELTDOWN", p.meltdown, self.meltdown),
            ("l1tf", "X86_MIT_L1TF", p.l1tf, self.l1tf),
            ("mds", "X86_MIT_MDS_TAA", p.mds_taa, self.mds),
            ("taa", "X86_MIT_MDS_TAA", p.mds_taa, self.taa),
            ("rfds", "X86_MIT_RFDS", p.rfds, self.rfds),
            ("gds", "X86_MIT_GDS", p.gds, self.gds),
            ("spectre_v2", "X86_MIT_SPECTRE_V2", p.spectre_v2, self.spectre_v2),
            ("bhi", "X86_MIT_BHI", p.bhi, self.bhi),
            ("retbleed", "X86_MIT_RETBLEED", p.retbleed, self.retbleed),
            ("srso", "X86_MIT_SRSO", p.srso, self.srso),
            ("zenbleed", "X86_MIT_ZENBLEED", p.zenbleed, self.zenbleed),
        ])
    }

    /// PTE inversion holds only while frame 0 is reserved: a not-present entry names it.
    pub fn with_frame0(mut self, frame0_free: bool) -> Self {
        if frame0_free && self.l1tf == Verdict::Mitigated(Method::NoStaleFrame) {
            self.l1tf = Verdict::Vulnerable("frame 0 is allocatable");
        }
        self
    }
}


/// Verdicts for `pr` under `pol`, and the plan those verdicts ask for.
pub fn decide(pr: &Probe, pol: &Policies) -> (Report, Plan) {
    let mut plan = Plan::NONE;

    let meltdown = gate(pol.meltdown, || meltdown(pr, pol));
    let l1tf = gate(pol.l1tf, || l1tf(pr));
    let (mds, taa) = if pol.mds_taa == ExtPolicy::Never {
        (Verdict::Off, Verdict::Off)
    } else {
        (mds(pr), taa(pr))
    };
    let rfds = gate(pol.rfds, || rfds(pr));
    let gds = gate(pol.gds, || gds(pr));
    let spectre_v2 = gate(pol.spectre_v2, || spectre_v2(pr, pol.spectre_v2));
    let bhi = gate(pol.bhi, || bhi(pr, spectre_v2));
    let retbleed = gate(pol.retbleed, || retbleed(pr, spectre_v2));
    let srso = gate(pol.srso, || srso(pr));
    let zenbleed = gate(pol.zenbleed, || zenbleed(pr));

    match spectre_v2 {
        Verdict::Mitigated(Method::Eibrs) => {
            plan.spec_ctrl |= SPEC_CTRL_IBRS;
            plan.thunk = ThunkMode::Direct;
        }
        Verdict::Mitigated(Method::AutoIbrs) => {
            plan.efer_aibrs = true;
            plan.thunk = ThunkMode::Direct;
        }
        _ => {}
    }
    if bhi == Verdict::Mitigated(Method::BhiDisS) {
        plan.spec_ctrl |= SPEC_CTRL_BHI_DIS_S;
    }
    plan.bhb_clear = bhi == Verdict::Mitigated(Method::BhbClear);
    // Nothing to write for BHI_DIS_S. A core that hides the bit, or any guest (the host core is unknown), takes the long loop.
    if plan.bhb_clear && (pr.hypervisor || pr.intel_model_in(INTEL_BHB_LONG)) {
        plan.bhb_loops = BHB_LONG;
    }
    plan.rsb_fill_on_exit = match spectre_v2 {
        Verdict::Mitigated(Method::Retpoline) => RSB_FILL_ALL,
        Verdict::Mitigated(Method::Eibrs) if pr.pbrsb() => RSB_FILL_PBRSB,
        _ => 0,
    };
    plan.verw_on_exit = [mds, taa, rfds].contains(&Verdict::Mitigated(Method::Verw));
    plan.de_cfg_zenbleed = zenbleed == Verdict::Mitigated(Method::DeCfg);
    plan.isolate = meltdown == Verdict::Mitigated(Method::Isolate) || pol.isolate == ExtPolicy::Require;
    plan.gds_enable = gds == Verdict::Mitigated(Method::Microcode) && pr.mcu_opt_ctrl & MCU_OPT_GDS_MITG_DIS != 0;

    (Report { meltdown, l1tf, mds, taa, rfds, gds, spectre_v2, bhi, retbleed, srso, zenbleed }, plan)
}

fn gate(p: ExtPolicy, f: impl FnOnce() -> Verdict) -> Verdict {
    if p == ExtPolicy::Never { Verdict::Off } else { f() }
}

/// No table covers this vendor. Do not call the core safe.
const UNKNOWN_VENDOR: Verdict = Verdict::Unknown("unknown CPU vendor: no documented mitigation state");

fn meltdown(pr: &Probe, pol: &Policies) -> Verdict {
    if pr.amd_like() {
        return Verdict::NotAffected("AMD and Hygon cores do not speculate past the privilege check");
    }
    if pr.intel() && pr.cap(arch_cap::RDCL_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.RDCL_NO");
    }
    if pr.intel_model_in(INTEL_NO_SPECULATION) {
        return Verdict::NotAffected("in-order core");
    }
    // `require` refuses the core: a level that asks for it does not run beside the defect, closed or not.
    if pol.meltdown == ExtPolicy::Probe && pol.isolate.allowed() {
        return Verdict::Mitigated(Method::Isolate);
    }
    if !pr.intel() {
        return UNKNOWN_VENDOR;
    }
    Verdict::Vulnerable("a user load reads past the privilege check, and the kernel is mapped while ring 3 runs")
}

fn l1tf(pr: &Probe) -> Verdict {
    if pr.amd_like() {
        return Verdict::NotAffected("not an Intel core");
    }
    if !pr.intel() {
        return UNKNOWN_VENDOR;
    }
    if pr.cap(arch_cap::RDCL_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.RDCL_NO");
    }
    if pr.intel_model_in(INTEL_NO_SPECULATION) || pr.intel_model_in(INTEL_NO_L1TF) {
        return Verdict::NotAffected("core not affected");
    }
    Verdict::Mitigated(Method::NoStaleFrame)
}

fn mds(pr: &Probe) -> Verdict {
    if pr.amd_like() {
        return Verdict::NotAffected("not an Intel core");
    }
    if !pr.intel() {
        return UNKNOWN_VENDOR;
    }
    if pr.cap(arch_cap::MDS_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.MDS_NO");
    }
    if pr.intel_model_in(INTEL_NO_SPECULATION) || pr.intel_model_in(INTEL_NO_MDS) {
        return Verdict::NotAffected("core not affected");
    }
    if pr.md_clear {
        Verdict::Mitigated(Method::Verw)
    } else {
        Verdict::Vulnerable("no MD_CLEAR: microcode that makes verw clear the buffers is not loaded")
    }
}

fn taa(pr: &Probe) -> Verdict {
    if pr.amd_like() {
        return Verdict::NotAffected("not an Intel core");
    }
    if !pr.intel() {
        return UNKNOWN_VENDOR;
    }
    if !(pr.rtm || pr.cap(arch_cap::TSX_CTRL)) {
        return Verdict::NotAffected("no TSX");
    }
    if pr.cap(arch_cap::TAA_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.TAA_NO");
    }
    if pr.md_clear {
        Verdict::Mitigated(Method::Verw)
    } else {
        Verdict::Vulnerable("no MD_CLEAR: microcode that makes verw clear the buffers is not loaded")
    }
}

fn rfds(pr: &Probe) -> Verdict {
    if !pr.intel() {
        return if pr.amd_like() { Verdict::NotAffected("not an Intel core") } else { UNKNOWN_VENDOR };
    }
    if pr.cap(arch_cap::RFDS_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.RFDS_NO");
    }
    if !pr.intel_model_in(INTEL_RFDS) {
        return Verdict::NotAffected("core not in the affected list");
    }
    if pr.cap(arch_cap::RFDS_CLEAR) {
        Verdict::Mitigated(Method::Verw)
    } else {
        Verdict::Vulnerable("no RFDS_CLEAR: microcode that makes verw clear the register file is not loaded")
    }
}

fn gds(pr: &Probe) -> Verdict {
    if !pr.intel() {
        return if pr.amd_like() { Verdict::NotAffected("not an Intel core") } else { UNKNOWN_VENDOR };
    }
    if pr.cap(arch_cap::GDS_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.GDS_NO");
    }
    if !pr.intel_model_in(INTEL_GDS) {
        return Verdict::NotAffected("core not in the affected list");
    }
    if !pr.cap(arch_cap::GDS_CTRL) {
        return Verdict::Vulnerable("no GDS_CTRL: the microcode mitigation is not loaded");
    }
    if pr.mcu_opt_ctrl & MCU_OPT_GDS_MITG_LOCK != 0 && pr.mcu_opt_ctrl & MCU_OPT_GDS_MITG_DIS != 0 {
        return Verdict::Vulnerable("the firmware disabled the microcode mitigation and locked it");
    }
    Verdict::Mitigated(Method::Microcode)
}

fn spectre_v2(pr: &Probe, pol: ExtPolicy) -> Verdict {
    if pr.intel_model_in(INTEL_NO_SPECULATION) {
        return Verdict::NotAffected("in-order core");
    }
    if pr.eibrs() {
        return Verdict::Mitigated(Method::Eibrs);
    }
    if pr.amd_like() && pr.auto_ibrs {
        return Verdict::Mitigated(Method::AutoIbrs);
    }
    // The thunk is linked only for `probe`. `require` has no retpoline to install.
    if pol == ExtPolicy::Probe {
        Verdict::Mitigated(Method::Retpoline)
    } else {
        Verdict::Vulnerable("neither eIBRS nor AutoIBRS, and the build has no retpoline thunk (require)")
    }
}

fn bhi(pr: &Probe, v2: Verdict) -> Verdict {
    if !pr.intel() {
        return if pr.amd_like() { Verdict::NotAffected("not an Intel core") } else { UNKNOWN_VENDOR };
    }
    if pr.cap(arch_cap::BHI_NO) {
        return Verdict::NotAffected("ARCH_CAPABILITIES.BHI_NO");
    }
    if pr.intel_model_in(INTEL_NO_SPECULATION) {
        return Verdict::NotAffected("in-order core");
    }
    match v2 {
        Verdict::Mitigated(Method::Eibrs) => {
            if pr.bhi_ctrl {
                Verdict::Mitigated(Method::BhiDisS)
            } else {
                Verdict::Mitigated(Method::BhbClear)
            }
        }
        // Retpoline never uses the predictor for an indirect branch, so BHI has nothing to poison.
        Verdict::Mitigated(Method::Retpoline) => Verdict::Mitigated(Method::Retpoline),
        _ => Verdict::Vulnerable("indirect branches are not protected (Spectre v2 choice)"),
    }
}

fn retbleed(pr: &Probe, v2: Verdict) -> Verdict {
    if pr.intel() {
        if !(pr.intel_model_in(INTEL_RETBLEED) || pr.cap(arch_cap::RSBA)) {
            return Verdict::NotAffected("core not in the affected list");
        }
        if v2 == Verdict::Mitigated(Method::Eibrs) {
            return Verdict::Mitigated(Method::Eibrs);
        }
        return Verdict::Vulnerable("needs IBRS on every kernel entry, which is not in the tree");
    }
    if pr.amd_like() {
        // Zen 1, Zen 2, and Hygon's family 18h derivative of Zen.
        let zen12 = matches!((pr.ident.vendor, pr.ident.family), (Vendor::Amd, 0x17) | (Vendor::Hygon, 0x18));
        if !zen12 || pr.btc_no {
            return Verdict::NotAffected("CPUID BTC_NO or a core without branch type confusion");
        }
        return Verdict::Vulnerable("needs the untrained return thunk, which is not in the tree");
    }
    UNKNOWN_VENDOR
}

fn srso(pr: &Probe) -> Verdict {
    if !pr.amd_like() {
        return if pr.intel() { Verdict::NotAffected("not an AMD core") } else { UNKNOWN_VENDOR };
    }
    // Family 17h through 1Ah is Zen 1 through Zen 5.
    if !matches!(pr.ident.family, 0x17..=0x1A) {
        return Verdict::NotAffected("core predates Zen");
    }
    if pr.srso_no {
        return Verdict::NotAffected("CPUID SRSO_NO");
    }
    if pr.srso_user_kernel_no {
        return Verdict::NotAffected("CPUID SRSO_USER_KERNEL_NO (no guests are hosted)");
    }
    Verdict::Vulnerable("needs safe-RET or IBPB on entry, which are not in the tree")
}

fn zenbleed(pr: &Probe) -> Verdict {
    if pr.ident.vendor != Vendor::Amd || !zen2_zenbleed_range(&pr.ident) {
        return Verdict::NotAffected("not a Zen 2 core");
    }
    if !pr.avx {
        return Verdict::NotAffected("no AVX");
    }
    let fixed = ZENBLEED_FIXED_UCODE.iter().find(|&&(m, _)| m == pr.ident.model);
    match fixed {
        Some(&(_, rev)) if pr.ucode_rev >= rev => Verdict::NotAffected("fixed microcode"),
        _ => Verdict::Mitigated(Method::DeCfg),
    }
}

// Each MSR below is touched only after the bit that says it exists. A missing MSR raises #GP.

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[cfg(target_arch = "x86_64")]
use crate::cpu::features::read_cpuid;
#[cfg(target_arch = "x86_64")]
use crate::cpu::{rdmsr, wrmsr};

#[cfg(target_arch = "x86_64")]
const MSR_EFER: u32 = 0xC000_0080;

/// `ecx` rounds of two CALLs whose return addresses are dropped. The lfence stops a mispredicted loop exit.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
macro_rules! rsb_fill_loop {
    () => {
        "3:
        call 5f
        int3
        5:
        call 6f
        int3
        6:
        add rsp, 16
        dec ecx
        jnz 3b
        lfence"
    };
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) use rsb_fill_loop;

/// Overwrites every return stack entry.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(always)]
pub fn fill_return_stack() {
    // SAFETY: the `add` pops both return addresses of each round, so rsp ends where it began; only ecx is clobbered.
    unsafe { core::arch::asm!(rsb_fill_loop!(), inout("ecx") RSB_FILL_ALL as u32 => _) };
}

#[cfg(target_arch = "x86_64")]
/// Boot plan's [`Plan::user_mit`]. `trap_entry.S` reads it on syscall entry and on the return to ring 3. The VM-exit stubs read it too.
#[unsafe(no_mangle)]
pub static X86_USER_MIT: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "x86_64")]
static SPEC_CTRL_BITS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static EFER_AIBRS_ON: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static DE_CFG_ZENBLEED_ON: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static GDS_ENABLE: AtomicBool = AtomicBool::new(false);
/// [`Plan::word`] of the plan every CPU applies: the boot CPU's.
#[cfg(target_arch = "x86_64")]
static APPLIED: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
/// CPUID on the boot CPU, then an MSR only when its feature bit says the register exists.
pub fn probe() -> Probe {
    let leaves = read_cpuid();
    let arch_caps = needs_arch_caps(&leaves).then(|| rdmsr(MSR_IA32_ARCH_CAPABILITIES));
    let mcu_opt_ctrl = match arch_caps {
        Some(c) if needs_mcu_opt_ctrl(c) => rdmsr(MSR_IA32_MCU_OPT_CTRL),
        _ => 0,
    };
    let ident = decode_ident(&leaves);
    let ucode_rev = if needs_ucode_rev(&ident) { rdmsr(MSR_AMD64_PATCH_LEVEL) as u32 } else { 0 };
    Probe::new(&leaves, arch_caps, mcu_opt_ctrl, ucode_rev)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
/// Boot CPU, once, before any other CPU runs.
/// `verw` shows up immediately. MSR writes wait for [`apply_this_cpu`]. The thunk waits for [`patch_thunk`].
pub fn select(pol: &Policies) -> (Probe, Report, Plan) {
    let pr = probe();
    let (report, plan) = decide(&pr, pol);
    SPEC_CTRL_BITS.store(plan.spec_ctrl, Ordering::Relaxed);
    EFER_AIBRS_ON.store(plan.efer_aibrs, Ordering::Relaxed);
    DE_CFG_ZENBLEED_ON.store(plan.de_cfg_zenbleed, Ordering::Relaxed);
    GDS_ENABLE.store(plan.gds_enable, Ordering::Relaxed);
    X86_USER_MIT.store(plan.user_mit(), Ordering::Release);
    super::qos::set_ibpb_rsb_fill(pr.ibpb_leaves_returns());
    crate::mmu::isolate::decide(plan.isolate);
    APPLIED.store(plan.word(), Ordering::Release);
    (pr, report, plan)
}

#[cfg(target_arch = "x86_64")]
/// Once on the boot CPU, before the text is made read-only. True when the written bytes read back.
/// Reached only when `X86_MIT_SPECTRE_V2` is probe, which is the build that contains the thunk.
///
/// # Safety
/// As [`super::retpoline::set_mode`].
pub unsafe fn patch_thunk(plan: &Plan) -> bool {
    // SAFETY: the caller's contract.
    unsafe { super::retpoline::set_mode(plan.thunk) }
}

#[cfg(target_arch = "x86_64")]
/// After [`select`] on the boot CPU. On a secondary, before that CPU takes work.
/// A plan that asked for nothing writes no MSR.
pub fn apply_this_cpu() {
    let bits = SPEC_CTRL_BITS.load(Ordering::Relaxed);
    if bits != 0 {
        wrmsr(MSR_IA32_SPEC_CTRL, rdmsr(MSR_IA32_SPEC_CTRL) | bits);
    }
    if EFER_AIBRS_ON.load(Ordering::Relaxed) {
        wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_AIBRS);
    }
    if DE_CFG_ZENBLEED_ON.load(Ordering::Relaxed) {
        wrmsr(MSR_AMD64_DE_CFG, rdmsr(MSR_AMD64_DE_CFG) | DE_CFG_ZEN2_FP_BACKUP_FIX);
    }
    if GDS_ENABLE.load(Ordering::Relaxed) {
        wrmsr(MSR_IA32_MCU_OPT_CTRL, rdmsr(MSR_IA32_MCU_OPT_CTRL) & !MCU_OPT_GDS_MITG_DIS);
    }
}

/// [`Report::exposure`] of the calling CPU, from its own registers, after [`select`] ran on the boot CPU.
#[cfg(target_arch = "x86_64")]
pub fn exposure_this_cpu(pol: &Policies) -> (u64, bool) {
    let (report, mine) = decide(&probe(), pol);
    report.exposure(pol, &mine, APPLIED.load(Ordering::Acquire))
}

#[cfg(target_arch = "x86_64")]
/// `(IA32_SPEC_CTRL, EFER)` as read back. An MSR the plan left alone comes back as 0. The boot line prints the pair.
pub fn readback_this_cpu() -> (u64, u64) {
    let sc = if SPEC_CTRL_BITS.load(Ordering::Relaxed) != 0 { rdmsr(MSR_IA32_SPEC_CTRL) } else { 0 };
    let efer = if EFER_AIBRS_ON.load(Ordering::Relaxed) { rdmsr(MSR_EFER) } else { 0 };
    (sc, efer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: Policies = Policies::all(ExtPolicy::Probe);

    /// Family, display model and capability bits for a CPU this gate boots, as the manuals describe that part.
    fn cpu(vendor: Vendor, family: u16, model: u16) -> Probe {
        Probe {
            ident: CpuIdent { vendor, family, model, stepping: 0 },
            hypervisor: true,
            avx: true,
            ..Probe::default()
        }
    }

    fn intel(model: u16) -> Probe {
        cpu(Vendor::Intel, 6, model)
    }

    /// Nehalem. No ARCH_CAPABILITIES, no SPEC_CTRL, no MD_CLEAR.
    fn nehalem() -> Probe {
        intel(0x1A)
    }

    /// Skylake client after the microcode that added SPEC_CTRL and MD_CLEAR. Still no ARCH_CAPABILITIES.
    fn skylake() -> Probe {
        Probe { spec_ctrl: true, md_clear: true, ..intel(0x5E) }
    }

    /// Ice Lake server. eIBRS, RDCL_NO, MDS_NO, TAA_NO.
    fn icelake_server() -> Probe {
        Probe {
            spec_ctrl: true,
            md_clear: true,
            has_arch_caps: true,
            arch_caps: arch_cap::RDCL_NO | arch_cap::IBRS_ALL | arch_cap::MDS_NO | arch_cap::TAA_NO,
            ..intel(0x6A)
        }
    }

    /// Sapphire Rapids. Ice Lake's bits, plus GDS_NO, RFDS_NO and BHI_CTRL, and no BHI_NO.
    fn sapphire_rapids() -> Probe {
        Probe {
            bhi_ctrl: true,
            arch_caps: icelake_server().arch_caps | arch_cap::GDS_NO | arch_cap::RFDS_NO,
            ..icelake_server()
        }
    }

    fn epyc(family: u16, model: u16) -> Probe {
        Probe { spec_ctrl: true, ..cpu(Vendor::Amd, family, model) }
    }

    fn rome() -> Probe {
        epyc(0x17, 0x31)
    }
    fn milan() -> Probe {
        Probe { btc_no: true, ..epyc(0x19, 0x01) }
    }
    fn genoa() -> Probe {
        Probe { btc_no: true, auto_ibrs: true, srso_user_kernel_no: true, ..epyc(0x19, 0x11) }
    }

    #[test]
    fn the_probe_reads_each_cpuid_bit_from_its_own_word() {
        let l = |f: fn(&mut CpuidLeaves)| {
            let mut r = CpuidLeaves::default();
            f(&mut r);
            Probe::new(&r, None, 0, 0)
        };
        assert!(l(|r| r.l1_ecx = 1 << 31).hypervisor);
        assert!(l(|r| r.l1_ecx = 1 << 28).avx);
        assert!(l(|r| r.l7_ebx = 1 << 11).rtm);
        assert!(l(|r| r.l7_edx = 1 << 10).md_clear);
        assert!(l(|r| r.l7_edx = 1 << 26).spec_ctrl);
        assert!(l(|r| r.e8_ebx = 1 << 14).spec_ctrl, "AMD's IBRS bit");
        assert!(l(|r| r.l7_2_edx = 1 << 4).bhi_ctrl);
        assert!(l(|r| r.e21_eax = 1 << 8).auto_ibrs);
        assert!(l(|r| r.e8_ebx = 1 << 29).btc_no);
        assert!(l(|r| r.e8_ebx = 1 << 30).ibpb_ret);
        assert!(l(|r| r.e21_eax = 1 << 29).srso_no);
        assert!(l(|r| r.e21_eax = 1 << 30).srso_user_kernel_no);
        // A neighbouring bit must not set any of these flags.
        let none = l(|r| {
            r.l1_ecx = !((1 << 31) | (1 << 28));
            r.l7_ebx = !(1 << 11);
            r.l7_edx = !((1 << 10) | (1 << 26) | (1 << 29));
            r.l7_2_edx = !(1 << 4);
            r.e8_ebx = !((1 << 14) | (1 << 29) | (1 << 30));
            r.e21_eax = !((1 << 8) | (1 << 29) | (1 << 30));
        });
        assert!(!none.hypervisor && !none.avx && !none.rtm && !none.md_clear && !none.spec_ctrl);
        assert!(!none.bhi_ctrl && !none.auto_ibrs && !none.btc_no && !none.srso_no && !none.srso_user_kernel_no);
        assert!(!none.ibpb_ret);
        // Those MSR reads stay closed unless the CPUID bit is set.
        assert!(needs_arch_caps(&CpuidLeaves { l7_edx: 1 << 29, ..CpuidLeaves::default() }));
        assert!(!needs_arch_caps(&CpuidLeaves { l7_edx: !(1 << 29), ..CpuidLeaves::default() }));
        assert!(needs_mcu_opt_ctrl(arch_cap::GDS_CTRL) && !needs_mcu_opt_ctrl(!arch_cap::GDS_CTRL));
        assert_eq!(Probe::new(&CpuidLeaves::default(), Some(5), 0, 0).arch_caps, 5);
        assert!(Probe::new(&CpuidLeaves::default(), Some(0), 0, 0).has_arch_caps);
        assert!(!Probe::new(&CpuidLeaves::default(), None, 0, 0).has_arch_caps);
    }

    #[test]
    fn the_arch_capabilities_bit_numbers_are_the_documented_ones() {
        // The expected value is the documented bit, written out. Comparing the constant to itself would hide a shift.
        assert_eq!(arch_cap::RDCL_NO, 1 << 0);
        assert_eq!(arch_cap::IBRS_ALL, 1 << 1);
        assert_eq!(arch_cap::RSBA, 1 << 2);
        assert_eq!(arch_cap::MDS_NO, 1 << 5);
        assert_eq!(arch_cap::TSX_CTRL, 1 << 7);
        assert_eq!(arch_cap::TAA_NO, 1 << 8);
        assert_eq!(arch_cap::RRSBA, 1 << 19);
        assert_eq!(arch_cap::BHI_NO, 1 << 20);
        assert_eq!(arch_cap::PBRSB_NO, 1 << 24);
        assert_eq!(arch_cap::GDS_CTRL, 1 << 25);
        assert_eq!(arch_cap::GDS_NO, 1 << 26);
        assert_eq!(arch_cap::RFDS_NO, 1 << 27);
        assert_eq!(arch_cap::RFDS_CLEAR, 1 << 28);
        assert_eq!(MSR_IA32_SPEC_CTRL, 0x48);
        assert_eq!(MSR_IA32_ARCH_CAPABILITIES, 0x10A);
        assert_eq!(MSR_IA32_MCU_OPT_CTRL, 0x123);
        assert_eq!(MSR_AMD64_DE_CFG, 0xC001_1029);
        assert_eq!(SPEC_CTRL_IBRS, 1);
        assert_eq!(SPEC_CTRL_BHI_DIS_S, 1 << 10);
        assert_eq!(EFER_AIBRS, 1 << 21);
        assert_eq!(DE_CFG_ZEN2_FP_BACKUP_FIX, 1 << 9);
    }


    #[test]
    fn intel_before_eibrs_takes_retpoline() {
        for (name, p) in [("nehalem", nehalem()), ("haswell", intel(0x3C)), ("skylake", skylake())] {
            let (r, plan) = decide(&p, &PROBE);
            assert_eq!(r.spectre_v2, Verdict::Mitigated(Method::Retpoline), "{name}: no eIBRS without IBRS_ALL");
            assert_eq!(plan.thunk, ThunkMode::Retpoline, "{name}");
            assert_eq!(plan.spec_ctrl, 0, "{name}: legacy IBRS is not written");
            assert_eq!((r.meltdown, plan.isolate), (Verdict::Mitigated(Method::Isolate), true), "{name}: no RDCL_NO");
            assert_eq!(r.l1tf, Verdict::Mitigated(Method::NoStaleFrame), "{name}");
            assert_eq!(r.srso.label(), "not-affected", "{name}");
            assert_eq!(r.zenbleed.label(), "not-affected", "{name}");
        }
        // MD_CLEAR is what splits them: Nehalem's microcode has none, Skylake's does.
        assert_eq!(decide(&nehalem(), &PROBE).0.mds.label(), "vulnerable");
        let (r, plan) = decide(&skylake(), &PROBE);
        assert_eq!(r.mds, Verdict::Mitigated(Method::Verw));
        assert!(plan.verw_on_exit);
        // Skylake is on the Retbleed list. Haswell (0x3C) is not.
        assert_eq!(r.retbleed.label(), "vulnerable");
        assert_eq!(decide(&intel(0x3C), &PROBE).0.retbleed.label(), "not-affected");
        // Skylake is on the GDS list and GDS_CTRL is clear, so the microcode mitigation is absent.
        assert_eq!(r.gds.label(), "vulnerable");
        // No eIBRS here, so the retpoline is what covers BHI.
        assert_eq!(r.bhi, Verdict::Mitigated(Method::Retpoline));
    }

    #[test]
    fn icelake_and_sapphire_rapids_take_eibrs_and_are_not_meltdown_vulnerable() {
        let (r, plan) = decide(&icelake_server(), &PROBE);
        assert_eq!(r.spectre_v2, Verdict::Mitigated(Method::Eibrs));
        assert_eq!(plan.spec_ctrl & SPEC_CTRL_IBRS, SPEC_CTRL_IBRS);
        assert_eq!(plan.thunk, ThunkMode::Direct);
        assert_eq!(r.meltdown.label(), "not-affected");
        assert_eq!(r.l1tf.label(), "not-affected");
        assert_eq!(r.mds.label(), "not-affected");
        assert_eq!(r.taa.label(), "not-affected", "TAA_NO, whatever RTM says");
        assert!(!plan.verw_on_exit);
        // No BHI_NO and no BHI_CTRL. eIBRS leaves BHI open, so syscall entry clears the BHB.
        assert_eq!(r.bhi, Verdict::Mitigated(Method::BhbClear));
        assert!(plan.bhb_clear);
        assert_eq!(plan.spec_ctrl & SPEC_CTRL_BHI_DIS_S, 0);
        // Before Alder Lake, bare metal uses the short loop. A guest cannot see the host core, so it uses the long one.
        assert_eq!(decide(&Probe { hypervisor: false, ..icelake_server() }, &PROBE).1.bhb_loops, BHB_SHORT);
        assert_eq!(plan.bhb_loops, BHB_LONG);
        assert_eq!(plan.user_mit(), (RSB_FILL_PBRSB as u32) << 24 | 12 << 16 | 7 << 8);
        let plan = Plan { rsb_fill_on_exit: 0, ..plan };
        assert_eq!(Plan { verw_on_exit: true, bhb_loops: BHB_SHORT, ..plan }.user_mit(), 5 << 16 | 5 << 8 | 1);
        // Alder Lake with BHI_CTRL hidden still takes the long loop on bare metal.
        let adl = Probe { hypervisor: false, ident: CpuIdent { model: 0x9A, ..icelake_server().ident }, ..icelake_server() };
        let (r, plan) = decide(&adl, &PROBE);
        assert_eq!((r.bhi, plan.bhb_loops), (Verdict::Mitigated(Method::BhbClear), BHB_LONG));
        // Those older models must not be given the long BHB counts.
        for m in INTEL_BHB_LONG {
            assert!(![0x6A, 0x6C, 0x7E, 0x8C, 0x8D, 0xA7, 0x55, 0x5E].contains(m), "{m:#x}");
        }
        let (r, plan) = decide(&sapphire_rapids(), &PROBE);
        assert_eq!(r.spectre_v2, Verdict::Mitigated(Method::Eibrs));
        assert_eq!(r.bhi, Verdict::Mitigated(Method::BhiDisS));
        assert_eq!(plan.spec_ctrl, SPEC_CTRL_IBRS | SPEC_CTRL_BHI_DIS_S);
        assert!(!plan.bhb_clear, "BHI_DIS_S replaces the loop");
        assert_eq!(plan.user_mit() >> 8 & 0xFFFF, 0, "no loop: the word's BHB bytes are 0");
        assert_eq!(r.gds.label(), "not-affected");
        assert_eq!(r.rfds.label(), "not-affected");
        // eIBRS covers Retbleed even on a model that is on the list.
        let listed = Probe { ident: CpuIdent { model: 0x7E, ..icelake_server().ident }, ..icelake_server() };
        assert_eq!(decide(&listed, &PROBE).0.retbleed, Verdict::Mitigated(Method::Eibrs));
    }

    #[test]
    fn the_epyc_generations_pick_their_own_paths() {
        let (r, plan) = decide(&rome(), &PROBE);
        assert_eq!(r.spectre_v2, Verdict::Mitigated(Method::Retpoline), "Zen 2 has no AutoIBRS");
        assert_eq!(r.meltdown.label(), "not-affected");
        assert_eq!(r.retbleed.label(), "vulnerable", "Zen 2 without BTC_NO");
        assert_eq!(r.srso.label(), "vulnerable");
        assert_eq!(r.zenbleed, Verdict::Mitigated(Method::DeCfg));
        assert!(plan.de_cfg_zenbleed);
        assert_eq!(r.bhi.label(), "not-affected");
        assert_eq!(r.mds.label(), "not-affected");

        let (r, plan) = decide(&milan(), &PROBE);
        assert_eq!(r.spectre_v2, Verdict::Mitigated(Method::Retpoline));
        assert_eq!(r.retbleed.label(), "not-affected");
        assert_eq!(r.zenbleed.label(), "not-affected");
        assert_eq!(r.srso.label(), "vulnerable", "Zen 3 has no user/kernel exemption");
        assert!(!plan.de_cfg_zenbleed && plan.thunk == ThunkMode::Retpoline);

        let (r, plan) = decide(&genoa(), &PROBE);
        assert_eq!(r.spectre_v2, Verdict::Mitigated(Method::AutoIbrs));
        assert!(plan.efer_aibrs && plan.thunk == ThunkMode::Direct && plan.spec_ctrl == 0);
        assert_eq!(r.srso.label(), "not-affected");
    }

    #[test]
    fn the_amd_bits_beat_the_family_table() {
        // BTC_NO clears Retbleed on a Zen 2 part. SRSO_NO clears SRSO.
        let p = Probe { btc_no: true, srso_no: true, ..rome() };
        let r = decide(&p, &PROBE).0;
        assert_eq!(r.retbleed.label(), "not-affected");
        assert_eq!(r.srso.label(), "not-affected");
        // Hygon family 18h follows Zen 2 for Retbleed and SRSO.
        let hygon = Probe { spec_ctrl: true, ..cpu(Vendor::Hygon, 0x18, 0x00) };
        let r = decide(&hygon, &PROBE).0;
        assert_eq!((r.retbleed.label(), r.srso.label(), r.meltdown.label()), ("vulnerable", "vulnerable", "not-affected"));
        assert_eq!(decide(&Probe { btc_no: true, ..hygon }, &PROBE).0.retbleed.label(), "not-affected");
        // AutoIBRS is an AMD bit. On Intel it is ignored.
        let p = Probe { auto_ibrs: true, ..nehalem() };
        assert_eq!(decide(&p, &PROBE).0.spectre_v2, Verdict::Mitigated(Method::Retpoline));
        // IBRS_ALL without SPEC_CTRL is not eIBRS. There is no MSR to write.
        let p = Probe { spec_ctrl: false, ..icelake_server() };
        assert_eq!(decide(&p, &PROBE).0.spectre_v2, Verdict::Mitigated(Method::Retpoline));
    }

    #[test]
    fn zenbleed_follows_the_microcode_revision_and_avx() {
        let mut p = epyc(0x17, 0x30);
        p.ucode_rev = 0x0830_1000;
        assert_eq!(decide(&p, &PROBE).0.zenbleed, Verdict::Mitigated(Method::DeCfg));
        p.ucode_rev = 0x0830_107A;
        assert_eq!(decide(&p, &PROBE).0.zenbleed.label(), "not-affected");
        assert!(!decide(&p, &PROBE).1.de_cfg_zenbleed);
        // Rome model 0x31 is not in the fixed-microcode table, so DE_CFG is set at any revision.
        let p = Probe { ucode_rev: u32::MAX, ..rome() };
        assert_eq!(decide(&p, &PROBE).0.zenbleed, Verdict::Mitigated(Method::DeCfg));
        // Outside those model ranges, or without AVX, Zenbleed does not apply.
        assert_eq!(decide(&epyc(0x17, 0x01), &PROBE).0.zenbleed.label(), "not-affected");
        assert_eq!(decide(&Probe { avx: false, ..rome() }, &PROBE).0.zenbleed.label(), "not-affected");
        assert_eq!(decide(&epyc(0x19, 0x30), &PROBE).0.zenbleed.label(), "not-affected");
        // Only a Zen 2 AMD part needs the microcode revision.
        assert!(needs_ucode_rev(&rome().ident));
        assert!(!needs_ucode_rev(&milan().ident) && !needs_ucode_rev(&skylake().ident));
    }

    #[test]
    fn verw_needs_microcode_that_clears_the_buffers() {
        // Model 0x97 is on the RFDS list. RFDS_CLEAR mitigates it; without that bit it stays vulnerable.
        let adl = Probe { has_arch_caps: true, arch_caps: arch_cap::RDCL_NO | arch_cap::IBRS_ALL | arch_cap::MDS_NO
            | arch_cap::TAA_NO | arch_cap::GDS_NO, spec_ctrl: true, md_clear: true, ..intel(0x97) };
        assert_eq!(decide(&adl, &PROBE).0.rfds.label(), "vulnerable");
        let with = Probe { arch_caps: adl.arch_caps | arch_cap::RFDS_CLEAR, ..adl };
        let (r, plan) = decide(&with, &PROBE);
        assert_eq!(r.rfds, Verdict::Mitigated(Method::Verw));
        assert!(plan.verw_on_exit);
        assert_eq!(decide(&Probe { arch_caps: adl.arch_caps | arch_cap::RFDS_NO, ..adl }, &PROBE).0.rfds.label(),
                   "not-affected");
        // TAA needs TSX. Skylake without RTM is not affected.
        let tsx = Probe { rtm: true, ..skylake() };
        assert_eq!(decide(&tsx, &PROBE).0.taa, Verdict::Mitigated(Method::Verw));
        assert_eq!(decide(&skylake(), &PROBE).0.taa.label(), "not-affected");
        assert_eq!(decide(&Probe { md_clear: false, ..tsx }, &PROBE).0.taa.label(), "vulnerable");
    }

    #[test]
    fn gds_needs_the_control_and_respects_a_firmware_lock() {
        let base = Probe { has_arch_caps: true, arch_caps: arch_cap::GDS_CTRL, ..skylake() };
        assert_eq!(decide(&base, &PROBE).0.gds, Verdict::Mitigated(Method::Microcode));
        assert!(!decide(&base, &PROBE).1.gds_enable, "already enabled: nothing to write");
        let off = Probe { mcu_opt_ctrl: MCU_OPT_GDS_MITG_DIS, ..base };
        let (r, plan) = decide(&off, &PROBE);
        assert_eq!(r.gds, Verdict::Mitigated(Method::Microcode));
        assert!(plan.gds_enable, "disabled but unlocked: turn it on");
        let locked = Probe { mcu_opt_ctrl: MCU_OPT_GDS_MITG_DIS | MCU_OPT_GDS_MITG_LOCK, ..base };
        assert_eq!(decide(&locked, &PROBE).0.gds.label(), "vulnerable");
        assert_eq!(decide(&Probe { arch_caps: arch_cap::GDS_CTRL | arch_cap::GDS_NO, ..base }, &PROBE).0.gds.label(),
                   "not-affected");
    }

    #[test]
    fn the_policies_are_n_probe_require() {
        // Choice `n` skips the bug and writes nothing.
        let (r, plan) = decide(&skylake(), &Policies::all(ExtPolicy::Never));
        assert!(r.rows().iter().all(|(_, v)| *v == Verdict::Off));
        assert_eq!(plan, Plan::NONE);
        let p = Policies { spectre_v2: ExtPolicy::Never, ..PROBE };
        let (r, _) = decide(&skylake(), &p);
        assert_eq!(r.spectre_v2, Verdict::Off);
        assert_eq!(r.bhi.label(), "vulnerable", "BHI depends on the Spectre v2 choice");
        // `require` refuses a CPU left open, and names the symbol.
        let req = Policies { meltdown: ExtPolicy::Require, ..PROBE };
        let (r, _) = decide(&skylake(), &req);
        let f = r.refusal(&req).expect("Skylake is Meltdown-vulnerable");
        assert_eq!((f.name, f.symbol), ("meltdown", "X86_MIT_MELTDOWN"));
        // Ice Lake has RDCL_NO, so the same `require` finds nothing to refuse.
        assert_eq!(decide(&icelake_server(), &req).0.refusal(&req), None);
        // `probe` never refuses, even when a bug stays open.
        assert_eq!(decide(&skylake(), &PROBE).0.refusal(&PROBE), None);
        // `require` on Spectre v2 allows only the hardware modes. That build has no thunk.
        let req = Policies { spectre_v2: ExtPolicy::Require, ..PROBE };
        let (r, _) = decide(&skylake(), &req);
        assert_eq!(r.spectre_v2.label(), "vulnerable");
        assert_eq!(r.refusal(&req).map(|f| f.symbol), Some("X86_MIT_SPECTRE_V2"));
        assert_eq!(decide(&icelake_server(), &req).0.spectre_v2, Verdict::Mitigated(Method::Eibrs));
        assert_eq!(decide(&genoa(), &req).0.spectre_v2, Verdict::Mitigated(Method::AutoIbrs));
        // MDS and TAA share one choice, so the first hole is the one named.
        let req = Policies { mds_taa: ExtPolicy::Require, ..PROBE };
        assert_eq!(decide(&nehalem(), &req).0.refusal(&req).map(|f| f.name), Some("mds"));
    }

    #[test]
    fn l1tf_require_refuses_free_frame0() {
        let req = Policies { l1tf: ExtPolicy::Require, ..PROBE };
        let (r, _) = decide(&skylake(), &req);
        assert_eq!(r.l1tf, Verdict::Mitigated(Method::NoStaleFrame));
        assert_eq!(r.with_frame0(false).refusal(&req), None, "frame 0 reserved");
        let f = r.with_frame0(true).refusal(&req).expect("an allocatable frame 0 breaks PTE inversion");
        assert_eq!((f.name, f.symbol), ("l1tf", "X86_MIT_L1TF"));
        assert_eq!(r.with_frame0(true).refusal(&PROBE), None, "probe reports, never refuses");
        assert_eq!(decide(&genoa(), &req).0.with_frame0(true).refusal(&req), None, "not an Intel core");
    }

    #[test]
    fn rsb_fill_per_cpu() {
        let fill = |p: Probe| decide(&p, &PROBE).1.rsb_fill_on_exit;
        assert_eq!(fill(skylake()), RSB_FILL_ALL, "retpoline: every entry");
        assert_eq!(fill(rome()), RSB_FILL_ALL, "AMD without AutoIBRS: every entry");
        assert_eq!(fill(genoa()), 0, "AutoIBRS clears the return stack on VM exit");
        assert_eq!(fill(icelake_server()), RSB_FILL_PBRSB, "eIBRS without PBRSB_NO");
        let no_pbrsb = Probe { arch_caps: icelake_server().arch_caps | arch_cap::PBRSB_NO, ..icelake_server() };
        assert_eq!(fill(no_pbrsb), 0);
        for m in INTEL_NO_PBRSB {
            let atom = Probe { ident: CpuIdent { model: *m, ..icelake_server().ident }, ..icelake_server() };
            assert_eq!(fill(atom), 0, "{m:#x}");
        }
        assert_eq!(fill(intel(0x1C)), 0, "in-order core");
        assert_eq!(decide(&skylake(), &Policies { spectre_v2: ExtPolicy::Never, ..PROBE }).1.rsb_fill_on_exit, 0);
        let plan = decide(&skylake(), &PROBE).1;
        assert_eq!(plan.user_mit() >> 24, RSB_FILL_ALL as u32);
        assert_eq!(Plan { rsb_fill_on_exit: 0, ..plan }.user_mit() >> 24, 0);
    }

    #[test]
    fn ibpb_keeps_returns_without_flag() {
        assert!(rome().ibpb_leaves_returns(), "Zen 2 without IBPB_RET");
        assert!(milan().ibpb_leaves_returns(), "Zen 3 without IBPB_RET");
        assert!(!Probe { ibpb_ret: true, ..rome() }.ibpb_leaves_returns());
        assert!(cpu(Vendor::Hygon, 0x18, 0).ibpb_leaves_returns());
        assert!(cpu(Vendor::Unknown, 6, 1).ibpb_leaves_returns());
        assert!(!skylake().ibpb_leaves_returns() && !icelake_server().ibpb_leaves_returns());
    }

    /// Which cores ring 3 is isolated on, under each pair of choices.
    ///
    /// **Mutation.** Isolate under `require` too: a Separation build boots on the core it must refuse, red.
    #[test]
    fn meltdown_is_isolated_or_refused() {
        let with = |meltdown, isolate| Policies { meltdown, isolate, ..PROBE };
        let (never, probe, require) = (ExtPolicy::Never, ExtPolicy::Probe, ExtPolicy::Require);
        for affected in [nehalem(), intel(0x3C), skylake(), intel(0x5C), cpu(Vendor::Unknown, 6, 1)] {
            let of = |pol: Policies| { let (r, p) = decide(&affected, &pol); (r.meltdown.open().is_some(), p.isolate, r.refusal(&pol).is_some()) };
            assert_eq!(of(with(probe, probe)), (false, true, false), "{:?}", affected.ident);
            assert_eq!(of(with(probe, never)), (true, false, false), "said to be open: {:?}", affected.ident);
            assert_eq!(of(with(require, probe)), (true, false, true), "refused although it could be isolated: {:?}", affected.ident);
            assert_eq!(of(with(never, probe)), (false, false, false), "not looked at");
        }
        for spared in [icelake_server(), sapphire_rapids(), rome(), genoa(), intel(0x1C)] {
            let isolated = |isolate| decide(&spared, &with(probe, isolate)).1.isolate;
            assert_eq!((isolated(probe), isolated(require)), (false, true), "{:?}", spared.ident);
        }
        let mine = decide(&skylake(), &PROBE).1;
        assert!(Plan::beyond(mine.word(), Plan { isolate: false, ..mine }.word()), "a core that needs it under a boot CPU that does not");
        let joins = |cpu: &Probe, boot: &Probe| {
            let (r, plan) = decide(cpu, &PROBE);
            !r.exposure(&PROBE, &plan, decide(boot, &PROBE).1.word()).1
        };
        assert!(!joins(&skylake(), &icelake_server()), "it would run programs beside a mapped kernel");
        assert!(joins(&skylake(), &skylake()) && joins(&icelake_server(), &skylake()));
    }

    #[test]
    fn an_unknown_vendor_is_not_declared_safe() {
        let (r, _) = decide(&cpu(Vendor::Unknown, 6, 1), &PROBE);
        assert!(r.mds.label() == "unknown" && r.mds.open().is_some(), "{:?}", r.mds);
        assert_eq!(r.meltdown, Verdict::Mitigated(Method::Isolate), "a root of its own closes it on any core");
        let all = Policies::all(ExtPolicy::Require);
        assert!(decide(&cpu(Vendor::Unknown, 6, 1), &all).0.refusal(&all).is_some(), "an unknown core passes for a safe one");
        let none = Policies { zenbleed: ExtPolicy::Require, ..PROBE };
        // Zenbleed is an AMD erratum. Any other vendor is out of range.
        assert_eq!(decide(&cpu(Vendor::Unknown, 0x17, 0x31), &none).0.zenbleed.label(), "not-affected");
    }

    /// A CPU that wants no more than is applied is as the boot CPU; one that needs what is not applied is open, and stays out where a
    /// choice is `require`d. Mutation: compare the verdicts alone, and a core that asks for `verw` runs without it, called mitigated.
    #[test]
    fn unlike_core_is_exposed() {
        let on = |p: &Probe, applied: &Probe, pol| {
            let (r, mine) = decide(p, pol);
            r.exposure(pol, &mine, decide(applied, pol).1.word())
        };
        let all = [nehalem(), skylake(), icelake_server(), sapphire_rapids(), rome(), milan(), genoa()];
        for p in &all {
            assert_eq!(on(p, p, &PROBE).0 & BEYOND_PLAN, 0, "{:?}", p.ident);
        }
        assert_ne!(on(&rome(), &genoa(), &PROBE).0 & BEYOND_PLAN, 0, "a retpoline core under a boot CPU with AutoIBRS");
        let (none, eibrs) = (intel(0x1C), icelake_server());
        assert_eq!(decide(&none, &PROBE).1, Plan::NONE);
        assert_eq!(on(&none, &eibrs, &PROBE).0 & BEYOND_PLAN, 0, "a core that needs nothing under a boot CPU with no thunk");
        let v2 = Policies { spectre_v2: ExtPolicy::Require, ..Policies::all(ExtPolicy::Never) };
        assert!(on(&genoa(), &rome(), &v2).1, "AutoIBRS is wanted and not applied");
        let word = |f: fn(&mut Plan)| { let mut p = Plan::NONE; f(&mut p); p.word() };
        for f in [(|p| p.verw_on_exit = true) as fn(&mut Plan), |p| p.spec_ctrl = 1 << 10, |p| p.efer_aibrs = true, |p| p.gds_enable = true,
                  |p| p.de_cfg_zenbleed = true, |p| p.isolate = true, |p| p.rsb_fill_on_exit = 32, |p| (p.bhb_clear, p.bhb_loops) = (true, (5, 5))] {
            assert!(Plan::beyond(word(f), Plan::NONE.word()) && !Plan::beyond(Plan::NONE.word(), word(f)) && !Plan::beyond(word(f), word(f)));
        }
    }

    #[test]
    fn an_in_order_atom_has_nothing_to_mitigate() {
        let (r, plan) = decide(&intel(0x1C), &PROBE);
        for (name, v) in r.rows() {
            assert!(matches!(v, Verdict::NotAffected(_)), "{name}: {v:?}");
        }
        assert_eq!(plan, Plan::NONE);
    }

    #[test]
    fn the_thunk_patch_is_a_bare_indirect_jump_and_int3s() {
        // The assembled retpoline needs no write. Hardware mode is `jmp *%r11` (`41 FF E3`) and then `int3` to the end of the thunk.
        assert_eq!(thunk_patch(ThunkMode::Retpoline), None);
        let b = thunk_patch(ThunkMode::Direct).unwrap();
        assert_eq!(&b[..3], &[0x41, 0xFF, 0xE3]);
        assert!(b[3..].iter().all(|&x| x == 0xCC), "nothing after the jump may execute");
        assert_eq!(b.len(), THUNK_BYTES);
        // Direct is chosen only where the hardware already covers the branches.
        for (p, direct) in [(skylake(), false), (icelake_server(), true), (rome(), false), (genoa(), true)] {
            let (_, plan) = decide(&p, &PROBE);
            assert_eq!(thunk_patch(plan.thunk).is_some(), direct);
        }
    }

    #[test]
    fn the_boot_line_names_are_stable() {
        let (r, _) = decide(&skylake(), &PROBE);
        let names: Vec<&str> = r.rows().iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["meltdown", "l1tf", "mds", "taa", "rfds", "gds", "spectre_v2", "bhi", "retbleed",
                           "srso", "zenbleed"]);
        for m in [Method::Eibrs, Method::AutoIbrs, Method::Retpoline, Method::BhiDisS, Method::BhbClear, Method::Verw,
                  Method::Microcode, Method::DeCfg, Method::NoStaleFrame] {
            assert!(!m.label().is_empty() && !m.label().contains(' '));
        }
    }
}
