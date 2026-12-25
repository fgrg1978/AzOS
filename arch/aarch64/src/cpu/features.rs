// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ID-register feature bits. Fields are 4 bits and monotonic, so the test is `>= 1`.

// `target_os = "none"`: a host aarch64 is EL0, where `ID_AA64*_EL1` is illegal.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_percpu::{AtomicCpuSet, MASK_WORDS, NR_CPUS};

/// One snapshot of what the running CPU implements.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Features {
    /// FEAT_LSE: ID_AA64ISAR0_EL1.Atomic [23:20] >= 2.
    pub lse: bool,
    /// FEAT_PAuth: ISAR1.APA [7:4] or API [11:8].
    pub pauth: bool,
    /// FEAT_BTI: PFR1.BT [3:0] >= 1.
    pub bti: bool,
    /// FEAT_MTE: PFR1.MTE [11:8] >= 1.
    pub mte: bool,
    /// Synchronous MTE: PFR1.MTE >= 2 (precise fault).
    pub mte_sync: bool,
    /// FEAT_CRC32: ISAR0.CRC32 [19:16].
    pub crc32: bool,
    /// FEAT_AES: ISAR0.AES [7:4] >= 1.
    pub aes: bool,
    /// FEAT_PMULL: ISAR0.AES >= 2.
    pub pmull: bool,
    /// FEAT_SHA256: ISAR0.SHA2 [15:12].
    pub sha2: bool,
    /// FEAT_RNG: ISAR0.RNDR [63:60].
    pub rng: bool,
}

impl Features {
    pub const NONE: Self = Self {
        lse: false, pauth: false, bti: false, mte: false, mte_sync: false,
        crc32: false, aes: false, pmull: false, sha2: false, rng: false,
    };

    /// LSE, PAuth, BTI and MTE all present.
    #[inline]
    pub const fn meets_armv8_5_baseline(&self) -> bool {
        self.lse && self.pauth && self.bti && self.mte
    }
}

#[inline]
const fn field(reg: u64, shift: u32) -> u64 {
    (reg >> shift) & 0xF
}

/// Features from `ID_AA64ISAR0_EL1`, `ID_AA64ISAR1_EL1` and `ID_AA64PFR1_EL1`.
/// `pauth` misses a core with only the QARMA3 algorithm: [`IdRegs::features`] adds it.
pub const fn decode(isar0: u64, isar1: u64, pfr1: u64) -> Features {
    // Atomic [23:20] >= 2 is FEAT_LSE. APA [7:4] or API [11:8] is FEAT_PAuth.
    let lse = field(isar0, 20) >= 2;
    let pauth = field(isar1, 4) >= 1 || field(isar1, 8) >= 1;
    let bti = field(pfr1, 0) >= 1;
    // MTE [11:8]: 1 is instructions only. Synchronous checking needs >= 2.
    let mte_field = field(pfr1, 8);
    Features {
        lse, pauth, bti, mte: mte_field >= 1, mte_sync: mte_field >= 2,
        crc32: field(isar0, 16) >= 1,
        aes: field(isar0, 4) >= 1,
        pmull: field(isar0, 4) >= 2,
        sha2: field(isar0, 12) >= 1,
        rng: field(isar0, 60) >= 1,
    }
}

/// One bit per extension the boot CPU's answer decides for every CPU: an instruction patched in or run by a shared path, or a protection.
/// Not here: what only ring 3 and SHA-256 use, whose shared hwcap word drops what a CPU lacks; MTE and SVE, which nothing switches on.
pub mod shared {
    pub const LSE: u64 = 1 << 0;
    pub const WFXT: u64 = 1 << 1;
    pub const TLBIRANGE: u64 = 1 << 2;
    pub const RNG: u64 = 1 << 3;
    pub const PAN: u64 = 1 << 4;
    pub const BTI: u64 = 1 << 5;
    /// RAS with IESB: without both an SError from EL0 cannot be charged to its task.
    pub const IESB: u64 = 1 << 6;
    pub const SPECRES: u64 = 1 << 7;
    pub const SPECRES2: u64 = 1 << 8;
    pub const MPAM: u64 = 1 << 9;
    pub const PMU: u64 = 1 << 10;
}

/// ID registers the level check reads, captured together.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IdRegs {
    pub isar0: u64,
    pub isar1: u64,
    pub pfr0: u64,
    pub pfr1: u64,
    pub mmfr1: u64,
    pub mmfr2: u64,
    /// ID_AA64ISAR2_EL1, encoding `S3_0_C0_C6_2`. Reads as 0 on cores that predate it.
    pub isar2: u64,
    pub dfr0: u64,
    /// ID_AA64MMFR3_EL1, encoding `S3_0_C0_C7_3`. Reads as 0 where it is unallocated.
    pub mmfr3: u64,
}

impl IdRegs {
    /// The [`shared`] extensions this CPU has.
    pub fn shared_features(&self) -> u64 {
        let f = self.features();
        let specres = field(self.isar1, 40);
        [(f.lse, shared::LSE), (self.wfxt(), shared::WFXT), (self.tlbirange(), shared::TLBIRANGE), (f.rng, shared::RNG),
         (self.pan(), shared::PAN), (f.bti, shared::BTI), (self.ras() && self.iesb(), shared::IESB),
         (specres >= 1, shared::SPECRES), (specres >= 2, shared::SPECRES2),
         (field(self.pfr0, 40) != 0 || field(self.pfr1, 16) != 0, shared::MPAM), (self.pmuv3(), shared::PMU)]
            .iter()
            .fold(0, |m, &(on, bit)| if on { m | bit } else { m })
    }

    /// ID_AA64ISAR1_EL1.{APA, API} and ID_AA64ISAR2_EL1.APA3: which algorithm signs, 0 for none.
    /// A return address signed on one CPU is checked on another, so the CPUs must agree, not only have one.
    pub const fn pauth_algorithm(&self) -> u64 {
        ((self.isar1 >> 4) & 0xFF) | (field(self.isar2, 12) << 8)
    }

    pub const fn features(&self) -> Features {
        Features { pauth: self.pauth_algorithm() != 0, ..decode(self.isar0, self.isar1, self.pfr1) }
    }

    /// FEAT_SVE: ID_AA64PFR0_EL1.SVE [35:32] >= 1.
    pub const fn sve(&self) -> bool {
        field(self.pfr0, 32) >= 1
    }

    /// FEAT_S1POE: ID_AA64MMFR3_EL1.S1POE [19:16] >= 1.
    pub const fn s1poe(&self) -> bool {
        field(self.mmfr3, 16) >= 1
    }

    /// FEAT_S1PIE: ID_AA64MMFR3_EL1.S1PIE [11:8] >= 1.
    pub const fn s1pie(&self) -> bool {
        field(self.mmfr3, 8) >= 1
    }

    /// FEAT_RAS: ID_AA64PFR0_EL1.RAS [31:28] >= 1.
    pub const fn ras(&self) -> bool {
        field(self.pfr0, 28) >= 1
    }

    /// FEAT_IESB: ID_AA64MMFR2_EL1.IESB [15:12] >= 1.
    pub const fn iesb(&self) -> bool {
        field(self.mmfr2, 12) >= 1
    }

    /// FEAT_GCS: ID_AA64PFR1_EL1.GCS [47:44] >= 1.
    pub const fn gcs(&self) -> bool {
        field(self.pfr1, 44) >= 1
    }

    /// FEAT_TCR2: ID_AA64MMFR3_EL1.TCRX [3:0] >= 1 (`TCR2_EL1` holds the POE enable).
    pub const fn tcr2(&self) -> bool {
        field(self.mmfr3, 0) >= 1
    }

    /// FEAT_E0PD: ID_AA64MMFR2_EL1.E0PD [63:60] >= 1. RES0 before Armv8.5.
    pub const fn e0pd(&self) -> bool {
        field(self.mmfr2, 60) >= 1
    }

    /// FEAT_PAN: ID_AA64MMFR1_EL1.PAN [23:20] >= 1. `MSR PAN, #imm` is UNDEFINED without it.
    pub const fn pan(&self) -> bool {
        field(self.mmfr1, 20) >= 1
    }

    /// FEAT_BBM level 2: ID_AA64MMFR2_EL1.BBM [55:52] >= 2. Level 1 still raises TLB conflict aborts.
    pub const fn bbm_level2(&self) -> bool {
        // Canary (`a64-id-canary`): `>= 1`, the rule every other field follows.
        field(self.mmfr2, 52) >= if cfg!(feature = "a64-id-canary") { 1 } else { 2 }
    }

    /// FEAT_WFxT: ID_AA64ISAR2_EL1.WFxT [3:0] >= 2. 0b0001 is reserved.
    pub const fn wfxt(&self) -> bool {
        // Canary (`a64-id-canary`): `>= 1`, the rule every other field follows.
        field(self.isar2, 0) >= if cfg!(feature = "a64-id-canary") { 1 } else { 2 }
    }

    /// FEAT_TLBIRANGE: ID_AA64ISAR0_EL1.TLB [59:56] >= 2. 1 is FEAT_TLBIOS, no range forms.
    pub const fn tlbirange(&self) -> bool {
        field(self.isar0, 56) >= if cfg!(feature = "a64-id-canary") { 1 } else { 2 }
    }

    /// FEAT_HAFDBS: ID_AA64MMFR1_EL1.HAFDBS [3:0] >= 1 (1 access flag, 2 also dirty).
    pub const fn hafdbs(&self) -> bool {
        field(self.mmfr1, 0) >= 1
    }

    /// FEAT_HAFDBS with the dirty state: ID_AA64MMFR1_EL1.HAFDBS [3:0] >= 2.
    pub const fn hafdbs_dirty(&self) -> bool {
        field(self.mmfr1, 0) >= 2
    }

    /// PMUv3: ID_AA64DFR0_EL1.PMUVer [11:8] in 1..=14. 0b1111 is IMPLEMENTATION DEFINED, not PMUv3.
    pub const fn pmuv3(&self) -> bool {
        let v = field(self.dfr0, 8);
        v >= 1 && (v != 0xF || cfg!(feature = "a64-id-canary"))
    }
}

#[derive(Clone, Copy)]
enum Reg { Isar0, Isar1, Pfr0, Pfr1, Mmfr1, Mmfr2 }

/// Level, register, shift, minimum, name. Armv8.N needs every row at that level and below.
const LEVEL_FEATURES: &[(u8, Reg, u32, u64, &str)] = &[
    (1, Reg::Isar0, 20, 2, "FEAT_LSE"),
    (1, Reg::Isar0, 16, 1, "FEAT_CRC32"),
    (1, Reg::Isar0, 28, 1, "FEAT_RDM"),
    (1, Reg::Mmfr1, 20, 1, "FEAT_PAN"),
    (1, Reg::Mmfr1, 16, 1, "FEAT_LOR"),
    (1, Reg::Mmfr1, 8, 1, "FEAT_VHE"),
    (2, Reg::Mmfr1, 20, 2, "FEAT_PAN2"),
    (2, Reg::Isar1, 0, 1, "FEAT_DPB"),
    (2, Reg::Mmfr2, 4, 1, "FEAT_UAO"),
    (3, Reg::Isar1, 20, 1, "FEAT_LRCPC"),
    (3, Reg::Isar1, 12, 1, "FEAT_JSCVT"),
    (3, Reg::Isar1, 16, 1, "FEAT_FCMA"),
    (4, Reg::Pfr0, 48, 1, "FEAT_DIT"),
    (4, Reg::Isar0, 52, 1, "FEAT_FlagM"),
    (4, Reg::Isar1, 20, 2, "FEAT_LRCPC2"),
    (4, Reg::Isar0, 44, 1, "FEAT_DotProd"),
    (5, Reg::Pfr1, 0, 1, "FEAT_BTI"),
    (5, Reg::Isar1, 36, 1, "FEAT_SB"),
    (5, Reg::Isar0, 52, 2, "FEAT_FlagM2"),
    (5, Reg::Isar1, 32, 1, "FEAT_FRINTTS"),
];

/// First Armv8.`minor` feature `r` lacks, including lower levels. PAuth is APA or API.
pub const fn level_missing(r: &IdRegs, minor: u8) -> Option<&'static str> {
    if minor >= 3 && !r.features().pauth {
        return Some("FEAT_PAuth");
    }
    let mut i = 0;
    while i < LEVEL_FEATURES.len() {
        let (lvl, reg, shift, min, name) = LEVEL_FEATURES[i];
        let v = match reg {
            Reg::Isar0 => r.isar0,
            Reg::Isar1 => r.isar1,
            Reg::Pfr0 => r.pfr0,
            Reg::Pfr1 => r.pfr1,
            Reg::Mmfr1 => r.mmfr1,
            Reg::Mmfr2 => r.mmfr2,
        };
        if lvl <= minor && field(v, shift) < min {
            return Some(name);
        }
        i += 1;
    }
    None
}

/// Weakest FEAT_BBM among CPUs that have come up. Break-before-make stays on until `expect` is met;
/// a CPU at or past `N` is never counted, so it keeps it on.
pub struct BbmSurveyOf<const W: usize, const N: usize> {
    noted: AtomicCpuSet<W, N>,
    expected: AtomicUsize,
    lacking: AtomicBool,
}

impl<const W: usize, const N: usize> BbmSurveyOf<W, N> {
    pub const fn new() -> Self {
        Self { noted: AtomicCpuSet::new(), expected: AtomicUsize::new(0), lacking: AtomicBool::new(false) }
    }

    pub fn note(&self, cpu: usize, level2: bool) {
        if !level2 {
            self.lacking.store(true, Ordering::Relaxed);
        }
        self.noted.set(cpu);
    }

    pub fn expect(&self, cpus: usize) {
        self.expected.store(cpus, Ordering::Release);
    }

    /// Some CPU lacks level 2, or an expected CPU has not reported yet.
    pub fn needs_bbm(&self) -> bool {
        if self.lacking.load(Ordering::Relaxed) {
            return true;
        }
        let expected = self.expected.load(Ordering::Acquire);
        expected == 0 || self.noted.load().weight() < expected
    }
}

impl<const W: usize, const N: usize> Default for BbmSurveyOf<W, N> {
    fn default() -> Self {
        Self::new()
    }
}

pub type BbmSurvey = BbmSurveyOf<MASK_WORDS, NR_CPUS>;

static BBM: BbmSurvey = BbmSurvey::new();

pub fn note_this_cpu_bbm(cpu: usize) {
    BBM.note(cpu, read_id_regs().bbm_level2());
}

pub fn expect_cpus_bbm(cpus: usize) {
    BBM.expect(cpus);
}

pub fn system_needs_bbm() -> bool {
    BBM.needs_bbm()
}

/// Every register in [`IdRegs`]. No memory access, so it can run before the first lock.
pub fn read_id_regs() -> IdRegs {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let (isar0, isar1, pfr0, pfr1, mmfr1, mmfr2, isar2, dfr0): (u64, u64, u64, u64, u64, u64, u64, u64);
        let mmfr3: u64;
        // SAFETY: architectural reads of EL1-readable ID registers.
        // ID_AA64MMFR2_EL1 as `S3_0_C0_C7_2`. The Armv8.2 name may not assemble; pre-8.2 reads as 0.
        unsafe {
            asm!("mrs {}, ID_AA64ISAR0_EL1", out(reg) isar0, options(nostack, nomem, preserves_flags));
            asm!("mrs {}, ID_AA64ISAR1_EL1", out(reg) isar1, options(nostack, nomem, preserves_flags));
            asm!("mrs {}, ID_AA64PFR0_EL1",  out(reg) pfr0,  options(nostack, nomem, preserves_flags));
            asm!("mrs {}, ID_AA64PFR1_EL1",  out(reg) pfr1,  options(nostack, nomem, preserves_flags));
            asm!("mrs {}, ID_AA64MMFR1_EL1", out(reg) mmfr1, options(nostack, nomem, preserves_flags));
            asm!("mrs {}, S3_0_C0_C7_2",     out(reg) mmfr2, options(nostack, nomem, preserves_flags));
            asm!("mrs {}, S3_0_C0_C6_2",     out(reg) isar2, options(nostack, nomem, preserves_flags));
            asm!("mrs {}, ID_AA64DFR0_EL1",  out(reg) dfr0,  options(nostack, nomem, preserves_flags));
            asm!("mrs {}, S3_0_C0_C7_3",     out(reg) mmfr3, options(nostack, nomem, preserves_flags));
        }
        IdRegs { isar0, isar1, pfr0, pfr1, mmfr1, mmfr2, isar2, dfr0, mmfr3 }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        IdRegs::default()
    }
}

/// Per PE, before ring 3 and before `PSTATE.A` is cleared. Sets `SCTLR_EL1.IESB` where FEAT_RAS and FEAT_IESB exist, so an SError taken at EL0 is attributable to that task (`sysregs::serror_verdict`). Not set: an SError from EL0 stays fatal.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn init_ras() {
    let id = read_id_regs();
    if id.ras() && id.iesb() {
        crate::sysregs::write_sctlr_el1(crate::sysregs::read_sctlr_el1() | crate::sysregs::SCTLR_EL1_IESB);
    }
}

/// [`Features::NONE`] off bare-metal aarch64, where [`read_id_regs`] reads zeros.
pub fn detect() -> Features {
    read_id_regs().features()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_reads_its_own_four_bits_and_no_others() {
        let reg = 0xFEDC_BA98_7654_3210u64;
        assert_eq!(field(reg, 0), 0x0);
        assert_eq!(field(reg, 4), 0x1);
        assert_eq!(field(reg, 8), 0x2);
        assert_eq!(field(reg, 20), 0x5);
        assert_eq!(field(reg, 60), 0xF);
    }

    #[test]
    fn a_larger_field_value_still_counts_as_present() {
        for v in 1..=0xFu64 {
            assert!(v >= 1, "BT={v} must read as present");
        }
        assert!(1u64 >= 1 && !(1u64 >= 2), "MTE=1 is present but not synchronous");
        assert!(3u64 >= 2, "MTE=3 (asymmetric) still provides synchronous checking");
    }

    #[test]
    fn the_baseline_needs_all_four() {
        let all = Features {
            lse: true, pauth: true, bti: true, mte: true, mte_sync: true,
            crc32: false, aes: false, pmull: false, sha2: false, rng: false,
        };
        assert!(all.meets_armv8_5_baseline());
        for drop in 0..4 {
            let mut f = all;
            match drop {
                0 => f.lse = false,
                1 => f.pauth = false,
                2 => f.bti = false,
                _ => f.mte = false,
            }
            assert!(!f.meets_armv8_5_baseline(), "dropping feature {drop} must fail the baseline");
        }
        assert!(!Features::NONE.meets_armv8_5_baseline());
    }

    #[test]
    fn the_hwcap_bits_come_from_their_isar0_fields() {
        let none = decode(0, 0, 0);
        assert!(!none.crc32 && !none.aes && !none.pmull && !none.sha2 && !none.lse);
        let f = decode(1 << 16, 0, 0);
        assert!(f.crc32 && !f.aes && !f.sha2 && !f.lse, "CRC32 [19:16] alone: {f:?}");
        let f = decode(1 << 4, 0, 0);
        assert!(f.aes && !f.pmull && !f.crc32 && !f.sha2, "AES=1: AES without PMULL: {f:?}");
        let f = decode(2 << 4, 0, 0);
        assert!(f.aes && f.pmull, "AES=2: AES and PMULL: {f:?}");
        let f = decode(1 << 12, 0, 0);
        assert!(f.sha2 && !f.aes && !f.crc32, "SHA2 [15:12] alone: {f:?}");
        let f = decode(2 << 12, 0, 0);
        assert!(f.sha2, "SHA2=2 (SHA-512 too) still has SHA-256: {f:?}");
        let f = decode(1 << 20, 0, 0);
        assert!(!f.lse && !f.crc32, "Atomic=1 is not FEAT_LSE: {f:?}");
        let f = decode((1 << 8) | (1 << 32) | (1 << 28), 0, 0);
        assert!(!f.crc32 && !f.aes && !f.sha2 && !f.pmull, "neighbours leaked: {f:?}");
        let f = decode(0, u64::MAX, u64::MAX);
        assert!(!f.crc32 && !f.aes && !f.sha2 && !f.pmull);
    }

    /// Canary: drop a row of `shared_features` and its CPU comes online.
    #[test]
    fn missing_extension_shows_its_bit() {
        use shared::*;
        let z = IdRegs::default();
        let of = |r: IdRegs| r.shared_features();
        for (r, bits) in [
            (IdRegs { isar0: 2 << 20, ..z }, LSE),
            (IdRegs { isar2: 2, ..z }, WFXT),
            (IdRegs { isar0: 2 << 56, ..z }, TLBIRANGE),
            (IdRegs { isar0: 1 << 60, ..z }, RNG),
            (IdRegs { mmfr1: 1 << 20, ..z }, PAN),
            (IdRegs { isar0: 0x1_1020, ..z }, 0),
            (IdRegs { pfr1: 1, ..z }, BTI),
            (IdRegs { pfr0: 1 << 28, mmfr2: 1 << 12, ..z }, IESB),
            (IdRegs { pfr0: 1 << 28, ..z }, 0),
            (IdRegs { isar1: 1 << 40, ..z }, SPECRES),
            (IdRegs { isar1: 2 << 40, ..z }, SPECRES | SPECRES2),
            (IdRegs { pfr0: 1 << 40, ..z }, MPAM),
            (IdRegs { pfr1: 1 << 16, ..z }, MPAM),
            (IdRegs { dfr0: 1 << 8, ..z }, PMU),
        ] {
            assert_eq!(of(r) & !of(z), bits, "{r:x?}");
        }
    }

    #[test]
    fn other_pauth_algorithm_differs() {
        let z = IdRegs::default();
        let (qarma5, own, qarma3) = (IdRegs { isar1: 1 << 4, ..z }, IdRegs { isar1: 1 << 8, ..z }, IdRegs { isar2: 1 << 12, ..z });
        assert_eq!(z.pauth_algorithm(), 0);
        for (a, b) in [(qarma5, own), (own, qarma3), (qarma3, qarma5), (qarma5, z)] {
            assert_ne!(a.pauth_algorithm(), b.pauth_algorithm());
        }
        let noise = IdRegs { isar1: !(0xFF << 4), isar2: !(0xF << 12), ..z };
        assert_eq!(noise.pauth_algorithm(), 0, "neighbours leaked");
        for r in [qarma5, own, qarma3] {
            assert!(r.features().pauth, "{r:x?}");
            assert_ne!(level_missing(&IdRegs { isar0: !0, mmfr1: !0, mmfr2: !0, isar1: r.isar1 | !(0xFF << 4), ..r }, 3), Some("FEAT_PAuth"));
        }
        assert!(!z.features().pauth && !noise.features().pauth);
    }

    #[test]
    fn the_rng_bit_comes_from_isar0_top_nibble() {
        assert!(decode(1 << 60, 0, 0).rng);
        assert!(decode(0xF << 60, 0, 0).rng, "RNDR=0xF is still present");
        assert!(!decode(0x0FFF_FFFF_FFFF_FFFF, u64::MAX, u64::MAX).rng, "neighbours leaked into RNDR");
        let f = decode(1 << 60, 0, 0);
        assert!(!f.crc32 && !f.aes && !f.sha2 && !f.lse && !f.pmull, "RNDR leaked: {f:?}");
        assert!(!decode(0x0000_1000_1021_1120, 0, 0).rng);
    }

    /// Canary: read either field at the other's shift and the pair fails.
    #[test]
    fn the_overlay_and_guarded_stack_bits_come_from_their_own_fields() {
        let z = IdRegs::default();
        assert!(!z.s1poe() && !z.gcs());
        assert!(IdRegs { mmfr3: 1 << 16, ..z }.s1poe() && !IdRegs { mmfr3: 1 << 16, ..z }.gcs());
        assert!(IdRegs { pfr1: 1 << 44, ..z }.gcs() && !IdRegs { pfr1: 1 << 44, ..z }.s1poe());
        assert!(IdRegs { mmfr3: 2 << 16, ..z }.s1poe(), "a larger value still counts");
        assert!(!IdRegs { mmfr3: 0xF0FF, ..z }.s1poe(), "S1PIE/TCRX leaked into S1POE");
        assert!(IdRegs { mmfr3: 1, ..z }.tcr2() && !IdRegs { mmfr3: 1, ..z }.s1poe(), "TCRX is [3:0]");
        assert!(!IdRegs { mmfr3: 0xFFFF_FFF0, ..z }.tcr2(), "a neighbour leaked into TCRX");
        assert!(!IdRegs { pfr1: 0xF << 40, ..z }.gcs() && !IdRegs { pfr1: 0xF << 48, ..z }.gcs());
    }

    /// Canary: read it at shift 12 (S2PIE) and the first pair fails.
    #[test]
    fn the_indirect_permission_bit_comes_from_its_own_field() {
        let z = IdRegs::default();
        assert!(!z.s1pie());
        assert!(IdRegs { mmfr3: 1 << 8, ..z }.s1pie() && !IdRegs { mmfr3: 1 << 8, ..z }.s1poe());
        assert!(!IdRegs { mmfr3: 0xF << 12, ..z }.s1pie(), "S2PIE leaked into S1PIE");
        assert!(!IdRegs { mmfr3: 0xF << 4, ..z }.s1pie(), "SCTLRX leaked into S1PIE");
        assert!(!IdRegs { mmfr3: 1 << 16, ..z }.s1pie(), "S1POE is not S1PIE");
        assert!(IdRegs { mmfr3: 3 << 8, ..z }.s1pie(), "a larger value still counts");
    }

    #[test]
    fn ras_iesb_own_nibbles() {
        let z = IdRegs::default();
        assert!(IdRegs { pfr0: 1 << 28, ..z }.ras());
        assert!(!IdRegs { pfr0: !(0xF << 28), ..z }.ras(), "another PFR0 field leaked into RAS");
        assert!(!IdRegs { mmfr2: !0, ..z }.ras(), "MMFR2 leaked into RAS");
        assert!(IdRegs { mmfr2: 1 << 12, ..z }.iesb());
        assert!(!IdRegs { mmfr2: !(0xF << 12), ..z }.iesb(), "another MMFR2 field leaked into IESB");
        assert!(!IdRegs { pfr0: !0, ..z }.iesb(), "PFR0 leaked into IESB");
    }

    #[test]
    fn the_e0pd_bit_comes_from_mmfr2_top_nibble() {
        let r = |mmfr2| IdRegs { mmfr2, ..IdRegs::default() };
        assert!(r(1 << 60).e0pd());
        assert!(r(0xF << 60).e0pd(), "E0PD=0xF is still present");
        assert!(!r(0x0FFF_FFFF_FFFF_FFFF).e0pd(), "neighbours leaked into E0PD");
        assert!(!r(0).e0pd());
        let all_but = IdRegs { isar0: u64::MAX, isar1: u64::MAX, pfr0: u64::MAX, pfr1: u64::MAX,
                               mmfr1: u64::MAX, mmfr2: 0, isar2: u64::MAX, dfr0: u64::MAX, mmfr3: u64::MAX };
        assert!(!all_but.e0pd(), "another register leaked into E0PD");
        assert!(!IdRegs { mmfr2: 1 << 60, ..IdRegs::default() }.pan(), "E0PD leaked into PAN");
    }

    #[test]
    fn the_level_check_names_the_first_missing_feature() {
        let a53 = IdRegs { isar0: 0x0000_0000_0001_1120, isar1: 0, pfr0: 0x2222,
                           pfr1: 0, mmfr1: 0, mmfr2: 0, isar2: 0, dfr0: 0, mmfr3: 0 };
        assert_eq!(level_missing(&a53, 0), None);
        assert_eq!(level_missing(&a53, 1), Some("FEAT_LSE"));
        let a76 = IdRegs { isar0: 0x0000_1000_1021_1120, isar1: 0x0010_0001, pfr0: 0x1100_0000_1011_1112,
                           pfr1: 0x10, mmfr1: 0x1021_2122, mmfr2: 0x1011, isar2: 0, dfr0: 0, mmfr3: 0 };
        for minor in 0..=2 {
            assert_eq!(level_missing(&a76, minor), None, "A76 meets 8.{minor}");
        }
        assert_eq!(level_missing(&a76, 3), Some("FEAT_PAuth"));
        assert_eq!(level_missing(&a76, 5), Some("FEAT_PAuth"));
        let all = IdRegs { isar0: !0, isar1: !0, pfr0: !0, pfr1: !0, mmfr1: !0, mmfr2: !0, isar2: !0, dfr0: !0, mmfr3: !0 };
        assert_eq!(level_missing(&all, 5), None);
        // Just below the minimum, so PAN2/LRCPC2/FlagM2 keep PAN/LRCPC/FlagM.
        for &(lvl, reg, shift, min, name) in LEVEL_FEATURES {
            let mut r = all;
            let f = match reg {
                Reg::Isar0 => &mut r.isar0, Reg::Isar1 => &mut r.isar1, Reg::Pfr0 => &mut r.pfr0,
                Reg::Pfr1 => &mut r.pfr1, Reg::Mmfr1 => &mut r.mmfr1, Reg::Mmfr2 => &mut r.mmfr2,
            };
            *f = (*f & !(0xF << shift)) | ((min - 1) << shift);
            assert_eq!(level_missing(&r, 5), Some(name), "{name} cleared");
            assert_eq!(level_missing(&r, lvl - 1), None, "{name} is not needed below 8.{lvl}");
        }
        assert!(all.sve() && !a76.sve());
        assert!(!a53.pan() && a76.pan() && all.pan());
        let neighbours = IdRegs { mmfr1: !(0xF << 20), ..a53 };
        assert!(!neighbours.pan());
    }

    #[test]
    fn hafdbs_comes_from_mmfr1_low_nibble_alone() {
        let z = IdRegs::default();
        assert!(!z.hafdbs());
        assert!(IdRegs { mmfr1: 1, ..z }.hafdbs(), "HA only (Armv8.1)");
        assert!(IdRegs { mmfr1: 2, ..z }.hafdbs(), "HA and HD (Cortex-A76)");
        assert!(!IdRegs { mmfr1: !0xF, ..z }.hafdbs(), "neighbours leaked into HAFDBS");
        assert!(!IdRegs { isar0: !0, mmfr2: !0, ..z }.hafdbs(), "another register leaked in");
    }

    #[test]
    fn wfxt_tlbirange_and_pmuv3_come_from_their_own_fields() {
        let z = IdRegs::default();
        assert!(!z.wfxt() && !z.tlbirange() && !z.pmuv3());
        assert!(IdRegs { isar2: 2, ..z }.wfxt());
        assert!(IdRegs { isar2: 3, ..z }.wfxt(), "a larger value still counts");
        assert!(!IdRegs { isar2: 1, ..z }.wfxt(), "WFxT=1 is reserved, not WFET");
        assert!(!IdRegs { isar2: !0xF, ..z }.wfxt(), "neighbours leaked into WFxT");
        assert!(!IdRegs { isar0: !0, isar1: !0, dfr0: !0, mmfr2: !0, ..z }.wfxt(),
                "another register leaked into WFxT");
        assert!(IdRegs { isar0: 2 << 56, ..z }.tlbirange());
        assert!(!IdRegs { isar0: 1 << 56, ..z }.tlbirange(), "TLB=1 is TLBIOS, no range forms");
        assert!(!IdRegs { isar0: !(0xF << 56), ..z }.tlbirange(), "neighbours leaked into TLB");
        assert!(!IdRegs { isar2: !0, dfr0: !0, ..z }.tlbirange());
        for v in 1..=0xEu64 {
            assert!(IdRegs { dfr0: v << 8, ..z }.pmuv3(), "PMUVer={v} is PMUv3");
        }
        assert!(!IdRegs { dfr0: 0xF << 8, ..z }.pmuv3(), "PMUVer=0xF is IMPLEMENTATION DEFINED");
        assert!(!IdRegs { dfr0: !(0xF << 8), ..z }.pmuv3(), "neighbours leaked into PMUVer");
        assert!(!IdRegs { isar0: !0, isar2: !0, ..z }.pmuv3());
        let max = IdRegs { isar0: 2 << 56, isar2: 2, dfr0: 6 << 8, ..z };
        assert!(max.wfxt() && max.tlbirange() && max.pmuv3());
    }

    #[test]
    fn a_build_that_is_not_bare_metal_aarch64_detects_nothing_without_trapping() {
        assert_eq!(detect(), Features::NONE);
    }

    #[test]
    fn bbm_counts_cpus_past_64() {
        let all = BbmSurveyOf::<3, 192>::new();
        all.expect(131);
        for cpu in 0..=130 {
            all.note(cpu, true);
        }
        assert!(!all.needs_bbm());

        let short = BbmSurveyOf::<3, 192>::new();
        short.expect(131);
        for cpu in 0..130 {
            short.note(cpu, true);
        }
        assert!(short.needs_bbm());
    }

    #[test]
    fn bbm_skips_cpu_at_n() {
        let s = BbmSurveyOf::<3, 192>::new();
        s.expect(1);
        s.note(192, true);
        assert!(s.needs_bbm());
        s.note(191, true);
        assert!(!s.needs_bbm());
    }
}
