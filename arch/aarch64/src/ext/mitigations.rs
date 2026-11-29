// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ID registers first, MIDR tables only where no bit exists, then firmware. Each core is judged from its own registers.

use azos_arch_api::isa::ExtPolicy;

/// `ID_AA64*` field at `shift` (4 bits).
const fn field(reg: u64, shift: u32) -> u64 {
    (reg >> shift) & 0xf
}

pub const IMPL_ARM: u8 = 0x41;
pub const IMPL_BRCM: u8 = 0x42;
pub const IMPL_HISI: u8 = 0x48;
pub const IMPL_QCOM: u8 = 0x51;
pub const IMPL_AMPERE: u8 = 0xC0;

pub const A35: u16 = 0xD04;
pub const A53: u16 = 0xD03;
pub const A55: u16 = 0xD05;
pub const A510: u16 = 0xD46;
pub const A57: u16 = 0xD07;
pub const A72: u16 = 0xD08;
pub const A73: u16 = 0xD09;
pub const A75: u16 = 0xD0A;
pub const A76: u16 = 0xD0B;
pub const A76AE: u16 = 0xD0E;
pub const A77: u16 = 0xD0D;
pub const A78: u16 = 0xD41;
pub const A78AE: u16 = 0xD42;
pub const A78C: u16 = 0xD4B;
pub const A710: u16 = 0xD47;
pub const X1: u16 = 0xD44;
pub const X1C: u16 = 0xD4C;
pub const X2: u16 = 0xD48;
pub const N1: u16 = 0xD0C;
pub const N2: u16 = 0xD49;
pub const V1: u16 = 0xD40;
pub const A520: u16 = 0xD80;
pub const A715: u16 = 0xD4D;
pub const A720: u16 = 0xD81;
pub const A720AE: u16 = 0xD89;
pub const X3: u16 = 0xD4E;
pub const V2: u16 = 0xD4F;
pub const BRAHMA_B53: u16 = 0x100;
pub const KRYO_2XX_SILVER: u16 = 0x801;
pub const KRYO_3XX_SILVER: u16 = 0x803;
pub const KRYO_4XX_GOLD: u16 = 0x804;
pub const KRYO_4XX_SILVER: u16 = 0x805;
pub const TSV110: u16 = 0xD01;
pub const HIP09: u16 = 0xD02;
pub const AMPERE1: u16 = 0xAC3;

/// In-order Arm cores that are affected by neither Spectre v2 nor v4.
const IN_ORDER: [u16; 4] = [A35, A53, A55, A510];

/// Taken branches of the Spectre-BHB clearing loop (`k`); 0 when the core has no loop count.
/// Linux `spectre_bhb_loop_affected`.
pub const fn bhb_loop(implementer: u8, part: u16) -> u8 {
    match (implementer, part) {
        (IMPL_ARM, X3 | V2) => 132,
        (IMPL_ARM, A715 | A720 | A720AE) => 38,
        (IMPL_ARM, A78 | A78AE | A78C | X1 | X1C | A710 | X2 | N2 | V1) | (IMPL_HISI, TSV110) => 32,
        (IMPL_ARM, A76 | A76AE | A77 | N1) | (IMPL_QCOM, KRYO_4XX_GOLD) | (IMPL_HISI, HIP09) => 24,
        (IMPL_AMPERE, AMPERE1) => 11,
        (IMPL_ARM, A72 | A57) => 8,
        _ => 0,
    }
}

/// Cores that keep no exploitable branch history (Linux `is_spectre_bhb_safe`); every other core is affected.
const fn bhb_safe(implementer: u8, part: u16) -> bool {
    in_order(implementer, part)
        || matches!(
            (implementer, part),
            (IMPL_ARM, A520) | (IMPL_BRCM, BRAHMA_B53) | (IMPL_QCOM, KRYO_2XX_SILVER | KRYO_3XX_SILVER | KRYO_4XX_SILVER)
        )
}

const fn in_order(implementer: u8, part: u16) -> bool {
    if implementer != IMPL_ARM {
        return false;
    }
    let mut i = 0;
    while i < IN_ORDER.len() {
        if IN_ORDER[i] == part {
            return true;
        }
        i += 1;
    }
    false
}

pub const SMCCC_VERSION: u32 = 0x8000_0000;
pub const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;
/// `SMCCC_ARCH_WORKAROUND_1`: invalidate the branch predictor (Spectre v2).
pub const SMCCC_ARCH_WORKAROUND_1: u32 = 0x8000_8000;
/// `SMCCC_ARCH_WORKAROUND_2`: switch the speculative-store-bypass mitigation.
pub const SMCCC_ARCH_WORKAROUND_2: u32 = 0x8000_7FFF;
/// `SMCCC_ARCH_WORKAROUND_3`: the Spectre-BHB mitigation.
pub const SMCCC_ARCH_WORKAROUND_3: u32 = 0x8000_3FFF;
/// `SMCCC_VERSION` 1.1: the first with `SMCCC_ARCH_FEATURES`.
pub const SMCCC_1_1: i32 = 0x1_0001;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FwState {
    /// Not asked: this core needs no workaround, or has a register bit for it.
    #[default]
    Unasked,
    /// Asked, and the firmware does not implement it (or has no SMCCC 1.1).
    Absent,
    /// Implemented, and this PE needs it.
    Offered,
    /// Implemented, and this PE does not need it.
    NotRequired,
}

impl FwState {
    pub const fn label(self) -> &'static str {
        match self {
            FwState::Unasked => "-",
            FwState::Absent => "absent",
            FwState::Offered => "offered",
            FwState::NotRequired => "not-required",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Workaround {
    Wa1,
    Wa2,
    Wa3,
}

impl Workaround {
    pub const fn fn_id(self) -> u32 {
        match self {
            Workaround::Wa1 => SMCCC_ARCH_WORKAROUND_1,
            Workaround::Wa2 => SMCCC_ARCH_WORKAROUND_2,
            Workaround::Wa3 => SMCCC_ARCH_WORKAROUND_3,
        }
    }
}

/// 0: required; 1: not required on this PE; -2 (Wa2 only): unaffected or permanently mitigated. Anything else is absent.
pub const fn fw_state(w: Workaround, ret: i32) -> FwState {
    match (w, ret) {
        (_, 0) => FwState::Offered,
        (_, 1) => FwState::NotRequired,
        (Workaround::Wa2, -2) => FwState::NotRequired,
        _ => FwState::Absent,
    }
}

/// The answers of [`query_firmware`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Firmware {
    pub wa1: FwState,
    pub wa2: FwState,
    pub wa3: FwState,
}

/// What the boot reads: the MIDR's two identifying fields, the four ID
/// registers that carry the bits, and what the firmware said.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Probe {
    pub implementer: u8,
    pub part: u16,
    pub pfr0: u64,
    pub pfr1: u64,
    pub mmfr1: u64,
    /// ID_AA64ISAR2_EL1 (reads 0 on a core that predates it).
    pub isar2: u64,
    /// SMCCC answers; [`FwState::Unasked`] everywhere until [`query_firmware`] ran.
    pub fw: Firmware,
}

impl Probe {
    /// CSV2 [59:56]: this PE's branch predictor does not let one context steer another's.
    pub const fn csv2(&self) -> bool {
        field(self.pfr0, 56) >= 1
    }

    /// FEAT_SSBS (PFR1.SSBS [7:4]).
    pub const fn ssbs(&self) -> bool {
        field(self.pfr1, 4) >= 1
    }

    /// FEAT_ECBHB (MMFR1.ECBHB [63:60]): the hardware clears the branch history on exception entry.
    pub const fn ecbhb(&self) -> bool {
        field(self.mmfr1, 60) >= 1
    }

    /// FEAT_CLRBHB (ISAR2.CLRBHB [31:28]): the `clrbhb` instruction exists.
    pub const fn clrbhb(&self) -> bool {
        field(self.isar2, 28) >= 1
    }

    /// FEAT_CSV2_3 (CSV2 == 3): branch history from one context does not steer another's.
    pub const fn csv2_3(&self) -> bool {
        field(self.pfr0, 56) >= 3
    }

    const fn in_order(&self) -> bool {
        in_order(self.implementer, self.part)
    }

    const fn bhb_safe(&self) -> bool {
        self.csv2_3() || bhb_safe(self.implementer, self.part)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policies {
    pub spectre_v2: ExtPolicy,
    pub ssb: ExtPolicy,
    pub bhb: ExtPolicy,
    /// Kconfig `A64_MIT_BHB_SAFE_MIDR`: MIDR_EL1 implementer (bits 31:24) and part number (15:4) of a
    /// core the deployment declares not affected by BHB; 0 declares none.
    pub bhb_safe_midr: u32,
}

impl Policies {
    const fn bhb_declared_safe(&self, pr: &Probe) -> bool {
        let m = self.bhb_safe_midr;
        m != 0 && (m >> 24) as u8 == pr.implementer && ((m >> 4) & 0xfff) as u16 == pr.part
    }
}

/// Which firmware answers would change a verdict, in workaround order. A core with every bit it needs asks none.
pub const fn wants(pr: &Probe, pol: &Policies) -> [bool; 3] {
    let wa1 = !matches!(pol.spectre_v2, ExtPolicy::Never) && !pr.csv2() && !pr.in_order();
    let wa2 = !matches!(pol.ssb, ExtPolicy::Never) && !pr.in_order() && !pr.ssbs();
    let wa3 = !matches!(pol.bhb, ExtPolicy::Never)
        && !pr.bhb_safe()
        && !pol.bhb_declared_safe(pr)
        && !pr.ecbhb()
        && !pr.clrbhb()
        && bhb_loop(pr.implementer, pr.part) == 0;
    [wa1, wa2, wa3]
}

/// The loop count for a core on no list: the largest of the Linux table.
pub const BHB_LOOP_MAX: u8 = 132;

/// How the EL0 entry vectors and the guest exits to EL2 clear the branch history on this core.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BhbClear {
    None,
    /// `clrbhb` (FEAT_CLRBHB).
    Insn,
    /// k taken branches.
    Loop(u8),
    /// `SMCCC_ARCH_WORKAROUND_3` through the PSCI conduit.
    Fw,
}

/// TF-A advisory TFV-9 (CVE-2022-23960): a branch loop does not clear these predictors, only the firmware does.
const fn bhb_firmware_only(implementer: u8, part: u16) -> bool {
    implementer == IMPL_ARM && matches!(part, A73 | A75)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Choice `n`: not looked at, nothing done.
    Off,
    /// The core is not exposed (a register bit, a safe-core list or the firmware says so).
    NotAffected,
    /// The core protects itself (CSV2, ECBHB).
    Hardware,
    /// The kernel closed it ([`apply_this_cpu`]).
    Mitigated,
    /// Exposed, and the tree has no mitigation for it yet.
    Vulnerable(&'static str),
}

impl Verdict {
    pub const fn label(self) -> &'static str {
        match self {
            Verdict::Off => "n",
            Verdict::NotAffected => "not-affected",
            Verdict::Hardware => "hardware",
            Verdict::Mitigated => "mitigated",
            Verdict::Vulnerable(_) => "vulnerable",
        }
    }
}

/// The verdicts, and what [`apply_this_cpu`] does about them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub spectre_v2: Verdict,
    pub ssb: Verdict,
    pub bhb: Verdict,
    pub bhb_clear: BhbClear,
    /// Clear `PSTATE.SSBS` on this CPU.
    pub clear_ssbs: bool,
    /// Call `SMCCC_ARCH_WORKAROUND_2(1)` on this CPU.
    pub fw_ssbd: bool,
}

/// The first `require`d choice whose verdict is `Vulnerable`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    pub name: &'static str,
    pub symbol: &'static str,
    pub why: &'static str,
}

impl Report {
    /// The verdicts with their boot-line names, in print order.
    pub fn rows(&self) -> [(&'static str, Verdict); 3] {
        [("spectre_v2", self.spectre_v2), ("ssb", self.ssb), ("bhb", self.bhb)]
    }

    /// A `require`d choice the core leaves vulnerable.
    pub fn refusal(&self, p: &Policies) -> Option<Refusal> {
        let checks: [(&'static str, &'static str, ExtPolicy, Verdict); 3] = [
            ("spectre_v2", "A64_MIT_SPECTRE_V2", p.spectre_v2, self.spectre_v2),
            ("ssb", "A64_MIT_SSB", p.ssb, self.ssb),
            ("bhb", "A64_MIT_BHB", p.bhb, self.bhb),
        ];
        checks.into_iter().find_map(|(name, symbol, pol, v)| match v {
            Verdict::Vulnerable(why) if pol == ExtPolicy::Require => Some(Refusal { name, symbol, why }),
            _ => None,
        })
    }
}

/// Take the decision for `pr` under `pol`. Pure.
pub const fn decide(pr: &Probe, pol: &Policies) -> Report {
    let ordered = pr.in_order();
    let spectre_v2 = match pol.spectre_v2 {
        ExtPolicy::Never => Verdict::Off,
        _ => {
            if pr.csv2() {
                Verdict::Hardware
            } else if ordered || matches!(pr.fw.wa1, FwState::NotRequired) {
                Verdict::NotAffected
            } else if matches!(pr.fw.wa1, FwState::Offered) {
                Verdict::Vulnerable("no CSV2; the firmware offers ARCH_WORKAROUND_1 but the call at EL0 entry is not wired")
            } else {
                Verdict::Vulnerable("no CSV2 and no ARCH_WORKAROUND_1 from the firmware")
            }
        }
    };
    let mut clear_ssbs = false;
    let mut fw_ssbd = false;
    let ssb = match pol.ssb {
        ExtPolicy::Never => Verdict::Off,
        _ => {
            if ordered {
                Verdict::NotAffected
            } else if pr.ssbs() {
                clear_ssbs = true;
                Verdict::Mitigated
            } else if matches!(pr.fw.wa2, FwState::Offered) {
                fw_ssbd = true;
                Verdict::Mitigated
            } else if matches!(pr.fw.wa2, FwState::NotRequired) {
                Verdict::NotAffected
            } else {
                Verdict::Vulnerable("no FEAT_SSBS and no ARCH_WORKAROUND_2 from the firmware")
            }
        }
    };
    let (bhb, bhb_clear) = match pol.bhb {
        ExtPolicy::Never => (Verdict::Off, BhbClear::None),
        _ => {
            if pr.bhb_safe() || pol.bhb_declared_safe(pr) {
                (Verdict::NotAffected, BhbClear::None)
            } else if pr.ecbhb() {
                (Verdict::Hardware, BhbClear::None)
            } else if pr.clrbhb() {
                (Verdict::Mitigated, BhbClear::Insn)
            } else {
                match bhb_loop(pr.implementer, pr.part) {
                    0 if matches!(pr.fw.wa3, FwState::Offered) => (Verdict::Mitigated, BhbClear::Fw),
                    // A firmware "not required" is no proof: TF-A answers WORKAROUND_3 from its Spectre v2 table when it has no BHB entry.
                    0 if bhb_firmware_only(pr.implementer, pr.part) => (
                        Verdict::Vulnerable("only the firmware's ARCH_WORKAROUND_3 clears this core's predictor, and it offers none"),
                        BhbClear::None,
                    ),
                    0 if matches!(pol.bhb, ExtPolicy::Require) => (
                        Verdict::Vulnerable("a core on no list without ARCH_WORKAROUND_3: its loop count is a guess, the largest one"),
                        BhbClear::Loop(BHB_LOOP_MAX),
                    ),
                    0 => (Verdict::Mitigated, BhbClear::Loop(BHB_LOOP_MAX)),
                    k => (Verdict::Mitigated, BhbClear::Loop(k)),
                }
            }
        }
    };
    Report { spectre_v2, ssb, bhb, bhb_clear, clear_ssbs, fw_ssbd }
}

/// The count the `_vectors_bhb_loop` entries run: the largest any online CPU needs. It only grows,
/// and a CPU raises it before it installs those vectors.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub static AZOS_BHB_K: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `hv::world::Block::bhb`, the clear a guest exit to EL2 runs: the loop count in bits 7:0, or one of these.
pub const GUEST_EXIT_CLRBHB: u64 = 1 << 8;
pub const GUEST_EXIT_SMC_WA3: u64 = 1 << 9;
pub const GUEST_EXIT_LOOP_MASK: u64 = 0xff;

impl BhbClear {
    /// `None` where EL2 cannot run it: the firmware call needs EL3, the loop a count `k` this core accepts.
    pub const fn guest_exit_word(self, conduit_smc: bool, k: u64) -> Option<u64> {
        match self {
            BhbClear::None => Some(0),
            BhbClear::Insn => Some(GUEST_EXIT_CLRBHB),
            BhbClear::Loop(own) if k >= own as u64 && k != 0 && k <= GUEST_EXIT_LOOP_MASK => Some(k),
            BhbClear::Fw if conduit_smc => Some(GUEST_EXIT_SMC_WA3),
            BhbClear::Loop(_) | BhbClear::Fw => None,
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const GUEST_EXIT_UNSET: u8 = 0;

/// Each CPU's clear as its EL1 vectors run it, in `BhbClear` order from 1.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static GUEST_EXIT: [core::sync::atomic::AtomicU8; azos_arch_api::tlb_gen::HARTS] =
    [const { core::sync::atomic::AtomicU8::new(GUEST_EXIT_UNSET) }; azos_arch_api::tlb_gen::HARTS];

/// Run on the CPU itself, after it raised `AZOS_BHB_K` for its own loop.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn record_this_cpu(c: BhbClear) {
    let code = match c {
        BhbClear::None => 1,
        BhbClear::Insn => 2,
        BhbClear::Loop(_) => 3,
        BhbClear::Fw => 4,
    };
    if let Some(slot) = GUEST_EXIT.get(crate::cpu::hart_id()) {
        slot.store(code, core::sync::atomic::Ordering::Release);
    }
}

/// The word this CPU's guest exits run; `None`, and no guest entry, until it recorded one EL2 can run.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn guest_exit_word() -> Option<u64> {
    use core::sync::atomic::Ordering;
    let c = match GUEST_EXIT.get(crate::cpu::hart_id())?.load(Ordering::Acquire) {
        1 => BhbClear::None,
        2 => BhbClear::Insn,
        3 => BhbClear::Loop(0),
        4 => BhbClear::Fw,
        _ => return None,
    };
    let smc = crate::firmware::conduit() == crate::firmware::Conduit::Smc;
    c.guest_exit_word(smc, AZOS_BHB_K.load(Ordering::Acquire))
}

/// `SCTLR_EL1.DSSBS` (bit 44): the `PSTATE.SSBS` an exception to EL1 starts with.
pub const SCTLR_EL1_DSSBS: u64 = 1 << 44;

/// Read what [`decide`] needs from this core's own registers (no firmware call).
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn probe() -> Probe {
    let m = crate::cpu::read_midr();
    let r = crate::cpu::features::read_id_regs();
    Probe {
        implementer: m.implementer,
        part: m.part_num,
        pfr0: r.pfr0,
        pfr1: r.pfr1,
        mmfr1: r.mmfr1,
        isar2: r.isar2,
        fw: Firmware::default(),
    }
}

/// [`probe`] plus firmware answers. The boot CPU calls this only after `smp_probe` picked the conduit.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn probe_with_firmware(pol: &Policies) -> Probe {
    let mut pr = probe();
    pr.fw = query_firmware(wants(&pr, pol));
    pr
}

/// `PSCI_FEATURES(SMCCC_VERSION)` first: QEMU's PSCI shim treats any other id as undefined. Below 1.1, every asked workaround is absent.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn query_firmware(want: [bool; 3]) -> Firmware {
    use crate::firmware::{features, psci_call};
    if !(want[0] || want[1] || want[2]) {
        return Firmware::default();
    }
    let absent = |asked: bool| if asked { FwState::Absent } else { FwState::Unasked };
    let none = Firmware { wa1: absent(want[0]), wa2: absent(want[1]), wa3: absent(want[2]) };
    if features(SMCCC_VERSION) < 0 {
        return none;
    }
    if (psci_call(SMCCC_VERSION, 0, 0, 0) as i32) < SMCCC_1_1 {
        return none;
    }
    let ask = |asked: bool, w: Workaround| {
        if asked {
            fw_state(w, psci_call(SMCCC_ARCH_FEATURES, w.fn_id() as u64, 0, 0) as i32)
        } else {
            FwState::Unasked
        }
    };
    Firmware {
        wa1: ask(want[0], Workaround::Wa1),
        wa2: ask(want[1], Workaround::Wa2),
        wa3: ask(want[2], Workaround::Wa3),
    }
}

/// `PSTATE.SSBS` = 0 and `SCTLR_EL1.DSSBS` = 0, or `ARCH_WORKAROUND_2(1)`. Idempotent: boot.S has no conduit yet, so the boot CPU runs it again later.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn apply_this_cpu(r: &Report) {
    if r.clear_ssbs {
        // SAFETY: ID_AA64PFR1_EL1.SSBS said FEAT_SSBS, so `MSR SSBS, #imm` exists (the register form is FEAT_SSBS2 and UNDEFINED at SSBS == 1) and DSSBS is not RES0.
        unsafe {
            core::arch::asm!(
                ".arch_extension ssbs",
                "msr ssbs, #0",
                "mrs {t}, SCTLR_EL1",
                "bic {t}, {t}, {dssbs}",
                "msr SCTLR_EL1, {t}",
                "isb",
                t = out(reg) _, dssbs = in(reg) SCTLR_EL1_DSSBS,
                options(nomem, nostack),
            );
        }
    }
    if r.fw_ssbd {
        // Reached only on the firmware's own "implemented and required" for
        // this PE, through the conduit the boot selected.
        crate::firmware::psci_call(SMCCC_ARCH_WORKAROUND_2, 1, 0, 0);
    }
}

/// The Kconfig policies (`azos_arch_api::isa::aarch64::MIT_*`).
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn policies() -> Policies {
    use azos_arch_api::isa::aarch64 as p;
    Policies {
        spectre_v2: p::MIT_SPECTRE_V2,
        ssb: p::MIT_SSB,
        bhb: p::MIT_BHB,
        bhb_safe_midr: azos_limits::A64_MIT_BHB_SAFE_MIDR as u32,
    }
}

#[cfg(test)]
mod guest_exit {
    use super::*;

    #[test]
    fn guest_exit_word_per_clear() {
        assert_eq!(BhbClear::None.guest_exit_word(true, 0), Some(0));
        assert_eq!(BhbClear::Insn.guest_exit_word(false, 0), Some(GUEST_EXIT_CLRBHB));
        assert_eq!(BhbClear::Loop(8).guest_exit_word(false, 24), Some(24), "the largest count of the online CPUs");
        assert_eq!(BhbClear::Fw.guest_exit_word(true, 0), Some(GUEST_EXIT_SMC_WA3));
        let bits = [GUEST_EXIT_CLRBHB, GUEST_EXIT_SMC_WA3, GUEST_EXIT_LOOP_MASK];
        assert!(bits.iter().all(|b| bits.iter().filter(|o| *o & b != 0).count() == 1), "the fields overlap");
        assert!(BHB_LOOP_MAX as u64 <= GUEST_EXIT_LOOP_MASK);
    }

    #[test]
    fn el2_unrunnable_clear_refuses() {
        assert_eq!(BhbClear::Fw.guest_exit_word(false, 0), None, "no EL3 behind an HVC conduit");
        assert_eq!(BhbClear::Loop(24).guest_exit_word(false, 8), None, "a count below this core's");
        assert_eq!(BhbClear::Loop(8).guest_exit_word(false, 0), None);
        assert_eq!(BhbClear::Loop(8).guest_exit_word(false, GUEST_EXIT_LOOP_MASK + 1), None);
    }
}
