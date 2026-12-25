// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ID registers first, MIDR tables only where no bit exists, then firmware. Each core is judged from its own registers.

use azos_arch_api::isa::ExtPolicy;
use azos_arch_api::vuln::{refusal, Label, Refusal};

/// `ID_AA64*` field at `shift` (4 bits).
const fn field(reg: u64, shift: u32) -> u64 {
    (reg >> shift) & 0xf
}

pub const IMPL_ARM: u8 = 0x41;
pub const IMPL_BRCM: u8 = 0x42;
pub const IMPL_HISI: u8 = 0x48;
pub const IMPL_QCOM: u8 = 0x51;
pub const IMPL_AMPERE: u8 = 0xC0;
pub const IMPL_CAVIUM: u8 = 0x43;
pub const IMPL_NVIDIA: u8 = 0x4E;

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
pub const KRYO_2XX_GOLD: u16 = 0x800;
pub const THUNDERX2: u16 = 0x0AF;
pub const BRCM_VULCAN: u16 = 0x516;
pub const CARMEL: u16 = 0x004;

/// Cores that never form an address from a load the privilege check refuses (Linux `kpti_safe_list`).
const fn meltdown_safe(implementer: u8, part: u16) -> bool {
    matches!(
        (implementer, part),
        (IMPL_ARM, A35 | A53 | A55 | A57 | A72 | A73)
            | (IMPL_BRCM, BRAHMA_B53 | BRCM_VULCAN)
            | (IMPL_CAVIUM, THUNDERX2)
            | (IMPL_HISI, TSV110)
            | (IMPL_NVIDIA, CARMEL)
            | (IMPL_QCOM, KRYO_2XX_GOLD | KRYO_2XX_SILVER | KRYO_3XX_SILVER | KRYO_4XX_SILVER)
    )
}

/// The one Arm core of the Arm notice for variant 3 (CVE-2017-5754).
const fn meltdown_affected(implementer: u8, part: u16) -> bool {
    implementer == IMPL_ARM && part == A75
}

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

    /// CSV3 [63:60]: a load that faults on its permission feeds no later access, under speculation too.
    pub const fn csv3(&self) -> bool {
        field(self.pfr0, 60) >= 1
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
    pub meltdown: ExtPolicy,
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
pub enum Method {
    /// The core protects itself (CSV2, ECBHB).
    Hardware,
    /// The kernel closed it ([`apply_this_cpu`]).
    Kernel,
}

impl Label for Method {
    fn label(self) -> &'static str {
        match self {
            Method::Hardware => "hardware",
            Method::Kernel => "mitigated",
        }
    }
}

pub type Verdict = azos_arch_api::vuln::Verdict<Method>;

pub const NOT_AFFECTED: Verdict = Verdict::NotAffected("a register bit, a safe-core list or the firmware says so");
const HARDWARE: Verdict = Verdict::Mitigated(Method::Hardware);
const CLOSED: Verdict = Verdict::Mitigated(Method::Kernel);
const GUESSED: Verdict = Verdict::Unknown("a core on no list without ARCH_WORKAROUND_3: its loop count is a guess, the largest one");

/// The verdicts, and what [`apply_this_cpu`] does about them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub spectre_v2: Verdict,
    pub ssb: Verdict,
    pub bhb: Verdict,
    /// Nothing in the tree unmaps the kernel from EL0: an affected core stays open.
    pub meltdown: Verdict,
    pub bhb_clear: BhbClear,
    /// Clear `PSTATE.SSBS` on this CPU.
    pub clear_ssbs: bool,
    /// Call `SMCCC_ARCH_WORKAROUND_2(1)` on this CPU.
    pub fw_ssbd: bool,
    /// Call `SMCCC_ARCH_WORKAROUND_1` on every entry from EL0 and every guest exit.
    /// False where WORKAROUND_3 already runs there: TF-A invalidates the same predictor for both.
    pub fw_v2: bool,
}

impl Report {
    /// The verdicts with their boot-line names, in print order.
    pub fn rows(&self) -> [(&'static str, Verdict); 4] {
        [("spectre_v2", self.spectre_v2), ("ssb", self.ssb), ("bhb", self.bhb), ("meltdown", self.meltdown)]
    }

    /// A `require`d choice the core leaves vulnerable.
    pub fn refusal(&self, p: &Policies) -> Option<Refusal> {
        refusal([
            ("spectre_v2", "A64_MIT_SPECTRE_V2", p.spectre_v2, self.spectre_v2),
            ("ssb", "A64_MIT_SSB", p.ssb, self.ssb),
            ("bhb", "A64_MIT_BHB", p.bhb, self.bhb),
            ("meltdown", "A64_MIT_MELTDOWN", p.meltdown, self.meltdown),
        ])
    }
}

/// Pure. Depends only on `pr` and `pol`.
pub const fn decide(pr: &Probe, pol: &Policies) -> Report {
    let ordered = pr.in_order();
    let mut clear_ssbs = false;
    let mut fw_ssbd = false;
    let ssb = match pol.ssb {
        ExtPolicy::Never => Verdict::Off,
        _ => {
            if ordered {
                NOT_AFFECTED
            } else if pr.ssbs() {
                clear_ssbs = true;
                CLOSED
            } else if matches!(pr.fw.wa2, FwState::Offered) {
                fw_ssbd = true;
                CLOSED
            } else if matches!(pr.fw.wa2, FwState::NotRequired) {
                NOT_AFFECTED
            } else {
                Verdict::Vulnerable("no FEAT_SSBS and no ARCH_WORKAROUND_2 from the firmware")
            }
        }
    };
    let (bhb, bhb_clear) = match pol.bhb {
        ExtPolicy::Never => (Verdict::Off, BhbClear::None),
        _ => {
            if pr.bhb_safe() || pol.bhb_declared_safe(pr) {
                (NOT_AFFECTED, BhbClear::None)
            } else if pr.ecbhb() {
                (HARDWARE, BhbClear::None)
            } else if pr.clrbhb() {
                (CLOSED, BhbClear::Insn)
            } else {
                match bhb_loop(pr.implementer, pr.part) {
                    0 if matches!(pr.fw.wa3, FwState::Offered) => (CLOSED, BhbClear::Fw),
                    // A firmware "not required" is no proof: TF-A answers WORKAROUND_3 from its Spectre v2 table when it has no BHB entry.
                    0 if bhb_firmware_only(pr.implementer, pr.part) => (
                        Verdict::Vulnerable("only the firmware's ARCH_WORKAROUND_3 clears this core's predictor, and it offers none"),
                        BhbClear::None,
                    ),
                    0 => (GUESSED, BhbClear::Loop(BHB_LOOP_MAX)),
                    k => (CLOSED, BhbClear::Loop(k)),
                }
            }
        }
    };
    // A core with CSV2 = 1 never asks: its firmware's WORKAROUND_1 does nothing, so a call would only claim a flush.
    let (spectre_v2, fw_v2) = match pol.spectre_v2 {
        ExtPolicy::Never => (Verdict::Off, false),
        _ => {
            if pr.csv2() {
                (HARDWARE, false)
            } else if ordered || matches!(pr.fw.wa1, FwState::NotRequired) {
                (NOT_AFFECTED, false)
            } else if matches!(pr.fw.wa1, FwState::Offered) {
                (CLOSED, !matches!(bhb_clear, BhbClear::Fw))
            } else {
                (Verdict::Vulnerable("no CSV2 and no ARCH_WORKAROUND_1 from the firmware"), false)
            }
        }
    };
    Report { spectre_v2, ssb, bhb, meltdown: meltdown(pr, pol.meltdown), bhb_clear, clear_ssbs, fw_ssbd, fw_v2 }
}

/// The register bit first, then the lists; a core on neither is not known to be safe.
pub const fn meltdown(pr: &Probe, pol: ExtPolicy) -> Verdict {
    if matches!(pol, ExtPolicy::Never) {
        Verdict::Off
    } else if pr.csv3() {
        Verdict::NotAffected("ID_AA64PFR0_EL1.CSV3")
    } else if meltdown_affected(pr.implementer, pr.part) {
        Verdict::Vulnerable("EL0 reads kernel memory under speculation and the kernel stays mapped at EL0")
    } else if meltdown_safe(pr.implementer, pr.part) {
        Verdict::NotAffected("a core on the safe list")
    } else {
        Verdict::Unknown("no CSV3 and a core on no list")
    }
}

/// Count the `_vectors_bhb_loop` entries use: the largest any online CPU needs.
/// It only grows. A CPU raises it before installing those vectors.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[no_mangle]
pub static AZOS_BHB_K: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `hv::world::Block::bhb`, the clear a guest exit to EL2 runs: the loop count in bits 7:0, or one of these.
pub const GUEST_EXIT_CLRBHB: u64 = 1 << 8;
pub const GUEST_EXIT_SMC_WA3: u64 = 1 << 9;
/// Before the clear above, not instead of it.
pub const GUEST_EXIT_SMC_WA1: u64 = 1 << 10;
pub const GUEST_EXIT_LOOP_MASK: u64 = 0xff;

impl BhbClear {
    /// `None` when EL2 cannot run the clear. Firmware needs EL3. A loop needs a `k` this core accepts.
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

/// [`BhbClear::guest_exit_word`] with the Spectre v2 call where `fw_v2` asks for it. `None` when EL2 cannot run both.
pub const fn guest_exit_word_with(c: BhbClear, fw_v2: bool, conduit_smc: bool, k: u64) -> Option<u64> {
    match c.guest_exit_word(conduit_smc, k) {
        Some(w) if fw_v2 && conduit_smc => Some(w | GUEST_EXIT_SMC_WA1),
        Some(_) if fw_v2 => None,
        w => w,
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const GUEST_EXIT_UNSET: u8 = 0;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const GUEST_EXIT_FW_V2: u8 = 1 << 7;

/// Each CPU's clear as its EL1 vectors run it, in `BhbClear` order from 1, with `GUEST_EXIT_FW_V2`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static GUEST_EXIT: [core::sync::atomic::AtomicU8; azos_arch_api::tlb_gen::HARTS] =
    [const { core::sync::atomic::AtomicU8::new(GUEST_EXIT_UNSET) }; azos_arch_api::tlb_gen::HARTS];

/// Run on the CPU itself, after it raised `AZOS_BHB_K` for its own loop.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn record_this_cpu(c: BhbClear, fw_v2: bool) {
    let code = match c {
        BhbClear::None => 1,
        BhbClear::Insn => 2,
        BhbClear::Loop(_) => 3,
        BhbClear::Fw => 4,
    };
    if let Some(slot) = GUEST_EXIT.get(crate::cpu::hart_id()) {
        slot.store(code | if fw_v2 { GUEST_EXIT_FW_V2 } else { 0 }, core::sync::atomic::Ordering::Release);
    }
}

/// The word this CPU's guest exits run; `None`, and no guest entry, until it recorded one EL2 can run.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn guest_exit_word() -> Option<u64> {
    use core::sync::atomic::Ordering;
    let code = GUEST_EXIT.get(crate::cpu::hart_id())?.load(Ordering::Acquire);
    let c = match code & !GUEST_EXIT_FW_V2 {
        1 => BhbClear::None,
        2 => BhbClear::Insn,
        3 => BhbClear::Loop(0),
        4 => BhbClear::Fw,
        _ => return None,
    };
    let smc = crate::firmware::conduit() == crate::firmware::Conduit::Smc;
    guest_exit_word_with(c, code & GUEST_EXIT_FW_V2 != 0, smc, AZOS_BHB_K.load(Ordering::Acquire))
}

/// `SCTLR_EL1.DSSBS` (bit 44): the `PSTATE.SSBS` an exception to EL1 starts with.
pub const SCTLR_EL1_DSSBS: u64 = 1 << 44;

/// This core's registers for [`decide`]. No firmware call.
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

/// `PSTATE.SSBS` = 0 and `SCTLR_EL1.DSSBS` = 0, or `ARCH_WORKAROUND_2(1)`.
/// Idempotent. boot.S has no conduit yet, so the boot CPU runs it again later.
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
        meltdown: p::MIT_MELTDOWN,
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
        let bits = [GUEST_EXIT_CLRBHB, GUEST_EXIT_SMC_WA3, GUEST_EXIT_SMC_WA1, GUEST_EXIT_LOOP_MASK];
        assert!(bits.iter().all(|b| bits.iter().filter(|o| *o & b != 0).count() == 1), "the fields overlap");
        assert!(BHB_LOOP_MAX as u64 <= GUEST_EXIT_LOOP_MASK);
    }

    #[test]
    fn guest_exit_calls_and_clears() {
        assert_eq!(guest_exit_word_with(BhbClear::Loop(8), true, true, 8), Some(GUEST_EXIT_SMC_WA1 | 8));
        assert_eq!(guest_exit_word_with(BhbClear::None, true, true, 0), Some(GUEST_EXIT_SMC_WA1));
        assert_eq!(guest_exit_word_with(BhbClear::Loop(8), false, false, 8), Some(8));
        assert_eq!(guest_exit_word_with(BhbClear::Loop(8), true, false, 8), None, "no EL3 behind an HVC conduit");
        assert_eq!(guest_exit_word_with(BhbClear::Loop(24), true, true, 8), None, "the clear is refused first");
    }

    #[test]
    fn el2_unrunnable_clear_refuses() {
        assert_eq!(BhbClear::Fw.guest_exit_word(false, 0), None, "no EL3 behind an HVC conduit");
        assert_eq!(BhbClear::Loop(24).guest_exit_word(false, 8), None, "a count below this core's");
        assert_eq!(BhbClear::Loop(8).guest_exit_word(false, 0), None);
        assert_eq!(BhbClear::Loop(8).guest_exit_word(false, GUEST_EXIT_LOOP_MASK + 1), None);
    }
}
