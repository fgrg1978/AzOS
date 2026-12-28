// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pinned to this tree's tables and to the safe, loop and firmware lists of Linux arch/arm64/kernel/proton-pack.c.

use crate::a64_mitigations::*;
use azos_arch_api::isa::ExtPolicy;

const fn all(p: ExtPolicy) -> Policies {
    Policies { spectre_v2: p, ssb: p, bhb: p, meltdown: p, bhb_safe_midr: 0 }
}
const PROBE: Policies = all(ExtPolicy::Probe);
const REQUIRE: Policies = all(ExtPolicy::Require);
const NEVER: Policies = all(ExtPolicy::Never);
const BHB_ONLY: Policies = Policies { bhb: ExtPolicy::Require, ..PROBE };

const CSV2: u64 = 1 << 56;
const CSV3: u64 = 1 << 60;
const SSBS: u64 = 1 << 4;
const ECBHB: u64 = 1 << 60;
const CLRBHB: u64 = 1 << 28;
const APPLE: u8 = 0x61;
const FW_STATES: [FwState; 4] = [FwState::Unasked, FwState::Absent, FwState::Offered, FwState::NotRequired];
const NOT_OFFERED: [FwState; 3] = [FwState::Unasked, FwState::Absent, FwState::NotRequired];
/// Named `Unknown`: the loop runs, and nobody says it is enough.
const LARGEST: (Verdict, BhbClear) = (Verdict::Unknown("a core on no list without ARCH_WORKAROUND_3: its loop count is a guess, the largest one"), BhbClear::Loop(BHB_LOOP_MAX));
const SAFE: (Verdict, BhbClear) = (NOT_AFFECTED, BhbClear::None);
const BY_FW: (Verdict, BhbClear) = (Verdict::Mitigated(Method::Kernel), BhbClear::Fw);
/// Cores on no list; a Qualcomm part under IMPL_ARM is no Kryo.
const UNLISTED: [(u8, u16); 3] = [(APPLE, 0x0), (APPLE, 0x1), (IMPL_ARM, KRYO_4XX_SILVER)];

fn arm(part: u16) -> Probe {
    Probe { implementer: IMPL_ARM, part, ..Probe::default() }
}

fn core(implementer: u8, part: u16) -> Probe {
    Probe { implementer, part, ..Probe::default() }
}

fn wa3(p: Probe, s: FwState) -> Probe {
    Probe { fw: Firmware { wa3: s, ..p.fw }, ..p }
}

fn bhb(p: &Probe, pol: &Policies) -> (Verdict, BhbClear) {
    let r = decide(p, pol);
    (r.bhb, r.bhb_clear)
}

fn is_vulnerable(v: Verdict) -> bool {
    v.open().is_some()
}

#[test]
fn the_in_order_cores_are_not_affected_by_any() {
    for part in [A35, A53, A55, A510] {
        let r = decide(&arm(part), &PROBE);
        assert_eq!((r.spectre_v2, r.ssb, r.bhb), (NOT_AFFECTED, NOT_AFFECTED, NOT_AFFECTED), "{part:#x}");
        assert!(!r.clear_ssbs && !r.fw_ssbd && r.bhb_clear == BhbClear::None);
        assert_eq!(wants(&arm(part), &PROBE), [false; 3], "a safe-list core asks the firmware nothing");
    }
}

#[test]
fn an_arm_part_number_is_not_another_implementers() {
    // 0xD03 under another implementer is not a Cortex-A53.
    assert!(is_vulnerable(decide(&core(IMPL_QCOM, A53), &PROBE).spectre_v2));
    assert_eq!(bhb_loop(IMPL_QCOM, A76), 0);
}

#[test]
fn a72_loops_8_branches() {
    let r = decide(&arm(A72), &PROBE);
    assert!(is_vulnerable(r.spectre_v2) && is_vulnerable(r.ssb));
    assert_eq!((r.bhb, r.bhb_clear), (Verdict::Mitigated(Method::Kernel), BhbClear::Loop(8)));
    assert_eq!(wants(&arm(A72), &PROBE), [true, true, false], "listed: the loop table answers, WORKAROUND_3 is not asked");
}

#[test]
fn the_bhb_loop_table_matches_the_linux_lists() {
    let lists: [(u8, &[(u8, u16)]); 6] = [
        (132, &[(IMPL_ARM, X3), (IMPL_ARM, V2)]),
        (38, &[(IMPL_ARM, A715), (IMPL_ARM, A720), (IMPL_ARM, A720AE)]),
        (32, &[
            (IMPL_ARM, A78), (IMPL_ARM, A78AE), (IMPL_ARM, A78C), (IMPL_ARM, X1), (IMPL_ARM, X1C),
            (IMPL_ARM, A710), (IMPL_ARM, X2), (IMPL_ARM, N2), (IMPL_ARM, V1), (IMPL_HISI, TSV110),
        ]),
        (24, &[(IMPL_ARM, A76), (IMPL_ARM, A76AE), (IMPL_ARM, A77), (IMPL_ARM, N1), (IMPL_QCOM, KRYO_4XX_GOLD), (IMPL_HISI, HIP09)]),
        (11, &[(IMPL_AMPERE, AMPERE1)]),
        (8, &[(IMPL_ARM, A72), (IMPL_ARM, A57)]),
    ];
    for (k, cores) in lists {
        for &(imp, part) in cores {
            assert_eq!(bhb_loop(imp, part), k, "{imp:#x}:{part:#x}");
            for s in FW_STATES {
                let p = wa3(core(imp, part), s);
                assert_eq!(bhb(&p, &PROBE), (Verdict::Mitigated(Method::Kernel), BhbClear::Loop(k)), "{imp:#x}:{part:#x} {s:?}");
                assert!(!wants(&p, &PROBE)[2], "a listed core is never asked WORKAROUND_3: {imp:#x}:{part:#x}");
            }
        }
    }
    assert_eq!(BHB_LOOP_MAX, 132, "the largest count of the lists");
    for part in [A35, A53, A55, A510, A520, A73, A75] {
        assert_eq!(bhb_loop(IMPL_ARM, part), 0, "{part:#x}");
    }
    for (imp, part) in [(IMPL_ARM, KRYO_4XX_GOLD), (IMPL_QCOM, V2), (IMPL_ARM, AMPERE1), (IMPL_QCOM, TSV110)] {
        assert_eq!(bhb_loop(imp, part), 0, "{imp:#x}:{part:#x} is under the wrong implementer");
    }
}

#[test]
fn a76_ssbs_and_24_branches() {
    let p = Probe { pfr1: SSBS, ..arm(A76) };
    let r = decide(&p, &PROBE);
    assert_eq!(r.ssb, Verdict::Mitigated(Method::Kernel));
    assert!(r.clear_ssbs && !r.fw_ssbd, "the bit is used, the firmware is not asked");
    assert_eq!((r.bhb, r.bhb_clear), (Verdict::Mitigated(Method::Kernel), BhbClear::Loop(24)));
    assert_eq!(wants(&p, &PROBE), [true, false, false]);
}

#[test]
fn csv2_ecbhb_and_clrbhb_come_from_the_id_registers() {
    let p = Probe { pfr0: CSV2, mmfr1: ECBHB, ..arm(A76) };
    let r = decide(&p, &PROBE);
    assert_eq!((r.spectre_v2, r.bhb, r.bhb_clear), (Verdict::Mitigated(Method::Hardware), Verdict::Mitigated(Method::Hardware), BhbClear::None));
    assert_eq!(wants(&p, &PROBE), [false, true, false]);
    assert_eq!(bhb(&Probe { isar2: CLRBHB, ..arm(N2) }, &PROBE), (Verdict::Mitigated(Method::Kernel), BhbClear::Insn));
    for (imp, part) in [(APPLE, 0x1), (IMPL_ARM, A73)] {
        let p = Probe { isar2: CLRBHB, ..core(imp, part) };
        assert_eq!(bhb(&p, &PROBE), (Verdict::Mitigated(Method::Kernel), BhbClear::Insn), "the insn needs no list: {imp:#x}:{part:#x}");
        assert!(!wants(&p, &PROBE)[2], "with clrbhb WORKAROUND_3 is not asked");
        assert!(!wants(&Probe { isar2: 0, mmfr1: ECBHB, ..p }, &PROBE)[2], "nor with ecbhb");
    }
    assert_eq!(bhb(&Probe { mmfr1: ECBHB, isar2: CLRBHB, ..arm(N2) }, &PROBE), (Verdict::Mitigated(Method::Hardware), BhbClear::None));
    // Every field reads as a nibble: a bit one position below does not count.
    let q = Probe { pfr0: CSV2 >> 1, pfr1: SSBS >> 1, mmfr1: ECBHB >> 1, isar2: CLRBHB >> 1, ..arm(A72) };
    assert!(!q.csv2() && !q.ssbs() && !q.ecbhb() && !q.clrbhb());
}

#[test]
fn unlisted_core_gets_largest_loop() {
    for (imp, part) in UNLISTED {
        let p = Probe { pfr0: CSV2, pfr1: SSBS, ..core(imp, part) };
        assert_eq!(bhb(&p, &PROBE), LARGEST, "{imp:#x}:{part:#x}");
        assert!(wants(&p, &PROBE)[2], "an unlisted core asks WORKAROUND_3");
        let csv2_2 = Probe { pfr0: 2 << 56, ..p };
        assert!(!csv2_2.csv2_3());
        assert_eq!(bhb(&csv2_2, &PROBE), LARGEST, "CSV2 == 2 is not CSV2_3");
        let csv2_3 = Probe { pfr0: 3 << 56, ..p };
        assert!(csv2_3.csv2_3());
        assert_eq!(bhb(&csv2_3, &PROBE), SAFE);
        assert!(!wants(&csv2_3, &PROBE)[2]);
    }
    for (imp, part) in [
        (IMPL_ARM, A35),
        (IMPL_ARM, A53),
        (IMPL_ARM, A55),
        (IMPL_ARM, A510),
        (IMPL_ARM, A520),
        (IMPL_BRCM, BRAHMA_B53),
        (IMPL_QCOM, KRYO_2XX_SILVER),
        (IMPL_QCOM, KRYO_3XX_SILVER),
        (IMPL_QCOM, KRYO_4XX_SILVER),
    ] {
        assert_eq!(bhb(&core(imp, part), &PROBE), SAFE, "{imp:#x}:{part:#x}");
        assert!(!wants(&core(imp, part), &PROBE)[2]);
    }
}

#[test]
fn unlisted_core_takes_offered_wa3() {
    for (imp, part) in UNLISTED {
        let p = Probe { pfr0: CSV2 | CSV3, pfr1: SSBS, ..core(imp, part) };
        for pol in [PROBE, REQUIRE, BHB_ONLY] {
            let r = decide(&wa3(p, FwState::Offered), &pol);
            assert_eq!((r.bhb, r.bhb_clear), BY_FW, "{imp:#x}:{part:#x}");
            assert_eq!(r.refusal(&pol), None, "{imp:#x}:{part:#x}");
        }
        for s in NOT_OFFERED {
            assert_eq!(bhb(&wa3(p, s), &PROBE), LARGEST, "{s:?} is no proof: {imp:#x}:{part:#x}");
            assert!(is_vulnerable(decide(&wa3(p, s), &BHB_ONLY).bhb), "{s:?} under require: {imp:#x}:{part:#x}");
        }
    }
}

#[test]
fn a73_needs_firmware_wa3() {
    for part in [A73, A75] {
        let p = Probe { pfr0: CSV2, pfr1: SSBS, ..arm(part) };
        assert!(wants(&p, &PROBE)[2], "{part:#x}");
        for s in NOT_OFFERED {
            let r = decide(&wa3(p, s), &PROBE);
            assert!(is_vulnerable(r.bhb) && r.bhb_clear == BhbClear::None, "{part:#x} {s:?}: {r:?}");
            let Verdict::Vulnerable(why) = r.bhb else { unreachable!() };
            assert!(why.contains("ARCH_WORKAROUND_3"), "{why}");
            assert_eq!(decide(&wa3(p, s), &BHB_ONLY).refusal(&BHB_ONLY).map(|f| f.symbol), Some("A64_MIT_BHB"));
        }
        for pol in [PROBE, BHB_ONLY] {
            let r = decide(&wa3(p, FwState::Offered), &pol);
            assert_eq!((r.bhb, r.bhb_clear), BY_FW, "{part:#x}");
            assert_eq!(r.refusal(&pol), None);
        }
        assert_eq!(bhb(&Probe { isar2: CLRBHB, ..p }, &PROBE), (Verdict::Mitigated(Method::Kernel), BhbClear::Insn));
    }
    assert_eq!(bhb(&core(IMPL_QCOM, A73), &PROBE), LARGEST, "0xD09 under another implementer is no A73");
}

#[test]
fn declared_safe_core_is_exact() {
    let apple0 = Policies { bhb_safe_midr: 0x6100_0000, ..PROBE };
    assert_eq!(bhb(&core(APPLE, 0x0), &apple0), SAFE);
    assert!(!wants(&core(APPLE, 0x0), &apple0)[2], "a declared core asks no WORKAROUND_3");
    assert_eq!(bhb(&core(APPLE, 0x1), &apple0), LARGEST, "another part of the same implementer");
    assert_eq!(bhb(&core(IMPL_ARM, 0x0), &apple0), LARGEST, "the same part of another implementer");
    for (imp, part) in [(APPLE, 0x0), (APPLE, 0x1), (IMPL_ARM, 0x0)] {
        assert_eq!(bhb(&core(imp, part), &PROBE), LARGEST, "0 declares no core: {imp:#x}:{part:#x}");
    }
    // A full MIDR_EL1 value: variant, architecture and revision are ignored.
    let a73 = Policies { bhb_safe_midr: 0x410F_D093, ..PROBE };
    assert_eq!(bhb(&arm(A73), &a73), SAFE);
    assert!(matches!(bhb(&arm(A75), &a73), (Verdict::Vulnerable(_), BhbClear::None)), "A75 is not the declared A73");
    assert_eq!(bhb(&arm(A72), &a73), (Verdict::Mitigated(Method::Kernel), BhbClear::Loop(8)));
    assert_eq!(bhb(&arm(A73), &Policies { bhb_safe_midr: 0x6100_0000, ..NEVER }), (Verdict::Off, BhbClear::None));
}

#[test]
fn firmware_decides_v2_and_ssb() {
    let wa = |wa1, wa2| Firmware { wa1, wa2, wa3: FwState::Unasked };
    let p = Probe { fw: wa(FwState::Absent, FwState::Offered), ..arm(A72) };
    let r = decide(&p, &PROBE);
    assert_eq!(r.ssb, Verdict::Mitigated(Method::Kernel));
    assert!(r.fw_ssbd && !r.clear_ssbs);
    let p = Probe { fw: wa(FwState::Offered, FwState::Offered), ..arm(A72) };
    let r = decide(&p, &PROBE);
    assert_eq!((r.spectre_v2, r.fw_v2, r.bhb_clear), (Verdict::Mitigated(Method::Kernel), true, BhbClear::Loop(8)), "the call and the loop");
    assert_eq!(decide(&p, &REQUIRE).refusal(&Policies { spectre_v2: ExtPolicy::Require, ..PROBE }), None);
    let r = decide(&arm(A72), &PROBE);
    let Verdict::Vulnerable(v2) = r.spectre_v2 else { panic!() };
    assert!(v2.contains("no ARCH_WORKAROUND_1"));
    let p = Probe { fw: wa(FwState::NotRequired, FwState::NotRequired), ..arm(A76) };
    let r = decide(&p, &PROBE);
    assert_eq!((r.spectre_v2, r.ssb), (NOT_AFFECTED, NOT_AFFECTED));
    assert!(!r.fw_ssbd);
    // WORKAROUND_1 and _2 never move BHB, on a listed, a firmware-only or an unlisted core.
    for p in [arm(A72), arm(A76), arm(N2), arm(A73), core(APPLE, 0x1), Probe { isar2: CLRBHB, ..arm(N2) }] {
        for pol in [PROBE, REQUIRE] {
            for (a, b) in FW_STATES.into_iter().flat_map(|a| FW_STATES.map(|b| (a, b))) {
                let pf = Probe { fw: wa(a, b), ..p };
                assert_eq!(bhb(&pf, &pol), bhb(&p, &pol), "{:#x}:{:#x} {a:?} {b:?}", p.implementer, p.part);
            }
        }
    }
    // A register bit wins over the firmware: SSBS is used, WORKAROUND_2 is not called.
    let p = Probe { pfr1: SSBS, fw: wa(FwState::Unasked, FwState::Offered), ..arm(A76) };
    let r = decide(&p, &PROBE);
    assert!(r.clear_ssbs && !r.fw_ssbd);
}

/// A call that flushes nothing must not count: with CSV2 the firmware answers for no workaround at all (TF-A has none for the A76).
#[test]
fn the_v2_call_runs_only_where_the_firmware_flushes() {
    let wa = |wa1, wa2| Firmware { wa1, wa2, wa3: FwState::Unasked };
    for a in FW_STATES {
        for part in [A72, A76, A73] {
            let with = Probe { pfr0: CSV2, fw: wa(a, FwState::Absent), ..arm(part) };
            let r = decide(&with, &PROBE);
            assert_eq!((r.spectre_v2, r.fw_v2), (Verdict::Mitigated(Method::Hardware), false), "{part:#x} {a:?}");
            let without = Probe { fw: wa(a, FwState::Absent), ..arm(part) };
            assert_eq!(decide(&without, &PROBE).fw_v2, a == FwState::Offered, "{part:#x} {a:?}");
            assert!(!decide(&without, &NEVER).fw_v2);
        }
        assert!(!decide(&Probe { fw: wa(a, FwState::Absent), ..arm(A53) }, &PROBE).fw_v2, "in order");
    }
    // WORKAROUND_3 at the same entries covers v2 too: one call, not two.
    let both = wa3(Probe { fw: wa(FwState::Offered, FwState::Absent), ..arm(A73) }, FwState::Offered);
    let r = decide(&both, &PROBE);
    assert_eq!((r.spectre_v2, r.fw_v2, r.bhb_clear), (Verdict::Mitigated(Method::Kernel), false, BhbClear::Fw));
}

/// The boot rows cannot run it: QEMU's PSCI has no SMCCC 1.1.
#[test]
fn the_v2_vectors_call_the_firmware_before_any_branch() {
    let s = include_str!("../../../../kernel/src/entry/aarch64/asm/trap_entry.S");
    let body = s.split(".macro EL0_V2_FW name, call").nth(1).and_then(|t| t.split(".endm").next()).expect("the macro");
    let ops: Vec<String> = body.lines()
        .map(|l| l.split("//").next().unwrap().split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect();
    let at = |op: &str| ops.iter().position(|l| l == op).unwrap_or_else(|| panic!("no `{op}` in {ops:?}"));
    let call = at("\\call #0");
    assert!(at("movz w0, #0x8000") < call && at("movk w0, #0x8000, lsl #16") < call, "x0 is not WORKAROUND_1");
    assert!(at("stp x2, x3, [sp, #16]") < call && call < at("ldp x2, x3, [sp, #16]"), "SMCCC 1.1 may clobber x2 and x3");
    assert!(call < at("cbz x0, 2f"), "the loop count is read after the call, and 0 skips the loop");
    assert!(ops[..call].iter().all(|l| !l.starts_with('b')), "a branch before the call");
    assert!(ops.len() <= 32, "a vector slot is 32 instructions: {}", ops.len());
}

#[test]
fn the_smccc_return_values_read_as_linux_reads_them() {
    use Workaround::*;
    assert_eq!(fw_state(Wa1, 0), FwState::Offered);
    assert_eq!(fw_state(Wa1, 1), FwState::NotRequired);
    assert_eq!(fw_state(Wa1, -1), FwState::Absent);
    assert_eq!(fw_state(Wa1, -2), FwState::Absent, "WORKAROUND_1 defines no NOT_REQUIRED");
    assert_eq!(fw_state(Wa2, 1), FwState::NotRequired);
    assert_eq!(fw_state(Wa2, -2), FwState::NotRequired);
    assert_eq!(fw_state(Wa2, -1), FwState::Absent);
    assert_eq!(fw_state(Wa3, 0), FwState::Offered);
    assert_eq!(fw_state(Wa3, 1), FwState::NotRequired);
    assert_eq!(fw_state(Wa3, -2), FwState::Absent, "Linux reads only 0 and 1 from WORKAROUND_3");
    assert_eq!((Wa1.fn_id(), Wa2.fn_id(), Wa3.fn_id()), (0x8000_8000, 0x8000_7FFF, 0x8000_3FFF));
}

#[test]
fn never_looks_at_nothing_and_asks_nothing() {
    for part in [A53, A72, A73, A76, N2] {
        let p = Probe { pfr1: SSBS, ..arm(part) };
        let r = decide(&p, &NEVER);
        assert_eq!((r.spectre_v2, r.ssb, r.bhb, r.meltdown, r.bhb_clear), (Verdict::Off, Verdict::Off, Verdict::Off, Verdict::Off, BhbClear::None));
        assert!(!r.clear_ssbs && !r.fw_ssbd, "n leaves PSTATE.SSBS as the firmware set it");
        assert_eq!(wants(&p, &NEVER), [false; 3]);
        assert_eq!(r.refusal(&NEVER), None);
    }
}

#[test]
fn require_refuses_what_stays_vulnerable_and_names_the_symbol() {
    let r = decide(&arm(A72), &REQUIRE);
    let f = r.refusal(&REQUIRE).expect("an A72 stays vulnerable");
    assert_eq!((f.name, f.symbol), ("spectre_v2", "A64_MIT_SPECTRE_V2"));
    assert_eq!(r.refusal(&PROBE), None);
    let ssb = Policies { ssb: ExtPolicy::Require, ..PROBE };
    let p = Probe { pfr1: SSBS, ..arm(A72) };
    assert_eq!(decide(&p, &ssb).refusal(&ssb), None);
    assert_eq!(decide(&arm(A72), &ssb).refusal(&ssb).map(|f| f.symbol), Some("A64_MIT_SSB"));
    // The Raspberry Pi 3 and a core with every bit boot under require.
    assert_eq!(decide(&arm(A53), &REQUIRE).refusal(&REQUIRE), None);
    let every = Probe { pfr0: CSV2 | CSV3, pfr1: SSBS, mmfr1: ECBHB, ..arm(A76) };
    assert_eq!(decide(&every, &REQUIRE).refusal(&REQUIRE), None);
}

#[test]
fn require_refuses_unlisted_core() {
    for (imp, part) in UNLISTED {
        let p = Probe { pfr0: CSV2, pfr1: SSBS, ..core(imp, part) };
        let r = decide(&p, &BHB_ONLY);
        assert!(is_vulnerable(r.bhb) && r.bhb_clear == BhbClear::Loop(BHB_LOOP_MAX), "{imp:#x}:{part:#x}: {r:?}");
        assert_eq!(r.refusal(&BHB_ONLY).map(|f| f.symbol), Some("A64_MIT_BHB"), "{imp:#x}:{part:#x}");
        let declared = Policies { bhb_safe_midr: (imp as u32) << 24 | (part as u32) << 4, ..REQUIRE };
        assert_eq!(bhb(&p, &declared), SAFE);
        let p = Probe { pfr0: CSV2 | CSV3, ..p };
        assert_eq!(decide(&p, &declared).refusal(&declared), None, "declared safe boots under require");
        let p = Probe { pfr0: 3 << 56 | CSV3, ..p };
        assert_eq!(decide(&p, &REQUIRE).refusal(&REQUIRE), None, "CSV2_3 boots under require");
    }
    for p in [
        Probe { pfr1: SSBS, ..arm(A72) },
        Probe { pfr0: CSV2, pfr1: SSBS, ..arm(V2) },
        Probe { pfr0: CSV2, pfr1: SSBS, ..core(IMPL_AMPERE, AMPERE1) },
        Probe { pfr0: CSV2, pfr1: SSBS, isar2: CLRBHB, ..core(APPLE, 0x1) },
    ] {
        assert_eq!(decide(&p, &BHB_ONLY).refusal(&BHB_ONLY), None, "{:#x}:{:#x}", p.implementer, p.part);
    }
}

/// Arm's notice names the Cortex-A75 alone for variant 3; the safe list is Linux's `kpti_safe_list`; CSV3 wins over both.
///
/// **Mutation.** Drop the `csv3()` arm: an A75 with CSV3 reads `vulnerable`, red. Return `NotAffected` for a core on no list:
/// the Apple and A76 rows without CSV3 read `not-affected`, red.
#[test]
fn meltdown_table_matches_the_arm_notice_and_linux() {
    let affected = arm(A75);
    let Verdict::Vulnerable(why) = decide(&affected, &PROBE).meltdown else { panic!("the A75 is affected") };
    assert!(why.contains("kernel"), "{why}");
    let safe: [(u8, u16); 15] = [
        (IMPL_ARM, A35), (IMPL_ARM, A53), (IMPL_ARM, A55), (IMPL_ARM, A57), (IMPL_ARM, A72), (IMPL_ARM, A73),
        (IMPL_BRCM, BRAHMA_B53), (IMPL_BRCM, BRCM_VULCAN), (IMPL_CAVIUM, THUNDERX2), (IMPL_HISI, TSV110),
        (IMPL_NVIDIA, CARMEL), (IMPL_QCOM, KRYO_2XX_GOLD), (IMPL_QCOM, KRYO_2XX_SILVER), (IMPL_QCOM, KRYO_3XX_SILVER),
        (IMPL_QCOM, KRYO_4XX_SILVER),
    ];
    for (imp, part) in safe {
        assert!(matches!(decide(&core(imp, part), &REQUIRE).meltdown, Verdict::NotAffected(_)), "{imp:#x}:{part:#x}");
        assert_eq!(decide(&core(imp, part), &REQUIRE).refusal(&Policies { meltdown: ExtPolicy::Require, ..PROBE }), None);
    }
    // No bit and no list: the later Arm cores, another implementer's A75 or A53, Apple.
    for (imp, part) in [(IMPL_ARM, A76), (IMPL_ARM, N1), (IMPL_ARM, A510), (IMPL_QCOM, A75), (IMPL_QCOM, A53), (APPLE, 0x1), (IMPL_ARM, KRYO_4XX_SILVER)] {
        assert!(matches!(decide(&core(imp, part), &PROBE).meltdown, Verdict::Unknown(_)), "{imp:#x}:{part:#x}");
    }
    for (imp, part) in [(IMPL_ARM, A75), (IMPL_ARM, A76), (APPLE, 0x1), (IMPL_QCOM, A75)] {
        let with = Probe { pfr0: CSV3, ..core(imp, part) };
        assert!(with.csv3());
        assert_eq!(decide(&with, &REQUIRE).meltdown, Verdict::NotAffected("ID_AA64PFR0_EL1.CSV3"), "{imp:#x}:{part:#x}");
        assert!(!Probe { pfr0: CSV3 >> 1, ..core(imp, part) }.csv3(), "CSV3 is the top nibble");
    }
    assert_eq!(decide(&affected, &NEVER).meltdown, Verdict::Off);
}

/// **Mutation.** Leave meltdown out of `refusal`: the A75 and the unknown core boot under require, red.
#[test]
fn require_refuses_an_affected_or_unknown_core_by_name() {
    let melt = Policies { meltdown: ExtPolicy::Require, ..PROBE };
    for p in [arm(A75), core(APPLE, 0x1), Probe { pfr0: CSV2, ..arm(A76) }] {
        let f = decide(&p, &melt).refusal(&melt).expect("refused");
        assert_eq!((f.name, f.symbol), ("meltdown", "A64_MIT_MELTDOWN"), "{:#x}:{:#x}", p.implementer, p.part);
        assert_eq!(decide(&p, &PROBE).refusal(&PROBE), None, "probe names it and boots");
    }
    let rows = decide(&arm(A75), &PROBE).rows();
    assert_eq!(rows.map(|r| r.0), ["spectre_v2", "ssb", "bhb", "meltdown"], "the open-defect bits are in this order");
    assert_eq!(azos_arch_api::vuln::open_mask(rows) & 1 << 3, 1 << 3, "a secondary A75 under a safe boot CPU is named exposed");
    assert_eq!(azos_arch_api::vuln::open_mask(decide(&arm(A53), &PROBE).rows()) & 1 << 3, 0);
}

#[test]
fn separation_requires_meltdown() {
    for (posture, want) in [("GENERAL", "PROBE"), ("HARDENED", "PROBE"), ("SEPARATION_STATIC", "REQUIRE")] {
        let line = format!("CONFIG_SECURITY_{posture}=y");
        let cfg = expanded(&format!("mit-meltdown-{posture}.config"), &[&line]);
        assert!(cfg.lines().any(|l| l == line), "{posture} took");
        assert!(cfg.contains(&format!("CONFIG_A64_MIT_MELTDOWN_{want}=y")), "{posture}: {want}");
        assert!(!cfg.contains("CONFIG_SECURITY_WEAKER_A64_MIT_MELTDOWN_REQUIRE=y"), "{posture}: its own default is not weaker");
    }
    let cfg = expanded("mit-meltdown-sep-probe.config", &["CONFIG_SECURITY_SEPARATION_STATIC=y", "CONFIG_A64_MIT_MELTDOWN_PROBE=y"]);
    assert!(cfg.contains("CONFIG_SECURITY_WEAKER_A64_MIT_MELTDOWN_REQUIRE=y"), "probe under Separation is named weaker");
}

const BUGS: [(&str, &str); 4] = [
    ("SPECTRE_V2", "MIT_SPECTRE_V2"),
    ("SSB", "MIT_SSB"),
    ("BHB", "MIT_BHB"),
    ("MELTDOWN", "MIT_MELTDOWN"),
];

fn read(rel: &str) -> String {
    std::fs::read_to_string(crate::repo().join(rel)).unwrap()
}

fn policy(cfg: &str, bug: &str) -> ExtPolicy {
    let on = |m: &str| cfg.lines().any(|l| l == format!("CONFIG_A64_MIT_{bug}_{m}=y"));
    ExtPolicy::from_kconfig(on("NEVER"), on("REQUIRE"))
}

fn expanded(name: &str, lines: &[&str]) -> String {
    let mut l = vec!["CONFIG_ARCH_AARCH64=y"];
    l.extend_from_slice(lines);
    std::fs::read_to_string(crate::mapping::expand(name, &l)).unwrap()
}

// covers: CONFIG_A64_MIT_MELTDOWN_PROBE test
#[test]
fn each_bug_is_a_never_probe_require_choice_defaulting_to_probe() {
    let cfg = expanded("mit-default.config", &[]);
    for (bug, _) in BUGS {
        for m in ["NEVER", "PROBE", "REQUIRE"] {
            let sym = format!("A64_MIT_{bug}_{m}");
            assert!(read("config/axes/Kconfig.security").contains(&format!("config {sym}\n")), "{sym} is declared");
        }
        assert!(cfg.contains(&format!("CONFIG_A64_MIT_{bug}_PROBE=y")), "{bug}: probe is the default");
        assert_eq!(policy(&cfg, bug), ExtPolicy::Probe);
    }
}

#[test]
fn a_choice_reaches_the_policy_the_boot_reads() {
    let cfg = expanded("mit-require.config", &["CONFIG_A64_MIT_SSB_REQUIRE=y", "CONFIG_A64_MIT_BHB_NEVER=y"]);
    assert_eq!(policy(&cfg, "SPECTRE_V2"), ExtPolicy::Probe, "a choice touches only its own bug");
    assert_eq!(policy(&cfg, "SSB"), ExtPolicy::Require);
    assert_eq!(policy(&cfg, "BHB"), ExtPolicy::Never);
    assert!(!cfg.contains("CONFIG_A64_MIT_SSB_PROBE=y"), "one member of a choice at a time");
}

/// Mutant `a64-meltdown-answers-crossed`.
// covers: CONFIG_A64_MIT_MELTDOWN_NEVER test
// covers: CONFIG_A64_MIT_MELTDOWN_REQUIRE test
#[test]
fn arch_api_reads_the_same_symbols_the_kconfig_declares() {
    let isa = read("arch/api/src/isa.rs");
    for (bug, konst) in BUGS {
        let want = format!("pub const {konst}: ExtPolicy = ext_policy!(A64_MIT_{bug}_NEVER, A64_MIT_{bug}_REQUIRE);");
        assert!(isa.contains(&want), "{want}");
    }
}

/// The two choices of the other ISAs whose answer a boot reads by `ext_policy!`: the default, and what each answer reads as.
/// Mutants `x86-isolate-answers-crossed`, `x86-isolate-off-by-default`, `rv-ipi-imsic-answers-crossed`, `rv-ipi-imsic-on-by-default`.
// covers: CONFIG_X86_ISOLATE_KERNEL_NEVER test
// covers: CONFIG_X86_ISOLATE_KERNEL_AUTO test
// covers: CONFIG_RV_IPI_IMSIC_NEVER test
// covers: CONFIG_RV_IPI_IMSIC_PROBE test
// covers: CONFIG_RV_IPI_IMSIC_REQUIRE test
#[test]
fn choice_answers_reach_boot() {
    let isa = read("arch/api/src/isa.rs");
    for (arch, option, konst, answers, by_default) in [
        ("X86_64", "X86_ISOLATE_KERNEL", "ISOLATE_KERNEL", ["NEVER", "AUTO", "ALWAYS"], ExtPolicy::Probe),
        ("RISCV64", "RV_IPI_IMSIC", "IPI_IMSIC", ["NEVER", "PROBE", "REQUIRE"], ExtPolicy::Never),
    ] {
        let [never, _, require] = answers;
        let wired = format!("pub const {konst}: ExtPolicy = ext_policy!({option}_{never}, {option}_{require});");
        assert!(isa.contains(&wired), "{wired}");
        let boots_with = |answer: &str| {
            let lines = [format!("CONFIG_ARCH_{arch}=y"), format!("CONFIG_{option}_{answer}=y")];
            let given = if answer.is_empty() { 1 } else { 2 };
            let lines: Vec<&str> = lines[..given].iter().map(String::as_str).collect();
            let cfg = std::fs::read_to_string(crate::mapping::expand(&format!("answer-{option}-{answer}.config"), &lines)).unwrap();
            let on = |a: &str| cfg.lines().any(|l| l == format!("CONFIG_{option}_{a}=y"));
            assert_eq!(answers.iter().filter(|a| on(a)).count(), 1, "{option} {answer}: one answer");
            ExtPolicy::from_kconfig(on(never), on(require))
        };
        assert_eq!(boots_with(""), by_default, "{option}: the default");
        assert_eq!(answers.map(boots_with), [ExtPolicy::Never, ExtPolicy::Probe, ExtPolicy::Require], "{option}");
    }
}

#[test]
fn the_aarch64_choices_exist_on_aarch64_only() {
    for arch in ["CONFIG_ARCH_X86_64=y", "CONFIG_ARCH_RISCV64=y"] {
        let name = format!("mit-{}.config", &arch[12..arch.len() - 2]);
        let cfg = std::fs::read_to_string(crate::mapping::expand(&name, &[arch])).unwrap();
        assert!(!cfg.contains("A64_MIT_"), "{arch}");
    }
}
