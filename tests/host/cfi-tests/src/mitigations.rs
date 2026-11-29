// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pinned to this tree's tables and to the safe, loop and firmware lists of Linux arch/arm64/kernel/proton-pack.c.

use crate::a64_mitigations::*;
use azos_arch_api::isa::ExtPolicy;

const fn all(p: ExtPolicy) -> Policies {
    Policies { spectre_v2: p, ssb: p, bhb: p, bhb_safe_midr: 0 }
}
const PROBE: Policies = all(ExtPolicy::Probe);
const REQUIRE: Policies = all(ExtPolicy::Require);
const NEVER: Policies = all(ExtPolicy::Never);
const BHB_ONLY: Policies = Policies { bhb: ExtPolicy::Require, ..PROBE };

const CSV2: u64 = 1 << 56;
const SSBS: u64 = 1 << 4;
const ECBHB: u64 = 1 << 60;
const CLRBHB: u64 = 1 << 28;
const APPLE: u8 = 0x61;
const FW_STATES: [FwState; 4] = [FwState::Unasked, FwState::Absent, FwState::Offered, FwState::NotRequired];
const NOT_OFFERED: [FwState; 3] = [FwState::Unasked, FwState::Absent, FwState::NotRequired];
const LARGEST: (Verdict, BhbClear) = (Verdict::Mitigated, BhbClear::Loop(BHB_LOOP_MAX));
const SAFE: (Verdict, BhbClear) = (Verdict::NotAffected, BhbClear::None);
const BY_FW: (Verdict, BhbClear) = (Verdict::Mitigated, BhbClear::Fw);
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
    matches!(v, Verdict::Vulnerable(_))
}

#[test]
fn the_in_order_cores_are_not_affected_by_any() {
    for part in [A35, A53, A55, A510] {
        let r = decide(&arm(part), &PROBE);
        assert_eq!((r.spectre_v2, r.ssb, r.bhb), (Verdict::NotAffected, Verdict::NotAffected, Verdict::NotAffected), "{part:#x}");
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
    assert_eq!((r.bhb, r.bhb_clear), (Verdict::Mitigated, BhbClear::Loop(8)));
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
                assert_eq!(bhb(&p, &PROBE), (Verdict::Mitigated, BhbClear::Loop(k)), "{imp:#x}:{part:#x} {s:?}");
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
    assert_eq!(r.ssb, Verdict::Mitigated);
    assert!(r.clear_ssbs && !r.fw_ssbd, "the bit is used, the firmware is not asked");
    assert_eq!((r.bhb, r.bhb_clear), (Verdict::Mitigated, BhbClear::Loop(24)));
    assert_eq!(wants(&p, &PROBE), [true, false, false]);
}

#[test]
fn csv2_ecbhb_and_clrbhb_come_from_the_id_registers() {
    let p = Probe { pfr0: CSV2, mmfr1: ECBHB, ..arm(A76) };
    let r = decide(&p, &PROBE);
    assert_eq!((r.spectre_v2, r.bhb, r.bhb_clear), (Verdict::Hardware, Verdict::Hardware, BhbClear::None));
    assert_eq!(wants(&p, &PROBE), [false, true, false]);
    assert_eq!(bhb(&Probe { isar2: CLRBHB, ..arm(N2) }, &PROBE), (Verdict::Mitigated, BhbClear::Insn));
    for (imp, part) in [(APPLE, 0x1), (IMPL_ARM, A73)] {
        let p = Probe { isar2: CLRBHB, ..core(imp, part) };
        assert_eq!(bhb(&p, &PROBE), (Verdict::Mitigated, BhbClear::Insn), "the insn needs no list: {imp:#x}:{part:#x}");
        assert!(!wants(&p, &PROBE)[2], "with clrbhb WORKAROUND_3 is not asked");
        assert!(!wants(&Probe { isar2: 0, mmfr1: ECBHB, ..p }, &PROBE)[2], "nor with ecbhb");
    }
    assert_eq!(bhb(&Probe { mmfr1: ECBHB, isar2: CLRBHB, ..arm(N2) }, &PROBE), (Verdict::Hardware, BhbClear::None));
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
        let p = Probe { pfr0: CSV2, pfr1: SSBS, ..core(imp, part) };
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
        assert_eq!(bhb(&Probe { isar2: CLRBHB, ..p }, &PROBE), (Verdict::Mitigated, BhbClear::Insn));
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
    assert_eq!(bhb(&arm(A72), &a73), (Verdict::Mitigated, BhbClear::Loop(8)));
    assert_eq!(bhb(&arm(A73), &Policies { bhb_safe_midr: 0x6100_0000, ..NEVER }), (Verdict::Off, BhbClear::None));
}

#[test]
fn firmware_decides_v2_and_ssb() {
    let wa = |wa1, wa2| Firmware { wa1, wa2, wa3: FwState::Unasked };
    let p = Probe { fw: wa(FwState::Absent, FwState::Offered), ..arm(A72) };
    let r = decide(&p, &PROBE);
    assert_eq!(r.ssb, Verdict::Mitigated);
    assert!(r.fw_ssbd && !r.clear_ssbs);
    // Offered but not issued at EL0 entry stays a gap.
    let p = Probe { fw: wa(FwState::Offered, FwState::Offered), ..arm(A72) };
    let r = decide(&p, &PROBE);
    let Verdict::Vulnerable(v2) = r.spectre_v2 else { panic!("{r:?}") };
    assert!(v2.contains("offers ARCH_WORKAROUND_1"));
    let r = decide(&arm(A72), &PROBE);
    let Verdict::Vulnerable(v2) = r.spectre_v2 else { panic!() };
    assert!(v2.contains("no ARCH_WORKAROUND_1"));
    let p = Probe { fw: wa(FwState::NotRequired, FwState::NotRequired), ..arm(A76) };
    let r = decide(&p, &PROBE);
    assert_eq!((r.spectre_v2, r.ssb), (Verdict::NotAffected, Verdict::NotAffected));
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
        assert_eq!((r.spectre_v2, r.ssb, r.bhb, r.bhb_clear), (Verdict::Off, Verdict::Off, Verdict::Off, BhbClear::None));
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
    let every = Probe { pfr0: CSV2, pfr1: SSBS, mmfr1: ECBHB, ..arm(A76) };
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
        assert_eq!(decide(&p, &declared).refusal(&declared), None, "declared safe boots under require");
        let p = Probe { pfr0: 3 << 56, ..p };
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

const BUGS: [(&str, &str); 3] = [
    ("SPECTRE_V2", "MIT_SPECTRE_V2"),
    ("SSB", "MIT_SSB"),
    ("BHB", "MIT_BHB"),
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

#[test]
fn arch_api_reads_the_same_symbols_the_kconfig_declares() {
    let isa = read("arch/api/src/isa.rs");
    for (bug, konst) in BUGS {
        let want = format!("pub const {konst}: ExtPolicy = ext_policy!(A64_MIT_{bug}_NEVER, A64_MIT_{bug}_REQUIRE);");
        assert!(isa.contains(&want), "{want}");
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
