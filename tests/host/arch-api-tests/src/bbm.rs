// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `--features a64-id-canary` turns the level-2 check into `>= 1`.

use crate::aarch64_cpu::features::{BbmSurvey, IdRegs};
use azos_arch_api::PTE_BBM_PARK;

fn mmfr2(v: u64) -> IdRegs {
    IdRegs { mmfr2: v, ..IdRegs::default() }
}

#[test]
fn level_2_lets_a_block_change_without_bbm() {
    assert!(mmfr2(2 << 52).bbm_level2());
}

#[test]
fn a_larger_level_still_counts() {
    assert!(mmfr2(3 << 52).bbm_level2());
    assert!(mmfr2(0xF << 52).bbm_level2());
}

#[test]
fn level_0_needs_bbm() {
    // Cortex-A53, A72 and A76 report 0.
    assert!(!mmfr2(0).bbm_level2());
}

/// Level 1 still allows a TLB conflict abort, which is what the gate avoids.
#[test]
fn level_1_is_not_enough() {
    assert!(!mmfr2(1 << 52).bbm_level2());
}

#[test]
fn neighbouring_fields_do_not_leak_into_bbm() {
    // EVT [59:56] and E0PD [63:60] sit above BBM; bits below 52 are other fields.
    assert!(!mmfr2(!(0xF << 52)).bbm_level2());
    assert!(!mmfr2(0xF << 56).bbm_level2());
    assert!(!mmfr2(0xF << 60).bbm_level2());
    assert!(!mmfr2(0x0000_0000_FFFF_FFFF).bbm_level2());
    assert!(!mmfr2(0x000F_FFFF_FFFF_FFFF).bbm_level2(), "bits 51:0 leaked into BBM");
}

#[test]
fn another_register_does_not_leak_into_bbm() {
    let all_but = IdRegs { isar0: u64::MAX, isar1: u64::MAX, pfr0: u64::MAX, pfr1: u64::MAX,
                           mmfr1: u64::MAX, mmfr2: 0, isar2: u64::MAX, dfr0: u64::MAX, mmfr3: u64::MAX };
    assert!(!all_but.bbm_level2());
}

#[test]
fn the_probe_does_not_move_its_neighbours() {
    let r = mmfr2(2 << 52);
    assert!(!r.e0pd() && !r.pan() && !r.sve() && !r.tlbirange() && !r.wfxt() && !r.pmuv3());
}

#[test]
fn before_boot_says_how_many_cpus_the_answer_is_yes() {
    let s = BbmSurvey::new();
    assert!(s.needs_bbm());
    s.note(0, true);
    assert!(s.needs_bbm());
}

#[test]
fn every_cpu_with_level_2_means_no_break() {
    let s = BbmSurvey::new();
    s.note(0, true);
    s.note(1, true);
    s.expect(2);
    assert!(!s.needs_bbm());
}

#[test]
fn a_cpu_that_has_not_noted_itself_yet_keeps_the_break() {
    // CPU 2 has not noted itself, so a block made now meets whatever it is.
    let s = BbmSurvey::new();
    s.note(0, true);
    s.expect(3);
    s.note(1, true);
    assert!(s.needs_bbm());
    s.note(2, true);
    assert!(!s.needs_bbm());
}

#[test]
fn a_cpu_noting_itself_twice_is_one_cpu() {
    let s = BbmSurvey::new();
    s.expect(2);
    s.note(0, true);
    s.note(0, true);
    assert!(s.needs_bbm());
}

#[test]
fn one_weak_cpu_among_strong_ones_decides() {
    let a = BbmSurvey::new();
    a.expect(3);
    a.note(0, true);
    a.note(1, false);
    a.note(2, true);
    assert!(a.needs_bbm());
    let b = BbmSurvey::new();
    b.expect(2);
    b.note(0, false);
    b.note(1, true);
    assert!(b.needs_bbm());
}

#[test]
fn the_park_word_is_not_valid_and_not_empty() {
    use crate::aarch64_mmu as m;
    assert!(!m::is_valid(PTE_BBM_PARK), "the hardware must fault on it");
    assert_ne!(PTE_BBM_PARK, m::empty(), "a walker that builds over empty must not take it");
}
