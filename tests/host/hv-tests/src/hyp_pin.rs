// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pin's decode and numbers (crates/core/hyp-mon/src/arch/sysreg.rs): which
//! trapped register is which, which writes are refused, the `HFGWTR_EL2` and
//! `HCR_EL2` bits, and the `ESR_EL2` word the vector's fast path matches.
//!
//! WHY. The vector compares the whole syndrome against one constant and the
//! arming writes two registers by bit position: one place off, and either
//! every context switch takes the slow path or the pin traps the wrong register
//! (or none), with nothing to say so until a kernel runs under it.

#[allow(dead_code)]
#[path = "../../../../crates/core/hyp-mon/src/arch/sysreg.rs"]
mod sysreg;

use sysreg::*;

/// The `ESR_EL2` of `MSR <reg>, X<rt>` from a 32-bit instruction at EL1.
fn msr(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64, rt: u64) -> u64 {
    0x18 << 26 | 1 << 25 | op0 << 20 | op2 << 17 | op1 << 14 | crn << 10 | rt << 5 | crm << 1
}

fn reg_of_msr(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> Option<Reg> {
    reg_of(&sysreg_trap(msr(op0, op1, crn, crm, op2, 7)).unwrap())
}

#[test]
fn every_trapped_register_is_named_by_its_architected_encoding() {
    // Linux's `sys_reg(op0, op1, crn, crm, op2)` for each EL1 register.
    assert_eq!(reg_of_msr(3, 0, 1, 0, 0), Some(Reg::Sctlr));
    assert_eq!(reg_of_msr(3, 0, 2, 0, 0), Some(Reg::Ttbr0));
    assert_eq!(reg_of_msr(3, 0, 2, 0, 1), Some(Reg::Ttbr1));
    assert_eq!(reg_of_msr(3, 0, 2, 0, 2), Some(Reg::Tcr));
    assert_eq!(reg_of_msr(3, 0, 5, 1, 0), Some(Reg::Afsr0));
    assert_eq!(reg_of_msr(3, 0, 5, 1, 1), Some(Reg::Afsr1));
    assert_eq!(reg_of_msr(3, 0, 5, 2, 0), Some(Reg::Esr));
    assert_eq!(reg_of_msr(3, 0, 6, 0, 0), Some(Reg::Far));
    assert_eq!(reg_of_msr(3, 0, 10, 2, 0), Some(Reg::Mair));
    assert_eq!(reg_of_msr(3, 0, 10, 3, 0), Some(Reg::Amair));
    assert_eq!(reg_of_msr(3, 0, 13, 0, 1), Some(Reg::ContextId));
    // The EL12 aliases (Op1 5) and a neighbour of TTBR1 are none of them.
    assert_eq!(reg_of_msr(3, 5, 2, 0, 1), None);
    assert_eq!(reg_of_msr(3, 0, 2, 0, 3), None);
    assert_eq!(reg_of_msr(2, 0, 1, 0, 0), None);
}

#[test]
fn only_the_three_registers_the_kernel_never_writes_after_boot_are_refused() {
    for r in [Reg::Sctlr, Reg::Tcr, Reg::Ttbr1] {
        assert!(refused(r), "{r:?}");
    }
    // The user half switches on every context switch; the rest TVM drags in
    // are carried out unchanged.
    for r in [Reg::Ttbr0, Reg::Afsr0, Reg::Afsr1, Reg::Esr, Reg::Far, Reg::Mair, Reg::Amair, Reg::ContextId] {
        assert!(!refused(r), "{r:?}");
    }
}

#[test]
fn the_encoding_a_record_carries_is_linuxs_sys_reg() {
    let t = |op0, op1, crn, crm, op2| sysreg_trap(msr(op0, op1, crn, crm, op2, 0)).unwrap();
    // SYS_SCTLR_EL1, SYS_TTBR1_EL1, SYS_TCR_EL1: sys_reg(3, 0, 1|2, 0, 0|1|2).
    assert_eq!(encoding(&t(3, 0, 1, 0, 0)), 3 << 19 | 1 << 12);
    assert_eq!(encoding(&t(3, 0, 2, 0, 1)), 3 << 19 | 2 << 12 | 1 << 5);
    assert_eq!(encoding(&t(3, 0, 2, 0, 2)), 3 << 19 | 2 << 12 | 2 << 5);
}

#[test]
fn a_write_decodes_with_its_source_register_and_a_read_is_a_read() {
    let w = sysreg_trap(msr(3, 0, 2, 0, 1, 19)).unwrap();
    assert!(!w.read);
    assert_eq!(w.rt, 19);
    let r = sysreg_trap(msr(3, 0, 2, 0, 1, 19) | 1).unwrap();
    assert!(r.read);
    assert!(sysreg_trap(0x16 << 26).is_none(), "an HVC is no register access");
}

#[test]
fn the_fine_grained_trap_bits_are_the_architected_positions() {
    // HFGWTR_EL2 (Linux arch/arm64/tools/sysreg): SCTLR_EL1 29, TCR_EL1 32, TTBR1_EL1 37.
    assert_eq!(HFGWTR_SCTLR_EL1, 1 << 29);
    assert_eq!(HFGWTR_TCR_EL1, 1 << 32);
    assert_eq!(HFGWTR_TTBR1_EL1, 1 << 37);
    assert_eq!(HFGWTR_PIN, 1 << 29 | 1 << 32 | 1 << 37);
    assert_eq!(HFGWTR_PIN & (1 << 36), 0, "TTBR0_EL1 (bit 36) must not trap: a context switch writes it");
    // HCR_EL2.TVM is bit 26.
    assert_eq!(HCR_TVM, 1 << 26);
}

#[test]
fn fgt_is_read_from_bits_59_to_56_of_mmfr0() {
    assert!(!has_fgt(0));
    assert!(!has_fgt(!(0xf << 56)));
    assert!(has_fgt(1 << 56));
    assert!(has_fgt(2 << 56));
    assert!(!has_fgt(0x1 << 55 | 0x1 << 60), "neighbouring fields are not FGT");
}

#[test]
fn the_vectors_constant_is_a_ttbr0_write_with_any_source_register() {
    for rt in 0..32u64 {
        assert_eq!(msr(3, 0, 2, 0, 0, rt) & !RT_MASK, TTBR0_WRITE_ESR, "x{rt}");
    }
    assert_eq!(TTBR0_WRITE_ESR, 0x6230_0800);
    // The same syndrome for any other register, or a read, or a 16-bit
    // instruction, is another word.
    for other in [msr(3, 0, 2, 0, 1, 0), msr(3, 0, 1, 0, 0, 0), msr(3, 0, 2, 0, 0, 0) | 1, msr(3, 0, 2, 0, 0, 0) & !(1 << 25)] {
        assert_ne!(other & !RT_MASK, TTBR0_WRITE_ESR, "{other:#x}");
    }
}

fn open_for(dfr0: u64, pfr1: u64, mmfr3: u64) -> Fgt {
    fgt_open(&IdRegs { dfr0, pfr1, mmfr3 })
}

#[test]
fn a_core_with_none_of_the_features_traps_nothing_that_is_not_there() {
    let f = open_for(0, 0, 0);
    assert_eq!((f.hfgrtr, f.hfgwtr, f.hfgitr, f.hdfgrtr, f.hdfgwtr), (0, 0, 0, 0, 0));
}

#[test]
fn each_feature_opens_the_registers_it_adds_and_only_those() {
    // Positions: Linux arch/arm64/tools/sysreg, HFGxTR_EL2 / HFGITR_EL2 / HDFGxTR_EL2.
    let sme = open_for(0, 1 << 24, 0);
    assert_eq!(sme.hfgrtr, 1 << 55 | 1 << 54, "nTPIDR2_EL0, nSMPRI_EL1");
    assert_eq!(sme.hfgwtr, sme.hfgrtr, "reads and writes take the same bits");
    let pie = open_for(0, 0, 1 << 8);
    assert_eq!(pie.hfgrtr, 1 << 58 | 1 << 57, "nPIR_EL1, nPIRE0_EL1");
    let poe = open_for(0, 0, 1 << 16);
    assert_eq!(poe.hfgrtr, 1 << 59, "nPOR_EL0");
    let gcs = open_for(0, 1 << 44, 0);
    assert_eq!(gcs.hfgrtr, 1 << 53 | 1 << 52, "nGCS_EL1, nGCS_EL0");
    for f in [sme, pie, poe, gcs] {
        assert_eq!((f.hfgitr, f.hdfgrtr, f.hdfgwtr), (0, 0, 0));
    }
    let brbe = open_for(1 << 52, 0, 0);
    assert_eq!(brbe.hfgitr, 1 << 56 | 1 << 55, "nBRBIALL, nBRBINJ");
    assert_eq!(brbe.hdfgrtr, 1 << 61 | 1 << 60 | 1 << 59, "nBRBDATA, nBRBCTL, nBRBIDR");
    assert_eq!(brbe.hdfgwtr, 1 << 61 | 1 << 60, "nBRBDATA, nBRBCTL: BRBIDR has no write");
    assert_eq!(brbe.hfgrtr, 0);
}

#[test]
fn spe_opens_pmsnevfr_from_version_1p2_up() {
    assert_eq!(open_for(2 << 32, 0, 0).hdfgrtr, 0, "v1p1");
    assert_eq!(open_for(3 << 32, 0, 0).hdfgrtr, 1 << 62, "v1p2");
    assert_eq!(open_for(3 << 32, 0, 0).hdfgwtr, 1 << 62);
    assert_eq!(open_for(6 << 32, 0, 0).hdfgrtr, 1 << 62, "later versions keep it");
}

#[test]
fn a_neighbouring_field_opens_nothing() {
    // PMUVer (bits 11:8) of DFR0, MTE (11:8) of PFR1, S1POE's neighbour in MMFR3.
    assert_eq!(open_for(0xf << 8, 0xf << 8, 0xf << 20), open_for(0, 0, 0));
}

#[test]
fn the_el2_sctlr_is_written_whole_with_its_res1_bits_and_the_three_enables() {
    // Linux's SCTLR_EL2_RES1 for E2H=0, plus M, C and I.
    assert_eq!(SCTLR_EL2_RES1, 0x30c5_0830);
    assert_eq!(SCTLR_EL2_INIT, 0x30c5_0830 | 1 | 1 << 2 | 1 << 12);
    for (name, bit) in [("EE", 25), ("WXN", 19), ("A", 1), ("SA", 3)] {
        assert_eq!(SCTLR_EL2_INIT & 1 << bit, 0, "{name} stays clear: reset leaves it unknown");
    }
}

fn reflected(spsr: u64, is_instr: bool) -> (u64, u64) {
    let (off, esr) = reflect_target(spsr, is_instr);
    (off, esr >> 26)
}

#[test]
fn a_stage2_abort_is_reflected_to_the_vector_of_the_aborted_el() {
    // M[3:0]: 0 = EL0t, 4 = EL1t, 5 = EL1h; M[4] = AArch32.
    assert_eq!(reflected(0b0_0101, false), (0x200, 0x25), "EL1h data abort: current EL, SPx");
    assert_eq!(reflected(0b0_0101, true), (0x200, 0x21));
    assert_eq!(reflected(0b0_0100, false), (0x000, 0x25), "EL1t: current EL, SP0");
    assert_eq!(reflected(0b0_0000, false), (0x400, 0x24), "EL0 data abort: lower EL, AArch64");
    assert_eq!(reflected(0b0_0000, true), (0x400, 0x20), "EL0 instruction abort");
    assert_eq!(reflected(0b1_0000, false), (0x600, 0x24), "EL0 AArch32");
    assert_eq!(reflect_target(0, false).1 & 0x3f, 0b001111, "a permission fault");
}
