// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The machine-check record and the CPUID gates of `ext/mce.rs`: what the
//! #MC handler leaves, and when it may read IA32_MCG_STATUS.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::mce::{can_leave, has_mce, has_mcg_status, mcg, st, storm, Bank, Caps, CheckStacks, Grade, Met, Record, Rendezvous, Seen};
use super::x86_features::{CpuIdent, Vendor};

#[test]
fn a_check_is_recorded_with_its_registers_and_counted() {
    let r = Record::new();
    assert_eq!(r.seen(), Seen::default());
    assert_eq!(r.note(2, 0xffff_8000_0010_0000, 0x08, 0x46, 0x5), 1);
    assert_eq!(
        r.seen(),
        Seen { count: 1, cpu: 2, rip: 0xffff_8000_0010_0000, cs: 0x08, rflags: 0x46, mcg_status: 0x5 }
    );
}

#[test]
fn a_second_check_overwrites_the_fields_and_counts() {
    let r = Record::new();
    r.note(0, 1, 2, 3, 4);
    assert_eq!(r.note(1, 5, 6, 7, 8), 2);
    let s = r.seen();
    assert_eq!((s.count, s.cpu, s.rip, s.mcg_status), (2, 1, 5, 8));
}

#[test]
fn mcg_status_is_read_only_with_both_mce_and_mca() {
    assert!(has_mce(1 << 7));
    assert!(!has_mce(1 << 14));
    assert!(has_mcg_status((1 << 7) | (1 << 14)));
    assert!(!has_mcg_status(1 << 7), "MCE without MCA has no MCG_STATUS: a read would #GP in the handler");
    assert!(!has_mcg_status(1 << 14));
}

const SER: u64 = 1 << 24;
const HERE: u64 = mcg::RIPV | mcg::EIPV | mcg::MCIP;

fn ident(vendor: Vendor, family: u16, model: u16) -> CpuIdent {
    CpuIdent { vendor, family, model, stepping: 0 }
}

fn intel(cap: u64) -> Caps {
    Caps::decode(cap | 10, 0, ident(Vendor::Intel, 6, 0xBE))
}

fn amd(e7_ebx: u32) -> Caps {
    Caps::decode(23, e7_ebx, ident(Vendor::Amd, 0x19, 0x61))
}

/// SDM vol. 3B, the table of uncorrected recoverable errors. **Mutation.** Drop any arm of `Caps::grade`: red.
#[test]
fn intel_grades_follow_the_table() {
    let c = intel(SER);
    let uc = st::VAL | st::UC | st::EN;
    let data = uc | st::S | st::AR | st::ADDRV | st::MISCV | 0x134;
    for (status, mcg_status, want) in [
        (0, HERE, Grade::Empty),
        (st::UC | st::PCC, HERE, Grade::Empty),
        (st::VAL | 0x90, HERE, Grade::Corrected),
        (st::VAL | st::OVER | 0x90, HERE, Grade::Corrected),
        (uc | st::PCC, HERE, Grade::Fatal),
        (uc, HERE, Grade::Deferred),
        (uc | st::S | 0xC0, HERE, Grade::Deferred),
        (uc | st::AR, HERE, Grade::Fatal),
        (data, HERE, Grade::Consumed),
        (data & !0xffff | 0x150, HERE, Grade::Consumed),
        (data & !0xffff | 0x151, HERE, Grade::Fatal),
        (data | st::OVER, HERE, Grade::Fatal),
        (data, mcg::EIPV | mcg::MCIP, Grade::Consumed),
        // The other thread of the core sees the bank too, and did not meet the error.
        (data, mcg::RIPV | mcg::MCIP, Grade::Elsewhere),
        // Logged, not what raised the check.
        (data & !st::EN, HERE, Grade::Deferred),
    ] {
        assert_eq!(c.grade(status, mcg_status), want, "{status:#x} {mcg_status:#x}");
    }
    // Without software error recovery the class bits mean nothing.
    assert_eq!(intel(0).grade(data, HERE), Grade::Fatal);
}

#[test]
fn amd_recovers_only_with_succor() {
    let uc = st::VAL | st::UC | st::EN;
    assert_eq!(amd(0).grade(uc, HERE), Grade::Fatal);
    assert_eq!(amd(2).grade(uc, HERE), Grade::Consumed);
    assert_eq!(amd(2).grade(uc | st::OVER, HERE), Grade::Fatal, "a lost error may have been worse");
    assert_eq!(amd(3).grade(uc | st::OVER, HERE), Grade::Consumed);
    assert_eq!(amd(3).grade(uc | st::PCC, HERE), Grade::Fatal);
    assert_eq!(amd(3).grade(st::VAL | st::DEFERRED, HERE), Grade::Deferred);
    // EBX bits 0 and 1 of the leaf are AMD's.
    assert!(!Caps::decode(SER, 3, ident(Vendor::Intel, 6, 0xBE)).succor);
}

/// A page is named only when the address is physical and the error is no wider than it. **Mutation.** Drop the MISC test: red.
#[test]
fn page_needs_a_physical_address() {
    let (c, addr) = (intel(SER), 0x1_2345_6789);
    let valid = st::VAL | st::ADDRV | st::MISCV;
    let page = |status, misc| c.page(&Bank { status, addr, misc });
    assert_eq!(page(valid, 2 << 6 | 6), Some(0x1_2345_6000));
    assert_eq!(page(valid, 2 << 6 | 12), Some(0x1_2345_6000));
    assert_eq!(page(valid, 2 << 6 | 13), None, "wider than a page");
    assert_eq!(page(valid, 1 << 6 | 6), None, "a linear address");
    assert_eq!(page(valid & !st::MISCV, 2 << 6 | 6), None);
    assert_eq!(page(valid & !st::ADDRV, 2 << 6 | 6), None);
    let of = |status| amd(3).page(&Bank { status, addr, misc: 0 });
    assert_eq!(of(st::VAL | st::ADDRV), None, "a memory controller's address is its own");
    assert_eq!(of(st::VAL | st::ADDRV | st::POISON), Some(0x1_2345_6000));
}

/// **Mutation.** Empty `CONTROL_EXCEPTIONS`: red.
#[test]
fn some_bank_controls_stay_untouched() {
    let of = |v, family, model, bank| Caps::decode(SER | 10, 0, ident(v, family, model)).control(bank);
    assert_eq!(of(Vendor::Intel, 6, 0x17, 0), None);
    assert_eq!(of(Vendor::Intel, 6, 0x17, 1), Some(u64::MAX));
    assert_eq!(of(Vendor::Intel, 6, 0x1A, 0), Some(u64::MAX));
    assert_eq!(of(Vendor::Amd, 0xF, 0x6B, 4), Some(!(1 << 10)));
    assert_eq!(of(Vendor::Amd, 0x19, 0x61, 4), Some(u64::MAX));
}

/// **Mutant** `x86-cmci-option-ignored`: red.
// covers: CONFIG_X86_MCA_CMCI test
#[test]
fn banks_are_decoded_and_bounded() {
    let c = Caps::decode(0xff | 1 << 8 | 1 << 10 | 1 << 27, 0, ident(Vendor::Intel, 6, 0x0D));
    assert_eq!((c.banks, c.all()), (32, u32::MAX));
    assert!(c.ctl && c.cmci && c.lmce && !c.ser && !c.broadcast);
    assert!(intel(0).broadcast && !amd(3).broadcast);
    let without = Caps::decode(0xff | 1 << 8, 0, ident(Vendor::Intel, 6, 0x0D));
    assert_eq!([c.interrupts(true), c.interrupts(false), without.interrupts(true)], [true, false, false]);
    assert_eq!(intel(0).all(), 0x3ff);
}

#[test]
fn ring3_may_stay_behind() {
    assert!(can_leave(mcg::RIPV, false) && can_leave(mcg::RIPV, true));
    assert!(!can_leave(mcg::EIPV, false) && can_leave(mcg::EIPV, true));
    assert!(!can_leave(mcg::MCIP, true));
}

#[test]
fn storm_counts_by_the_second() {
    let w = AtomicU64::new(0);
    assert!((0..3).all(|i| !storm(&w, 5_000 + i, 3)));
    assert!(storm(&w, 5_999, 3));
    assert!(!storm(&w, 6_000, 3), "a new second starts again");
}

/// The CPU delivers on the stack its TSS names. A frame is lost when a check starts on a stack whose handler has not returned.
/// **Mutation.** Always name the other stack, or never look at the own bit: red.
#[test]
fn nested_checks_never_share_stack() {
    let s = CheckStacks::new();
    let mut tss = 0;
    // One after another they take turns.
    for turn in [0, 1, 0] {
        assert_eq!(tss, turn);
        let on = tss;
        tss = s.enter(on).unwrap();
        s.leave(on);
    }
    // The first is on its way out when the second comes; a third over the second has nowhere to go.
    let first = tss;
    tss = s.enter(first).unwrap();
    let second = tss;
    assert_ne!(second, first);
    tss = s.enter(second).unwrap();
    assert_eq!(tss, second, "the first one's frame is still to be used");
    assert_eq!(s.enter(tss), None);
    // Back to the first, and on.
    s.leave(second);
    s.leave(first);
    assert_eq!(s.enter(second), Some(first));
}

const CPUS: u32 = 4;

fn meet_all(r: &Rendezvous, look: impl Fn(u32) -> bool + Sync) -> Vec<Met> {
    let look = &look;
    std::thread::scope(|s| {
        let all: Vec<_> = (0..CPUS).map(|cpu| s.spawn(move || r.meet(CPUS, || false, || look(cpu)))).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

/// One CPU looks at a time, one that finds something explains it for all, and the meeting can be held again.
/// **Mutation.** Look without waiting for the turn, or leave a counter: red.
#[test]
fn cpus_look_one_by_one() {
    let r = Rendezvous::new();
    let (inside, together) = (AtomicU32::new(0), AtomicU32::new(0));
    for round in 0..200 {
        let met = meet_all(&r, |cpu| {
            together.fetch_add(inside.fetch_add(1, Ordering::SeqCst), Ordering::SeqCst);
            std::thread::yield_now();
            inside.fetch_sub(1, Ordering::SeqCst);
            round % 2 == 0 && cpu == 2
        });
        let want = if round % 2 == 0 { Met::Explained } else { Met::Unexplained };
        assert_eq!(met, [want; CPUS as usize], "round {round}");
    }
    assert_eq!(together.load(Ordering::SeqCst), 0, "two CPUs in the banks at once");
}

#[test]
fn missing_cpu_ends_the_wait() {
    let r = Rendezvous::new();
    let polls = AtomicU32::new(0);
    let met = r.meet(2, || polls.fetch_add(1, Ordering::Relaxed) > 100, || panic!("looked before the CPUs met"));
    assert_eq!(met, Met::Alone);
}
