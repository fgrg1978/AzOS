// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A dump taken after the kill would read nothing: the kill tears the task's page table down.

use crate::fakes::*;
use crate::trap::fault::{exception, page_fault};
use azos_arch_api::Frame;
use azos_syscall_api::services::{Cow, Disposition};
use azos_abi::exit_note::{code as es, ExitNote, FaultKind};

fn pf<F: Frame>(f: &mut F) -> Ended {
    ends(|| page_fault::<Fake, F>(f))
}

fn ex<F: Frame>(f: &mut F) -> Ended {
    ends(|| exception::<Fake, F>(f))
}

fn dumps() -> usize {
    logged().iter().filter(|l| l.starts_with("crashdump ")).count()
}

#[test]
fn a_killing_page_fault_dumps_before_the_kill() {
    let access = es::FAULT_ACCESS;
    let mut rv = RvFrame { scause: 13, stval: 0x10, sepc: 0x1234, ..Default::default() };
    let mut arm = ArmFrame { esr: 0x24 << 26, far: 0x10, elr: 0x1234, ..Default::default() };
    let mut x86 = X86Frame { vector: X86Frame::PF, cr2: 0x10, rip: 0x1234, cs: 3, ..Default::default() };
    for isa in 0..3 {
        reset();
        let ended = match isa {
            0 => pf(&mut rv),
            1 => pf(&mut arm),
            _ => pf(&mut x86),
        };
        assert!(matches!(ended, Ended::Killed(s) if s == access), "isa {isa}");
        assert_eq!(dumps(), 1, "{:?}", logged());
        assert!(at(&format!("crashdump {access}")).unwrap() < at("kill ").unwrap(), "the dump precedes the kill: {:?}", logged());
    }
}

#[test]
fn a_suppressed_report_still_dumps() {
    reset();
    with(|s| s.report = false);
    let mut f = RvFrame { scause: 13, stval: 0x10, ..Default::default() };
    assert!(matches!(pf(&mut f), Ended::Killed(_)));
    assert_eq!(dumps(), 1, "{:?}", logged());
}

#[test]
fn a_killing_exception_dumps_with_its_status() {
    reset();
    let mut f = RvFrame { scause: 2, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Killed(_)));
    assert!(saw(&format!("crashdump {}", es::FAULT_INSTRUCTION)) && dumps() == 1, "{:?}", logged());
    assert!(at("crashdump").unwrap() < at("kill ").unwrap());

    reset();
    with(|s| s.arch_exc = Disposition::Kill(ExitNote::Faulted(FaultKind::Alignment)));
    let mut f = X86Frame { vector: 17, cs: 3, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Killed(s) if s == es::FAULT_ALIGNMENT));
    assert!(saw(&format!("crashdump {}", es::FAULT_ALIGNMENT)) && dumps() == 1, "{:?}", logged());
}

#[test]
fn only_a_killed_user_task_dumps() {
    reset();
    with(|s| s.cow = vec![Cow::Resolved]);
    let mut f = RvFrame { scause: 15, stval: 0x5000, ..Default::default() };
    assert!(matches!(pf(&mut f), Ended::Returned));
    assert_eq!(dumps(), 0, "{:?}", logged());

    reset();
    let mut f = RvFrame { scause: 13, stval: 0x5000, s_mode: true, ..Default::default() };
    assert!(matches!(pf(&mut f), Ended::Halted));
    assert_eq!(dumps(), 0, "{:?}", logged());

    reset();
    let mut f = RvFrame { scause: 2, s_mode: true, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Halted));
    assert_eq!(dumps(), 0, "{:?}", logged());

    reset();
    let mut f = X86Frame { vector: X86Frame::DF, cs: 3, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Halted));
    assert_eq!(dumps(), 0, "{:?}", logged());
}

#[test]
fn a_kill_from_the_kernels_frame_dumps_nothing() {
    reset();
    with(|s| s.arch_exc = Disposition::Kill(ExitNote::Faulted(FaultKind::Alignment)));
    let mut f = X86Frame { vector: 17, cs: 0, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Killed(s) if s == es::FAULT_ALIGNMENT), "the task is still killed");
    assert_eq!(dumps(), 0, "{:?}", logged());
}
