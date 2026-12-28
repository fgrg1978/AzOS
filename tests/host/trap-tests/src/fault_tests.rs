// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A user fault kills that task. A kernel fault is fatal.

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

fn rv_fault(user: bool, write: bool, va: u64) -> RvFrame {
    RvFrame { scause: if write { 15 } else { 13 }, stval: va, sepc: 0x1234, s_mode: !user, ..Default::default() }
}

fn arm_fault(user: bool, write: bool, va: u64) -> ArmFrame {
    ArmFrame { esr: (if user { 0x24 } else { 0x25 } << 26) | (write as u64) << 6, far: va, elr: 0x1234, el1: !user, ..Default::default() }
}

fn x86_fault(user: bool, write: bool, va: u64) -> X86Frame {
    X86Frame { vector: X86Frame::PF, error_code: (write as u64) << 1, cr2: va, rip: 0x1234, cs: if user { 3 } else { 0 }, ..Default::default() }
}

macro_rules! on_each_isa {
    ($user:expr, $write:expr, $va:expr, |$f:ident| $body:expr) => {{
        { reset(); let mut $f = rv_fault($user, $write, $va); $body; }
        { reset(); let mut $f = arm_fault($user, $write, $va); $body; }
        { reset(); let mut $f = x86_fault($user, $write, $va); $body; }
    }};
}

#[test]
fn user_faults_can_sleep() {
    on_each_isa!(true, true, 0x5000, |f| {
        with(|s| s.cow = vec![Cow::Resolved]);
        assert!(matches!(pf(&mut f), Ended::Returned));
        let events = logged();
        let enabled = events.iter().position(|e| e == "interrupts_on").unwrap();
        let cow = events.iter().position(|e| e.starts_with("cow ")).unwrap();
        assert!(enabled < cow);
    });
    on_each_isa!(false, false, 0x5000, |f| {
        let _ = pf(&mut f);
        assert!(!saw("interrupts_on"));
    });
}

#[test]
fn a_resolved_cow_break_is_silent() {
    on_each_isa!(true, true, 0x5000, |f| {
        with(|s| s.cow = vec![Cow::Resolved]);
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert!(saw("cow 0x8000 0x5000"));
        assert!(!saw("demand 0x"), "{:?}", logged());
        assert!(!saw("warn"), "a resolved fault prints nothing: {:?}", logged());
        assert!(saw("trace_fault 0x5000"), "the fault class traces every fault, resolved or not");
    });
}

#[test]
fn a_read_fault_never_tries_cow_and_demand_paging_resolves_it() {
    on_each_isa!(true, false, 0x6000, |f| {
        with(|s| s.demand_ok = true);
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert!(!saw("cow 0x"), "{:?}", logged());
        assert!(saw("demand 0x8000 0x6000"));
    });
}

/// A write still asks COW first, so a COW page breaks before the accessed walk.
#[test]
fn an_accessed_fault_is_resolved_last_and_silently() {
    for write in [false, true] {
        on_each_isa!(true, write, 0x7000, |f| {
            with(|s| s.accessed_ok = true);
            assert!(matches!(pf(&mut f), Ended::Returned));
            let log = logged();
            let at = |what: &str| log.iter().position(|l| l.starts_with(what));
            assert!(at("demand 0x").unwrap() < at("accessed 0x8000 0x7000").unwrap(), "{log:?}");
            if write {
                assert!(at("cow 0x").unwrap() < at("accessed 0x").unwrap(), "{log:?}");
            }
            assert!(!saw("warn") && !saw("kill"), "{log:?}");
        });
    }
}

/// A write to a leaf the write-back cleaned is the dirty handler's, after COW and demand and before the accessed walk. A read is never asked.
#[test]
fn dirty_asked_on_write_only() {
    on_each_isa!(true, true, 0x7000, |f| {
        with(|s| { s.dirty_ok = true; s.accessed_ok = true; });
        assert!(matches!(pf(&mut f), Ended::Returned));
        let log = logged();
        let at = |what: &str| log.iter().position(|l| l.starts_with(what));
        assert!(at("demand 0x").unwrap() < at("dirty 0x8000 0x7000").unwrap(), "{log:?}");
        assert!(!saw("accessed 0x") && !saw("kill"), "resolved by the dirty handler: {log:?}");
    });
    on_each_isa!(true, false, 0x7000, |f| {
        with(|s| { s.dirty_ok = true; s.accessed_ok = true; });
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert!(!saw("dirty 0x"), "a read has no dirty state to set: {:?}", logged());
    });
    on_each_isa!(true, true, 0x7000, |f| {
        with(|s| s.accessed_ok = true);
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert!(saw("dirty 0x") && saw("accessed 0x"), "a leaf nothing cleaned falls to the accessed walk: {:?}", logged());
    });
}

/// A kernel fault cannot be an Access Flag fault: it reads user frames through its own map.
#[test]
fn the_accessed_walk_is_not_asked_when_something_else_resolved_the_fault() {
    on_each_isa!(true, true, 0x5000, |f| {
        with(|s| { s.cow = vec![Cow::Resolved]; s.accessed_ok = true; });
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert!(!saw("accessed 0x"), "{:?}", logged());
    });
    on_each_isa!(true, false, 0x6000, |f| {
        with(|s| { s.demand_ok = true; s.accessed_ok = true; });
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert!(!saw("accessed 0x"), "{:?}", logged());
    });
    on_each_isa!(false, false, 0x9000, |f| {
        with(|s| s.accessed_ok = true);
        assert!(matches!(pf(&mut f), Ended::Halted));
        assert!(!saw("accessed 0x"), "{:?}", logged());
    });
}

#[test]
fn an_unresolved_user_fault_kills_the_task_with_sigsegv() {
    on_each_isa!(true, true, 0x7000, |f| {
        assert!(matches!(pf(&mut f), Ended::Killed(s) if s == es::FAULT_ACCESS));
        let w = logged().into_iter().find(|l| l.contains("[PAGE FAULT]")).expect("a report");
        assert!(w.contains("write at 0x7000") && w.contains("pc=0x1234") && w.contains("tid=42"), "{w}");
        // The gate counts a kill as exactly two `PAGE FAULT` lines. The second is `[PAGE FAULT] Killing user task`.
        let lines: Vec<String> = logged().into_iter().filter(|l| l.contains("PAGE FAULT")).collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].ends_with("[PAGE FAULT] Killing user task"), "{lines:?}");
        assert!(at("[PAGE FAULT] Killing user task").unwrap() < at("kill ").unwrap(), "the report precedes the kill");
        assert!(saw("resolved so far: 7 COW, 9 demand"), "the silent traffic stays visible: {:?}", logged());
        assert!(saw("kernel entries so far: 1 authority, 2 block/wake, 5 other"),
            "what the task did with the kernel before it died: {:?}", logged());
        assert!(!saw("halt_begin") && !saw("fatal_halt"), "a task's fault is never the kernel's");
    });
}

#[test]
fn a_null_dereference_says_so() {
    on_each_isa!(true, false, 0x8, |f| {
        assert!(matches!(pf(&mut f), Ended::Killed(_)));
        assert!(saw("null guard"), "{:?}", logged());
    });
}

/// There is no stack growth. A fault elsewhere in user space does not say so.
#[test]
fn a_fault_below_the_stack_says_so() {
    on_each_isa!(true, true, 0x7fff_b670, |f| {
        assert!(matches!(pf(&mut f), Ended::Killed(_)));
        assert!(saw("below the stack this image asked for"), "{:?}", logged());
    });
    on_each_isa!(true, false, 0x9000, |f| {
        assert!(matches!(pf(&mut f), Ended::Killed(_)));
        assert!(!saw("below the stack"), "{:?}", logged());
    });
}

#[test]
fn a_suppressed_report_still_kills() {
    on_each_isa!(true, false, 0x9000, |f| {
        with(|s| s.report = false);
        assert!(matches!(pf(&mut f), Ended::Killed(s) if s == es::FAULT_ACCESS));
        assert!(!saw("warn"), "{:?}", logged());
    });
}

#[test]
fn a_cow_out_of_memory_is_named_and_killed_as_a_memory_death() {
    on_each_isa!(true, true, 0xA000, |f| {
        with(|s| s.cow = vec![Cow::OutOfMemory]);
        assert!(matches!(pf(&mut f), Ended::Killed(s) if s == es::LIMIT_PAGES));
        assert!(saw("cow_oom 0xa000"), "{:?}", logged());
        assert!(!saw("demand 0x") && !saw("accessed 0x") && !saw("warn"), "{:?}", logged());
    });
}

/// Canary `demand-oom-as-segv-canary`: a `Faulted(Access)` death with no record.
#[test]
fn first_touch_without_frames_named() {
    on_each_isa!(true, false, 0xC000, |f| {
        with(|s| s.demand_oom = true);
        assert!(matches!(pf(&mut f), Ended::Killed(s) if s == es::LIMIT_PAGES));
        assert!(saw("demand_oom 0xc000"), "{:?}", logged());
        assert!(!saw("accessed 0x"), "{:?}", logged());
    });
}

/// A program whose own page finds no frame waits and tries again, a first touch and a copy-on-write break alike: it did nothing wrong.
/// Mutants `dry-touch-not-waited`, `dry-cow-not-waited`.
#[test]
fn dry_access_waits_for_memory() {
    on_each_isa!(true, true, 0xA000, |f| {
        with(|s| (s.cow, s.reclaims) = (vec![Cow::OutOfMemory], true));
        assert!(matches!(pf(&mut f), Ended::Returned), "{:?}", logged());
        assert!(saw("wait_for_memory 0xa000 Dry") && !saw("cow_oom") && !saw("kill"), "{:?}", logged());
    });
    on_each_isa!(true, false, 0xC000, |f| {
        with(|s| (s.demand_oom, s.reclaims) = (true, true));
        assert!(matches!(pf(&mut f), Ended::Returned), "{:?}", logged());
        assert!(saw("wait_for_memory 0xc000 Dry") && !saw("demand_oom") && !saw("kill"), "{:?}", logged());
    });
}

/// A page that does not stay long enough is no shortage: the wait says so, and it has an end too.
/// Mutant `moving-page-not-waited`.
#[test]
fn moving_page_is_tried_again() {
    on_each_isa!(true, false, 0xC000, |f| {
        with(|s| (s.demand_busy, s.reclaims) = (true, true));
        assert!(matches!(pf(&mut f), Ended::Returned), "{:?}", logged());
        assert!(saw("wait_for_memory 0xc000 Moving") && !saw("demand_oom") && !saw("kill"), "{:?}", logged());
    });
    on_each_isa!(true, false, 0xC000, |f| {
        with(|s| s.demand_busy = true);
        assert!(matches!(pf(&mut f), Ended::Killed(s) if s == es::LIMIT_PAGES));
        assert!(saw("demand_oom 0xc000"), "{:?}", logged());
    });
}

/// The task's own limit refused the page table: it ends by its limit at once, and no wait makes others pay for it.
/// Mutant `own-limit-waited-for`.
#[test]
fn own_limit_ends_unwaited() {
    on_each_isa!(true, false, 0xC000, |f| {
        with(|s| (s.demand_limit, s.reclaims) = (true, true));
        assert!(matches!(pf(&mut f), Ended::Killed(s) if s == es::LIMIT_PAGES));
        assert!(saw("over_limit 0xc000") && !saw("wait_for_memory") && !saw("demand_oom"), "{:?}", logged());
    });
}

#[test]
fn a_task_with_no_page_table_is_killed_without_a_resolution_attempt() {
    on_each_isa!(true, true, 0xB000, |f| {
        with(|s| s.user_pt = 0);
        assert!(matches!(pf(&mut f), Ended::Killed(_)));
        assert!(!saw("cow 0x") && !saw("demand 0x"), "{:?}", logged());
    });
}

#[test]
fn a_kernel_page_fault_is_fatal_in_a_fixed_order() {
    on_each_isa!(false, true, 0xC000, |f| {
        assert!(matches!(pf(&mut f), Ended::Halted));
        assert!(!saw("kill"), "{:?}", logged());
        let order = ["stop_actuators", "halt_begin", "print_kernel_fault", "halt_report", "trace_dump", "fatal_halt"];
        let at: Vec<usize> = order.iter().map(|n| crate::fakes::at(n).unwrap_or_else(|| panic!("{n}: {:?}", logged()))).collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "{:?}", logged());
        let m = logged().into_iter().find(|l| l.contains("print_kernel_fault")).unwrap();
        assert!(m.contains("write at 0xc000") && m.contains("cpu=3") && m.contains("null=false") && m.contains("resolved=(7, 9)"), "{m}");
    });
}

#[test]
fn the_kernel_fault_report_is_the_isas_and_knows_a_null_dereference() {
    reset();
    let mut f = x86_fault(false, false, 0x1);
    pf(&mut f);
    assert!(saw("print_kernel_fault x86_64 read/exec at 0x1 cpu=3 null=true"), "{:?}", logged());
    reset();
    let mut f = arm_fault(false, false, 0x1);
    pf(&mut f);
    assert!(saw("print_kernel_fault aarch64"), "{:?}", logged());
    reset();
    let mut f = rv_fault(false, true, 0x2000);
    pf(&mut f);
    assert!(saw("print_kernel_fault riscv64 write at 0x2000 cpu=3 null=false"), "{:?}", logged());
}

#[test]
fn an_isa_may_resolve_a_page_fault_itself() {
    reset();
    with(|s| s.arch_pf = true);
    let mut f = x86_fault(false, false, 0xD000);
    assert!(matches!(pf(&mut f), Ended::Returned));
    assert!(saw("arch_page_fault") && !saw("halt_begin"), "{:?}", logged());
}

#[test]
fn a_user_exception_kills_with_the_signal_the_cause_names() {
    for (cause, kind) in [(2u64, FaultKind::Instruction), (3, FaultKind::Debug), (4, FaultKind::Alignment), (5, FaultKind::Access)] {
        reset();
        let mut f = RvFrame { scause: cause, ..Default::default() };
        assert!(matches!(ex(&mut f), Ended::Killed(s) if s == ExitNote::Faulted(kind).code()), "riscv64 cause {cause}");
        assert!(saw("print riscv64 user fault") && saw(&format!("Killing user task 'tester' (tid 42): {kind:?}")), "{:?}", logged());
    }
    for (ec, want) in [(0u64, es::FAULT_INSTRUCTION), (0x22, es::FAULT_ALIGNMENT), (0x3C, es::FAULT_DEBUG)] {
        reset();
        let mut f = ArmFrame { esr: ec << 26, lower_el_sync: true, ..Default::default() };
        assert!(matches!(ex(&mut f), Ended::Killed(s) if s == want), "aarch64 EC {ec:#x}");
    }
    for (v, want) in [(X86Frame::UD, es::FAULT_INSTRUCTION), (X86Frame::GP, es::FAULT_ACCESS), (3, es::FAULT_DEBUG), (17, es::FAULT_ALIGNMENT)] {
        reset();
        let mut f = X86Frame { vector: v, cs: 3, ..Default::default() };
        assert!(matches!(ex(&mut f), Ended::Killed(s) if s == want), "x86_64 vector {v}");
    }
}

/// A failed integrity check of the hardware is told apart from a crash, before the task ends. An ordinary fault is not one.
#[test]
fn integrity_kill_is_recorded() {
    for kind in [FaultKind::LandingPad, FaultKind::ShadowStack, FaultKind::PointerAuth, FaultKind::TagCheck] {
        reset();
        with(|s| s.arch_exc = Disposition::Kill(ExitNote::Faulted(kind)));
        let mut f = RvFrame { scause: 18, sepc: 0x1234, ..Default::default() };
        assert!(matches!(ex(&mut f), Ended::Killed(s) if s == ExitNote::Faulted(kind).code()));
        let told = at(&format!("integrity_fault {kind:?} pc=0x1234 cause=0x12"));
        assert!(told.expect("recorded") < at("kill ").unwrap(), "{:?}", logged());
    }
    for kind in [FaultKind::Access, FaultKind::Arithmetic, FaultKind::HardwareError] {
        reset();
        with(|s| s.arch_exc = Disposition::Kill(ExitNote::Faulted(kind)));
        let mut f = RvFrame { scause: 13, ..Default::default() };
        assert!(matches!(ex(&mut f), Ended::Killed(_)));
        assert!(!saw("integrity_fault"), "{kind:?}: {:?}", logged());
    }
}

#[test]
fn a_suppressed_exception_report_still_kills() {
    reset();
    with(|s| s.report = false);
    let mut f = RvFrame { scause: 2, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Killed(s) if s == es::FAULT_INSTRUCTION));
    assert!(logged().iter().all(|l| !l.contains("print") && !l.contains("Killing")), "{:?}", logged());
}

#[test]
fn a_kernel_exception_and_the_machines_own_are_fatal() {
    reset();
    let mut f = RvFrame { scause: 2, s_mode: true, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Halted));
    assert!(saw("print riscv64 unhandled trap") && saw("[FATAL] riscv64: unhandled trap on cpu 3"), "{:?}", logged());
    let order = ["stop_actuators", "halt_begin", "print riscv64 unhandled trap", "halt_report", "trace_dump", "fatal_halt"];
    let at: Vec<usize> = order.iter().map(|n| crate::fakes::at(n).unwrap()).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{:?}", logged());

    reset();
    let mut f = X86Frame { vector: X86Frame::DF, cs: 3, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Halted), "#DF from ring 3 is the machine's");
    assert!(!saw("kill"));

    reset();
    let mut f = ArmFrame { esr: 0, lower_el_sync: false, ..Default::default() }; // an SError from EL0
    assert!(matches!(ex(&mut f), Ended::Halted), "an SError is not the task's fault");
}

#[test]
fn an_isa_decides_its_own_exceptions_before_the_policy() {
    // Resume: x86_64's NMI, riscv64's first FP use, aarch64's FP trap.
    reset();
    with(|s| s.arch_exc = Disposition::Resume);
    let mut f = X86Frame { vector: 2, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Returned));
    assert!(!saw("halt_begin") && !saw("kill"), "{:?}", logged());
    // Kill: x86_64's split lock.
    reset();
    with(|s| s.arch_exc = Disposition::Kill(ExitNote::Faulted(FaultKind::Alignment)));
    let mut f = X86Frame { vector: 17, cs: 0, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Killed(s) if s == es::FAULT_ALIGNMENT), "whoever caused it: the hook said kill");
    // Fatal: a failed FP trap, even from user mode.
    reset();
    with(|s| s.arch_exc = Disposition::Fatal);
    let mut f = ArmFrame { esr: 7 << 26, lower_el_sync: true, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Halted));
    // Default: the policy decides.
    reset();
    let mut f = X86Frame { vector: X86Frame::UD, cs: 3, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Killed(_)));
    assert!(saw("arch_exception"));
}

/// The task that met the error ends with its own kind, its frame out of service first, and nothing else stops.
///
/// Mutation: call `S::hw_error` after the kill, and the frame goes back to the allocator.
#[test]
fn hw_error_ends_one_task() {
    reset();
    let mut f = RvFrame { scause: 19, stval: 0x7000, ..Default::default() };
    let want = ExitNote::Faulted(FaultKind::HardwareError).code();
    assert!(matches!(ex(&mut f), Ended::Killed(s) if s == want));
    assert!(saw("hw_error cause=19 addr=User(7000) EndTask"), "{:?}", logged());
    assert!(at("hw_error").unwrap() < at("kill ").unwrap() && !saw("stop_actuators") && !saw("arch_exception"), "{:?}", logged());
    assert!(saw("Killing user task 'tester' (tid 42): HardwareError"), "{:?}", logged());
}

/// The kernel's read of a task's memory met the error: the copy goes on at its refusal, the frame is told, nothing ends or halts.
/// An error at any other instruction, or without its address, is the kernel's.
// covers: CONFIG_RAS_USER_COPY test
#[test]
fn hw_error_fails_user_copy() {
    let kernel = |sepc, stval| {
        reset();
        let mut f = RvFrame { scause: 19, stval, sepc, s_mode: true, ..Default::default() };
        let ended = ex(&mut f);
        (ended, f.sepc)
    };
    let (ended, pc) = kernel(USER_COPY_LOAD, 0x9000);
    assert!(matches!(ended, Ended::Returned) && pc == USER_COPY_LOST, "{:?}", logged());
    assert!(saw("hw_error cause=19 addr=Kernel(9000) Resume") && !saw("kill ") && !saw("stop_actuators"), "{:?}", logged());
    for (sepc, stval) in [(USER_COPY_LOAD + 4, 0x9000), (USER_COPY_LOAD, 0)] {
        let (ended, pc) = kernel(sepc, stval);
        assert!(matches!(ended, Ended::Halted) && pc == sepc, "{sepc:#x} {stval:#x}: {:?}", logged());
    }
}

/// The kernel's own, or one of unknown extent, stops the actuators and halts; one nothing consumed is told and passed over.
#[test]
fn hw_error_severity_decides() {
    reset();
    let mut f = RvFrame { scause: 19, s_mode: true, ..Default::default() };
    assert!(matches!(ex(&mut f), Ended::Halted));
    assert!(saw("stop_actuators") && !saw("hw_error") && !saw("kill "), "{:?}", logged());
    for (severity, user, halts) in [(0u64, true, false), (1, false, false), (3, true, true), (2, false, true)] {
        reset();
        let mut f = ArmFrame { esr: 0x2F << 26 | severity, lower_el_sync: user, ..Default::default() };
        let ended = ex(&mut f);
        assert_eq!(matches!(ended, Ended::Halted), halts, "severity {severity} user {user}");
        assert_eq!(saw("addr=Unknown Resume"), !halts, "{:?}", logged());
    }
}

/// A fault away from the target stays fatal and leaves it armed. A user fault never takes it. The next kernel fault is fatal again.
#[cfg(feature = "ktest")]
#[test]
fn an_armed_kernel_fault_resumes_at_its_target_once() {
    use crate::trap::fault::expected;
    on_each_isa!(false, true, 0xC000, |f| {
        expected::arm(0x9000);
        assert!(matches!(pf(&mut f), Ended::Halted), "a fault away from the target is not taken");
        f.set_pc(0x9000 - 4);
        assert!(matches!(pf(&mut f), Ended::Returned));
        assert_eq!(f.pc(), 0x9000);
        assert!(expected::disarm().is_some(), "the cause is recorded");
        assert!(matches!(pf(&mut f), Ended::Halted), "disarmed: fatal again");
    });
    on_each_isa!(true, true, 0xC000, |f| {
        expected::arm(0x9000);
        assert!(matches!(pf(&mut f), Ended::Killed(_)), "a user fault does not take it");
        assert!(expected::disarm().is_none());
    });
}
