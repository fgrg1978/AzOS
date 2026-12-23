// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez


use crate::domain::{self, ENTRY_SLOTS};
use crate::fakes::*;
use azos_arch_api::Frame;
use azos_syscall_api::services::EntryKind;
use crate::trap::syscall;
use azos_abi::syscall_nr::*;

fn enter<F: Frame, const FAST: bool>(f: &mut F) -> u64 {
    syscall::enter::<Fake, F, FAST>(f)
}

fn running_domain() -> u32 {
    let k = domain::create().unwrap();
    with(|s| s.domain = k);
    k
}

#[test]
fn the_flow_decodes_dispatches_and_returns_on_every_isa() {
    reset();
    with(|s| s.dispatch_ret = 1234);
    let mut rv = rv_call(SYS_CAP_INFO, [7, 8]);
    assert_eq!(enter::<_, false>(&mut rv), 0, "no exec: keep the address space");
    assert_eq!((rv.regs[10], rv.sepc), (1234, 0x1004), "riscv64: a0, and sepc past the ecall");

    let mut arm = arm_call(SYS_CAP_INFO, [7, 8]);
    assert_eq!(enter::<_, false>(&mut arm), 0);
    assert_eq!((arm.regs[0], arm.elr), (1234, 0x2000), "aarch64: x0, ELR already past the svc");

    let mut x86 = x86_call(SYS_CAP_INFO, [7, 8]);
    assert_eq!(enter::<_, false>(&mut x86), 0);
    assert_eq!((x86.rax, x86.rip), (1234, 0x3000), "x86_64: rax, RIP already past the syscall");

    let calls = with(|s| s.dispatches.clone());
    assert_eq!(calls, vec![(SYS_CAP_INFO, false); 3], "the number each ISA keeps in its own register");
}

/// Interrupts on, the census, the filter, the prologue, the call, the census out.
#[test]
fn the_flow_runs_in_its_order() {
    reset();
    with(|s| s.trace = true);
    let mut f = rv_call(SYS_CAP_INFO, [7, 8]);
    enter::<_, false>(&mut f);
    let order = ["interrupts_on", "census_enter", "verdict", "trace_enter 1 7 8", "shortcut 1", "dispatch 1", "trace_exit 1 1000", "census_exit"];
    let at: Vec<usize> = order.iter().map(|n| crate::fakes::at(n).unwrap_or_else(|| panic!("{n} not logged: {:?}", logged()))).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "out of order: {:?}", logged());
}

#[test]
fn the_tracepoint_is_off_with_the_class() {
    reset();
    let mut f = arm_call(SYS_CAP_INFO, [1, 2]);
    enter::<_, false>(&mut f);
    assert!(!saw("trace_"), "{:?}", logged());
}

#[test]
fn the_prologue_counts_each_call_under_its_case() {
    let _d = domains();
    reset();
    let k = running_domain();
    let mut f = x86_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    for (num, fast) in [(SYS_INVOKE, false), (SYS_YIELD, false), (SYS_IPC_CALL, true), (500, false)] {
        let mut f = x86_call(num, [0, 0]);
        if fast { enter::<_, true>(&mut f) } else { enter::<_, false>(&mut f) };
    }
    let want = if azos_limits::DOMAIN_ENTRY_COUNTERS { [1, 2, 2] } else { [0; ENTRY_SLOTS] };
    assert_eq!(domain::entries(k), want, "[no case, authority, block/wake]");
    domain::leave(k);
}

#[test]
fn an_unnarrowed_domain_is_refused_no_call() {
    let _d = domains();
    reset();
    let k = running_domain();
    for nr in 1..SYS_NR_RESERVED_UPPER {
        let mut f = rv_call(nr, [0, 0]);
        enter::<_, false>(&mut f);
        assert_eq!(f.regs[10], 1000, "syscall {nr} was answered");
    }
    let ran: Vec<u64> = with(|s| s.dispatches.iter().map(|d| d.0).collect());
    assert!(ran.contains(&SYS_EXIT) && ran.contains(&SYS_THREAD_EXIT), "{ran:?}");
    domain::leave(k);
}

#[test]
fn a_linux_task_is_counted_in_slot_0() {
    let _d = domains();
    reset();
    let k = running_domain();
    with(|s| s.kind = EntryKind::Personality);
    // A Linux number that is ALSO a native number with a case
    // (29 is native `SYS_FUTEX_WAKE`, case 2; Linux's is `ioctl`).
    assert_eq!(syscall_case(29), CASE_BLOCK_WAKE);
    let mut f = arm_call(29, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[0], 1000);
    assert_eq!(with(|s| s.dispatches.clone()), vec![(29, false)], "the personality's number reached the dispatch");
    let want = if azos_limits::DOMAIN_ENTRY_COUNTERS { [1, 0, 0] } else { [0; ENTRY_SLOTS] };
    assert_eq!(domain::entries(k), want);
    domain::leave(k);
}

#[test]
fn a_task_with_no_domain_counts_nothing() {
    let _d = domains();
    reset();
    with(|s| s.domain = domain::NONE);
    let mut f = x86_call(SYS_YIELD, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.rax, 1000);
}

#[test]
fn the_lean_ipc_entry_skips_the_shortcut_and_takes_the_fast_branch() {
    reset();
    let mut f = rv_call(SYS_IPC_CALL, [0, 0]);
    enter::<_, true>(&mut f);
    assert!(!saw("shortcut"), "{:?}", logged());
    let mut g = rv_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut g);
    assert!(saw("shortcut 1"));
    assert_eq!(with(|s| s.dispatches.clone()), vec![(SYS_IPC_CALL, true), (SYS_CAP_INFO, false)]);
}

/// A register the call does not name refuses it before anything runs, the register-only calls and the fast
/// calls included. Canary `unused-args-ignored-canary`: they run.
#[test]
fn unnamed_register_refuses_the_call() {
    reset();
    let invalid = azos_abi::error::Status::Invalid.to_syscall_ret() as u64;
    let mut f = rv_call(SYS_YIELD, [0, 1]);
    enter::<_, false>(&mut f);
    let mut g = arm_call(SYS_CAP_CLOSE, [7, 1]);
    enter::<_, false>(&mut g);
    let mut h = x86_call(SYS_IPC_REPLY_ACCEPT, [7, 1]);
    enter::<_, true>(&mut h);
    assert_eq!((f.regs[10], g.regs[0], h.rax), (invalid, invalid, invalid));
    assert!(with(|s| s.dispatches.is_empty()) && !saw("shortcut"), "{:?}", logged());

    let mut fast = x86_call(SYS_IPC_REPLY_ACCEPT, [7, 0]);
    enter::<_, true>(&mut fast);
    let mut desc = x86_call(SYS_IPC_CALL, [7, 4096]);
    enter::<_, true>(&mut desc);
    let mut exit = rv_call(SYS_EXIT, [0, 1]);
    enter::<_, false>(&mut exit);
    assert_eq!(with(|s| s.dispatches.len()), 3, "the controls run, and an exit always does");
}

/// A personality's registers are its own ABI's.
#[test]
fn personality_registers_are_not_judged() {
    reset();
    with(|s| s.kind = EntryKind::Personality);
    let mut f = arm_call(SYS_YIELD, [1, 1]);
    enter::<_, false>(&mut f);
    assert_eq!(with(|s| s.dispatches.len()), 1);
}

#[test]
fn the_probe_number_answers_first() {
    reset();
    with(|s| s.probe = Some(5));
    let mut f = arm_call(4_000_000, [0, 0]);
    assert_eq!(enter::<_, false>(&mut f), 5);
    assert!(logged().is_empty(), "no interrupts, no census, no filter: {:?}", logged());
}

#[test]
fn an_exec_returns_the_new_address_space() {
    reset();
    publish_exec(0xA5A5);
    let mut f = x86_call(SYS_SPAWN_EX, [0, 0]);
    assert_eq!(enter::<_, false>(&mut f), 0xA5A5);
    assert_eq!(f.rax, 1000, "the call's result is written before the frame is replaced");
    assert!(saw("exec_enter 0xa5a5"));
    assert!(!saw("return_work"), "an exec takes no signal work: the image is new");
    let exits = logged().iter().filter(|l| *l == "census_exit").count();
    assert_eq!(exits, 1, "the census closes once on the exec path too: {:?}", logged());
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn signal_and_foreign_work_runs_at_the_return_when_pending() {
    reset();
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    assert!(!saw("return_work"), "one load when none is pending");
    add_work();
    enter::<_, false>(&mut f);
    assert!(at("return_work").unwrap() < logged().iter().rposition(|l| l == "census_exit").unwrap());
}

#[test]
fn freeze_point_ends_the_return() {
    reset();
    freezing(true);
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    let log = logged();
    let fp = log.iter().position(|l| l == "freeze_point").expect("the freeze point ran");
    assert_eq!(log[fp + 1], "census_exit");
    assert!(log.iter().position(|l| l.starts_with("dispatch")).unwrap() < fp);
}

fn calls_at(num: u64, rv_pc: u64, arm_pc: u64, x86_pc: u64) -> (RvFrame, ArmFrame, X86Frame) {
    let (mut rv, mut arm, mut x86) = (rv_call(num, [0, 0]), arm_call(num, [0, 0]), x86_call(num, [0, 0]));
    rv.sepc = rv_pc;
    arm.elr = arm_pc;
    x86.rip = x86_pc;
    (rv, arm, x86)
}

fn entry_calls(num: u64) -> (RvFrame, ArmFrame, X86Frame) {
    let e = azos_abi::vdso::syscall_entry(num) as u64;
    calls_at(num, e + trap_pc::<RvFrame>(), e + trap_pc::<ArmFrame>(), e + trap_pc::<X86Frame>())
}

fn run_all(f: &mut (RvFrame, ArmFrame, X86Frame)) -> [i64; 3] {
    enter::<_, false>(&mut f.0);
    enter::<_, false>(&mut f.1);
    enter::<_, false>(&mut f.2);
    [f.0.regs[10] as i64, f.1.regs[0] as i64, f.2.rax as i64]
}

#[test]
fn raw_trap_refused_when_on() {
    reset();
    with(|s| s.vdso_only = true);
    let mut f = calls_at(SYS_CAP_INFO, 0x1000, 0x2000, 0x3000);
    let denied = azos_abi::error::Status::Denied.to_syscall_ret();
    assert_eq!(run_all(&mut f), [denied; 3]);
    assert!(with(|s| s.dispatches.is_empty()), "a refused trap ran: {:?}", logged());
    assert!(saw("call_site_refused 1 0x1000") && saw("call_site_refused 1 0x3000"));
    assert_eq!(f.0.sepc, 0x1004, "riscv64: stepped over the ecall");
}

#[test]
fn raw_trap_runs_when_off() {
    reset();
    let mut f = calls_at(SYS_CAP_INFO, 0x1000, 0x2000, 0x3000);
    assert_eq!(run_all(&mut f), [1000; 3]);
    assert!(!saw("call_site_refused"));
}

#[test]
fn entry_trap_runs_when_on() {
    reset();
    with(|s| s.vdso_only = true);
    assert_eq!(run_all(&mut entry_calls(SYS_CAP_INFO)), [1000; 3]);
    let mut wrong = entry_calls(SYS_INVOKE);
    wrong.0.regs[17] = SYS_CAP_INFO;
    wrong.1.regs[8] = SYS_CAP_INFO;
    wrong.2.rax = SYS_CAP_INFO;
    let denied = azos_abi::error::Status::Denied.to_syscall_ret();
    assert_eq!(run_all(&mut wrong), [denied; 3], "a jump into another number's entry");
}

#[test]
fn personality_trap_not_checked() {
    reset();
    with(|s| {
        s.vdso_only = true;
        s.kind = EntryKind::Personality;
    });
    let mut f = calls_at(SYS_CAP_INFO, 0x1000, 0x2000, 0x3000);
    assert_eq!(run_all(&mut f), [1000; 3]);
    assert!(!saw("call_site_refused"));
}
