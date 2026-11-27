// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez


use crate::fakes::*;
use crate::trap::fault::fatal_note;
use crate::trap::irq::{arm, resched_exit, tick_work, Resched};

fn user_frame() -> RvFrame {
    RvFrame::default()
}

fn kernel_frame() -> RvFrame {
    RvFrame { s_mode: true, ..Default::default() }
}

#[test]
fn the_bracket_nests() {
    reset();
    let mut f = user_frame();
    arm::<Fake, _>(&mut f, |_| log("body"));
    assert_eq!(
        logged(),
        ["arm_guard user=true", "isr_enter 3", "body", "isr_exit 3", "drop arm_guard"],
        "the guard outlives the depth mark"
    );
}

#[test]
fn the_bracket_reports_a_kernel_interrupt_as_not_from_user() {
    reset();
    let mut f = kernel_frame();
    arm::<Fake, _>(&mut f, |_| {});
    assert!(saw("arm_guard user=false"));
}

#[test]
fn the_tick_does_the_shared_work_in_order() {
    reset();
    tick_work::<Fake, RvFrame>(5000, Some(77), Some(12));
    assert_eq!(logged(), ["watchdog_tick", "hung_tick 5000", "vdso_tick 77 Some(12) 5000", "wake_expired 5000", "reap_stamped"]);
}

#[test]
fn the_vdso_ticks_with_the_watchdogs_counter_when_the_isa_has_none() {
    reset();
    tick_work::<Fake, RvFrame>(5000, None, Some(12));
    assert!(saw("vdso_tick 100 Some(12)"), "{:?}", logged());
}

#[test]
fn an_unarmed_clock_sweeps_no_timers_but_still_reaps() {
    reset();
    tick_work::<Fake, RvFrame>(0, Some(1), None);
    assert_eq!(logged(), ["watchdog_tick", "hung_tick 0", "vdso_tick 1 None 0", "reap_stamped"]);
}

#[test]
fn the_gate_leaves_a_raised_flag_raised() {
    reset();
    let r = Resched::<4>::new();
    r.request(3);
    let mut f = kernel_frame();
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(with(|s| s.schedules), 0, "the scheduler is not running yet");
    assert!(!saw("exit_guard"), "not even the guards before the gate: {:?}", logged());
    r.set_live();
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(with(|s| s.schedules), 1, "the flag survived the closed gate");
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(with(|s| s.schedules), 1, "and was spent once");
    assert_eq!(r.preempts(), 1);
}

#[test]
fn an_exit_without_a_request_does_not_schedule() {
    reset();
    let r = Resched::<4>::new();
    r.set_live();
    let mut f = user_frame();
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(with(|s| s.schedules), 0);
    assert_eq!(r.preempts(), 0);
}

#[test]
fn a_request_is_per_cpu() {
    reset();
    let r = Resched::<4>::new();
    r.set_live();
    r.request(1);
    r.request(99);
    let mut f = kernel_frame();
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(with(|s| s.schedules), 0, "CPU 1's request is CPU 1's");
    r.request(3);
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(with(|s| s.schedules), 1);
}

#[test]
fn user_return_work_runs_only_for_an_interrupt_taken_from_user_mode() {
    reset();
    let r = Resched::<4>::new();
    r.set_live();
    r.request(3);
    let mut f = user_frame();
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert!(at("user_return_work").unwrap() < at("schedule").unwrap(), "{:?}", logged());
    assert!(saw("exit_guard user=true"));

    reset();
    r.request(3);
    let mut k = kernel_frame();
    resched_exit::<Fake, _, 4>(&r, &mut k);
    assert!(!saw("user_return_work"), "a nested kernel interrupt does no task work: {:?}", logged());
}

#[test]
fn user_return_work_runs_again_after_the_switch_back() {
    reset();
    let r = Resched::<4>::new();
    r.set_live();
    r.request(3);
    let mut f = user_frame();
    resched_exit::<Fake, _, 4>(&r, &mut f);
    assert_eq!(
        logged(),
        ["exit_guard user=true", "user_return_work", "schedule", "user_return_work", "drop exit_guard"],
        "the work is checked last, after the switch, inside the guard"
    );
}

static REARM: Resched<4> = Resched::new();

/// Each of the first two schedules raises one more request on the CPU the task comes back on.
fn rearm_twice() {
    if with(|s| s.schedules) <= 2 {
        REARM.request(with(|s| s.cpu));
    }
}

#[test]
fn the_exit_loops_until_no_reschedule_is_pending() {
    reset();
    with(|s| s.on_schedule = Some(rearm_twice));
    REARM.set_live();
    REARM.request(3);
    let mut f = user_frame();
    resched_exit::<Fake, _, 4>(&REARM, &mut f);
    assert_eq!(with(|s| s.schedules), 3, "{:?}", logged());
    assert_eq!(logged().iter().filter(|l| *l == "user_return_work").count(), 4, "{:?}", logged());
    assert_eq!(logged().last().map(String::as_str), Some("drop exit_guard"));
}

static MOVED: Resched<4> = Resched::new();

/// The task comes back on CPU 1. CPU 3's request is raised once, so a stale-CPU loop ends.
fn migrate_to_cpu_1() {
    with(|s| s.cpu = 1);
    if with(|s| s.schedules) == 1 {
        MOVED.request(3);
    }
}

#[test]
fn the_exit_reads_the_cpu_again_after_a_switch() {
    reset();
    with(|s| s.on_schedule = Some(migrate_to_cpu_1));
    MOVED.set_live();
    MOVED.request(3);
    let mut f = user_frame();
    resched_exit::<Fake, _, 4>(&MOVED, &mut f);
    assert_eq!(with(|s| s.schedules), 1, "CPU 1's exit took CPU 3's flag: {:?}", logged());
    with(|s| {
        s.cpu = 3;
        s.on_schedule = None;
    });
    resched_exit::<Fake, _, 4>(&MOVED, &mut f);
    assert_eq!(with(|s| s.schedules), 2, "CPU 3's flag is still there for CPU 3");
}

#[test]
fn an_overflowed_interrupt_stack_is_fatal() {
    reset();
    with(|s| s.stack_ok = false);
    let r = Resched::<4>::new();
    r.set_live();
    r.request(3);
    let mut f = user_frame();
    assert!(matches!(ends(|| resched_exit::<Fake, _, 4>(&r, &mut f)), Ended::Halted));
    assert!(saw("Interrupt stack of cpu 3 overflowed its slot"), "{:?}", logged());
    assert_eq!(with(|s| s.schedules), 0);
}

#[test]
fn the_fatal_note_takes_the_fault_tail_without_the_trace_dump() {
    reset();
    assert!(matches!(ends(|| fatal_note::<Fake, RvFrame>(format_args!("boom"))), Ended::Halted));
    assert_eq!(logged(), ["stop_actuators", "halt_begin", "error: boom", "halt_report", "fatal_halt"]);
}
