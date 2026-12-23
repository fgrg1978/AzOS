// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the scheduler lowers and raises a CPU's cover and decides a doorbell, read from the source: it does not build on the host.

use super::tid_lookup::{body, strip as code};

const SCHED: &str = include_str!("../../../../crates/core/sched/src/scheduler/mod.rs");
const LIFE: &str = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");

fn at(hay: &str, needle: &str) -> usize {
    hay.find(needle).unwrap_or_else(|| panic!("{needle} is gone"))
}

#[test]
fn cover_brackets_every_pass() {
    let sched = code(SCHED);
    let pass = body(&sched, "unsafe fn do_schedule(");
    assert!(at(pass, "fairq::lower_cover(cpu)") < at(pass, "cpu_take_idle(cpu)"));
    assert!(at(pass, "fairq::lower_cover(cpu)") < at(pass, "classes::pick("));
    assert!(at(pass, "set_current_task(cpu, next_idx") < at(pass, "fairq::raise_cover("));
    assert!(at(pass, "rt::on_switch_prio(cpu") < at(pass, "fairq::raise_cover("));
    let life = code(LIFE);
    let tick = body(&life, "pub fn schedule()");
    assert!(at(tick, "fairq::lower_cover(cpu)") < at(tick, "classes::tick("));
    assert!(at(tick, "classes::tick(") < at(tick, "fairq::cover_current(cpu"));
}

/// The order of steps cannot show a missing barrier, so the fences of the pair are held here.
#[test]
fn asked_word_fences_before_drain() {
    let idle = code(include_str!("../../../../crates/core/sched/src/scheduler/idle.rs"));
    let stop = body(&idle, "fn stop_watching(");
    assert!(at(stop, ".leave()") < at(stop, "fence(Ordering::SeqCst)"));
    assert!(at(stop, "fence(Ordering::SeqCst)") < at(stop, "drain_remote_wakes()"));
    let sched = code(SCHED);
    let deferred = body(&sched, "unsafe fn defer_remote_wake(");
    assert!(at(deferred, "wake_list::push(") < at(deferred, "fence(Ordering::SeqCst)"));
    assert!(at(deferred, "fence(Ordering::SeqCst)") < at(deferred, "ring_doorbell("));
}

#[test]
fn isolated_cpu_takes_no_wake() {
    let fair = code(include_str!("../../../../crates/core/sched/src/fairq.rs"));
    assert!(body(&fair, "fn look_at(").contains("band_here(cpu) || is_isolated(cpu) => Look::Band"), "a fair task returns to an isolated CPU");
    assert!(body(&fair, "fn wake_cpu(").contains("!is_isolated(c), look_at)"), "a wake asks something else what a CPU does");
}

#[test]
fn doorbell_decided_under_the_lock() {
    let sched = code(SCHED);
    let locked = body(&sched, "unsafe fn cpu_enqueue_locked<");
    assert!(at(locked, "CpuLockGuard::acquire(cpu)") < at(locked, "doorbell_due(cpu, idx)"));
    assert!(at(locked, "doorbell_due(cpu, idx)") < at(locked, "ring_doorbell("));
    let direct = body(&sched, "unsafe fn remote_wake_try<");
    let due = at(direct, "doorbell_due(cpu, idx)");
    assert!(due < direct.rfind("cpu_lock_free(cpu)").unwrap());
    let deferred = body(&sched, "unsafe fn defer_remote_wake(");
    assert!(at(deferred, "on_this_hart(") < at(deferred, "wake_list::push("), "the push and its doorbell are one masked step");
}
