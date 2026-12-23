// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose time an interrupt is (`azos_sched_core::irq_time`), on the reservations and the declared budgets the kernel charges.

use azos_sched_core::irq_time::{Left, Meter, Share};
use azos_sched_core::rt_core::{Budget, Cbs};

const A: u32 = 7;
const B: u32 = 9;

/// The kernel's flow on one CPU: B runs on its reservation, A's line interrupts it, and A pays (`scheduler::irq_time::leave`).
struct Cpu {
    meter: Meter,
    /// Where B's run in progress began.
    since: u64,
    a: Cbs,
    b: Cbs,
}

impl Cpu {
    fn new() -> Self {
        let mut c = Cpu { meter: Meter::IDLE, since: 100, a: Cbs::admitted(100, 1000, 1000, 0, 100_000), b: Cbs::admitted(500, 1000, 1000, 0, 500_000) };
        c.a.release(100);
        c.b.release(100);
        c
    }

    fn charge_b(&mut self, now: u64) {
        let up_to = self.meter.task_now(now);
        let _ = self.b.charge_running(up_to.saturating_sub(self.since), now);
        self.since = up_to;
    }

    fn interrupt(&mut self, at: u64, ticks: u64, tick_inside: bool) {
        self.meter.enter(at);
        assert_eq!(self.meter.note(A, || panic!("one owner needs no second reading")), None);
        if tick_inside {
            self.charge_b(at + ticks / 2);
        }
        let left = self.meter.leave(at + ticks).expect("an interrupt was entered");
        self.since = left.past(self.since);
        assert_eq!(left.rest, Share { owner: A, ticks });
        let _ = self.a.charge_running(left.rest.ticks, at + ticks);
    }
}

/// A storm on A's line leaves B's budget as it was: B pays for the ticks it ran, A for the interrupts, until A's reservation is dry and
/// its lines are held. A charge made inside an interrupt counts nothing twice.
///
/// **Canary.** `irq-charge-interrupted-canary`: B pays for the interrupts as well.
#[test]
fn storm_spares_interrupted_budget() {
    for tick_inside in [false, true] {
        let mut c = Cpu::new();
        for i in 0..10 {
            c.interrupt(110 + i * 30, 10, tick_inside);
        }
        c.charge_b(410);
        // 310 ticks of clock since 100, 100 of them interrupts.
        assert_eq!(500 - c.b.budget, 210, "tick inside: {tick_inside}");
        assert!(c.a.throttled, "A spent its 100 ticks on its interrupts");
        assert!(!c.b.throttled);
    }
}

/// A declared task's budget skips the interrupt the same way; a task off the CPU has no run to move.
///
/// Mutation: drop the test of `u64::MAX` in `Budget::interrupted`: the idle budget starts a run.
#[test]
fn declared_budget_skips_interrupt() {
    let mut b = Budget::new(20, 100, 0);
    b.interrupted(&Left { start: 1, ticks: 50, rest: Share { owner: 0, ticks: 50 } });
    assert!(!b.charge(60), "no run in progress");
    b.start(10);
    b.interrupted(&Left { start: 15, ticks: 30, rest: Share { owner: A, ticks: 30 } });
    assert!(!b.charge(55), "15 ticks of its own");
    assert!(b.charge(65), "25");
}

/// A shared line serves two owners in one interrupt: each pays its part, and the parts are the whole.
///
/// Mutation: leave `mark` where it was in `note`: the second owner pays for the first.
#[test]
fn shared_interrupt_is_split() {
    let mut m = Meter::IDLE;
    m.enter(1000);
    assert_eq!(m.note(A, || 1002), None);
    assert_eq!(m.note(B, || 1030), Some(Share { owner: A, ticks: 30 }));
    let left = m.leave(1045).expect("entered");
    assert_eq!((left.start, left.ticks, left.rest), (1000, 45, Share { owner: B, ticks: 15 }));
    assert_eq!(m, Meter::IDLE);
    assert_eq!(m.note(A, || 1), None, "outside an interrupt nothing is noted");
    assert_eq!(m.leave(9), None);
}

/// The stamp of a run is moved only while it is the one that was read: a task queued by another CPU meanwhile has none, and must get none
/// back, or the switch charges it behind its place in the queue.
///
/// Mutants `stamp-comes-back`, `stamp-of-a-queued-task`.
#[test]
fn taken_stamp_stays_taken() {
    use azos_sched_core::irq_time::move_stamp;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let since = AtomicU64::new(100);
    assert_eq!(move_stamp(&since, |s| s + 50), Some(100));
    assert_eq!(since.load(Relaxed), 150);
    let queued = move_stamp(&since, |s| {
        since.store(0, Relaxed);
        s + 50
    });
    assert_eq!((queued, since.load(Relaxed)), (None, 0), "the stamp came back");
    assert_eq!((move_stamp(&since, |_| 300), since.load(Relaxed)), (None, 0), "a queued task is timed");
}

/// The fair class charges a running task up to the interrupt it is asked in, not to the end of it: on its own CPU and as another CPU sees it.
///
/// Mutants `fair-runner-pays-interrupt`, `fair-remote-pays-interrupt`.
#[test]
fn fair_charge_stops_at_interrupt() {
    let code = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/fairq.rs"));
    for f in ["fn update_curr(", "fn remote_cur("] {
        assert!(crate::tid_lookup::body(&code, f).contains("irq_time::task_now(cpu, now())"), "{f} charges interrupt time");
    }
}
