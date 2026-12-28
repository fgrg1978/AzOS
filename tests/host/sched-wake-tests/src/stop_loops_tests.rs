// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The count of stop-class loops that wait on each CPU (`stop_loops.rs`), against the lists themselves, and the places that keep it.

use crate::ready_list::{Link, ReadyList};
use crate::stop_loops::{StopLoops, Waiting};

const TASKS: usize = 8;
const CPUS: usize = 3;

struct Model {
    links: Vec<Link>,
    lists: [ReadyList; CPUS],
    waiting: [Waiting; CPUS],
    stops: StopLoops<TASKS>,
}

impl Model {
    fn new() -> Self {
        Self {
            links: (0..TASKS).map(|_| Link::new()).collect(),
            lists: Default::default(),
            waiting: Default::default(),
            stops: StopLoops::new(),
        }
    }

    fn holds(&self, cpu: usize, idx: usize) -> bool {
        self.lists[cpu].iter(&self.links).any(|i| i == idx)
    }

    fn put(&self, cpu: usize, idx: usize) {
        self.lists[cpu].push_back(&self.links, idx, self.lists[cpu].count());
        self.stops.join(idx, &self.waiting[cpu]);
    }

    fn take(&self, cpu: usize, idx: usize) -> bool {
        let found = self.lists[cpu].remove(&self.links, idx).is_some();
        if found {
            self.stops.leave(idx, &self.waiting[cpu]);
        }
        found
    }

    /// As `exempt_from_band_cap`; `between` runs after each CPU's look.
    fn mark(&self, idx: usize, mut between: impl FnMut(usize)) {
        self.stops.mark(idx);
        for cpu in 0..CPUS {
            if self.holds(cpu, idx) {
                self.stops.join(idx, &self.waiting[cpu]);
            }
            between(cpu);
        }
    }

    fn check(&self, when: &str) {
        for cpu in 0..CPUS {
            let any = self.lists[cpu].iter(&self.links).any(|i| self.stops.has(i));
            assert_eq!(self.waiting[cpu].any(), any, "cpu {cpu} {when}");
        }
    }
}

/// Mutants `stop-loop-never-leaves`, `stop-loop-counts-all`.
#[test]
fn stop_count_follows_lists() {
    let m = Model::new();
    let mut r = 0x2545_f491_4f6c_dd1du64;
    for step in 0..20_000 {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        let (idx, cpu) = (r as usize % TASKS, (r >> 16) as usize % CPUS);
        let at = (0..CPUS).find(|&c| m.holds(c, idx));
        match (at, (r >> 32) % 8) {
            (_, 0) => m.mark(idx, |_| {}),
            (None, 1) => m.stops.forget(idx),
            (None, _) => m.put(cpu, idx),
            (Some(c), _) => assert!(m.take(c, idx)),
        }
        m.check(&format!("after step {step}"));
    }
}

/// A loop that moves while it is marked is counted once, wherever it ends. Mutant `stop-loop-counted-twice`.
#[test]
fn marking_meets_a_move() {
    for from in 0..CPUS {
        for to in 0..CPUS {
            for at in 0..CPUS {
                let m = Model::new();
                m.put(from, 1);
                m.mark(1, |cpu| {
                    if cpu == at {
                        m.take(from, 1);
                        m.put(to, 1);
                    }
                });
                m.check(&format!("moved {from} to {to} after the look at {at}"));
                assert!(m.take(to, 1));
                m.check("with the loop gone");
            }
        }
    }
}

/// Read from the sources: the scheduler does not build on the host. Mutants `stop-scan-with-none`, `stop-tick-locks-with-none`,
/// `stop-loop-queued-unseen`, `stop-loop-join-unwired`, `stop-loop-pop-unwired`, `stop-loop-remove-unwired`.
#[test]
fn queues_keep_stop_count() {
    const RT: &str = include_str!("../../../../crates/core/sched/src/rt.rs");
    const SCHED: &str = include_str!("../../../../crates/core/sched/src/scheduler/mod.rs");
    let body = |src: &'static str, sig: &str| {
        src.split(sig).nth(1).and_then(|s| s.split("\n}\n").next()).unwrap_or_else(|| panic!("{sig} is gone"))
    };
    let ordered = |b: &str, parts: &[&str]| {
        let mut at = 0;
        for p in parts {
            at += b[at..].find(p).unwrap_or_else(|| panic!("`{p}` is not where it was")) + p.len();
        }
    };
    ordered(body(RT, "fn first_exempt("), &["if !super::stop_waiting(h.cpu).any() {\n        return None;", "ring_first_exempt("]);
    ordered(body(RT, "pub(super) unsafe fn tick("), &["let queued = super::stop_waiting(cpu).any() && {", "CpuLockGuard::acquire(cpu)", "first_exempt("]);
    ordered(body(RT, "pub fn exempt_from_band_cap("),
        &["EXEMPT.mark(idx);", "for cpu in (0..ncpu())", "CpuLockGuard::acquire(cpu)", "EXEMPT.join(idx, super::stop_waiting(cpu));"]);
    ordered(body(SCHED, "unsafe fn cpu_enqueue_as("), &["q.push_back(", "rt::stop_joined(cpu, idx, prio);"]);
    for f in ["unsafe fn cpu_dequeue_as<", "unsafe fn cpu_remove_at("] {
        ordered(body(SCHED, f), &["rt::stop_left(cpu, idx, prio);", ".queued.store(false"]);
    }
}

#[test]
fn safety_loops_mark_iterations() {
    let loops = [
        ("system_wdt_task", include_str!("../../../../crates/core/actuation/src/sys_wdt.rs")),
        ("enforce_task", include_str!("../../../../crates/core/actuation/src/enforce.rs")),
        ("contain_task", include_str!("../../../../kernel/src/tasks/contain.rs")),
        ("kill_switch_task", include_str!("../../../../crates/drivers/kill-switch/src/lib.rs")),
        ("imu_task", include_str!("../../../../crates/domains/robot/safety-core/src/sensor_tasks.rs")),
        ("rt_motor_task", include_str!("../../../../crates/domains/robot/safety-core/src/rt_motor.rs")),
        ("flight_control_task", include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs")),
    ];
    for (name, source) in loops {
        let start = format!("fn {name}(");
        let (_, tail) = source.split_once(start.as_str()).unwrap();
        let body = tail.split_once("\n}").unwrap().0;
        let (_, iteration) = body.split_once("loop {").unwrap();
        assert!(iteration.lines().any(|l| l.trim() == "azos_sched::rt::stop_turn();"), "{name}");
    }
}
