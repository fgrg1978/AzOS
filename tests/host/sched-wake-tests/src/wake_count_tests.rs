// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::wake_counts::{self, Counter, WakeCounters};

#[test]
fn remote_wakes_sum_across_cpus() {
    let cpus = [WakeCounters::default(), WakeCounters::default()];
    const N: u64 = 20;
    for i in 0..N {
        let from = (i % 2) as usize;
        if i % 3 == 0 {
            cpus[from].deferred();
        } else {
            cpus[from].direct(from, from ^ 1);
        }
    }
    let all = wake_counts::sum(&cpus);
    assert_eq!(all.remote_direct + all.remote_deferred, N);
    assert_eq!(all.remote_deferred, 7);
    assert_eq!(all.local, 0);
    for cpu in &cpus {
        let one = wake_counts::sum([cpu]);
        assert_eq!(one.remote_direct + one.remote_deferred, N / 2);
    }
}

#[test]
fn local_and_drain_are_distinct() {
    let cpus = [WakeCounters::default(), WakeCounters::default()];
    cpus[0].direct(0, 0);
    cpus[0].deferred();
    cpus[1].add(Counter::Drained, 1);
    cpus[1].add(Counter::Stale, 1);
    let all = wake_counts::sum(&cpus);
    assert_eq!(all.local, 1);
    assert_eq!(all.remote_direct, 0);
    assert_eq!(all.remote_deferred, 1);
    assert_eq!(all.drained, 1);
    assert_eq!(all.stale, 1);
    assert_eq!(all.ipis_sent, 0);
    assert_eq!(all.ipis_skipped, 0);
}

/// A balance or reservation move is not a wake, and a stopped CPU's drain counts what it took. Read from the sources: the scheduler does not build on the host.
#[test]
fn moves_and_stopped_drains_count() {
    const FAIRQ: &str = include_str!("../../../../crates/core/sched/src/fairq.rs");
    const RT: &str = include_str!("../../../../crates/core/sched/src/rt.rs");
    const LIFE: &str = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
    for src in [FAIRQ, RT] {
        assert!(src.contains("enqueue_locked::<false>("), "a move goes through the uncounted enqueue");
        assert!(!src.contains("::<true>("), "a move is counted as a wake");
    }
    let drain = LIFE.split("unsafe fn drain_stopped_cpu(").nth(1).and_then(|s| s.split("\n}\n").next()).unwrap();
    assert!(drain.contains("Counter::Stale, 1") && drain.contains("Counter::Drained, moved as u64"));
}
