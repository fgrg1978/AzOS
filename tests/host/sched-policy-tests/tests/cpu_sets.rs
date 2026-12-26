// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which CPUs a task may run on, and which are up, read by one CPU while another writes them.

use std::sync::atomic::{AtomicBool, Ordering};

use azos_percpu::{AtomicCpuSet, CpuSet};

#[path = "../../../../crates/core/sched/src/pin.rs"]
mod pin;

type Set = CpuSet<2, 128>;

/// `write` runs 200 000 times in one thread while `look` runs in another.
fn raced(write: impl Fn(usize) + Sync, look: impl Fn()) {
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            (0..200_000).for_each(&write);
            stop.store(true, Ordering::Release);
        });
        while !stop.load(Ordering::Acquire) {
            look();
        }
    });
}

/// Mutant `pin-set-in-two-steps`.
#[test]
fn moving_pin_is_never_free() {
    let pin = pin::Pin::default();
    pin.set(3);
    raced(|n| pin.set([100, 3][n % 2]), || {
        let cpu = pin.get();
        assert!(cpu == 3 || cpu == 100, "a pinned task was seen on {cpu}");
    });
}

/// CPUs 3 and 70, one in each word, go down and up in turn. A reader may pair the two words of different moments, but no CPU that stays up
/// is ever missing. Mutant `cpumask-store-clears-first`.
#[test]
fn steady_cpus_never_vanish() {
    let (up, moving) = (AtomicCpuSet::<2, 128>::new(), Set::of(3) | Set::of(70));
    up.store(&Set::first_n(128));
    raced(
        |n| {
            let (now, cpu) = (up.load(), Set::of([3, 70][n % 2]));
            up.store(&if n & 2 == 0 { now.and_not(&cpu) } else { now | cpu });
        },
        || {
            let seen = up.load();
            assert!(seen.contains_all(&!moving), "{seen:?} lacks a CPU that stayed up");
        },
    );
}
