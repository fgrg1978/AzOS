// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two tasks trade one CPU: `beats` tells a trade at the slice from one at the tick, also when the host stops the CPU.

#[path = "../../../../kernel/src/boot/sched/ktests/steady.rs"]
mod steady;

use super::tid_lookup::{body, strip};
use steady::{Stalls, Timed, Turns};

const TICK: u64 = 10_000;
const SLICES: u64 = 6_000;
const GAP: u64 = 1_000;
const READ: u64 = 10;

/// Task `who` reads the counter from `from` until `to`.
fn runs(t: &Turns, who: u64, from: u64, to: u64) {
    for now in (from..to).step_by(READ as usize) {
        t.look(who, now, GAP);
    }
}

/// `n` turns of `each` ticks. After every third, the host stops the CPU for `stop` at the switch: the tick set there comes `stop` early for the task.
fn trade(each: u64, n: u64, stop: u64) -> Timed {
    let t = Turns::new();
    let mut now = 1;
    for k in 0..n {
        let late = if k % 3 == 2 { stop } else { 0 };
        runs(&t, 1 + k % 2, now + late, now + each);
        now += each;
    }
    t.timed()
}

#[test]
fn slices_beat_the_tick() {
    let t = trade(3_700, 100, 0);
    assert_eq!((t.count, t.stops), (98, 0), "the first turn and the last one are not counted");
    assert_eq!((t.ticks, t.longest), (98 * 3_700, 3_700));
    assert!(t.beats(TICK, SLICES));
    assert!(!trade(TICK, 100, 0).beats(TICK, SLICES));
}

#[test]
fn stopped_tick_is_not_fast() {
    let t = trade(TICK, 100, 9_000);
    assert_eq!(t.stops, 33);
    assert_eq!(t.longest, TICK);
    assert_eq!(t.ticks, t.count * TICK, "a turn cut short by a stop was counted: {t:?}");
    assert!(t.count > 20 && !t.beats(TICK, SLICES));
}

#[test]
fn stopped_slice_is_not_slow() {
    let t = Turns::new();
    let mut now = 1;
    for k in 0..90u64 {
        let stop = if k % 3 == 2 { 30_000 } else { 0 };
        runs(&t, 1 + k % 2, now, now + 1_800);
        runs(&t, 1 + k % 2, now + 1_800 + stop, now + 3_700 + stop);
        now += 3_700 + stop;
    }
    let t = t.timed();
    assert_eq!((t.stops, t.longest), (30, 3_700));
    assert!(t.count > 20 && t.beats(TICK, SLICES));
}

#[test]
fn reset_forgets_the_run() {
    let t = Turns::new();
    runs(&t, 1, 0, 5_000);
    runs(&t, 2, 5_000, 9_000);
    runs(&t, 1, 9_000, 9_100);
    assert_eq!(t.timed().count, 1);
    t.reset();
    runs(&t, 2, 900_000, 901_000);
    assert_eq!(t.timed(), Timed { ticks: 0, count: 0, longest: 0, stops: 0 });
}

#[test]
fn the_bound_is_halfway() {
    let t = |count| Timed { ticks: 400_000, count, longest: 0, stops: 0 };
    assert!(!t(53).beats(TICK, SLICES) && t(54).beats(TICK, SLICES));
}

#[test]
fn stopped_time_adds_up() {
    let mut s = Stalls::new(100, GAP);
    assert_eq!(s.look(100 + GAP), 0, "a gap of the bound is not a stop");
    assert_eq!(s.look(5_100), 4_000);
    assert_eq!(s.look(5_200), 4_000);
    assert_eq!(s.look(7_200), 6_000);
}

/// An interrupt between the start of the run and the booking is taken out of nothing: both sit in one masked step.
#[test]
fn self_declared_run_starts_masked() {
    let rt = strip(include_str!("../../../../crates/core/sched/src/rt.rs"));
    let start = body(&rt, "fn start_running(");
    let at = |needle: &str| start.find(needle).unwrap_or_else(|| panic!("{needle} is gone"));
    assert!(at("disable_all()") < at("now()"));
    assert!(at("now()") < at("b.start(at)"));
    assert!(at("b.start(at)") < at("fp_cur = idx"));
    assert!(at("fp_cur = idx") < at("restore(irqs)"));
}
