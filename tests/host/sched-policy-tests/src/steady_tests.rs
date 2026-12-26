// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two tasks trade one CPU: `beats` tells a trade at the slice from one at the tick, also when the host stops the CPU.

#[path = "../../../../kernel/src/boot/sched/ktests/steady.rs"]
mod steady;

use super::tid_lookup::{body, strip};
use steady::{two_in_a_tick, LentCall, Overtime, Share, Shares, Stalls, Timed, Turns, Wake};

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

/// The boards that tick at 250 Hz time the hinted slice, where the default one says nothing; at both rates the bound follows the turns.
///
/// Mutant `slice-test-takes-any-slice`.
#[test]
fn slice_fits_twice_in_tick() {
    let slices = [azos_limits::FAIR_SLICE_US, azos_limits::FAIR_SLICE_LATENCY_US];
    let tick = |hz: u64| 1_000_000 / hz;
    assert_eq!(two_in_a_tick(tick(100), [3_000, 1_000]), Some(0));
    assert_eq!(two_in_a_tick(tick(250), [3_000, 1_000]), Some(1));
    assert_eq!(two_in_a_tick(tick(500), [3_000, 1_000]), None, "two of them are the tick");
    assert_eq!(two_in_a_tick(tick(100), [0, 0]), None);
    assert!([100, 250].iter().any(|&hz| two_in_a_tick(tick(hz), slices).is_some()), "this build times no rate");
    for (hz, slice) in [(100, 3_000), (250, 1_000)] {
        assert!(trade(slice, 200, 0).beats(tick(hz), 2 * slice), "{hz} Hz: turns of one slice");
        assert!(!trade(tick(hz), 200, 0).beats(tick(hz), 2 * slice), "{hz} Hz: turns of a tick");
    }
}

#[test]
fn stopped_time_adds_up() {
    let mut s = Stalls::new(100, GAP);
    assert_eq!(s.look(100 + GAP), 0, "a gap of the bound is not a stop");
    assert_eq!(s.look(5_100), 4_000);
    assert_eq!(s.look(5_200), 4_000);
    assert_eq!(s.look(7_200), 6_000);
}

const BOUND: u64 = 5_000;

/// A sleeper due at 2 000 beside a task that runs from 0, and wakes at `woke`. The CPU is stopped for `stop` at 3 000; from `owed` on, its
/// timer interrupt is owed.
fn beside(woke: u64, stop: u64, owed: u64) -> Wake {
    let o = Overtime::new();
    o.due(2_000);
    for now in (0..3_000).step_by(READ as usize) {
        o.look(now, GAP, now >= owed);
    }
    for now in (3_000 + stop..woke).step_by(READ as usize) {
        o.look(now, GAP, now >= owed);
    }
    o.wake(woke - 2_000, BOUND)
}

#[test]
fn other_task_run_is_late() {
    assert_eq!(beside(2_100, 0, u64::MAX), Wake::OnTime);
    assert_eq!(beside(2_000 + BOUND, 0, u64::MAX), Wake::OnTime);
    assert_eq!(beside(12_000, 0, u64::MAX), Wake::Late);
    assert_eq!(beside(42_000, 30_000, u64::MAX), Wake::Late, "a stop does not excuse the time the other task ran after it");
}

#[test]
fn stopped_wake_is_not_late() {
    assert_eq!(beside(33_100, 30_000, u64::MAX), Wake::Unknown);
    assert_eq!(beside(12_000, 0, 2_000), Wake::Unknown, "the timer interrupt had not come");
}

#[test]
fn time_before_due_not_counted() {
    assert_eq!(beside(2_000 + BOUND + READ, 0, u64::MAX), Wake::Unknown);
    let o = Overtime::new();
    for due in [10_000u64, 20_000] {
        o.due(due);
        for now in (due - 9_000..due + 4_000).step_by(READ as usize) {
            o.look(now, GAP, false);
        }
        assert_eq!(o.wake(6_000, BOUND), Wake::Unknown, "sleeper due at {due}");
    }
}

const IN_TIME: LentCall = LentCall { served: true, ended: false, demoted: false, as_told: true, wake: Wake::OnTime };

/// Mutants `steady-unknown-wake-passes`, `steady-unserved-call-passes` and `steady-demotion-accuses`.
#[test]
fn stopped_call_says_nothing() {
    assert_eq!(IN_TIME.says(), Ok(true));
    let late = LentCall { wake: Wake::Unknown, ..IN_TIME };
    for call in [
        late,
        LentCall { demoted: true, ..late },
        LentCall { ended: true, as_told: false, ..late },
        LentCall { demoted: true, ..IN_TIME },
        LentCall { ended: true, as_told: false, ..IN_TIME },
        LentCall { served: false, ..IN_TIME },
        LentCall { served: false, as_told: false, ..IN_TIME },
    ] {
        assert_eq!(call.says(), Ok(false), "{call:?}");
    }
}

/// Mutants `steady-overrun-excused` and `steady-wrong-answer-passes`.
#[test]
fn overrun_is_never_excused() {
    let late = LentCall { wake: Wake::Late, ..IN_TIME };
    for call in [late, LentCall { demoted: true, ..late }, LentCall { ended: true, as_told: false, ..late }] {
        assert!(call.says().is_err(), "{call:?}");
    }
    assert!(LentCall { as_told: false, ..IN_TIME }.says().is_err(), "the server had not answered, and the call ended by neither way");
}

const WEIGHTS: [u64; 2] = [7, 3];
const TURN: u64 = 3_000;

/// Two tasks that share a CPU by `weights`: the one behind for its weight runs next.
struct Pair {
    shares: Shares,
    weights: [u64; 2],
    charged: [u64; 2],
    now: u64,
}

impl Pair {
    fn new(weights: [u64; 2]) -> Self {
        Self { shares: Shares::new(), weights, charged: [0; 2], now: 1 }
    }

    fn next(&self) -> usize {
        usize::from(self.charged[1] * self.weights[0] < self.charged[0] * self.weights[1])
    }

    /// `who` runs one turn. Halfway the CPU leaves it for `stop`, which it is charged for, and for `away`, which it is not.
    fn turn(&mut self, who: usize, stop: u64, away: u64) {
        for k in 0..TURN / READ {
            if k == TURN / READ / 2 {
                self.now += stop + away;
            }
            self.shares.look(who, self.now, GAP);
            self.now += READ;
        }
        self.charged[who] += TURN + stop;
    }

    /// `n` turns, those of the second task stopped for `stop`.
    fn turns(&mut self, n: u32, stop: u64) {
        for _ in 0..n {
            let who = self.next();
            self.turn(who, if who == 1 { stop } else { 0 }, 0);
        }
    }

    fn says(&self) -> Share {
        self.shares.says(self.charged, WEIGHTS, 8)
    }
}

/// The second task works in 3 000 of each 23 000 ticks it is charged for, so the first does 94 % of the work and has its 70 % of the time.
#[test]
fn stopped_task_keeps_its_share() {
    let mut p = Pair::new(WEIGHTS);
    p.turns(400, 20_000);
    assert_eq!(p.says(), Share::Right);
}

/// Mutant `steady-share-never-wrong`.
#[test]
fn equal_shares_are_wrong() {
    for stop in [0, 20_000] {
        let mut p = Pair::new([1, 1]);
        p.turns(400, stop);
        assert_eq!(p.says(), Share::Wrong, "stops of {stop}");
    }
}

/// Mutant `steady-late-stop-is-wrong`.
#[test]
fn late_stop_says_nothing() {
    let mut p = Pair::new(WEIGHTS);
    p.turns(400, 0);
    p.turn(1, 300_000, 0);
    assert_eq!(p.says(), Share::Unknown);
    p.turns(400, 0);
    assert_eq!(p.says(), Share::Right, "the scheduler makes up for it");
}

/// Mutants `steady-uncharged-is-right`, `steady-share-before-window`.
#[test]
fn uncharged_run_is_told() {
    let mut p = Pair::new(WEIGHTS);
    for _ in 0..400 {
        p.turn(0, 0, 0);
    }
    p.shares.open();
    p.charged = [0; 2];
    p.turns(400, 0);
    assert_eq!(p.says(), Share::Right, "what ran before the window counts");
    let half = p.charged.map(|c| c / 2);
    assert_eq!(p.shares.says(half, WEIGHTS, 8), Share::Uncharged);
}

/// Mutant `steady-time-away-is-run`.
#[test]
fn time_away_is_not_run() {
    let mut p = Pair::new(WEIGHTS);
    for _ in 0..400 {
        let who = p.next();
        p.turn(who, 0, 2 * TURN);
    }
    assert_eq!(p.says(), Share::Right);
}

/// An interrupt between the start of the run and the booking is taken out of nothing: both sit in one masked step.
#[test]
fn self_declared_run_starts_masked() {
    let rt = strip(include_str!("../../../../crates/core/sched/src/rt.rs"));
    let start = body(&rt, "fn start_running(");
    let at = |needle: &str| start.find(needle).unwrap_or_else(|| panic!("{needle} is gone"));
    assert!(at("disable_all()") < at("now()"));
    assert!(at("now()") < at("h.fp[k].start(at)"));
    assert!(at("h.fp[k].start(at)") < at("fp_cur = idx"));
    assert!(at("fp_cur = idx") < at("restore(irqs)"));
}
