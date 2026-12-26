// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Fixed-priority admission and enforcement of declared real-time tasks (`rt::declare`).
use crate::rt_core::*;

/// The IRQ thread (100 per 1000), the tick (100 per 4000) and one reservation (1500 per 10000), as `rt::analysis` counts them.
const DL: [Interf; 3] = [Interf { q: 100, t: 1_000 }, Interf { q: 100, t: 4_000 }, Interf { q: 1_500, t: 10_000 }];
const BLOCKING: u64 = 50;
const PERIOD: u64 = 10_000;

fn ten(c: u64) -> Vec<FpDecl> {
    (0..10).map(|i| FpDecl { level: i, c, t: PERIOD }).collect()
}

struct Run {
    worst: Vec<u64>,
    misses: Vec<u32>,
    fair: u64,
    demoted: Vec<usize>,
}

/// What a hart runs, tick by tick, in `rt::pick`'s order: the reservations, then the declared tasks by level, then fair. Task
/// `greedy` wants its whole period every period; a task whose bucket runs empty is demoted (it is fair from then on).
fn run(fp: &[FpDecl], dl: &[Interf], horizon: u64, greedy: Option<usize>) -> Run {
    let mut left = vec![0u64; fp.len()];
    let mut rel = vec![0u64; fp.len()];
    let mut gone = vec![false; fp.len()];
    let mut r = Run { worst: vec![0; fp.len()], misses: vec![0; fp.len()], fair: 0, demoted: vec![] };
    let mut dl_left = vec![0u64; dl.len()];
    let mut bucket: Vec<Budget> = fp.iter().map(|f| Budget::new(f.c, f.t, 0)).collect();
    let mut cur: Option<usize> = None;
    let mut arm_at = u64::MAX;
    for now in 0..horizon {
        for (k, d) in dl.iter().enumerate() {
            if now % d.t == 0 {
                dl_left[k] += d.q;
            }
        }
        for (i, f) in fp.iter().enumerate() {
            if now % f.t == 0 && !gone[i] {
                if left[i] != 0 {
                    r.misses[i] += 1;
                }
                left[i] = if greedy == Some(i) { f.t } else { f.c };
                rel[i] = now;
            }
        }
        let next = if dl_left.iter().any(|&l| l > 0) {
            None
        } else {
            (0..fp.len()).filter(|&i| left[i] > 0 && !gone[i]).min_by_key(|&i| fp[i].level)
        };
        if next != cur {
            if let Some(i) = cur {
                if bucket[i].charge(now) && !gone[i] {
                    gone[i] = true;
                    left[i] = 0;
                    r.demoted.push(i);
                }
            }
            if let Some(i) = next.filter(|&i| !gone[i]) {
                bucket[i].start(now);
                arm_at = now + bucket[i].run_left(now);
            }
            cur = next;
        }
        if let Some(i) = cur.filter(|&i| !gone[i] && now >= arm_at) {
            if bucket[i].charge(now) {
                gone[i] = true;
                left[i] = 0;
                r.demoted.push(i);
                cur = None;
                continue;
            }
            arm_at = now + bucket[i].run_left(now);
        }
        match next.filter(|&i| !gone[i]) {
            Some(i) => {
                left[i] -= 1;
                if left[i] == 0 {
                    r.worst[i] = r.worst[i].max(now + 1 - rel[i]);
                }
            }
            None => {
                if let Some(k) = dl_left.iter().position(|&l| l > 0) {
                    dl_left[k] -= 1;
                } else {
                    r.fair += 1;
                }
            }
        }
    }
    r
}

/// Ten declared tasks, a reservation, the IRQ thread and the tick: admitted, and in a run from the critical instant none misses, each
/// responds within the analysis' bound, no bucket runs empty, and fair gets what the band leaves.
/// **Canary.** `rt-fp-admit-canary` makes `rta_ok` accept every set, so `an_overloaded_set_is_refused` goes red.
#[test]
fn ten_tasks_meet_their_bounds() {
    let fp = ten(560);
    assert!(rta_ok(&fp, &DL, BLOCKING));
    let r = run(&fp, &DL, 10 * PERIOD, None);
    let fair = r.fair;
    assert!(r.misses.iter().all(|&m| m == 0), "misses {:?}", r.misses);
    assert!(r.demoted.is_empty(), "a task inside its declaration ran its bucket empty");
    for (i, w) in r.worst.iter().enumerate() {
        let bound = rta_response(&fp, i, &DL, BLOCKING).unwrap();
        assert!(*w <= bound && *w <= PERIOD, "task {i}: responded in {w}, bound {bound}");
    }
    // Declared 10 x 5.6 %, reservation 15 %, IRQ thread 10 %, tick 2.5 %: fair keeps the rest of the hart.
    let left_per_period = PERIOD - (5_600 + 1_500 + 1_000 + 250);
    assert!(fair + PERIOD / 10 >= 10 * left_per_period, "fair got {fair} of {}", 10 * PERIOD);
}

/// One declared task runs without stopping, at the most urgent level: its budget runs out, it alone is demoted, and every other
/// task meets the analysis' own bound, not a widened one: the runaway took at most `c` plus the tick it was caught on. With a
/// budget that let it take more (a bucket deeper than `c`) the tasks below it respond later than `rta_response` says.
#[test]
fn an_overrunner_is_demoted_alone() {
    let fp = ten(560);
    for greedy in [0usize, 4, 9] {
        let r = run(&fp, &DL, 20 * PERIOD, Some(greedy));
        assert_eq!(r.demoted, vec![greedy], "task {greedy} is the only one demoted");
        for (i, m) in r.misses.iter().enumerate() {
            if i != greedy {
                assert_eq!(*m, 0, "task {i} missed while task {greedy} ran away");
                let bound = rta_response(&fp, i, &DL, BLOCKING).unwrap();
                assert!(r.worst[i] <= bound, "task {i}: {} over {bound}", r.worst[i]);
            }
        }
    }
}

#[test]
fn an_overloaded_set_is_refused() {
    assert!(!rta_ok(&ten(900), &DL, BLOCKING));
    assert!(!rta_ok(&ten(800), &DL, BLOCKING));
    let mut fp = ten(560);
    fp.push(FpDecl { level: 10, c: 3_000, t: PERIOD });
    assert!(!rta_ok(&fp, &DL, BLOCKING), "the eleventh task fits no response bound");
}

/// A reservation that would break a declared task is refused by the same analysis (`rt::reserve` asks it).
#[test]
fn a_breaking_reservation_is_refused() {
    let fp = ten(560);
    let mut dl = DL.to_vec();
    dl.push(Interf { q: 4_000, t: PERIOD });
    assert!(!rta_ok(&fp, &dl, BLOCKING));
    dl.pop();
    dl.push(Interf { q: 100, t: PERIOD });
    assert!(rta_ok(&fp, &dl, BLOCKING));
}

/// The analysis is monotone in the blocking term: a longer lock hold only tightens it.
#[test]
fn more_blocking_never_admits_more() {
    let fp = ten(560);
    let r0 = rta_response(&fp, 9, &DL, 0).unwrap();
    let r1 = rta_response(&fp, 9, &DL, BLOCKING).unwrap();
    assert!(r1 >= r0);
    assert_eq!(rta_response(&fp, 9, &DL, PERIOD), None);
}

/// A task that runs without stopping uses its budget up in `run_left()` ticks, to the tick; one that stays inside its declaration
/// never does, whatever its jobs' phase inside the period. The budget is whole again at each period boundary.
#[test]
fn only_the_runaway_overruns() {
    let (c, t) = (560u64, PERIOD);
    let mut b = Budget::new(c, t, 0);
    b.start(0);
    let left = b.run_left(0);
    assert_eq!(left, c + 1);
    assert!(!b.clone().charge(left - 1));
    assert!(b.charge(left), "no overrun after {left} ticks of running");
    let mut b = Budget::new(c, t, 0);
    for k in 0..50u64 {
        let at = k * t + 123;
        b.start(at);
        assert!(!b.stop(at + c), "a job of exactly c overran in period {k}");
    }
    // A job that straddles a boundary pays each period for the part in it.
    let mut b = Budget::new(c, t, 0);
    b.start(t - c / 2);
    assert!(!b.stop(t + c / 2));
    b.start(t + c);
    assert!(b.stop(t + c + c / 2 + 1), "c + 1 ticks in one period did not overrun");
    // Running through a whole period is an overrun, and so is running through several.
    let mut b = Budget::new(c, t, 0);
    b.start(5);
    assert!(b.charge(3 * t + 7));
}

/// An overrunner is found alone: every other task's budget is its own, so it stays whole while the runaway's runs out.
#[test]
fn the_budgets_are_per_task() {
    let fp = ten(560);
    let mut b: Vec<Budget> = fp.iter().map(|f| Budget::new(f.c, f.t, 0)).collect();
    let run_left = b[3].run_left(0);
    b[3].start(0);
    assert!(b[3].charge(run_left + 1));
    for (i, other) in b.iter_mut().enumerate() {
        if i != 3 {
            other.start(run_left + 1);
            assert!(!other.charge(run_left + 1 + 560), "task {i} paid for task 3");
        }
    }
}

/// Hand-computed responses. A (level 1, c 2), B (level 2, c 3), C (level 2, c 3), all period 20, blocking 1: A has nothing above
/// it, so `R = 1 + 2`; B has A above it, `R = 1 + 3 + 2 = 6`; a task at the same level interferes too, so B beside C and A is
/// `1 + 3 + 2 + 3 = 9` (the same level counts, or the equal-level case would be 6).
#[test]
fn the_exact_response_time() {
    let a = FpDecl { level: 1, c: 2, t: 20 };
    let b = FpDecl { level: 2, c: 3, t: 20 };
    let c = FpDecl { level: 2, c: 3, t: 20 };
    assert_eq!(rta_response(&[a, b], 0, &[], 1), Some(3));
    assert_eq!(rta_response(&[a, b], 1, &[], 1), Some(6));
    assert_eq!(rta_response(&[a, b, c], 1, &[], 1), Some(9));
    assert_eq!(rta_response(&[a, b, c], 2, &[], 1), Some(9));
    assert_eq!(rta_response(&[a, b, c], 0, &[], 1), Some(3), "a task below does not interfere");
    // One reservation, 1 per 5: A runs `1 + 2 + ceil((R + 1) / 5)`: 3 → 4 → 4.
    let dl = [Interf { q: 1, t: 5 }];
    assert_eq!(rta_response(&[a], 0, &dl, 1), Some(4));
    // The blocking term enters once as a delay and once in the window: without it A is `2 + ceil(R / 5)`: 3.
    assert_eq!(rta_response(&[a], 0, &dl, 0), Some(3));
    // Over the period: refused.
    let tight = FpDecl { level: 1, c: 2, t: 3 };
    assert_eq!(rta_response(&[tight], 0, &dl, 1), None);
}

/// The walk that does not settle in its rounds is refused, not admitted: a set that needs two rounds fails with one.
#[test]
fn a_long_walk_is_refused() {
    let a = FpDecl { level: 1, c: 2, t: 20 };
    let dl = [Interf { q: 1, t: 5 }];
    assert_eq!(rta_response_within(&[a], 0, &dl, 1, 4), Some(4));
    assert_eq!(rta_response_within(&[a], 0, &dl, 1, 1), None);
    assert_eq!(rta_response(&[a], 0, &dl, 1), Some(4));
}

/// What outranks the declared tasks of a hart is its reservations, the candidate and the tick, and the tick is not optional.
#[test]
fn tick_and_reservations_are_counted() {
    let tick = tick_interferer(100, 10_000_000, 100);
    assert_eq!((tick.q, tick.t), (1_000, 100_000));
    let resv = [Interf { q: 7, t: 70 }];
    let (dl, n) = dl_interferers(&resv, Some(Interf { q: 9, t: 90 }), tick);
    assert_eq!(&dl[..n], &[Interf { q: 7, t: 70 }, Interf { q: 9, t: 90 }, tick]);
    let (dl, n) = dl_interferers(&[], None, tick);
    assert_eq!(&dl[..n], &[tick]);
    // A task that takes all but 0.5 % of its period fits alone and fails beside a tick that costs 1 %.
    let t = 100_000u64;
    let fp = FpDecl { level: 0, c: t - 500, t };
    assert!(rta_ok(&[fp], &[], 0));
    assert!(!rta_ok(&[fp], &dl[..n], 0), "the tick (1 %) did not count");
}

/// A declared task is taken out of the ledger once: a second path to the same slot, or a slot another task has taken since,
/// changes nothing. **Canary** `rt-unbook-unchecked-canary`.
#[test]
fn a_second_unbook_takes_nothing() {
    let mut load = HartLoad { total_ppm: 100_000, band_ppm: 100_000 };
    assert!(unbook_once(5, 5, &mut load, 40_000));
    assert_eq!((load.total_ppm, load.band_ppm), (60_000, 60_000));
    assert!(!unbook_once(usize::MAX, 5, &mut load, 40_000), "the slot was empty");
    assert_eq!((load.total_ppm, load.band_ppm), (60_000, 60_000), "an empty slot gave its density back twice");
    assert!(!unbook_once(7, 5, &mut load, 40_000), "the slot belongs to another task now");
    assert_eq!((load.total_ppm, load.band_ppm), (60_000, 60_000));
}

/// Two declared tasks that overrun before the pick are both held, in order, and one that overruns twice is held once.
#[test]
fn both_overruns_are_kept() {
    let mut due = DueSet::<4>::EMPTY;
    assert!(due.is_empty());
    assert!(due.mark(9));
    assert!(due.mark(3));
    assert!(due.mark(9));
    let (ids, n) = due.take();
    assert_eq!(&ids[..n], &[9, 3]);
    assert!(due.is_empty());
    for i in 0..4 {
        assert!(due.mark(i));
    }
    assert!(!due.mark(4), "a full set must say so");
}

/// A demoted task waits `RELATCH_PERIODS` of its own periods before it may declare again.
#[test]
fn the_latch_is_whole_periods() {
    assert_eq!(latch_until(1_000, 200), 1_000 + 200 * RELATCH_PERIODS);
    assert_eq!(latch_until(u64::MAX - 1, 200), u64::MAX);
}

/// Admission is bounded: it walks on a copy, off the lock; the pieces that keep it so are named in the sources.
#[test]
fn admission_walks_off_the_lock() {
    let rt = include_str!("../../../../crates/core/sched/src/rt.rs");
    let admit = include_str!("../../../../crates/core/sched/src/rt/admit.rs");
    let declare = include_str!("../../../../crates/core/sched/src/rt/declare.rs");
    let src = format!("{rt}\n{admit}\n{declare}");
    let body = |name: &str| {
        let at = src.find(name).unwrap_or_else(|| panic!("{name} is gone"));
        let open = at + src[at..].find('{').unwrap();
        let mut depth = 0usize;
        for (i, ch) in src[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &src[open..open + i + 1];
                    }
                }
                _ => {}
            }
        }
        panic!("{name} does not end");
    };
    for f in ["fn declare_booked(", "fn reserve_asked(", "pub fn check("] {
        let b = body(f);
        assert!(b.contains("admit_fit("), "{f} does not admit through admit_fit");
        assert!(!b.contains("rta_ok(") && !b.contains("first_fit_by("), "{f} walks the analysis itself, under its lock");
    }
    let fit = body("fn admit_fit(");
    let walk = fit.find("rt_core::rta_ok(").expect("admit_fit does not run the walk");
    let release = fit.find("drop(load)").expect("admit_fit keeps the lock over the walk");
    let retake = fit[walk..].find("ADMIT.lock_irqsave()").expect("admit_fit does not take the lock again");
    assert!(release < walk && retake > 0, "the walk is not between the unlock and the lock");
    assert!(fit.contains("ADMIT_GEN.load(") && fit.contains("ADMIT_RACES"), "a copy is used without checking it is current");
    let an = body("fn analysis(");
    assert!(an.contains("rt_core::dl_interferers(&resv[..nr], extra_dl, tick)") && an.contains("tick_interferer(") && an.contains("RT_TICK_COST_US"),
        "the tick or the reservations are not what analysis hands the walk");
    let un = body("fn unbook_fp(");
    assert!(un.contains("unbook_once("), "a declared task leaves the ledger without the check under the lock");
    let cf = body("fn charge_fp(");
    assert!(cf.contains("o.due.mark(") && !cf.contains("== usize::MAX"), "an overrun is not kept");
    assert!(!body("fn flush_demote(").contains("kwarn!"), "the pick writes the console");
}

#[test]
fn a_class_change_orders_steps() {
    let declare = include_str!("../../../../crates/core/sched/src/rt/declare.rs");
    let at = declare.find("pub fn declare_and_enter(").expect("declare_and_enter is gone");
    let body = &declare[at..];
    let d = body.find("|| declare_booked(idx, level, runtime_us, period_us, true, &asked))?;").expect("it does not book deferred, or ignores a refusal");
    let p = body.find("set_base_priority(idx, level)").expect("the priority is never set");
    let c = body.find("begin_charging(idx, b.here)").expect("the task is never charged");
    let g = body.find("task_declared(idx).is_none()").expect("the declaration is not checked after the priority is set");
    let r = body.find("set_base_priority(idx, b.back)").expect("a demoted task is not put back to fair");
    assert!(d < p && p < c && c < g && g < r, "declare, priority, charge, check, restore are out of order");
    let line = declare.find("[SCHED-RT] declared").expect("the declared line is gone");
    assert!(line < at, "the declared line is printed after the task is charged");
    let plain = &declare[declare.find("pub fn declare(").expect("declare is gone")..];
    assert!(plain[..plain.find("}\n").unwrap()].contains("declare_booked(idx, level, runtime_us, period_us, false, "), "declare defers its charge");
    let payer = include_str!("../../../../crates/core/sched/src/rt/payer.rs");
    assert!(payer.contains("armed[slot].load(") && include_str!("../../../../crates/core/sched/src/rt/lend.rs").contains(".filter(|&(slot, _)| m.armed(slot))"),
        "a booked task is charged before its priority is set");
    let sc = include_str!("../../../../crates/core/syscall/src/schedctl.rs");
    assert!(sc.contains("azos_sched::rt::declare_and_enter(idx, prio as u32, runtime_us, period_us)"), "SYS_SCHEDCTL RT does not go through it");
}

/// A running caller that reserves on its own hart is charged from its admission: it spins and never switches, and the tick
/// throttles it when its budget is gone. The hart by the rules of `rt::start_reserved` and `rt::tick`, the server the kernel's.
#[test]
fn a_caller_that_reserves_at_home_is_throttled_without_a_switch() {
    const TICK: u64 = 10;
    let (home, booked) = (0usize, 0usize);
    let mut r = Cbs::admitted(60, 100, 100, booked as u8, 600_000);
    let charged = starts_here(true, booked, home);
    if charged {
        r.release(0);
    }
    let throttled = (1..=20).find(|k| {
        if charged {
            r.charge_running(TICK, k * TICK);
        }
        r.throttled
    });
    assert_eq!(throttled, Some(6), "a caller that never switches runs past its reservation");
    assert_eq!(r.overruns, 1);
    assert!(!r.replenish_if_due(99) && r.replenish_if_due(100), "its budget comes back with its deadline");

    let rt = include_str!("../../../../crates/core/sched/src/rt.rs").split_whitespace().collect::<String>();
    let from = |s: &str| &rt[rt.find(s).unwrap_or_else(|| panic!("rt.rs lost `{s}`"))..];
    let reserve = from("fnreserve_asked(");
    let at = |s: &str| reserve.find(s).unwrap_or_else(|| panic!("reserve lost `{s}`"));
    let start = at("ifrt_core::starts_here(here,cpu,me){start_reserved(cpu,k,idx);}");
    assert!(at("Ok((cpu,density,load[cpu],prev_affinity,here,k))})();") < start && start < at("drop(admission);"),
        "the charge starts under the admission lock, or once the caller may have left the hart");
    let own = from("fnstart_reserved(");
    let at = |s: &str| own.find(s).unwrap_or_else(|| panic!("start_reserved lost `{s}`"));
    assert!(at("disable_all();") < at("letat=now();") && at("letat=now();") < at("charge_cur(&muth,at,true);"));
    assert!(at("charge_cur(&muth,at,true);") < at("h.run_on(k,idx,at);") && at("h.run_on(k,idx,at);") < at("arm(&h,at,u64::MAX);"));
    let run = from("fnrun_on(");
    assert!(run.starts_with("fnrun_on(&mutself,k:usize,idx:usize,now:u64){ifself.res[k].release_due{wake(&mutself.res[k],now);}self.o.cur=idx;"),
        "a reservation starts with no budget");
}
