// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Why reservation admission is the density sum and not the processor-demand
//! (dbf / QPA) test, on one hart driven only by `rt_core`'s CBS.
//!
//! The demand-bound test (Baruah, Rosier & Howell; QPA, Zhang & Burns) is
//! exact for EDF over sporadic tasks `(q, d, t)`: jobs at least `t` apart.
//! It admits strictly more than density (`sum q / min(d, t) <= 1`), which is
//! only sufficient for that model. But the kernel does not admit tasks, it
//! admits CBS servers, and a server here is not a sporadic `(q, d, t)` task:
//! the wake rule (`Cbs::release`) starts a new server period, full budget and
//! deadline `now + d`, for a task that wakes once its deadline is past, so a
//! task that runs its budget and sleeps until its deadline draws `q` every
//! `d`. The rate a server can take is its density, whatever its period, and
//! for servers of rate `q / d` the density sum is the exact EDF bound
//! (implicit deadlines). Admitting by dbf would promise a neighbour a deadline
//! that one such task breaks: `dbf_admits_a_set_a_suspending_server_breaks`.
//!
//! The same simulation, with servers at different priority levels, shows why
//! the cross-level rule (`levels_check`) binds only under fixed priority
//! between levels: under EDF across levels (the default dispatch) a set only
//! that rule refused keeps every deadline; under fixed priority it does not.
//!
//! Registered in `lib.rs` by `#[cfg(test)] mod rt_exactness;`.

use crate::rt_core::*;

/// How one server's task behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arrival {
    /// A job of `q` every `t` from 0 (the sporadic model, at its worst).
    Periodic,
    /// Runs until its budget is gone, sleeps until its server deadline,
    /// wakes then: the most a server can take under the wake rule.
    UntilDeadline,
}

/// One server `(q, d, t)` in ticks, its task at priority `level`.
#[derive(Clone, Copy)]
struct Srv {
    q: u64,
    d: u64,
    t: u64,
    how: Arrival,
    level: u32,
}

/// A server at level 0.
const fn srv(q: u64, d: u64, t: u64, how: Arrival) -> Srv {
    Srv { q, d, t, how, level: 0 }
}

/// [`misses_in`] under EDF across levels, the default dispatch.
fn misses(set: &[Srv], horizon: u64) -> Vec<u32> {
    misses_in(LevelOrder::Edf, set, horizon)
}

/// Deadline misses of each `Periodic` server over `horizon` ticks, one hart,
/// hard CBS, in `rt::pick`'s order: by `dl_rank` of the server's level, then
/// its server deadline. Under `LevelOrder::Edf` every reservation is at one
/// rank (EDF by deadline alone); under `Fixed` a level above runs first. An
/// `UntilDeadline` server's count is always 0: it has no deadline of its own
/// to keep.
fn misses_in(order: LevelOrder, set: &[Srv], horizon: u64) -> Vec<u32> {
    let classes = order == LevelOrder::Edf;
    struct S {
        c: Cbs,
        how: Arrival,
        /// Work left in the current activation.
        left: u64,
        /// The job's own deadline (`Periodic`).
        due: u64,
        /// When an `UntilDeadline` task wakes next.
        wake: u64,
        misses: u32,
    }
    let mut s: Vec<S> = set
        .iter()
        .map(|v| S { c: Cbs::new(v.q, v.t, v.d, true, 0, 0), how: v.how, left: 0, due: 0, wake: 0, misses: 0 })
        .collect();
    let rank: Vec<u32> = set.iter().map(|v| dl_rank(classes, v.level)).collect();
    for now in 0..horizon {
        for j in s.iter_mut() {
            let arrives = match j.how {
                Arrival::Periodic => now % j.c.t == 0,
                Arrival::UntilDeadline => j.left == 0 && now >= j.wake,
            };
            if arrives {
                if j.how == Arrival::Periodic && j.left != 0 {
                    j.misses += 1; // the previous job did not finish
                }
                j.left = j.c.q;
                j.due = now + j.c.d;
                j.c.release_due = true;
                j.c.release(now);
            }
            j.c.replenish_if_due(now);
        }
        let mut pick: Option<usize> = None;
        for k in 0..s.len() {
            if s[k].left == 0 || !s[k].c.eligible() {
                continue;
            }
            pick = match pick {
                Some(p) if !edf_before(rank[k], s[k].c.deadline, rank[p], s[p].c.deadline) => Some(p),
                _ => Some(k),
            };
        }
        let Some(k) = pick else { continue };
        let j = &mut s[k];
        j.left -= 1;
        if j.left == 0 {
            if j.how == Arrival::Periodic && now + 1 > j.due {
                j.misses += 1; // finished late
            }
            // Asleep until the deadline the server holds now.
            j.wake = j.c.deadline;
        }
        if j.c.charge(1) && j.left != 0 {
            j.c.exhaust(now + 1);
        }
    }
    s.iter().map(|j| j.misses).collect()
}

/// The density admission of one hart, as `rt::reserve` applies it.
fn density_admits(set: &[Srv]) -> bool {
    let mut load = HartLoad::default();
    for v in set {
        let Ok(dens) = density_ppm(v.q, v.t, v.d) else { return false };
        if fits_cap(load, dens, false, PPM as u32, PPM).is_err() {
            return false;
        }
        load.total_ppm += dens;
    }
    true
}

/// One hart's admission as `rt::reserve` applies it, server by server in
/// `set` order: the density (`first_fit_by`) and the cross-level rule in
/// `order` (`rt::levels_ok`, which passes `classes::level_order`).
fn admits(order: LevelOrder, set: &[Srv]) -> Result<(), Refusal> {
    let mut load = [HartLoad::default()];
    let mut booked: Vec<Booked> = Vec::new();
    for v in set {
        let dens = density_ppm(v.q, v.t, v.d)?;
        let cand = Booked { level: v.level, q: v.q, d: v.d, density_ppm: dens };
        let mut with = booked.clone();
        with.push(cand);
        first_fit_by(&load, 1, dens, false, PPM as u32, |_| levels_check(order, &with).is_ok())?;
        load[0].total_ppm += dens;
        booked.push(cand);
    }
    Ok(())
}

/// The processor-demand test for sporadic `(q, d, t)` tasks on one hart:
/// utilisation at most 1 and `dbf(L) <= L` at every `L` up to the hyperperiod
/// plus the longest deadline. Small integer sets only; this is the oracle the tests
/// compare the density admission against, not a kernel path.
fn dbf_admits(set: &[Srv]) -> bool {
    let gcd = |mut a: u64, mut b: u64| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    let hyper = set.iter().fold(1u64, |h, v| h / gcd(h, v.t) * v.t);
    // Utilisation at most 1 first: past the bound below only it decides.
    if set.iter().map(|v| v.q * (hyper / v.t)).sum::<u64>() > hyper {
        return false;
    }
    let bound = hyper + set.iter().map(|v| v.d).max().unwrap_or(0);
    (1..=bound).all(|l| {
        let dbf: u64 = set
            .iter()
            .map(|v| if l < v.d { 0 } else { ((l - v.d) / v.t + 1) * v.q })
            .sum();
        dbf <= l
    })
}

const P: Arrival = Arrival::Periodic;
const W: Arrival = Arrival::UntilDeadline;

/// A density-tight hart (1.0 exactly) with the most demanding wake pattern
/// on its tighter server: the neighbour keeps every deadline.
#[test]
fn a_density_admitted_set_keeps_its_deadlines_against_a_suspending_server() {
    let set = [srv(2, 4, 10, W), srv(4, 8, 10, P)];
    assert!(density_admits(&set));
    assert_eq!(misses(&set, 2_000), vec![0, 0]);
}

/// The set the exact test would add: density 1.3, so refused today; dbf
/// feasible (its demand at L = 2, 5, 10, 12 is 1, 5, 5, 6), and with
/// periodic arrivals it does keep every deadline. A server that wakes at its
/// deadline instead takes 1 of every 2 ticks and the neighbour misses, so a
/// dbf admission is a promise the CBS does not keep.
#[test]
fn dbf_admits_a_set_a_suspending_server_breaks() {
    let periodic = [srv(1, 2, 10, P), srv(4, 5, 10, P)];
    let suspending = [srv(1, 2, 10, W), srv(4, 5, 10, P)];
    assert!(!density_admits(&periodic), "density admits a 1.3 hart");
    assert!(dbf_admits(&periodic), "the oracle refuses a feasible set");
    assert_eq!(misses(&periodic, 2_000), vec![0, 0], "the periodic set is not feasible after all");
    let m = misses(&suspending, 2_000);
    assert!(m[1] > 0, "the suspending server did not cost the neighbour a deadline: {m:?}");
}

/// Every set of up to three servers drawn from small parameters that density
/// admits keeps the periodic servers' deadlines whatever subset of servers
/// suspends; and among them some set that dbf admits but density refuses
/// breaks one, so the oracle is not trivially the same test.
#[test]
fn density_admission_holds_for_every_wake_pattern_and_dbf_does_not() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let (mut admitted, mut dbf_broken) = (0, 0);
    for _ in 0..400 {
        let n = 2 + next(2) as usize;
        let mut set = Vec::new();
        for _ in 0..n {
            let t = [6, 8, 10, 12][next(4) as usize];
            let d = 2 + next(t - 1);
            let q = 1 + next(d.min(4));
            set.push(srv(q, d, t, P));
        }
        for pattern in 0u32..(1 << n) {
            let mut s = set.clone();
            for (i, v) in s.iter_mut().enumerate() {
                if pattern & (1 << i) != 0 {
                    v.how = W;
                }
            }
            let m = misses(&s, 600);
            let periodic_misses: u32 = m.iter().sum();
            if density_admits(&s) {
                admitted += 1;
                assert_eq!(periodic_misses, 0, "density admitted a set that missed: q/d/t {:?}",
                    s.iter().map(|v| (v.q, v.d, v.t, v.how == W)).collect::<Vec<_>>());
            } else if dbf_admits(&s) && periodic_misses > 0 {
                dbf_broken += 1;
            }
        }
    }
    assert!(admitted > 100, "too few density-admitted sets drawn ({admitted})");
    assert!(dbf_broken > 0, "no dbf-admitted set was broken by a suspending server");
}

/// The `mixed` pair in ticks: H (5 per 20) at level 4, L (1 per 20,
/// deadline 2) at level 6, 75 % of density.
fn mixed(h: Arrival, l: Arrival) -> [Srv; 2] {
    [Srv { level: 4, ..srv(5, 20, 20, h) }, Srv { level: 6, ..srv(1, 2, 20, l) }]
}

/// Under EDF across levels the cross-level rule does not bind, so the pair it
/// alone refused is admitted, and it keeps every deadline whichever of the
/// two runs its budget and sleeps until its server deadline. Canary
/// `rt-levels-always-canary` (the rule binds under EDF too): refused.
#[test]
fn a_set_only_the_level_rule_refused_is_admitted_under_edf_and_keeps_its_deadlines() {
    assert!(density_admits(&mixed(P, P)), "the density sum refuses it: not a set only the level rule refused");
    assert_eq!(admits(LevelOrder::Fixed, &mixed(P, P)), Err(Refusal::Levels), "the level rule does not refuse it");
    for (h, l) in [(P, P), (W, P), (P, W)] {
        let set = mixed(h, l);
        assert_eq!(admits(LevelOrder::Edf, &set), Ok(()), "EDF across levels refused a set it runs");
        assert_eq!(misses_in(LevelOrder::Edf, &set, 2_000), vec![0, 0], "an admitted set missed");
    }
}

/// Under fixed priority between levels H's 5 ticks run before L's 2-tick
/// deadline, and L misses every job: there the rule must still refuse it.
/// Canary `rt-levels-never-canary` (the rule never binds): admitted.
#[test]
fn a_set_only_the_level_rule_refused_is_still_refused_under_fixed_priority() {
    let set = mixed(P, P);
    assert_eq!(misses_in(LevelOrder::Fixed, &set, 2_000), vec![0, 100], "fixed priority did not cost L its deadlines");
    assert_eq!(admits(LevelOrder::Fixed, &set), Err(Refusal::Levels), "fixed priority admitted a set that misses");
}

// ── The hart is not empty (the `sched-rt` / `sched-rt-util` smokes) ──────
//
// With IRQ_THREADED the kernel's IRQ thread holds a hard reservation in the
// band on the boot hart (IRQ_THREAD_BUDGET_PCT of IRQ_THREAD_PERIOD_US: 10 %
// of 1 ms by default) before any smoke runs, so the smokes size their probes
// from `rt::hart_load` with `headroom` and `ppm_of_us`. One tick is 1 us here.
// Canary `rt-hart-load-canary`: the sizing reads an empty hart (what the
// smokes assumed), and the three probes below are refused as the rows were.

/// The default band cap, `RT_BAND_CAP_PCT` = 95.
const CAP: u32 = 950_000;
/// The IRQ thread's server: its whole budget every period, the most it takes.
const IRQ: Srv = srv(100, 1_000, 1_000, W);

/// What the hart holds before the smoke: the IRQ thread's density, in the band.
fn irq_load() -> HartLoad {
    let d = density_ppm(IRQ.q, IRQ.t, IRQ.d).unwrap();
    HartLoad { total_ppm: d, band_ppm: d }
}

/// The load a smoke sizes from: `rt::hart_load`, or an empty hart under the
/// canary.
fn seen(load: HartLoad) -> HartLoad {
    if cfg!(feature = "rt-hart-load-canary") { HartLoad::default() } else { load }
}

/// Band admission of `set` on one hart that already holds `load`, server by
/// server, as `rt::reserve` books a band reservation; the load after it.
fn band_admits(mut load: HartLoad, set: &[Srv]) -> Result<HartLoad, Refusal> {
    for v in set {
        let dens = density_ppm(v.q, v.t, v.d)?;
        fits(load, dens, true, CAP)?;
        load.total_ppm += dens;
        load.band_ppm += dens;
    }
    Ok(load)
}

/// `headroom` is the largest density `fits` accepts, for a band task and for
/// any other, on an empty, a band-loaded, a mixed and a full hart.
#[test]
fn headroom_is_the_largest_density_fits_accepts() {
    let loads = [
        HartLoad::default(),
        irq_load(),
        HartLoad { total_ppm: 700_000, band_ppm: 700_000 },
        HartLoad { total_ppm: 600_000, band_ppm: 500_000 },
        HartLoad { total_ppm: 980_000, band_ppm: 0 },
        HartLoad { total_ppm: 1_000_000, band_ppm: 900_000 },
    ];
    for l in loads {
        for band in [false, true] {
            let h = headroom(l, band, CAP);
            if h > 0 {
                assert_eq!(fits(l, h, band, CAP), Ok(()), "{l:?} band={band}: headroom {h} does not fit");
            }
            assert!(fits(l, h + 1, band, CAP).is_err(), "{l:?} band={band}: more than headroom {h} fits");
        }
    }
    assert_eq!(headroom(irq_load(), true, CAP), (DL_CAP_PPM as u32 - irq_load().total_ppm).min(850_000));
    assert_eq!(headroom(irq_load(), false, CAP), (DL_CAP_PPM as u32 - irq_load().total_ppm).min(900_000));
}

/// A budget from `ppm_of_us` never has a density above the ppm it was sized
/// from, and one microsecond more does (it is the largest that fits).
#[test]
fn ppm_of_us_is_the_largest_budget_within_the_density() {
    for w in [1_000u64, 2_000, 5_000, 10_000, 15_000, 40_000, 100_000] {
        for ppm in [1u32, 99, 100_000, 210_000, 333_333, 850_000, 999_999, 1_000_000] {
            let q = ppm_of_us(ppm, w);
            if q > 0 {
                assert!(density_ppm(q, w, 0).unwrap() <= ppm, "{q} of {w} is over {ppm}");
            }
            if q < w {
                assert!(density_ppm(q + 1, w, 0).unwrap() > ppm, "{} of {w} still fits {ppm}", q + 1);
            }
        }
    }
}

/// `sched-rt` admit: after the band's 60 %, a band reservation that fills
/// the rest of the hart fits the hart and is refused by the band cap: 40 %
/// on an empty hart, 30 % beside the IRQ thread. Sized from an empty hart
/// (the canary, the old fixed 40 %), beside the IRQ thread it is refused for
/// no room instead, which is the row's old red.
#[test]
fn the_admit_probe_fills_the_hart_and_meets_the_band_cap() {
    for (base, want_us) in [(HartLoad::default(), 4_000), (irq_load(), 3_000)] {
        let band60 = [srv(6_000, 10_000, 10_000, P)];
        let after1 = band_admits(base, &band60).unwrap();
        let sized = band_admits(seen(base), &band60).unwrap();
        let fill_us = ppm_of_us((PPM as u32).saturating_sub(sized.total_ppm), 10_000);
        let fill = density_ppm(fill_us, 10_000, 0).unwrap();
        assert_eq!(fits(after1, fill, true, CAP), Err(Refusal::BandCap), "beside {base:?}");
        assert!(fill > headroom(after1, true, CAP), "the probe fits the band beside {base:?}");
        assert_eq!(fill_us, want_us, "beside {base:?}");
    }
}

/// `sched-rt-util` u93: three fixed servers and a last one that fills the
/// band to 2 % under the cap. Beside the IRQ thread the last takes 11 % (21 %
/// on an empty hart), the hart sums to 93 %, the set is admitted, and no job
/// misses with the IRQ thread taking its whole budget every period. Sized
/// from an empty hart (the canary: the fixed 93 % set), it is refused.
#[test]
fn the_u93_set_filled_beside_the_irq_thread_is_admitted_and_keeps_its_deadlines() {
    let mut set = [srv(1_200, 5_000, 5_000, P), srv(2_400, 10_000, 10_000, P), srv(3_600, 15_000, 20_000, P),
        srv(8_400, 40_000, 40_000, P)];
    let room = headroom(seen(irq_load()), true, CAP).saturating_sub(20_000);
    let others: u32 = set[..3].iter().map(|v| density_ppm(v.q, v.t, v.d).unwrap()).sum();
    set[3].q = ppm_of_us(room - others, set[3].d);
    let after = band_admits(irq_load(), &set).expect("the filled u93 set is refused beside the IRQ thread");
    assert_eq!((set[3].q, after.total_ppm), (4_400, 930_000));
    let mut all = vec![IRQ];
    all.extend_from_slice(&set);
    assert_eq!(misses(&all, 80_000), vec![0; 5], "an admitted set missed beside the IRQ thread");
}

/// `sched-rt-util` suspend: A takes 40 %, or what the band has left beside
/// the 50 % server B and the hart's load: 35 % beside the IRQ thread, which
/// is admitted and keeps every deadline while B and the IRQ thread each take
/// all they may. Sized from an empty hart (the canary, A at 40 %), the band
/// cap refuses the pair.
#[test]
fn the_suspend_pair_beside_the_irq_thread_is_admitted_and_keeps_its_deadlines() {
    let b = srv(1_000, 2_000, 20_000, W);
    let left = headroom(seen(irq_load()), true, CAP).saturating_sub(density_ppm(b.q, b.t, b.d).unwrap());
    let a = srv(ppm_of_us(left, 10_000).min(4_000), 10_000, 10_000, P);
    band_admits(irq_load(), &[a, b]).expect("the suspend pair is refused beside the IRQ thread");
    assert_eq!(a.q, 3_500);
    assert_eq!(misses(&[IRQ, a, b], 100_000), vec![0, 0, 0], "A missed beside B and the IRQ thread");
}
