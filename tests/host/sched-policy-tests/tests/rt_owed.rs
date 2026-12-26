// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Threads that book, use their budget, exit and hand on to the next one stay inside the share one thread may book (`rt/owed.rs`), and
//! what they leave booked is over in time.

use azos_sched_core::rt_core::{self, density_ppm, first_fit_by, Budget, Cbs, HartLoad, Lead};

#[path = "../../../../crates/core/sched/src/rt/owed.rs"]
mod owed;

use owed::{drained_by, Debt, Ledger, Owed, DEBTS, OWERS};

const CPUS: usize = 2;
const C: u64 = 60;
const T: u64 = 100;
const PPM: u32 = 600_000;
const BAND: u32 = 950_000;
const RELAYS: u32 = 7;

/// What a thread of a relay asks for.
#[derive(Clone, Copy, PartialEq)]
enum Ask {
    Declared,
    Reservation,
}

/// The budget of the thread that has the booking now.
enum Runs {
    Declared(Budget),
    Reservation(Cbs),
}

impl Runs {
    fn new(ask: Ask, now: u64) -> Self {
        match ask {
            Ask::Declared => {
                let mut b = Budget::new(C, T, now);
                b.start(now);
                Self::Declared(b)
            }
            Ask::Reservation => {
                let mut r = Cbs::admitted(C, T, T, 0, PPM);
                r.release(now);
                Self::Reservation(r)
            }
        }
    }

    /// It ran from `from` to `now` and exits.
    fn exit(self, from: u64, now: u64) -> Lead {
        match self {
            Self::Declared(mut b) => {
                b.charge(now);
                b.lead(now)
            }
            Self::Reservation(mut r) => {
                r.charge(now - from);
                r.lead()
            }
        }
    }
}

/// A relay of threads of Domain [`RELAYS`]: each asks from the instant the one before it exits, on a CPU that has room (`cpus` of them),
/// and runs `run` ticks. What they ran in `span` ticks.
fn relay(ask: Ask, cpus: usize, run: u64, span: u64) -> u64 {
    let mut l = Ledger::<CPUS>::new();
    let (mut now, mut ran) = (0, 0);
    while now < span {
        let row_holds = PPM + l.owes(RELAYS, now) <= PPM;
        let cpu = first_fit_by(&l.booked(now)[..cpus], u64::MAX, PPM, ask == Ask::Declared, BAND, |_| true);
        let (true, Ok(cpu)) = (row_holds || cpus == 1, cpu) else {
            now += 1;
            continue;
        };
        l[cpu].total_ppm += PPM;
        let thread = Runs::new(ask, now);
        let from = now;
        now += run;
        ran += run;
        l[cpu].total_ppm -= PPM;
        l.leave(cpu, RELAYS, Debt::new(thread.exit(from, now), PPM, ask == Ask::Declared), now);
    }
    ran
}

/// Mutants `rt-budget-owes-nothing`, `rt-cbs-owes-nothing`, `rt-owed-uncounted`.
#[test]
fn relay_keeps_the_cpu_share() {
    for ask in [Ask::Declared, Ask::Reservation] {
        for run in [1, 7, 30, C - 1, C] {
            let ran = relay(ask, 1, run, 100 * T);
            assert!(ran <= 100 * C + C, "threads of {run} ticks ran {ran} of {}", 100 * C);
            assert!(ran >= 80 * C, "threads of {run} ticks were kept out: {ran}");
        }
    }
}

/// The next thread finds the other CPU empty: its Domain's row is what holds it. Mutant `rt-domain-owes-nothing`.
#[test]
fn relay_keeps_the_domain_share() {
    for ask in [Ask::Declared, Ask::Reservation] {
        let ran = relay(ask, CPUS, C, 100 * T);
        assert!(ran <= 100 * C + C, "the Domain ran {ran} of {}", 100 * C);
    }
}

/// A program that used little before it ended starts again at once, whatever the period it named.
#[test]
fn little_use_owes_little() {
    let year = 1 << 50;
    let mut b = Budget::new(year / 2, year, 1_000);
    assert_eq!(b.lead(1_000).until, 1_000, "one that never ran");
    b.start(1_000);
    b.charge(1_010);
    assert_eq!(b.lead(1_010), Lead { until: 1_020, ran: 10 });
    let mut late = Budget::new(C, T, 0);
    late.start(80);
    late.charge(90);
    assert!(late.lead(90).until <= 90, "one behind its rate");

    let mut r = Cbs::admitted(year / 2, year, year, 0, 500_000);
    assert_eq!(r.lead().until, 0, "one that never ran");
    r.release(1_000);
    r.charge(10);
    assert_eq!(r.lead(), Lead { until: 1_020, ran: 10 });
}

/// One that overran waits for its period, not for the time its rate would need. Mutant `rt-overrun-owes-ages`.
#[test]
fn nobody_owes_past_the_period() {
    let mut b = Budget::new(1, T, 0);
    b.start(0);
    b.charge(T - 1);
    assert_eq!(b.lead(T - 1).until, T);
    b.stop(T);
    assert!(b.lead(T).until <= T);
    assert_eq!(b.lead(3 * T), Lead::NONE, "a period that is over is forgotten");
    let mut r = Cbs::admitted(C, T, T, 0, PPM);
    r.release(5);
    r.charge_running(C + 9, 5 + C + 9);
    assert_eq!(r.lead().until, 5 + T);
}

fn debt(until: u64, ppm: u32) -> Debt {
    Debt::new(Lead { until, ran: 1 }, ppm, false)
}

/// More threads than places: the time owed is neither forgotten nor grown, and nothing outlives the longest debt.
/// Mutants `rt-debt-overwritten`, `rt-debt-joined-long`.
#[test]
fn full_table_keeps_the_time() {
    const NOW: u64 = 1_000;
    let mut o = Owed::<4>::new();
    let mut apart = 0u128;
    for i in 0..60u64 {
        let d = debt(NOW + 1_000 + i * 7919 % 5_000, 1_000 + (i as u32 * 613) % 9_000);
        apart += d.owed(NOW);
        o.add(d, NOW);
    }
    let kept: u128 = o.due(NOW).map(|d| d.owed(NOW)).sum();
    let ppm: u128 = o.due(NOW).map(|d| u128::from(d.load.total_ppm)).sum();
    assert!(kept >= apart && kept <= apart + 60 * ppm, "{kept} for {apart}");
    assert_eq!(o.due(NOW).map(|d| d.ran).sum::<u64>(), 60);
    assert!(o.due(NOW).all(|d| d.until <= NOW + 6_000));
    assert_eq!(o.due(NOW + 6_000).count(), 0);
}

/// A crowd of small Domains neither pushes out a large debt nor frees a CPU, and a slot's next Domain owes nothing.
/// Mutants `rt-owers-any-place`, `rt-owers-small-evicts`.
#[test]
fn crowd_frees_no_share() {
    const NOW: u64 = 10;
    let mut l = Ledger::<CPUS>::new();
    l.leave(0, RELAYS, debt(NOW + 5_000, PPM), NOW);
    let crowd = 2 * (OWERS + DEBTS) as u32;
    for key in 0..crowd {
        l.leave(0, 1_000 + key, debt(NOW + 1_000 + u64::from(key), 100), NOW);
    }
    assert_eq!(l.owes(RELAYS, NOW), PPM);
    assert_eq!(l.booked(NOW)[0].total_ppm, PPM + 100 * crowd);
    assert_eq!((l.booked(NOW)[1], l.ran(0, NOW)), (HartLoad::default(), 1 + u64::from(crowd)));
    assert_eq!(l.owes(RELAYS + (1 << 16), NOW), 0, "a later Domain in the same slot");
    l.leave(1, 9_999, debt(NOW + 1, 1), NOW);
    assert_eq!(l.owes(9_999, NOW), 0, "it owes least, and pushes out nobody");
    l.leave(1, 0, debt(NOW + 5_000, 1), NOW);
    assert_eq!((l.owes(0, NOW), l.booked(NOW)[1].total_ppm), (0, 2), "a task of no Domain");
}

/// What a debt leaves of a CPU is the room of others, and all of it comes back. Mutant `rt-debt-for-ever`.
#[test]
fn debts_end() {
    let mut l = Ledger::<CPUS>::new();
    l[0].total_ppm = 200_000;
    l.leave(0, RELAYS, Debt::new(Lead { until: 90, ran: 50 }, 700_000, true), 50);
    assert_eq!(l.booked(89)[0], HartLoad { total_ppm: 900_000, band_ppm: 700_000 });
    assert_eq!((l.live()[0].total_ppm, l[0].total_ppm), (200_000, 200_000), "a debt is not a booking in force");
    assert!(l.is_draining(89) && !l.is_draining(90));
    assert_eq!((l.booked(90)[0].total_ppm, l.ran(0, 90), l.owes(RELAYS, 90)), (200_000, 0, 0));
    l.leave(0, RELAYS, Debt::new(Lead { until: 95, ran: 1 }, density_ppm(1, 4, 0).unwrap(), true), 95);
    assert!(!l.is_draining(95), "a debt that is over when its thread leaves is none");
}

/// The run of a thread that is gone still stands before the others in a window that is open: once, whatever the window.
#[test]
fn past_run_counts_once() {
    let me = [rt_core::FpDecl { level: 5, c: 30, t: T }];
    let past = |ran| [rt_core::Interf { q: ran, t: u64::MAX }];
    assert_eq!(rt_core::rta_response(&me, 0, &past(60), 0), Some(90));
    assert!(!rt_core::rta_ok(&me, &past(71), 0));
}

/// The wait for the debts ends with them, and at its bound if they do not. Mutants `rt-drain-unbounded`, `rt-drain-always-over`.
#[test]
fn drain_wait_has_a_bound() {
    let wait = |over_at: u64, end: u64| {
        let clock = std::cell::Cell::new(0);
        let nap = || {
            clock.set(clock.get() + 1);
            assert!(clock.get() <= 1_000, "no end to the wait");
        };
        (drained_by(end, || clock.get(), || clock.get() < over_at, nap), clock.get())
    };
    assert_eq!(wait(0, 100), (true, 0), "nothing to wait for");
    assert_eq!(wait(40, 100), (true, 40));
    assert_eq!(wait(500, 100), (false, 100), "still counted at the bound");
}

/// A phase whose wait came to its bound fails. Mutants `rt-smoke-drain-ignored`, `rt-util-drain-ignored`.
#[test]
fn smokes_fail_undrained() {
    let smoke = include_str!("../../../../kernel/src/rt_smoke.rs");
    assert!(smoke.contains("let drained = rt::drained_within("));
    assert!(smoke.contains("verdict(\"admit\",\n        drained && "));
    let util = include_str!("../../../../kernel/src/rt_util_smoke.rs");
    assert_eq!(util.matches("let settled = settle();\n    let pass = settled && ").count(), 5);
    assert_eq!(util.matches("settle()").count(), 6, "one that no phase judges");
}
