// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::deadline::{
    admit, DeadlineRefusal, Item, LevelOrder, ProfileFault, SchedProfile, MAX_ADMISSION_CPUS, DL_CAP_PPM, PPM,
};
use azos_topology::{parse_caps, parse_sched, AdmissionError, ParseError, Topology, MAX_CLASSES};

/// `rt` may take a whole CPU, `rt_half` half of one, `best` is not checked.
const SCHED: &[u8] = b"\
[class.rt]
cpu_budget_min_pct  = 10
cpu_budget_max_pct  = 100
policy              = \"edf\"
admission_control   = true

[class.rt_half]
cpu_budget_min_pct  = 10
cpu_budget_max_pct  = 50
policy              = \"edf\"
admission_control   = true

[class.best_effort]
cpu_budget_min_pct  = 5
cpu_budget_max_pct  = 100
policy              = \"fair\"
priority_range      = [16, 30]

[class.rt_wide]
cpu_budget_min_pct  = 10
cpu_budget_max_pct  = 100
policy              = \"edf\"
admission_control   = true
priority_range      = [0, 11]

[class.rt_fifo]
cpu_budget_min_pct  = 5
cpu_budget_max_pct  = 100
policy              = \"fifo\"
priority_range      = [0, 11]
";

fn topo(caps: &'static str) -> Result<Topology<'static>, ParseError> {
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t)?;
    parse_caps(caps.as_bytes(), &mut t)?;
    Ok(t)
}

/// Priority 5 is in the real-time band, where a profiled row must be
/// `mem = "locked"`: these rows are, so the density
/// rules below are what decides.
fn task(name: &str, class: &str, profile: &str) -> String {
    format!("[task.{name}]\nclass = \"{class}\"\npriority = 5\nmem = \"locked\"\nmem_pages = 1\n{profile}\ncaps = []\n\n")
}

/// The same row with demand-paged memory and a chosen priority.
fn task_unlocked(name: &str, class: &str, priority: u8, profile: &str) -> String {
    format!("[task.{name}]\nclass = \"{class}\"\npriority = {priority}\n{profile}\ncaps = []\n\n")
}

fn leak(s: String) -> &'static str { Box::leak(s.into_boxed_str()) }

// ── the design canary ─────────────────────────────────────────────────────

// REQ-019
#[test]
fn two_60_percent_tasks_pinned_to_one_cpu_are_refused() {
    let t = topo(leak(
        task("a", "rt", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 1")
            + &task("b", "rt", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 1"),
    )).unwrap();
    match t.admission_check() {
        Err(AdmissionError::Deadline(DeadlineRefusal::NoCpuFits { task })) => assert_eq!(task, 1, "the second one is the one that does not fit"),
        other => panic!("an infeasible topology was not refused: {other:?}"),
    }
}

/// Utilisation 40 %, but both jobs need 4 ms before their 3 ms deadlines
/// on one CPU: refused by density, and the boot record names the second
/// row (index 1, written as 2: `record_row`), the first whose deadline
/// could not be promised. A refusal of the whole set names none.
#[test]
fn a_constrained_set_under_full_utilisation_is_refused_naming_its_row() {
    let t = topo(leak(
        task("a", "rt", "period_us = 10000\nruntime_us = 2000\ndeadline_us = 3000\ncpu_mask = 1")
            + &task("b", "rt", "period_us = 10000\nruntime_us = 2000\ndeadline_us = 3000\ncpu_mask = 1"),
    )).unwrap();
    match t.deadline_admission(1, LevelOrder::Edf) {
        Err(AdmissionError::Deadline(e @ DeadlineRefusal::NoCpuFits { task: 1 })) => {
            assert_eq!((e.task(), e.record_row()), (Some(1), 2));
        }
        other => panic!("a set that misses a deadline was admitted: {other:?}"),
    }
    assert_eq!(DeadlineRefusal::TooManyProfiles.record_row(), 0);
    let levels = DeadlineRefusal::Levels { task: 7, cpu: 0, level: 3, failing_level: 4 };
    assert_eq!(levels.record_row(), 8);
    assert!(levels.record_row() >> 32 == 0, "a boot record must not read as a run-time refusal");
}

/// Admitted means placed: three 60 % rows are 180 % of two CPUs' 200 %, but no partition holds them, so they are refused and the row that
/// did not fit is named. Two of them are placed, one per CPU.
///
/// Mutation: admit on the sum of the densities over all CPUs.
#[test]
fn unplaceable_set_is_refused() {
    let row = |n: &str| task(n, "rt", "period_us = 10000\nruntime_us = 6000");
    let three = topo(leak(row("a") + &row("b") + &row("c"))).unwrap();
    assert!(matches!(three.deadline_admission(2, LevelOrder::Edf), Err(AdmissionError::Deadline(DeadlineRefusal::NoCpuFits { task: 2 }))));
    let two = topo(leak(row("a") + &row("b"))).unwrap();
    let r = two.deadline_admission(2, LevelOrder::Edf).expect("one per CPU");
    assert_eq!((r.cpu_of(0), r.cpu_of(1)), (Some(0), Some(1)));
}

#[test]
fn the_same_two_tasks_are_admitted_when_two_cpus_are_allowed() {
    let t = topo(leak(
        task("a", "rt", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 3")
            + &task("b", "rt", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 3"),
    )).unwrap();
    let r = t.deadline_admission(2, LevelOrder::Edf).expect("60% + 60% on two CPUs is feasible");
    assert_eq!(&r.cpu_load_ppm[..2], &[600_000, 600_000], "one per CPU");
    // And refused if the board really has one.
    assert!(matches!(t.deadline_admission(1, LevelOrder::Edf), Err(AdmissionError::Deadline(DeadlineRefusal::NoCpuFits { .. }))));
}

// ── the bound itself ───────────────────────────────────────────────────

#[test]
fn exactly_the_cap_fits_and_one_microsecond_more_does_not() {
    let cap = DL_CAP_PPM;
    let row = |name, runtime: u32| task(name, "rt", &format!("period_us = 1000000\nruntime_us = {runtime}\ncpu_mask = 1"));
    let full = row("a", cap / 2) + &row("b", cap - cap / 2);
    assert!(topo(leak(full.clone())).unwrap().admission_check().is_ok(), "the cap's share must be admitted");
    let over = full + &row("c", 1);
    assert!(topo(leak(over)).unwrap().admission_check().is_err(), "the cap + 0.0001% must be refused");
}

/// Density is runtime / min(deadline, period). Utilisation would call these
/// 19% each and admit all three; they are 47.5% each.
#[test]
fn a_constrained_deadline_is_charged_by_density_not_utilisation() {
    let row = |name| task(name, "rt", "period_us = 10000\nruntime_us = 1900\ndeadline_us = 4000\ncpu_mask = 1");
    let two = row("a") + &row("b");
    assert!(topo(leak(two.clone())).unwrap().admission_check().is_ok(), "47.5% + 47.5%");
    let three = two + &row("c");
    assert!(topo(leak(three)).unwrap().admission_check().is_err(), "three 47.5% tasks on one CPU are infeasible");
}

/// Division rounds UP. 1/3 is 333,334 ppm, so two are 666,668 (the exact 2/3
/// would be 666,666) and three are refused although their exact sum is 1.
/// A density is never under-stated.
#[test]
fn a_density_is_rounded_up_never_down() {
    let two = task("a", "rt", "period_us = 3\nruntime_us = 1\ncpu_mask = 1") + &task("b", "rt", "period_us = 3\nruntime_us = 1\ncpu_mask = 1");
    let r = topo(leak(two.clone())).unwrap().deadline_admission(1, LevelOrder::Edf).unwrap();
    assert_eq!(r.cpu_load_ppm[0], 666_668);
    let three = two + &task("c", "rt", "period_us = 3\nruntime_us = 1\ncpu_mask = 1");
    assert!(topo(leak(three)).unwrap().deadline_admission(1, LevelOrder::Edf).is_err(), "rounded up, three thirds exceed one CPU");
}

// ── classes ────────────────────────────────────────────────────────────

// REQ-019
#[test]
fn a_task_over_its_class_budget_is_refused_though_the_cpu_has_room() {
    let t = topo(leak(task("a", "rt_half", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 1"))).unwrap();
    assert!(matches!(t.admission_check(), Err(AdmissionError::Deadline(DeadlineRefusal::ClassBudget { task: 0 }))));
    let ok = topo(leak(task("a", "rt_half", "period_us = 10000\nruntime_us = 5000\ncpu_mask = 1"))).unwrap();
    assert!(ok.admission_check().is_ok(), "50% is the class's own limit");
}

#[test]
fn a_class_without_admission_control_is_not_checked_or_counted() {
    // A best-effort task with a profile no CPU could satisfy, next to a
    // real-time task that fits: the best-effort one is nobody's guarantee.
    let t = topo(leak(
        task("rt1", "rt", "period_us = 10000\nruntime_us = 9000\ncpu_mask = 1")
            + &task("be", "best_effort", "period_us = 10\nruntime_us = 9\ncpu_mask = 1"),
    )).unwrap();
    assert!(t.admission_check().is_ok());
    assert_eq!(t.deadline_admission(1, LevelOrder::Edf).unwrap().placed, 1, "only the checked class was placed");
}

// ── malformed profiles are named, not silently dropped ─────────────────

#[test]
fn a_malformed_profile_is_refused_and_says_why() {
    let bad = |profile: &'static str, ncpus: usize| {
        let t = topo(leak(task("a", "rt", profile))).unwrap();
        t.deadline_admission(ncpus, LevelOrder::Edf)
    };
    let fault = |r: Result<_, AdmissionError>| match r {
        Err(AdmissionError::Deadline(DeadlineRefusal::Invalid { fault, .. })) => fault,
        other => panic!("expected an Invalid refusal, got {other:?}"),
    };
    assert_eq!(fault(bad("runtime_us = 100", 4)), ProfileFault::ZeroPeriod, "a half-filled profile is not 'no profile'");
    assert_eq!(fault(bad("period_us = 100", 4)), ProfileFault::ZeroRuntime);
    assert_eq!(fault(bad("period_us = 100\nruntime_us = 50\ndeadline_us = 200", 4)), ProfileFault::DeadlineExceedsPeriod);
    assert_eq!(fault(bad("period_us = 100\nruntime_us = 60\ndeadline_us = 50", 4)), ProfileFault::RuntimeExceedsDeadline);
    assert_eq!(fault(bad("period_us = 100\nruntime_us = 10\ncpu_mask = 4", 2)), ProfileFault::NoCpuInMask, "CPU 2 does not exist on a 2-CPU board");
}

#[test]
fn a_value_that_does_not_fit_u32_is_rejected_by_the_parser_not_truncated() {
    let r = topo(leak(task("a", "rt", "period_us = 4294967296\nruntime_us = 1")));
    assert_eq!(r.err(), Some(ParseError::BadValue), "2^32 would wrap to 0, a different schedule");
}

// ── the function itself, against the obvious computation ───────────────

/// For tasks pinned to one CPU each, the verdict is exactly "every CPU's
/// summed density is at most one CPU". Random sets, compared with that sum.
#[test]
fn pinned_sets_match_the_per_cpu_sum() {
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
    let budget = [PPM; MAX_CLASSES];
    for round in 0..2000 {
        let ncpus = 1 + (next() % 4) as usize;
        let n = 1 + (next() % 6) as usize;
        let mut items = Vec::new();
        let mut sum = [0u64; MAX_ADMISSION_CPUS];
        for i in 0..n {
            let period = 100 + (next() % 900) as u32;
            let runtime = 1 + (next() % (period as u64 / 2 + 1)) as u32;
            let cpu = (next() % ncpus as u64) as usize;
            let d = ((runtime as u64 * PPM as u64) + period as u64 - 1) / period as u64;
            sum[cpu] += d;
            items.push(Item { task: i as u16, class: 0, level: 0, profile: SchedProfile { period_us: period, runtime_us: runtime, deadline_us: 0, cpu_mask: 1 << cpu, core_class: None } });
        }
        let want = (0..ncpus).all(|c| sum[c] <= DL_CAP_PPM as u64);
        assert_eq!(admit(&items, ncpus, &budget, LevelOrder::Edf).is_ok(), want, "round {round}: sums {:?}", &sum[..ncpus]);
    }
}

/// Boot admission stops at `RT_DL_CAP_PCT` of a CPU like the run-time one:
/// a set exactly at the cap is placed, one part per million over is refused.
/// Canary `rt-dl-cap-canary`: admission fills the CPU to 100 %, red.
#[test]
fn boot_admission_stops_at_the_dl_cap() {
    let budget = [PPM; MAX_CLASSES];
    let item = |runtime_us| Item {
        task: 0,
        class: 0,
        level: 0,
        profile: SchedProfile { period_us: 1_000_000, runtime_us, deadline_us: 0, cpu_mask: 1, core_class: None },
    };
    let at_cap = DL_CAP_PPM;
    assert!(at_cap < PPM, "the cap must leave the fair class a share");
    assert!(admit(&[item(at_cap)], 1, &budget, LevelOrder::Edf).is_ok());
    let over = admit(&[item(at_cap + 1)], 1, &budget, LevelOrder::Edf);
    assert!(matches!(over, Err(DeadlineRefusal::NoCpuFits { .. })), "{over:?}");
}

/// A profile naming CPU 40 is placed there on a 64-CPU machine (the mask was
/// a `u32`: CPUs 32..63 could never host a reservation).
#[test]
fn a_profile_lands_on_cpu_40() {
    let budget = [PPM; MAX_CLASSES];
    let p = SchedProfile { period_us: 10_000, runtime_us: 1_000, deadline_us: 0, cpu_mask: 1 << 40, core_class: None };
    let r = admit(&[Item { task: 0, class: 0, level: 0, profile: p }], 64, &budget, LevelOrder::Edf).unwrap();
    assert_eq!(r.cpu_of(0), Some(40));
    assert_eq!(r.cpu_load_ppm[40], 100_000);
    let too_few = admit(&[Item { task: 0, class: 0, level: 0, profile: p }], 32, &budget, LevelOrder::Edf);
    assert!(matches!(too_few, Err(DeadlineRefusal::Invalid { fault: ProfileFault::NoCpuInMask, .. })));
}

// ── SCHED-RT: a band row needs a reservation AND locked memory ──

/// The one rule topology admission and `SYS_SPAWN_EX` both apply.
#[test]
fn band_entry_needs_an_admitted_profile_and_locked_memory() {
    use azos_topology::{band_entry, BandEntry, RT_BAND_THRESHOLD};
    assert_eq!(RT_BAND_THRESHOLD, 12);
    assert_eq!(band_entry(4, true, true), BandEntry::Admitted);
    assert_eq!(band_entry(4, true, false), BandEntry::NotLocked, "spawn refuses this");
    assert_eq!(band_entry(4, false, true), BandEntry::NoReservation, "floored, not admitted");
    assert_eq!(band_entry(4, false, false), BandEntry::NoReservation);
    assert_eq!(band_entry(11, true, false), BandEntry::NotLocked);
    assert_eq!(band_entry(12, true, false), BandEntry::NotBand, "12 is outside the band");
    assert_eq!(band_entry(20, false, false), BandEntry::NotBand);
}

/// Topology admission refuses a profiled band row that is not locked, and
/// names it; the same row locked, or outside the band, or without a
/// profile in a class that promises none, is admitted.
#[test]
fn a_profiled_band_row_without_locked_memory_is_refused_at_admission() {
    let p = "period_us = 10000\nruntime_us = 1000\ncpu_mask = 1";
    let t = topo(leak(task("ok", "rt", p) + &task_unlocked("demand", "rt", 4, p))).unwrap();
    assert_eq!(t.admission_check(),
               Err(AdmissionError::Deadline(DeadlineRefusal::BandNotLocked { task: 1 })));
    assert_eq!(t.row_band_entry(1), azos_topology::BandEntry::NotLocked);
    assert_eq!(t.row_band_entry(0), azos_topology::BandEntry::Admitted);
    // Outside the band: best_effort's range is [16, 30].
    let t = topo(leak(task_unlocked("slow", "best_effort", 20, p))).unwrap();
    assert_eq!(t.admission_check(), Ok(()));
    // In the band without a profile: admitted (a ring-3 task named after
    // it is floored at spawn instead).
    let t = topo(leak(task_unlocked("plain", "rt_fifo", 4, ""))).unwrap();
    assert_eq!(t.admission_check(), Ok(()));
    assert_eq!(t.row_band_entry(0), azos_topology::BandEntry::NoReservation);
}

// ── SCHED-RT: placement and the band cap ──────────────────────

/// Run-time attachment pins a row's task to the CPU admission placed it
/// on, so the report must say which CPU that was.
#[test]
fn the_report_names_the_cpu_each_task_was_placed_on() {
    let t = topo(leak(
        task("a", "rt", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 3")
            + &task("b", "rt", "period_us = 10000\nruntime_us = 6000\ncpu_mask = 3")
            + &task("c", "best_effort", "period_us = 10000\nruntime_us = 1000"),
    )).unwrap();
    let r = t.deadline_admission(2, LevelOrder::Edf).unwrap();
    assert_eq!(r.cpu_of(0), Some(0));
    assert_eq!(r.cpu_of(1), Some(1));
    assert_eq!(r.cpu_of(2), None, "a class without admission_control is not placed");
}

/// The band's reservations on one CPU may take at most the band cap; the
/// same load outside the band is only bounded by the CPU.
#[test]
fn band_reservations_past_the_band_cap_are_refused() {
    use azos_topology::deadline::profile_density;
    let t = topo(leak(
        task("a", "rt", "period_us = 10000\nruntime_us = 2500\ncpu_mask = 1")
            + &task("b", "rt", "period_us = 10000\nruntime_us = 2500\ncpu_mask = 1"),
    )).unwrap();
    let r = t.deadline_admission(1, LevelOrder::Edf).expect("25 % + 25 % fit one CPU");
    let density = |task: u16| profile_density(&t.tasks()[task as usize].profile).unwrap();
    assert_eq!(r.band_check(|_| true, density, 400_000), Err(DeadlineRefusal::BandCap { task: 1 }));
    assert_eq!(r.band_check(|task| task == 0, density, 400_000), Ok(()), "only `a` in the band");
    assert_eq!(r.band_check(|_| true, density, 1_000_000), Ok(()), "no cap");
}

/// A locked `rt_wide` row at `priority`.
fn task_at(name: &str, priority: u8, profile: &str) -> String {
    format!("[task.{name}]\nclass = \"rt_wide\"\npriority = {priority}\nmem = \"locked\"\nmem_pages = 1\n{profile}\ncaps = []\n\n")
}

/// The `mixed` pair: 25 % + 5 % of one CPU by density (75 % in
/// all), the level-6 row's 2 ms deadline beside 5 ms of the level-4 row.
/// Under EDF across levels (the default dispatch) the density sum is the
/// whole test: admitted, at parse time and at boot. Under fixed priority
/// between levels (`sched-dl-in-level`) the level-4 row runs first and boot
/// admission applies the cross-level rule run-time `reserve` applies
/// (`azos_abi::rt_levels::levels_check`): refused, naming the row, its
/// level and the level that fails. Same set as `sched-policy-tests`
/// `rt_exactness`. Canaries: `rt-levels-always-canary` refuses it under
/// EDF, `rt-levels-never-canary` admits it under fixed priority.
#[test]
fn a_mixed_level_set_is_refused_at_boot_only_under_fixed_priority() {
    let t = topo(leak(
        task_at("hi", 4, "period_us = 20000\nruntime_us = 5000\ncpu_mask = 1")
            + &task_at("lo", 6, "period_us = 20000\nruntime_us = 1000\ndeadline_us = 2000\ncpu_mask = 1"),
    )).unwrap();
    assert_eq!(t.row_level(0), 4);
    assert_eq!(t.row_level(1), 6);
    assert_eq!(t.admission_check(), Ok(()), "the parse-time check refused a set EDF across levels runs");
    let r = t.deadline_admission(1, LevelOrder::Edf).expect("EDF across levels: 75 % of one CPU fits");
    assert_eq!((r.placed, r.cpu_load_ppm[0]), (2, 750_000));
    match t.deadline_admission(1, LevelOrder::Fixed) {
        Err(AdmissionError::Deadline(DeadlineRefusal::Levels { task, cpu, level, failing_level })) =>
            assert_eq!((task, cpu, level, failing_level), (0, 0, 4, 6),
                "`lo` (denser) is placed first; `hi` above it breaks level 6"),
        other => panic!("fixed priority between levels admitted a set that misses deadlines: {other:?}"),
    }
    // A second CPU it may use takes it: the rule skips a CPU, like `first_fit_by`.
    let t = topo(leak(
        task_at("hi", 4, "period_us = 20000\nruntime_us = 5000\ncpu_mask = 3")
            + &task_at("lo", 6, "period_us = 20000\nruntime_us = 1000\ndeadline_us = 2000\ncpu_mask = 3"),
    )).unwrap();
    let r = t.deadline_admission(2, LevelOrder::Fixed).expect("one per CPU");
    assert_eq!((r.cpu_of(1), r.cpu_of(0)), (Some(0), Some(1)));
    let r = t.deadline_admission(2, LevelOrder::Edf).expect("both on the first CPU");
    assert_eq!((r.cpu_of(1), r.cpu_of(0)), (Some(0), Some(0)));
}

/// The same two reservations at one level reduce to the density sum: admitted.
#[test]
fn the_same_set_at_one_level_is_admitted_at_boot() {
    let t = topo(leak(
        task_at("hi", 4, "period_us = 20000\nruntime_us = 5000\ncpu_mask = 1")
            + &task_at("lo", 4, "period_us = 20000\nruntime_us = 1000\ndeadline_us = 2000\ncpu_mask = 1"),
    )).unwrap();
    assert!(t.admission_check().is_ok());
    let r = t.deadline_admission(1, LevelOrder::Edf).expect("one level, 75 % of one CPU");
    assert_eq!(r.placed, 2);
    assert_eq!(r.cpu_load_ppm[0], 750_000);
}

/// EDF orders by deadline, and only a profile gives one. The class decides, not its name. Canary `edf-noprofile-canary`.
#[test]
fn unprofiled_edf_row_is_refused() {
    let load = |class: &str, policy: &str, admission: &str, profile: &str| {
        let sched = format!("[class.{class}]\ncpu_budget_min_pct = 10\ncpu_budget_max_pct = 60\npolicy = \"{policy}\"\n{admission}priority_range = [12, 15]\n");
        let mut t = Topology::empty();
        parse_sched(leak(sched).as_bytes(), &mut t).unwrap();
        parse_sched(SCHED, &mut t).unwrap();
        let caps = task_unlocked("fair", "best_effort", 20, "") + &task_unlocked("srv", class, 15, profile);
        parse_caps(leak(caps).as_bytes(), &mut t).unwrap();
        t
    };
    let refused = Err(AdmissionError::Deadline(DeadlineRefusal::EdfWithoutProfile { task: 1 }));
    for class in ["hard_rt", "safety_critical", "my_loop"] {
        // With and without the key that asks for the analysis: it defaults to false.
        for admission in ["admission_control = true\n", ""] {
            let bare = load(class, "edf", admission, "");
            assert_eq!(bare.admission_check(), refused, "{class} at install");
            assert_eq!(bare.deadline_admission(4, LevelOrder::Edf).map(|_| ()), refused, "{class} at boot, on the CPUs there are");
            assert_eq!(load(class, "edf", admission, "period_us = 5000\nruntime_us = 1500").admission_check(), Ok(()));
        }
        assert_eq!(load(class, "fair", "", "").admission_check(), Ok(()), "{class}: a fair class promises no deadline");
    }
    assert_eq!(DeadlineRefusal::EdfWithoutProfile { task: 1 }.record_row(), 2);
}

/// Of this build's rows.
#[test]
fn edf_builtins_have_profiles() {
    let t = azos_topology::default_minimal();
    for r in t.tasks() {
        let c = t.find_class(&r.class_name).expect("a declared class");
        assert!(c.policy != azos_topology::PolicyKind::Edf || r.profile.is_declared(), "{} is {} and holds no reservation", r.name.as_str(), c.name.as_str());
    }
}
