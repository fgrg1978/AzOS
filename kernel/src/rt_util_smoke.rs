// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Are admitted deadlines met near the admission bound? (`sched-rt-util`). The `sched-rt-smoke` checks prove EDF + CBS at a light load
//! (two or three reservations); this one loads each hart up to what
//! run-time admission accepts and counts every job that finishes late.
//! Booted under `-icount shift=0,sleep=off`, so every time here is an
//! instruction count, and the verdicts do not depend on host load.
//!
//! Each phase gives every hart it uses the same set of four periodic tasks,
//! all at priority level [`EDF_PRIO`] (the band) with a hard CBS reservation
//! taken through [`rt::reserve`] — the same call `SYS_SPAWN_EX` and the autorun
//! loader make for a profiled topology row — pinned with `cpu_mask = 1 << h`.
//! A best-effort hog on each hart keeps a non-band task ready, so the band
//! band is never allowed to yield to it. Every job is released at its period from a
//! common critical instant, computes [`WORK_PCT`] % of its budget (the rest
//! pays for its own release and switch), and is late when it finishes after
//! release + deadline. On a single-hart boot:
//!
//! * `u70-h1` / `u93-h1` — 70 % and 93 % summed density on hart 0. The hart
//!   is not empty: the kernel admitted its own reservations there first (the
//!   IRQ thread's `IRQ_THREAD_BUDGET_PCT` in the band, 10 % by default, with
//!   `IRQ_THREADED`), and `rt::hart_load` says how much. `u70` adds its 70 %
//!   to that; `u93` fills the band: its last task takes what the band has
//!   left beside the hart's load and the other three, less [`BOUND_SLACK_PPM`]
//!   (the hart's summed density is then 93 %, and the last task's share 21 %
//!   on an empty hart, 11 % beside the default IRQ thread). 93 %, not 95 %:
//!   the band cap (`RT_BAND_CAP_PCT`, 95 %) is also the band admission
//!   limit, and density is rounded up.
//! * `overrun` — the 70 % set on hart 0 plus a task that books 1 ms per
//!   10 ms and computes 6 ms per job. PASS needs zero misses among the
//!   others and the overrunner throttled. Canary `rt-util-cbs-canary` (no
//!   budget charging, `azos_sched/rt-cbs-canary`): the overrunner keeps the
//!   level and the others miss.
//! * `suspend` — A (4 ms per 10 ms, or what the band has left beside B and
//!   the hart's load when that is less: 3.5 ms beside the default IRQ
//!   thread) beside B, a server of 1 ms per 20 ms with a 2 ms deadline
//!   (density 50 %; 90 % in all on an empty hart) that never finishes:
//!   it computes [`SUSPEND_RUN_US`], sleeps [`SUSPEND_GAP_US`], and again. A
//!   CBS must hold B to its density whatever it does; PASS: A never misses.
//!   The wake rule decides it: a server that wakes with budget left keeps
//!   its deadline only while that budget fits the reserved rate up to it,
//!   and that rate must be the density `q / d` the admission booked, not the
//!   bandwidth `q / t` (with `q / t`, B took a fresh budget and a deadline
//!   2 ms away at every wake and A missed every job).
//! * `mixed` — two reservations on hart 0 at DIFFERENT levels (75 %, plus
//!   the hart's load): H at level [`EDF_PRIO`] (5 ms per 20 ms) and L at level
//!   [`EDF_PRIO`] + 2 (1 ms per 20 ms, deadline 2 ms), released together.
//!   The dispatch orders reservations by absolute deadline across levels
//!   (`rt_core::dl_rank`), so L's 2 ms deadline runs before H's 20 ms one,
//!   and admission needs only the density sum: the cross-level rule
//!   (`rt_core::levels_check`) binds only under fixed priority between
//!   levels. PASS: L is admitted and neither misses a deadline. Canary
//!   `canary=sched-dl-in-level` on the command line (fixed priority between
//!   levels, the order without classes): H's 5 ms would run first,
//!   so admission, reading the same switch, refuses L with `levels` (and H
//!   too while a reservation with a shorter deadline sits at a level below
//!   it: the IRQ thread's, `IRQ_THREADED`). When
//!   that rule did not bind there (the density sum alone), L missed
//!   every job.
//!
//! * `fp10` — ten tasks that DECLARE a budget (500 us per 10 ms, levels 3 to 11, `rt::declare`), a
//!   reservation of 1.5 ms per 10 ms, the IRQ thread's, two fair hogs and the tick. The analysis admits the set; an
//!   eleventh task of 10 % whose period is a tenth of theirs fits the density cap and is refused as unschedulable. PASS: no
//!   job misses, each task's worst response is within `rt::response_bound`, and the hogs ran only what the band left.
//!   Canaries `rt-fp-admit-canary` (the analysis admits everything: the eleventh is taken),
//!   `rt-band-throttle-canary` (the band yields to a ready fair task: the jobs miss). The hogs stop when the phase's jobs are
//!   collected: under that canary `rtu-ctl`, a band task too, runs again only then.
//! * `fp-overrun` — three declared tasks and a fourth, at a more urgent level, that never stops. PASS: the runaway is
//!   demoted to fair, once, and the other three keep their declaration and every deadline. Canary `rt-demote-band-canary`
//!   (an overrun demotes every declared task of the hart): the others lose theirs.
//!
//! On a boot with a second hart, instead:
//!
//! * `u70-hart1` / `u93-hart1` — the same sets on hart 1, with hart 0 left to the kernel's own
//!   loops. Under `-icount` QEMU runs the harts in turn on ONE virtual
//!   clock, so the time a hart sees includes every instruction the other
//!   hart executes: with both harts busy each gets about half the clock and
//!   every reservation "misses" (measured: 750 of 750 jobs at 70 % on two
//!   loaded harts, each with CBS overruns although each job computed 95 %
//!   of its budget — the budget was charged for time the hart never ran).
//!   Two loaded harts can only be measured without `-icount`.
//!
//!
//! Lines: one `[RTUTIL] task ...` per task (jobs, misses, worst lateness,
//! worst response, CBS overruns, its first miss, demotion and longest gap),
//! one `[RTUTIL] event ...` per phase (whether those first misses and
//! demotions fell within one period, and the longest gap of any task), one
//! `[RTUTIL] <phase> PASS|FAIL ...` per phase, and `[RTUTIL] done` at the end.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};
use azos_sched::rt::{self, Reservation};
use azos_sched::rt_core;
use azos_sched::{task_block_outcome, BlockOutcome, WaitReason};

const CTL_PRIO: u32 = 2;
const EDF_PRIO: u32 = 4;
const HOG_PRIO: u32 = 23;
const SETTLE_MS: u64 = 5_000;
/// With a second hart the boot's worker tasks run there for ~6 s.
const SETTLE_SMP_MS: u64 = 8_000;
/// Virtual time each phase's jobs are released for.
const PHASE_MS: u64 = 1_000;
/// A job computes this share of its reservation's budget.
const WORK_PCT: u64 = 95;
/// The `suspend` phase's server computes this long, then sleeps
/// [`SUSPEND_GAP_US`], and again, for the whole phase.
const SUSPEND_RUN_US: u64 = 400;
const SUSPEND_GAP_US: u64 = 20;
/// What `u93` leaves under the band admission limit (density is rounded up).
const BOUND_SLACK_PPM: u32 = 20_000;
/// The band admission limit (`RT_BAND_CAP_PCT`).
const BAND_LIMIT_PPM: u32 = azos_limits::RT_BAND_CAP_PCT as u32 * 10_000;
/// Tasks one phase can hold (four per hart on two harts, plus the overrunner).
const SLOTS: usize = 12;
/// A gap longer than this between two clock reads of `burn` is time the task
/// did not run.
const GAP_US: u64 = 50;

/// (runtime, period, deadline) in microseconds: 20 % + 20 % + 20 % + 10 %.
const SET_70: [(u64, u64, u64); 4] =
    [(1_000, 5_000, 5_000), (2_000, 10_000, 10_000), (3_000, 20_000, 15_000), (4_000, 40_000, 40_000)];
/// 24 % + 24 % + 24 % + 21 % on an empty hart; [`fill_band`] sizes the last
/// budget from what the hart already holds.
const SET_93: [(u64, u64, u64); 4] =
    [(1_200, 5_000, 5_000), (2_400, 10_000, 10_000), (3_600, 20_000, 15_000), (8_400, 40_000, 40_000)];

const NAMES: [&str; SLOTS] =
    ["rtu-0", "rtu-1", "rtu-2", "rtu-3", "rtu-4", "rtu-5", "rtu-6", "rtu-7", "rtu-8", "rtu-9", "rtu-10", "rtu-11"];

static STOP: AtomicBool = AtomicBool::new(false);

struct JobStats {
    jobs: AtomicU32,
    misses: AtomicU32,
    worst: AtomicU64,
    resp: AtomicU64,
    overruns: AtomicU32,
    /// Gaps longer than [`GAP_US`] inside `burn` (time the job did not run
    /// while it had work), and their sum in ticks.
    gaps: AtomicU32,
    gap_sum: AtomicU64,
    /// The longest of those gaps and the instant it ended: one event that hit every task shows as gaps at one instant.
    top_gap: AtomicU64,
    top_gap_at: AtomicU64,
    /// Release of the first job that missed, and the first instant a declared task found itself no longer declared
    /// ([`NONE`]: never).
    first_miss: AtomicU64,
    demoted_at: AtomicU64,
    /// Set once the declaration was admitted: only then is a lost declaration a demotion.
    declared: AtomicBool,
    done: AtomicBool,
}
const NONE: u64 = u64::MAX;
impl JobStats {
    const fn new() -> Self {
        Self {
            jobs: AtomicU32::new(0), misses: AtomicU32::new(0), worst: AtomicU64::new(0),
            resp: AtomicU64::new(0), overruns: AtomicU32::new(0), gaps: AtomicU32::new(0),
            gap_sum: AtomicU64::new(0), top_gap: AtomicU64::new(0), top_gap_at: AtomicU64::new(0),
            first_miss: AtomicU64::new(NONE), demoted_at: AtomicU64::new(NONE), declared: AtomicBool::new(false),
            done: AtomicBool::new(false),
        }
    }
    fn reset(&self) {
        self.jobs.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
        self.worst.store(0, Ordering::Relaxed);
        self.resp.store(0, Ordering::Relaxed);
        self.overruns.store(0, Ordering::Relaxed);
        self.gaps.store(0, Ordering::Relaxed);
        self.gap_sum.store(0, Ordering::Relaxed);
        self.top_gap.store(0, Ordering::Relaxed);
        self.top_gap_at.store(0, Ordering::Relaxed);
        self.first_miss.store(NONE, Ordering::Relaxed);
        self.demoted_at.store(NONE, Ordering::Relaxed);
        self.declared.store(false, Ordering::Relaxed);
        self.done.store(false, Ordering::Release);
    }
    fn record(&self, release: u64, finish: u64, due: u64) {
        self.jobs.fetch_add(1, Ordering::Relaxed);
        self.resp.fetch_max(finish.saturating_sub(release), Ordering::Relaxed);
        if finish > due {
            self.misses.fetch_add(1, Ordering::Relaxed);
            self.worst.fetch_max(finish - due, Ordering::Relaxed);
            if self.first_miss.load(Ordering::Relaxed) == NONE {
                self.first_miss.store(release, Ordering::Relaxed);
            }
        }
    }
    /// Only the task itself writes its gaps.
    fn gap(&self, d: u64, at: u64) {
        self.gaps.fetch_add(1, Ordering::Relaxed);
        self.gap_sum.fetch_add(d, Ordering::Relaxed);
        if d > self.top_gap.load(Ordering::Relaxed) {
            self.top_gap.store(d, Ordering::Relaxed);
            self.top_gap_at.store(at, Ordering::Relaxed);
        }
    }
}
static STATS: [JobStats; SLOTS] = [const { JobStats::new() }; SLOTS];

/// One task of a phase.
#[derive(Clone, Copy)]
struct Spec { q_us: u64, t_us: u64, d_us: u64, work: u64, prio: u32, hart: usize, offset: u64, end: u64 }
static SPECS: azos_sync::SpinLock<[Option<Spec>; SLOTS]> = azos_sync::SpinLock::new([None; SLOTS]);

/// Written by the spawning task before a phase starts, read by the phase's tasks.
fn spec(slot: usize) -> Option<Spec> {
    SPECS.lock_irqsave()[slot]
}

fn set_spec(slot: usize, s: Option<Spec>) {
    SPECS.lock_irqsave()[slot] = s;
}

fn us(us: u64) -> u64 {
    TIMER_FREQ.saturating_mul(us) / 1_000_000
}
fn ms(ms: u64) -> u64 {
    us(ms * 1_000)
}
fn ns(t: u64) -> u64 {
    ((t as u128) * 1_000_000_000u128 / TIMER_FREQ.max(1) as u128) as u64
}
fn isa() -> &'static str {
    crate::boot_hooks::ISA
}

/// Many times the longest period booked here, which is as long as a booking that ended may still count.
const DRAIN_MS: u64 = 1_000;

/// The tasks of a phase leave, and what they ran ahead of their budgets no longer counts against the next phase's. Whether it ended in
/// time: the phase fails if not.
fn settle() -> bool {
    block_until(now() + ms(20));
    rt::drained_within(ms(DRAIN_MS), || block_until(now() + ms(1)))
}

fn block_until(deadline: u64) {
    while now() < deadline {
        if task_block_outcome(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
            while now() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}

/// Compute for `ticks` of the caller's own run time (gaps longer than
/// [`GAP_US`] between clock reads are time it did not run, counted in `st`).
fn burn(ticks: u64, st: &JobStats) {
    let gap = us(GAP_US);
    let (mut last, mut ran) = (now(), 0u64);
    while ran < ticks {
        let t = now();
        let d = t.saturating_sub(last);
        if d < gap {
            ran += d;
        } else {
            st.gap(d, t);
        }
        last = t;
    }
}

fn self_idx() -> usize {
    azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX)
}

fn periodic_task(slot: usize) {
    let s = spec(slot).expect("rtu slot");
    let (period, deadline) = (us(s.t_us), us(s.d_us));
    let mut release = s.offset;
    let me = self_idx();
    let st = &STATS[slot];
    while release < s.end {
        block_until(release);
        burn(s.work, st);
        st.record(release, now(), release + deadline);
        if st.declared.load(Ordering::Acquire) && st.demoted_at.load(Ordering::Relaxed) == NONE && rt::task_declared(me).is_none() {
            st.demoted_at.store(now(), Ordering::Relaxed);
        }
        release += period;
    }
    // Read while the reservation is still held (exit releases it).
    let over = rt::task_reservation(self_idx()).map_or(0, |r| r.0);
    STATS[slot].overruns.store(over, Ordering::Relaxed);
    STATS[slot].done.store(true, Ordering::Release);
}

fn hog_task(_: usize) {
    let mut x = 0x9E37_79B9u32;
    while !STOP.load(Ordering::Acquire) {
        for _ in 0..1_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
        }
        core::hint::black_box(x);
    }
}

pub fn spawn() {
    azos_sched::task_create_affinity("rtu-ctl", ctl_task, 0, CTL_PRIO, 0);
    kprintln!("[RTUTIL] created rtu-ctl on hart 0");
}

/// Start the task of `slot`, then take its reservation on its hart. The task
/// blocks until `offset` first, so it is never running when admission pins it.
fn start(slot: usize, s: Spec) -> bool {
    STATS[slot].reset();
    set_spec(slot, Some(s));
    let idx = azos_sched::task_create_affinity(NAMES[slot], periodic_task, slot, s.prio, s.hart as i8);
    let r = Reservation {
        runtime_us: s.q_us, period_us: s.t_us, deadline_us: s.d_us, 
        cpu_mask: 1 << s.hart, band: s.prio < azos_sched::RT_PRIORITY_THRESHOLD, level: s.prio,
    };
    match rt::reserve(idx, r) {
        Ok(_) => true,
        Err(e) => {
            kprintln!("[RTUTIL] {} reservation refused: {}", NAMES[slot], e.name());
            false
        }
    }
}

/// How long after a phase's end its jobs may still finish before they are collected.
const COLLECT_MS: u64 = 60;

/// Wait for the phase's tasks, print one line per task, and return the jobs
/// and misses of the tasks that count.
fn collect(phase: &str, n: usize, counted: impl Fn(usize) -> bool, end: u64) -> (u32, u32) {
    block_until(end + ms(COLLECT_MS));
    for slot in 0..n {
        while !STATS[slot].done.load(Ordering::Acquire) {
            block_until(now() + ms(5));
        }
    }
    let t0 = end.saturating_sub(ms(PHASE_MS));
    let (mut jobs, mut misses) = (0u32, 0u32);
    let mut ev = Event::new();
    for slot in 0..n {
        let s = spec(slot).expect("rtu slot");
        let st = &STATS[slot];
        let (j, m) = (st.jobs.load(Ordering::Relaxed), st.misses.load(Ordering::Relaxed));
        let (miss, demoted) = (st.first_miss.load(Ordering::Relaxed), st.demoted_at.load(Ordering::Relaxed));
        let (top, top_at) = (st.top_gap.load(Ordering::Relaxed), st.top_gap_at.load(Ordering::Relaxed));
        kprintln!(
            "[RTUTIL] task {} {} {} hart={} prio={} q_us={} t_us={} d_us={} jobs={} misses={} worst_late_ns={} max_resp_ns={} overruns={} gaps={} gap_us={} first_miss_us={} demoted_us={} top_gap_us={} top_gap_end_us={}{}",
            isa(), phase, NAMES[slot], s.hart, s.prio, s.q_us, s.t_us, s.d_us, j, m,
            ns(st.worst.load(Ordering::Relaxed)), ns(st.resp.load(Ordering::Relaxed)),
            st.overruns.load(Ordering::Relaxed), st.gaps.load(Ordering::Relaxed),
            ns(st.gap_sum.load(Ordering::Relaxed)) / 1_000, At(miss, t0), At(demoted, t0), ns(top) / 1_000,
            At(if top == 0 { NONE } else { top_at }, t0), if counted(slot) { "" } else { " (not counted)" });
        ev.add(slot, us(s.t_us), miss, demoted, top, top_at);
        if counted(slot) {
            jobs += j;
            misses += m;
        }
    }
    let (from, to) = ev.span();
    kprintln!(
        "[RTUTIL] event {} {} missed={} demoted={} from_us={} to_us={} one_period={} top_gap_us={} top_gap_end_us={} top_gap_task={}",
        isa(), phase, ev.missed, ev.demoted, At(from, t0), At(to, t0), if ev.one_period() { "yes" } else { "no" },
        ns(ev.top) / 1_000, At(if ev.top == 0 { NONE } else { ev.top_at }, t0), ev.top_slot.map_or("-", |k| NAMES[k]));
    (jobs, misses)
}

/// An instant as microseconds after `t0`, the phase's first release; `-` for [`NONE`].
struct At(u64, u64);
impl core::fmt::Display for At {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == NONE { f.write_str("-") } else { write!(f, "{}", ns(self.0.saturating_sub(self.1)) / 1_000) }
    }
}

/// What hit the tasks of a phase: the first misses and demotions, and the longest gap any task saw.
struct Event { missed: u32, demoted: u32, from: u64, to: u64, period: u64, top: u64, top_at: u64, top_slot: Option<usize> }
impl Event {
    const fn new() -> Self {
        Self { missed: 0, demoted: 0, from: NONE, to: 0, period: 0, top: 0, top_at: 0, top_slot: None }
    }
    fn add(&mut self, slot: usize, period: u64, miss: u64, demoted: u64, top: u64, top_at: u64) {
        self.period = self.period.max(period);
        self.missed += u32::from(miss != NONE);
        self.demoted += u32::from(demoted != NONE);
        for t in [miss, demoted] {
            if t != NONE {
                self.from = self.from.min(t);
                self.to = self.to.max(t);
            }
        }
        if top > self.top {
            (self.top, self.top_at, self.top_slot) = (top, top_at, Some(slot));
        }
    }
    fn span(&self) -> (u64, u64) {
        if self.from == NONE { (NONE, NONE) } else { (self.from, self.to) }
    }
    /// Every first miss and demotion of the phase came within one of its longest periods: one event, not one per task.
    fn one_period(&self) -> bool {
        self.missed + self.demoted > 1 && self.to - self.from < self.period
    }
}

/// `set` with its last budget sized to fill `hart`'s band up to
/// [`BOUND_SLACK_PPM`] under the band limit, beside what the hart holds
/// (`rt::hart_load`) and the set's other three. Rounded down
/// (`rt_core::ppm_of_us`), so the set's summed density never exceeds it.
fn fill_band(set: &[(u64, u64, u64); 4], hart: usize) -> [(u64, u64, u64); 4] {
    let mut out = *set;
    let room = rt_core::headroom(rt::hart_load(hart), true, BAND_LIMIT_PPM).saturating_sub(BOUND_SLACK_PPM);
    let others: u32 = set[..3].iter().map(|&(q, t, d)| rt_core::density_ppm(q, t, d).unwrap_or(0)).sum();
    let (_, t, d) = set[3];
    out[3].0 = rt_core::ppm_of_us(room.saturating_sub(others), d.min(t));
    out
}

/// The phase `name`: `set` on each of the harts `first..first + harts`.
fn phase_set(name: &str, set: &[(u64, u64, u64); 4], first: usize, harts: usize, extra: Option<Spec>) {
    STOP.store(false, Ordering::Release);
    let t0 = now() + ms(30);
    let end = t0 + ms(PHASE_MS);
    for h in first..first + harts {
        azos_sched::task_create_affinity("rtu-hog", hog_task, 0, HOG_PRIO, h as i8);
    }
    let (band0, cbs0, ..) = rt::stats();
    let base = rt::hart_load(first);
    let mut ok = true;
    let mut n = 0;
    for h in first..first + harts {
        for &(q, t, d) in set.iter() {
            ok &= start(n, Spec { q_us: q, t_us: t, d_us: d, work: us(q) * WORK_PCT / 100,
                prio: EDF_PRIO, hart: h, offset: t0, end });
            n += 1;
        }
    }
    let watch = extra.map(|mut e| {
        e.offset = t0;
        e.end = end;
        ok &= start(n, e);
        n += 1;
        n - 1
    });
    let (jobs, misses) = collect(name, n, |s| Some(s) != watch, end);
    STOP.store(true, Ordering::Release);
    let (band1, cbs1, ..) = rt::stats();
    let density: u64 = set.iter().map(|&(q, _, d)| q * 100 / d).sum();
    // Every counted job of a full phase: PHASE_MS / period per task.
    let expect: u64 = set.iter().map(|&(_, t, _)| PHASE_MS * 1_000 / t).sum::<u64>() * harts as u64;
    let over = watch.map_or(0, |w| STATS[w].overruns.load(Ordering::Relaxed));
    let settled = settle();
    let pass = settled && ok && misses == 0 && jobs as u64 >= expect && (watch.is_none() || over >= 50);
    kprintln!(
        "[RTUTIL] {} {} {} harts={} first_hart={} density_pct_per_hart={} hart_load_ppm={} band_load_ppm={} jobs={} expected_jobs={} misses={} overrunner_overruns={} demotions={} cbs_exhausted={} admitted={} settled={}",
        name, if pass { "PASS" } else { "FAIL" }, isa(), harts, first, density, base.total_ppm, base.band_ppm,
        jobs, expect, misses, over, band1 - band0, cbs1 - cbs0, ok, settled);
}

/// The self-suspending server of the `suspend` phase: computes
/// [`SUSPEND_RUN_US`], sleeps [`SUSPEND_GAP_US`], until `end`.
fn suspender_task(slot: usize) {
    let s = spec(slot).expect("rtu slot");
    block_until(s.offset);
    while now() < s.end {
        burn(us(SUSPEND_RUN_US), &STATS[slot]);
        STATS[slot].jobs.fetch_add(1, Ordering::Relaxed);
        block_until(now() + us(SUSPEND_GAP_US));
    }
    let over = rt::task_reservation(self_idx()).map_or(0, |r| r.0);
    STATS[slot].overruns.store(over, Ordering::Relaxed);
    STATS[slot].done.store(true, Ordering::Release);
}

/// A periodic task beside a self-suspending server (see the module doc).
fn phase_suspend() {
    STOP.store(false, Ordering::Release);
    let t0 = now() + ms(30);
    let end = t0 + ms(PHASE_MS);
    azos_sched::task_create_affinity("rtu-hog", hog_task, 0, HOG_PRIO, 0);
    let b = Spec { q_us: 1_000, t_us: 20_000, d_us: 2_000, work: 0, prio: EDF_PRIO, hart: 0, offset: t0, end };
    let b_ppm = rt_core::density_ppm(b.q_us, b.t_us, b.d_us).unwrap_or(0);
    // A: 40 %, or what the band has left beside B and the hart's own load.
    let base = rt::hart_load(0);
    let left = rt_core::headroom(base, true, BAND_LIMIT_PPM).saturating_sub(b_ppm);
    let a_us = rt_core::ppm_of_us(left, 10_000).min(4_000);
    let ok = start(0, Spec { q_us: a_us, t_us: 10_000, d_us: 10_000, work: us(a_us) * WORK_PCT / 100,
        prio: EDF_PRIO, hart: 0, offset: t0, end });
    STATS[1].reset();
    set_spec(1, Some(b));
    let idx = azos_sched::task_create_affinity(NAMES[1], suspender_task, 1, EDF_PRIO, 0);
    let ok = ok & rt::reserve(idx, Reservation {
        runtime_us: b.q_us, period_us: b.t_us, deadline_us: b.d_us, cpu_mask: 1, band: true,
        level: EDF_PRIO,
    }).is_ok();
    let (jobs, misses) = collect("suspend", 2, |s| s == 0, end);
    STOP.store(true, Ordering::Release);
    // The server's own run time: its bursts, each SUSPEND_RUN_US.
    let ran_ppm = STATS[1].jobs.load(Ordering::Relaxed) as u64 * SUSPEND_RUN_US * 1_000 / PHASE_MS;
    let settled = settle();
    let pass = settled && ok && misses == 0 && jobs as u64 >= PHASE_MS * 1_000 / 10_000;
    kprintln!("[RTUTIL] suspend {} {} density_pct={} hart_load_ppm={} band_load_ppm={} a_q_us={} jobs={} misses={} suspender_density_ppm={} suspender_ran_ppm={} admitted={} settled={}",
        if pass { "PASS" } else { "FAIL" }, isa(), (a_us * 100 / 10_000) + b_ppm as u64 / 10_000,
        base.total_ppm, base.band_ppm, a_us, jobs, misses, b_ppm, ran_ppm, ok, settled);
}

/// Two reservations at different levels (see the module doc).
fn phase_mixed() {
    STOP.store(false, Ordering::Release);
    let t0 = now() + ms(30);
    let end = t0 + ms(PHASE_MS);
    azos_sched::task_create_affinity("rtu-hog", hog_task, 0, HOG_PRIO, 0);
    let base = rt::hart_load(0);
    let h = start(0, Spec { q_us: 5_000, t_us: 20_000, d_us: 20_000, work: us(5_000) * WORK_PCT / 100,
        prio: EDF_PRIO, hart: 0, offset: t0, end });
    let l = Spec { q_us: 1_000, t_us: 20_000, d_us: 2_000, work: us(1_000) * WORK_PCT / 100,
        prio: EDF_PRIO + 2, hart: 0, offset: t0, end };
    STATS[1].reset();
    set_spec(1, Some(l));
    let idx = azos_sched::task_create_affinity(NAMES[1], periodic_task, 1, l.prio, 0);
    let lr = rt::reserve(idx, Reservation {
        runtime_us: l.q_us, period_us: l.t_us, deadline_us: l.d_us, cpu_mask: 1,
        band: true, level: l.prio,
    });
    // L counts only if it was admitted: refused, it runs without a
    // reservation and no deadline was promised to it.
    let admitted_l = lr.is_ok();
    let (jobs, misses) = collect("mixed", 2, |s| s == 0 || admitted_l, end);
    STOP.store(true, Ordering::Release);
    let settled = settle();
    let pass = settled && h && admitted_l && misses == 0 && jobs as u64 >= 2 * PHASE_MS * 1_000 / 20_000;
    kprintln!("[RTUTIL] mixed {} {} density_pct=75 hart_load_ppm={} band_load_ppm={} high={:?} low={:?} counted_jobs={} counted_misses={} low_misses={} settled={}",
        if pass { "PASS" } else { "FAIL" }, isa(), base.total_ppm, base.band_ppm, if h { "ok" } else { "refused" },
        lr.map(|_| "ok").map_err(|e| e.name()), jobs, misses, STATS[1].misses.load(Ordering::Relaxed), settled);
}

static HOG_RAN: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// The fair hogs stop here at the latest, when the phase's jobs are collected: a band that yields to them (the
/// `rt-band-throttle-canary`) would otherwise never run `rtu-ctl` again, which alone sets [`STOP`].
static HOG_END: AtomicU64 = AtomicU64::new(0);

/// A fair hog that counts the time it ran, the way [`burn`] does.
fn fair_hog(slot: usize) {
    let gap = us(GAP_US);
    let (mut last, mut ran) = (now(), 0u64);
    while !STOP.load(Ordering::Acquire) && last < HOG_END.load(Ordering::Relaxed) {
        let t = now();
        let d = t.saturating_sub(last);
        if d < gap {
            ran += d;
        }
        last = t;
    }
    HOG_RAN[slot].store(ran, Ordering::Release);
}

/// A declared task that never stops, to the end of the phase.
fn runaway_task(slot: usize) {
    let s = spec(slot).expect("rtu slot");
    let (me, st) = (self_idx(), &STATS[slot]);
    block_until(s.offset);
    let mut look = now();
    while now() < s.end {
        core::hint::spin_loop();
        if now() >= look && st.demoted_at.load(Ordering::Relaxed) == NONE {
            look = now() + ms(1);
            if st.declared.load(Ordering::Acquire) && rt::task_declared(me).is_none() {
                st.demoted_at.store(now(), Ordering::Relaxed);
            }
        }
    }
    st.done.store(true, Ordering::Release);
}

/// A task at `s.prio`, declared through [`rt::declare`]. Its index, or the refusal.
fn start_declared(slot: usize, body: fn(usize), s: Spec) -> Result<usize, rt_core::Refusal> {
    STATS[slot].reset();
    set_spec(slot, Some(s));
    let idx = azos_sched::task_create_affinity(NAMES[slot], body, slot, s.prio, s.hart as i8);
    match rt::declare(idx, s.prio, s.q_us, s.t_us) {
        Ok(_) => {
            STATS[slot].declared.store(true, Ordering::Release);
            Ok(idx)
        }
        Err(e) => {
            kprintln!("[RTUTIL] {} declaration refused: {}", NAMES[slot], e.name());
            Err(e)
        }
    }
}

const FP_Q_US: u64 = 500;
const FP_T_US: u64 = 10_000;

fn declared_spec(prio: u32, t0: u64, end: u64) -> Spec {
    Spec { q_us: FP_Q_US, t_us: FP_T_US, d_us: FP_T_US, work: us(FP_Q_US) * WORK_PCT / 100, prio, hart: 0, offset: t0, end }
}

fn hog_ppm(span: u64) -> u64 {
    (HOG_RAN[0].load(Ordering::Acquire) + HOG_RAN[1].load(Ordering::Acquire)) * 1_000_000 / span.max(1)
}

fn start_hogs(end: u64) {
    HOG_END.store(end + ms(COLLECT_MS), Ordering::Relaxed);
    for slot in 0..2 {
        azos_sched::task_create_affinity("rtu-fair", fair_hog, slot, HOG_PRIO, azos_sched::place::boot());
    }
}

/// Ten declared tasks beside a reservation, the IRQ thread and two fair hogs.
fn phase_fp10() {
    STOP.store(false, Ordering::Release);
    let t0 = now() + ms(30);
    let end = t0 + ms(PHASE_MS);
    start_hogs(end);
    let base = rt::hart_load(0);
    let mut idxs = [usize::MAX; 10];
    let mut ok = true;
    for (i, slot) in idxs.iter_mut().enumerate() {
        let level = if i < 9 { 3 + i as u32 } else { 11 };
        match start_declared(i, periodic_task, declared_spec(level, t0, end)) {
            Ok(idx) => *slot = idx,
            Err(_) => ok = false,
        }
    }
    let dl = start(10, Spec { q_us: 1_500, t_us: 10_000, d_us: 10_000, work: us(1_500) * WORK_PCT / 100,
        prio: EDF_PRIO, hart: 0, offset: t0, end });
    let bounds: [Option<u64>; 10] = core::array::from_fn(|i| rt::response_bound(idxs[i]));
    // Density 10 % fits what is left of the band; the analysis does not: its period is a tenth of the others'.
    let eleventh = start_declared(11, periodic_task, Spec { q_us: 100, t_us: 1_000, d_us: 1_000, work: 0, prio: 11, hart: 0, offset: t0, end: 0 });
    let refused = eleventh == Err(rt_core::Refusal::Unschedulable);
    let (jobs, misses) = collect("fp10", 11, |_| true, end);
    STOP.store(true, Ordering::Release);
    block_until(now() + ms(20));
    let span = end - t0;
    let late_bound = (0..10).filter(|&i| bounds[i].is_none_or(|b| STATS[i].resp.load(Ordering::Relaxed) > b)).count();
    let band_work: u64 = (0..11).map(|i| STATS[i].jobs.load(Ordering::Relaxed) as u64 * spec(i).map_or(0, |s| s.work)).sum();
    let band_ppm = band_work * 1_000_000 / span.max(1);
    let fair_ppm = hog_ppm(span);
    let settled = settle();
    let pass = settled && ok && dl && refused && misses == 0 && late_bound == 0 && jobs >= 1_000
        && fair_ppm >= 20_000 && fair_ppm <= 1_000_000u64.saturating_sub(band_ppm) + BOUND_SLACK_PPM as u64;
    kprintln!("[RTUTIL] fp10 {} {} hart_load_ppm={} declared_ok={} reservation_ok={} eleventh={:?} jobs={} misses={} over_bound={} band_ppm={} fair_ppm={} settled={}",
        if pass { "PASS" } else { "FAIL" }, isa(), base.total_ppm, ok, dl,
        eleventh.map(|_| "admitted").map_err(|e| e.name()), jobs, misses, late_bound, band_ppm, fair_ppm, settled);
}

/// One declared task never stops: it alone is demoted.
fn phase_fp_overrun() {
    STOP.store(false, Ordering::Release);
    let t0 = now() + ms(30);
    let end = t0 + ms(PHASE_MS);
    start_hogs(end);
    let (demoted0, ..) = rt::stats();
    let mut ok = true;
    let mut idxs = [usize::MAX; 4];
    for i in 0..3 {
        match start_declared(i, periodic_task, declared_spec(6 + i as u32, t0, end)) {
            Ok(idx) => idxs[i] = idx,
            Err(_) => ok = false,
        }
    }
    match start_declared(3, runaway_task, declared_spec(5, t0, end)) {
        Ok(idx) => idxs[3] = idx,
        Err(_) => ok = false,
    }
    block_until(t0 + ms(PHASE_MS / 2));
    let still: [bool; 4] = core::array::from_fn(|i| rt::task_declared(idxs[i]).is_some());
    let runaway_fair = azos_sched::classes::class_of(idxs[3]) == Some(azos_sched::sc::Class::Fair);
    let (demoted1, ..) = rt::stats();
    let (jobs, misses) = collect("fp-overrun", 4, |s| s < 3, end);
    STOP.store(true, Ordering::Release);
    let demotions = demoted1 - demoted0;
    let settled = settle();
    let pass = settled && ok && demotions == 1 && !still[3] && runaway_fair && still[..3].iter().all(|&d| d) && misses == 0 && jobs >= 290;
    kprintln!("[RTUTIL] fp-overrun {} {} declared_ok={} demotions={} runaway_declared={} runaway_fair={} others_declared={:?} jobs={} misses={} settled={}",
        if pass { "PASS" } else { "FAIL" }, isa(), ok, demotions, still[3], runaway_fair, &still[..3], jobs, misses, settled);
}

fn ctl_task(_: usize) {
    let harts = azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire);
    if harts >= 2 {
        // Hart 1 alone, hart 0 left to the kernel's own loops (see the module
        // doc: under -icount both harts share one clock, so a phase may only
        // load one of them). After the boot's worker tasks (hart 1) are done.
        block_until(now() + ms(SETTLE_SMP_MS));
        phase_set("u70-hart1", &SET_70, 1, 1, None);
        phase_set("u93-hart1", &fill_band(&SET_93, 1), 1, 1, None);
    } else {
        block_until(now() + ms(SETTLE_MS));
        phase_set("u70-h1", &SET_70, 0, 1, None);
        phase_set("u93-h1", &fill_band(&SET_93, 0), 0, 1, None);
        phase_set("overrun", &SET_70, 0, 1, Some(Spec {
            q_us: 1_000, t_us: 10_000, d_us: 10_000, work: ms(6), prio: EDF_PRIO, hart: 0, offset: 0, end: 0 }));
        phase_suspend();
        phase_mixed();
        phase_fp10();
        phase_fp_overrun();
    }
    let (_, exhausted, admitted, refused, ..) = rt::stats();
    kprintln!("[RTUTIL] done {} harts={} admitted={} refused={} cbs_exhausted={}", isa(), harts, admitted, refused, exhausted);
}
