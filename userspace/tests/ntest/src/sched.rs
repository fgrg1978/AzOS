// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scheduling from ring 3. A yield hands the CPU to a ready peer, a budgeted real-time thread on every CPU leaves its
//! gaps to fair work and none of its windows, a class change needs the `time` warrant and reads back, and the threads of
//! a process end in any order with the process's task count back where it was. The thread limit is `exhaust`'s.
//!
//! The real-time and warrant checks run in children: their row holds `WRITE` on `time`, the parent's holds nothing of it.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering as O};

use azos_abi::cap::CapError;
use azos_libsys as sys;
use sys::call_error::{SchedError, ThreadError};
use sys::sched::Class;
use sys::targets::Endpoint;
use sys::thread::Stack;
use sys::CapRef;

use crate::{now_ns, report_steps, run_child, steps_code, until, Deadline, Tap};

/// `SYS_SCHEDCTL`'s ranges, which `azos_abi` does not export: a fair priority is `12..31` (12 the most favoured), a band
/// level is below 12 (11 the lowest).
const FAIR_TOP: u32 = 12;
pub(crate) const FAIR_LAST: u32 = 30;
const BAND_LEVEL: u32 = 11;

/// 8 KiB with the word of [`Stack`].
const STACK: usize = 8 * 1024 - 16;
/// The spinners and the stamper of the real-time check: the most threads a check here starts.
const POOL: usize = RT_MAX + 1;

static STACKS: [Stack<STACK>; POOL] = [const { Stack::new() }; POOL];

const WAIT_MS: u64 = 10_000;

/// Start `entry(arg)` on pool slot `i`. The handle is closed at once: the thread runs on.
fn start(i: usize, entry: sys::ThreadEntry, arg: u64) -> Result<(), ThreadError> {
    let stack = STACKS.get(i).ok_or(ThreadError::Invalid)?;
    sys::thread::start(entry, stack, arg).map(drop)
}

/// Until the kernel ended the thread of slot `i`.
fn join(i: usize, ms: u64) -> bool {
    STACKS.get(i).is_some_and(|stack| crate::join(stack, ms))
}

/// This process's live tasks, `u32::MAX` when the kernel does not say.
fn members() -> u32 {
    sys::domain::own().map_or(u32::MAX, |o| o.members)
}

fn online() -> usize {
    let mut mask = [0u64; 4];
    let words = sys::online_cpus(&mut mask).min(mask.len());
    mask[..words].iter().map(|w| w.count_ones() as usize).sum::<usize>().max(1)
}

fn time_warrant() -> Option<CapRef<'static, Endpoint>> {
    sys::dev::lookup(sys::dev::key::TIME, 0).and_then(CapRef::<Endpoint>::from_raw)
}

fn rt(prio: u32, runtime_ns: u64, period_ns: u64, warrant: CapRef<'_, Endpoint>) -> Result<(), SchedError> {
    sys::sched::schedule(Class::RealTime { prio, runtime_ns, period_ns, warrant })
}

/// The least favoured fair priority needs no warrant; a real-time or deadline caller cannot take it (`Busy`).
fn fair_last() -> Result<(), SchedError> {
    sys::sched::schedule(Class::Fair { prio: FAIR_LAST, warrant: None })
}

pub fn run(t: &mut Tap) {
    yields(t);
    rt_gaps(t);
    shares_back();
    let code = run_child(b"sched", b"rtfill", RT_CHILD_MS);
    t.check(b"rt threads fill every cpu at the first call", code == 0, code);
    shares_back();
    let code = run_child(b"sched", b"overrun", RT_CHILD_MS);
    t.check(b"an rt thread that never sleeps loses the band past its budget, also moved to another cpu", code == 0, code);
    shares_back();
    let code = run_child(b"sched", b"dlspin", RT_CHILD_MS);
    t.check(b"a deadline thread that never sleeps is off the cpu once its budget is gone", code == 0, code);
    shares_back();
    let code = run_child(b"sched", b"debt", RT_CHILD_MS);
    t.check(b"the share of an rt thread that spent its budget and ended is Busy, and free within a period", code == 0, code);
    no_warrant(t);
    for order in &ORDERS {
        exit_order(t, order);
    }
    leader_first(t);
    thread_parent(t);
}

/// How the child of [`thread_parent`] ended, or `i32::MIN` until its starter says.
static CHILD_OF_THREAD: AtomicI32 = AtomicI32::new(i32::MIN);

extern "C" fn starter(_: u64, _: u64, _: u64) -> ! {
    let code = run_child(b"sched", b"brief", WAIT_MS);
    CHILD_OF_THREAD.store(code as i32, O::Release);
    sys::thread_exit(0)
}

/// A program a thread starts is its process's child: that thread waits for it and hears how it ended.
// covers: DOMAIN_WAIT good
fn thread_parent(t: &mut Tap) {
    let started = start(0, starter, 0).is_ok() && join(0, 2 * WAIT_MS);
    let code = CHILD_OF_THREAD.load(O::Acquire);
    t.check(b"a thread waits for the program it started", started && code == i32::from(LAST_CODE), code as isize);
}

/// What a program ran ahead of its budgets stays booked after it ended, for less than one of its periods.
fn shares_back() {
    let _ = sys::time::sleep_until(now_ns().saturating_add(2 * PERIOD_NS));
}

pub fn child(mode: &[u8]) {
    match mode {
        b"rt" => sys::exit(rt_child()),
        b"rtfill" => sys::exit(rt_fill()),
        b"overrun" => sys::exit(overrun_child()),
        b"dlspin" => sys::exit(dlspin_child()),
        b"debt" => sys::exit(debt_child()),
        b"norights" => sys::exit(norights()),
        b"brief" => {
            // Alive when the first wait looks, so a wait that finds no child says so at once.
            let _ = sys::time::sleep_until(now_ns().saturating_add(50_000_000));
            sys::exit(i32::from(LAST_CODE))
        }
        b"leadexit" => lead(true),
        b"leadlast" => lead(false),
        _ => {}
    }
}

// A yield beside ready peers.

/// Peers at twice the CPUs, so every CPU holds a ready peer beside whoever runs there.
const PEERS_MAX: usize = 12;
const YIELDS: u32 = 1_000;

static RUN: AtomicBool = AtomicBool::new(false);
static TICKS: [AtomicU64; PEERS_MAX] = [const { AtomicU64::new(0) }; PEERS_MAX];

extern "C" fn peer(_: u64, _: u64, i: u64) -> ! {
    let tick = TICKS.get(i as usize).unwrap_or(&TICKS[0]);
    while RUN.load(O::Acquire) {
        tick.fetch_add(1, O::Relaxed);
        sys::yield_now();
    }
    sys::thread_exit(0)
}

fn ticks(n: usize) -> u64 {
    TICKS[..n].iter().fold(0u64, |a, c| a.wrapping_add(c.load(O::Relaxed)))
}

/// The page's counters as of a publication made after this call: the kernel writes them at a timer interrupt that
/// finds this thread running, so this spins, making no call, until `cpu_time` moves.
fn fresh(page: &sys::TaskPage) -> Option<sys::VdsoTaskCounters> {
    let was = page.counters().cpu_time;
    let d = Deadline::in_ms(WAIT_MS);
    while !d.expired() {
        let c = page.counters();
        if c.cpu_time != was {
            return Some(c);
        }
        core::hint::spin_loop();
    }
    None
}

/// A yield that returns without switching while a peer is ready counts no voluntary switch: the voluntary count of this
/// thread over a window of nothing but yields must rise. A kernel built without `SCHED_SWITCH_COUNTERS` counts none, so
/// that check is not made there.
// covers: SYS_YIELD good race
fn yields(t: &mut Tap) {
    let page = match sys::vdso_task_map() {
        Ok(p) => p,
        Err(e) => return t.check(b"the task page maps", false, e.word()),
    };
    let n = (2 * online()).min(PEERS_MAX);
    for c in &TICKS {
        c.store(0, O::Relaxed);
    }
    RUN.store(true, O::Release);
    let started = (0..n).take_while(|&i| start(i, peer, i as u64).is_ok()).count();
    let ran = started == n && until(WAIT_MS, || TICKS[..n].iter().all(|c| c.load(O::Relaxed) > 0));
    let before = fresh(&page);
    let (mut calls, mut moved) = (0u32, 0u32);
    let d = Deadline::in_ms(WAIT_MS);
    while calls < YIELDS && !d.expired() {
        let a = ticks(n);
        sys::yield_now();
        calls += 1;
        moved += u32::from(ticks(n) != a);
    }
    let after = fresh(&page);
    RUN.store(false, O::Release);
    let joined = (0..started).fold(true, |ok, i| join(i, WAIT_MS) && ok);
    let switched = match (before, after) {
        (Some(b), Some(a)) => a.switches_voluntary.saturating_sub(b.switches_voluntary) as isize,
        _ => -1,
    };
    t.check(b"yield peers start and run", ran, started as isize);
    if azos_limits::SCHED_SWITCH_COUNTERS {
        t.check(b"yields beside ready peers switch away", ran && switched > 0, switched);
    }
    t.check(b"a peer's counter moves across a yield", moved > 0, moved as isize);
    t.check(b"the yield peers end", joined, started as isize);
}

// A budgeted real-time thread on every CPU and a fair thread beside them.

/// Above half a CPU, so admission books no two spinners on one CPU; with one per CPU no CPU is left to fair work while
/// all of them spin.
const BUDGET_NS: u64 = 60_000_000;
const PERIOD_NS: u64 = 100_000_000;
/// A job straddling the budget's grid is charged into two periods: two spins and a tick of charge stay in the budget.
const SPIN_NS: u64 = 20_000_000;
const ROUNDS: usize = 6;
const GATE_LOOK_NS: u64 = 5_000_000;
/// The leader, the stamper and the spinners within the smallest `GROUP_THREADS_MAX`.
const RT_MAX: usize = 14;
const STAMPER: usize = RT_MAX;
/// Clock skew between CPUs and the read around a switch.
const EDGE_NS: u64 = 200_000;
/// The stamper keeps one stamp in this much running time, and both sides of a longer jump (it was off the CPU).
const SAMPLE_NS: u64 = 500_000;
const STAMPS: usize = 4096;

/// 0 unknown, 1 admitted and read back as real time, 2 admitted but a fair change was taken, else the refusal word.
static RT_SAID: [AtomicU64; RT_MAX] = [const { AtomicU64::new(0) }; RT_MAX];
static RT_GATE: AtomicU32 = AtomicU32::new(0);
static RT_T0: AtomicU64 = AtomicU64::new(0);
static RT_WARRANT: AtomicU64 = AtomicU64::new(0);
static WIN_S: [AtomicU64; RT_MAX * ROUNDS] = [const { AtomicU64::new(0) }; RT_MAX * ROUNDS];
static WIN_E: [AtomicU64; RT_MAX * ROUNDS] = [const { AtomicU64::new(0) }; RT_MAX * ROUNDS];
static STAMPING: AtomicBool = AtomicBool::new(false);
static STAMP: [AtomicU64; STAMPS] = [const { AtomicU64::new(0) }; STAMPS];
static NSTAMP: AtomicU32 = AtomicU32::new(0);

const SAID_RT: u64 = 1;
const SAID_FAIR: u64 = 2;

fn spin_until(ns: u64) {
    while now_ns() < ns {
        core::hint::spin_loop();
    }
}

/// Ask for the band once, with `budget_ns` in each period: what `RT_SAID` holds. A caller whose CPU is full is taken to one with room.
fn declare(budget_ns: u64) -> u64 {
    let Some(warrant) = CapRef::<Endpoint>::from_raw(RT_WARRANT.load(O::Acquire) as sys::HandleWord) else { return sys::E_INVAL as u64 };
    match rt(BAND_LEVEL, budget_ns, PERIOD_NS, warrant) {
        Ok(()) if fair_last() == Err(SchedError::Busy) => SAID_RT,
        Ok(()) => SAID_FAIR,
        Err(e) => e.word() as u64,
    }
}

/// Thread `i` of the check says how its declaration went and sleeps until the gate opens.
fn admitted(i: usize, budget_ns: u64) {
    let said = declare(budget_ns);
    RT_SAID[i].store(said, O::Release);
    if said != SAID_RT {
        sys::thread_exit(0);
    }
    let d = Deadline::in_ms(WAIT_MS);
    while RT_GATE.load(O::Acquire) == 0 && !d.expired() {
        let _ = sys::time::sleep_for(GATE_LOOK_NS);
    }
}

extern "C" fn spinner(_: u64, _: u64, i: u64) -> ! {
    let i = (i as usize).min(RT_MAX - 1);
    admitted(i, BUDGET_NS);
    let t0 = RT_T0.load(O::Acquire);
    if t0 == 0 {
        sys::thread_exit(0);
    }
    for k in 0..ROUNDS {
        let _ = sys::time::sleep_until(t0.saturating_add(k as u64 * PERIOD_NS));
        let s = now_ns();
        spin_until(s.saturating_add(SPIN_NS));
        WIN_S[i * ROUNDS + k].store(s, O::Relaxed);
        WIN_E[i * ROUNDS + k].store(now_ns(), O::Release);
    }
    sys::thread_exit(0)
}

fn stamp(x: u64) {
    let n = NSTAMP.fetch_add(1, O::Relaxed) as usize;
    if let Some(s) = STAMP.get(n) {
        s.store(x, O::Relaxed);
    }
}

extern "C" fn stamper(_: u64, _: u64, _: u64) -> ! {
    let mut prev = now_ns();
    let mut kept = prev;
    stamp(prev);
    while STAMPING.load(O::Acquire) {
        let x = now_ns();
        if x.saturating_sub(prev) > SAMPLE_NS {
            stamp(prev);
            stamp(x);
            kept = x;
        } else if x.saturating_sub(kept) >= SAMPLE_NS {
            stamp(x);
            kept = x;
        }
        prev = x;
    }
    sys::thread_exit(0)
}

/// Round `k` across the admitted spinners of the first `n`: the latest start and the earliest end (every spinner on its
/// CPU between them), the earliest start and the latest end. `None` when one left no window or none was admitted.
fn round(n: usize, k: usize) -> Option<(u64, u64, u64, u64)> {
    let mut w = None;
    for i in (0..n).filter(|&i| RT_SAID[i].load(O::Acquire) == SAID_RT) {
        let (s, e) = (WIN_S[i * ROUNDS + k].load(O::Acquire), WIN_E[i * ROUNDS + k].load(O::Acquire));
        if s == 0 || e == 0 {
            return None;
        }
        let (a, b, c, d) = w.unwrap_or((0u64, u64::MAX, u64::MAX, 0u64));
        w = Some((a.max(s), b.min(e), c.min(s), d.max(e)));
    }
    w
}

/// Stamps strictly between `lo` and `hi`.
fn stamps_in(lo: u64, hi: u64) -> usize {
    let n = (NSTAMP.load(O::Acquire) as usize).min(STAMPS);
    STAMP[..n].iter().filter(|s| (lo.saturating_add(1)..hi).contains(&s.load(O::Relaxed))).count()
}

const RT_STEPS: [&[u8]; 5] = [
    b"a budgeted rt thread is admitted on every cpu",
    b"an admitted rt thread reads back as rt (fair is Busy)",
    b"no fair stamp while an rt thread holds every cpu",
    b"the fair thread runs in the gaps of the rt budget",
    b"the rt threads and the fair thread end",
];

/// Its whole run: the spinners' admission, `ROUNDS` periods and every join.
const RT_CHILD_MS: u64 = 3 * WAIT_MS;

// covers: SYS_SCHEDCTL good
// covers: SCHEDCTL_CLASS_RT good
fn rt_gaps(t: &mut Tap) {
    let code = run_child(b"sched", b"rt", RT_CHILD_MS);
    report_steps(t, b"the rt child reported", code, &RT_STEPS);
}

/// No fair stamp inside a window where a spinner held every CPU, and stamps in the gaps between the windows: the
/// [`steps_code`] of [`RT_STEPS`].
fn rt_child() -> i32 {
    let Some(warrant) = time_warrant() else { return steps_code(&[false; 5]) };
    let cpus = online();
    let n = cpus.min(RT_MAX);
    RT_WARRANT.store(warrant.raw() as u64, O::Release);
    let started = (0..n).take_while(|&i| start(i, spinner, i as u64).is_ok()).count();
    let said = until(WAIT_MS, || RT_SAID[..started].iter().all(|s| s.load(O::Acquire) != 0));
    let admitted = RT_SAID[..started].iter().filter(|s| s.load(O::Acquire) == SAID_RT).count();
    let read_fair = RT_SAID[..started].iter().any(|s| s.load(O::Acquire) == SAID_FAIR);
    STAMPING.store(true, O::Release);
    let stamping = start(STAMPER, stamper, 0).is_ok();
    RT_T0.store(now_ns().saturating_add(2 * PERIOD_NS), O::Release);
    RT_GATE.store(1, O::Release);
    let rt_ended = (0..started).fold(true, |ok, i| join(i, WAIT_MS + ROUNDS as u64 * PERIOD_NS / 1_000_000) && ok);
    STAMPING.store(false, O::Release);
    let stamper_ended = !stamping || join(STAMPER, WAIT_MS);
    let covered = admitted == n && n == cpus;
    let (mut inside, mut checked, mut fed, mut gaps) = (0usize, 0usize, 0usize, 0usize);
    for k in 0..ROUNDS {
        let Some((all_on, first_off, _, last_off)) = round(started, k) else { continue };
        if covered && first_off > all_on.saturating_add(2 * EDGE_NS) {
            checked += 1;
            inside += stamps_in(all_on + EDGE_NS, first_off - EDGE_NS);
        }
        let next = if k + 1 < ROUNDS { round(started, k + 1) } else { None };
        if let Some((_, _, next_on, _)) = next {
            if next_on > last_off.saturating_add(2 * EDGE_NS) {
                gaps += 1;
                fed += usize::from(stamps_in(last_off + EDGE_NS, next_on - EDGE_NS) > 0);
            }
        }
    }
    steps_code(&[
        said && covered,
        admitted > 0 && !read_fair,
        stamping && checked > 0 && inside == 0,
        stamping && gaps > 0 && 2 * fed >= gaps,
        rt_ended && stamper_ended,
    ])
}

// Real-time threads until every CPU is full.

/// Three fit on a CPU, four never do.
const FILL_PER_CPU: usize = 3;
const FILL_NS: u64 = 27_000_000;

extern "C" fn filler(_: u64, _: u64, i: u64) -> ! {
    admitted((i as usize).min(RT_MAX - 1), FILL_NS);
    sys::thread_exit(0)
}

// covers: SYS_SCHEDCTL err:Busy
/// Threads that fill the machine exactly, one after the other: each is admitted at its first call, wherever it ran when it asked, and one
/// more is `Busy` and still fair. Kernel fault: a thread is asked for on its own CPU alone and refused with others free (canary
/// `rt-admit-own-cpu-canary`). 0, or `0x60` and the thread refused, or what else failed.
fn rt_fill() -> i32 {
    let Some(warrant) = time_warrant() else { return 0x51 };
    RT_WARRANT.store(warrant.raw() as u64, O::Release);
    let (room, mut code) = (online() * FILL_PER_CPU, 0);
    for i in 0..room.min(RT_MAX) {
        if start(i, filler, i as u64).is_err() || !until(WAIT_MS, || RT_SAID[i].load(O::Acquire) != 0) {
            return 0x52;
        }
        if RT_SAID[i].load(O::Acquire) != SAID_RT {
            code = 0x60 + i as i32;
            break;
        }
    }
    if code == 0 && room <= RT_MAX && !(declare(BUDGET_NS) == SchedError::Busy.word() as u64 && fair_last().is_ok()) {
        code = 0x53;
    }
    RT_GATE.store(1, O::Release);
    code
}

// A real-time thread that never sleeps, on the one CPU left with room.

/// More than a whole period, so more than `BUDGET_NS` of one wherever it starts.
const OVERRUN_NS: u64 = 2 * PERIOD_NS;
/// What each overrunner said: 0 nothing yet, admitted, demoted (or held off, for a deadline thread), never stopped, else the
/// refusal word.
static OVER: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
const OVER_IN: u64 = 1;
const OVER_DEMOTED: u64 = 2;
const OVER_KEPT: u64 = 3;

/// Books a CPU and sleeps on it, so the CPU has no room and is idle.
extern "C" fn holder(_: u64, _: u64, i: u64) -> ! {
    RT_SAID[(i as usize).min(RT_MAX - 1)].store(declare(BUDGET_NS), O::Release);
    while RT_GATE.load(O::Acquire) == 0 {
        let _ = sys::time::sleep_until(now_ns().saturating_add(PERIOD_NS));
    }
    sys::thread_exit(0)
}

/// Asks for the band once: `OVER_IN`, or the refusal word.
fn ask(budget_ns: u64, period_ns: u64) -> u64 {
    let warrant = CapRef::<Endpoint>::from_raw(RT_WARRANT.load(O::Acquire) as sys::HandleWord);
    warrant.map_or(sys::E_INVAL as u64, |w| rt(BAND_LEVEL, budget_ns, period_ns, w).map_or_else(|e| e.word() as u64, |()| OVER_IN))
}

/// A holder on every CPU but one. How many, or `None` if one is missing.
fn fill_but_one() -> Option<usize> {
    let holders = online().min(RT_MAX) - 1;
    let started = (0..holders).take_while(|&i| start(i, holder, i as u64).is_ok()).count();
    let booked = || RT_SAID[..holders].iter().all(|s| s.load(O::Acquire) == SAID_RT);
    (started == holders && until(WAIT_MS, booked)).then_some(holders)
}

/// Asks once, then spins with no call that sleeps. The second waits awake while the first holds the free CPU, so it runs on
/// a booked one and its admission moves it.
extern "C" fn overrunner(_: u64, _: u64, i: u64) -> ! {
    let i = (i as usize).min(1);
    let d = Deadline::in_ms(WAIT_MS);
    while i == 1 && OVER[0].load(O::Acquire) <= OVER_IN && !d.expired() {
        core::hint::spin_loop();
    }
    let asked = ask(BUDGET_NS, PERIOD_NS);
    OVER[i].store(asked, O::Release);
    if asked == OVER_IN {
        spin_until(now_ns().saturating_add(OVERRUN_NS));
        OVER[i].store(if fair_last().is_ok() { OVER_DEMOTED } else { OVER_KEPT }, O::Release);
    }
    sys::thread_exit(0)
}

/// 0 when both overrunners were admitted at their first call and demoted; else which part failed.
fn overrun_child() -> i32 {
    let Some(warrant) = time_warrant() else { return 0x51 };
    RT_WARRANT.store(warrant.raw() as u64, O::Release);
    let Some(holders) = fill_but_one() else { return 0x52 };
    for i in 0..OVER.len() {
        if start(holders + i, overrunner, i as u64).is_err() || !until(WAIT_MS, || OVER[0].load(O::Acquire) != 0) {
            return 0x53;
        }
    }
    let ended = (0..OVER.len()).fold(true, |ok, i| join(holders + i, WAIT_MS) && ok);
    RT_GATE.store(1, O::Release);
    let ended = (0..holders).fold(ended, |ok, i| join(i, WAIT_MS) && ok);
    let lost = |i: usize| OVER[i].load(O::Acquire) == OVER_DEMOTED;
    match (lost(0), lost(1), ended) {
        (true, true, true) => 0,
        (false, _, _) => 0x54,
        (_, false, _) => 0x55,
        _ => 0x56,
    }
}

// A deadline thread that never sleeps, admitted on the CPU it runs on.

/// Spins after its admission with no call that sleeps. The widest step of the clock it saw is the time it was off the CPU.
extern "C" fn dl_spinner(_: u64, _: u64, _: u64) -> ! {
    let asked = match CapRef::<Endpoint>::from_raw(RT_WARRANT.load(O::Acquire) as sys::HandleWord) {
        Some(warrant) => sys::sched::schedule(Class::Deadline { prio: BAND_LEVEL, runtime_ns: BUDGET_NS, period_ns: PERIOD_NS, warrant })
            .map_or_else(|e| e.word() as u64, |()| OVER_IN),
        None => sys::E_INVAL as u64,
    };
    let mut said = asked;
    if asked == OVER_IN {
        let mut prev = now_ns();
        let end = prev.saturating_add(OVERRUN_NS);
        let mut widest = 0;
        while prev < end {
            let x = now_ns();
            widest = x.saturating_sub(prev).max(widest);
            prev = x;
        }
        said = if widest >= (PERIOD_NS - BUDGET_NS) / 2 { OVER_DEMOTED } else { OVER_KEPT };
    }
    OVER[0].store(said, O::Release);
    sys::thread_exit(0)
}

/// 0 when the thread was admitted and held off for the rest of its period; else which part failed.
fn dlspin_child() -> i32 {
    let Some(warrant) = time_warrant() else { return 0x61 };
    RT_WARRANT.store(warrant.raw() as u64, O::Release);
    if start(0, dl_spinner, 0).is_err() || !join(0, WAIT_MS) {
        return 0x62;
    }
    match OVER[0].load(O::Acquire) {
        OVER_DEMOTED => 0,
        OVER_KEPT => 0x63,
        _ => 0x64,
    }
}

// A thread that spends its budget and ends, and the next one that wants its share.

/// The density of a holder, so the one free CPU has room for one of them. The spender leaves after five sixths of its budget: its share is
/// free when it would have run as long at its rate, `DEBT_SPIN_NS * 5 / 3` after its admission.
const DEBT_PERIOD_NS: u64 = 500_000_000;
const DEBT_BUDGET_NS: u64 = 300_000_000;
const DEBT_SPIN_NS: u64 = 250_000_000;
/// From the spender's end the share is still booked for at least this long, if the spender was not held up.
const DEBT_SURE_NS: u64 = 100_000_000;
const DEBT_HELD_UP_NS: u64 = DEBT_SPIN_NS + 20_000_000;
const DEBT_LOOK_NS: u64 = 5_000_000;
const DEBT_ROUNDS: usize = 4;

static SPENT_FROM: AtomicU64 = AtomicU64::new(0);
static SPENT_TO: AtomicU64 = AtomicU64::new(0);
/// When the heir's first answer was in, when it last asked and was refused, when it was admitted: 0 for never.
static HEIR_FIRST: AtomicU64 = AtomicU64::new(0);
static HEIR_REFUSED: AtomicU64 = AtomicU64::new(0);
static HEIR_IN: AtomicU64 = AtomicU64::new(0);

/// What it was told is in `OVER[0]`.
extern "C" fn spender(_: u64, _: u64, _: u64) -> ! {
    SPENT_FROM.store(now_ns(), O::Release);
    let said = ask(DEBT_BUDGET_NS, DEBT_PERIOD_NS);
    if said == OVER_IN {
        spin_until(now_ns().saturating_add(DEBT_SPIN_NS));
    }
    OVER[0].store(said, O::Release);
    SPENT_TO.store(now_ns(), O::Release);
    sys::thread_exit(0)
}

/// Asks until it is admitted or told anything but `Busy`, which is in `OVER[1]`.
extern "C" fn heir(_: u64, _: u64, _: u64) -> ! {
    let d = Deadline::in_ms(WAIT_MS);
    loop {
        let from = now_ns();
        let said = ask(DEBT_BUDGET_NS, DEBT_PERIOD_NS);
        let to = now_ns();
        if HEIR_FIRST.load(O::Relaxed) == 0 {
            HEIR_FIRST.store(to, O::Release);
        }
        if said != SchedError::Busy.word() as u64 || d.expired() {
            HEIR_IN.store(if said == OVER_IN { to } else { 0 }, O::Release);
            OVER[1].store(said, O::Release);
            sys::thread_exit(0);
        }
        HEIR_REFUSED.store(from, O::Release);
        let _ = sys::time::sleep_for(DEBT_LOOK_NS);
    }
}

/// One spender and its heir on the free CPU, from pool slot `at`. `None` when either came too late to tell: the clock ran on while this
/// machine did not. 0, or which part failed.
fn debt_round(at: usize) -> Option<i32> {
    for w in [&SPENT_FROM, &SPENT_TO, &HEIR_FIRST, &HEIR_REFUSED, &HEIR_IN, &OVER[0], &OVER[1]] {
        w.store(0, O::Release);
    }
    if start(at, spender, 0).is_err() || !join(at, WAIT_MS) || OVER[0].load(O::Acquire) != OVER_IN {
        return Some(0x73);
    }
    if start(at + 1, heir, 0).is_err() || !join(at + 1, 2 * WAIT_MS) {
        return Some(0x74);
    }
    let (from, to) = (SPENT_FROM.load(O::Acquire), SPENT_TO.load(O::Acquire));
    let (first, refused, admitted) = (HEIR_FIRST.load(O::Acquire), HEIR_REFUSED.load(O::Acquire), HEIR_IN.load(O::Acquire));
    if admitted == 0 {
        return Some(0x75);
    }
    if refused > to.saturating_add(DEBT_PERIOD_NS + DEBT_SURE_NS) {
        return Some(0x76);
    }
    if to.saturating_sub(from) > DEBT_HELD_UP_NS || first > to.saturating_add(DEBT_SURE_NS) {
        return None;
    }
    Some(if admitted < to.saturating_add(DEBT_SURE_NS) { 0x77 } else { 0 })
}

/// 0 when the heir was refused while the spender's share was still booked and admitted within a period; else which part failed, `0x78` when
/// no round could tell.
fn debt_child() -> i32 {
    let Some(warrant) = time_warrant() else { return 0x71 };
    RT_WARRANT.store(warrant.raw() as u64, O::Release);
    let Some(holders) = fill_but_one() else { return 0x72 };
    let mut code = 0x78;
    for _ in 0..DEBT_ROUNDS {
        if let Some(said) = debt_round(holders) {
            code = said;
            break;
        }
        let _ = sys::time::sleep_for(2 * DEBT_PERIOD_NS);
    }
    RT_GATE.store(1, O::Release);
    code
}

// A class change without the warrant.

// covers: SYS_SCHEDCTL right
fn no_warrant(t: &mut Tap) {
    let code = run_child(b"sched", b"norights", WAIT_MS);
    t.check(b"a promotion without the time warrant is refused, the class unchanged", code == 0, code);
}

/// Each refusal its own exit code; 0 when every one held and the class read back fair after them. The row holds the
/// warrant: it is never presented, and the last refusal is of its closed handle.
fn norights() -> i32 {
    let Ok(own) = sys::ipc::create_endpoint() else { return 0x41 };
    let wrong_kind = |r: Result<(), SchedError>| matches!(r, Err(SchedError::Cap(CapError::WrongKind)));
    let stale = |r: Result<(), SchedError>| matches!(r, Err(SchedError::Cap(CapError::Stale)));
    if !wrong_kind(rt(BAND_LEVEL, 1_000_000, 10_000_000, own.as_ref())) {
        return 0x42;
    }
    let dl = sys::sched::schedule(Class::Deadline { prio: BAND_LEVEL, runtime_ns: 1_000_000, period_ns: 10_000_000, warrant: own.as_ref() });
    if !wrong_kind(dl) {
        return 0x43;
    }
    if fair_last().is_err() {
        return 0x44;
    }
    if !stale(sys::sched::schedule(Class::Fair { prio: FAIR_TOP, warrant: None })) {
        return 0x45;
    }
    let Some(raw) = sys::dev::lookup(sys::dev::key::TIME, 0) else { return 0x46 };
    let Some(time) = sys::Cap::<Endpoint>::from_raw(raw) else { return 0x46 };
    if sys::caps::close(time).is_err() {
        return 0x47;
    }
    let Some(dead) = CapRef::<Endpoint>::from_raw(raw) else { return 0x47 };
    if !stale(rt(BAND_LEVEL, 1_000_000, 10_000_000, dead)) {
        return 0x48;
    }
    match fair_last() {
        Ok(()) => 0,
        Err(_) => 0x49,
    }
}

// Threads of a group ending in every order.

const ORDERS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

static GO: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
static BEAT: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

extern "C" fn member(_: u64, _: u64, i: u64) -> ! {
    let i = (i as usize).min(2);
    loop {
        BEAT[i].fetch_add(1, O::Relaxed);
        if GO[i].load(O::Acquire) != 0 {
            sys::thread_exit(0);
        }
        let _ = sys::futex::wait(&GO[i], 0, 1_000_000);
    }
}

/// End three threads in `order`: after each end the count drops by one, the others still run, and it is back at the
/// end.
// covers: SYS_THREAD_EXIT good race
fn exit_order(t: &mut Tap, order: &[usize; 3]) {
    let m0 = members();
    for i in 0..3 {
        GO[i].store(0, O::Release);
        BEAT[i].store(0, O::Relaxed);
    }
    let started = (0..3).take_while(|&i| start(i, member, i as u64).is_ok()).count();
    let mut ok = started == 3 && m0 != u32::MAX && until(WAIT_MS, || members() == m0.wrapping_add(3));
    for (pos, &i) in order.iter().enumerate() {
        GO[i].store(1, O::Release);
        let _ = sys::futex::wake(&GO[i], 1);
        ok &= join(i, WAIT_MS);
        let left = (2 - pos) as u32;
        ok &= until(WAIT_MS, || members() == m0.wrapping_add(left));
        for &j in &order[pos + 1..] {
            let b = BEAT[j].load(O::Relaxed);
            ok &= until(WAIT_MS, || BEAT[j].load(O::Relaxed) > b);
        }
    }
    for i in 0..3 {
        GO[i].store(1, O::Release);
        let _ = sys::futex::wake(&GO[i], 1);
        ok &= join(i, WAIT_MS);
    }
    let mut name = *b"threads end in order x-x-x, the task count back as before";
    let at = name.iter().position(|&c| c == b'x').unwrap_or(0);
    for (k, &i) in order.iter().enumerate() {
        name[at + 2 * k] = b'0' + i as u8;
    }
    let m = members();
    t.check(&name, ok && m == m0, m as isize - m0 as isize);
}

// The leader ending first.

const LEADER_CODE: u8 = 0x21;
const LAST_CODE: u8 = 0x22;
const LEAD_STRAY: i32 = 0x2f;
const LEAD_GRACE_NS: u64 = 50_000_000;

static LEADER_GONE: AtomicBool = AtomicBool::new(false);

/// Worker 0 ends after the leader; worker 1 after worker 0, by `SYS_EXIT` (`by_exit`) or its own end.
extern "C" fn after_leader(_: u64, _: u64, i: u64) -> ! {
    let d = Deadline::in_ms(WAIT_MS);
    while !LEADER_GONE.load(O::Acquire) && !d.expired() {
        sys::yield_now();
    }
    let _ = sys::time::sleep_for(LEAD_GRACE_NS);
    if i & 1 == 0 {
        sys::thread_exit(0);
    }
    if !join(0, WAIT_MS) {
        sys::exit(LEAD_STRAY);
    }
    if i & 2 != 0 {
        sys::exit(i32::from(LAST_CODE));
    }
    sys::thread_exit(0)
}

fn lead(by_exit: bool) -> ! {
    let flag = if by_exit { 2 } else { 0 };
    if start(0, after_leader, 0).is_err() || start(1, after_leader, 1 | flag).is_err() {
        sys::exit(LEAD_STRAY);
    }
    LEADER_GONE.store(true, O::Release);
    sys::thread_exit(i32::from(LEADER_CODE))
}

/// The leader's end waits for its threads: they run on after it, and the process ends with the last of them.
// covers: SYS_EXIT good race
fn leader_first(t: &mut Tap) {
    let code = run_child(b"sched", b"leadexit", WAIT_MS);
    t.check(b"threads run on after their leader ends (SYS_EXIT of the last)", code == isize::from(LAST_CODE), code);
    let code = run_child(b"sched", b"leadlast", WAIT_MS);
    t.check(b"the process ends with its last thread, with its leader's code", code == isize::from(LEADER_CODE), code);
}
