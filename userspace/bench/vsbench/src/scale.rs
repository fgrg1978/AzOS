// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `scale` lanes: futex and map traffic from 1 to 4 harts against a syscall floor.
use crate::bench_core::{batch, ns_per_op, Abi, Tail, Threads, Scale, rdtime};
use crate::{put_u, report, report_tail, fail_line, SIDE};
use crate::threads::{THR_CTID, thr_join, thr_stack_top};

// Does a lock taken on every futex call limit scaling across harts? On AzOS a wake takes `MEMOBJS` (`memobj_resolve_mapped`) then the futex table lock. A matching wait takes the futex table then `MEMOBJS` (`futex_look`). `SYS_MO_MAP` / `SYS_MO_UNMAP` take `MEMOBJS`, and a map moves the epoch that cached "no mapping here" answers of `memobj_resolve_mapped` depend on. Other lanes run their threads one after another.
//
// `h` threads, one start gate. CPU is read after the gate and after the window, both outside it. Each worker does [`SC_ITERS`] iterations of four calls, fixed work whatever the others do.
// `scale futex h=1..4`: empty wake of the private word (no waiter: key lookup and the bucket), stale wait (`Again`), then the same pair on the thread's word of one shared page ([`Scale`]: AzOS shm keyed by the region, Linux `MAP_SHARED` keyed by the shmem page). Own cache line per word, so only kernel state couples the threads. AzOS answers the stale wait in `futex_precheck` before any lock. Linux answers it under the hash-bucket lock.
// `scale futex+map h=2,4`: h - 1 futex workers and one mapper running [`Scale::map_cycle`] (create, map, store, unmap a one-page shared object) until the workers finish.
// `scale floor h=1,2,4`: four [`Scale::floor_call`]s, the cheapest syscall, no lock either kernel shares between threads. Its `x1` is what the emulator and the host let h harts do at once. A futex `x1` is evidence of a kernel lock only where the floor's `x1` at the same h is near 1. `scale map alone` is the map cycle on one thread.
// [`SC_REPS`] runs, interleaved (rep 0 of every configuration, then rep 1), so a slow stretch of the host lands on all of them. The tail samples one iteration in [`SC_TAIL_EVERY`]. A window is two clock reads.
//
// Per run: mean worker window per call, aggregate (the whole window over every call), and `x1` against the same rep's h=1 (1.00 scales, h is fully serialised). `agg x1` is that aggregate against the same rep's h=1 aggregate, over reps whose threads sat on h harts and stayed (no overlap asked): the number under -icount. A mixed window carries the mapper's turns, so its `agg x1` reads above 1 on any kernel. Mixed runs also report `vs h-1` (against the pure run with as many futex workers) and the mapper's cycle against `map alone`. Per configuration, valid reps: the median rep's cost is the ns/op line, `x1` is median/min/max, `over floor` is the futex `x1` divided by the floor's at the same h and rep, plus the tail.
// Ratios, not nanoseconds. Without `-icount` (MTTCG, one host thread per hart) the harts run at once and a lock is really contended, but the host's load and the emulator's own serialising points move every number (the floor shows them): quiet host, read the spread. With `-icount` one host thread runs every hart in turn and the guest clock counts all of their instructions. Two harts never execute together, so a per-worker `x1` of h is ideal and `agg x1` = 1.00 means no extra instruction per call. A lock is contended only when a turn ends inside it. On riscv64 (rv64imac, no pause hint) the waiters then spin their whole turn, so a collision shows as `agg x1` far above 1, and that size says nothing about real hardware. On aarch64 a waiter's spin hands the turn over, so the mode is blind to collisions.
// A rep is valid only when its h threads ran on h distinct harts, none changed CPU, and the workers' windows overlapped by at least [`SC_MIN_OVERLAP`]% of a window. AzOS cannot pin and places a new thread by load. Placement is printed, and a rep that is not valid is left out.
// # Decision rule (written before the data, amended by the canary)
//
// A kernel lock limits futex scaling on AzOS when its futex `over floor` at h=4 exceeds Linux's, same QEMU mode, by more than the larger of the two spreads, on at least two ISAs. Mixed `vs h-1`, by the same margin, says whether the region table is the lock. A smaller difference is no evidence for a narrower lock.
//
// Amendment: a mode counts only where kernel canary `memobj-hold-canary`
// (the futex lookups hold `MEMOBJS` a few thousand spins longer) moves the number it is read by. Without -icount on a shared 10-core host it did not:
// `over floor` at h=4 read 1.22 (rv) and 0.90 (arm) with the canary against
// 0.75-0.92 and 0.58-0.63 without, because the floor itself collapsed 2.5-8x at h=4 and buried it. Timing numbers of that mode decide nothing. The collision test (riscv64 -icount `agg x1`, AzOS against Linux, and against a kernel with the region table taken out of the futex path) attributes a lock.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Threads in the widest configuration. The main thread is slot 0.
const SC_MAX: usize = 4;
/// Iterations per worker per run (four calls each).
const SC_ITERS: u64 = 2000;
/// Calls per iteration.
const SC_CALLS: u64 = 4;
/// Reps of every configuration. AzOS places a new thread by load and cannot pin it, so some reps share a hart and are left out.
const SC_REPS: usize = 11;
/// Sample one iteration in this many, all four calls timed. A clock read exits into the emulator on some ISAs (QEMU's aarch64 counter is an I/O register), so a window carries two reads per worker and the tail one in eight, not one per call.
const SC_TAIL_EVERY: u64 = 8;
/// Map cycles of the `scale map alone` batch.
const SC_MAP_ALONE: u64 = 200;
/// Least overlap of the workers' windows, percent of a mean window: at least half of each worker's calls overlap. Without -icount the host can deschedule a vCPU, so a start or an end can lag by milliseconds.
const SC_MIN_OVERLAP: u64 = 50;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScKind {
    /// Four [`Scale::floor_call`]s an iteration: the control.
    Floor,
    /// Four futex calls an iteration.
    Futex,
    /// [`ScKind::Futex`] workers and one mapper (the last thread).
    FutexMap,
}

/// Configurations as (kind, threads).
const SC_CONFIGS: [(ScKind, usize); 9] = [
    (ScKind::Floor, 1), (ScKind::Floor, 2), (ScKind::Floor, 4),
    (ScKind::Futex, 1), (ScKind::Futex, 2), (ScKind::Futex, 3), (ScKind::Futex, 4),
    (ScKind::FutexMap, 2), (ScKind::FutexMap, 4),
];

/// Index of `c` in [`SC_CONFIGS`].
fn sc_index(c: (ScKind, usize)) -> usize {
    SC_CONFIGS.iter().position(|&x| x == c).unwrap_or(0)
}

#[repr(C, align(64))]
struct ScWord(AtomicU32);
/// Private futex word per thread, own cache line, always 0.
static SC_PRIV: [ScWord; SC_MAX] = [const { ScWord(AtomicU32::new(0)) }; SC_MAX];
/// Shared page ([`Scale::shared_page`]). Slot `i`'s word is at `64 * i`.
static SC_SHARED: AtomicUsize = AtomicUsize::new(0);
/// Run kind as `ScKind as u32`.
static SC_KIND: AtomicU32 = AtomicU32::new(0);
static SC_WORKERS: AtomicU32 = AtomicU32::new(0);
/// Mapper slot, or `usize::MAX` when there is none.
static SC_MAPPER: AtomicUsize = AtomicUsize::new(usize::MAX);
static SC_NEXT: AtomicUsize = AtomicUsize::new(1);
/// Threads waiting at the gate. Gate is 1 open, 2 abandoned. `SC_DONE` counts workers finished.
static SC_READY: AtomicU32 = AtomicU32::new(0);
static SC_GO: AtomicU32 = AtomicU32::new(0);
static SC_DONE: AtomicU32 = AtomicU32::new(0);
/// Per slot: window ticks, then the CPU before the window and the CPU after it.
static SC_T0: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
static SC_T1: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
static SC_CPU0: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
static SC_CPU1: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
/// First unexpected return of the run. 0 means none.
static SC_ERR: AtomicI64 = AtomicI64::new(0);
/// Map cycles the mapper finished inside its window.
static SC_MAPS: AtomicU64 = AtomicU64::new(0);
/// Sampled calls per slot. Each thread writes only its own slot. The main thread reads them after the joins.
static mut SC_TAIL: [Tail; SC_MAX] = [const { Tail::new() }; SC_MAX];
/// Sampled calls of the valid reps, per configuration.
static mut SC_CFG_TAIL: [Tail; SC_CONFIGS.len()] = [const { Tail::new() }; SC_CONFIGS.len()];

fn sc_err(rc: i64) {
    let _ = SC_ERR.compare_exchange(0, rc, Ordering::AcqRel, Ordering::Relaxed);
}

/// Four calls on slot `me` (`p` private, `s` shared), recorded in `tail` when `timed`. Returns the first unexpected code, or 0.
#[inline(always)]
fn sc_iter<A: Threads + Scale>(floor: bool, p: &AtomicU32, s: &AtomicU32, timed: bool, tail: &mut Tail) -> i64 {
    let mut t = [0u64; 5];
    let mut r = [0i64; 4];
    let want: [i64; 4] = if floor { [0; 4] } else { [0, A::AGAIN, 0, A::AGAIN] };
    for (i, ri) in r.iter_mut().enumerate() {
        if timed { t[i] = rdtime(); }
        *ri = match (floor, i) {
            (true, _) => { A::floor_call(); 0 }
            (false, 0) => A::futex_wake(p, 1),
            (false, 1) => A::futex_wait(p, 1),
            (false, 2) => A::shared_wake(s, 1),
            _ => A::shared_wait(s, 1),
        };
    }
    if timed {
        t[4] = rdtime();
        for i in 0..4 { tail.record(t[i + 1].wrapping_sub(t[i])); }
    }
    // Nobody waits (0 woken); the words hold 0, never 1 (Again).
    for i in 0..4 {
        if r[i] != want[i] { return if r[i] == 0 { i64::MIN } else { r[i] }; }
    }
    0
}

fn sc_work<A: Threads + Scale>(me: usize) {
    let floor = SC_KIND.load(Ordering::Relaxed) == ScKind::Floor as u32;
    let p = &SC_PRIV[me].0;
    // SAFETY: a word inside the shared page (64 * SC_MAX < 4 KiB), mapped for the whole boot.
    let s = unsafe { &*((SC_SHARED.load(Ordering::Relaxed) + 64 * me) as *const AtomicU32) };
    // SAFETY: slot `me` is this thread's alone until the main thread joins it.
    let tail = unsafe { &mut *core::ptr::addr_of_mut!(SC_TAIL[me]) };
    *tail = Tail::new();
    let mut bad = 0i64;
    let t0 = rdtime();
    for i in 0..SC_ITERS {
        let r = sc_iter::<A>(floor, p, s, i % SC_TAIL_EVERY == 0, tail);
        if r != 0 && bad == 0 { bad = r; }
    }
    let t1 = rdtime();
    SC_T0[me].store(t0, Ordering::Relaxed);
    SC_T1[me].store(t1, Ordering::Relaxed);
    if bad != 0 { sc_err(bad); }
    SC_DONE.fetch_add(1, Ordering::Release);
}

fn sc_map_work<A: Scale>(me: usize) {
    let nw = SC_WORKERS.load(Ordering::Relaxed);
    let mut n = 0u64;
    let t0 = rdtime();
    while SC_DONE.load(Ordering::Acquire) < nw {
        let r = A::map_cycle();
        if r < 0 { sc_err(r); break; }
        n += 1;
    }
    let t1 = rdtime();
    SC_T0[me].store(t0, Ordering::Relaxed);
    SC_T1[me].store(t1, Ordering::Relaxed);
    SC_MAPS.store(n, Ordering::Relaxed);
}

/// Gate, then CPU, work, CPU. Spawned threads wait on the gate. CPU reads sit outside the work.
fn sc_body<A: Threads + Scale>(me: usize) {
    if me != 0 {
        SC_READY.fetch_add(1, Ordering::Release);
        while SC_GO.load(Ordering::Acquire) == 0 { A::thread_yield(); }
        if SC_GO.load(Ordering::Acquire) != 1 { return; }
    }
    SC_CPU0[me].store(A::cpu_now().unwrap_or(u64::MAX), Ordering::Relaxed);
    if SC_MAPPER.load(Ordering::Relaxed) == me { sc_map_work::<A>(me) } else { sc_work::<A>(me) }
    SC_CPU1[me].store(A::cpu_now().unwrap_or(u64::MAX), Ordering::Relaxed);
}

extern "C" fn sc_thread<A: Threads + Scale>() -> ! {
    sc_body::<A>(SC_NEXT.fetch_add(1, Ordering::AcqRel));
    A::thread_exit()
}

#[derive(Clone, Copy, Default)]
struct ScRun {
    /// Sum over the workers of their windows, and their calls.
    cost: u64,
    calls: u64,
    /// First worker start to last worker end; latest start to earliest end.
    window: u64,
    overlap: u64,
    /// Distinct CPUs of the run's threads (0: unknown); a thread changed CPU.
    harts: u32,
    moved: bool,
    /// The mapper's cycles and window.
    maps: u64,
    map_ticks: u64,
}

impl ScRun {
    /// A worker's mean window.
    fn per_worker(&self) -> u64 {
        self.cost / (self.calls / (SC_ITERS * SC_CALLS)).max(1)
    }
    /// The overlap of the workers' windows, in percent of a mean window.
    fn overlap_pct(&self) -> u64 {
        self.overlap.saturating_mul(100) / self.per_worker().max(1)
    }
    /// Placed: `h` threads on `h` distinct harts, none moved.
    fn placed(&self, h: usize) -> bool {
        self.harts as usize == h && !self.moved
    }
    /// Valid: placed, and the workers' windows overlapped.
    fn valid(&self, h: usize) -> bool {
        self.placed(h) && (h == 1 || self.overlap_pct() >= SC_MIN_OVERLAP)
    }
}

fn sc_run<A: Threads + Scale>(kind: ScKind, h: usize) -> Result<ScRun, i64> {
    let mapper = kind == ScKind::FutexMap;
    let nw = if mapper { h - 1 } else { h };
    SC_KIND.store(kind as u32, Ordering::Relaxed);
    SC_WORKERS.store(nw as u32, Ordering::Relaxed);
    SC_MAPPER.store(if mapper { h - 1 } else { usize::MAX }, Ordering::Relaxed);
    SC_NEXT.store(1, Ordering::Relaxed);
    SC_READY.store(0, Ordering::Relaxed);
    SC_DONE.store(0, Ordering::Relaxed);
    SC_ERR.store(0, Ordering::Relaxed);
    SC_MAPS.store(0, Ordering::Relaxed);
    SC_GO.store(0, Ordering::Release);
    let mut spawned = 0;
    for i in 1..h {
        let r = A::thread_spawn(sc_thread::<A>, thr_stack_top(i), &THR_CTID[i]);
        if r <= 0 {
            sc_err(if r == 0 { -1 } else { r });
            break;
        }
        spawned += 1;
    }
    if spawned + 1 == h {
        while (SC_READY.load(Ordering::Acquire) as usize) < spawned { A::thread_yield(); }
        SC_GO.store(1, Ordering::Release);
        sc_body::<A>(0);
    } else {
        SC_GO.store(2, Ordering::Release);
    }
    for i in 1..=spawned { thr_join::<A>(i); }
    let err = SC_ERR.load(Ordering::Acquire);
    if err != 0 { return Err(err); }
    let mut r = ScRun { calls: nw as u64 * SC_ITERS * SC_CALLS, ..ScRun::default() };
    let (mut first, mut last, mut late, mut early) = (u64::MAX, 0u64, 0u64, u64::MAX);
    let mut cpus = [u64::MAX; SC_MAX];
    let mut unknown = false;
    for me in 0..h {
        let (t0, t1) = (SC_T0[me].load(Ordering::Relaxed), SC_T1[me].load(Ordering::Relaxed));
        let (c0, c1) = (SC_CPU0[me].load(Ordering::Relaxed), SC_CPU1[me].load(Ordering::Relaxed));
        unknown |= c0 == u64::MAX || c1 == u64::MAX;
        r.moved |= c0 != c1;
        cpus[me] = c0;
        if SC_MAPPER.load(Ordering::Relaxed) == me {
            r.maps = SC_MAPS.load(Ordering::Relaxed);
            r.map_ticks = t1.wrapping_sub(t0);
            continue;
        }
        r.cost += t1.wrapping_sub(t0);
        first = first.min(t0);
        last = last.max(t1);
        late = late.max(t0);
        early = early.min(t1);
    }
    r.window = last.wrapping_sub(first);
    r.overlap = early.saturating_sub(late);
    r.harts = if unknown { 0 } else { (0..h).filter(|&i| !cpus[..i].contains(&cpus[i])).count() as u32 };
    Ok(r)
}

/// `n` hundredths as `<n/100>.<nn>`.
fn put_x100(abi: &impl Abi, n: u64) {
    put_u(abi, n / 100);
    abi.write(if n % 100 < 10 { b".0" as &[u8] } else { b"." });
    put_u(abi, n % 100);
}

/// The cost of a call of `a` against one of `b`, in hundredths.
fn sc_ratio(a: &ScRun, b: &ScRun) -> u64 {
    if a.calls == 0 || b.cost == 0 { return 0; }
    ((a.cost as u128 * b.calls as u128 * 100) / (a.calls as u128 * b.cost as u128)) as u64
}

/// Aggregate of `a` (its whole window over its calls) against `b`'s, in hundredths.
fn sc_agg_ratio(a: &ScRun, b: &ScRun) -> u64 {
    if a.calls == 0 || b.window == 0 { return 0; }
    ((a.window as u128 * b.calls as u128 * 100) / (a.calls as u128 * b.window as u128)) as u64
}

/// The label of configuration `(kind, h)`: `scale <kind> h=<h>`.
fn sc_label(kind: ScKind, h: usize) -> ([u8; 32], usize) {
    let mut buf = [0u8; 32];
    let head: &[u8] = match kind {
        ScKind::Floor => b"scale floor h=",
        ScKind::Futex => b"scale futex h=",
        ScKind::FutexMap => b"scale futex+map h=",
    };
    buf[..head.len()].copy_from_slice(head);
    buf[head.len()] = b'0' + h as u8;
    (buf, head.len() + 1)
}

/// Median, min and max of the first `n` of `v` (sorted in place).
fn sc_spread(v: &mut [u64], n: usize) -> (u64, u64, u64) {
    let v = &mut v[..n];
    v.sort_unstable();
    (v[n / 2], v[0], v[n - 1])
}

fn sc_spread_line(abi: &impl Abi, label: &[u8], what: &[u8], v: &mut [u64], n: usize) {
    let (med, min, max) = sc_spread(v, n);
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(what);
    abi.write(b": median=");
    put_x100(abi, med);
    abi.write(b" min=");
    put_x100(abi, min);
    abi.write(b" max=");
    put_x100(abi, max);
    abi.write(b" over ");
    put_u(abi, n as u64);
    abi.write(b" valid reps\n");
}

/// One rep's line. Printed outside every measured window.
fn sc_rep_line(abi: &impl Abi, label: &[u8], rep: usize, h: usize, r: &ScRun, base: &ScRun, mapper: bool) {
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(b" rep=");
    put_u(abi, rep as u64);
    abi.write(b": harts=");
    put_u(abi, r.harts as u64);
    abi.write(if r.moved { b" moved" as &[u8] } else { b" stayed" });
    abi.write(b" overlap=");
    put_u(abi, r.overlap_pct());
    abi.write(b"% per-call=");
    put_u(abi, ns_per_op(r.cost, r.calls));
    abi.write(b" ns/call aggregate=");
    put_u(abi, ns_per_op(r.window, r.calls));
    abi.write(b" ns/call x1=");
    put_x100(abi, sc_ratio(r, base));
    if mapper {
        abi.write(b" maps=");
        put_u(abi, r.maps);
        abi.write(b" at ");
        put_u(abi, ns_per_op(r.map_ticks, r.maps.max(1)));
        abi.write(b" ns/cycle");
    }
    abi.write(if r.valid(h) { b" valid\n" as &[u8] } else { b" NOT VALID\n" });
}

pub(crate) fn scale_lanes<A: Abi + Threads + Scale>(abi: &A, floor_ns: u64) {
    match A::shared_page() {
        Ok(va) => SC_SHARED.store(va, Ordering::Relaxed),
        Err(e) => return fail_line(abi, b"scale shared page", e),
    }
    let mut err = 0i64;
    let t_map = batch(SC_MAP_ALONE, || {
        let r = A::map_cycle();
        if r < 0 && err == 0 { err = r; }
    });
    if err != 0 { return fail_line(abi, b"scale map alone", err); }
    report(abi, b"scale map alone", t_map, SC_MAP_ALONE, floor_ns);
    let map_alone_ns = ns_per_op(t_map, SC_MAP_ALONE);

    const K: usize = SC_CONFIGS.len();
    let mut runs = [[ScRun::default(); SC_REPS]; K];
    // The h=1 run each configuration's `x1` is against.
    let base_of = |kind: ScKind| sc_index((if kind == ScKind::Floor { ScKind::Floor } else { ScKind::Futex }, 1));
    for rep in 0..SC_REPS {
        for (k, &(kind, h)) in SC_CONFIGS.iter().enumerate() {
            let (l, n) = sc_label(kind, h);
            let r = match sc_run::<A>(kind, h) {
                Ok(r) => r,
                Err(e) => return fail_line(abi, &l[..n], e),
            };
            runs[k][rep] = r;
            sc_rep_line(abi, &l[..n], rep, h, &r, &runs[base_of(kind)][rep], kind == ScKind::FutexMap);
            if r.valid(h) {
                // SAFETY: every thread of the run has been joined.
                unsafe {
                    let src = &*core::ptr::addr_of!(SC_TAIL);
                    let dst = &mut *core::ptr::addr_of_mut!(SC_CFG_TAIL[k]);
                    for (me, t) in src.iter().enumerate().take(h) {
                        if SC_MAPPER.load(Ordering::Relaxed) != me { dst.absorb(t); }
                    }
                }
            }
        }
    }

    for (k, &(kind, h)) in SC_CONFIGS.iter().enumerate() {
        let (l, n) = sc_label(kind, h);
        let label = &l[..n];
        let base = base_of(kind);
        // Pure futex run with the same worker count (`vs h-1`), and the floor at this h (`over floor`).
        let pure = sc_index((ScKind::Futex, if kind == ScKind::FutexMap { h - 1 } else { h }));
        let floor = SC_CONFIGS.iter().position(|&c| c == (ScKind::Floor, h));
        let (mut x1, mut vs, mut over, mut cyc, mut cost) =
            ([0u64; SC_REPS], [0u64; SC_REPS], [0u64; SC_REPS], [0u64; SC_REPS], [0u64; SC_REPS]);
        let (mut agg, mut ma) = ([0u64; SC_REPS], 0);
        for rep in 0..SC_REPS {
            if runs[k][rep].placed(h) && runs[base][rep].placed(1) {
                agg[ma] = sc_agg_ratio(&runs[k][rep], &runs[base][rep]);
                ma += 1;
            }
        }
        if ma > 0 && h > 1 { sc_spread_line(abi, label, b" agg x1", &mut agg, ma); }
        let (mut m, mut mo) = (0, 0);
        for rep in 0..SC_REPS {
            let r = &runs[k][rep];
            if !r.valid(h) || !runs[base][rep].valid(1) { continue; }
            x1[m] = sc_ratio(r, &runs[base][rep]);
            cost[m] = ns_per_op(r.cost, r.calls);
            if kind == ScKind::FutexMap {
                vs[m] = sc_ratio(r, &runs[pure][rep]);
                cyc[m] = ns_per_op(r.map_ticks, r.maps.max(1)) * 100 / map_alone_ns.max(1);
                // Only where the pure run is valid too.
                if !runs[pure][rep].valid(SC_CONFIGS[pure].1) { continue; }
            }
            if let (ScKind::Futex, Some(f)) = (kind, floor) {
                let (fr, fb) = (&runs[f][rep], &runs[sc_index((ScKind::Floor, 1))][rep]);
                if fr.valid(h) && fb.valid(1) {
                    over[mo] = x1[m] * 100 / sc_ratio(fr, fb).max(1);
                    mo += 1;
                }
            }
            m += 1;
        }
        if m == 0 {
            abi.write(b"[VSBENCH] ");
            abi.write(SIDE);
            abi.write(b" ");
            abi.write(label);
            abi.write(b": REFUSED (no valid rep: see the rep lines)\n");
            continue;
        }
        // The lane's number: the median valid rep's cost of a call.
        let med = sc_spread(&mut cost, m).0;
        let pick = (0..SC_REPS)
            .find(|&rep| runs[k][rep].valid(h) && ns_per_op(runs[k][rep].cost, runs[k][rep].calls) == med)
            .unwrap_or(0);
        report(abi, label, runs[k][pick].cost, runs[k][pick].calls, floor_ns);
        sc_spread_line(abi, label, b" x1", &mut x1, m);
        if mo > 0 && h > 1 { sc_spread_line(abi, label, b" over floor", &mut over, mo); }
        if kind == ScKind::FutexMap {
            sc_spread_line(abi, label, b" vs h-1", &mut vs, m);
            sc_spread_line(abi, label, b" mapper vs alone", &mut cyc, m);
        }
        // SAFETY: no thread of this lane is left.
        report_tail(abi, label, unsafe { &*core::ptr::addr_of!(SC_CFG_TAIL[k]) });
    }
}
