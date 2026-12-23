// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scheduler lanes with a Linux twin, the same code on both sides.
//! `sched-wake`: how late a sleeping thread runs after a wake while fair threads keep every CPU busy (schbench's p99 wake latency, one messenger and one worker).
//! `hackbench`: groups of senders and receivers over pipes, threads in one address space (`hackbench -T -p`).
//! `cyclic-load`: real-time threads on a 1 ms period against fair spinners (cyclictest with a background load).
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering::{Acquire, Relaxed, Release}};

use crate::bench_core::{rdtime, ticks_to_ns, Abi, Scale, Sched, Shell, Threads};
use crate::sched_stats::{
    cpus_from_mask, hackbench_messages, hogs_for, late_ns, load_ok, next_deadline, pipe_index, quantile,
    HOGS_PER_CPU, MAX_CPUS,
};
use crate::{fail_line, put_u, SIDE};

const STACK: usize = 8 * 1024;
const HOG_SLOTS: usize = MAX_CPUS * HOGS_PER_CPU;
/// Real-time threads of `cyclic-load` after the hogs' slots.
const RT_MAX: usize = 4;
const SLOTS: usize = HOG_SLOTS + RT_MAX;

#[repr(C, align(16))]
struct Stack([u8; STACK]);
static mut STACKS: [Stack; SLOTS] = [const { Stack([0; STACK]) }; SLOTS];
static CTID: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];

fn stack_top(slot: usize) -> usize {
    // SAFETY: only the address of slot `slot` is taken, never a reference; `slot < SLOTS` at every call.
    unsafe { (core::ptr::addr_of_mut!(STACKS[slot]) as usize) + STACK }
}

fn spawn<A: Threads>(slot: usize, body: extern "C" fn() -> !) -> bool {
    A::thread_spawn(body, stack_top(slot), &CTID[slot]) > 0
}

fn join<A: Threads>(slot: usize) {
    loop {
        let v = CTID[slot].load(Acquire);
        if v == 0 {
            return;
        }
        A::join_wait(&CTID[slot], v);
    }
}

fn head(abi: &impl Abi, label: &[u8]) {
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
}

fn kv(abi: &impl Abi, key: &[u8], v: u64) {
    abi.write(b" ");
    abi.write(key);
    abi.write(b"=");
    put_u(abi, v);
}

/// `[VSBENCH] <side> <label> = <ns> ns/op (<x.xx>x floor)`: the line `vsbench_compare.sh` pairs by label.
fn ns_line(abi: &impl Abi, label: &[u8], ns: u64, floor_ns: u64) {
    head(abi, label);
    abi.write(b" = ");
    put_u(abi, ns);
    abi.write(b" ns/op (");
    let r = if floor_ns == 0 { 0 } else { ns * 100 / floor_ns };
    put_u(abi, r / 100);
    abi.write(b".");
    if r % 100 < 10 {
        abi.write(b"0");
    }
    put_u(abi, r % 100);
    abi.write(b"x floor)\n");
}

/// `[VSBENCH] <side> tail <label> p50=.. p99=.. max=.. ns (n=..)`, the form of `report_tail`, from sorted samples in ns.
fn tail_line(abi: &impl Abi, label: &[u8], sorted_ns: &[u64]) {
    head(abi, b"tail ");
    abi.write(label);
    kv(abi, b"p50", quantile(sorted_ns, 500));
    kv(abi, b"p99", quantile(sorted_ns, 990));
    kv(abi, b"max", sorted_ns.last().copied().unwrap_or(0));
    abi.write(b" ns (n=");
    put_u(abi, sorted_ns.len() as u64);
    abi.write(b")\n");
}

static HOG_STOP: AtomicU32 = AtomicU32::new(0);
static HOG_ID: AtomicU32 = AtomicU32::new(0);
/// Loops each spinner completed. A spinner that never ran never moved its counter.
static SPINS: [AtomicU64; HOG_SLOTS] = [const { AtomicU64::new(0) }; HOG_SLOTS];

extern "C" fn hog<A: Threads>() -> ! {
    let id = HOG_ID.fetch_add(1, Relaxed) as usize;
    while HOG_STOP.load(Relaxed) == 0 {
        SPINS[id].fetch_add(1, Relaxed);
    }
    A::thread_exit()
}

/// Start up to `want` fair spinners in slots `0..`; returns how many started.
fn start_hogs<A: Threads>(want: usize) -> usize {
    HOG_STOP.store(0, Relaxed);
    HOG_ID.store(0, Relaxed);
    for s in SPINS.iter() {
        s.store(0, Relaxed);
    }
    let mut n = 0;
    while n < want.min(HOG_SLOTS) && spawn::<A>(n, hog::<A>) {
        n += 1;
    }
    n
}

/// Stop and join `n` spinners; returns how many of them ran.
fn stop_hogs<A: Threads>(n: usize) -> usize {
    HOG_STOP.store(1, Release);
    for i in 0..n {
        join::<A>(i);
    }
    SPINS[..n].iter().filter(|s| s.load(Relaxed) > 0).count()
}

/// Spinners to start for `cpus`. The canary starts none, so the lanes must refuse for want of load.
fn want_hogs(cpus: usize) -> usize {
    if cfg!(feature = "sched-no-load-canary") { 0 } else { hogs_for(cpus) }
}

const PROBE_NS: u64 = 30_000_000;
static PROBE_SEEN: AtomicU64 = AtomicU64::new(0);
static PROBE_END: AtomicU64 = AtomicU64::new(0);

extern "C" fn probe<A: Threads + Scale + Sched>() -> ! {
    while A::now_ns() < PROBE_END.load(Relaxed) {
        if let Some(c) = A::cpu_now() {
            if c < 64 {
                PROBE_SEEN.fetch_or(1 << c, Relaxed);
            }
        }
    }
    A::thread_exit()
}

/// CPUs the system runs threads on, learnt the way the load needs them: [`MAX_CPUS`] spinners read the CPU they are on for [`PROBE_NS`] and the distinct ids are counted. No count is read from a file or a call that only one side has.
fn probe_cpus<A: Threads + Scale + Sched>() -> usize {
    PROBE_SEEN.store(0, Relaxed);
    PROBE_END.store(A::now_ns() + PROBE_NS, Relaxed);
    let mut n = 0;
    while n < MAX_CPUS && spawn::<A>(n, probe::<A>) {
        n += 1;
    }
    for i in 0..n {
        join::<A>(i);
    }
    cpus_from_mask(PROBE_SEEN.load(Relaxed))
}

const WAKE_WARM: usize = 20;
const WAKE_N: usize = 500;
/// Between two wakes the worker must be asleep and the messenger too: 1 ms, as schbench's sleep between requests.
const WAKE_GAP_NS: u64 = 1_000_000;
static WK_SEQ: AtomicU32 = AtomicU32::new(0);
static WK_ACK: AtomicU32 = AtomicU32::new(0);
static WK_T0: AtomicU64 = AtomicU64::new(0);
static WK_LAT: [AtomicU64; WAKE_WARM + WAKE_N] = [const { AtomicU64::new(0) }; WAKE_WARM + WAKE_N];

extern "C" fn wake_worker<A: Threads>() -> ! {
    let mut seen = 0u32;
    loop {
        let v = WK_SEQ.load(Acquire);
        if v == seen {
            A::futex_wait(&WK_SEQ, seen);
            continue;
        }
        if v == u32::MAX {
            A::thread_exit();
        }
        let t1 = rdtime();
        WK_LAT[v as usize - 1].store(t1.wrapping_sub(WK_T0.load(Relaxed)), Relaxed);
        seen = v;
        WK_ACK.store(v, Release);
        A::futex_wake(&WK_ACK, 1);
    }
}

/// `sched-wake`: the messenger stamps the clock, wakes the worker's futex and waits for its acknowledgement; the worker records how long after the stamp it ran. Fair spinners (two per CPU) keep every CPU busy, so the worker waits for a CPU as a server's thread does. Reported: the p99 (the lane the pair compares) and the tail line.
/// Refused when the spinners did not run (no load), or the worker could not start.
pub(crate) fn wake_lane<A: Abi + Threads + Scale + Sched>(abi: &A, floor_ns: u64) {
    let cpus = probe_cpus::<A>();
    let hogs = start_hogs::<A>(want_hogs(cpus));
    WK_SEQ.store(0, Relaxed);
    WK_ACK.store(0, Relaxed);
    if !spawn::<A>(HOG_SLOTS, wake_worker::<A>) {
        stop_hogs::<A>(hogs);
        fail_line(abi, b"sched-wake worker spawn", -1);
        return;
    }
    for i in 0..WAKE_WARM + WAKE_N {
        let seq = i as u32 + 1;
        WK_T0.store(rdtime(), Relaxed);
        WK_SEQ.store(seq, Release);
        A::futex_wake(&WK_SEQ, 1);
        loop {
            let a = WK_ACK.load(Acquire);
            if a == seq {
                break;
            }
            A::futex_wait(&WK_ACK, a);
        }
        A::sleep_until_ns(A::now_ns() + WAKE_GAP_NS);
    }
    WK_SEQ.store(u32::MAX, Release);
    A::futex_wake(&WK_SEQ, 1);
    join::<A>(HOG_SLOTS);
    let ran = stop_hogs::<A>(hogs);
    head(abi, b"sched-wake:");
    kv(abi, b"cpus", cpus as u64);
    kv(abi, b"hogs", hogs as u64);
    kv(abi, b"hogs-ran", ran as u64);
    kv(abi, b"samples", WAKE_N as u64);
    abi.write(b"\n");
    if !load_ok(ran, cpus) {
        fail_line(abi, b"sched-wake had no load (the spinners did not run)", ran as i64);
        return;
    }
    let mut v = [0u64; WAKE_N];
    for (i, s) in v.iter_mut().enumerate() {
        *s = ticks_to_ns(WK_LAT[WAKE_WARM + i].load(Relaxed));
    }
    v.sort_unstable();
    tail_line(abi, b"sched-wake", &v);
    ns_line(abi, b"sched-wake p99", quantile(&v, 990), floor_ns);
}

const HB_GROUPS: usize = 2;
/// Senders, and receivers, per group. One pipe per (sender, receiver) pair, so a pipe has one writer and one reader: AzOS holds at most 8 pipes per process (`MAX_PIPES`), the 2 x 2 x 2 here.
const HB_N: usize = 2;
const HB_LOOPS: usize = 500;
const HB_MSG: usize = 64;
const HB_THREADS: usize = HB_GROUPS * 2 * HB_N;
const HB_PIPES: usize = HB_GROUPS * HB_N * HB_N;
const _: () = assert!(HB_THREADS <= SLOTS);

static HB_R: [AtomicU64; HB_PIPES] = [const { AtomicU64::new(0) }; HB_PIPES];
static HB_W: [AtomicU64; HB_PIPES] = [const { AtomicU64::new(0) }; HB_PIPES];
/// 0 closed, 1 open, 2 abandoned before the start.
static HB_GO: AtomicU32 = AtomicU32::new(0);
static HB_ID: AtomicU32 = AtomicU32::new(0);
static HB_RECV: AtomicU64 = AtomicU64::new(0);
static HB_ERR: AtomicI64 = AtomicI64::new(0);

/// The first failing thread records its code and closes every end, so the threads blocked on a pipe see an end of file or an error instead of waiting for ever.
fn hb_abort<A: Sched>(rc: i64) {
    if HB_ERR.compare_exchange(0, if rc == 0 { -1 } else { rc }, Relaxed, Relaxed).is_ok() {
        for i in 0..HB_PIPES {
            <A as Sched>::fd_close(HB_R[i].load(Relaxed));
            <A as Sched>::fd_close(HB_W[i].load(Relaxed));
        }
    }
}

fn hb_write<A: Sched>(fd: u64, buf: &[u8]) -> bool {
    let mut off = 0;
    while off < buf.len() {
        let n = <A as Sched>::fd_write(fd, &buf[off..]);
        if n <= 0 {
            hb_abort::<A>(n as i64);
            return false;
        }
        off += n as usize;
    }
    true
}

fn hb_read<A: Sched>(fd: u64, buf: &mut [u8]) -> bool {
    let mut off = 0;
    while off < buf.len() {
        let n = <A as Sched>::fd_read(fd, &mut buf[off..]);
        if n <= 0 {
            hb_abort::<A>(n as i64);
            return false;
        }
        off += n as usize;
    }
    true
}

fn hb_work<A: Sched>(id: usize) {
    let (g, k) = (id / (2 * HB_N), id % (2 * HB_N));
    let mut buf = [0u8; HB_MSG];
    if k < HB_N {
        for _ in 0..HB_LOOPS {
            for r in 0..HB_N {
                if !hb_write::<A>(HB_W[pipe_index(HB_N, g, k, r)].load(Relaxed), &buf) {
                    return;
                }
            }
        }
    } else {
        let r = k - HB_N;
        for s in 0..HB_N {
            for _ in 0..HB_LOOPS {
                if !hb_read::<A>(HB_R[pipe_index(HB_N, g, s, r)].load(Relaxed), &mut buf) {
                    return;
                }
                // The canary: a received message is not counted, so the lane must refuse the run as one that lost messages.
                #[cfg(not(feature = "hackbench-lost-canary"))]
                HB_RECV.fetch_add(1, Relaxed);
            }
        }
    }
}

extern "C" fn hb_thread<A: Threads + Sched>() -> ! {
    let id = HB_ID.fetch_add(1, Relaxed) as usize;
    while HB_GO.load(Acquire) == 0 {
        A::futex_wait(&HB_GO, 0);
    }
    if HB_GO.load(Acquire) == 1 {
        hb_work::<A>(id);
    }
    A::thread_exit()
}

/// `hackbench`: [`HB_GROUPS`] groups of [`HB_N`] senders and [`HB_N`] receivers, threads of one process, a pipe per pair, [`HB_MSG`]-byte messages, [`HB_LOOPS`] from every sender to every receiver. The threads are parked on a gate, so the window is the message traffic and the join, not thread creation. Reported per message. Refused when a thread failed or a message was lost.
pub(crate) fn hackbench_lane<A: Abi + Threads + Sched + Shell>(abi: &A, floor_ns: u64) {
    let mut opened = 0;
    let mut rc = 0i64;
    while opened < HB_PIPES {
        match abi.pipe_open() {
            Ok((r, w)) => {
                HB_R[opened].store(r, Relaxed);
                HB_W[opened].store(w, Relaxed);
                opened += 1;
            }
            Err(e) => {
                rc = e;
                break;
            }
        }
    }
    let close_all = |n: usize| {
        for i in 0..n {
            <A as Sched>::fd_close(HB_R[i].load(Relaxed));
            <A as Sched>::fd_close(HB_W[i].load(Relaxed));
        }
    };
    if opened < HB_PIPES {
        close_all(opened);
        fail_line(abi, b"hackbench pipe open", rc);
        return;
    }
    let mut probe_buf = [0u8; HB_MSG];
    if abi.pipe_rw(HB_R[0].load(Relaxed), HB_W[0].load(Relaxed), &mut probe_buf).is_err() {
        close_all(HB_PIPES);
        fail_line(abi, b"hackbench pipe self-test", -1);
        return;
    }
    HB_GO.store(0, Relaxed);
    HB_ID.store(0, Relaxed);
    HB_RECV.store(0, Relaxed);
    HB_ERR.store(0, Relaxed);
    let mut started = 0;
    while started < HB_THREADS && spawn::<A>(started, hb_thread::<A>) {
        started += 1;
    }
    let all = started == HB_THREADS;
    let t0 = rdtime();
    HB_GO.store(if all { 1 } else { 2 }, Release);
    A::futex_wake(&HB_GO, HB_THREADS as u32);
    for i in 0..started {
        join::<A>(i);
    }
    let ticks = rdtime().wrapping_sub(t0);
    close_all(HB_PIPES);
    let msgs = hackbench_messages(HB_GROUPS, HB_N, HB_LOOPS);
    head(abi, b"hackbench -T -p:");
    kv(abi, b"groups", HB_GROUPS as u64);
    kv(abi, b"per-side", HB_N as u64);
    kv(abi, b"threads", HB_THREADS as u64);
    kv(abi, b"msgs", msgs);
    kv(abi, b"total-ns", ticks_to_ns(ticks));
    abi.write(b"\n");
    let err = HB_ERR.load(Relaxed);
    if !all {
        fail_line(abi, b"hackbench thread spawn", started as i64);
    } else if err != 0 {
        fail_line(abi, b"hackbench thread failed", err);
    } else if HB_RECV.load(Relaxed) != msgs {
        fail_line(abi, b"hackbench lost messages", HB_RECV.load(Relaxed) as i64);
    } else {
        ns_line(abi, b"hackbench -T -p", crate::bench_core::ns_per_op(ticks, msgs), floor_ns);
    }
}

const CY_WARM: usize = 20;
const CY_N: usize = 250;
const CY_PERIOD_NS: u64 = 1_000_000;
/// Real-time level of the periodic threads, above every fair one.
const CY_PRIO: u32 = 10;
/// From arming to the first deadline: every thread declares its class before it.
const CY_LEAD_NS: u64 = 100_000_000;
static CY_ID: AtomicU32 = AtomicU32::new(0);
static CY_START: AtomicU64 = AtomicU64::new(0);
static CY_ERR: AtomicI64 = AtomicI64::new(0);
static CY_OVER: AtomicU64 = AtomicU64::new(0);
static CY_LATE: [AtomicU64; RT_MAX * CY_N] = [const { AtomicU64::new(0) }; RT_MAX * CY_N];

extern "C" fn cy_thread<A: Threads + Sched>() -> ! {
    let id = CY_ID.fetch_add(1, Relaxed) as usize;
    if let Err(e) = A::declare_rt(CY_PRIO) {
        let _ = CY_ERR.compare_exchange(0, if e == 0 { -1 } else { e }, Relaxed, Relaxed);
        A::thread_exit();
    }
    let mut next = CY_START.load(Relaxed);
    for i in 0..CY_WARM + CY_N {
        A::sleep_until_ns(next);
        let now = A::now_ns();
        if i >= CY_WARM {
            CY_LATE[id * CY_N + i - CY_WARM].store(late_ns(now, next), Relaxed);
        }
        let (n, over) = next_deadline(next, now, CY_PERIOD_NS);
        if over && i >= CY_WARM {
            CY_OVER.fetch_add(1, Relaxed);
        }
        next = n;
    }
    A::thread_exit()
}

/// `cyclic-load`: one real-time thread per CPU (at most [`RT_MAX`]) sleeps to absolute deadlines a millisecond apart while two fair spinners per CPU run, and records how late each wake is. Reported: the p99 and the max of the lateness over every thread. Refused when the spinners did not run or the real-time class was not granted (AzOS needs the row's `time` endpoint with `WRITE`; Linux `CAP_SYS_NICE`).
pub(crate) fn cyclic_lane<A: Abi + Threads + Scale + Sched>(abi: &A, floor_ns: u64) {
    #[cfg(feature = "linux")]
    crate::abi_linux::twin_config(abi);
    let cpus = probe_cpus::<A>();
    let rt = cpus.min(RT_MAX);
    let hogs = start_hogs::<A>(want_hogs(cpus));
    CY_ID.store(0, Relaxed);
    CY_ERR.store(0, Relaxed);
    CY_OVER.store(0, Relaxed);
    CY_START.store(A::now_ns() + CY_LEAD_NS, Relaxed);
    let mut started = 0;
    while started < rt && spawn::<A>(HOG_SLOTS + started, cy_thread::<A>) {
        started += 1;
    }
    for k in 0..started {
        join::<A>(HOG_SLOTS + k);
    }
    let ran = stop_hogs::<A>(hogs);
    head(abi, b"cyclic-load:");
    kv(abi, b"cpus", cpus as u64);
    kv(abi, b"rt", started as u64);
    kv(abi, b"hogs", hogs as u64);
    kv(abi, b"hogs-ran", ran as u64);
    kv(abi, b"overruns", CY_OVER.load(Relaxed));
    abi.write(b"\n");
    let err = CY_ERR.load(Relaxed);
    if started == 0 {
        fail_line(abi, b"cyclic-load thread spawn", -1);
        return;
    }
    if err != 0 {
        fail_line(abi, b"cyclic-load real time not granted", err);
        return;
    }
    if !load_ok(ran, cpus) {
        fail_line(abi, b"cyclic-load had no load (the spinners did not run)", ran as i64);
        return;
    }
    let mut v = [0u64; RT_MAX * CY_N];
    let mut m = 0;
    for k in 0..started {
        for i in 0..CY_N {
            v[m] = CY_LATE[k * CY_N + i].load(Relaxed);
            m += 1;
        }
    }
    let v = &mut v[..m];
    v.sort_unstable();
    tail_line(abi, b"cyclic-load", v);
    ns_line(abi, b"cyclic-load p99", quantile(v, 990), floor_ns);
    ns_line(abi, b"cyclic-load max", v[m - 1], floor_ns);
}

/// The section `sched`: the Linux side first states the configuration its numbers were taken under.
pub(crate) fn sched_lanes<A: Abi + Threads + Scale + Sched + Shell>(abi: &A, floor_ns: u64) {
    #[cfg(feature = "linux")]
    crate::abi_linux::twin_config(abi);
    wake_lane::<A>(abi, floor_ns);
    hackbench_lane::<A>(abi, floor_ns);
}
