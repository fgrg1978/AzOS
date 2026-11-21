// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! In-kernel microbenchmarks (Kconfig `KTEST_BENCH`, cargo feature
//! `ktest-bench`): kernel tasks pinned to chosen CPUs time one primitive with
//! the board's counter and print `min / median / p99 / max` of the samples,
//! the cost of a call that ring 3 cannot isolate (no affinity syscall) and
//! that no single-CPU lane sees: a lock or an endpoint that more than one CPU
//! touches.
//!
//! A sample is one batch of `batch` operations (the counter is coarser than a
//! lock acquire: 16 ns at 62.5 MHz, 41 ns at 24 MHz), reported per operation,
//! or one call or wake where the operation is longer than a counter tick.
//!
//! * `kbench_spin_lock`: `SpinLock` acquire and release, alone on one CPU,
//!   then on 2 and on every CPU (up to 4) hammering the same lock. Lockdep
//!   (Kconfig LOCKDEP) is on in ktest kernels and adds its hash to every
//!   acquisition: read the lines against each other, not as the bare lock.
//! * `kbench_decision_record`: one decision record on the lock-free ring,
//!   alone and from several CPUs at once (the claim's `fetch_add` bouncing).
//! * `kbench_ipc_cross_core`: one call and reply, client and server on one
//!   CPU, then on two.
//! * `kbench_ipc_n_endpoints`: N clients on N CPUs, each against its own
//!   server and endpoint.
//! * `kbench_ipc_one_endpoint`: the same N clients against ONE server.
//! * `kbench_port_contention`: producers on different CPUs queue events on
//!   one port, then each on its own port. Equal lines say the cost is not the
//!   port's: every port is behind the single `PORTS` lock.
//! * `kbench_wake_local_remote`: wake of a parked task to its first
//!   instruction, on the waker's CPU and on another, idle CPU.
//!
//! A scenario with several tasks prints its overlap, the share of the run the
//! tasks' windows had in common; under 50 % the line says `NOT CONTENDED`.
//! Each test passes when its measurements exist and its tasks ran on the CPUs
//! asked for; it asserts no time. Canary `canary=kbench-same-cpu`: the second
//! task of a cross-CPU scenario is placed on the first one's CPU, the
//! placement check fails and the test is `not ok`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY_ACCEPT};
use azos_caps::cap::CapPerms;
use azos_syscall::fastpath;
use azos_time::{freq, now};

use super::ipc_fastpath::call;

const PRIO: u32 = 12;
/// Tasks of the widest scenario.
const MAX_T: usize = 4;
/// Samples a task keeps.
const SAMPLES: usize = 512;
/// Calls a client makes before its samples count.
const WARMUP: usize = 16;
const ZERO: AtomicU64 = AtomicU64::new(0);

static TICKS: [AtomicU64; MAX_T * SAMPLES] = [ZERO; MAX_T * SAMPLES];
static T_START: [AtomicU64; MAX_T] = [ZERO; MAX_T];
static T_END: [AtomicU64; MAX_T] = [ZERO; MAX_T];
static T_CPU: [AtomicUsize; MAX_T] = [const { AtomicUsize::new(usize::MAX) }; MAX_T];
static T_BAD: [AtomicU32; MAX_T] = [const { AtomicU32::new(0) }; MAX_T];
static DONE: AtomicUsize = AtomicUsize::new(0);
static GO: AtomicBool = AtomicBool::new(false);
static READY: AtomicUsize = AtomicUsize::new(0);

fn reset(tasks: usize) {
    for t in 0..tasks {
        T_START[t].store(0, Ordering::Relaxed);
        T_END[t].store(0, Ordering::Relaxed);
        T_CPU[t].store(usize::MAX, Ordering::Relaxed);
        T_BAD[t].store(0, Ordering::Relaxed);
    }
    DONE.store(0, Ordering::Relaxed);
    READY.store(0, Ordering::Relaxed);
    GO.store(false, Ordering::Release);
}

fn cpu_pair() -> Option<(usize, usize)> {
    let n = azos_percpu::nr_cpu_ids();
    if n < 2 {
        return None;
    }
    Some((0, 1))
}

/// CPUs the multi-task scenarios use: up to [`MAX_T`].
fn cpus() -> usize {
    azos_percpu::nr_cpu_ids().min(MAX_T)
}

/// Tenths of a nanosecond for `ticks` over `ops` operations.
fn x10(ticks: u64, ops: u64) -> u64 {
    (ticks as u128 * 10_000_000_000u128 / (freq().max(1) as u128 * ops.max(1) as u128)) as u64
}

struct Dec(u64);
impl core::fmt::Display for Dec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

static SCRATCH: azos_sync::kmutex::Mutex<[u64; MAX_T * SAMPLES]> = azos_sync::kmutex::Mutex::new([0; MAX_T * SAMPLES]);

/// `min / median / p99 / max` of the samples of `from`, each sample `batch`
/// operations, and how many there were; `None` when nothing was recorded.
fn stats(from: &[AtomicU64], tasks: usize, batch: u64) -> Option<[u64; 5]> {
    let mut v = SCRATCH.lock();
    let mut n = 0;
    for t in 0..tasks {
        for s in 0..SAMPLES {
            let x = from[t * SAMPLES + s].load(Ordering::Relaxed);
            if x != 0 {
                v[n] = x;
                n += 1;
            }
        }
    }
    if n == 0 {
        return None;
    }
    let v = &mut v[..n];
    v.sort_unstable();
    Some([x10(v[0], batch), x10(v[n / 2], batch), x10(v[(n * 99 / 100).min(n - 1)], batch), x10(v[n - 1], batch), n as u64])
}

/// Percent of the mean window that every task's window shared: how much of the
/// run the tasks really ran at once (a line under 50 is not contended).
fn overlap(tasks: usize) -> u64 {
    let (mut hi_start, mut lo_end, mut sum) = (0u64, u64::MAX, 0u64);
    for t in 0..tasks {
        let (a, b) = (T_START[t].load(Ordering::Relaxed), T_END[t].load(Ordering::Relaxed));
        hi_start = hi_start.max(a);
        lo_end = lo_end.min(b);
        sum += b.saturating_sub(a);
    }
    let mean = sum / tasks.max(1) as u64;
    if mean == 0 { 0 } else { lo_end.saturating_sub(hi_start) * 100 / mean }
}

fn line(what: core::fmt::Arguments, tasks: usize, batch: u64) -> Result<(), &'static str> {
    line_of(&TICKS, what, tasks, batch)
}

fn line_of(from: &[AtomicU64], what: core::fmt::Arguments, tasks: usize, batch: u64) -> Result<(), &'static str> {
    let Some(s) = stats(from, tasks, batch) else { return Err("a scenario recorded no sample") };
    // Operations per millisecond over the window the tasks overlapped.
    let (mut lo, mut hi) = (u64::MAX, 0);
    for t in 0..tasks {
        lo = lo.min(T_START[t].load(Ordering::Relaxed));
        hi = hi.max(T_END[t].load(Ordering::Relaxed));
    }
    let per_ms = if hi > lo { (s[4] as u128 * batch as u128 * freq() as u128 / 1000 / (hi - lo) as u128) as u64 } else { 0 };
    let ov = if tasks > 1 { overlap(tasks) } else { 100 };
    azos_records::kprintln!(
        "# kbench {}: min {} median {} p99 {} max {} ns/op (tasks {}, batch {}, {} samples, {} ops/ms aggregate, overlap {}%{})",
        what, Dec(s[0]), Dec(s[1]), Dec(s[2]), Dec(s[3]), tasks, batch, s[4], per_ms, ov,
        if ov < 50 { ", NOT CONTENDED" } else { "" }
    );
    Ok(())
}

/// One task's median and p99, for the scenarios whose tasks differ.
fn task_line(what: &str, t: usize, cpu: usize, extra: u32) {
    let mut v = [0u64; 3];
    let mut n = 0;
    {
        let mut all = SCRATCH.lock();
        for s in 0..SAMPLES {
            let x = TICKS[t * SAMPLES + s].load(Ordering::Relaxed);
            if x != 0 {
                all[n] = x;
                n += 1;
            }
        }
        if n > 0 {
            let w = &mut all[..n];
            w.sort_unstable();
            v = [w[0], w[n / 2], w[(n * 99 / 100).min(n - 1)]];
        }
    }
    azos_records::kprintln!(
        "# kbench   {} {} (cpu {}): min {} median {} p99 {} ns/op, fast-path call hits {} of {}",
        what, t, cpu, Dec(x10(v[0], 1)), Dec(x10(v[1], 1)), Dec(x10(v[2], 1)), extra, WARMUP + SAMPLES
    );
}

fn spawn(name: &str, f: fn(usize), arg: usize, cpu: usize) {
    azos_sched::task_create_affinity(name, f, arg, PRIO, cpu as i8);
}

fn finish() {
    DONE.fetch_add(1, Ordering::AcqRel);
}

// ── Locks and records ──────────────────────────────────────────────

static LOCK: azos_sync::SpinLock<u64> = azos_sync::SpinLock::new(0);

#[derive(Clone, Copy)]
enum Op {
    Spin,
    SpinIrq,
    Record,
}

const BATCH_OP: u64 = 128;

#[inline(never)]
fn do_op(op: Op, i: u64) {
    match op {
        Op::Spin => {
            let mut g = LOCK.lock();
            *g = g.wrapping_add(i);
        }
        Op::SpinIrq => {
            let mut g = LOCK.lock_irqsave();
            *g = g.wrapping_add(i);
        }
        Op::Record => azos_decision::record(
            azos_decision::Rule::DeadlineAdmission,
            azos_decision::Verdict::Admit,
            i as u32,
            [i, 0, 0],
        ),
    }
}

fn op_worker(me: usize, op: Op) {
    T_CPU[me].store(azos_sched::smp::current_cpu_id(), Ordering::Relaxed);
    READY.fetch_add(1, Ordering::AcqRel);
    while !GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    T_START[me].store(now(), Ordering::Relaxed);
    for s in 0..SAMPLES {
        let t0 = now();
        for i in 0..BATCH_OP {
            do_op(op, i);
        }
        TICKS[me * SAMPLES + s].store(now().saturating_sub(t0).max(1), Ordering::Relaxed);
    }
    T_END[me].store(now(), Ordering::Relaxed);
    finish();
}

fn spin_worker(me: usize) {
    op_worker(me, Op::Spin);
}
fn spin_irq_worker(me: usize) {
    op_worker(me, Op::SpinIrq);
}
fn record_worker(me: usize) {
    op_worker(me, Op::Record);
}

/// `tasks` copies of `f`, one per CPU from 0, released together.
fn run_workers(what: &str, f: fn(usize), tasks: usize) -> Result<(), &'static str> {
    reset(tasks);
    for t in 0..tasks {
        spawn("kb-op", f, t, t);
    }
    crate::ktest::wait("the workers never came up", || READY.load(Ordering::Acquire) == tasks)?;
    GO.store(true, Ordering::Release);
    crate::ktest::wait("the workers never finished", || DONE.load(Ordering::Acquire) == tasks)?;
    for t in 0..tasks {
        if T_CPU[t].load(Ordering::Relaxed) != t {
            return Err("a worker ran on a CPU other than the one it was pinned to");
        }
    }
    line(format_args!("{}", what), tasks, BATCH_OP)
}

azos_ktest::ktest_late! {
    fn kbench_spin_lock() {
        run_workers("spin lock+unlock, 1 CPU", spin_worker, 1)?;
        run_workers("spin lock_irqsave, 1 CPU", spin_irq_worker, 1)?;
        let n = cpus();
        if n < 2 {
            return azos_ktest::skip!("needs two harts for the contended lines");
        }
        run_workers("spin lock+unlock, 2 CPUs on one lock", spin_worker, 2)?;
        if n > 2 {
            run_workers("spin lock+unlock, N CPUs on one lock", spin_worker, n)?;
        }
        run_workers("spin lock_irqsave, N CPUs on one lock", spin_irq_worker, n)
    }
}

azos_ktest::ktest_late! {
    fn kbench_decision_record() {
        if !azos_decision::ON {
            return azos_ktest::skip!("Kconfig DECISION_RECORDS_DEV is off in this ktest kernel");
        }
        run_workers("decision record, 1 CPU", record_worker, 1)?;
        let n = cpus();
        if n < 2 {
            return azos_ktest::skip!("needs two harts for the contended line");
        }
        run_workers("decision record, N CPUs on one ring", record_worker, n)
    }
}

// ── IPC across CPUs ────────────────────────────────────────────────

/// Endpoint name of scenario `sc`, endpoint `e`: `kb.s<sc>.e<e>`.
fn ep_name(sc: u8, e: usize) -> [u8; 8] {
    [b'k', b'b', b'.', b's', b'0' + sc, b'.', b'e', b'0' + e as u8]
}

static SC: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
/// Per client: the endpoint it calls.
static T_EP: [AtomicUsize; MAX_T] = [const { AtomicUsize::new(0) }; MAX_T];
/// Per server: its endpoint, CPU, task id, and whether it could not claim it.
static S_EP: [AtomicUsize; MAX_T] = [const { AtomicUsize::new(0) }; MAX_T];
static S_CPU: [AtomicUsize; MAX_T] = [const { AtomicUsize::new(usize::MAX) }; MAX_T];
static S_TID: [AtomicU32; MAX_T] = [const { AtomicU32::new(0) }; MAX_T];
static S_BAD: [AtomicU32; MAX_T] = [const { AtomicU32::new(0) }; MAX_T];
static S_READY: AtomicUsize = AtomicUsize::new(0);
/// Per client: calls the fast path took.
static C_HITS: [AtomicU32; MAX_T] = [const { AtomicU32::new(0) }; MAX_T];

fn ipc_server(me: usize) {
    let name = ep_name(SC.load(Ordering::Acquire) as u8, S_EP[me].load(Ordering::Acquire));
    let tid = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(tid, CapPerms::READ, &name).is_none() {
        S_BAD[me].store(1, Ordering::Release);
        S_READY.fetch_add(1, Ordering::AcqRel);
        return;
    }
    S_TID[me].store(tid, Ordering::Release);
    S_CPU[me].store(azos_sched::smp::current_cpu_id(), Ordering::Release);
    S_READY.fetch_add(1, Ordering::AcqRel);
    let (mut h, mut r) = call(SYS_IPC_ACCEPT, [0; 6]);
    while h >= 0 && !STOP.load(Ordering::Acquire) {
        (h, r) = call(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + 1, 0, 0, 0]);
    }
}

fn ipc_client(me: usize) {
    let name = ep_name(SC.load(Ordering::Acquire) as u8, T_EP[me].load(Ordering::Acquire));
    let tid = azos_sched::current_task_tid();
    let Some(cap) = azos_ipc::endpoint::endpoint_named_cap(tid, CapPerms::WRITE, &name).map(|c| c.raw().0 as u64)
    else {
        T_BAD[me].store(1, Ordering::Release);
        READY.fetch_add(1, Ordering::AcqRel);
        finish();
        return;
    };
    T_CPU[me].store(azos_sched::smp::current_cpu_id(), Ordering::Relaxed);
    READY.fetch_add(1, Ordering::AcqRel);
    while !GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let slot = azos_sched::current_task_slot().map_or(usize::MAX, |(i, _)| i);
    let hits0 = fastpath::hits_of(slot).0;
    T_START[me].store(now(), Ordering::Relaxed);
    for n in 0..WARMUP + SAMPLES {
        let w = 0x1000 + n as u64;
        let t0 = now();
        let (rc, _) = call(SYS_IPC_CALL, [cap, 0, w, 0, 0, 0]);
        let dt = now().saturating_sub(t0).max(1);
        if rc != (w + 1) as i64 {
            T_BAD[me].fetch_add(1, Ordering::AcqRel);
        } else if n >= WARMUP {
            TICKS[me * SAMPLES + n - WARMUP].store(dt, Ordering::Relaxed);
        }
    }
    T_END[me].store(now(), Ordering::Relaxed);
    C_HITS[me].store(fastpath::hits_of(slot).0.wrapping_sub(hits0), Ordering::Release);
    finish();
}

/// Clients and servers as `(cpu, endpoint)`: every client's endpoint has a server.
fn ipc_scenario(
    what: &str,
    sc: u8,
    clients: &[(usize, usize)],
    servers: &[(usize, usize)],
    expect_cross: bool,
) -> Result<(), &'static str> {
    let (nc, ns) = (clients.len(), servers.len());
    SC.store(sc as u32, Ordering::Release);
    STOP.store(false, Ordering::Release);
    reset(nc);
    S_READY.store(0, Ordering::Release);
    for (j, &(cpu, ep)) in servers.iter().enumerate() {
        S_EP[j].store(ep, Ordering::Release);
        S_BAD[j].store(0, Ordering::Release);
        S_TID[j].store(0, Ordering::Release);
        S_CPU[j].store(usize::MAX, Ordering::Release);
        spawn("kb-srv", ipc_server, j, cpu);
    }
    let mut result = crate::ktest::wait("the servers never claimed their endpoints", || {
        S_READY.load(Ordering::Acquire) == ns
    });
    if result.is_ok() && (0..ns).any(|j| S_BAD[j].load(Ordering::Acquire) != 0) {
        result = Err("a server could not claim its endpoint");
    }
    if result.is_ok() {
        for (i, &(cpu, ep)) in clients.iter().enumerate() {
            T_EP[i].store(ep, Ordering::Release);
            spawn("kb-cli", ipc_client, i, cpu);
        }
        result = crate::ktest::wait("the clients never came up", || READY.load(Ordering::Acquire) == nc);
    }
    if result.is_ok() {
        GO.store(true, Ordering::Release);
        result = crate::ktest::wait("the clients never finished", || DONE.load(Ordering::Acquire) == nc);
    }
    STOP.store(true, Ordering::Release);
    for j in 0..ns {
        let tid = S_TID[j].load(Ordering::Acquire);
        if tid != 0 {
            azos_sched::scheduler::task_stop(tid, true, azos_abi::ushell::StopReason::TEST);
        }
    }
    result?;
    for (i, &(cpu, ep)) in clients.iter().enumerate() {
        if T_BAD[i].load(Ordering::Acquire) != 0 {
            return Err("a call was refused or answered with another's reply");
        }
        if T_CPU[i].load(Ordering::Relaxed) != cpu {
            return Err("a client ran on a CPU other than the one it was pinned to");
        }
        let srv = servers.iter().position(|&(_, e)| e == ep).ok_or("a client names no server")?;
        let s_cpu = S_CPU[srv].load(Ordering::Acquire);
        if s_cpu != servers[srv].0 {
            return Err("a server ran on a CPU other than the one it was pinned to");
        }
        if expect_cross && s_cpu == cpu {
            return Err("a client and its server shared a CPU in a cross-CPU scenario");
        }
    }
    line(format_args!("{}", what), nc, 1)?;
    for (i, &(cpu, _)) in clients.iter().enumerate() {
        task_line("client", i, cpu, C_HITS[i].load(Ordering::Acquire));
    }
    Ok(())
}

/// The CPU the second task of a cross-CPU scenario goes to; the canary puts it
/// on the first one's.
fn other(a: usize, b: usize) -> usize {
    if canary!("kbench-same-cpu") { a } else { b }
}

azos_ktest::ktest_late! {
    fn kbench_ipc_cross_core() {
        let Some((a, b)) = cpu_pair() else { return azos_ktest::skip!("needs two harts") };
        ipc_scenario("ipc call+reply, client and server on one CPU", 0, &[(a, 0)], &[(a, 0)], false)?;
        ipc_scenario("ipc call+reply, client and server on two CPUs", 1, &[(a, 0)], &[(other(a, b), 0)], true)
    }
}

azos_ktest::ktest_late! {
    fn kbench_ipc_n_endpoints() {
        let n = cpus();
        if n < 2 {
            return azos_ktest::skip!("needs two harts");
        }
        let mut clients = [(0usize, 0usize); MAX_T];
        let mut servers = [(0usize, 0usize); MAX_T];
        for i in 0..n {
            clients[i] = (i, i);
            servers[i] = (other(i, (i + 1) % n), i);
        }
        ipc_scenario("ipc call+reply, N clients on N CPUs, N endpoints", 2, &clients[..n], &servers[..n], true)
    }
}

azos_ktest::ktest_late! {
    fn kbench_ipc_one_endpoint() {
        let n = cpus();
        if n < 2 {
            return azos_ktest::skip!("needs two harts");
        }
        let mut clients = [(0usize, 0usize); MAX_T];
        for (i, c) in clients.iter_mut().enumerate().take(n) {
            *c = (i, 0);
        }
        // The server shares CPU 0 with client 0; the others call across.
        ipc_scenario("ipc call+reply, N clients on N CPUs, 1 endpoint", 3, &clients[..n], &[(0, 0)], false)
    }
}

// ── Ports ──────────────────────────────────────────────────────────

static PORT_OF: [AtomicU32; MAX_T] = [const { AtomicU32::new(u32::MAX) }; MAX_T];
static POLL_TICKS: [AtomicU64; MAX_T * SAMPLES] = [ZERO; MAX_T * SAMPLES];
const PORT_BATCH: u64 = 8;

fn port_producer(me: usize) {
    let port = PORT_OF[me].load(Ordering::Acquire);
    T_CPU[me].store(azos_sched::smp::current_cpu_id(), Ordering::Relaxed);
    READY.fetch_add(1, Ordering::AcqRel);
    while !GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    T_START[me].store(now(), Ordering::Relaxed);
    let ev = azos_ipc::port::PortEvent { key: me as u64, source_type: 2, source_id: 0, code: 0, cpu: 0 };
    for s in 0..SAMPLES {
        let t0 = now();
        for _ in 0..PORT_BATCH {
            azos_ipc::port::port_queue_event(port, ev);
        }
        let t1 = now();
        for _ in 0..PORT_BATCH {
            let _ = azos_ipc::port::port_poll(port);
        }
        let t2 = now();
        TICKS[me * SAMPLES + s].store(t1.saturating_sub(t0).max(1), Ordering::Relaxed);
        POLL_TICKS[me * SAMPLES + s].store(t2.saturating_sub(t1).max(1), Ordering::Relaxed);
    }
    T_END[me].store(now(), Ordering::Relaxed);
    finish();
}

/// `tasks` producers, on one shared port or each on its own.
fn port_scenario(what: &str, tasks: usize, shared: bool) -> Result<(), &'static str> {
    let me = azos_sched::current_task_tid() as usize;
    let mut made = [u32::MAX; MAX_T];
    for t in 0..tasks {
        let p = if shared && t > 0 { made[0] } else {
            azos_ipc::port::port_create(me).ok_or("no port slot free")?
        };
        made[t] = p;
        PORT_OF[t].store(p, Ordering::Release);
    }
    reset(tasks);
    for t in 0..tasks {
        spawn("kb-port", port_producer, t, t);
    }
    let mut r = crate::ktest::wait("the producers never came up", || READY.load(Ordering::Acquire) == tasks);
    if r.is_ok() {
        GO.store(true, Ordering::Release);
        r = crate::ktest::wait("the producers never finished", || DONE.load(Ordering::Acquire) == tasks);
    }
    for t in 0..tasks {
        if !shared || t == 0 {
            azos_ipc::port::port_destroy(made[t]);
        }
    }
    r?;
    for t in 0..tasks {
        if T_CPU[t].load(Ordering::Relaxed) != t {
            return Err("a producer ran on a CPU other than the one it was pinned to");
        }
    }
    line(format_args!("{} queue_event", what), tasks, PORT_BATCH)?;
    line_of(&POLL_TICKS, format_args!("{} poll", what), tasks, PORT_BATCH)
}

azos_ktest::ktest_late! {
    fn kbench_port_contention() {
        let n = cpus();
        port_scenario("port, 1 producer", 1, false)?;
        if n < 2 {
            return azos_ktest::skip!("needs two harts for the contended lines");
        }
        port_scenario("port, N producers on one port", n, true)?;
        port_scenario("port, N producers on N ports", n, false)
    }
}

// ── Wake ───────────────────────────────────────────────────────────

const WAKES: usize = 64;
static W_TID: AtomicU32 = AtomicU32::new(0);
static W_BLOCKED: AtomicBool = AtomicBool::new(false);
static W_RAN: AtomicU64 = AtomicU64::new(0);
static W_STOP: AtomicBool = AtomicBool::new(false);
static W_DONE: AtomicBool = AtomicBool::new(false);
static K_DONE: AtomicBool = AtomicBool::new(false);
static W_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
static K_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
static K_SLEEP_MS: AtomicU64 = AtomicU64::new(0);

fn wake_waiter(_: usize) {
    W_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    W_CPU.store(azos_sched::smp::current_cpu_id(), Ordering::Release);
    while !W_STOP.load(Ordering::Acquire) {
        W_BLOCKED.store(true, Ordering::Release);
        azos_sched::task_block(azos_sched::WaitReason::Timer(now() + 2 * freq()));
        W_RAN.store(now(), Ordering::Release);
        W_BLOCKED.store(false, Ordering::Release);
    }
    W_DONE.store(true, Ordering::Release);
}

fn waker(_: usize) {
    K_CPU.store(azos_sched::smp::current_cpu_id(), Ordering::Release);
    for s in 0..WAKES {
        let parked = crate::ktest::until_for(2_000, || {
            W_BLOCKED.load(Ordering::Acquire) && azos_sched::scheduler::ktest_parked(W_TID.load(Ordering::Acquire))
        });
        if !parked {
            T_BAD[0].store(1, Ordering::Release);
            break;
        }
        let pause = K_SLEEP_MS.load(Ordering::Acquire);
        if pause != 0 {
            azos_syscall::sleep::sleep_ms(pause);
        }
        W_RAN.store(0, Ordering::Release);
        let t0 = now();
        azos_sched::wait::wake_port_timed_waiter(W_TID.load(Ordering::Acquire));
        if !crate::ktest::until_for(2_000, || W_RAN.load(Ordering::Acquire) != 0) {
            T_BAD[0].store(1, Ordering::Release);
            break;
        }
        TICKS[s].store(W_RAN.load(Ordering::Acquire).saturating_sub(t0).max(1), Ordering::Relaxed);
    }
    K_DONE.store(true, Ordering::Release);
}

/// A waiter parked on `there`, woken `WAKES` times from `here` after
/// `pause_ms` of letting its CPU settle.
fn wake_scenario(
    what: &str,
    here: usize,
    there: usize,
    pause_ms: u64,
    urgent_waiter: bool,
    expect_cross: bool,
) -> Result<(), &'static str> {
    reset(1);
    for t in TICKS.iter().take(SAMPLES) {
        t.store(0, Ordering::Relaxed);
    }
    W_STOP.store(false, Ordering::Release);
    W_DONE.store(false, Ordering::Release);
    K_DONE.store(false, Ordering::Release);
    W_BLOCKED.store(false, Ordering::Release);
    K_SLEEP_MS.store(pause_ms, Ordering::Release);
    // A waiter more urgent than its waker preempts it on the same CPU at the wake.
    azos_sched::task_create_affinity("kb-wwait", wake_waiter, 0, if urgent_waiter { PRIO - 2 } else { PRIO }, there as i8);
    crate::ktest::wait("the waiter never parked", || W_BLOCKED.load(Ordering::Acquire))?;
    spawn("kb-waker", waker, 0, here);
    let r = crate::ktest::wait("the wakes never finished", || K_DONE.load(Ordering::Acquire));
    W_STOP.store(true, Ordering::Release);
    azos_sched::wait::wake_port_timed_waiter(W_TID.load(Ordering::Acquire));
    r?;
    if T_BAD[0].load(Ordering::Acquire) != 0 {
        return Err("a wake never ran its task");
    }
    if W_CPU.load(Ordering::Acquire) != there || K_CPU.load(Ordering::Acquire) != here {
        return Err("a task ran on a CPU other than the one it was pinned to");
    }
    if expect_cross && W_CPU.load(Ordering::Acquire) == K_CPU.load(Ordering::Acquire) {
        return Err("the waiter and its waker shared a CPU in a cross-CPU wake");
    }
    let _ = crate::ktest::until(|| W_DONE.load(Ordering::Acquire));
    line(format_args!("{}", what), 1, 1)
}

azos_ktest::ktest_late! {
    fn kbench_wake_local_remote() {
        let Some((a, b)) = cpu_pair() else { return azos_ktest::skip!("needs two harts") };
        wake_scenario("wake to run, waiter on the waker's CPU", a, a, 0, true, false)?;
        wake_scenario("wake to run, waiter on an idle CPU", a, other(a, b), 3, false, true)
    }
}
