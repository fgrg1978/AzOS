// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Masked time for a user-sized timer storm and a wait graph of `MAX_TASKS` (4096).
//! Under `-icount shift=0`, 1 ns printed is one instruction.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use azos_sched::WaitReason;

fn ticks_to_ns(t: u64) -> u64 {
    t.saturating_mul(1_000_000_000) / azos_time::TIMER_FREQ
}

static STORM_AT: AtomicU64 = AtomicU64::new(0);
static STORM_READY: AtomicUsize = AtomicUsize::new(0);
static STORM_WOKEN: AtomicUsize = AtomicUsize::new(0);
static URGENT_WOKEN: AtomicUsize = AtomicUsize::new(0);
static STORM_LATE: AtomicBool = AtomicBool::new(false);
const URGENT: usize = 2;
static FAIR_SLOT: [AtomicBool; azos_limits::MAX_TASKS] = [const { AtomicBool::new(false) }; azos_limits::MAX_TASKS];
static URGENT_SLOT: [AtomicBool; azos_limits::MAX_TASKS] = [const { AtomicBool::new(false) }; azos_limits::MAX_TASKS];

fn slot() -> usize {
    azos_sched::current_task_slot().map_or(0, |(i, _)| i)
}

/// The first and the last place in the wake order of the sleepers `flags` marks.
fn wake_places(flags: &[AtomicBool]) -> (u32, u32) {
    let mut places = (0..flags.len()).filter(|&i| flags[i].load(Ordering::Acquire)).map(azos_sched::ktest_wake_order).filter(|&p| p != 0);
    let first = places.next().unwrap_or(0);
    places.fold((first, first), |(lo, hi), p| (lo.min(p), hi.max(p)))
}

/// A sleeper that arms after the instant (a stalled host) is not due with the others.
fn block_until(at: u64) {
    if azos_time::now() >= at {
        STORM_LATE.store(true, Ordering::Release);
    }
    azos_sched::task_block(WaitReason::Timer(at));
}

fn storm_sleeper(index: usize) {
    FAIR_SLOT[slot()].store(true, Ordering::Release);
    STORM_READY.fetch_add(1, Ordering::AcqRel);
    let mut at = STORM_AT.load(Ordering::Acquire);
    while at == 0 {
        azos_sched::task_yield();
        at = STORM_AT.load(Ordering::Acquire);
    }
    // One fair timer shares the urgent instant. The others form an older backlog.
    let early = index % (3 * azos_limits::SCHED_TIMER_WAKES_PER_IRQ + 1);
    block_until(at.saturating_sub(early as u64));
    STORM_WOKEN.fetch_add(1, Ordering::AcqRel);
}

/// Real-time sleeper, due at the storm's instant.
fn urgent_sleeper(_: usize) {
    URGENT_SLOT[slot()].store(true, Ordering::Release);
    STORM_READY.fetch_add(1, Ordering::AcqRel);
    let mut at = STORM_AT.load(Ordering::Acquire);
    while at == 0 {
        // Sleeps instead of yielding: nothing below its band runs on a yield.
        azos_sched::task_block(WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ / 1000));
        at = STORM_AT.load(Ordering::Acquire);
    }
    block_until(at);
    URGENT_WOKEN.fetch_add(1, Ordering::AcqRel);
}

static STEP: AtomicU64 = AtomicU64::new(0);
static RUNNER: AtomicUsize = AtomicUsize::new(usize::MAX);
static STORM_CPU: AtomicUsize = AtomicUsize::new(0);
/// Moves at each watcher's start and end; a watcher runs while it holds the value it was started with.
static WATCH_GEN: AtomicUsize = AtomicUsize::new(0);
/// A storm that stands still this long prints where each of its tasks is: the test's own wait counts the runner's sleeps
/// and says nothing if the runner never runs again.
const STILL_MS: u64 = 10_000;
const WATCH_STEP_MS: u64 = 100;

fn progress() -> u64 {
    let counts = STORM_READY.load(Ordering::Acquire) + STORM_WOKEN.load(Ordering::Acquire) + URGENT_WOKEN.load(Ordering::Acquire);
    STEP.load(Ordering::Acquire).wrapping_add(counts as u64)
}

/// `None`: the task is not blocked (ready or running).
fn row(i: usize) -> Option<(u32, WaitReason, u64)> {
    azos_sched::blocked_task_at(i).map(|r| (r.tid, r.reason, r.switches))
}

/// Pinned to another CPU than the storm's.
fn watch(gen: usize) {
    let (mut seen, mut still, mut told) = (u64::MAX, 0, false);
    while WATCH_GEN.load(Ordering::Acquire) == gen {
        azos_sched::task_block(WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ * WATCH_STEP_MS / 1000));
        let now = progress();
        if now != seen {
            (seen, still) = (now, 0);
            continue;
        }
        still += WATCH_STEP_MS;
        if still < STILL_MS || told {
            continue;
        }
        told = true;
        let cpu = STORM_CPU.load(Ordering::Acquire);
        let t = azos_time::now();
        azos_records::kprintln!("# irqoff storm stood still {} ms: step {} ready {} woken {} urgent woken {} on CPU {}, its timer overdue {} ticks, storm at {} now {}",
            still, STEP.load(Ordering::Acquire), STORM_READY.load(Ordering::Acquire), STORM_WOKEN.load(Ordering::Acquire),
            URGENT_WOKEN.load(Ordering::Acquire), cpu, azos_time::timer_overdue(cpu, t), STORM_AT.load(Ordering::Acquire), t);
        let r = RUNNER.load(Ordering::Acquire);
        azos_records::kprintln!("#   runner slot {}: {:?}", r, row(r));
        for i in 0..FAIR_SLOT.len() {
            let kind = match (FAIR_SLOT[i].load(Ordering::Acquire), URGENT_SLOT[i].load(Ordering::Acquire)) {
                (true, _) => "fair",
                (_, true) => "urgent",
                _ => continue,
            };
            azos_records::kprintln!("#   {} sleeper slot {}: {:?}, wake place {}", kind, i, row(i), azos_sched::ktest_wake_order(i));
        }
    }
}

/// [`watch`] on a CPU other than `cpu`, if there is one, until this drops.
struct Watch;

impl Watch {
    fn start(cpu: usize) -> Option<Self> {
        let other = (0..azos_percpu::nr_cpu_ids()).find(|&c| c != cpu && azos_percpu::cpu_online(c))?;
        STORM_CPU.store(cpu, Ordering::Release);
        RUNNER.store(slot(), Ordering::Release);
        let gen = WATCH_GEN.fetch_add(1, Ordering::AcqRel) + 1;
        let started = azos_sched::try_task_create_affinity("irqoff-watch", watch, gen, azos_sched::RT_PRIORITY_THRESHOLD - 1, other as i8);
        if started.is_none() {
            WATCH_GEN.fetch_add(1, Ordering::AcqRel);
        }
        started.map(|_| Watch)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        WATCH_GEN.fetch_add(1, Ordering::AcqRel);
    }
}

/// Longest timer pass, in timer counts, and the most sleepers one pass popped.
fn storm(k: usize) -> Result<(u64, usize), &'static str> {
    storm_with(k, || Ok(()))
}

/// [`storm`], running `mid` once every sleeper is up and none is due.
fn storm_with(k: usize, mid: impl FnOnce() -> Result<(), &'static str>) -> Result<(u64, usize), &'static str> {
    let cpu = azos_sched::smp::current_cpu_id() as i8;
    STORM_AT.store(0, Ordering::Release);
    STORM_READY.store(0, Ordering::Release);
    STORM_WOKEN.store(0, Ordering::Release);
    URGENT_WOKEN.store(0, Ordering::Release);
    STORM_LATE.store(false, Ordering::Release);
    for (f, u) in FAIR_SLOT.iter().zip(&URGENT_SLOT) {
        f.store(false, Ordering::Release);
        u.store(false, Ordering::Release);
    }
    let _watch = Watch::start(cpu as usize);
    for i in 0..k {
        if azos_sched::try_task_create_affinity("irqoff-storm", storm_sleeper, i, azos_sched::DEFAULT_PRIORITY, cpu).is_none() {
            return Err("no free task slot for a sleeper");
        }
    }
    // Last: the highest slots, so a pop by slot index puts them behind the storm.
    for _ in 0..URGENT {
        if azos_sched::try_task_create_affinity("irqoff-urgent", urgent_sleeper, 0, azos_sched::RT_PRIORITY_THRESHOLD - 2, cpu).is_none() {
            return Err("no free task slot for an urgent sleeper");
        }
    }
    crate::ktest::wait("the sleepers did not start", || STORM_READY.load(Ordering::Acquire) == k + URGENT)?;
    STEP.fetch_add(1, Ordering::AcqRel);
    mid()?;
    STEP.fetch_add(1, Ordering::AcqRel);
    let _ = azos_sched::ktest_take_tick_pass_max();
    // Far enough for every sleeper to commit its block first, on any host.
    let at = azos_time::now() + azos_time::TIMER_FREQ / 5;
    azos_sched::ktest_wake_order_reset(at);
    STORM_AT.store(at, Ordering::Release);
    crate::ktest::wait("the sleepers did not all wake", || {
        STORM_WOKEN.load(Ordering::Acquire) == k && URGENT_WOKEN.load(Ordering::Acquire) == URGENT
    })?;
    Ok(azos_sched::ktest_take_tick_pass_max())
}

azos_ktest::ktest_late! {
    fn irqoff_timer_storm() {
        // Leave a few slots, as a user at the table's thread limit does.
        let most = azos_sched::free_task_slots().saturating_sub(8);
        // A storm inside the bound cannot show it, and a small table with daemons leaves too few slots.
        if most <= azos_limits::SCHED_TIMER_WAKES_PER_IRQ {
            return azos_ktest::skip!("the free task slots do not outnumber the bounds under test");
        }
        for k in [most / 4, most / 2, most] {
            let (ticks, popped) = storm(k)?;
            let ns = ticks_to_ns(ticks);
            let (urgent_last, fair_first) = (wake_places(&URGENT_SLOT).1, wake_places(&FAIR_SLOT).0);
            azos_records::kprintln!("# irqoff timer-storm: sleepers={} popped_one_pass={} longest_pass_ns={} urgent_last_wake={} fair_first_wake={}",
                k, popped, ns, urgent_last, fair_first);
            if popped > azos_limits::SCHED_TIMER_WAKES_PER_IRQ {
                return Err("one masked pass woke past SCHED_TIMER_WAKES_PER_IRQ");
            }
            // A tick whose snapshot preceded the urgent deadline could only wake fair sleepers.
            if azos_limits::SCHED_CLASS_RT && !STORM_LATE.load(Ordering::Acquire) && (urgent_last == 0 || fair_first == 0 || urgent_last > fair_first) {
                return Err("a due urgent sleeper missed its place ahead of the fair backlog");
            }
            // Instructions only under -icount, which this option's rows run.
            if azos_sync::lockdep::HOLD_ENFORCE && ns > azos_sync::lockdep::MAX_HOLD_US * 1_000 {
                return Err("one masked timer pass took past LOCK_MAX_HOLD_US");
            }
            crate::ktest::wait("the sleepers' slots did not come back", || azos_sched::free_task_slots() >= most)?;
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn fair_tree_follows_the_lists() {
        let k = azos_sched::free_task_slots().saturating_sub(8).min(48);
        if k < 8 {
            return azos_ktest::skip!("too few free task slots for a queue");
        }
        let cpu = azos_sched::smp::current_cpu_id();
        let mut queued = Ok(0);
        storm_with(k, || {
            queued = azos_sched::scheduler::fairq::ktest_check(cpu);
            Ok(())
        })?;
        // Before the verdict: a red test leaves the next ones their task slots.
        crate::ktest::wait("the sleepers' slots did not come back", || azos_sched::free_task_slots() >= k)?;
        if queued? < k / 2 {
            return Err("the sleepers were not queued when the tree was checked");
        }
        azos_sched::scheduler::fairq::ktest_check(cpu).map(|_| ())
    }
}

azos_ktest::ktest! {
    fn fair_tree_pick_is_the_scan() {
        use azos_sched::eevdf_core::{Avg, Choice, Ent, WEIGHTS};
        use azos_sched::eevdf_tree::{AtomicNodes, Tree, Unlink};

        const N: usize = 48;
        static NODES: AtomicNodes<N> = AtomicNodes::new();
        let mut rng = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move |n: u64| {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            rng.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
        };
        let mut tree = Tree::new(0);
        // Entity, level and arrival of each linked task.
        let mut m: [Option<(Ent, u32, u64)>; N] = [None; N];
        let mut seq = 0u64;
        let mut cur: Option<(usize, Ent)> = None;
        let mut cur_level = 0;
        for _ in 0..600 {
            let i = next(N as u64) as usize;
            match (next(3), m[i]) {
                (0, None) if cur.map(|c| c.0) != Some(i) => {
                    let mut e = Ent::new(WEIGHTS[next(40) as usize], 1000 + next(3000));
                    e.vruntime = next(60) as i64 - 30;
                    e.deadline = next(20) as i64;
                    let level = next(3) as u32;
                    if !tree.insert(&NODES, i, &e, level) {
                        return Err("a free node was refused");
                    }
                    m[i] = Some((e, level, seq));
                    seq += 1;
                }
                (1, Some(_)) => {
                    if tree.remove(&NODES, i) != Unlink::Done {
                        return Err("a linked task was not found");
                    }
                    m[i] = None;
                }
                _ => {}
            }
            let mut order: [Option<(usize, Ent)>; N] = [None; N];
            let mut n = 0;
            let mut avg = Avg::new();
            for lvl in 0..3u32 {
                let mut by_seq = [(u64::MAX, 0usize); N];
                let mut k = 0;
                for (j, x) in m.iter().enumerate() {
                    if let Some((_, l, s)) = x {
                        if *l == lvl {
                            by_seq[k] = (*s, j);
                            k += 1;
                        }
                    }
                }
                by_seq[..k].sort_unstable();
                for &(_, j) in &by_seq[..k] {
                    let e = m[j].unwrap().0;
                    avg.add(&e);
                    order[n] = Some((j, e));
                    n += 1;
                }
            }
            let want = if n == 0 {
                if cur.is_some() { Choice::Cur } else { Choice::Empty }
            } else {
                if let Some((_, c)) = &cur {
                    avg.add(c);
                }
                let mut best: Option<(usize, i64)> = None;
                for &(j, e) in order[..n].iter().flatten() {
                    if avg.eligible(&e) && best.is_none_or(|(_, d)| e.deadline < d) {
                        best = Some((j, e.deadline));
                    }
                }
                match (best, cur) {
                    (None, _) => Choice::Cur,
                    (Some((j, _)), None) => Choice::Task(j),
                    (Some((j, d)), Some((_, c))) => {
                        if avg.eligible(&c) && c.deadline <= d { Choice::Cur } else { Choice::Task(j) }
                    }
                }
            };
            if tree.pick(&NODES, cur) != want {
                return Err("the tree and the scan pick differently");
            }
            tree.check(&NODES)?;
            if let Choice::Task(j) = want {
                if tree.remove(&NODES, j) != Unlink::Done {
                    return Err("the picked task was not linked");
                }
                let (e, l, _) = m[j].take().unwrap();
                if let Some((o, oe)) = cur.take() {
                    if !tree.insert(&NODES, o, &oe, cur_level) {
                        return Err("a free node was refused");
                    }
                    m[o] = Some((oe, cur_level, seq));
                    seq += 1;
                }
                cur = Some((j, e));
                cur_level = l;
            }
        }
        Ok(())
    }
}

mod graph {
    use super::*;
    use azos_sync::waitgraph::{EdgeKind, Graph, PiAttr, PiWaiters, SchedPi, TaskId, UnblockReason, WaitObj, PI_MAX_DEPTH};

    const N: usize = 4096;

    struct Sched {
        base: [AtomicUsize; N],
        on: [AtomicUsize; N],
    }

    fn attr(raw: usize) -> PiAttr {
        if raw == 0 { PiAttr::Fair { prio: 20 } } else { PiAttr::Rt { prio: (raw - 1) as u8 } }
    }

    impl SchedPi for Sched {
        fn base_attr(&self, t: TaskId) -> PiAttr { attr(self.base[t as usize].load(Ordering::Relaxed)) }
        fn boost(&self, _t: TaskId, _to: PiAttr) {}
        fn unboost(&self, _t: TaskId, _to: PiAttr) {}
        fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
            self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
        }
        fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
            WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
        }
        fn on_cpu(&self, _t: TaskId) -> bool { false }
    }

    static S: Sched = Sched {
        base: [const { AtomicUsize::new(0) }; N],
        on: [const { AtomicUsize::new(0) }; N],
    };
    static G: Graph<N> = Graph::new();
    static O: [PiWaiters; N] = [const { PiWaiters::new(EdgeKind::Mutex) }; N];
    /// A kind that takes lazy edges, whose owner change scans the task table.
    static LAZY: PiWaiters = PiWaiters::new(EdgeKind::IpcCall);

    fn timed<R>(max: &mut u64, f: impl FnOnce() -> R) -> R {
        // Masked, so the time is the hold's and not a preemption's.
        use azos_arch::Interrupts as _;
        let irq = azos_arch::ARCH.disable_all();
        let t0 = azos_time::now();
        let r = f();
        *max = (*max).max(azos_time::now().wrapping_sub(t0));
        azos_arch::ARCH.restore(irq);
        r
    }

    /// Every waiter at one attribute, so each enqueue walks to the tail. Owner: 0.
    fn one_object(n: usize) -> Result<u64, &'static str> {
        let obj = &O[0];
        G.set_owner(obj, Some(0));
        let mut m = 0;
        for w in 1..=n as u32 {
            timed(&mut m, || G.block_on(w, obj)).map_err(|_| "a block on one object failed")?;
        }
        for w in (1..=n as u32).rev() {
            timed(&mut m, || G.unblock(w, obj, UnblockReason::Timeout));
        }
        G.set_owner(obj, None);
        Ok(m)
    }

    /// Owner 0 owns `n` objects with one waiter each.
    fn many_owned(n: usize) -> Result<u64, &'static str> {
        let mut m = 0;
        for i in 0..n {
            G.set_owner(&O[i], Some(0));
        }
        for i in 0..n {
            timed(&mut m, || G.block_on(i as TaskId + 1, &O[i])).map_err(|_| "a block on an owned object failed")?;
        }
        for i in 0..n {
            timed(&mut m, || G.unblock(i as TaskId + 1, &O[i], UnblockReason::Timeout));
            timed(&mut m, || G.set_owner(&O[i], None));
        }
        Ok(m)
    }

    /// `n` lazy waiters, then one owner change. Each joins under the graph lock, not all in one hold.
    fn lazy_owner_change(n: usize) -> Result<u64, &'static str> {
        G.set_owner(&LAZY, Some(0));
        for w in 1..=n as u32 {
            G.block_on_lazy(&S, w, &LAZY).map_err(|_| "a lazy block failed")?;
        }
        let mut m = 0;
        timed(&mut m, || G.set_owner(&LAZY, Some(n as u32 + 1)));
        if G.top_waiter(&LAZY).is_none() {
            return Err("the owner change left the lazy waiters out of the list");
        }
        for w in (1..=n as u32).rev() {
            G.unblock(w, &LAZY, UnblockReason::Timeout);
        }
        G.set_owner(&LAZY, None);
        Ok(m)
    }

    /// A chain `PI_MAX_DEPTH` long, waiters left on its objects, an urgent task at the end. The walk re-sorts every level.
    fn chain(n: usize) -> Result<u64, &'static str> {
        let d = PI_MAX_DEPTH.min(n / 2);
        let per = (n - 2 * d) / d;
        let mut next = d as u32 + 1;
        // Task i owns O[i] and waits on O[i - 1]; task 0 owns O[0].
        for i in 0..d {
            G.set_owner(&O[i], Some(i as u32));
            for _ in 0..per {
                G.block_on(next, &O[i]).map_err(|_| "a waiter on the chain failed")?;
                next += 1;
            }
        }
        for i in 1..d {
            G.block_on(i as u32, &O[i - 1]).map_err(|_| "a chain link failed")?;
        }
        let urgent = next;
        S.base[urgent as usize].store(1, Ordering::Relaxed);
        let mut m = 0;
        timed(&mut m, || G.block_on(urgent, &O[d - 1])).map_err(|_| "the urgent block failed")?;
        timed(&mut m, || G.unblock(urgent, &O[d - 1], UnblockReason::Timeout));
        S.base[urgent as usize].store(0, Ordering::Relaxed);
        for i in 1..d {
            G.unblock(i as u32, &O[i - 1], UnblockReason::Timeout);
        }
        let mut w = d as u32 + 1;
        for i in 0..d {
            for _ in 0..per {
                G.unblock(w, &O[i], UnblockReason::Timeout);
                w += 1;
            }
            G.set_owner(&O[i], None);
        }
        Ok(m)
    }

    azos_ktest::ktest_late! {
        fn irqoff_wait_graph_user_sized() {
            G.register_sched(&S);
            for n in [62, N - 2] {
                let a = one_object(n)?;
                let b = many_owned(n)?;
                let c = chain(n)?;
                let d = lazy_owner_change(n)?;
                azos_records::kprintln!("# irqoff wait-graph: tasks={} one_object_ns={} many_owned_ns={} chain_ns={} lazy_owner_ns={}",
                    n, ticks_to_ns(a), ticks_to_ns(b), ticks_to_ns(c), ticks_to_ns(d));
            }
            Ok(())
        }
    }
}
