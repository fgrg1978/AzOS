// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EEVDF over the fair levels' ready lists. The lists are membership. The per-hart tree is the order, and priority is a weight.
//! The running task is not in a list, but it is in the mean and a candidate of the pick. The tree adds it at the pick, not in the stored sums.
//! A task that leaves without a stored lag is placed at the `v` it had, inside the lag limit.
//! Weight and slice are decided in [`params`].

use core::cell::UnsafeCell;
use core::sync::atomic::{
    AtomicI64, AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

use azos_arch::Interrupts;

use crate::eevdf_core::{self as eevdf, Avg, Choice, Ent};
#[cfg(feature = "ktest")]
use crate::eevdf_tree::Store as _;
use crate::eevdf_tree::{self, AtomicNodes, Tree, Unlink};
use crate::task::{CtxReg, TaskState, DEFAULT_PRIORITY, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

use super::balance::{self, Load, Mask, Moved, Params, Rq, Take};
use super::{
    cpu_enqueue, cpu_enqueue_locked, cpu_queues, cpu_remove, enqueue_remote_aware, hist_reaccount, ncpu,
    prio_bucket, rt, task_mut, task_ref, CpuLockGuard, CpuLockIrqsOff, CPU_LOCKS, MAX_CPUS,
    MAX_TASKS, PER_CPU, RQ_LINKS, SCHED_ENQ_REFUSED, TASK_VALID,
};

/// Weight and slice are [`params`] of the live priority, so a boost is a weight change at once.
struct Slot {
    vruntime: AtomicI64,
    deadline: AtomicI64,
    /// [`NO_LAG`] when it left without one. A new task has lag 0 and joins at the mean.
    lag: AtomicI64,
    /// Timer count last charged up to. 0 means not running.
    since: AtomicU64,
}

/// No lag stored. Far outside the clamped range.
const NO_LAG: i64 = i64::MIN;

static SLOTS: [Slot; MAX_TASKS] = [const {
    Slot {
        vruntime: AtomicI64::new(0),
        deadline: AtomicI64::new(0),
        lag: AtomicI64::new(0),
        since: AtomicU64::new(0),
    }
}; MAX_TASKS];

/// Membership stays in the lists. Linked by [`place`], unlinked by [`unlink`].
struct TreeCell(UnsafeCell<Tree>);

// SAFETY: a CPU's tree is read and written only with `CPU_LOCKS[cpu]` held.
unsafe impl Sync for TreeCell {}

static TREES: [TreeCell; MAX_CPUS] = {
    let mut t = [const { TreeCell(UnsafeCell::new(Tree::new(0))) }; MAX_CPUS];
    let mut cpu = 0;
    while cpu < MAX_CPUS {
        t[cpu] = TreeCell(UnsafeCell::new(Tree::new(cpu as u32)));
        cpu += 1;
    }
    t
};

/// One node per task: a task is on one queue at a time.
static NODES: AtomicNodes<MAX_TASKS> = AtomicNodes::new();

/// Caller holds `CPU_LOCKS[cpu]` and must not keep the reference.
#[inline(always)]
unsafe fn tree(cpu: usize) -> &'static mut Tree {
    // SAFETY: the lock is the exclusion `TreeCell` relies on.
    unsafe { &mut *TREES[cpu].0.get() }
}

/// The fair slice in timer counts (`FAIR_SLICE_US`).
const SLICE: u64 = azos_time::TIMER_FREQ * azos_limits::FAIR_SLICE_US / 1_000_000;

#[inline(always)]
pub fn is_fair(prio: u32) -> bool {
    prio >= RT_PRIORITY_THRESHOLD && prio < IDLE_PRIORITY
}

#[inline(always)]
fn prio_of(idx: usize) -> u32 {
    prio_bucket(unsafe { task_ref(idx) }.priority.load(Relaxed)) as u32
}

#[inline(always)]
fn now() -> u64 {
    azos_time::now() | 1
}

/// The scheduler tick in timer counts: the floor of the lag limit.
#[inline]
fn tick_len() -> u64 {
    azos_time::TIMER_FREQ / azos_time::sched_hz_get().max(1)
}

/// Two-task wait at this kernel's placement settings and the hart's periodic timer interval.
pub fn peer_wait_bound(pick_period: u64) -> u64 {
    eevdf::peer_wait_bound(SLICE, tick_len(), pick_period)
}

/// Not wired: the priority's weight and slice.
#[inline(always)]
fn qos_override(_idx: usize) -> Option<(u32, u64)> {
    None
}

#[inline]
fn params(idx: usize, prio: u32) -> (u32, u64) {
    match qos_override(idx) {
        Some(p) => p,
        None => (eevdf::weight_of_prio(prio, DEFAULT_PRIORITY), SLICE),
    }
}

#[inline]
fn ent(idx: usize, prio: u32) -> Ent {
    let (weight, slice) = params(idx, prio);
    let s = &SLOTS[idx];
    Ent { weight, slice, vruntime: s.vruntime.load(Relaxed), deadline: s.deadline.load(Relaxed) }
}

#[inline]
fn store(idx: usize, e: &Ent) {
    let s = &SLOTS[idx];
    s.vruntime.store(e.vruntime, Relaxed);
    s.deadline.store(e.deadline, Relaxed);
}

pub(super) fn reset(idx: usize) {
    if let Some(s) = SLOTS.get(idx) {
        s.vruntime.store(0, Relaxed);
        s.deadline.store(0, Relaxed);
        s.lag.store(0, Relaxed);
        s.since.store(0, Relaxed);
    }
}

/// Reservations left out. Caller holds `CPU_LOCKS[cpu]`.
#[cfg(feature = "ktest")]
unsafe fn members(cpu: usize) -> impl Iterator<Item = (usize, Ent)> {
    let levels = PER_CPU[cpu].ready_bitmap.load(Relaxed) & rt::LEVELS_NONBAND;
    (RT_PRIORITY_THRESHOLD as usize..IDLE_PRIORITY as usize)
        .filter(move |l| levels >> l & 1 != 0)
        .flat_map(move |l| cpu_queues(cpu)[l].iter(&RQ_LINKS))
        .filter(move |&idx| idx < MAX_TASKS && !rt::reserved_here(cpu, idx))
        .map(|idx| (idx, ent(idx, prio_of(idx))))
}

/// This hart only: another hart's current task is not known to be fair-running.
unsafe fn cur_cand(cpu: usize) -> Option<(usize, Ent)> {
    // percpu-hint: the caller holds CPU_LOCKS[cpu] (lock_irqsave): interrupts are off
    if cpu != crate::smp::current_cpu_id() {
        return None;
    }
    let idx = PER_CPU[cpu].current_idx.load(Relaxed);
    if idx >= MAX_TASKS {
        return None;
    }
    let t = unsafe { task_ref(idx) };
    let p = prio_of(idx);
    if !is_fair(p)
        || t.state() != TaskState::Running
        || t.queued.load(Relaxed)
        || rt::reserved_here(cpu, idx)
    {
        return None;
    }
    Some((idx, ent(idx, p)))
}

/// Charged up to now: the owner charges only at its own tick, so stored `v` is up to a tick behind.
/// Read without that CPU's lock. A stale index moves a placement by about a lag limit.
fn remote_cur(cpu: usize) -> Option<(usize, Ent)> {
    // SAFETY: `current_idx` and the task table are atomics and plain data read
    // as the census reads them; a stale index names some task of this pool.
    unsafe {
        let idx = PER_CPU[cpu].current_idx.load(Relaxed);
        if idx >= MAX_TASKS || !TASK_VALID[idx].load(Relaxed) {
            return None;
        }
        let t = task_ref(idx);
        let p = prio_of(idx);
        if !is_fair(p)
            || t.state() != TaskState::Running
            || t.queued.load(Relaxed)
            || rt::reserved_here(cpu, idx)
        {
            return None;
        }
        let mut e = ent(idx, p);
        let since = SLOTS[idx].since.load(Relaxed);
        let at = now();
        if since != 0 && at > since {
            eevdf::charge(&mut e, at - since);
        }
        Some((idx, e))
    }
}

/// The running task counts on every CPU, not only this one.
/// A mean over the queue alone left a task that joined an idle CPU at `v` 0 ahead of everyone woken onto it.
unsafe fn others(cpu: usize, skip: usize) -> Avg {
    // The tree's own sums: every queued fair task, reservations left out.
    let mut a = unsafe { tree(cpu) }.avg_without(&NODES, skip);
    // percpu-hint: the caller holds CPU_LOCKS[cpu] (lock_irqsave): interrupts are off
    let cur = if cpu == crate::smp::current_cpu_id() { unsafe { cur_cand(cpu) } } else { remote_cur(cpu) };
    if let Some((i, e)) = cur {
        if i != skip {
            a.add(&e);
        }
    }
    a
}

pub(super) enum Fair {
    Empty,
    /// The running task is still the best.
    Keep,
    Task(usize),
}

/// A node the lists do not back is unlinked. Each attempt shrinks the tree, so the pick cannot repeat.
/// With a running task the masked window stays short and that task keeps the CPU. Without one every node is looked at once.
/// `with_running` lets the running task compete. A drain wants the queue only.
#[inline(never)]
pub(super) unsafe fn take(cpu: usize, with_running: bool) -> Fair {
    let cur = if with_running { unsafe { cur_cand(cpu) } } else { None };
    let (tries, exhausted) = match cur {
        Some(_) => (eevdf_tree::TAKE_TRIES, Choice::Cur),
        None => (unsafe { tree(cpu) }.len() + 1, Choice::Empty),
    };
    let checked = !cfg!(feature = "eevdf-take-unchecked-canary");
    let choice = eevdf_tree::take(
        tries,
        exhausted,
        || unsafe { tree(cpu) }.pick(&NODES, cur),
        |idx| !(checked && rt::reserved_here(cpu, idx)) && unsafe { cpu_remove(cpu, idx) },
        |idx| {
            if !checked {
                return;
            }
            unsafe { tree(cpu) }.remove(&NODES, idx);
            TREE_RECOVERED.fetch_add(1, Relaxed);
            let t = unsafe { task_ref(idx) };
            if t.state() == TaskState::Ready && !t.queued.load(Acquire) {
                unsafe { cpu_enqueue(cpu, idx) };
            }
        },
    );
    match choice {
        Choice::Empty => Fair::Empty,
        Choice::Cur => Fair::Keep,
        Choice::Task(idx) => Fair::Task(idx),
    }
}

unsafe fn update_curr(idx: usize, prio: u32) {
    let s = &SLOTS[idx];
    let t = now();
    let since = s.since.swap(t, Relaxed);
    if since != 0 && t > since {
        let mut e = ent(idx, prio);
        eevdf::charge(&mut e, t - since);
        store(idx, &e);
    }
}

/// `better_class` always yields. Otherwise a used slice, a task ahead of its share, or an earlier deadline does.
pub(super) unsafe fn tick(cpu: usize, cur: usize, better_class: bool) -> bool {
    let p = prio_of(cur);
    if !is_fair(p) {
        return false;
    }
    // A reservation at a fair level belongs to DL and yields every tick.
    if rt::reserved_here(cpu, cur) {
        return true;
    }
    unsafe { update_curr(cur, p) };
    // Counted on every tick of the running task, also when a better class takes the CPU at it: real-time work beside a fair task makes it more of a misfit.
    if crate::misfit_rule::tick_yields(better_class, || unsafe { misfit_tick(cpu, cur) }) {
        return true;
    }
    let bm = PER_CPU[cpu].ready_bitmap.load(Relaxed);
    if bm & rt::LEVELS_NONBAND == 0 {
        return false;
    }
    // Before the pick, so the pick sees what another CPU took.
    unsafe { balance_push(cpu) };
    let _g = CpuLockGuard::acquire(cpu);
    matches!(unsafe { tree(cpu) }.pick(&NODES, unsafe { cur_cand(cpu) }), Choice::Task(_))
}

/// A yield moves the deadline a slice on so the next eligible task is not passed over.
pub(super) unsafe fn begin(cpu: usize, voluntary: bool) {
    let idx = PER_CPU[cpu].current_idx.load(Relaxed);
    if idx >= MAX_TASKS {
        return;
    }
    let t = unsafe { task_ref(idx) };
    let p = prio_of(idx);
    let st = t.state();
    if !is_fair(p) || st == TaskState::Zombie {
        return;
    }
    unsafe { update_curr(idx, p) };
    if voluntary && st == TaskState::Running {
        let mut e = ent(idx, p);
        eevdf::yield_now(&mut e);
        store(idx, &e);
    }
}

#[inline]
pub(super) unsafe fn on_switch(prev: usize, next: usize) {
    let prev_fair = prev < MAX_TASKS && is_fair(prio_of(prev));
    let next_fair = next < MAX_TASKS && is_fair(prio_of(next));
    if !prev_fair && !next_fair {
        return;
    }
    let t = now();
    if prev_fair {
        let s = &SLOTS[prev];
        let since = s.since.swap(0, Relaxed);
        if since != 0 && t > since {
            let mut e = ent(prev, prio_of(prev));
            eevdf::charge(&mut e, t - since);
            store(prev, &e);
        }
    }
    if next_fair {
        SLOTS[next].since.store(t, Relaxed);
    }
}

pub(super) unsafe fn sleep(cpu: usize, idx: usize) {
    let p = prio_of(idx);
    if !is_fair(p) {
        return;
    }
    let _g = CpuLockIrqsOff::acquire(cpu);
    let o = unsafe { others(cpu, idx) };
    let lag = eevdf::lag_on_sleep(&o, &ent(idx, p), tick_len());
    SLOTS[idx].lag.store(lag, Relaxed);
}

/// Caller holds `CPU_LOCKS[cpu]`.
pub(super) unsafe fn left(cpu: usize, idx: usize) {
    let p = prio_of(idx);
    if !is_fair(p) {
        return;
    }
    let o = unsafe { others(cpu, idx) };
    let lag = eevdf::lag_on_sleep(&o, &ent(idx, p), tick_len());
    SLOTS[idx].lag.store(lag, Relaxed);
}

/// `requeue` keeps `v` and the deadline. Any other enqueue is placed by its lag.
/// `bucket` is the list it joins: `priority` can move, and the tree must name the same list or a node outlives its entry.
/// `eevdf-charge-queued-canary`: the switch charges a task still being timed, behind the node's back.
#[inline(never)]
pub(super) unsafe fn place(cpu: usize, idx: usize, requeue: bool, bucket: usize) -> bool {
    let p = if cfg!(feature = "eevdf-place-reread-canary") { prio_of(idx) } else { bucket as u32 };
    if cfg!(feature = "eevdf-place-reread-canary") && !is_fair(p) {
        return true;
    }
    let since = SLOTS[idx].since.load(Relaxed);
    if since != 0 && !cfg!(feature = "eevdf-charge-queued-canary") {
        if !requeue {
            let (mut e, t) = (ent(idx, p), now());
            if t > since {
                eevdf::charge(&mut e, t - since);
                store(idx, &e);
            }
        }
        SLOTS[idx].since.store(0, Relaxed);
    }
    let mut e = ent(idx, p);
    if !requeue {
        let o = unsafe { others(cpu, idx) };
        let lag = SLOTS[idx].lag.swap(NO_LAG, Relaxed);
        eevdf::place_wake(&o, &mut e, (lag != NO_LAG).then_some(lag), tick_len());
        store(idx, &e);
    }
    if !rt::reserved_here(cpu, idx) && !unsafe { tree(cpu) }.insert(&NODES, idx, &e, p) {
        tree_refusal(cpu, idx);
        return false;
    }
    true
}

#[inline(never)]
pub(super) unsafe fn unlink(cpu: usize, idx: usize) {
    if unsafe { tree(cpu) }.remove(&NODES, idx) == Unlink::Foreign {
        tree_refusal(cpu, idx);
    }
}

/// Another CPU's tree holds the node, which only a broken `queued` claim allows.
static TREE_REFUSED: AtomicU32 = AtomicU32::new(0);
/// Nodes a pick found that the lists do not back.
static TREE_RECOVERED: AtomicU32 = AtomicU32::new(0);

#[cold]
#[inline(never)]
fn tree_refusal(cpu: usize, idx: usize) {
    TREE_REFUSED.fetch_add(1, Relaxed);
    azos_records::kerr!("[SCHED] WARNING: cpu{} refused a node held elsewhere, slot {}", cpu, idx);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeStats {
    pub refused: u32,
    pub recovered: u32,
}

pub fn tree_stats() -> TreeStats {
    TreeStats { refused: TREE_REFUSED.load(Relaxed), recovered: TREE_RECOVERED.load(Relaxed) }
}

/// One node per listed fair task, holding that slot's numbers.
#[cfg(feature = "ktest")]
pub fn ktest_check(cpu: usize) -> Result<usize, &'static str> {
    {
        let _g = CpuLockGuard::acquire(cpu);
        unsafe { tree(cpu) }.check(&NODES)?;
        for (idx, e) in unsafe { members(cpu) } {
            let n = NODES.node(idx);
            if n.vruntime != e.vruntime || n.deadline != e.deadline {
                return Err("a node does not hold the numbers of its slot");
            }
        }
    }
    ktest_lists(cpu)
}

#[cfg(feature = "ktest")]
pub fn ktest_lists(cpu: usize) -> Result<usize, &'static str> {
    let _g = CpuLockGuard::acquire(cpu);
    let mut listed = 0;
    for (idx, _) in unsafe { members(cpu) } {
        listed += 1;
        if NODES.node(idx).weight == 0 {
            return Err("a listed fair task has no node");
        }
    }
    if listed != unsafe { tree(cpu) }.len() {
        return Err("the tree and the lists hold different numbers of tasks");
    }
    Ok(listed)
}

#[cfg(feature = "ktest")]
pub(super) fn ktest_linked(idx: usize) -> bool {
    NODES.node(idx).weight != 0
}

/// Levels a pass walks: the last-level cache, the node, the package.
const HOPS: usize = 3;

/// Farthest topology level a move crossed (0 = cache, 1 = node, 2 = package).
/// A level equal to a nearer one is not its own: on a one-node machine a move past the cache counts at the node.
static PULLED: AtomicU32 = AtomicU32::new(0);
static PUSHED: AtomicU32 = AtomicU32::new(0);
static BY_HOP: [AtomicU32; HOPS] = [const { AtomicU32::new(0) }; HOPS];
static IDLE_TRIES: AtomicU32 = AtomicU32::new(0);
static IDLE_EMPTY: AtomicU32 = AtomicU32::new(0);
static BUSY: AtomicU32 = AtomicU32::new(0);
static MOVED_IN: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static MOVED_OUT: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// When each CPU may next push, and next retry a failed pull (timer counts).
static NEXT_PUSH: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static NEXT_PULL: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalanceStats {
    pub pulled: u32,
    pub pushed: u32,
    pub by_hop: [u32; HOPS],
    pub idle_tries: u32,
    pub idle_empty: u32,
    pub busy: u32,
}

pub fn balance_stats() -> BalanceStats {
    BalanceStats {
        pulled: PULLED.load(Relaxed),
        pushed: PUSHED.load(Relaxed),
        by_hop: core::array::from_fn(|h| BY_HOP[h].load(Relaxed)),
        idle_tries: IDLE_TRIES.load(Relaxed),
        idle_empty: IDLE_EMPTY.load(Relaxed),
        busy: BUSY.load(Relaxed),
    }
}

/// `(received, given away)`.
pub fn balance_cpu_moves(cpu: usize) -> (u32, u32) {
    match (MOVED_IN.get(cpu), MOVED_OUT.get(cpu)) {
        (Some(i), Some(o)) => (i.load(Relaxed), o.load(Relaxed)),
        _ => (0, 0),
    }
}

/// The push interval and the failed-pull retry in timer counts.
#[inline]
fn balance_interval() -> u64 {
    azos_time::TIMER_FREQ * azos_limits::SCHED_BALANCE_INTERVAL_MS as u64 / 1000
}

/// Fair tasks are neither balanced onto these CPUs nor off them.
static ISOLATED: AtomicU64 = AtomicU64::new(0);

/// Bit n is CPU n. After the topology is installed, before the first balancing pass.
pub fn set_isolated_cpus(mask: u64) {
    ISOLATED.store(mask, Relaxed);
    // Kconfig NOHZ_FULL: the same CPUs may stop their tick.
    crate::scheduler::nohz_publish(mask);
}

/// Energy-aware wake placement leaves them out, and hotplug refuses to take one offline.
#[inline]
pub(super) fn isolated_cpus() -> u64 {
    ISOLATED.load(Relaxed)
}

/// Out of balancing as sender and receiver. Read unlocked: a stale answer moves one task, once.
/// An isolated CPU is out whether or not its real-time row is running yet.
#[inline]
pub(super) unsafe fn rt_cpu(cpu: usize) -> bool {
    if rt::active(cpu) || PER_CPU[cpu].ready_bitmap.load(Relaxed) & rt::LEVELS_BAND != 0 {
        return true;
    }
    let cur = PER_CPU[cpu].current_idx.load(Relaxed);
    cur < MAX_TASKS && task_ref(cur).priority.load(Relaxed) < RT_PRIORITY_THRESHOLD
}

/// Before the topology is installed the machine is one level: every CPU.
fn levels_of(me: usize, online: Mask, out: &mut [balance::Ring; HOPS]) -> usize {
    use crate::topo::{self, Level};
    if topo::installed() == 0 {
        out[0] = balance::Ring { mask: online, level: 0 };
        return 1;
    }
    let m = [Level::Llc, Level::Node, Level::Package].map(|l| topo::mask(l, me));
    match balance::distinct_levels(&m, online, out) {
        // A CPU the topology does not describe: one level, everyone.
        0 => {
            out[0] = balance::Ring { mask: online, level: 0 };
            1
        }
        n => n,
    }
}

/// Another CPU's queue is never spun on from the tick or the way to idle.
struct Held {
    cpu: usize,
    prev: azos_arch::InterruptState,
}

impl Held {
    fn try_take(cpu: usize) -> Option<Held> {
        let prev = azos_arch::ARCH.disable_all();
        if CPU_LOCKS[cpu].swap(1, Acquire) != 0 {
            azos_arch::ARCH.restore(prev);
            return None;
        }
        Some(Held { cpu, prev })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        CPU_LOCKS[self.cpu].store(0, Release);
        azos_arch::ARCH.restore(self.prev);
    }
}

/// A task whose save is outstanding stays with the CPU that is saving it.
unsafe fn movable(cpu: usize, idx: usize, level: usize) -> bool {
    if idx >= MAX_TASKS || !TASK_VALID[idx].load(Relaxed) {
        return false;
    }
    let t = task_ref(idx);
    t.affinity() < 0
        && t.state() == TaskState::Ready
        && !t.context_saving.load(Acquire)
        && prio_of(idx) as usize == level
        && !rt::reserved_here(cpu, idx)
}

struct Queues {
    me: usize,
}

impl Rq for Queues {
    type Task = (usize, usize);

    fn load(&mut self, cpu: usize) -> Load {
        // SAFETY: lock-free reads of the per-CPU queue state and of a task
        // slot, which the scheduler's own `find_best_cpu` makes the same way.
        unsafe {
            let mut w = 0u32;
            let mut levels = PER_CPU[cpu].ready_bitmap.load(Relaxed) & rt::LEVELS_NONBAND;
            while levels != 0 {
                let l = levels.trailing_zeros() as usize;
                levels &= levels - 1;
                w = w.saturating_add(
                    (cpu_queues(cpu)[l].count() as u32)
                        .saturating_mul(eevdf::weight_of_prio(l as u32, DEFAULT_PRIORITY)),
                );
            }
            // Another hart's current task is read unlocked.
            let cur = PER_CPU[cpu].current_idx.load(Relaxed);
            if cur < MAX_TASKS {
                let t = task_ref(cur);
                let p = prio_of(cur);
                if is_fair(p) && t.state() == TaskState::Running {
                    w = w.saturating_add(eevdf::weight_of_prio(p, DEFAULT_PRIORITY));
                }
            }
            Load { weight: w, capacity: crate::topo::capacity(cpu) }
        }
    }

    fn take(
        &mut self,
        src: usize,
        _dst: usize,
        scan: &mut u32,
        want: &mut dyn FnMut(u32) -> bool,
    ) -> Take<Self::Task> {
        let Some(_g) = Held::try_take(src) else {
            return Take::Busy;
        };
        // SAFETY: `CPU_LOCKS[src]` is held for the whole walk (`_g`), which is
        // what every list operation and `movable` require.
        unsafe {
            let mut levels = PER_CPU[src].ready_bitmap.load(Relaxed) & rt::LEVELS_NONBAND;
            while levels != 0 {
                let l = levels.trailing_zeros() as usize;
                levels &= levels - 1;
                for idx in cpu_queues(src)[l].iter(&RQ_LINKS) {
                    if *scan == 0 {
                        return Take::Nothing;
                    }
                    *scan -= 1;
                    if !movable(src, idx, l) {
                        continue;
                    }
                    if !want(params(idx, l as u32).0) {
                        continue;
                    }
                    // Out of the list now, keeping its lag. The iterator is not used again.
                    if cpu_remove(src, idx) {
                        left(src, idx);
                        return Take::Got((idx, src));
                    }
                }
            }
        }
        Take::Nothing
    }

    fn give(&mut self, dst: usize, (idx, src): Self::Task) {
        // SAFETY: the slot was detached from its queue by `take` and is on no
        // list, so this CPU owns it until the enqueue below.
        unsafe {
            let t = task_mut(idx);
            // A reservation admitted since `take` pinned it, so it goes where it was pinned.
            let dst = if let Some(p) = t.pinned() { p.min(ncpu() - 1) } else { dst };
            t.context.tp = dst as CtxReg;
            hist_reaccount(idx);
            t.ready_site.store(crate::task::ready_site::at(crate::task::ready_site::REBALANCE, dst), Relaxed);
            let queued = if dst == self.me { cpu_enqueue_locked(dst, idx) } else { enqueue_remote_aware(dst, idx) };
            if !queued {
                SCHED_ENQ_REFUSED.fetch_add(1, Relaxed);
            }
            if dst != src {
                MOVED_IN[dst].fetch_add(1, Relaxed);
                MOVED_OUT[src].fetch_add(1, Relaxed);
            }
        }
    }
}

unsafe fn balance_pass(cpu: usize, push: bool) -> Moved {
    let online = crate::smp::NUM_ONLINE_CPUS.load(Relaxed).min(ncpu()).min(MAX_CPUS);
    if online < 2 {
        return Moved::default();
    }
    let online_mask: Mask = if online >= 64 { !0 } else { (1u64 << online) - 1 };
    let isolated = ISOLATED.load(Relaxed);
    let mut eligible: Mask = 0;
    for c in 0..online {
        if isolated >> c & 1 == 0 && !rt_cpu(c) {
            eligible |= 1u64 << c;
        }
    }
    let mut lv = [balance::Ring::default(); HOPS];
    let n = levels_of(cpu, online_mask, &mut lv);
    let p = Params {
        moves: azos_limits::SCHED_BALANCE_MOVES as u32,
        scan: azos_limits::SCHED_BALANCE_SCAN as u32,
    };
    let mut q = Queues { me: cpu };
    let r = if push {
        balance::push(&mut q, cpu, &lv[..n], eligible, &p)
    } else {
        balance::pull(&mut q, cpu, &lv[..n], eligible, &p)
    };
    if r.moved != 0 {
        (if push { &PUSHED } else { &PULLED }).fetch_add(r.moved, Relaxed);
        BY_HOP[(r.hop as usize).min(HOPS - 1)].fetch_add(r.moved, Relaxed);
    }
    if r.busy != 0 {
        BUSY.fetch_add(r.busy, Relaxed);
    }
    r
}

/// SCHED_ASYM_CPUS, per CPU and written by that CPU only (`to`: also cleared).
#[repr(align(64))]
struct MisfitCpu {
    /// The running task and the ticks it has held the CPU without a voluntary
    /// switch: `idx + 1 << 32 | ticks`.
    run: AtomicU64,
    /// What the tick decided: `idx + 1 << 32 | to + 1`.
    to: AtomicU64,
}
static MISFIT: [MisfitCpu; MAX_CPUS] = [const { MisfitCpu { run: AtomicU64::new(0), to: AtomicU64::new(0) } }; MAX_CPUS];
static MISFIT_MOVES: AtomicU32 = AtomicU32::new(0);

/// Runtime canaries `asym-misfit-off` (nothing is marked), `asym-misfit-rt` (the real-time filter is gone) and `asym-misfit-pinned` (the pin is ignored).
#[cfg(feature = "ktest")]
pub mod misfit_canary {
    use super::{AtomicU32, Relaxed};
    pub const OFF: u32 = 1;
    pub const RT: u32 = 2;
    pub const PINNED: u32 = 4;
    static ARMED: AtomicU32 = AtomicU32::new(0);
    pub fn arm(what: u32) {
        ARMED.fetch_or(what, Relaxed);
    }
    pub(super) fn on(what: u32) -> bool {
        ARMED.load(Relaxed) & what != 0
    }
}
#[cfg(feature = "ktest")]
static MISFIT_LAST_TID: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "ktest")]
pub fn ktest_misfit_may_move(idx: usize) -> bool {
    misfit_may_move(idx, prio_of(idx))
}
#[cfg(feature = "ktest")]
static MISFIT_WATCHED: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "ktest")]
static MISFIT_WATCHED_MOVES: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "ktest")]
pub fn misfit_watch(tid: u32) {
    MISFIT_WATCHED_MOVES.store(0, Relaxed);
    MISFIT_WATCHED.store(tid, Relaxed);
}
#[cfg(feature = "ktest")]
pub fn misfit_watched_moves() -> u32 {
    MISFIT_WATCHED_MOVES.load(Relaxed)
}
#[cfg(feature = "ktest")]
pub fn misfit_last_tid() -> u32 {
    MISFIT_LAST_TID.load(Relaxed)
}

/// Running tasks moved off a CPU too small for them.
pub fn misfit_moves() -> u32 {
    MISFIT_MOVES.load(Relaxed)
}

/// A real-time task or a pinned one never moves.
#[inline]
fn misfit_may_move(idx: usize, p: u32) -> bool {
    #[cfg(feature = "ktest")]
    let (fair, free) = (
        misfit_canary::on(misfit_canary::RT) && p < IDLE_PRIORITY,
        misfit_canary::on(misfit_canary::PINNED),
    );
    #[cfg(not(feature = "ktest"))]
    let (fair, free) = (false, false);
    (fair || is_fair(p)) && (free || unsafe { task_ref(idx) }.affinity() < 0)
}

/// True after `SCHED_MISFIT_TICKS` with a bigger CPU idle.
/// A running task cannot be taken from another CPU. Only this switch frees its context.
#[inline]
unsafe fn misfit_tick(cpu: usize, cur: usize) -> bool {
    if !(crate::topo::ASYM && azos_limits::SCHED_BALANCE) || crate::topo::class(cpu) == 0 {
        return false;
    }
    let (run, full) = crate::misfit_rule::advance(MISFIT[cpu].run.load(Relaxed), cur, azos_limits::SCHED_MISFIT_TICKS as u32);
    MISFIT[cpu].run.store(run, Relaxed);
    full && unsafe { misfit_look(cpu, cur) }
}

#[inline(never)]
unsafe fn misfit_look(cpu: usize, cur: usize) -> bool {
    #[cfg(feature = "ktest")]
    if misfit_canary::on(misfit_canary::OFF) {
        return false;
    }
    if !misfit_may_move(cur, prio_of(cur)) {
        return false;
    }
    let online = crate::smp::NUM_ONLINE_CPUS.load(Relaxed).min(ncpu()).min(MAX_CPUS);
    let mut band: Mask = 0;
    for c in 0..online {
        if unsafe { rt_cpu(c) } {
            band |= 1u64 << c;
        }
    }
    let Some(eligible) = crate::misfit_rule::eligible(cpu, online, ISOLATED.load(Relaxed), band, rt::active(cpu)) else {
        return false;
    };
    let Some(to) = balance::misfit_target(&mut Queues { me: cpu }, cpu, eligible) else {
        return false;
    };
    #[cfg(feature = "energy")]
    let Some(to) = crate::energy::misfit_verdict(cur, cpu, to, eligible) else {
        return false;
    };
    MISFIT[cpu].to.store((cur as u64 + 1) << 32 | (to as u64 + 1), Relaxed);
    true
}

/// Read once. A voluntary switch of the tracked task ends its run on this CPU; another task's, a real-time task blocking, does not.
#[inline(never)]
pub(super) unsafe fn misfit_take(cpu: usize, cur: usize, voluntary: bool) -> Option<usize> {
    let m = &MISFIT[cpu];
    let run = m.run.load(Relaxed);
    let after = crate::misfit_rule::after_switch(run, cur, voluntary);
    if after != run {
        m.run.store(after, Relaxed);
    }
    let v = m.to.load(Relaxed);
    if v == 0 {
        return None;
    }
    m.to.store(0, Relaxed);
    if v >> 32 != cur as u64 + 1 || cur >= MAX_TASKS || !misfit_may_move(cur, prio_of(cur)) {
        return None;
    }
    Some((v as u32 - 1) as usize)
}

/// `context_saving` is set, so `to` waits at the dispatch gate and writes `context.tp` itself.
pub(super) unsafe fn misfit_send(cpu: usize, idx: usize, to: usize) {
    let t = unsafe { task_mut(idx) };
    unsafe { sleep(cpu, idx) };
    t.context.tp = to as CtxReg;
    unsafe { hist_reaccount(idx) };
    t.ready_site.store(crate::task::ready_site::at(crate::task::ready_site::REBALANCE, to), Relaxed);
    if !unsafe { enqueue_remote_aware(to, idx) } {
        SCHED_ENQ_REFUSED.fetch_add(1, Relaxed);
    }
    MOVED_IN[to].fetch_add(1, Relaxed);
    MOVED_OUT[cpu].fetch_add(1, Relaxed);
    MISFIT_MOVES.fetch_add(1, Relaxed);
    #[cfg(feature = "ktest")]
    {
        MISFIT_LAST_TID.store(t.tid(), Relaxed);
        if MISFIT_WATCHED.load(Relaxed) == t.tid() {
            MISFIT_WATCHED_MOVES.fetch_add(1, Relaxed);
        }
    }
}

/// Once per `SCHED_BALANCE_INTERVAL_MS`.
#[inline]
unsafe fn balance_push(cpu: usize) {
    if !azos_limits::SCHED_BALANCE {
        return;
    }
    let t = now();
    if t < NEXT_PUSH[cpu].load(Relaxed) {
        return;
    }
    NEXT_PUSH[cpu].store(t + balance_interval(), Relaxed);
    balance_pass(cpu, true);
}

/// `usize::MAX` means none. A pull that found nothing waits `SCHED_BALANCE_INTERVAL_MS`. One that moved a task does not.
#[inline]
pub(super) unsafe fn balance_idle(cpu: usize, old: usize) {
    if !azos_limits::SCHED_BALANCE {
        return;
    }
    if PER_CPU[cpu].ready_bitmap.load(Relaxed) & (rt::LEVELS_BAND | rt::LEVELS_NONBAND) != 0 {
        return;
    }
    // A real task that keeps running is not an idle CPU.
    if old < MAX_TASKS {
        let t = task_ref(old);
        if t.state() == TaskState::Running && t.priority.load(Relaxed) < IDLE_PRIORITY {
            return;
        }
    }
    balance_idle_pull(cpu);
}

#[inline(never)]
unsafe fn balance_idle_pull(cpu: usize) {
    // No clock read unless a failed pull is waiting out its interval.
    let next = NEXT_PULL[cpu].load(Relaxed);
    if next != 0 && now() < next {
        return;
    }
    IDLE_TRIES.fetch_add(1, Relaxed);
    let r = balance_pass(cpu, false);
    if r.moved == 0 {
        IDLE_EMPTY.fetch_add(1, Relaxed);
        NEXT_PULL[cpu].store(now() + balance_interval(), Relaxed);
    } else {
        NEXT_PULL[cpu].store(0, Relaxed);
    }
}
