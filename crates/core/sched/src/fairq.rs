// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EEVDF over the fair levels' ready lists. The lists are membership. The per-hart tree is the order, and priority is a weight.
//! The running task is not in a list, but it is in the mean and a candidate of the pick. The tree adds it at the pick, not in the stored sums.
//! A task that leaves without a stored lag is placed at the `v` it had, inside the lag limit.
//! Weight and slice are decided in [`params`].

use core::cell::UnsafeCell;
use core::sync::atomic::{
    AtomicI64, AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed},
};

use crate::doorbell::{self, Cover};
use crate::eevdf_core::{self as eevdf, Avg, Choice, Ent};
#[cfg(feature = "ktest")]
use crate::eevdf_tree::Store as _;
use crate::domain::cpu_share;
use crate::domain::domain_cbs::Slice;
use crate::eevdf_groups::{Ctx, Cur, GroupEnt, Groups, Weigh, TOP};
use crate::eevdf_tree::{self, AtomicNodes, Unlink};
use crate::wake_place::{fair_wake, Look};
use crate::task::{CtxReg, TaskState, DEFAULT_PRIORITY, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

use super::balance::{self, Load, Moved, Params, Rq, Take};
use crate::topo::Mask;
use azos_sched_core::irq_time::move_stamp;
use super::{
    cpu_enqueue, cpu_enqueue_locked, cpu_queues, cpu_remove, enqueue_remote_aware, hist_reaccount, ncpu,
    prio_bucket, rt, task_mut, task_ref, CpuLockGuard, CpuLockIrqsOff, MAX_CPUS,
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
    /// Its deadline when it was last switched in: a wake or a tick leaves it the CPU until its `vruntime` passes this.
    prot: AtomicI64,
    /// Timer counts charged for runs, by every task that had this slot.
    #[cfg(feature = "ktest")]
    charged: AtomicU64,
}

/// No lag stored. Far outside the clamped range.
const NO_LAG: i64 = i64::MIN;

static SLOTS: [Slot; MAX_TASKS] = [const {
    Slot {
        vruntime: AtomicI64::new(0),
        deadline: AtomicI64::new(0),
        lag: AtomicI64::new(0),
        since: AtomicU64::new(0),
        prot: AtomicI64::new(i64::MIN),
        #[cfg(feature = "ktest")]
        charged: AtomicU64::new(0),
    }
}; MAX_TASKS];

/// Membership stays in the lists. Linked by [`place`], unlinked by [`unlink`].
/// Groups per CPU: one for each CPU share a Domain can declare.
const GROUPS: usize = cpu_share::SLOTS;
const _: () = assert!(cpu_share::UNIT == eevdf::NICE_0_WEIGHT);

struct QueueCell(UnsafeCell<Groups<GROUPS>>);

// SAFETY: a CPU's queue is reached only through [`queue`], which takes the token of `CPU_LOCKS[cpu]`.
unsafe impl Sync for QueueCell {}

static QUEUES: [QueueCell; MAX_CPUS] = {
    let mut t = [const { QueueCell(UnsafeCell::new(Groups::new(0, 0, 0))) }; MAX_CPUS];
    let mut cpu = 0;
    while cpu < MAX_CPUS {
        t[cpu] = QueueCell(UnsafeCell::new(Groups::new(cpu as u32, MAX_CPUS as u32, MAX_TASKS + cpu * GROUPS)));
        cpu += 1;
    }
    t
};

type Nodes = AtomicNodes<{ MAX_TASKS + MAX_CPUS * GROUPS }>;

/// One node per task, which is on one queue at a time, then one per CPU and group.
static NODES: AtomicNodes<{ MAX_TASKS + MAX_CPUS * GROUPS }> = AtomicNodes::new();

static GROUP_ENTS: [[GroupEnt; GROUPS]; MAX_CPUS] = [const { [const { GroupEnt::new() }; GROUPS] }; MAX_CPUS];

/// The queue of the CPU whose lock `h` proves, for as long as `h` is lent.
#[inline(always)]
fn queue<'q>(h: &'q mut CpuHeld<'_>) -> &'q mut Groups<GROUPS> {
    // SAFETY: the token is the exclusion `QueueCell` relies on, and it stays borrowed while the reference lives.
    unsafe { &mut *QUEUES[h.cpu()].0.get() }
}

/// Proof that this hart holds `CPU_LOCKS[cpu]` while it lives. Minted from a guard and borrowed from it, so it cannot outlive the lock,
/// or assumed by an entry whose caller holds the lock. [`CpuHeld::re`] lends a callee a shorter one and keeps the lender's borrows out
/// meanwhile. A `usize` at run time, passed as the index was.
struct CpuHeld<'g> {
    cpu: usize,
    _lock: core::marker::PhantomData<&'g mut ()>,
}

impl CpuHeld<'_> {
    #[inline(always)]
    fn cpu(&self) -> usize {
        self.cpu
    }

    #[inline(always)]
    fn re(&mut self) -> CpuHeld<'_> {
        CpuHeld { cpu: self.cpu, _lock: core::marker::PhantomData }
    }

    /// # Safety
    /// This hart holds `CPU_LOCKS[cpu]` while the token lives, and nothing borrowed through another token for `cpu` is live while this
    /// one is used.
    #[inline(always)]
    unsafe fn assume<'g>(cpu: usize) -> CpuHeld<'g> {
        #[cfg(feature = "ktest")]
        if super::CPU_LOCKS[cpu].load(Relaxed) == 0 {
            UNHELD.fetch_add(1, Relaxed);
        }
        CpuHeld { cpu, _lock: core::marker::PhantomData }
    }
}

impl CpuLockGuard {
    #[inline(always)]
    fn held(&mut self) -> CpuHeld<'_> {
        CpuHeld { cpu: self.cpu(), _lock: core::marker::PhantomData }
    }
}

impl CpuLockIrqsOff {
    #[inline(always)]
    fn held(&mut self) -> CpuHeld<'_> {
        CpuHeld { cpu: self.cpu(), _lock: core::marker::PhantomData }
    }
}

/// Tokens assumed for a CPU whose lock nobody held. Counted in ktest builds only: a release build reads no lock word for a token.
#[cfg(feature = "ktest")]
static UNHELD: AtomicU32 = AtomicU32::new(0);

/// The group whose member runs on each CPU.
static RUN_GROUP: [core::sync::atomic::AtomicUsize; MAX_CPUS] = [const { core::sync::atomic::AtomicUsize::new(TOP) }; MAX_CPUS];

fn weigh(g: usize) -> Weigh {
    let (weight, holder) = cpu_share::weigh(g);
    Weigh { weight, holder }
}

#[inline(always)]
fn ctx(cpu: usize) -> Ctx<'static, Nodes, GROUPS, fn(usize) -> Weigh> {
    Ctx { nodes: &NODES, ents: &GROUP_ENTS[cpu], weigh, slice: SLICE, tick: tick_len(), level: DEFAULT_PRIORITY, run: &RUN_GROUP[cpu] }
}

static CANARY_SHARES_FLAT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `domain-share-flat` runtime canary (boot only): a declared CPU share is ignored, every task competes for itself.
pub fn canary_domain_share_flat() {
    CANARY_SHARES_FLAT.store(true, Relaxed);
}

/// The group `idx` competes in: its Domain's CPU share. A task somebody waits for competes for itself, whatever its Domain is owed.
#[inline(always)]
fn group_of(idx: usize) -> usize {
    if GROUPS == 0 || cpu_share::none_held() || super::classes::waited_for(idx) || CANARY_SHARES_FLAT.load(Relaxed) {
        return TOP;
    }
    crate::domain::share_of(task_ref(idx).domain()).unwrap_or(TOP)
}

const fn slice_counts(us: u64) -> u64 {
    azos_time::TIMER_FREQ * us / 1_000_000
}

/// The fair slice in timer counts (`FAIR_SLICE_US`).
const SLICE: u64 = slice_counts(azos_limits::FAIR_SLICE_US);

/// The slice of each QoS hint, by its number.
const SLICES: [u64; crate::sc::QOS_LEVELS] = [
    SLICE,
    slice_counts(azos_limits::FAIR_SLICE_LATENCY_US),
    slice_counts(azos_limits::FAIR_SLICE_THROUGHPUT_US),
    slice_counts(azos_limits::FAIR_SLICE_BACKGROUND_US),
];
const _: () = assert!(
    crate::sc::QOS_DEFAULT == 0 && crate::sc::QOS_LATENCY == 1 && crate::sc::QOS_THROUGHPUT == 2 && crate::sc::QOS_BACKGROUND == 3,
    "SLICES is indexed by the QoS hint"
);

#[inline(always)]
pub fn is_fair(prio: u32) -> bool {
    prio >= RT_PRIORITY_THRESHOLD && prio < IDLE_PRIORITY
}

#[inline(always)]
fn prio_of(idx: usize) -> u32 {
    prio_bucket(task_ref(idx).priority.load(Relaxed)) as u32
}

#[inline(always)]
fn now() -> u64 {
    azos_time::now() | 1
}

/// What a CPU draws from a Domain's ceiling at once, in timer counts.
const CAP_SLICE: u64 = slice_counts(azos_limits::SCHED_DOMAIN_CAP_SLICE_US);

/// Per CPU and group: the drawn part of the Domain's budget.
static CAP_LEFT: [[Slice; GROUPS]; MAX_CPUS] = [const { [const { Slice::new() }; GROUPS] }; MAX_CPUS];
/// When the first of the groups held back on each CPU has budget again. `u64::MAX`: none is held back.
static REFILL_AT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(u64::MAX) }; MAX_CPUS];
/// The fair tasks waiting on each CPU all wait for budget: it may take other work.
static ONLY_HELD: [core::sync::atomic::AtomicBool; MAX_CPUS] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CPUS];

static CANARY_CAP_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CANARY_CAP_HOLDS_OWNER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CANARY_CAP_BILLS_RESV: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `domain-cap-bills-reservation` runtime canary (boot only): what a reservation at a fair level runs is billed to its Domain's
/// ceiling.
pub fn canary_domain_cap_bills_reservation() {
    CANARY_CAP_BILLS_RESV.store(true, Relaxed);
}

/// Arm the `domain-cap-off` runtime canary (boot only): a Domain past its CPU ceiling runs on.
pub fn canary_domain_cap_off() {
    CANARY_CAP_OFF.store(true, Relaxed);
}

/// Whether a ceiling applies to anybody. The canary turns off every step here at once: a slice spent and never drawn would arm the timer
/// one count ahead for good.
fn any_capped() -> bool {
    cpu_share::any_capped() && !CANARY_CAP_OFF.load(Relaxed)
}

/// Arm the `domain-cap-holds-owner` runtime canary (boot only): a task somebody comes to wait for stays held back with its Domain.
pub fn canary_domain_cap_holds_owner() {
    CANARY_CAP_HOLDS_OWNER.store(true, Relaxed);
}

/// The scheduler tick in timer counts: the floor of the lag limit.
#[inline]
fn tick_len() -> u64 {
    azos_time::TIMER_FREQ / azos_time::sched_hz_get().max(1)
}

/// Two-task wait at this kernel's placement settings and the hart's periodic timer interval.
pub fn peer_wait_bound(pick_period: u64) -> u64 {
    let held = if azos_limits::SCHED_FAIR_WAKE_PREEMPT { SLICE } else { 0 };
    eevdf::peer_wait_bound(SLICE, tick_len(), pick_period).saturating_add(held)
}

static CANARY_HINT_WEIGHS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `qos-hint-weighs` runtime canary (boot only): a latency hint also quadruples the weight.
pub fn canary_qos_hint_weighs() {
    CANARY_HINT_WEIGHS.store(true, Relaxed);
}

/// The priority's weight, and the slice of the task's QoS hint.
#[inline]
fn params(idx: usize, prio: u32) -> (u32, u64) {
    let qos = crate::classes::sc_of(idx).map_or(crate::sc::QOS_DEFAULT, |sc| sc.qos());
    let mut weight = eevdf::weight_of_prio(prio, DEFAULT_PRIORITY);
    if azos_limits::CANARY_RUNTIME && qos == crate::sc::QOS_LATENCY && CANARY_HINT_WEIGHS.load(Relaxed) {
        weight *= 4;
    }
    eevdf::hinted(weight, qos, &SLICES)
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
        s.prot.store(i64::MIN, Relaxed);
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
fn cur_cand(cpu: usize) -> Option<Cur> {
    // percpu-hint: the caller holds CPU_LOCKS[cpu] (lock_irqsave): interrupts are off
    if cpu != crate::smp::current_cpu_id() {
        return None;
    }
    let idx = PER_CPU[cpu].current_idx.load(Relaxed);
    if idx >= MAX_TASKS {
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
    Some(Cur { idx, ent: ent(idx, p), group: group_of(idx), behind: 0 })
}

/// Charged up to now: the owner charges only at its own tick, so stored `v` is up to a tick behind.
/// Read without that CPU's lock. A stale index moves a placement by about a lag limit.
fn remote_cur(cpu: usize) -> Option<Cur> {
    let idx = PER_CPU[cpu].current_idx.load(Relaxed);
    if idx >= MAX_TASKS || !TASK_VALID[idx].load(Relaxed) {
        return None;
    }
    let t = task_ref(idx);
    let p = prio_of(idx);
    if !is_fair(p) || t.state() != TaskState::Running || t.queued.load(Relaxed) || rt::reserved_here(cpu, idx) {
        return None;
    }
    let mut e = ent(idx, p);
    let since = SLOTS[idx].since.load(Relaxed);
    let behind = if since != 0 { super::irq_time::task_now(cpu, now()).saturating_sub(since) } else { 0 };
    if behind != 0 {
        eevdf::charge(&mut e, behind);
    }
    Some(Cur { idx, ent: e, group: group_of(idx), behind })
}

/// The running task of `cpu`, if it is a fair one. It counts on every CPU, not only this one: a mean over the queue alone left a task
/// that joined an idle CPU at `v` 0 ahead of everyone woken onto it. Caller holds `CPU_LOCKS[cpu]`.
fn running(cpu: usize) -> Option<Cur> {
    // percpu-hint: the caller holds CPU_LOCKS[cpu] (lock_irqsave): interrupts are off
    if cpu == crate::smp::current_cpu_id() { cur_cand(cpu) } else { remote_cur(cpu) }
}

/// [`running`] for a group that joins or leaves the CPU's tree. Nothing to read without groups. Caller holds `CPU_LOCKS[cpu]`.
#[inline(always)]
fn group_peer(cpu: usize) -> Option<Cur> {
    if GROUPS != 0 { running(cpu) } else { None }
}

/// The mean `idx` competes against on `cpu`: the queued fair tasks of its group, reservations left out, and the running one.
fn others(mut h: CpuHeld<'_>, idx: usize) -> Avg {
    let cpu = h.cpu();
    queue(&mut h).others(&ctx(cpu), group_of(idx), Some(idx), running(cpu).as_ref())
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
    // SAFETY: the dispatch calls with `CPU_LOCKS[cpu]` held.
    let mut h = unsafe { CpuHeld::assume(cpu) };
    let cur = if with_running { cur_cand(cpu) } else { None };
    let (tries, exhausted) = match cur {
        Some(_) => (eevdf_tree::TAKE_TRIES, Choice::Cur),
        None => (queue(&mut h).len(&ctx(cpu)) + 1, Choice::Empty),
    };
    let checked = !cfg!(feature = "eevdf-take-unchecked-canary");
    let choice = eevdf_tree::take(
        tries,
        exhausted,
        &mut h,
        |h| loop {
            let pick = queue(h).pick(&ctx(cpu), cur.as_ref());
            // Each turn holds one group back.
            match pick {
                Choice::Task(idx) if GROUPS != 0 && any_capped() && group_of(idx) != TOP => {
                    if funded(h.re(), group_of(idx), cur.as_ref()) {
                        break pick;
                    }
                }
                _ => break pick,
            }
        },
        |h, idx| {
            if checked && rt::reserved_here(cpu, idx) {
                return false;
            }
            queue(h).while_picking(true);
            // SAFETY: `h` is the lock the lists need; no borrow of the queue lives across the call, which comes back to `unlink`.
            let got = unsafe { cpu_remove(cpu, idx) };
            queue(h).while_picking(false);
            got
        },
        |h, idx| {
            if !checked {
                return;
            }
            queue(h).unlink(&ctx(cpu), idx, cur.as_ref());
            TREE_RECOVERED.fetch_add(1, Relaxed);
            let t = task_ref(idx);
            if t.state() == TaskState::Ready && !t.queued.load(Acquire) {
                unsafe { cpu_enqueue(cpu, idx) };
            }
        },
    );
    if GROUPS != 0 {
        ONLY_HELD[cpu].store(matches!(choice, Choice::Empty) && !queue(&mut h).is_empty(&ctx(cpu)), Relaxed);
    }
    match choice {
        Choice::Empty => Fair::Empty,
        Choice::Cur => Fair::Keep,
        Choice::Task(idx) => Fair::Task(idx),
    }
}

/// Own hart, interrupts masked.
fn update_curr(cpu: usize, idx: usize, prio: u32) {
    let t = super::irq_time::task_now(cpu, now());
    let s = &SLOTS[idx];
    // It joined the fair class while running. Only a task that is not running can be queued elsewhere.
    if s.since.load(Relaxed) == 0 && task_ref(idx).state() == TaskState::Running {
        s.since.store(t, Relaxed);
        return;
    }
    let Some(since) = move_stamp(&s.since, |_| t) else { return };
    if t > since {
        charge_ran(cpu, idx, prio, t - since);
    }
}

/// `idx` ran on this hart for `dt`: it pays, and its group if it is in one. A reservation at a fair level ran as a deadline task, outside
/// its group and its Domain's ceiling.
fn charge_ran(cpu: usize, idx: usize, prio: u32, dt: u64) {
    #[cfg(feature = "ktest")]
    SLOTS[idx].charged.fetch_add(dt, Relaxed);
    let mut e = ent(idx, prio);
    eevdf::charge(&mut e, dt);
    store(idx, &e);
    if GROUPS != 0 && (CANARY_CAP_BILLS_RESV.load(Relaxed) || !rt::reserved_here(cpu, idx)) {
        ctx(cpu).charge(group_of(idx), dt);
        if any_capped() {
            // The Domain pays for a task that runs outside its group too: it is owed back from the next budget.
            if let Some(g) = crate::domain::share_of(task_ref(idx).domain()) {
                CAP_LEFT[cpu][g].spend(dt);
            }
        }
    }
}

/// May group `g` run on the CPU of `h`? If not it is held back until the ceiling's next budget.
fn funded(mut h: CpuHeld<'_>, g: usize, cur: Option<&Cur>) -> bool {
    let cpu = h.cpu();
    match CAP_LEFT[cpu][g].fund(cpu_share::pool(g), cpu_share::weigh(g).1, now(), CAP_SLICE) {
        Ok(()) => true,
        Err(at) => {
            REFILL_AT[cpu].fetch_min(at, Relaxed);
            queue(&mut h).hold_back(&ctx(cpu), g, cur);
            false
        }
    }
}

/// Own hart, interrupts masked, before a pass or a tick decides: groups whose budget is due compete again, and the running task's group
/// draws its next slice. Whether the running task must leave because there is none.
pub(super) fn out_of_budget(cpu: usize) -> bool {
    if GROUPS == 0 || !(any_capped() || REFILL_AT[cpu].load(Relaxed) != u64::MAX) {
        return false;
    }
    let mut lock = CpuLockIrqsOff::acquire(cpu);
    let mut h = lock.held();
    let cur = cur_cand(cpu);
    if now() >= REFILL_AT[cpu].load(Relaxed) {
        REFILL_AT[cpu].store(u64::MAX, Relaxed);
        for g in 0..GROUPS {
            if queue(&mut h).is_held(g) && funded(h.re(), g, cur.as_ref()) {
                queue(&mut h).release(&ctx(cpu), g, cur.as_ref());
            }
        }
    }
    match &cur {
        Some(c) if c.group != TOP => queue(&mut h).is_held(c.group) || !funded(h, c.group, Some(c)),
        _ => false,
    }
}

/// When `cpu` must look at its ceilings again if `next` runs: its Domain's slice ends, or a group held back has budget. `u64::MAX`: never.
pub(super) fn budget_instant(cpu: usize, next: usize) -> u64 {
    if GROUPS == 0 {
        return u64::MAX;
    }
    let refill = REFILL_AT[cpu].load(Relaxed);
    if !any_capped() || next >= MAX_TASKS || !is_fair(prio_of(next)) || rt::reserved_here(cpu, next) {
        return refill;
    }
    let g = group_of(next);
    if g == TOP || !cpu_share::pool(g).capped() {
        return refill;
    }
    refill.min(now().saturating_add(CAP_LEFT[cpu][g].left().max(1)))
}

/// `g` may have no task left on the CPU of `h`: what it drew and did not use goes back.
fn give_back(mut h: CpuHeld<'_>, g: usize) {
    let cpu = h.cpu();
    if GROUPS != 0 && g != TOP && any_capped() && queue(&mut h).vacant(&ctx(cpu), g) {
        CAP_LEFT[cpu][g].give_back(cpu_share::pool(g), now());
    }
}

/// Somebody waits for `idx`, or no longer does: queued, it moves between its Domain's group and the CPU's own queue, where no ceiling
/// holds it back. Running or blocked, its next queueing does it.
pub(super) fn regroup(idx: usize) {
    if GROUPS == 0
        || cpu_share::none_held()
        || CANARY_CAP_HOLDS_OWNER.load(Relaxed)
        || task_ref(idx).state() != TaskState::Ready
        || !is_fair(prio_of(idx))
    {
        return;
    }
    // SAFETY: takes each CPU's lock in turn, as a priority change does.
    unsafe {
        if let Some(cpu) = super::cpu_remove_anywhere(idx) {
            if !cpu_enqueue_locked::<false>(cpu, idx) {
                SCHED_ENQ_REFUSED.fetch_add(1, Relaxed);
            }
        }
    }
}

/// An interrupt came while `idx` ran: its time is not the task's.
pub(super) fn interrupted(idx: usize, left: &azos_sched_core::irq_time::Left) {
    if let Some(s) = SLOTS.get(idx) {
        let _ = move_stamp(&s.since, |since| left.past(since));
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
    update_curr(cpu, cur, p);
    // Counted on every tick of the running task, also when a better class takes the CPU at it: real-time work beside a fair task makes it more of a misfit.
    if crate::misfit_rule::tick_yields(better_class, || unsafe { misfit_tick(cpu, cur) }) {
        return true;
    }
    if out_of_budget(cpu) {
        return true;
    }
    let bm = PER_CPU[cpu].ready_bitmap.load(Relaxed);
    if bm & rt::LEVELS_NONBAND == 0 {
        return false;
    }
    // Before the pick, so the pick sees what another CPU took.
    unsafe { balance_push(cpu) };
    let mut lock = CpuLockGuard::acquire(cpu);
    let mut h = lock.held();
    let cur = cur_cand(cpu);
    let pick = queue(&mut h).pick(&ctx(cpu), cur.as_ref());
    match pick {
        Choice::Task(c) => match &cur {
            Some(cur) if azos_limits::SCHED_FAIR_WAKE_PREEMPT => beats(h, cur, c),
            _ => true,
        },
        _ => false,
    }
}

/// The one rule of a fair wake and of the tick: does queued `cand` take the CPU of `h` from the running `cur`?
fn beats(mut h: CpuHeld<'_>, cur: &Cur, cand: usize) -> bool {
    let cpu = h.cpu();
    let e = ent(cand, prio_of(cand));
    queue(&mut h).beats(&ctx(cpu), cur, SLOTS[cur.idx].prot.load(Relaxed), &e, group_of(cand))
}

static CANARY_FAIR_WAKE_NEVER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `fair-wake-preempt` runtime canary (boot only): a fair wake never takes the CPU from the running fair task.
pub fn canary_fair_wake_preempt() {
    CANARY_FAIR_WAKE_NEVER.store(true, Relaxed);
}

/// `idx` was just queued on `cpu`, the calling hart, which runs the fair task `cur`: is the debt owed now, as the tick would pay it?
/// Takes `CPU_LOCKS[cpu]`: the mean is the tree's, and another hart may be queueing here.
/// When it is not owed the slice end is programmed, since `cur` may have been dispatched alone.
pub(super) fn wake_preempts(cpu: usize, cur: usize, idx: usize) -> bool {
    if !azos_limits::SCHED_FAIR_WAKE_PREEMPT || CANARY_FAIR_WAKE_NEVER.load(Relaxed) {
        return false;
    }
    let mut lock = CpuLockGuard::acquire(cpu);
    let mut h = lock.held();
    if !cur_cand(cpu).is_some_and(|r| r.idx == cur) {
        return false;
    }
    // The tick has not charged the runner since it last ran: its virtual runtime is behind by up to a tick.
    update_curr(cpu, cur, prio_of(cur));
    let Some(runner) = cur_cand(cpu).filter(|r| r.idx == cur) else { return false };
    queue(&mut h).settle(&ctx(cpu), runner.group, Some(&runner));
    if beats(h, &runner, idx) {
        return true;
    }
    cover_current(cpu, cur);
    false
}

/// Whether each CPU's timer already covers a fair wake that does not take the CPU.
static COVER: [Cover; MAX_CPUS] = [const { Cover::new() }; MAX_CPUS];

/// Own hart, interrupts masked, before the pick.
#[inline(always)]
pub(super) fn lower_cover(cpu: usize) {
    COVER[cpu].lower();
}

/// Own hart, interrupts masked, once `slice_end` was given to the timer. `u64::MAX`: nothing was.
#[inline(always)]
pub(super) fn raise_cover(cpu: usize, slice_end: u64) {
    if slice_end != u64::MAX {
        COVER[cpu].raise();
    }
}

/// `cur` keeps this hart: program the end of its slice if another fair task waits. Interrupts masked.
#[inline]
pub(super) fn cover_current(cpu: usize, cur: usize) {
    let end = slice_end(cpu, cur);
    let at = end.min(budget_instant(cpu, cur));
    if at != u64::MAX {
        azos_time::arm_if_earlier(at);
    }
    raise_cover(cpu, end);
}

static CANARY_RING_ALWAYS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `doorbell-every-wake` runtime canary (boot only): every enqueue on another CPU rings it.
pub fn canary_doorbell_every_wake() {
    CANARY_RING_ALWAYS.store(true, Relaxed);
}

/// `idx` was just queued on `cpu`, another hart: does its doorbell have to ring? Caller holds `CPU_LOCKS[cpu]`.
/// Not for a fair task that does not take the CPU from a fair one whose slice end is programmed: that interrupt runs the same rule.
#[inline]
pub(super) unsafe fn must_ring(cpu: usize, idx: usize) -> bool {
    if !(azos_limits::SCHED_FAIR_SLICE_TIMER && azos_limits::SCHED_FAIR_WAKE_PREEMPT) || CANARY_RING_ALWAYS.load(Relaxed) {
        return true;
    }
    let target = doorbell::Target {
        covered: COVER[cpu].is_up(),
        tickless: super::tickless(cpu),
        core_scheduled: !super::core_smt(cpu).is_empty(),
    };
    // SAFETY: the waker calls with `CPU_LOCKS[cpu]` held.
    let h = unsafe { CpuHeld::assume(cpu) };
    doorbell::must_ring(target, is_fair(prio_of(idx)) && !rt::reserved_here(cpu, idx), || {
        // `None`: not a fair task any more.
        remote_cur(cpu).is_none_or(|cur| beats(h, &cur, idx))
    })
}

/// A yield moves the deadline a slice on so the next eligible task is not passed over.
pub(super) unsafe fn begin(cpu: usize, voluntary: bool) {
    let idx = PER_CPU[cpu].current_idx.load(Relaxed);
    if idx >= MAX_TASKS {
        return;
    }
    let t = task_ref(idx);
    let p = prio_of(idx);
    let st = t.state();
    if !is_fair(p) || st == TaskState::Zombie {
        return;
    }
    update_curr(cpu, idx, p);
    if voluntary && st == TaskState::Running {
        let mut e = ent(idx, p);
        eevdf::yield_now(&mut e);
        store(idx, &e);
        if GROUPS != 0 {
            let mut lock = CpuLockIrqsOff::acquire(cpu);
            queue(&mut lock.held()).yielded(&ctx(cpu), group_of(idx));
        }
    }
}

/// Own hart, interrupts masked: every step here is an atomic or takes its own lock.
#[inline]
pub(super) fn on_switch(cpu: usize, prev: usize, next: usize) {
    let prev_fair = prev < MAX_TASKS && is_fair(prio_of(prev));
    let next_fair = next < MAX_TASKS && is_fair(prio_of(next));
    if prev_fair || next_fair {
        let t = now();
        if prev_fair {
            let since = SLOTS[prev].since.swap(0, Relaxed);
            let at = super::irq_time::task_now(cpu, t);
            if since != 0 && at > since {
                charge_ran(cpu, prev, prio_of(prev), at - since);
            }
        }
        if next_fair {
            SLOTS[next].since.store(t, Relaxed);
            SLOTS[next].prot.store(SLOTS[next].deadline.load(Relaxed), Relaxed);
        }
    }
    if GROUPS != 0 {
        switch_group(cpu, next, next_fair);
    }
}

/// The group of `next` runs from now on. Every dispatch comes through here, the direct IPC hand-off included, which no pick saw.
#[inline]
fn switch_group(cpu: usize, next: usize, next_fair: bool) {
    let g = if next_fair && !rt::reserved_here(cpu, next) { group_of(next) } else { TOP };
    if ctx(cpu).run() == g {
        return;
    }
    let mut lock = CpuLockIrqsOff::acquire(cpu);
    let mut h = lock.held();
    let cur = next_fair.then(|| Cur { idx: next, ent: ent(next, prio_of(next)), group: g, behind: 0 });
    let was = ctx(cpu).run();
    queue(&mut h).settle(&ctx(cpu), g, cur.as_ref());
    give_back(h, was);
}

/// When the slice of `next`, dispatched on `cpu`, is due, for the dispatch tail to arm. `u64::MAX`: no timer (Kconfig off, a task that is
/// not fair, a reservation, or no other fair task queued).
pub(super) fn slice_end(cpu: usize, next: usize) -> u64 {
    if !azos_limits::SCHED_FAIR_SLICE_TIMER || next >= MAX_TASKS || CANARY_SLICE_TIMER_OFF.load(Relaxed) {
        return u64::MAX;
    }
    let p = prio_of(next);
    if !is_fair(p) || rt::reserved_here(cpu, next) {
        return u64::MAX;
    }
    let contested = PER_CPU[cpu].ready_bitmap.load(Relaxed) & rt::LEVELS_NONBAND != 0;
    let left = ctx(cpu).slice_left(group_of(next), &ent(next, p));
    eevdf::slice_end(now(), left, contested)
}

static CANARY_SLICE_TIMER_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `slice-timer-off` runtime canary (boot only): no dispatch arms the end of a fair slice.
pub fn canary_slice_timer_off() {
    CANARY_SLICE_TIMER_OFF.store(true, Relaxed);
}

pub(super) unsafe fn sleep(cpu: usize, idx: usize) {
    let p = prio_of(idx);
    if !is_fair(p) {
        return;
    }
    #[cfg(not(feature = "cpu-token-unheld-canary"))]
    let mut lock = CpuLockIrqsOff::acquire(cpu);
    #[cfg(not(feature = "cpu-token-unheld-canary"))]
    let h = lock.held();
    // SAFETY: none; the gate canary reaches the queue without its lock, as a site that forgot it would, and the token count shows it.
    #[cfg(feature = "cpu-token-unheld-canary")]
    let h = unsafe { CpuHeld::assume(cpu) };
    let o = others(h, idx);
    let lag = eevdf::lag_on_sleep(&o, &ent(idx, p), tick_len());
    SLOTS[idx].lag.store(lag, Relaxed);
}

/// Caller holds `CPU_LOCKS[cpu]`.
pub(super) unsafe fn left(cpu: usize, idx: usize) {
    // SAFETY: the caller's contract.
    left_held(unsafe { CpuHeld::assume(cpu) }, idx);
}

fn left_held(h: CpuHeld<'_>, idx: usize) {
    let p = prio_of(idx);
    if !is_fair(p) {
        return;
    }
    let o = others(h, idx);
    let lag = eevdf::lag_on_sleep(&o, &ent(idx, p), tick_len());
    SLOTS[idx].lag.store(lag, Relaxed);
}

/// `requeue` keeps `v` and the deadline. Any other enqueue is placed by its lag.
/// `bucket` is the list it joins: `priority` can move, and the tree must name the same list or a node outlives its entry.
/// `eevdf-charge-queued-canary`: the switch charges a task still being timed, behind the node's back.
#[inline(never)]
pub(super) unsafe fn place(cpu: usize, idx: usize, requeue: bool, bucket: usize) -> bool {
    // SAFETY: every enqueue calls with `CPU_LOCKS[cpu]` held.
    let mut h = unsafe { CpuHeld::assume(cpu) };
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
        let o = others(h.re(), idx);
        let lag = SLOTS[idx].lag.swap(NO_LAG, Relaxed);
        eevdf::place_wake(&o, &mut e, (lag != NO_LAG).then_some(lag), tick_len());
        store(idx, &e);
    }
    if !rt::reserved_here(cpu, idx) && !queue(&mut h).insert(&ctx(cpu), idx, &e, p, group_of(idx), group_peer(cpu).as_ref()) {
        tree_refusal(cpu, idx);
        return false;
    }
    true
}

#[inline(never)]
pub(super) unsafe fn unlink(cpu: usize, idx: usize) {
    // SAFETY: every removal calls with `CPU_LOCKS[cpu]` held.
    let mut h = unsafe { CpuHeld::assume(cpu) };
    if queue(&mut h).unlink(&ctx(cpu), idx, group_peer(cpu).as_ref()) == Unlink::Foreign {
        tree_refusal(cpu, idx);
    }
    if GROUPS != 0 {
        give_back(h, crate::domain::share_of(task_ref(idx).domain()).unwrap_or(TOP));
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
        let mut lock = CpuLockGuard::acquire(cpu);
        queue(&mut lock.held()).check(&ctx(cpu))?;
        // SAFETY: the guard is the lock the lists need.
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
    let mut lock = CpuLockGuard::acquire(cpu);
    let mut listed = 0;
    // SAFETY: the guard is the lock the lists need.
    for (idx, _) in unsafe { members(cpu) } {
        listed += 1;
        if NODES.node(idx).weight == 0 {
            return Err("a listed fair task has no node");
        }
    }
    if listed != queue(&mut lock.held()).len(&ctx(cpu)) {
        return Err("the tree and the lists hold different numbers of tasks");
    }
    if UNHELD.load(Relaxed) != 0 {
        return Err("a fair queue was reached through a token whose CPU lock nobody held");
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
static ISOLATED: azos_percpu::AtomicCpuMask = azos_percpu::AtomicCpuMask::new();

/// The topology's `isolcpus`: bit n is CPU n. After the topology is installed, before the first balancing pass.
/// Returns the bits of CPUs this kernel cannot have, which isolate nothing: the caller says so.
/// Called once at boot with or without a topology (0: none), since RCU_NOCBS_CPUS alone may name every CPU.
pub fn set_isolated_cpus(mask: u64) -> u64 {
    let kept = keep_one_cpu(mask);
    azos_sync::qsbr::keep_for_system(kept);
    let mask = kept.map_or(mask, |c| mask & !(1u64 << c));
    let cpus = Mask::from_low(mask);
    ISOLATED.store(&cpus);
    // Kconfig NOHZ_FULL: the same CPUs may stop their tick.
    crate::scheduler::nohz_publish(&cpus);
    mask & !cpus.low_word()
}

/// Kconfig SCHED_ALL_RT_REFUSE: when RCU_NOCBS_CPUS and `isolcpus` name every possible CPU, the lowest one
/// leaves them, so the system's own tasks and fair balancing have a CPU. Every boot that does this says so.
fn keep_one_cpu(isolcpus: u64) -> Option<usize> {
    let rt = azos_sync::qsbr::NOCBS_CPUS | isolcpus as usize;
    let azos_sync::qsbr_core::AllRtPlan::Kept(kept) = azos_sync::qsbr::all_rt_plan(rt) else { return None };
    azos_records::kwarn!("[SCHED] every CPU is real-time (RCU_NOCBS_CPUS {:#x}, isolcpus {:#x}): CPU {} kept for the \
                          system (SCHED_ALL_RT_REFUSE)", azos_sync::qsbr::NOCBS_CPUS, isolcpus, kept);
    Some(kept)
}

/// Energy-aware wake placement leaves them out, and hotplug refuses to take one offline.
#[inline]
pub(super) fn isolated_cpus() -> Mask {
    ISOLATED.load()
}

#[inline]
pub(super) fn is_isolated(cpu: usize) -> bool {
    ISOLATED.test(cpu)
}

/// Out of balancing and of energy-aware placement, as sender and receiver: a band task runs or waits here, or a reservation is being charged.
/// Read unlocked: a stale answer moves one task, once. An admission alone does not count: the fair class loses its density, not the hart.
#[inline]
pub(super) fn band_here(cpu: usize) -> bool {
    if rt::busy(cpu) || PER_CPU[cpu].ready_bitmap.load(Relaxed) & rt::LEVELS_BAND != 0 {
        return true;
    }
    let cur = PER_CPU[cpu].current_idx.load(Relaxed);
    cur < MAX_TASKS && task_ref(cur).priority.load(Relaxed) < RT_PRIORITY_THRESHOLD
}

/// [`band_here`], or an admitted reservation or declaration: what a hart must not hold to stop (hotplug, profiler sampling).
#[inline]
pub(super) fn rt_cpu(cpu: usize) -> bool {
    rt::active(cpu) || band_here(cpu)
}

#[cfg(feature = "ktest")]
pub fn ktest_band_here(cpu: usize) -> bool {
    cpu < MAX_CPUS && band_here(cpu)
}

/// Timer counts the tasks of slot `idx` were charged for runs. The run in progress is in it up to the last tick.
#[cfg(feature = "ktest")]
pub fn ktest_charged(idx: usize) -> u64 {
    SLOTS.get(idx).map_or(0, |s| s.charged.load(Relaxed))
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

/// The weights of the fair tasks queued and running on `cpu`. Read unlocked: a stale answer places or moves one task, once.
fn fair_weight(cpu: usize) -> u32 {
    let mut w = 0u32;
    let mut levels = PER_CPU[cpu].ready_bitmap.load(Relaxed) & rt::LEVELS_NONBAND;
    while levels != 0 {
        let l = levels.trailing_zeros() as usize;
        levels &= levels - 1;
        w = w.saturating_add(
            (cpu_queues(cpu)[l].count() as u32).saturating_mul(eevdf::weight_of_prio(l as u32, DEFAULT_PRIORITY)),
        );
    }
    let cur = PER_CPU[cpu].current_idx.load(Relaxed);
    if cur < MAX_TASKS {
        let p = prio_of(cur);
        if is_fair(p) && task_ref(cur).state() == TaskState::Running {
            w = w.saturating_add(eevdf::weight_of_prio(p, DEFAULT_PRIORITY));
        }
    }
    w
}

static CANARY_PLACE_BY_RESIDENTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `wake-place-by-residents` runtime canary (boot only): a fair wake goes where the fewest tasks live, asleep or not.
pub fn canary_wake_place_by_residents() {
    CANARY_PLACE_BY_RESIDENTS.store(true, Relaxed);
}

/// What `cpu` is doing, for the placement of a fair task that wakes.
#[inline(always)]
pub(super) fn look_at(cpu: usize) -> Look {
    match fair_weight(cpu) {
        _ if band_here(cpu) || is_isolated(cpu) => Look::Band,
        0 if super::no_wake_pending(cpu) => Look::Idle,
        w => Look::Fair(w),
    }
}

/// The CPU for an unpinned fair task that wakes and last ran on `prev` ([`fair_wake`]). `None`: the load of every CPU decides.
/// Not where CPUs differ in capacity: there the biggest free one is the answer, or the misfit move would undo the placement.
pub(super) fn wake_cpu(prev: usize) -> Option<usize> {
    let online = crate::smp::NUM_ONLINE_CPUS.load(Acquire).min(ncpu()).min(MAX_CPUS);
    if azos_limits::SCHED_WAKE_SCAN == 0 || online < 2 || (crate::topo::ASYM && crate::topo::differs()) || CANARY_PLACE_BY_RESIDENTS.load(Relaxed) {
        return None;
    }
    let llc = crate::topo::mask(crate::topo::Level::Llc, prev);
    fair_wake(prev, online, azos_limits::SCHED_WAKE_SCAN as usize, |c| (llc.is_empty() || llc.test(c)) && !is_isolated(c), look_at)
}

/// `reserved` is each CPU's admitted real-time density, read once for the pass.
struct Queues {
    me: usize,
    reserved: [u32; MAX_CPUS],
}

impl Queues {
    fn new(me: usize, online: usize) -> Self {
        let mut reserved = [0; MAX_CPUS];
        for (c, r) in reserved.iter_mut().enumerate().take(online.min(MAX_CPUS)) {
            *r = rt::ADMITTED_PPM[c].load(Relaxed);
        }
        Queues { me, reserved }
    }
}

impl Rq for Queues {
    type Task = (usize, usize);

    fn load(&mut self, cpu: usize) -> Load {
        let reserved = self.reserved.get(cpu).copied().unwrap_or(0);
        Load { weight: fair_weight(cpu), capacity: balance::fair_capacity(crate::topo::capacity(cpu), reserved) }
    }

    fn take(
        &mut self,
        src: usize,
        _dst: usize,
        scan: &mut u32,
        want: &mut dyn FnMut(u32) -> bool,
    ) -> Take<Self::Task> {
        // Another CPU's queue is never spun on from the tick or the way to idle.
        let Some(mut lock) = CpuLockGuard::try_acquire(src) else {
            return Take::Busy;
        };
        let mut h = lock.held();
        // SAFETY: `CPU_LOCKS[src]` is held for the whole walk (`h`), which is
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
                        left_held(h.re(), idx);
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
            let queued = if dst == self.me { cpu_enqueue_locked::<false>(dst, idx) } else { enqueue_remote_aware::<false>(dst, idx) };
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
    let online_mask = Mask::first_n(online);
    let mut eligible = Mask::EMPTY;
    for c in (0..online).filter(|&c| !is_isolated(c) && !band_here(c)) {
        eligible.set(c);
    }
    let mut lv = [balance::Ring::default(); HOPS];
    let n = levels_of(cpu, online_mask, &mut lv);
    let p = Params {
        moves: azos_limits::SCHED_BALANCE_MOVES as u32,
        scan: azos_limits::SCHED_BALANCE_SCAN as u32,
    };
    let mut q = Queues::new(cpu, online);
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
    (fair || is_fair(p)) && (free || task_ref(idx).affinity() < 0)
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
    let mut band = Mask::EMPTY;
    for c in (0..online).filter(|&c| band_here(c)) {
        band.set(c);
    }
    let Some(eligible) = crate::misfit_rule::eligible(cpu, online, isolated_cpus(), band, rt::busy(cpu)) else {
        return false;
    };
    let Some(to) = balance::misfit_target(&mut Queues::new(cpu, online), cpu, eligible) else {
        return false;
    };
    #[cfg(feature = "energy")]
    let Some(to) = crate::energy::misfit_verdict(cur, cpu, to, eligible.low_word()) else {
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
    hist_reaccount(idx);
    t.ready_site.store(crate::task::ready_site::at(crate::task::ready_site::REBALANCE, to), Relaxed);
    if !unsafe { enqueue_remote_aware::<false>(to, idx) } {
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
    let bm = PER_CPU[cpu].ready_bitmap.load(Relaxed);
    if bm & rt::LEVELS_BAND != 0 || (bm & rt::LEVELS_NONBAND != 0 && !(GROUPS != 0 && ONLY_HELD[cpu].load(Relaxed))) {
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
