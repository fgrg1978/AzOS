// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The class is written at slot creation, base-priority changes, and reservation admission. Never on the switch path.
//! The wait-graph floor is a Legacy priority in `PI_PRIO`. The live priority is the base held up by that floor, and nothing else writes it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::Interrupts;
use azos_sync::waitgraph::{self, PiAttr, SchedPi, TaskId, WaitObj};

use crate::rt_core::LevelOrder;
use crate::sc::{classify, walk, Class, ClassStep, SchedContext, Step, WalkCtx, NO_CPU};
use crate::task::{TaskState, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

use super::{fairq, ncpu, rt, task_ref, CpuLockIrqsOff, MAX_TASKS, PER_CPU};

/// Fair and idle stay on: every task outside the band is fair, and every CPU has an idle task.
const DL_ON: bool = azos_limits::SCHED_CLASS_DL;
const RT_ON: bool = azos_limits::SCHED_CLASS_RT;
const _: () = assert!(
    azos_limits::SCHED_CLASS_FAIR && azos_limits::SCHED_CLASS_IDLE && azos_limits::SCHED_CLASS_STOP
);

/// The band threshold the classifier uses: none without the RT class.
const RT_THRESHOLD: u32 = if RT_ON { RT_PRIORITY_THRESHOLD } else { 0 };

/// `None` is by priority (Legacy).
pub const DEFAULT_CLASS: Option<Class> = if azos_limits::SCHED_DEFAULT_RT && RT_ON {
    Some(Class::Rt)
} else if azos_limits::SCHED_DEFAULT_FAIR {
    Some(Class::Fair)
} else {
    None
};

/// Runtime canary `sched-dl-in-level`: a reservation ranks by its level, so DL no longer runs above the band.
static CANARY_DL_IN_LEVEL: AtomicBool = AtomicBool::new(false);

/// EDF across levels, unless the canary puts a reservation back inside its level. Admission uses the same switch and cannot disagree.
#[inline(always)]
pub fn level_order() -> LevelOrder {
    if CANARY_DL_IN_LEVEL.load(Ordering::Relaxed) { LevelOrder::Fixed } else { LevelOrder::Edf }
}

/// A reservation outranks every band level, unless the canary puts it back inside its level.
#[inline(always)]
pub fn dl_above_band() -> bool {
    level_order() == LevelOrder::Edf
}

/// Arm runtime canary `sched-dl-in-level` (boot only).
pub fn canary_dl_in_level() {
    CANARY_DL_IN_LEVEL.store(true, Ordering::Relaxed);
}

pub static SC: [SchedContext; MAX_TASKS] = [const { SchedContext::new(Class::Fair) }; MAX_TASKS];

#[inline]
pub fn sc_of(idx: usize) -> Option<&'static SchedContext> {
    SC.get(idx)
}

pub fn class_of(idx: usize) -> Option<Class> {
    sc_of(idx).map(SchedContext::class)
}

/// A hint: a racing switch may leave it stale for one switch.
pub fn on_cpu(idx: usize) -> u16 {
    sc_of(idx).map_or(NO_CPU, |sc| sc.on_cpu.load(Ordering::Relaxed))
}

#[inline(always)]
pub(super) fn on_switch(cpu: usize, prev: usize, next: usize) {
    if let Some(sc) = SC.get(prev) {
        if sc.on_cpu.load(Ordering::Relaxed) == cpu as u16 {
            sc.on_cpu.store(NO_CPU, Ordering::Relaxed);
        }
    }
    if let Some(sc) = SC.get(next) {
        sc.on_cpu.store(cpu as u16, Ordering::Relaxed);
    }
}

/// DL while reserved, stop while a stop task, otherwise priority and `SCHED_DEFAULT`.
pub fn class_for(idx: usize, prio: u32) -> Class {
    let reserved = DL_ON && class_of(idx) == Some(Class::Dl);
    match DEFAULT_CLASS {
        // Legacy does not override idle, the band, or a reservation.
        Some(c) if !reserved && prio < IDLE_PRIORITY && prio >= RT_THRESHOLD => c,
        _ => classify(prio, reserved, rt::is_exempt_from_band_cap(idx), RT_THRESHOLD, IDLE_PRIORITY),
    }
}

pub(super) fn on_base_priority(idx: usize, prio: u32) {
    let class = class_for(idx, prio);
    if let Some(sc) = sc_of(idx) {
        store_class(sc, idx, class, Some(prio), prio);
    }
}

/// Interrupts stay masked across the hart id and the slot: a tick between them reads another hart.
pub fn current() -> Option<usize> {
    // Gate canary `percpu-hazard-canary`: no mask, the old two steps.
    #[cfg(not(feature = "percpu-hazard-canary"))]
    let irq = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    #[cfg(feature = "ktest")]
    crate::percpu_audit::note(cpu);
    let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
    #[cfg(not(feature = "percpu-hazard-canary"))]
    azos_arch::ARCH.restore(irq);
    (idx < MAX_TASKS).then_some(idx)
}

/// The row's QoS hint replaces whatever the previous program set. An unknown byte leaves the hint alone.
pub(super) fn on_row_class(idx: usize, class_raw: u8) {
    if let (Some(sc), Some(class)) = (sc_of(idx), crate::class::SchedClass::from_raw(class_raw)) {
        sc.set_qos(class.qos_hint());
    }
}

pub(super) fn on_slot_reset(idx: usize, prio: u32) {
    if let Some(sc) = sc_of(idx) {
        sc.set_times(0, 0, 0);
        store_class(sc, idx, Class::Fair, None, prio);
        sc.blocked_on.store(0, Ordering::Relaxed);
        // The new occupant serves no interrupt line.
        sc.irq.store(0, Ordering::Relaxed);
        sc.qos_id.store(crate::sc::QOS_DEFAULT, Ordering::Relaxed);
        sc.set_timer_slack_row(false);
    }
    fairq::reset(idx);
    on_base_priority(idx, prio);
}

/// Nothing of the previous occupant's graph state survives. The graph lock is taken here, with interrupts on.
pub(super) fn on_slot_graph_reset(idx: usize) {
    if idx < MAX_TASKS {
        PI_PRIO[idx].store(u32::MAX, Ordering::Relaxed);
        DL_BOOST[idx].store(u64::MAX, Ordering::Relaxed);
        // Detach only: the new task is not running. An owner-died hook belongs to the exit path.
        waitgraph::task_reset(idx as TaskId);
        rt::open_lend(idx);
    }
}

/// Runtime canary `exit-keeps-graph` skips the clear. Otherwise the graph state goes before the slot turns Zombie, interrupts still on.
pub fn on_task_exit(idx: usize) {
    if idx >= MAX_TASKS || CANARY_EXIT_KEEPS_GRAPH.load(Ordering::Relaxed) {
        return;
    }
    waitgraph::task_exit(idx as TaskId);
    PI_PRIO[idx].store(u32::MAX, Ordering::Relaxed);
    DL_BOOST[idx].store(u64::MAX, Ordering::Relaxed);
    if rt::forget_lend(idx) {
        // It still runs its exit, which nobody pays for in the band.
        PI.settle(idx);
    }
}

/// The PI futexes the task holds go to their waiters while it lives on: its image ends, or it leads threads that outlive its code. Who calls or waits on it for anything else goes on.
/// `ends`: no code of it runs again, so it owns none from here on, until [`owns_pi_futexes_again`].
pub fn release_pi_futexes(idx: usize, ends: bool) {
    waitgraph::release_owned(idx as TaskId, waitgraph::EdgeKind::FutexPi, ends);
}

/// The task takes a new image after its code had ended.
pub fn owns_pi_futexes_again(idx: usize) {
    waitgraph::back(idx as TaskId);
}

static CANARY_EXIT_KEEPS_GRAPH: AtomicBool = AtomicBool::new(false);

/// Runtime canary `exit-keeps-graph`: the exit path leaves the graph state until the slot is reused.
pub fn canary_exit_keeps_graph() {
    CANARY_EXIT_KEEPS_GRAPH.store(true, Ordering::Relaxed);
}

pub(super) fn on_reserved(idx: usize, r: &rt::Reservation) {
    if let Some(sc) = sc_of(idx) {
        let d = if r.deadline_us == 0 { r.period_us } else { r.deadline_us };
        sc.set_times(r.runtime_us, r.period_us, d);
        store_class(sc, idx, Class::Dl, Some(r.level), 0);
    }
}

pub(super) fn on_released(idx: usize) {
    if let Some(sc) = sc_of(idx) {
        sc.set_times(0, 0, 0);
        let base = task_ref(idx).base_priority.load(Ordering::Relaxed);
        store_class(sc, idx, Class::Fair, None, base);
        on_base_priority(idx, base);
    }
}

pub(super) struct PickCtx {
    pub(super) cpu: usize,
    pub(super) prev: usize,
    /// The running task competes (no misfit sends it to another CPU).
    pub(super) prev_competes: bool,
    pub(super) prev_class: Option<Class>,
    pub(super) active: bool,
    pub(super) bm: u32,
    pub(super) resv: bool,
    /// The running task gives the hart up even to a worse class.
    pub(super) force: bool,
    /// The running reservation's rank and deadline, if it still competes.
    pub(super) keep: Option<(u32, u64)>,
    /// Reservations rank above the band ([`dl_above_band`]).
    pub(super) classes: bool,
}

/// `canary=sched-class-invert`: the precedence test's walk runs backwards, and so does the live pick of the CPU [`canary_invert_pick`] names.
static INVERTED: AtomicBool = AtomicBool::new(false);

/// Arm the inverted-precedence canary (boot, once).
pub fn canary_invert_precedence() {
    INVERTED.store(true, Ordering::Relaxed);
}

/// Whether the inverted-precedence canary is armed.
#[inline(always)]
pub fn precedence_inverted() -> bool {
    INVERTED.load(Ordering::Relaxed)
}

/// The CPU whose live pick walks [`Backwards`], plus one; 0 for none.
static INVERTED_PICK: AtomicUsize = AtomicUsize::new(0);

/// With `canary=sched-class-invert` armed, `cpu` picks by [`Backwards`] until this is called with `None`. Nothing without the canary: a whole boot on such a pick starves its safety loops.
pub fn canary_invert_pick(cpu: Option<usize>) {
    INVERTED_PICK.store(cpu.filter(|_| precedence_inverted()).map_or(0, |c| c + 1), Ordering::Relaxed);
}

impl WalkCtx for PickCtx {
    #[inline(always)]
    fn prev_class(&self) -> Option<Class> {
        self.prev_class
    }
}

/// None when it is not running, its class throttles it, or a misfit sends it away.
///
/// # Safety
/// From [`pick`], under `CPU_LOCKS[ctx.cpu]` with interrupts off.
#[inline(always)]
unsafe fn prev_class(ctx: &PickCtx) -> Option<Class> {
    if !ctx.prev_competes || ctx.force || ctx.prev >= MAX_TASKS {
        return None;
    }
    let t = task_ref(ctx.prev);
    if t.state() != TaskState::Running {
        return None;
    }
    if ctx.active && rt::prev_is_exempt(ctx.prev) {
        return Some(Class::Stop);
    }
    if ctx.keep.is_some() {
        return Some(Class::Dl);
    }
    Some(level_class(t.priority.load(Ordering::Relaxed)))
}

/// The class a running task competes in outside DL and stop: the queue level its priority names, whatever its label.
pub(super) fn level_class(p: u32) -> Class {
    if p >= IDLE_PRIORITY {
        Class::Idle
    } else if RT_ON && p < RT_PRIORITY_THRESHOLD {
        Class::Rt
    } else {
        Class::Fair
    }
}

/// The exempt band loops, above everything.
pub struct StopClass;
pub struct DlClass;
/// Fixed priority, FIFO inside a level; never throttled.
pub struct RtClass;
/// EEVDF between the band and idle.
pub struct FairClass;
pub struct IdleClass;

impl ClassStep<PickCtx> for StopClass {
    const CLASS: Class = Class::Stop;
    #[inline(always)]
    fn pick_next(ctx: &mut PickCtx) -> Step {
        unsafe { rt::step_stop(ctx) }
    }
}

impl ClassStep<PickCtx> for DlClass {
    const CLASS: Class = Class::Dl;
    /// Gate canary `dispatch-skip-class`: the walk skips DL, so a queued reservation waits behind the band.
    const ON: bool = DL_ON && !cfg!(feature = "dispatch-skip-class-canary");
    #[inline(always)]
    fn pick_next(ctx: &mut PickCtx) -> Step {
        unsafe { rt::step_dl(ctx) }
    }
}

impl ClassStep<PickCtx> for RtClass {
    const CLASS: Class = Class::Rt;
    const ON: bool = RT_ON;
    #[inline(always)]
    fn pick_next(ctx: &mut PickCtx) -> Step {
        unsafe { rt::step_band(ctx) }
    }
}

impl ClassStep<PickCtx> for FairClass {
    const CLASS: Class = Class::Fair;
    #[inline(always)]
    fn pick_next(ctx: &mut PickCtx) -> Step {
        // Without the RT class these levels stay strict priority. They are not EEVDF tasks.
        if !RT_ON {
            match unsafe { rt::step_band(ctx) } {
                Step::Pass => {}
                s => return s,
            }
        }
        if ctx.bm & rt::LEVELS_NONBAND == 0 {
            return Step::Pass;
        }
        // The running fair task is a candidate: still the best, it keeps the CPU.
        match unsafe { fairq::take(ctx.cpu, ctx.prev_competes) } {
            fairq::Fair::Task(idx) => Step::Run { idx, force: ctx.force },
            fairq::Fair::Keep => Step::Keep,
            // Only reservations queued at these levels.
            fairq::Fair::Empty => Step::Pass,
        }
    }
}

impl ClassStep<PickCtx> for IdleClass {
    const CLASS: Class = Class::Idle;
    #[inline(always)]
    fn pick_next(ctx: &mut PickCtx) -> Step {
        unsafe { rt::step_idle(ctx) }
    }
}

type Classes = (StopClass, (DlClass, (RtClass, (FairClass, (IdleClass, ())))));
/// The canary's order. Idle stays last, so what is queued still runs.
type Backwards = (FairClass, (RtClass, (DlClass, (StopClass, (IdleClass, ())))));

/// A refused candidate is requeued by the caller. A second pick in the same `do_schedule` calls this again.
///
/// # Safety
/// `cpu` is the calling CPU in its dispatch, and `prev` the slot it runs or `>= MAX_TASKS`. Takes `CPU_LOCKS[cpu]` itself.
pub(super) unsafe fn pick(cpu: usize, prev: usize, prev_competes: bool, active: bool) -> Step {
    let _g = CpuLockIrqsOff::acquire(cpu);
    let mut ctx = PickCtx {
        cpu,
        prev,
        prev_competes,
        prev_class: None,
        active,
        bm: PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed),
        resv: false,
        force: false,
        keep: None,
        classes: true,
    };
    if active {
        unsafe { rt::pick_state(&mut ctx) };
    }
    ctx.prev_class = unsafe { prev_class(&ctx) };
    if azos_limits::CANARY_RUNTIME && INVERTED_PICK.load(Ordering::Relaxed) == cpu + 1 {
        return walk::<PickCtx, Backwards>(&mut ctx);
    }
    walk::<PickCtx, Classes>(&mut ctx)
}

/// A better class queued takes the CPU. Inside a class, RT yields to a more urgent level and fair asks EEVDF.
///
/// # Safety
/// From `cpu`'s own tick with interrupts off, `cur < MAX_TASKS` the slot it runs.
#[inline]
pub(super) unsafe fn tick(cpu: usize, cur: usize) -> bool {
    let p = task_ref(cur).priority.load(Ordering::Relaxed);
    let bm = PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed);
    if crate::task::is_rt_priority(p) {
        return bm != 0 && bm.trailing_zeros() < p;
    }
    if fairq::is_fair(p) {
        return unsafe { fairq::tick(cpu, cur, bm & rt::LEVELS_BAND != 0) };
    }
    true
}

/// Interrupts stay off so the caller cannot migrate between the CPU id and its bitmap.
pub fn runnable_here() -> bool {
    let s = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    let r = cpu < ncpu() && PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) != 0;
    azos_arch::ARCH.restore(s);
    r
}

/// Per-slot wait-graph boost as a Legacy priority number, `u32::MAX` = none.
static PI_PRIO: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(u32::MAX) }; MAX_TASKS];

/// Absolute deadline (µs) of the DL waiter boosting this task, `u64::MAX` for none.
/// The boosted task competes in the DL step by that deadline, not only at the band's top level.
static DL_BOOST: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(u64::MAX) }; MAX_TASKS];

#[inline(always)]
pub fn dl_boost(idx: usize) -> Option<u64> {
    DL_BOOST.get(idx).map(|d| d.load(Ordering::Relaxed)).filter(|&d| d != u64::MAX)
}

/// Runtime canary `pi-dl-top-level`: a DL boost is the band's top level only, so a later-deadline reservation out-ranks the owner.
static CANARY_PI_DL_TOP_LEVEL: AtomicBool = AtomicBool::new(false);

/// Arm runtime canary `pi-dl-top-level` (boot only).
pub fn canary_pi_dl_top_level() {
    CANARY_PI_DL_TOP_LEVEL.store(true, Ordering::Relaxed);
}

/// Deadline (µs) for a DL boost, or `u64::MAX` when the owner is ring-3 and stays under the band.
fn dl_boost_for(idx: usize, to: PiAttr) -> u64 {
    match to {
        PiAttr::Dl { deadline_ns }
            if !CANARY_PI_DL_TOP_LEVEL.load(Ordering::Relaxed) && graph_floored(idx, 0) == 0 =>
        {
            deadline_ns / 1000
        }
        _ => u64::MAX,
    }
}

/// `u32::MAX` means none. The live priority is `min(base_priority, this)`. A ring-3 task is in the band by its lend alone.
#[inline]
pub(super) fn pi_floor(idx: usize) -> u32 {
    PI_PRIO.get(idx).map_or(u32::MAX, |p| p.load(Ordering::Relaxed)).min(rt::lent_level(idx))
}

/// Base attribute as one integer, so the lock-free quiet test is one load. Written wherever the class is. A live change is reported with [`pi_attr_changed`] after the store.
static QUIET_KEY: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(PiAttr::Fair { prio: u8::MAX }.quiet_key()) }; MAX_TASKS];

/// A DL task's key is [`waitgraph::QUIET_DL`]: its deadline is read on its own hart.
#[inline]
pub const fn quiet_key_of(class: Class, base: u32) -> u32 {
    match class {
        Class::Stop => PiAttr::Stop.quiet_key(),
        Class::Dl => waitgraph::QUIET_DL,
        Class::Rt => PiAttr::Rt { prio: if base > u8::MAX as u32 { u8::MAX } else { base as u8 } }.quiet_key(),
        Class::Fair => PiAttr::Fair { prio: if base > u8::MAX as u32 { u8::MAX } else { base as u8 } }.quiet_key(),
        Class::Idle => PiAttr::Idle.quiet_key(),
    }
}

/// Out of range is [`waitgraph::QUIET_DL`] (never quiet). Inline: the IPC path cannot spare the call.
#[inline(always)]
pub fn quiet_key(idx: usize) -> u32 {
    QUIET_KEY.get(idx).map_or(waitgraph::QUIET_DL, |k| k.load(Ordering::Relaxed))
}

#[inline(always)]
fn own_base(idx: usize) -> u32 {
    task_ref(idx).base_priority.load(Ordering::Relaxed)
}

/// The level a fair task has in the wait graph. Under a CPU ceiling it is the last of all, so any waiter from outside counts as more
/// urgent and the graph tells the owner it is waited for, at whatever priority; one held back by the same ceiling does not.
#[inline(always)]
fn fair_level(idx: usize) -> u8 {
    if capped(idx) { u8::MAX } else { own_base(idx).min(u8::MAX as u32) as u8 }
}

#[inline(always)]
fn capped(idx: usize) -> bool {
    crate::domain::cpu_share::any_capped() && crate::domain::cpu_capped(task_ref(idx).domain())
}

/// Somebody the graph counts as more urgent waits for `idx`. The floor alone does not say so: once lent, it goes back to the base and
/// not to none.
#[inline]
pub(super) fn waited_for(idx: usize) -> bool {
    pi_floor(idx) < fair_level(idx) as u32
}

/// Every class write goes through here, and stores the quiet key for base priority `base`.
#[inline]
fn store_class(sc: &SchedContext, idx: usize, class: Class, prio: Option<u32>, base: u32) {
    match prio {
        Some(p) => sc.set_class(class, p),
        None => sc.class.store(class as u8, Ordering::Relaxed),
    }
    if let Some(k) = QUIET_KEY.get(idx) {
        k.store(quiet_key_of(class, base), Ordering::Relaxed);
    }
}

/// Stop and DL run at the top level, and a DL boost also competes in the DL step by the donor's deadline.
/// An IPC edge runs the donor's reservation (`rt::proxy_of`). A kmutex, a PI futex, or a server on another hart cannot, so the owner takes the top level.
/// A fair waiter lends its level, and so its EEVDF weight. Idle does not boost.
pub const fn pi_prio(a: PiAttr) -> u32 {
    match a {
        PiAttr::Stop | PiAttr::Dl { .. } => 0,
        PiAttr::Rt { prio } => prio as u32,
        PiAttr::Fair { prio } => prio as u32,
        PiAttr::Idle => u32::MAX,
    }
}

const _: () = assert!(RT_PRIORITY_THRESHOLD <= u8::MAX as u32 && IDLE_PRIORITY <= u8::MAX as u32);

pub struct ClassPi;

pub static PI: ClassPi = ClassPi;

impl ClassPi {
    /// Deadline first: the pick reads it once the re-bucket below asks for a switch.
    fn apply(&self, idx: usize, to: PiAttr) {
        if let Some(d) = DL_BOOST.get(idx) {
            d.store(dl_boost_for(idx, to), Ordering::Relaxed);
        }
        self.write_floor(idx, pi_prio(to));
    }

    /// The floor joins the base the live priority settles on (`donation::settle_locked`).
    fn write_floor(&self, idx: usize, p: u32) {
        if idx >= MAX_TASKS {
            return;
        }
        let floored = graph_floored(idx, p);
        PI_PRIO[idx].store(floored, Ordering::Relaxed);
        if floored != u32::MAX {
            super::note_pi_boost(idx, floored != p && rt::lent_level(idx) == u32::MAX);
        }
        self.settle(idx);
    }

    fn settle(&self, idx: usize) {
        crate::donation::settle_locked(&super::TaskDonation::new(idx, 0));
        fairq::regroup(idx);
    }
}

/// The floor of a waiter on slot `idx`, written as the graph writes it.
#[cfg(feature = "ktest")]
pub(super) fn ktest_floor(idx: usize, p: u32) {
    PI.write_floor(idx, p);
}

/// The floor word alone, with no settle.
#[cfg(feature = "ktest")]
pub(super) fn ktest_floor_raw(idx: usize, p: u32) {
    if let Some(f) = PI_PRIO.get(idx) {
        f.store(p, Ordering::Relaxed);
    }
}

/// A ring-3 owner never goes more urgent than `RT_PRIORITY_THRESHOLD` for who waits on it. A band level it is lent apart from this floor,
/// by a declared caller that pays for it (`rt::relend`).
/// Runtime canary `pi-ring3-unclamped` removes that floor.
fn graph_floored(idx: usize, p: u32) -> u32 {
    if CANARY_PI_RING3_UNCLAMPED.load(Ordering::Relaxed) {
        return p;
    }
    crate::donation::floored(p, super::ring3_floor_at(idx))
}

static CANARY_PI_RING3_UNCLAMPED: AtomicBool = AtomicBool::new(false);

/// What a publisher on an asynchronous source lends slot `idx`, as a graph attribute. `None`: nothing (a fair publisher, or no gain).
/// `port_ceiling` is the most urgent priority number the port's warrant lets through.
pub(super) fn async_attr(idx: usize, publisher: PiAttr, port_ceiling: u32) -> Option<PiAttr> {
    if idx >= MAX_TASKS {
        return None;
    }
    let in_band = matches!(class_of(idx), Some(Class::Rt | Class::Dl | Class::Stop));
    let level = azos_sync::pi_attr::async_level(publisher, port_ceiling, own_base(idx), in_band, RT_THRESHOLD)?;
    let level = level.min(u8::MAX as u32) as u8;
    Some(if (level as u32) < RT_THRESHOLD { PiAttr::Rt { prio: level } } else { PiAttr::Fair { prio: level } })
}

/// The first priority number outside the real-time band: what an asynchronous lend never passes for a server with no declared band.
pub const fn async_floor() -> u32 {
    RT_THRESHOLD
}

/// Runtime canary `pi-ring3-unclamped`: a graph boost lifts a ring-3 owner past `RT_PRIORITY_THRESHOLD`.
pub fn canary_pi_ring3_unclamped() {
    CANARY_PI_RING3_UNCLAMPED.store(true, Ordering::Relaxed);
}

impl SchedPi for ClassPi {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        let idx = t as usize;
        if idx >= MAX_TASKS {
            return PiAttr::Idle;
        }
        let (class, base) = (class_of(idx), own_base(idx));
        let rt = PiAttr::Rt { prio: base.min(u8::MAX as u32) as u8 };
        match class {
            Some(Class::Stop) => PiAttr::Stop,
            Some(Class::Dl) => {
                // The reservation's own hart gives its deadline. Elsewhere the latest one keeps the class and loses the order inside DL.
                let s = azos_arch::ARCH.disable_all();
                let cpu = crate::smp::current_cpu_id();
                let d = if cpu < ncpu() { rt::dl_deadline(cpu, idx) } else { None };
                azos_arch::ARCH.restore(s);
                PiAttr::Dl { deadline_ns: d.map_or(u64::MAX, |us| us.saturating_mul(1000)) }
            }
            Some(Class::Rt) => rt,
            Some(Class::Idle) => PiAttr::Idle,
            Some(Class::Fair) | None => PiAttr::Fair { prio: fair_level(idx) },
        }
    }

    fn boost(&self, t: TaskId, to: PiAttr) {
        self.apply(t as usize, to);
    }

    fn unboost(&self, t: TaskId, to: PiAttr) {
        self.apply(t as usize, to);
    }

    fn payer_changed(&self, t: TaskId) {
        if rt::relend(t as usize) {
            self.settle(t as usize);
            rt::told(t as usize);
        }
    }

    fn left_out(&self, t: TaskId) -> Option<(TaskId, TaskId)> {
        rt::left_out(t as usize).map(|(caller, server)| (caller as TaskId, server as TaskId))
    }

    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        if let Some(sc) = sc_of(t as usize) {
            sc.blocked_on.store(on.map_or(0, WaitObj::addr), Ordering::Release);
        }
    }

    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        sc_of(t as usize).and_then(|sc| WaitObj::from_addr(sc.blocked_on.load(Ordering::Acquire)))
    }

    fn on_cpu(&self, t: TaskId) -> bool {
        on_cpu(t as usize) != NO_CPU
    }
}

/// Same values as [`PI`], inlined for the lock-free IPC path. A DL deadline stays on [`PI`].
/// The three accessors are `always`: otherwise the IPC arm leaves `base_attr` out of line, about 40 instructions a round trip.
pub struct ClassPiInline;

pub static PI_INLINE: ClassPiInline = ClassPiInline;

impl SchedPi for ClassPiInline {
    #[inline(always)]
    fn base_attr(&self, t: TaskId) -> PiAttr {
        let idx = t as usize;
        if idx >= MAX_TASKS {
            return PiAttr::Idle;
        }
        let (class, base) = (class_of(idx), own_base(idx));
        match class {
            Some(Class::Fair) => PiAttr::Fair { prio: fair_level(idx) },
            Some(Class::Rt) => PiAttr::Rt { prio: base.min(u8::MAX as u32) as u8 },
            Some(Class::Idle) => PiAttr::Idle,
            Some(Class::Stop) => PiAttr::Stop,
            Some(Class::Dl) | None => PI.base_attr(t),
        }
    }

    /// One load of [`QUIET_KEY`] instead of the class read and compare.
    #[inline(always)]
    fn quiet_key(&self, t: TaskId) -> u32 {
        let idx = t as usize;
        if crate::domain::cpu_share::any_capped() && idx < MAX_TASKS && class_of(idx) == Some(Class::Fair) && capped(idx) {
            return PiAttr::Fair { prio: u8::MAX }.quiet_key();
        }
        quiet_key(idx)
    }

    #[inline]
    fn boost(&self, t: TaskId, to: PiAttr) {
        PI.boost(t, to)
    }

    #[inline]
    fn unboost(&self, t: TaskId, to: PiAttr) {
        PI.unboost(t, to)
    }

    #[inline]
    fn payer_changed(&self, t: TaskId) {
        PI.payer_changed(t)
    }

    fn left_out(&self, t: TaskId) -> Option<(TaskId, TaskId)> {
        PI.left_out(t)
    }

    #[inline(always)]
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        if let Some(sc) = sc_of(t as usize) {
            sc.blocked_on.store(on.map_or(0, WaitObj::addr), Ordering::Release);
        }
    }

    #[inline(always)]
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        sc_of(t as usize).and_then(|sc| WaitObj::from_addr(sc.blocked_on.load(Ordering::Acquire)))
    }

    #[inline]
    fn on_cpu(&self, t: TaskId) -> bool {
        PI.on_cpu(t)
    }
}

/// Call with no run-queue, donation, or admission lock held.
#[inline]
pub(super) fn pi_attr_changed(idx: usize) {
    if idx < MAX_TASKS {
        waitgraph::attr_changed(idx as TaskId);
    }
}
