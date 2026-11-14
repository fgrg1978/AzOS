// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The five dispatch classes over the per-CPU ready queues.
//!
//! A child module of `scheduler.rs` (pulled in with `#[path]`, like `rt.rs`),
//! so it reaches the ready queues and the reservation sets without widening
//! their visibility. The model (`Class`, `SchedContext`, `SchedClassOps`, the
//! precedence walk) is the pure `sc.rs`.
//!
//! # The mapping
//!
//! | Class | Today's tasks | Queue |
//! |---|---|---|
//! | stop | none yet (a per-CPU slot, `SCHED_CLASS_STOP`) | [`STOP_TASK`] |
//! | DL | tasks with an admitted EDF + CBS reservation (`rt::reserve`) | the hart's reservation set, EDF |
//! | RT | the fixed-priority band, `priority < RT_PRIORITY_THRESHOLD` | band levels of the ready bitmap |
//! | fair | every other task (EEVDF, `fairq.rs`) | the other levels, one EEVDF queue |
//! | idle | the per-CPU idle task | the idle level |
//!
//! # The dispatch
//!
//! `do_schedule` takes its pick from [`pick`]: the walk of `sc.rs` over the
//! five classes below, under the CPU's run-queue lock, with the running task
//! competing in its own class (a band task keeps the hart against a worse
//! level, a fair one against a later virtual deadline, a reservation against
//! a later deadline) and outranking every later class. A class whose budget
//! throttles the running task (`force`) takes it out of the competition. The
//! RT state's charging runs once before the lock (`rt::pick_begin`). A
//! wake-up compares classes (`scheduler/wake/preempt.rs`): a task woken onto
//! the waking CPU that outranks the one it runs sets `need_resched`, and a
//! wake onto another CPU rings that CPU's doorbell.
//!
//! # SC per task
//!
//! A task's SC is [`SC`]`[slot]` (its own; IPC donation in N9 lends another
//! one). The class is written where the facts are: slot creation, base
//! priority changes, reservation admission and release — never on the switch
//! path. `on_cpu` has no writer yet: [`on_cpu`] computes it from the
//! per-CPU current task (cold). `blocked_on` is written by the wait graph
//! (N7) through [`ClassPi`].
//!
//! # The wait graph's scheduler side (N7)
//!
//! [`ClassPi`] is `azos_sync::waitgraph::SchedPi` over these classes,
//! registered at boot. The graph computes the effective
//! attribute; here it becomes a Legacy priority number ([`pi_prio`]) kept per
//! slot in `PI_PRIO`, and the live `priority` is re-bucketed under the
//! slot's donation lock. `TaskDonation::base` reads the same floor, so a
//! counted donation (a fast IPC call, the user-driver proxy) returning
//! lands on the graph's boost, not under it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::Interrupts;
use azos_sync::waitgraph::{self, PiAttr, SchedPi, TaskId, WaitObj};

use crate::rt_core::LevelOrder;
use crate::sc::{classify, walk, Class, ClassStep, SchedContext, Step, WalkCtx, NO_CPU};
use crate::task::{TaskState, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

use super::{fairq, ncpu, rt, task_ref, CpuLockIrqsOff, MAX_CPUS, MAX_TASKS, PER_CPU};

/// The classes this build has (Kconfig `SCHED_CLASS_*`). Fair and idle are
/// not optional: every task outside the band is fair, every CPU has an idle
/// task.
const DL_ON: bool = azos_limits::SCHED_CLASS_DL;
const RT_ON: bool = azos_limits::SCHED_CLASS_RT;
const _: () = assert!(
    azos_limits::SCHED_CLASS_FAIR && azos_limits::SCHED_CLASS_IDLE && azos_limits::SCHED_CLASS_STOP
);

/// The band threshold the classifier uses: none without the RT class.
const RT_THRESHOLD: u32 = if RT_ON { RT_PRIORITY_THRESHOLD } else { 0 };

/// The class a task created without a class request starts in
/// (`SCHED_DEFAULT`): `None` = by its priority (Legacy).
pub const DEFAULT_CLASS: Option<Class> = if azos_limits::SCHED_DEFAULT_RT && RT_ON {
    Some(Class::Rt)
} else if azos_limits::SCHED_DEFAULT_FAIR {
    Some(Class::Fair)
} else {
    None
};

// ───────────────── the dispatch order ─────────────────

/// Runtime canary `sched-dl-in-level`: ranks a reservation by its level
/// again (the pre-class order), so DL no longer runs above the band
/// (ktest `sched_dl_above_rt`).
static CANARY_DL_IN_LEVEL: AtomicBool = AtomicBool::new(false);

/// How the RT pick and tick order reservations at different levels: EDF
/// across levels, unless the canary puts a reservation back inside its level
/// (fixed priority between levels). The one switch for the dispatch
/// ([`dl_above_band`]) and for every admission of a reservation, which
/// applies the cross-level rule (`rt_core::levels_check`) only under
/// `Fixed`: run-time `rt::reserve`, and boot's `deadline_admission` through
/// its callers. Admission and dispatch cannot disagree.
#[inline(always)]
pub fn level_order() -> LevelOrder {
    if CANARY_DL_IN_LEVEL.load(Ordering::Relaxed) { LevelOrder::Fixed } else { LevelOrder::Edf }
}

/// The rank switch the RT pick and tick read (`rt_core::dl_rank`), from
/// [`level_order`]: a reservation outranks every band level, unless the
/// canary puts it back inside its level.
#[inline(always)]
pub fn dl_above_band() -> bool {
    level_order() == LevelOrder::Edf
}

/// Arm runtime canary `sched-dl-in-level` (boot only).
pub fn canary_dl_in_level() {
    CANARY_DL_IN_LEVEL.store(true, Ordering::Relaxed);
}

/// One SC per task slot: `sc::SC_SIZE` bytes each (64 on a 64-bit target), `MAX_TASKS` of them.
pub static SC: [SchedContext; MAX_TASKS] = [const { SchedContext::new(Class::Fair) }; MAX_TASKS];

/// Per-CPU stop task (`usize::MAX` = none). Only read with `SCHED_CLASS_STOP`.
static STOP_TASK: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(usize::MAX) }; MAX_CPUS];

/// Task `idx`'s SC.
#[inline]
pub fn sc_of(idx: usize) -> Option<&'static SchedContext> {
    SC.get(idx)
}

/// The class of task `idx` (`None`: no such slot).
pub fn class_of(idx: usize) -> Option<Class> {
    sc_of(idx).map(SchedContext::class)
}

/// The CPU task `idx` runs on, [`NO_CPU`] if none: one load of the SC's
/// `on_cpu`, written at every switch ([`on_switch`]). A hint for the kmutex
/// spin and the graph: a racing switch may make it stale for one switch,
/// never wrong for longer.
pub fn on_cpu(idx: usize) -> u16 {
    sc_of(idx).map_or(NO_CPU, |sc| sc.on_cpu.load(Ordering::Relaxed))
}

/// N7b: `cpu` switches from `prev` to `next` (`set_current_task`, the one
/// switch setter): `prev`'s SC leaves the CPU unless another CPU already
/// claimed it, `next`'s SC names `cpu`. Two
/// bounds checks, one load, two stores; Relaxed (a hint, see [`on_cpu`]).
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

/// Install `idx` as `cpu`'s stop task (`usize::MAX` clears it).
pub fn set_stop_task(cpu: usize, idx: usize) -> bool {
    if cpu >= MAX_CPUS || (idx != usize::MAX && idx >= MAX_TASKS) {
        return false;
    }
    STOP_TASK[cpu].store(idx, Ordering::Release);
    if let Some(sc) = sc_of(idx) {
        store_class(sc, idx, Class::Stop, Some(0), 0);
    }
    true
}

fn is_stop(idx: usize) -> bool {
    rt::is_exempt_from_band_cap(idx)
        || (0..ncpu()).any(|c| STOP_TASK[c].load(Ordering::Relaxed) == idx)
}

/// The class task `idx` belongs in at base priority `prio`: DL while it
/// holds a reservation, stop if it is a stop task, else by its priority and
/// `SCHED_DEFAULT`. What the hooks below write; the ktest checks it against
/// what the SC holds.
pub fn class_for(idx: usize, prio: u32) -> Class {
    let reserved = DL_ON && class_of(idx) == Some(Class::Dl);
    match DEFAULT_CLASS {
        // Legacy keeps the idle task, the band and the reservations where
        // their priority and admission put them.
        Some(c) if !reserved && prio < IDLE_PRIORITY && prio >= RT_THRESHOLD => c,
        _ => classify(prio, reserved, is_stop(idx), RT_THRESHOLD, IDLE_PRIORITY),
    }
}

/// Slot creation and base-priority changes: the class follows the priority,
/// unless the task holds a reservation (DL) or is a stop task.
pub(super) fn on_base_priority(idx: usize, prio: u32) {
    let class = class_for(idx, prio);
    if let Some(sc) = sc_of(idx) {
        store_class(sc, idx, class, Some(prio), prio);
    }
}

/// The task current on this CPU (`None`: nothing real runs).
///
/// The hart id and its slot are read with interrupts masked: with them on, a
/// tick between the two moves the task and the slot read is another hart's.
pub fn current() -> Option<usize> {
    // Gate canary `percpu-hazard-canary`: no mask, the old two steps.
    #[cfg(not(feature = "percpu-hazard-canary"))]
    let irq = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    #[cfg(feature = "ktest")]
    crate::percpu_audit::note(cpu);
    let idx = unsafe { PER_CPU[cpu].current_idx.load(Ordering::Relaxed) };
    #[cfg(not(feature = "percpu-hazard-canary"))]
    azos_arch::ARCH.restore(irq);
    (idx < MAX_TASKS).then_some(idx)
}

/// The class of a task's topology row (`SchedClass` discriminant) is applied
/// to task `idx`: its QoS hint becomes the class's ([`SchedClass::qos_hint`]),
/// so the interactive session starts in the latency tier and any other row
/// starts in the default one, whatever the program it replaces had said.
/// Called where `sched_class_raw` is written (slot creation, row
/// application); an unknown byte leaves the hint alone.
pub(super) fn on_row_class(idx: usize, class_raw: u8) {
    if let (Some(sc), Some(class)) = (sc_of(idx), crate::class::SchedClass::from_raw(class_raw)) {
        sc.set_qos(class.qos_hint());
    }
}

/// A slot is (re)used: whatever its previous occupant held is gone.
pub(super) fn on_slot_reset(idx: usize, prio: u32) {
    if let Some(sc) = sc_of(idx) {
        sc.set_times(0, 0, 0);
        store_class(sc, idx, Class::Fair, None, prio);
        sc.blocked_on.store(0, Ordering::Relaxed);
        // The new occupant serves no interrupt line (L5).
        sc.irq.store(0, Ordering::Relaxed);
        sc.qos_id.store(crate::sc::QOS_DEFAULT, Ordering::Relaxed);
        sc.set_timer_slack_row(false);
    }
    // And its EEVDF numbers: the new task joins the fair queue at the mean.
    fairq::reset(idx);
    on_base_priority(idx, prio);
}

/// N7: a slot is (re)used: nothing of the previous occupant's graph state
/// survives (its effective attribute, its boost floor). Task creation, after
/// the slot is claimed and before the task is enqueued, no lock held and
/// interrupts on: the graph's lock is taken here, as in [`on_task_exit`].
pub(super) fn on_slot_graph_reset(idx: usize) {
    if idx < MAX_TASKS {
        PI_PRIO[idx].store(u32::MAX, Ordering::Relaxed);
        DL_BOOST[idx].store(u64::MAX, Ordering::Relaxed);
        // Detach only: the new task is not running, and an owner-died hook
        // (client lock, wake) is the exit path's (N7c).
        waitgraph::task_reset(idx as TaskId);
    }
}

/// N7b: `idx` is exiting (both exit paths, before the slot turns Zombie
/// and before interrupts go off for the last switch): its wait-graph state
/// goes now, not at the slot's reuse. The graph detaches any object it
/// still owns and takes it off any object it waits on; its boost floor is
/// dropped. Task context, no scheduler lock held. Runtime canary `exit-keeps-graph` skips it (ktest
/// `waitgraph_exit_clears_state`).
pub fn on_task_exit(idx: usize) {
    if idx >= MAX_TASKS || CANARY_EXIT_KEEPS_GRAPH.load(Ordering::Relaxed) {
        return;
    }
    waitgraph::task_exit(idx as TaskId);
    PI_PRIO[idx].store(u32::MAX, Ordering::Relaxed);
    DL_BOOST[idx].store(u64::MAX, Ordering::Relaxed);
}

static CANARY_EXIT_KEEPS_GRAPH: AtomicBool = AtomicBool::new(false);

/// Runtime canary `exit-keeps-graph`: the exit path leaves the task's
/// graph state to the slot's reuse (pre-N7b behaviour).
pub fn canary_exit_keeps_graph() {
    CANARY_EXIT_KEEPS_GRAPH.store(true, Ordering::Relaxed);
}

/// Admission placed `idx`'s reservation: its SC is DL with those times.
pub(super) fn on_reserved(idx: usize, r: &rt::Reservation) {
    if let Some(sc) = sc_of(idx) {
        let d = if r.deadline_us == 0 { r.period_us } else { r.deadline_us };
        sc.set_times(r.runtime_us, r.period_us, d);
        store_class(sc, idx, Class::Dl, Some(r.level), 0);
    }
}

/// `idx`'s reservation was dropped: back to the class of its base priority.
pub(super) fn on_released(idx: usize) {
    if let Some(sc) = sc_of(idx) {
        sc.set_times(0, 0, 0);
        let base = unsafe { task_ref(idx) }.base_priority.load(Ordering::Relaxed);
        store_class(sc, idx, Class::Fair, None, base);
        on_base_priority(idx, base);
    }
}

/// The state of one pick on one CPU, built under its run-queue lock.
pub(super) struct PickCtx {
    pub(super) cpu: usize,
    /// The task current on `cpu`.
    pub(super) prev: usize,
    /// The running task competes (no misfit sends it to another CPU).
    pub(super) prev_competes: bool,
    pub(super) prev_class: Option<Class>,
    /// The hart has RT state (`rt::active`).
    pub(super) active: bool,
    /// The ready bitmap.
    pub(super) bm: u32,
    /// A reservation is admitted on the hart.
    pub(super) resv: bool,
    /// The band is exhausted and a task outside it is ready.
    pub(super) skip_band: bool,
    /// The running task gives the hart up even to a worse class.
    pub(super) force: bool,
    /// The running reservation's rank and deadline, if it still competes.
    pub(super) keep: Option<(u32, u64)>,
    /// Reservations rank above the band ([`dl_above_band`]).
    pub(super) classes: bool,
}

/// `canary=sched-class-invert`: the class walk runs its precedence backwards.
static INVERTED: AtomicBool = AtomicBool::new(false);

/// Arm the inverted-precedence canary (boot, once).
pub fn canary_invert_precedence() {
    INVERTED.store(true, Ordering::Relaxed);
}

/// Is the inverted-precedence canary armed? What every kernel walk context
/// answers to [`WalkCtx::inverted`].
#[inline(always)]
pub fn precedence_inverted() -> bool {
    INVERTED.load(Ordering::Relaxed)
}

impl WalkCtx for PickCtx {
    #[inline(always)]
    fn prev_class(&self) -> Option<Class> {
        self.prev_class
    }
    #[inline(always)]
    fn inverted(&self) -> bool {
        precedence_inverted()
    }
}

/// The class the running task competes in: none when it is not running, its
/// class throttles it, or a misfit sends it away.
#[inline(always)]
unsafe fn prev_class(ctx: &PickCtx) -> Option<Class> {
    if !ctx.prev_competes || ctx.force || ctx.prev >= MAX_TASKS {
        return None;
    }
    let t = unsafe { task_ref(ctx.prev) };
    if t.state() != TaskState::Running {
        return None;
    }
    if ctx.active && rt::prev_is_exempt(ctx.prev) {
        return Some(Class::Stop);
    }
    if ctx.keep.is_some() {
        return Some(Class::Dl);
    }
    let p = t.priority.load(Ordering::Relaxed);
    Some(if p >= IDLE_PRIORITY {
        Class::Idle
    } else if RT_ON && p < RT_PRIORITY_THRESHOLD {
        Class::Rt
    } else {
        Class::Fair
    })
}

/// Stop: the exempt band loops, above everything.
pub struct StopClass;
/// DL: the hart's reservation set, EDF.
pub struct DlClass;
/// RT: the band levels, fixed priority, FIFO inside a level, band budget.
pub struct RtClass;
/// Fair: the levels between the band and idle, EEVDF (`fairq.rs`).
pub struct FairClass;
/// Idle: the idle level.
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
    /// Gate canary `dispatch-skip-class`: the walk skips DL, so a queued
    /// reservation waits behind the band.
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
        // Without the RT class the band levels are fair levels, strict
        // priority as the band is (they are not EEVDF tasks: `fairq::is_fair`).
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
        match unsafe { fairq::take(ctx.cpu, true) } {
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

/// This build's classes in precedence.
type Classes = (StopClass, (DlClass, (RtClass, (FairClass, (IdleClass, ())))));

/// The pick on `cpu` (this hart, interrupts masked) with `prev` current on
/// it: the walk over the classes under the CPU's run-queue lock. `Run`: the
/// task is off its queue. `active`: the hart has RT state, and
/// `rt::pick_begin` ran for this `do_schedule`. A refused candidate goes back
/// with `cpu_requeue_self`; a second pick in the same `do_schedule` (the core
/// filter, the context-saving gate) calls this again.
pub(super) unsafe fn pick(cpu: usize, prev: usize, prev_competes: bool, active: bool) -> Step {
    let _g = CpuLockIrqsOff::acquire(cpu);
    let mut ctx = PickCtx {
        cpu,
        prev,
        prev_competes,
        prev_class: None,
        active,
        bm: unsafe { PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) },
        resv: false,
        skip_band: false,
        force: false,
        keep: None,
        classes: true,
    };
    if active {
        unsafe { rt::pick_state(&mut ctx) };
    }
    ctx.prev_class = unsafe { prev_class(&ctx) };
    walk::<PickCtx, Classes>(&mut ctx)
}

/// The tick on `cpu` with `cur` running, after the RT charging: must `cur`
/// give the CPU up? A task of a better class queued takes it; inside its own
/// class, the class decides: RT a more urgent level, fair EEVDF
/// (`fairq::tick`, which also charges), idle any queued task.
#[inline]
pub(super) unsafe fn tick(cpu: usize, cur: usize) -> bool {
    let p = unsafe { task_ref(cur) }.priority.load(Ordering::Relaxed);
    let bm = unsafe { PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) };
    if crate::task::is_rt_priority(p) {
        return bm != 0 && bm.trailing_zeros() < p;
    }
    if fairq::is_fair(p) {
        return unsafe { fairq::tick(cpu, cur, bm & rt::LEVELS_BAND != 0) };
    }
    true
}

/// Is anything queued on this CPU (ktest `sched_class_live`)? Interrupts off
/// for the read, so the caller cannot migrate between the CPU and its bitmap.
pub fn runnable_here() -> bool {
    let s = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    let r = cpu < ncpu() && unsafe { PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) } != 0;
    azos_arch::ARCH.restore(s);
    r
}

/// Per-slot wait-graph boost as a Legacy priority number, `u32::MAX` = none.
static PI_PRIO: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(u32::MAX) }; MAX_TASKS];

/// Per slot: the absolute deadline (µs) of the DL waiter the wait graph boosts
/// the task by, `u64::MAX` for none. A DL-boosted task competes in the DL step
/// with its donor's deadline, not only at the band's top
/// level, where any reservation out-ranks it (`formal/tla/pi_graph.tla`,
/// EdfInheritance).
static DL_BOOST: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(u64::MAX) }; MAX_TASKS];

/// The donor's deadline `idx` is boosted to, if a DL waiter boosts it.
#[inline(always)]
pub fn dl_boost(idx: usize) -> Option<u64> {
    DL_BOOST.get(idx).map(|d| d.load(Ordering::Relaxed)).filter(|&d| d != u64::MAX)
}

/// Runtime canary `pi-dl-top-level`: a DL boost is the band's top level
/// only, with no deadline of its own, so a later-deadline reservation
/// out-ranks the owner.
static CANARY_PI_DL_TOP_LEVEL: AtomicBool = AtomicBool::new(false);

/// Arm runtime canary `pi-dl-top-level` (boot only).
pub fn canary_pi_dl_top_level() {
    CANARY_PI_DL_TOP_LEVEL.store(true, Ordering::Relaxed);
}

/// The deadline (µs) a boost to `to` gives task `idx` in the DL step, or
/// `u64::MAX`: none for a non-DL boost, and none for a ring-3 owner, which
/// the graph never lifts past the band (`graph_floored`).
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

/// The priority floor the wait graph holds `idx` at (`u32::MAX`: none). The
/// donation protocol's base is `min(base_priority, this)`.
#[inline]
pub(super) fn pi_floor(idx: usize) -> u32 {
    PI_PRIO.get(idx).map_or(u32::MAX, |p| p.load(Ordering::Relaxed))
}

/// Per slot (Chain E cut 6): the task's base attribute as one integer
/// ([`PiAttr::quiet_key`]), what [`ClassPiInline::quiet_key`] hands the wait
/// graph's lock-free quiet test (`waitgraph::block_on_quiet`, every IPC call
/// call) in place of two class reads, a jump table and
/// `PiAttr::cmp`. It mirrors the two fields [`ClassPiInline::base_attr`]
/// reads, the SC's class and the task's `base_priority`, and is written
/// wherever the class is ([`store_class`]), which is wherever a base
/// priority is installed: `on_base_priority` runs beside each
/// `base_priority` store (task creation through `on_slot_reset`,
/// `set_current_sched_params`, `rt::set_base_priority`) and takes the
/// priority being installed. A writer that changes it on a live task
/// reports it with [`pi_attr_changed`] after this store, whose fence orders
/// it against a lazy call. The initial value is the class [`SC`] starts in.
static QUIET_KEY: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(PiAttr::Fair { prio: u8::MAX }.quiet_key()) }; MAX_TASKS];

/// The quiet key of a task in `class` at base priority `base`: exactly
/// [`ClassPiInline::base_attr`]'s value as a key, a DL task's being
/// [`waitgraph::QUIET_DL`] (its deadline is read on its own hart).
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

/// `idx`'s quiet key as stored ([`waitgraph::QUIET_DL`] for a slot out of
/// range: never quiet). Inline always: the IPC call reads two
/// (out of line it was two calls and a callee-saved register more).
#[inline(always)]
pub fn quiet_key(idx: usize) -> u32 {
    QUIET_KEY.get(idx).map_or(waitgraph::QUIET_DL, |k| k.load(Ordering::Relaxed))
}

/// Lenders per task slot the wait graph tracks exactly: the clients waiting
/// on the call task at once. Past it the lender is counted and the slot keeps
/// the most urgent of those lent past it until all of them are back
/// (over-boosted, never under).
const LENDERS: usize = 8;

/// Per slot: the priorities lent to the task through [`lent_add`] and not yet
/// returned (`u32::MAX`: an empty entry), its count past [`LENDERS`], and the
/// most urgent of them all, which the graph reads. A task that waits on a
/// call runs, and lends, at the priority lent to it, not only at its base. Kept
/// apart from `priority`, which the graph's own boost also writes: a graph
/// boost read as base would never be taken back.
///
/// Stored as `prio + 1` (0: none, `u32::MAX` read back), so the tables are
/// zero-filled `.bss`, not initialised `.data`.
static LENT: [[AtomicU32; LENDERS]; MAX_TASKS] = [const { [const { AtomicU32::new(0) }; LENDERS] }; MAX_TASKS];
static LENT_OVER: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
static LENT_OVER_MIN: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
static LENT_MIN: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

#[inline(always)]
const fn lent_enc(p: u32) -> u32 {
    p.wrapping_add(1)
}

#[inline(always)]
const fn lent_dec(e: u32) -> u32 {
    e.wrapping_sub(1)
}
static LENT_LOCK: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];

static CANARY_PI_DONATION_BASE: AtomicBool = AtomicBool::new(false);
static CANARY_PI_LENT_CLASS: AtomicBool = AtomicBool::new(false);
static CANARY_PI_LENT_STICKY: AtomicBool = AtomicBool::new(false);

/// Runtime canary `pi-donation-base-key`: the graph reads a lent priority as
/// no part of its waiter's attribute (ktest `a_lent_priority_reaches_the_host`).
pub fn canary_pi_donation_base_key() {
    CANARY_PI_DONATION_BASE.store(true, Ordering::Relaxed);
}

/// Runtime canary `pi-lent-keeps-class`: the lent number is read in the lent-to
/// task's own class, so an RT client lends a fair priority.
pub fn canary_pi_lent_class() {
    CANARY_PI_LENT_CLASS.store(true, Ordering::Relaxed);
}

/// Runtime canary `pi-lent-sticky`: a returned lender stays in the set.
pub fn canary_pi_lent_sticky() {
    CANARY_PI_LENT_STICKY.store(true, Ordering::Relaxed);
}

/// The most urgent priority lent to `idx` and not yet returned.
#[inline(always)]
fn lent_min(idx: usize) -> u32 {
    if CANARY_PI_DONATION_BASE.load(Ordering::Relaxed) {
        return u32::MAX;
    }
    LENT_MIN.get(idx).map_or(u32::MAX, |d| lent_dec(d.load(Ordering::Relaxed)))
}

/// `idx`'s class and priority number as the wait graph reads them: its own, or
/// the lent number in the class that number belongs to when it is more urgent
/// (a client at RT 5 lends RT 5 to a fair task). A reservation or stop task
/// keeps its own.
#[inline(always)]
fn lent_adjust(idx: usize, class: Option<Class>, base: u32) -> (Option<Class>, u32) {
    let lent = lent_min(idx);
    if lent >= base || matches!(class, Some(Class::Dl | Class::Stop | Class::Idle)) {
        return (class, base);
    }
    if CANARY_PI_LENT_CLASS.load(Ordering::Relaxed) {
        return (class, lent);
    }
    let c = if lent < RT_THRESHOLD { Class::Rt } else { class.unwrap_or(Class::Fair) };
    (Some(c), lent)
}

/// `idx`'s class and priority the graph reads, base priority included.
#[inline(always)]
fn graph_class(idx: usize) -> (Option<Class>, u32) {
    lent_adjust(idx, class_of(idx), own_base(idx))
}

#[inline(always)]
fn own_base(idx: usize) -> u32 {
    unsafe { task_ref(idx) }.base_priority.load(Ordering::Relaxed)
}

struct LentGuard(usize);
impl LentGuard {
    fn take(idx: usize) -> Option<Self> {
        let l = LENT_LOCK.get(idx)?;
        while l.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        Some(Self(idx))
    }
}
impl Drop for LentGuard {
    fn drop(&mut self) {
        LENT_LOCK[self.0].store(false, Ordering::Release);
    }
}

fn lent_refresh(idx: usize) {
    let mut m = lent_dec(LENT_OVER_MIN[idx].load(Ordering::Relaxed));
    for e in &LENT[idx] {
        m = m.min(lent_dec(e.load(Ordering::Relaxed)));
    }
    LENT_MIN[idx].store(lent_enc(m), Ordering::Relaxed);
}

/// A client lends `prio` to `idx`.
pub(super) fn lent_add(idx: usize, prio: u32) {
    let Some(_g) = LentGuard::take(idx) else { return };
    match LENT[idx].iter().find(|e| e.load(Ordering::Relaxed) == 0) {
        Some(e) => e.store(lent_enc(prio), Ordering::Relaxed),
        None => {
            LENT_OVER[idx].fetch_add(1, Ordering::Relaxed);
            let cur = lent_dec(LENT_OVER_MIN[idx].load(Ordering::Relaxed));
            LENT_OVER_MIN[idx].store(lent_enc(cur.min(prio)), Ordering::Relaxed);
        }
    }
    lent_refresh(idx);
}

/// A client takes back the `prio` it lent to `idx`.
pub(super) fn lent_remove(idx: usize, prio: u32) {
    if CANARY_PI_LENT_STICKY.load(Ordering::Relaxed) {
        return;
    }
    let Some(_g) = LentGuard::take(idx) else { return };
    match LENT[idx].iter().find(|e| e.load(Ordering::Relaxed) == lent_enc(prio)) {
        Some(e) => e.store(0, Ordering::Relaxed),
        None => {
            if LENT_OVER[idx].load(Ordering::Relaxed) > 0 && LENT_OVER[idx].fetch_sub(1, Ordering::Relaxed) == 1 {
                LENT_OVER_MIN[idx].store(0, Ordering::Relaxed);
            }
        }
    }
    lent_refresh(idx);
}

/// A new occupant of slot `idx`: nothing is lent to it. Under its donation lock.
pub(super) fn lent_clear(idx: usize) {
    if idx >= MAX_TASKS {
        return;
    }
    let Some(_g) = LentGuard::take(idx) else { return };
    for e in &LENT[idx] {
        e.store(0, Ordering::Relaxed);
    }
    LENT_OVER[idx].store(0, Ordering::Relaxed);
    LENT_OVER_MIN[idx].store(0, Ordering::Relaxed);
    LENT_MIN[idx].store(0, Ordering::Relaxed);
}

/// The lent set of `idx` changed: its quiet key follows and the graph re-sorts
/// it. No lock held.
pub(super) fn lent_changed(idx: usize) {
    if idx >= MAX_TASKS {
        return;
    }
    if let Some(k) = QUIET_KEY.get(idx) {
        let (cls, base) = graph_class(idx);
        if let Some(cls) = cls {
            k.store(quiet_key_of(cls, base), Ordering::Relaxed);
        }
    }
    pi_attr_changed(idx);
}

/// Put `idx`'s SC in `class` (`prio`: its level/weight,
/// `SchedContext::set_class`; `None`: the class alone) and store its quiet
/// key for base priority `base`. Every class write goes through here.
#[inline]
fn store_class(sc: &SchedContext, idx: usize, class: Class, prio: Option<u32>, base: u32) {
    match prio {
        Some(p) => sc.set_class(class, p),
        None => sc.class.store(class as u8, Ordering::Relaxed),
    }
    if let Some(k) = QUIET_KEY.get(idx) {
        let (c, b) = lent_adjust(idx, Some(class), base);
        k.store(quiet_key_of(c.unwrap_or(class), b), Ordering::Relaxed);
    }
}

/// The Legacy priority number an effective attribute runs at. Stop and DL
/// take the top level: the class precedence (Q6) puts them above every RT
/// level, and a DL boost also competes in the DL step by its donor's
/// deadline ([`DL_BOOST`]). A DL donor's deadline stays exact in the graph
/// (`waitgraph::effective`) and is installed in EDF by the pick itself when
/// the edge is an IPC call (proxy execution, `rt::proxy_of`): the
/// donor's reservation runs its server, in the donor's deadline order and on
/// the donor's budget. Where it cannot (the server placed on another hart,
/// or a kernel mutex or PI futex edge, whose object the pick cannot follow
/// lock-free), the owner runs at the top level and competes in the DL step by
/// the donor's deadline. RT and fair are their own number: a fair
/// waiter lends its level, and so its EEVDF weight. Idle does not boost.
pub const fn pi_prio(a: PiAttr) -> u32 {
    match a {
        PiAttr::Stop | PiAttr::Dl { .. } => 0,
        PiAttr::Rt { prio } => prio as u32,
        PiAttr::Fair { prio } => prio as u32,
        PiAttr::Idle => u32::MAX,
    }
}

const _: () = assert!(RT_PRIORITY_THRESHOLD <= u8::MAX as u32 && IDLE_PRIORITY <= u8::MAX as u32);

/// `azos_sync::waitgraph::SchedPi` over the dispatch classes.
pub struct ClassPi;

/// The hooks `boot::sched` registers.
pub static PI: ClassPi = ClassPi;

impl ClassPi {
    /// Apply the graph's effective attribute `to` to `idx`: the donor's
    /// deadline first (the pick reads it once the re-bucket below asks for a
    /// switch), then the priority floor.
    fn apply(&self, idx: usize, to: PiAttr) {
        if let Some(d) = DL_BOOST.get(idx) {
            d.store(dl_boost_for(idx, to), Ordering::Relaxed);
        }
        self.write_floor(idx, pi_prio(to));
    }

    /// Install the graph's floor `p` on `idx` and move its live priority:
    /// to `min(base, p)` with no counted donation in flight, else only
    /// upwards (the counted return lands on the floor; `TaskDonation::base`).
    fn write_floor(&self, idx: usize, p: u32) {
        use crate::donation::DonationCell;
        if idx >= MAX_TASKS {
            return;
        }
        // A floor equal to the task's own (lent) attribute is no graph boost: the
        // donation cell reads the floor as part of its base, and would then
        // return to the lent priority, not to the base.
        let own = graph_class(idx).1;
        let p = if own < own_base(idx) && p >= own { u32::MAX } else { p };
        let floored = graph_floored(idx, p);
        if floored != u32::MAX {
            super::note_pi_boost(idx, floored != p);
        }
        let p = floored;
        PI_PRIO[idx].store(p, Ordering::Relaxed);
        let c = super::TaskDonation::new(idx, 0);
        c.lock();
        let target = c.base();
        let cur = c.prio();
        if target != cur && (c.count() == 0 || target < cur) {
            c.apply_prio(target);
        }
        c.unlock();
    }
}

/// The ring-3 floor on a graph boost: `p`, the
/// floor the graph asks for `idx`, never goes more urgent than the ring-3
/// floor ([`super::ring3_floor_at`]:
/// `RT_PRIORITY_THRESHOLD` for a ring-3 task, none for a kernel task), so
/// no kmutex or PI futex waiter lifts a ring-3 owner into the band the tick
/// no longer preempts. The graph's own effective attribute stays exact; only
/// the priority this task runs at is floored. Runtime canary
/// `pi-ring3-unclamped` removes it (ktest `waitgraph_ring3_owner_floored`).
fn graph_floored(idx: usize, p: u32) -> u32 {
    if CANARY_PI_RING3_UNCLAMPED.load(Ordering::Relaxed) {
        return p;
    }
    crate::donation::floored(p, super::ring3_floor_at(idx))
}

static CANARY_PI_RING3_UNCLAMPED: AtomicBool = AtomicBool::new(false);

/// Runtime canary `pi-ring3-unclamped`: a graph boost lifts a ring-3 owner
/// to the donor's priority, past `RT_PRIORITY_THRESHOLD` (pre-10-10).
pub fn canary_pi_ring3_unclamped() {
    CANARY_PI_RING3_UNCLAMPED.store(true, Ordering::Relaxed);
}

impl SchedPi for ClassPi {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        let idx = t as usize;
        if idx >= MAX_TASKS {
            return PiAttr::Idle;
        }
        let (class, base) = graph_class(idx);
        let rt = PiAttr::Rt { prio: base.min(u8::MAX as u32) as u8 };
        match class {
            Some(Class::Stop) => PiAttr::Stop,
            Some(Class::Dl) => {
                // The absolute deadline is the reservation's hart's owner
                // state: read on that hart only; elsewhere the latest
                // deadline keeps the class (above every RT task) and loses
                // only the order inside DL.
                let s = azos_arch::ARCH.disable_all();
                let cpu = crate::smp::current_cpu_id();
                let d = if cpu < ncpu() { unsafe { rt::dl_deadline(cpu, idx) } } else { None };
                azos_arch::ARCH.restore(s);
                PiAttr::Dl { deadline_ns: d.map_or(u64::MAX, |us| us.saturating_mul(1000)) }
            }
            Some(Class::Rt) => rt,
            Some(Class::Idle) => PiAttr::Idle,
            Some(Class::Fair) | None => PiAttr::Fair { prio: base.min(u8::MAX as u32) as u8 },
        }
    }

    fn boost(&self, t: TaskId, to: PiAttr) {
        self.apply(t as usize, to);
    }

    fn unboost(&self, t: TaskId, to: PiAttr) {
        self.apply(t as usize, to);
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

/// [`ClassPi`] with its accessors inline, for the wait graph's lock-free
/// paths (`waitgraph::block_on_lazy` / `unblock_lazy`, every IPC call with
/// call). The same values as [`PI`]; a DL task's base (a deadline read
/// on its hart) and every mutation stay [`PI`]'s, out of line. Every method
/// is `#[inline]` (the three accessors `always`: the IPC call arm is large
/// enough that the inliner otherwise keeps `base_attr` out of line, +40
/// instructions per round trip): nothing of it is compiled unless a lazy
/// path uses it.
pub struct ClassPiInline;

/// The hooks `fastcall` passes to the lazy wait-graph paths.
pub static PI_INLINE: ClassPiInline = ClassPiInline;

impl SchedPi for ClassPiInline {
    #[inline(always)]
    fn base_attr(&self, t: TaskId) -> PiAttr {
        let idx = t as usize;
        let (class, base) = graph_class(idx);
        match class {
            Some(Class::Fair) => PiAttr::Fair { prio: base.min(u8::MAX as u32) as u8 },
            Some(Class::Rt) => PiAttr::Rt { prio: base.min(u8::MAX as u32) as u8 },
            Some(Class::Idle) => PiAttr::Idle,
            Some(Class::Stop) => PiAttr::Stop,
            Some(Class::Dl) | None => PI.base_attr(t),
        }
    }

    /// One load ([`QUIET_KEY`]) in place of [`base_attr`](Self::base_attr)'s
    /// class read, jump table and compare.
    #[inline(always)]
    fn quiet_key(&self, t: TaskId) -> u32 {
        quiet_key(t as usize)
    }

    #[inline]
    fn boost(&self, t: TaskId, to: PiAttr) {
        PI.boost(t, to)
    }

    #[inline]
    fn unboost(&self, t: TaskId, to: PiAttr) {
        PI.unboost(t, to)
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

/// A base attribute of `idx` changed (priority, reservation admitted or
/// dropped): the wait graph re-sorts it and walks. Call with no run-queue,
/// donation or admission lock held.
#[inline]
pub(super) fn pi_attr_changed(idx: usize) {
    if idx < MAX_TASKS {
        waitgraph::attr_changed(idx as TaskId);
    }
}
