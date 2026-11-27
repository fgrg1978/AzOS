// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The class is written at slot creation, base-priority changes, and reservation admission. Never on the switch path.
//! The wait-graph floor is a Legacy priority in `PI_PRIO`. A counted donation's base reads that floor, so a returning donation lands on the boost.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::Interrupts;
use azos_sync::waitgraph::{self, PiAttr, SchedPi, TaskId, WaitObj};

use crate::rt_core::LevelOrder;
use crate::sc::{classify, walk, Class, ClassStep, SchedContext, Step, WalkCtx, NO_CPU};
use crate::task::{TaskState, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

use super::{fairq, ncpu, rt, task_ref, CpuLockIrqsOff, MAX_CPUS, MAX_TASKS, PER_CPU};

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

/// Per-CPU stop task (`usize::MAX` = none). Only read with `SCHED_CLASS_STOP`.
static STOP_TASK: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(usize::MAX) }; MAX_CPUS];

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

/// DL while reserved, stop while a stop task, otherwise priority and `SCHED_DEFAULT`.
pub fn class_for(idx: usize, prio: u32) -> Class {
    let reserved = DL_ON && class_of(idx) == Some(Class::Dl);
    match DEFAULT_CLASS {
        // Legacy does not override idle, the band, or a reservation.
        Some(c) if !reserved && prio < IDLE_PRIORITY && prio >= RT_THRESHOLD => c,
        _ => classify(prio, reserved, is_stop(idx), RT_THRESHOLD, IDLE_PRIORITY),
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
    let idx = unsafe { PER_CPU[cpu].current_idx.load(Ordering::Relaxed) };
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
        let base = unsafe { task_ref(idx) }.base_priority.load(Ordering::Relaxed);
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

/// Whether the inverted-precedence canary is armed.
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

/// None when it is not running, its class throttles it, or a misfit sends it away.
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

/// The exempt band loops, above everything.
pub struct StopClass;
pub struct DlClass;
/// Fixed priority, FIFO inside a level, with a band budget.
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

type Classes = (StopClass, (DlClass, (RtClass, (FairClass, (IdleClass, ())))));

/// A refused candidate is requeued by the caller. A second pick in the same `do_schedule` calls this again.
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

/// A better class queued takes the CPU. Inside a class, RT yields to a more urgent level and fair asks EEVDF.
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

/// Interrupts stay off so the caller cannot migrate between the CPU id and its bitmap.
pub fn runnable_here() -> bool {
    let s = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    let r = cpu < ncpu() && unsafe { PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) } != 0;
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

/// `u32::MAX` means none. A counted donation's base is `min(base_priority, this)`.
#[inline]
pub(super) fn pi_floor(idx: usize) -> u32 {
    PI_PRIO.get(idx).map_or(u32::MAX, |p| p.load(Ordering::Relaxed))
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

/// Past eight lenders the slot keeps only the most urgent until they all return (over-boosted, never under).
const LENDERS: usize = 8;

/// Priorities lent and not yet returned, kept apart from `priority` so a graph boost is not read back as base. Stored as `prio + 1` (0 means none) so the tables are `.bss`.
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

/// Runtime canary `pi-donation-base-key`: a lent priority is no part of the waiter's attribute.
pub fn canary_pi_donation_base_key() {
    CANARY_PI_DONATION_BASE.store(true, Ordering::Relaxed);
}

/// Runtime canary `pi-lent-keeps-class`: the lent number stays in the lent-to task's class, so an RT client lends a fair priority.
pub fn canary_pi_lent_class() {
    CANARY_PI_LENT_CLASS.store(true, Ordering::Relaxed);
}

/// Runtime canary `pi-lent-sticky`: a returned lender stays in the set.
pub fn canary_pi_lent_sticky() {
    CANARY_PI_LENT_STICKY.store(true, Ordering::Relaxed);
}

#[inline(always)]
fn lent_min(idx: usize) -> u32 {
    if CANARY_PI_DONATION_BASE.load(Ordering::Relaxed) {
        return u32::MAX;
    }
    LENT_MIN.get(idx).map_or(u32::MAX, |d| lent_dec(d.load(Ordering::Relaxed)))
}

/// A more urgent lent priority replaces the task's own, except a reservation or stop task.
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

/// No lock held: the quiet key follows and the graph re-sorts.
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

/// Every class write goes through here, and stores the quiet key for base priority `base`.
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

    /// With no counted donation, priority becomes `min(base, p)`. Otherwise it only moves up, so the return lands on the floor.
    fn write_floor(&self, idx: usize, p: u32) {
        use crate::donation::DonationCell;
        if idx >= MAX_TASKS {
            return;
        }
        // A floor equal to the task's own lent attribute is not a graph boost: the donation would return to the lent priority.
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

/// A ring-3 owner never goes more urgent than `RT_PRIORITY_THRESHOLD`, so a kmutex or PI futex waiter cannot lift it into the band.
/// Runtime canary `pi-ring3-unclamped` removes that floor.
fn graph_floored(idx: usize, p: u32) -> u32 {
    if CANARY_PI_RING3_UNCLAMPED.load(Ordering::Relaxed) {
        return p;
    }
    crate::donation::floored(p, super::ring3_floor_at(idx))
}

static CANARY_PI_RING3_UNCLAMPED: AtomicBool = AtomicBool::new(false);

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
        let (class, base) = graph_class(idx);
        let rt = PiAttr::Rt { prio: base.min(u8::MAX as u32) as u8 };
        match class {
            Some(Class::Stop) => PiAttr::Stop,
            Some(Class::Dl) => {
                // Read on the reservation's hart only. Elsewhere the latest deadline keeps the class and loses the order inside DL.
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

/// Same values as [`PI`], inlined for the lock-free IPC path. A DL deadline stays on [`PI`].
/// The three accessors are `always`: otherwise the IPC arm leaves `base_attr` out of line, about 40 instructions a round trip.
pub struct ClassPiInline;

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

    /// One load of [`QUIET_KEY`] instead of the class read and compare.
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

/// Call with no run-queue, donation, or admission lock held.
#[inline]
pub(super) fn pi_attr_changed(idx: usize) {
    if idx < MAX_TASKS {
        waitgraph::attr_changed(idx as TaskId);
    }
}
