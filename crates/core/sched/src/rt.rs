// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Real-time band budget and EDF + CBS on the dispatch path.
//! A child module of `scheduler.rs` (pulled in
//! with `#[path]`), so it reaches the ready queues and the task pool without
//! widening their visibility; the arithmetic it applies is `rt_core.rs`, which
//! the host suite tests.
//!
//! # What it does
//!
//! * **Band budget, per hart.** While a task of the real-time band
//!   (priority < `RT_PRIORITY_THRESHOLD`) runs on a hart and a non-band task is
//!   ready there, the band may use at most `RT_BAND_CAP_PCT` of each
//!   `RT_BAND_WINDOW_MS` window. Past it the pick skips the band levels until
//!   the window ends. With nothing else ready the band keeps the hart. The
//!   kernel safety loops (rt-motor, imu, flight-ctrl, sys-wdt) are exempt
//!: never skipped, never charged ([`exempt_from_band_cap`],
//!   kernel-only). So is a task running on an admitted band reservation:
//!   its CBS polices it, and the window polices only the band tasks without
//!   one, whose budget is the cap less what the hart's band reservations may
//!   run in a window ([`rt_core::band_cap_unreserved`]).
//! * **EDF + CBS, per hart.** A task with a reservation (`Task::rt`, admitted
//!   by [`reserve`]) is pinned to the hart admission placed it on and listed
//!   in that hart's reservation set. A reservation ranks above every band
//!   level ([`rt_core::dl_rank`]; only the `sched-dl-in-level` canary ranks it
//!   inside its own level), earliest absolute deadline first, and preempts
//!   a running task with a later deadline. Run time is charged against the
//!   server budget; every reservation is a hard CBS, throttled until its
//!   deadline when it runs out (the pick skips it).
//!
//! * **Proxy execution: a passive server runs on its caller's reservation**
//!   (seL4 MCS passive servers; the wait graph's stage 2, `azos_sync::
//!   waitgraph`). A reservation whose task is blocked in a call (its
//!   wait-graph IPC call edge) is run by the task at the end of that chain of
//!   calls ([`proxy_of`]) when that task holds no reservation of its own: the
//!   pick orders it by the caller's absolute deadline, and its run time is
//!   charged to the caller's budget (the dispatch tail books it on the
//!   caller's slot). A budget that runs out throttles the proxy exactly as it
//!   would the caller, and the server is told (a timeout notice on its
//!   endpoint, [`set_proxy_timeout_hook`]). Only a server placed on the
//!   reservation's hart can be its proxy (the IPC wake co-locates it,
//!   `wake::ipc_wake_target_cpu`); elsewhere it runs at the priority the
//!   wait graph boosts it to.
//!
//!   **A passive server's per-call budget is enforced** (Kconfig
//!   `IPC_CALL_BUDGET_ENFORCE`). A proxy whose server declares a budget per
//!   call (`call_budget_us` of its row) is metered ([`rt_core::CallMeter`], per
//!   server slot, keyed by the call it serves): the dispatch tail adds each run
//!   to the call's total, the enforcement instant armed for the proxy is the
//!   sooner of the reservation's budget and the call's, and when the call has
//!   used its budget the donation stops. The proxy walk skips a server that is
//!   over budget for its call ([`call_over`]), so the server runs at its own
//!   priority from then on and the reservation's remaining budget stays with
//!   its holder, and the server is told (a notice on its endpoint, one decision
//!   record: [`set_call_budget_hook`]). The holder stays blocked until the
//!   answer; what is kept is its budget, not its deadline.
//!
//! # What it costs when unused
//!
//! The dispatch tail tests one per-hart word ([`FLAGS`]) and the next task's
//! priority; with no band task involved and no reservation on the hart
//! nothing else runs and nothing is armed. The pick path and the tick test
//! the same word. The direct IPC switch is refused only while the word is
//! set or either side is a band task (it bypasses the pick, so it would
//! bypass the accounting too).
//!
//! # Timers
//!
//! Every enforcement instant (band exhaustion, end of an exhausted window,
//! the running reservation's budget, the earliest replenishment of a
//! throttled one) is armed with `timebase::arm_if_earlier`, after the tick
//! handler and the idle boundary have programmed their own event, so it is
//! never overwritten by a later one. A write happens only when the instant
//! is earlier than what the hart already has.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::rt_core::{self, Band, Cbs, HartLoad, Refusal};
use crate::sc::{Class, Step};
use crate::task::{TaskState, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

use super::classes::PickCtx;
use super::{
    cpu_remove, cpu_remove_at, ncpu, prio_bucket, task_mut, task_ref, CpuLockGuard, MAX_CPUS, MAX_TASKS, PER_CPU,
};

/// Reservations one hart can hold.
pub const SET_CAP: usize = 16;

/// Ready-bitmap levels of the band.
const BAND_LEVELS: u32 = (1u32 << RT_PRIORITY_THRESHOLD) - 1;
/// Ready-bitmap levels outside the band, idle excluded (idle is always ready).
const NONBAND_LEVELS: u32 = !BAND_LEVELS & !(1u32 << IDLE_PRIORITY);

/// `FLAGS` bits. Owner-hart bits are set and cleared with RMWs because
/// admission sets [`F_RESV`] from another hart.
const F_BAND_RUN: u32 = 1;
const F_EXHAUSTED: u32 = 2;
const F_RESV: u32 = 4;

/// The window, in counter ticks.
const WINDOW: u64 = azos_time::TIMER_FREQ
    .saturating_mul(azos_limits::RT_BAND_WINDOW_MS)
    / 1_000;

/// The band's share of the window, in percent. `rt-band-canary` turns the
/// budget off (100 %): a band task that never blocks owns its hart again.
#[cfg(not(feature = "rt-band-canary"))]
const CAP_PCT: u32 = azos_limits::RT_BAND_CAP_PCT as u32;
#[cfg(feature = "rt-band-canary")]
const CAP_PCT: u32 = 100;

/// Band run time per window, in counter ticks (`u64::MAX` = no cap).
const CAP: u64 = rt_core::band_cap_ticks(WINDOW, CAP_PCT);

/// Admission limit for the band's reservations on one hart, ppm.
const BAND_LIMIT_PPM: u32 = (azos_limits::RT_BAND_CAP_PCT as u32).saturating_mul(10_000);

/// `rt-cbs-canary`: reservations are never charged, so an overrun is never
/// throttled and its deadline never moves.
const CBS_ON: bool = !cfg!(feature = "rt-cbs-canary");
/// `rt-edf-canary`: inside a level the reservation tasks are taken FIFO.
const EDF_ON: bool = !cfg!(feature = "rt-edf-canary");
/// `rt-admit-canary`: run-time admission accepts every well-formed reservation.
const ADMIT_ON: bool = !cfg!(feature = "rt-admit-canary");

static FLAGS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// One hart's reservation state, in its per-CPU area (NRCPUS:
/// about 1 KiB a CPU, which a `[_; MAX_CPUS]` static charged for every CPU of
/// the Kconfig ceiling). Touched only after `FLAGS[cpu]` says the hart has a
/// reservation, or by admission under [`ADMIT`] for a CPU below `ncpu()`.
pub(crate) struct RtCpu {
    /// Reservation set (`usize::MAX` = empty slot). Written under [`ADMIT`];
    /// read lock-free by the owner hart (`Acquire` pairs with the publishing
    /// `Release`, so the task's `rt` is complete when read).
    set: [AtomicUsize; SET_CAP],
    /// The reservations themselves, one per set slot: written by admission
    /// before the slot is published in `set`, then only by the owner hart.
    /// Not in `Task`: the TCB is layout-frozen (`TASK_SATP_OFFSET`) and sized
    /// per `MAX_TASKS` slot, while reservations are a handful per hart.
    res: core::cell::UnsafeCell<[Cbs; SET_CAP]>,
    /// Owner-hart state (see [`Owner`]).
    owner: core::cell::UnsafeCell<Owner>,
    /// The window budget of the band tasks without a reservation
    /// ([`rt_core::band_cap_unreserved`]): written under [`ADMIT`], read by
    /// the owner hart at its dispatch, pick and tick.
    band_cap: AtomicU64,
}

/// Initial state, written in place when a CPU's area is attached.
unsafe fn rt_cpu_init(p: *mut RtCpu) {
    // SAFETY: the caller hands a zeroed, aligned, exclusive slot.
    unsafe {
        p.write(RtCpu {
            set: [const { AtomicUsize::new(usize::MAX) }; SET_CAP],
            res: core::cell::UnsafeCell::new([Cbs::NONE; SET_CAP]),
            owner: core::cell::UnsafeCell::new(Owner {
                band: Band::NEW, cur: usize::MAX, cur_slot: 0, cur_since: 0, timeout_due: usize::MAX,
                budget_due: usize::MAX, budget_spent: 0, budget_limit: 0,
            }),
            band_cap: AtomicU64::new(CAP),
        })
    };
}

/// Every hart's [`RtCpu`].
///
/// Scope: not one of `azos_sync::scope`'s yet (a bare `PerCpuRemote`): the
/// owner-hart state wants a `PerCpu`, the set is read by other harts
/// lock-free (a `PerCpu<_, true>` read), admission writes under `ADMIT`.
pub(crate) static RT_CPU: azos_percpu::PerCpuRemote<RtCpu> = azos_percpu::PerCpuRemote::with_init(rt_cpu_init);

/// `cpu`'s reservation set. `cpu < ncpu()`.
#[inline(always)]
fn set_of(cpu: usize) -> &'static [AtomicUsize; SET_CAP] {
    // SAFETY: attached at boot for every CPU below `ncpu()`, never freed.
    unsafe { &(*RT_CPU.ptr(cpu)).set }
}

/// `cpu`'s owner state. `cpu < ncpu()`; the owner-hart contract of [`Owner`].
#[inline(always)]
fn owner_of(cpu: usize) -> *mut Owner {
    // SAFETY: as `set_of`; the pointer is dereferenced under `Owner`'s rule.
    unsafe { (*RT_CPU.ptr(cpu)).owner.get() }
}

/// `cpu`'s window budget for the band tasks without a reservation. `cpu < ncpu()`.
#[inline(always)]
fn cap_of(cpu: usize) -> u64 {
    // SAFETY: as `set_of`.
    unsafe { (*RT_CPU.ptr(cpu)).band_cap.load(Ordering::Relaxed) }
}

/// Recompute `cpu`'s [`cap_of`] from the band reservations its set holds.
/// Under [`ADMIT`], after a slot is published or cleared; reads only what
/// admission wrote before publishing (`q`, `density_ppm`, `band`).
fn refresh_band_cap(cpu: usize) {
    let mut booked = 0u64;
    for (k, s) in set_of(cpu).iter().enumerate() {
        if s.load(Ordering::Relaxed) == usize::MAX {
            continue;
        }
        let r = unsafe { res(cpu, k) };
        if r.band {
            booked = booked.saturating_add(rt_core::resv_window_ticks(WINDOW, r.density_ppm, r.q));
        }
    }
    // SAFETY: as `set_of`.
    unsafe { (*RT_CPU.ptr(cpu)).band_cap.store(rt_core::band_cap_unreserved(CAP, booked), Ordering::Relaxed) };
}

/// Owner-hart state: written only by the hart it describes, with interrupts
/// off (dispatch, tick), so it needs no lock.
struct Owner {
    band: Band,
    /// The reservation task running now (`usize::MAX` = none) and its slot.
    cur: usize,
    cur_slot: usize,
    /// When `cur` was last charged.
    cur_since: u64,
    /// A reservation that ran out while a proxy ran on it: its holder, whose
    /// call's server is told once the dispatch path is left
    /// ([`flush_timeout`]). `usize::MAX` = none.
    timeout_due: usize,
    /// A proxy that used up its call's budget: its slot, its spent and its
    /// budget in ticks, whose server is told once the dispatch path is left
    /// ([`flush_budget`]). `usize::MAX` = none.
    budget_due: usize,
    budget_spent: u64,
    budget_limit: u64,
}


/// Per-hart admitted load. Admission and release only.
static ADMIT: azos_sync::SpinLock<[HartLoad; MAX_CPUS]> =
    azos_sync::SpinLock::new([HartLoad { total_ppm: 0, band_ppm: 0 }; MAX_CPUS]);

/// A lock-free copy of each hart's admitted density
/// (`ADMIT[cpu].total_ppm`), written under [`ADMIT`] after every change, read
/// by the energy governor from the tick (where `ADMIT` must not be taken).
#[cfg(feature = "energy")]
pub static ADMITTED_PPM: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Invariant I3: the slack, in counter ticks from `now`, to the
/// nearest real-time deadline a reservation on `cpu` can have — for each
/// reservation, its relative deadline `d` (a release at any instant from now
/// on gets a deadline at least that far), or the time left to its current
/// absolute deadline when that is closer. `u64::MAX` with none.
///
/// Called by `cpu`'s own idle task. The reservations are written by the same
/// hart with interrupts off, so a read here may see one tick's update half
/// done; the answer is an advisory bound for an idle-state choice, and every
/// field read is a naturally aligned word.
#[cfg(feature = "energy")]
pub fn rt_slack(cpu: usize, now: u64) -> u64 {
    let mut slack = u64::MAX;
    if cfg!(feature = "energy-slack-canary") || cpu >= ncpu() || FLAGS[cpu].load(Ordering::Acquire) & F_RESV == 0 {
        return slack;
    }
    for k in 0..SET_CAP {
        if set_of(cpu)[k].load(Ordering::Acquire) == usize::MAX {
            continue;
        }
        // SAFETY: the slot is published; see above for the concurrent writer.
        let r = unsafe { *res(cpu, k) };
        if !r.active() {
            continue;
        }
        let mut s = r.d;
        if r.deadline > now {
            s = s.min(r.deadline - now);
        }
        slack = slack.min(s);
    }
    slack
}

/// Counters, read by [`stats`].
static BAND_THROTTLES: AtomicU32 = AtomicU32::new(0);
static CBS_EXHAUSTED: AtomicU32 = AtomicU32::new(0);
static REFUSALS: AtomicU32 = AtomicU32::new(0);
static ADMITTED: AtomicU32 = AtomicU32::new(0);
static ARM_WRITES: AtomicU32 = AtomicU32::new(0);
static ARM_CALLS: AtomicU32 = AtomicU32::new(0);

/// Kernel safety loops exempt from the band budget:
/// rt-motor, flight-ctrl, imu and sys-wdt are never throttled when the band
/// runs out, and their run time is not charged to it. Set only by
/// [`exempt_from_band_cap`], which the kernel calls for those tasks right
/// after creating them; no syscall and no topology field reaches it. Cleared
/// when the slot is freed or reused.
static EXEMPT: [core::sync::atomic::AtomicBool; MAX_TASKS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];

/// Whether task `idx` is exempt from the band budget. `rt-exempt-canary`:
/// nobody is.
#[inline(always)]
fn exempt(idx: usize) -> bool {
    !cfg!(feature = "rt-exempt-canary")
        && idx < MAX_TASKS
        && EXEMPT[idx].load(Ordering::Relaxed)
}

/// Exempt kernel task `idx` from the band budget: it is never skipped by the
/// pick while the band is exhausted, and its run time is not charged to the
/// band. **Kernel-only**: for the safety loops (actuation, e-stop, watchdog),
/// called once at their creation. Not reachable from ring 3 or the topology —
/// do not add a caller that a user request or a configuration key can drive.
pub fn exempt_from_band_cap(idx: usize) {
    if idx < MAX_TASKS {
        EXEMPT[idx].store(true, Ordering::Relaxed);
        // An exempt loop's SC is the stop class.
        let base = unsafe { task_ref(idx) }.base_priority.load(Ordering::Relaxed);
        super::classes::on_base_priority(idx, base);
    }
}

/// Whether task `idx` is exempt (for the rows and the host-visible counters).
pub fn is_exempt_from_band_cap(idx: usize) -> bool {
    exempt(idx)
}

/// `SCHED_CLASS_RT=n`: no task is in the band, so the band budget is never
/// charged and its paths fold out.
#[inline(always)]
fn is_band(prio: u32) -> bool {
    azos_limits::SCHED_CLASS_RT && prio < RT_PRIORITY_THRESHOLD
}

#[inline(always)]
fn now() -> u64 {
    azos_time::now()
}

/// Whether `cpu` needs the RT paths at all.
#[inline(always)]
pub(super) fn active(cpu: usize) -> bool {
    FLAGS[cpu].load(Ordering::Relaxed) != 0
}

/// Must the direct IPC switch on `cpu` be refused? It bypasses the pick and
/// the dispatch tail, so it must not run while the hart has RT state, nor
/// switch from or to a band task (whose run time the tail charges).
#[inline(always)]
pub(super) fn holds_direct_switch(cpu: usize, target_prio: u32, cur_prio: u32) -> bool {
    active(cpu) || is_band(target_prio) || is_band(cur_prio)
}

/// Bring the owner bits of `FLAGS[cpu]` in line with `o`.
#[inline]
fn sync_flags(cpu: usize, o: &Owner) {
    let want = if o.band.since != 0 { F_BAND_RUN } else { 0 }
        | if o.band.exhausted { F_EXHAUSTED } else { 0 };
    let have = FLAGS[cpu].load(Ordering::Relaxed) & (F_BAND_RUN | F_EXHAUSTED);
    if have != want {
        FLAGS[cpu].fetch_and(!(have & !want), Ordering::Relaxed);
        FLAGS[cpu].fetch_or(want & !have, Ordering::Relaxed);
    }
}

/// The reservation tasks of `cpu` as `(slot, task index)`, in slot order.
///
/// Empty without looking at a slot when `F_RESV` is clear (w14 RTMAX):
/// [`reserve`] fills the slot before it sets the flag, and [`release`] clears
/// the flag only once every slot of the hart is empty, so a clear flag means
/// an empty set (a reservation admitted from another hart is seen from the
/// next pass, as with any reader that loads its slot just before the store).
/// The tick, the pick and the dispatch tail each walked the 16 empty slots
/// while only the band was in use (about 130 instructions per walk in
/// `arm`, measured on riscv64), on the interrupt-to-switch path.
#[inline]
fn set_iter(cpu: usize) -> impl Iterator<Item = (usize, usize)> {
    let n = if FLAGS[cpu].load(Ordering::Acquire) & F_RESV != 0 { SET_CAP } else { 0 };
    set_of(cpu)[..n].iter().enumerate()
        .map(|(k, s)| (k, s.load(Ordering::Acquire)))
        .filter(|&(_, i)| i < MAX_TASKS)
}

/// The slot of `idx` in `cpu`'s set.
#[inline]
fn slot_of(cpu: usize, idx: usize) -> Option<usize> {
    set_of(cpu).iter().position(|s| s.load(Ordering::Acquire) == idx)
}

/// The longest chain of calls [`proxy_of`] follows (the wait graph's own
/// bound, Kconfig `PI_MAX_DEPTH`).
const PROXY_DEPTH: usize = azos_sync::waitgraph::PI_MAX_DEPTH;

azos_common::ro_hook! {
    /// The server a task is blocked calling: `fn(slot) -> Option<server
    /// slot>`, `azos_ipc::fastcall::call_server_of` (the task's wait-graph
    /// edge is an IPC call node). Unset: no proxy execution (host suites).
    /// A function address because `azos_ipc` is
    /// above this crate.
    static CALL_SERVER_HOOK: fn(usize) -> Option<usize>;
}

/// Install [`CALL_SERVER_HOOK`]. Once, at boot.
pub fn set_call_server_hook(hook: fn(usize) -> Option<usize>) {
    CALL_SERVER_HOOK.set(hook);
}

/// The proxy of reservation holder `holder` (see the module doc): the task
/// at the end of its chain of calls ([`rt_core::proxy_chain`], at most
/// [`PROXY_DEPTH`] hops), if it holds no reservation of its own. `None`
/// otherwise: the holder runs itself, or nothing runs on the reservation.
#[inline]
fn proxy_of(holder: usize) -> Option<usize> {
    let hook = CALL_SERVER_HOOK.get()?;
    if holder >= MAX_TASKS {
        return None;
    }
    rt_core::proxy_chain(
        holder,
        PROXY_DEPTH,
        |t| unsafe { task_ref(t) }.state() == TaskState::Blocked,
        |t| hook(t).filter(|&s| s < MAX_TASKS && !call_is_over(s)),
        |t| super::classes::class_of(t) == Some(crate::sc::Class::Dl),
    )
}

/// The task that runs reservation `k` of `cpu` (holder `holder`) when one of
/// the two is queued and ready here: the holder itself, else its proxy.
#[inline]
unsafe fn runner(cpu: usize, holder: usize) -> Option<usize> {
    let ready_here = |i: usize| {
        let t = unsafe { task_ref(i) };
        t.queued.load(Ordering::Relaxed) && t.state() == TaskState::Ready
    };
    if ready_here(holder) {
        return Some(holder);
    }
    proxy_of(holder).filter(|&s| ready_here(s) && unsafe { task_ref(s) }.context.tp as usize == cpu)
}

/// The slot of `cpu` whose reservation `idx` runs on: its own, else the one
/// it is the proxy of.
#[inline]
fn charged_slot(cpu: usize, idx: usize) -> Option<usize> {
    slot_of(cpu, idx).or_else(|| set_iter(cpu).find(|&(_, h)| proxy_of(h) == Some(idx)).map(|(k, _)| k))
}

azos_common::ro_hook! {
    /// A reservation ran out while a proxy served its holder's call: `fn(holder
    /// slot)`, `azos_ipc::fastcall::proxy_timed_out` (the server gets a timeout
    /// notice on its endpoint). Unset: nobody is told.
    static PROXY_TIMEOUT_HOOK: fn(usize);
}

/// Install [`PROXY_TIMEOUT_HOOK`]. Once, at boot.
pub fn set_proxy_timeout_hook(hook: fn(usize)) {
    PROXY_TIMEOUT_HOOK.set(hook);
}

azos_common::ro_hook! {
    /// The key of the call the task in slot `idx` serves under a reservation it
    /// borrowed: the low bits of its reply warrant's handle, or `u64::MAX` when it
    /// serves none: `azos_ipc::fastcall::call_key_of`. Unset: no call is metered.
    static CALL_KEY_HOOK: fn(usize) -> u64;
}

/// Install [`CALL_KEY_HOOK`]. Once, at boot.
pub fn set_call_key_hook(hook: fn(usize) -> u64) {
    CALL_KEY_HOOK.set(hook);
}

azos_common::ro_hook! {
    /// A proxy used up its server's per-call budget: `fn(server slot, ticks
    /// spent, ticks of budget)`, `azos_syscall::ipc_deadline::call_budget_spent`
    /// (the server gets a notice for the call, one decision record). From the pick
    /// or the tick, interrupts off, no run-queue lock held. Unset: nobody is told.
    static CALL_BUDGET_HOOK: fn(usize, u64, u64);
}

/// Install [`CALL_BUDGET_HOOK`]. Once, at boot.
pub fn set_call_budget_hook(hook: fn(usize, u64, u64)) {
    CALL_BUDGET_HOOK.set(hook);
}

/// Kconfig `IPC_CALL_BUDGET_ENFORCE`; the runtime canary `ipc-budget-canary`
/// turns it off for one boot (the holder's reservation is throttled instead).
const BUDGET_ON: bool = azos_limits::IPC_CALL_BUDGET_ENFORCE;

static CANARY_BUDGET_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-budget-canary` runtime canary (boot only): no per-call budget
/// is enforced.
pub fn canary_budget_off() {
    CANARY_BUDGET_OFF.store(true, Ordering::Relaxed);
}

/// What each server slot has spent on the call it serves as a proxy
/// ([`rt_core::CallMeter`] as a word). Written by the hart that runs the proxy,
/// read by any hart's pick.
static CALL_METER: [core::sync::atomic::AtomicU64; MAX_TASKS] = [const { core::sync::atomic::AtomicU64::new(0) }; MAX_TASKS];

/// Proxies stopped for using their call's budget since boot.
static CALL_BUDGET_STOPS: AtomicU32 = AtomicU32::new(0);


/// Proxies stopped for using their call's budget since boot.
pub fn call_budget_stops() -> u32 {
    CALL_BUDGET_STOPS.load(Ordering::Relaxed)
}

/// Is a per-call budget enforced at all? A load for the canary when the
/// Kconfig is on.
#[inline(always)]
fn budget_on() -> bool {
    BUDGET_ON && !CANARY_BUDGET_OFF.load(Ordering::Relaxed)
}

/// What each slot's topology row declares as the time one call may spend on a
/// borrowed reservation (`donate_budget_us`), microseconds; 0 = none. Separate from
/// the SC's `call_budget_us`, which admission and placement read.
static DONATE_BUDGET_US: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// Record the donation budget of the task in slot `idx` (0 clears it: a slot's
/// reuse must not inherit the last task's).
pub fn set_donate_budget(idx: usize, us: u32) {
    if let Some(d) = DONATE_BUDGET_US.get(idx) {
        d.store(us, Ordering::Relaxed);
    }
}

/// The budget per call the scheduler holds the server in slot `idx` to on a
/// borrowed reservation, counter ticks; 0 = none declared.
#[inline]
fn call_limit(idx: usize) -> u64 {
    match DONATE_BUDGET_US.get(idx).map(|d| d.load(Ordering::Relaxed)) {
        Some(us) if us != 0 => rt_core::us_to_ticks(us as u64, azos_time::TIMER_FREQ),
        _ => 0,
    }
}

/// The key of the call slot `idx` serves, if it serves one.
#[inline]
fn call_key(idx: usize) -> Option<u64> {
    let k = CALL_KEY_HOOK.get().map_or(u64::MAX, |h| h(idx));
    (k != u64::MAX).then_some(k)
}

/// Has the proxy in slot `s` used up the budget of the call it serves? Costs a
/// load of the server's scheduling context for a server that declares none.
#[inline]
fn call_is_over(s: usize) -> bool {
    if !budget_on() {
        return false;
    }
    let limit = call_limit(s);
    if limit == 0 {
        return false;
    }
    match call_key(s) {
        Some(k) => rt_core::call_over(rt_core::CallMeter(CALL_METER[s].load(Ordering::Relaxed)), k, limit),
        None => false,
    }
}

/// Tell the server of a reservation that ran out under it ([`Owner::timeout_due`]).
/// Called by the pick and the tick of `cpu` once its owner state is written
/// and before a run-queue lock is taken; the hook wakes a port's waiters, as
/// an interrupt's delivery does.
#[inline]
fn flush_timeout(o: &mut Owner) {
    if o.timeout_due == usize::MAX {
        return;
    }
    let holder = core::mem::replace(&mut o.timeout_due, usize::MAX);
    if let Some(hook) = PROXY_TIMEOUT_HOOK.get() {
        hook(holder);
    }
}

/// Tell the server of a call that used up its per-call budget under a borrowed
/// reservation ([`Owner::budget_due`]). Called where [`flush_timeout`] is.
#[inline]
fn flush_budget(o: &mut Owner) {
    if o.budget_due == usize::MAX {
        return;
    }
    let s = core::mem::replace(&mut o.budget_due, usize::MAX);
    // The proxy no longer runs on the reservation: its run time is not charged
    // to the holder from here (the next switch finds no reservation to book).
    if o.cur == s {
        o.cur = usize::MAX;
    }
    CALL_BUDGET_STOPS.fetch_add(1, Ordering::Relaxed);
    if let Some(hook) = CALL_BUDGET_HOOK.get() {
        hook(s, o.budget_spent, o.budget_limit);
    }
}

/// Must a server `idx` woken on `cpu` by `waker` stay there, whatever
/// outranks its own priority (`wake::ipc_wake_target_cpu`)? Yes when the
/// waker holds a reservation on `cpu` and the server none: the server runs
/// on the waker's reservation there ([`proxy_of`]).
#[inline]
pub(super) fn proxy_target(cpu: usize, waker: usize, idx: usize) -> bool {
    waker < MAX_TASKS
        && reserved_here(cpu, waker)
        && super::classes::class_of(idx) != Some(crate::sc::Class::Dl)
}

/// Does `cpu` hold a reservation for `idx`? A reservation is the DL class's,
/// whatever level it queues at: the fair pick (`fairq.rs`) leaves it out.
#[inline]
pub(super) fn reserved_here(cpu: usize, idx: usize) -> bool {
    FLAGS[cpu].load(Ordering::Relaxed) & F_RESV != 0 && slot_of(cpu, idx).is_some()
}

/// The reservation in slot `k` of `cpu`. Owner hart, or admission under
/// [`ADMIT`] before the slot is published.
#[inline(always)]
unsafe fn res(cpu: usize, k: usize) -> &'static mut Cbs {
    unsafe { &mut (*(*RT_CPU.ptr(cpu)).res.get())[k] }
}

/// The CBS release rule at a wake (`Cbs::release`). `rt-wake-rate-canary`
/// tests the budget against the bandwidth `q / t` instead of the density
/// `q / d`: a self-suspending server with `d < t` then runs above its density.
#[inline(always)]
fn wake(r: &mut Cbs, now: u64) {
    if cfg!(feature = "rt-wake-rate-canary") {
        r.release_at_rate(now, r.t);
    } else {
        r.release(now);
    }
}

/// Apply the clock to the hart's reservations at `now`: replenish the
/// throttled ones whose deadline has come, release the ones that woke.
#[inline]
unsafe fn refresh_set(cpu: usize, now: u64) {
    for (k, idx) in set_iter(cpu) {
        let r = unsafe { res(cpu, k) };
        if r.throttled && r.replenish_if_due(now) {
            irq_sc_changed(idx, false);
        }
        if r.release_due && unsafe { task_ref(idx) }.state() == TaskState::Ready {
            wake(r, now);
        }
    }
}

/// Arm the earliest enforcement instant of `cpu` (see the module doc).
unsafe fn arm(cpu: usize, now: u64) {
    let o = unsafe { &*owner_of(cpu) };
    let mut at = u64::MAX;
    let cap = cap_of(cpu);
    if o.band.since != 0 && !o.band.exhausted && cap != u64::MAX {
        let bm = unsafe { PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) };
        if bm & NONBAND_LEVELS != 0 {
            at = at.min(o.band.exhaust_at(now, cap));
        }
    }
    if o.band.exhausted {
        at = at.min(o.band.window_end(WINDOW));
    }
    if CBS_ON && o.cur < MAX_TASKS {
        let r = unsafe { res(cpu, o.cur_slot) };
        if !r.throttled {
            let mut run = r.budget;
            // A proxy is also bounded by what is left of its call's budget.
            if budget_on() && is_proxy_run(cpu, o) {
                let limit = call_limit(o.cur);
                if limit != 0 {
                    if let Some(k) = call_key(o.cur) {
                        let m = rt_core::CallMeter(CALL_METER[o.cur].load(Ordering::Relaxed));
                        run = rt_core::proxy_run_bound(run, m, k, limit);
                    }
                }
            }
            at = at.min(o.cur_since.saturating_add(run).max(now.saturating_add(1)));
        }
    }
    for (k, _) in set_iter(cpu) {
        let r = unsafe { res(cpu, k) };
        if r.throttled {
            at = at.min(r.deadline.max(now.saturating_add(1)));
        }
    }
    if at != u64::MAX {
        ARM_CALLS.fetch_add(1, Ordering::Relaxed);
        if azos_time::arm_if_earlier(at) {
            ARM_WRITES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The task running on this hart has just taken a call under a reply warrant
/// with a deadline (`azos_syscall::ipc_v2::sys_ipc_accept_v2`): if it is a proxy
/// on a reservation, the call's budget bounds this run from here, so the
/// enforcement instant is armed again. Before the accept the server held no
/// warrant, so the dispatch that put it on the reservation could not name the call.
pub fn call_began(idx: usize) {
    // Only a server that declares a budget per call is metered.
    if !budget_on() || call_limit(idx) == 0 {
        return;
    }
    use azos_arch::Interrupts as _;
    let s = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    if cpu < ncpu() && active(cpu) {
        let o = unsafe { &*owner_of(cpu) };
        if o.cur == idx && is_proxy_run(cpu, o) {
            unsafe { arm(cpu, now()) };
        }
    }
    azos_arch::ARCH.restore(s);
}

/// Re-arm after something reprogrammed this hart's comparator (the idle
/// boundary's `set_next_tick_tickless`): a throttled reservation or an
/// exhausted window must not be slept past.
#[inline(always)]
pub(super) unsafe fn rearm(cpu: usize) {
    if active(cpu) {
        unsafe { arm(cpu, now()) };
    }
}

/// Is the task running on `cpu` a proxy on a reservation (its slot's holder is
/// another task)?
#[inline]
fn is_proxy_run(cpu: usize, o: &Owner) -> bool {
    let holder = set_of(cpu)[o.cur_slot].load(Ordering::Relaxed);
    holder != o.cur && holder < MAX_TASKS
}

/// `elapsed` ticks of the proxy `o.cur` on the call it serves: added to the
/// call's total, and the proxy marked for a notice when the total is its budget.
#[inline]
fn charge_call(o: &mut Owner, elapsed: u64) {
    let limit = call_limit(o.cur);
    if limit == 0 {
        return;
    }
    let Some(key) = call_key(o.cur) else { return };
    let before = rt_core::CallMeter(CALL_METER[o.cur].load(Ordering::Relaxed));
    let after = before.charge(key, elapsed);
    CALL_METER[o.cur].store(after.0, Ordering::Relaxed);
    if rt_core::call_over(after, key, limit) && !rt_core::call_over(before, key, limit) {
        o.budget_due = o.cur;
        o.budget_spent = after.spent(key);
        o.budget_limit = limit;
    }
}

/// Charge the running reservation of `cpu` up to `now`. With `running`, a
/// budget that ran out is an overrun (exhaust: throttle or postpone).
/// Returns whether it ran out.
#[inline]
unsafe fn charge_cur(cpu: usize, o: &mut Owner, now: u64, running: bool) -> bool {
    let r = unsafe { res(cpu, o.cur_slot) };
    let ran = now.saturating_sub(o.cur_since);
    if budget_on() && is_proxy_run(cpu, o) {
        charge_call(o, ran);
    }
    o.cur_since = now;
    let (out, exhausted) = match (CBS_ON, running) {
        (false, _) => (false, false),
        (true, true) => r.charge_running(ran, now),
        (true, false) => (r.charge(ran), false),
    };
    if exhausted {
        CBS_EXHAUSTED.fetch_add(1, Ordering::Relaxed);
        if r.throttled {
            irq_sc_changed(o.cur, true);
        }
        // A proxy ran it out: the holder's call has used the budget it lent.
        let holder = set_of(cpu)[o.cur_slot].load(Ordering::Relaxed);
        if holder != o.cur && holder < MAX_TASKS {
            o.timeout_due = holder;
        }
    }
    out
}

/// The dispatch tail: `cpu` switches from `old_idx` (`usize::MAX` for none)
/// to `next_idx`. Called right before `context_switch`, after every other
/// comparator write of the switch.
#[inline(always)]
pub(super) unsafe fn on_switch(cpu: usize, next_idx: usize) {
    let next_prio = unsafe { task_ref(next_idx).priority.load(Ordering::Relaxed) };
    unsafe { on_switch_prio(cpu, next_idx, next_prio) };
}

/// [`on_switch`] for a caller that already loaded `next`'s priority.
#[inline(always)]
pub(super) unsafe fn on_switch_prio(cpu: usize, next_idx: usize, next_prio: u32) {
    if FLAGS[cpu].load(Ordering::Relaxed) == 0 && !is_band(next_prio) {
        return;
    }
    unsafe { on_switch_slow(cpu, next_idx, next_prio) };
}

#[inline(never)]
unsafe fn on_switch_slow(cpu: usize, next_idx: usize, next_prio: u32) {
    let now = now();
    let o = unsafe { &mut *owner_of(cpu) };
    if o.band.since != 0 {
        o.band.stop(now, WINDOW, cap_of(cpu));
    }
    if o.cur < MAX_TASKS {
        let st = unsafe { task_ref(o.cur) }.state();
        // Blocked: the CBS release rule runs when it is picked again.
        // Preempted (Ready) with nothing left: the overrun the tick or the
        // one-shot caught a little late.
        let running = st != TaskState::Blocked && st != TaskState::Zombie;
        unsafe { charge_cur(cpu, o, now, running) };
        if st == TaskState::Blocked {
            unsafe { res(cpu, o.cur_slot) }.release_due = true;
        }
        o.cur = usize::MAX;
    }
    let slot = if FLAGS[cpu].load(Ordering::Relaxed) & F_RESV != 0 { charged_slot(cpu, next_idx) } else { None };
    let band_resv = slot.is_some_and(|k| unsafe { res(cpu, k) }.band);
    if rt_core::band_charged(next_prio, RT_PRIORITY_THRESHOLD, rt_core::band_window_free(exempt(next_idx), band_resv)) {
        o.band.start(now);
    }
    if let Some(k) = slot {
        let r = unsafe { res(cpu, k) };
        if r.release_due {
            wake(r, now);
        }
        o.cur = next_idx;
        o.cur_slot = k;
        o.cur_since = now;
    }
    sync_flags(cpu, o);
    unsafe { arm(cpu, now) };
}

/// Is `idx` a throttled reservation of `cpu`?
#[inline]
unsafe fn throttled(cpu: usize, idx: usize) -> bool {
    match slot_of(cpu, idx) {
        Some(k) => unsafe { res(cpu, k) }.throttled,
        None => false,
    }
}

/// Ready queue `level` of `cpu`: the first entry that is not a throttled
/// reservation. Caller holds `CPU_LOCKS[cpu]`.
unsafe fn ring_first_eligible(cpu: usize, level: usize, resv: bool) -> Option<usize> {
    let q = &super::cpu_queues(cpu)[level];
    q.iter(&super::RQ_LINKS).find(|&idx| idx < MAX_TASKS && !(resv && unsafe { throttled(cpu, idx) }))
}

/// Ring `level` of `cpu`: the first exempt entry that is not a throttled
/// reservation. Caller holds `CPU_LOCKS[cpu]`.
unsafe fn ring_first_exempt(cpu: usize, level: usize, resv: bool) -> Option<usize> {
    let q = &super::cpu_queues(cpu)[level];
    q.iter(&super::RQ_LINKS).find(|&idx| exempt(idx) && !(resv && unsafe { throttled(cpu, idx) }))
}

// ───────────────────── levels and deadlines the classes read ──────────────────────

/// Ready-bitmap levels of the band, outside it (idle excluded), and idle.
pub(super) const LEVELS_BAND: u32 = BAND_LEVELS;
pub(super) const LEVELS_NONBAND: u32 = NONBAND_LEVELS;
pub(super) const LEVELS_IDLE: u32 = 1u32 << IDLE_PRIORITY;

/// The absolute deadline of `idx`'s reservation on `cpu`. Owner state.
pub(super) unsafe fn dl_deadline(cpu: usize, idx: usize) -> Option<u64> {
    slot_of(cpu, idx).map(|k| unsafe { res(cpu, k) }.deadline)
}

/// The most urgent queued exempt band loop of `cpu` (its level, its task),
/// throttled reservations skipped. Caller holds `CPU_LOCKS[cpu]`; `bm` is
/// the ready bitmap read under it.
unsafe fn first_exempt(cpu: usize, bm: u32, resv: bool) -> Option<(u32, usize)> {
    let mut bl = bm & BAND_LEVELS;
    while bl != 0 {
        let l = bl.trailing_zeros() as usize;
        if let Some(idx) = unsafe { ring_first_exempt(cpu, l, resv) } {
            return Some((l as u32, idx));
        }
        bl &= bl - 1;
    }
    None
}

// ───────────────────── the class steps of the walk ──────────────────────

/// The pick's charging on a hart with RT state ([`active`]), once per
/// `do_schedule` and before the run-queue lock: the band window, the running
/// reservation's budget, the reservation set, the flags, the proxy timeouts.
/// `prev` is the task current on `cpu`, still `Running` if it was preempted.
pub(super) unsafe fn pick_begin(cpu: usize, prev: usize) {
    let now = now();
    let o = unsafe { &mut *owner_of(cpu) };
    if o.band.since != 0 {
        o.band.charge(now, WINDOW, cap_of(cpu));
    } else if o.band.exhausted {
        o.band.roll(now, WINDOW);
    }
    if o.cur < MAX_TASKS && o.cur == prev && unsafe { task_ref(prev) }.state() == TaskState::Running {
        unsafe { charge_cur(cpu, o, now, true) };
    }
    unsafe { refresh_set(cpu, now) };
    sync_flags(cpu, o);
    flush_timeout(o);
    flush_budget(o);
}

/// The RT state of one pick, read under `CPU_LOCKS[cpu]`: whether the band
/// is skipped, whether the running task must go even to a worse class (its
/// band is skipped, or its reservation is throttled), and the rank and
/// deadline it keeps the hart with if it is a reservation that still comes
/// first.
pub(super) unsafe fn pick_state(ctx: &mut PickCtx) {
    let cpu = ctx.cpu;
    let o = unsafe { &*owner_of(cpu) };
    ctx.resv = FLAGS[cpu].load(Ordering::Relaxed) & F_RESV != 0;
    // Every reservation ranks above the band (`rt_core::dl_rank`).
    ctx.classes = super::classes::dl_above_band();
    ctx.skip_band = o.band.exhausted && ctx.bm & NONBAND_LEVELS != 0;
    let prev = ctx.prev;
    if prev < MAX_TASKS {
        let t = unsafe { task_ref(prev) };
        if t.state() == TaskState::Running {
            let p = prio_bucket(t.priority.load(Ordering::Relaxed)) as u32;
            let r = if o.cur == prev { Some(unsafe { res(cpu, o.cur_slot) }) } else { None };
            let boost = super::classes::dl_boost(prev);
            let free = rt_core::band_window_free(exempt(prev) || boost.is_some(), r.as_ref().is_some_and(|r| r.band));
            if rt_core::band_throttled(p, RT_PRIORITY_THRESHOLD, free, ctx.skip_band) {
                ctx.force = true;
                BAND_THROTTLES.fetch_add(1, Ordering::Relaxed);
            } else if let Some(r) = r {
                if r.throttled {
                    ctx.force = true;
                } else {
                    let d = boost.map_or(r.deadline, |b| b.min(r.deadline));
                    ctx.keep = Some((rt_core::dl_rank(ctx.classes, p), d));
                }
            } else if let Some(b) = boost {
                // A DL waiter boosts it: it keeps the hart by its donor's deadline.
                ctx.keep = Some((rt_core::dl_rank(ctx.classes, p), b));
            }
        }
    }
}

/// Is the running task an exempt band loop (the stop class)?
#[inline(always)]
pub(super) fn prev_is_exempt(prev: usize) -> bool {
    exempt(prev)
}

/// The stop class's step: the exempt band loops (actuation, e-stop,
/// watchdog) run above DL and the rest of the band.
/// Between two of them the more urgent level wins; a tie keeps the running one.
pub(super) unsafe fn step_stop(ctx: &mut PickCtx) -> Step {
    if !ctx.active {
        return Step::Pass;
    }
    let running = if ctx.prev_class == Some(Class::Stop) {
        Some(prio_bucket(unsafe { task_ref(ctx.prev) }.priority.load(Ordering::Relaxed)) as u32)
    } else {
        None
    };
    let queued = unsafe { first_exempt(ctx.cpu, ctx.bm, ctx.resv) };
    match rt_core::stop_pick(running, queued.map(|(l, _)| l)) {
        rt_core::StopPick::Keep => Step::Keep,
        rt_core::StopPick::Take => match queued {
            Some((l, idx)) if unsafe { cpu_remove_at(ctx.cpu, idx, l as usize) } => Step::Run { idx, force: true },
            _ => Step::Pass,
        },
        rt_core::StopPick::Pass => Step::Pass,
    }
}

/// The DL class's step: the eligible queued reservation EDF runs first (its
/// holder, or its proxy), against the running reservation, which keeps the
/// hart unless a queued one has an earlier deadline. A reservation taken
/// past a running band task at a better level forces the switch.
pub(super) unsafe fn step_dl(ctx: &mut PickCtx) -> Step {
    if !ctx.active {
        return Step::Pass;
    }
    let cpu = ctx.cpu;
    let classes = ctx.classes;
    let mut best = usize::MAX;
    let (mut bp, mut bd) = (u32::MAX, u64::MAX);
    let mut best_level = 0u32;
    for (k, holder) in set_iter(cpu) {
        let r = unsafe { res(cpu, k) };
        if r.throttled {
            continue;
        }
        let Some(idx) = (unsafe { runner(cpu, holder) }) else { continue };
        let t = unsafe { task_ref(idx) };
        let p = prio_bucket(t.priority.load(Ordering::Relaxed)) as u32;
        let free = rt_core::band_window_free(exempt(idx) || super::classes::dl_boost(idx).is_some(), r.band);
        if rt_core::band_throttled(p, RT_PRIORITY_THRESHOLD, free, ctx.skip_band) {
            continue;
        }
        let level = p;
        let p = rt_core::dl_rank(classes, p);
        let d = super::classes::dl_boost(idx).map_or(r.deadline, |b| b.min(r.deadline));
        if best == usize::MAX || rt_core::edf_before(p, d, bp, bd) {
            best = idx;
            bp = p;
            bd = d;
            best_level = level;
        }
    }
    // Tasks a DL waiter boosts (D4) run at the band's top level and compete
    // here by their donor's deadline; a reservation holder among them was
    // ranked above with the earlier of the two.
    if ctx.bm & 1 != 0 {
        let q = &super::cpu_queues(cpu)[0];
        for idx in q.iter(&super::RQ_LINKS) {
            if idx >= MAX_TASKS || slot_of(cpu, idx).is_some() {
                continue;
            }
            let Some(d) = super::classes::dl_boost(idx) else { continue };
            let p = rt_core::dl_rank(classes, 0);
            if best == usize::MAX || rt_core::edf_before(p, d, bp, bd) {
                best = idx;
                bp = p;
                bd = d;
                best_level = 0;
            }
        }
    }
    // The most urgent level the later classes would take, the running task's
    // included. Every reservation ranks 0 in the dispatch order, so this only
    // matters under canary `sched-dl-in-level`, which ranks a reservation by
    // its level again.
    let mut l = {
        let levels = if ctx.skip_band { ctx.bm & !BAND_LEVELS } else { ctx.bm };
        if levels != 0 { levels.trailing_zeros() } else { u32::MAX }
    };
    if ctx.keep.is_none() && ctx.prev_class.is_some() {
        l = l.min(prio_bucket(unsafe { task_ref(ctx.prev) }.priority.load(Ordering::Relaxed)) as u32);
    }
    if let Some((kp, kd)) = ctx.keep {
        // Canary: no deadline order, so a running reservation keeps the hart
        // against a queued one of its rank.
        let wins = best == usize::MAX
            || if EDF_ON { !rt_core::edf_before(bp, bd, kp, kd) } else { kp <= bp };
        if wins && kp <= l {
            return Step::Keep;
        }
    }
    if best == usize::MAX || bp > l {
        return Step::Pass;
    }
    let idx = if EDF_ON {
        best
    } else {
        // Canary: FIFO among the eligible entries of the best's level (its
        // rank is 0 under the default order, not its level).
        unsafe { ring_first_eligible(cpu, best_level as usize, ctx.resv) }.unwrap_or(best)
    };
    if unsafe { cpu_remove(cpu, idx) } {
        // The reservation may sit at a worse level than the running band
        // task it displaces.
        Step::Run { idx, force: ctx.force || classes }
    } else {
        Step::Keep
    }
}

/// The band's step (the RT class; the fair class's first part when the RT
/// class is compiled out): the first eligible task of the most urgent band
/// level, FIFO inside a level; skipped while the band is exhausted and a
/// task outside it is ready. A running band task keeps the hart against a
/// worse level and gives it up to its own (round robin).
pub(super) unsafe fn step_band(ctx: &mut PickCtx) -> Step {
    let prev_band = ctx.prev_class.is_some()
        && ctx.keep.is_none()
        && !matches!(ctx.prev_class, Some(Class::Stop))
        && unsafe { task_ref(ctx.prev) }.priority.load(Ordering::Relaxed) < RT_PRIORITY_THRESHOLD;
    if !(ctx.active && ctx.skip_band) {
        let mut levels = ctx.bm & BAND_LEVELS;
        while levels != 0 {
            let l = levels.trailing_zeros() as usize;
            if let Some(idx) = unsafe { ring_first_eligible(ctx.cpu, l, ctx.resv) } {
                if prev_band
                    && unsafe { task_ref(idx) }.priority.load(Ordering::Relaxed)
                        > unsafe { task_ref(ctx.prev) }.priority.load(Ordering::Relaxed)
                {
                    return Step::Keep;
                }
                // Off the ring it was found in, whatever its priority says now.
                if unsafe { cpu_remove_at(ctx.cpu, idx, l) } {
                    return Step::Run { idx, force: ctx.force };
                }
            }
            levels &= levels - 1;
        }
    }
    if prev_band { Step::Keep } else { Step::Pass }
}

/// The idle class's step: the idle level's task.
pub(super) unsafe fn step_idle(ctx: &mut PickCtx) -> Step {
    if ctx.bm & LEVELS_IDLE == 0 {
        return Step::Pass;
    }
    match unsafe { ring_first_eligible(ctx.cpu, IDLE_PRIORITY as usize, ctx.resv) } {
        Some(idx) if unsafe { cpu_remove_at(ctx.cpu, idx, IDLE_PRIORITY as usize) } => Step::Run { idx, force: ctx.force },
        _ => Step::Pass,
    }
}

/// The timer tick (and reschedule IPI) on `cpu` with `cur_idx` running
/// (`usize::MAX` when nothing real runs). Charges, rolls, replenishes and
/// arms; returns whether the current task must be preempted.
pub(super) unsafe fn tick(cpu: usize, cur_idx: usize) -> bool {
    let now = now();
    let o = unsafe { &mut *owner_of(cpu) };
    let bm = unsafe { PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed) };
    let mut preempt = false;
    if o.band.since != 0 {
        o.band.charge(now, WINDOW, cap_of(cpu));
        if o.band.exhausted && bm & NONBAND_LEVELS != 0 {
            preempt = true;
        }
    } else if o.band.exhausted && o.band.roll(now, WINDOW) && bm & BAND_LEVELS != 0 {
        preempt = true;
    }
    let mut cur_res: Option<(u32, u64)> = None;
    if o.cur < MAX_TASKS && o.cur == cur_idx {
        if unsafe { charge_cur(cpu, o, now, true) } || o.budget_due != usize::MAX {
            preempt = true;
        }
        let r = unsafe { res(cpu, o.cur_slot) };
        let p = prio_bucket(unsafe { task_ref(cur_idx) }.priority.load(Ordering::Relaxed)) as u32;
        let d = super::classes::dl_boost(cur_idx).map_or(r.deadline, |b| b.min(r.deadline));
        cur_res = Some((p, d));
    } else if let Some(b) = super::classes::dl_boost(cur_idx) {
        // A DL waiter boosts it: reservations are ordered against its
        // donor's deadline, as the pick does.
        let p = prio_bucket(unsafe { task_ref(cur_idx) }.priority.load(Ordering::Relaxed)) as u32;
        cur_res = Some((p, b));
    }
    unsafe { refresh_set(cpu, now) };
    if !preempt {
        // A ready reservation that must run before the current task. Every
        // reservation ranks above the band.
        let classes = super::classes::dl_above_band();
        if let Some((cp, cd)) = cur_res {
            cur_res = Some((rt_core::dl_rank(classes, cp), cd));
        }
        // A queued exempt loop (the stop class) preempts any other task, and
        // no reservation preempts a running one.
        let cur_exempt = cur_idx < MAX_TASKS && exempt(cur_idx);
        {
            let resv = FLAGS[cpu].load(Ordering::Relaxed) & F_RESV != 0;
            let queued = {
                let _g = CpuLockGuard::acquire(cpu);
                let bm = PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed);
                unsafe { first_exempt(cpu, bm, resv) }.is_some()
            };
            if rt_core::stop_preempts(cur_exempt, queued) {
                preempt = true;
            }
        }
        let cp = if cur_idx < MAX_TASKS {
            prio_bucket(unsafe { task_ref(cur_idx) }.priority.load(Ordering::Relaxed)) as u32
        } else {
            u32::MAX
        };
        let skip_band = o.band.exhausted && bm & NONBAND_LEVELS != 0;
        for (k, holder) in set_iter(cpu) {
            let r = unsafe { res(cpu, k) };
            if preempt || cur_exempt || r.throttled {
                continue;
            }
            let Some(idx) = (unsafe { runner(cpu, holder) }) else { continue };
            if idx == cur_idx {
                continue;
            }
            let t = unsafe { task_ref(idx) };
            let p = prio_bucket(t.priority.load(Ordering::Relaxed)) as u32;
            if rt_core::band_throttled(p, RT_PRIORITY_THRESHOLD, rt_core::band_window_free(exempt(idx), r.band), skip_band) {
                continue;
            }
            let p = rt_core::dl_rank(classes, p);
            let before = match cur_res {
                Some((cp, cd)) => p < cp || (EDF_ON && rt_core::edf_before(p, r.deadline, cp, cd)),
                // Reservation tasks run before the FIFO tasks of their level.
                None => p <= cp,
            };
            if before {
                preempt = true;
                break;
            }
        }
    }
    sync_flags(cpu, o);
    unsafe { arm(cpu, now) };
    flush_timeout(o);
    flush_budget(o);
    preempt
}

// ───────────────────────────── admission ───────────────────────────────────

/// A reservation request, in microseconds (the units of a topology row).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// Runtime per period.
    pub runtime_us: u64,
    /// Period.
    pub period_us: u64,
    /// Relative deadline; 0 = the period.
    pub deadline_us: u64,
    /// Harts it may be placed on; 0 = any online hart. Narrowed to the
    /// task's pin if it has one.
    pub cpu_mask: u64,
    /// The task runs in the band (its priority is, or will be once admitted,
    /// below `RT_PRIORITY_THRESHOLD`): the hart's band cap applies.
    pub band: bool,
    /// The priority the task runs at once admitted (set after `reserve` on
    /// the spawn and autorun paths, so it is declared here): the
    /// cross-level check ([`rt_core::levels_check`]) books it.
    pub level: u32,
}

/// The cross-level check for `cpu` with `cand` added (`rt_core::levels_check`),
/// in the order the dispatch runs reservations in (`classes::level_order`):
/// it binds only under fixed priority between levels. Under `ADMIT`; reads
/// only what admission wrote before publishing a slot (`q`, `d`,
/// `density_ppm`, `level`), never the owner's budget/deadline.
fn levels_ok(cpu: usize, cand: rt_core::Booked) -> bool {
    if !ADMIT_ON {
        return true;
    }
    let mut b = [cand; SET_CAP + 1];
    let mut n = 1;
    for k in 0..SET_CAP {
        if set_of(cpu)[k].load(Ordering::Acquire) == usize::MAX {
            continue;
        }
        // SAFETY: a published slot; its admission fields never change while
        // it is published (the owner hart writes budget and deadline only).
        let r = unsafe { &*(res(cpu, k) as *const Cbs) };
        b[n] = rt_core::Booked { level: r.level, q: r.q, d: r.d, density_ppm: r.density_ppm };
        n += 1;
    }
    rt_core::levels_check(super::classes::level_order(), &b[..n]).is_ok()
}

/// `r` as the cross-level check books it.
fn booked(r: &Reservation, density: u32) -> rt_core::Booked {
    let freq = azos_time::TIMER_FREQ;
    let d_us = if r.deadline_us == 0 { r.period_us } else { r.deadline_us };
    rt_core::Booked {
        level: prio_bucket(r.level) as u32,
        q: rt_core::us_to_ticks(r.runtime_us, freq),
        d: rt_core::us_to_ticks(d_us, freq),
        density_ppm: density,
    }
}

/// Runtime canary `asym-row-any-class`: a row placed before the core types were
/// known stays where that placement put it (`row_reservation`).
#[cfg(feature = "ktest")]
static CANARY_ROW_ANY_CLASS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// See [`CANARY_ROW_ANY_CLASS`].
#[cfg(feature = "ktest")]
pub fn canary_row_any_class_arm() {
    CANARY_ROW_ANY_CLASS.store(true, Ordering::Relaxed);
}
/// See [`CANARY_ROW_ANY_CLASS`].
#[inline(always)]
pub fn canary_row_any_class() -> bool {
    #[cfg(feature = "ktest")]
    {
        CANARY_ROW_ANY_CLASS.load(Ordering::Relaxed)
    }
    #[cfg(not(feature = "ktest"))]
    {
        false
    }
}

/// Ktest: give up `idx`'s reservation, as its exit does.
#[cfg(feature = "ktest")]
pub fn ktest_release(idx: usize) {
    release(idx);
}

/// Runtime canary `asym-admit-skip`: run-time admission ignores core classes.
#[cfg(feature = "ktest")]
static CANARY_CLASS_SKIP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// See [`CANARY_CLASS_SKIP`].
#[cfg(feature = "ktest")]
pub fn canary_class_skip() {
    CANARY_CLASS_SKIP.store(true, Ordering::Relaxed);
}
#[inline(always)]
fn canary_class_skipped() -> bool {
    #[cfg(feature = "ktest")]
    {
        CANARY_CLASS_SKIP.load(Ordering::Relaxed)
    }
    #[cfg(not(feature = "ktest"))]
    {
        false
    }
}

/// Runtime canary `reserve-running-elsewhere`: [`running_elsewhere`] finds
/// nothing, so admission books a task that runs on another hart than the one
/// it was placed on (ktest `reserve_refuses_a_task_running_elsewhere`).
static CANARY_RUNNING_ELSEWHERE: AtomicBool = AtomicBool::new(false);

/// Arm the `reserve-running-elsewhere` canary (boot only).
pub fn canary_running_elsewhere() {
    CANARY_RUNNING_ELSEWHERE.store(true, Ordering::Relaxed);
}

/// The hart other than `cpu` that is running task `idx` now, if any.
fn running_elsewhere(idx: usize, cpu: usize) -> Option<usize> {
    if CANARY_RUNNING_ELSEWHERE.load(Ordering::Relaxed) {
        return None;
    }
    (0..ncpu()).filter(|&c| c != cpu).find(|&c| unsafe { PER_CPU[c].current_idx.load(Ordering::Relaxed) } == idx)
}

/// Task `idx` was just admitted on `cpu`, pinned there. A task already
/// sitting in another hart's ready queue (an unpinned child created before its
/// reservation) moves to `cpu`'s queue, after `ADMIT` is released (a CPU lock
/// is never taken under it). If another hart took it off its queue before the
/// move found it and runs it, its budget would be charged to nothing there:
/// the admission is taken back and the request is `Busy`.
fn move_ready_task(idx: usize, cpu: usize, prev_affinity: i8) -> Result<(), Refusal> {
    if unsafe { task_ref(idx) }.state() == TaskState::Ready {
        if unsafe { super::cpu_remove_anywhere(idx) }.is_some() {
            unsafe { super::cpu_enqueue_locked(cpu, idx) };
        }
    }
    if running_elsewhere(idx, cpu).is_some() {
        unbook(idx, false);
        unsafe { task_ref(idx) }.set_affinity(prev_affinity);
        return Err(Refusal::Busy);
    }
    Ok(())
}

/// Run-time admission: give task `idx` the reservation `r`, on the first hart
/// of its mask with room, and pin it there. Refusals are loud: a
/// `[SCHED-RT] admission REFUSED` line names the task, the reason and the
/// load, and the caller gets the reason (`Refusal::errno` for a syscall).
///
/// The task must not be running on another hart than the one it is placed
/// on: a pinned task is only placed on its pin; an unpinned task that is the
/// caller is only placed on the calling hart.
pub fn reserve(idx: usize, r: Reservation) -> Result<usize, Refusal> {
    // The Domain's `rt_time` envelope row (Documentation/effects.md), asked
    // once, before admission takes a lock or masks anything (`held_by_row`).
    // A caller that names no task is not asked: admission refuses it below.
    let tid = if idx < MAX_TASKS { unsafe { task_ref(idx).tid } } else { 0 };
    let held = idx < MAX_TASKS
        && crate::rt_receipt::held_by_row(tid, r.runtime_us, r.period_us, r.deadline_us);
    // Admission (the hart read, the mask, the pin) runs with preemption off:
    // the caller is the task that may be admitted, and a tick between
    // reading the hart it runs on and pinning it there would move it, so it
    // would be pinned to a hart it has already left (and `PER_CPU[me]`
    // would name another hart's task). A `PreemptGuard` holds the task on its
    // hart without masking the interrupts the admission lock masks anyway.
    let admission = azos_sync::preempt::critical_section();
    let me = crate::smp::current_cpu_id();
    let online = crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire).clamp(1, MAX_CPUS);
    // The harts the request could have gone to, for the refusal's record;
    // 0 until the mask is known.
    let mut asked_mask = 0u64;
    let res_ = (|| {
        if held {
            return Err(Refusal::Envelope);
        }
        // `SCHED_CLASS_DL=n`: nothing is admitted, so no hart ever sets
        // `F_RESV` and the reservation paths are never entered.
        if !azos_limits::SCHED_CLASS_DL {
            return Err(Refusal::ClassOff);
        }
        if idx >= MAX_TASKS {
            return Err(Refusal::Malformed);
        }
        let density = rt_core::density_ppm(r.runtime_us, r.period_us, r.deadline_us)?;
        let t = unsafe { task_mut(idx) };
        let online_mask = if online >= 64 { u64::MAX } else { (1u64 << online) - 1 };
        let mut mask = if r.cpu_mask == 0 { online_mask } else { r.cpu_mask & online_mask };
        let mut explicit = r.cpu_mask != 0 || t.pinned().is_some();
        // The CPUs the request names, before the caller's own hart narrows it.
        let mut span = mask;
        if let Some(pin) = t.pinned() {
            mask &= u32::try_from(pin).ok().and_then(|p| 1u64.checked_shl(p)).unwrap_or(0);
            span = mask;
        } else if unsafe { PER_CPU[me].current_idx.load(Ordering::Relaxed) } == idx {
            mask &= 1u64.checked_shl(me as u32).unwrap_or(0);
            // A running task that names no CPU is pinned where it runs: one
            // class. `SYS_SCHEDCTL` is this request; ring 3 has no pin of its own.
            if r.cpu_mask == 0 {
                span = mask;
                explicit = true;
            }
        }
        asked_mask = mask;
        if crate::topo::ASYM && crate::topo::differs() && !canary_class_skipped() {
            rt_core::single_class(explicit, span, crate::topo::class)?;
        }
        let mut load = ADMIT.lock_irqsave();
        if (0..ncpu()).any(|c| slot_of(c, idx).is_some()) {
            return Err(Refusal::Busy);
        }
        let cand = booked(&r, density);
        let cpu = if ADMIT_ON {
            rt_core::first_fit_by(&load[..online], mask, density, r.band, BAND_LIMIT_PPM,
                |h| levels_ok(h, cand))?
        } else if mask != 0 {
            mask.trailing_zeros() as usize
        } else {
            return Err(Refusal::NoRoom);
        };
        if running_elsewhere(idx, cpu).is_some() {
            return Err(Refusal::Busy);
        }
        let k = set_of(cpu).iter().position(|s| s.load(Ordering::Relaxed) == usize::MAX)
            .ok_or(Refusal::Busy)?;
        let freq = azos_time::TIMER_FREQ;
        let d_us = if r.deadline_us == 0 { r.period_us } else { r.deadline_us };
        // The slot is unpublished: nothing else reads it until the store below.
        unsafe {
            *res(cpu, k) = Cbs::admitted(
                rt_core::us_to_ticks(r.runtime_us, freq),
                rt_core::us_to_ticks(r.period_us, freq),
                rt_core::us_to_ticks(d_us, freq),
                cpu as u8, density,
            );
            res(cpu, k).band = r.band;
            res(cpu, k).level = cand.level;
        }
        let prev_affinity = t.affinity();
        t.set_affinity(cpu as i8);
        load[cpu].total_ppm = load[cpu].total_ppm.saturating_add(density);
        if r.band {
            load[cpu].band_ppm = load[cpu].band_ppm.saturating_add(density);
        }
        #[cfg(feature = "energy")]
        ADMITTED_PPM[cpu].store(load[cpu].total_ppm, Ordering::Relaxed);
        set_of(cpu)[k].store(idx, Ordering::Release);
        refresh_band_cap(cpu);
        FLAGS[cpu].fetch_or(F_RESV, Ordering::Release);
        Ok((cpu, density, load[cpu], prev_affinity))
    })();
    // Pinned (or refused): the task may move again, to wherever its pin says.
    drop(admission);
    let res_ = res_.and_then(|(cpu, density, load, prev_affinity)| {
        move_ready_task(idx, cpu, prev_affinity)?;
        Ok((cpu, density, load))
    });
    match res_ {
        Ok((cpu, density, load)) => {
            ADMITTED.fetch_add(1, Ordering::Relaxed);
            // The budget now binds to this class: a task the balancer had moved
            // before it asked can read here why its budget throttles.
            if crate::topo::ASYM && crate::topo::differs() {
                azos_decision::record(azos_decision::Rule::RtCoreClass, azos_decision::Verdict::Place, tid,
                    [crate::topo::class(cpu) as u64, cpu as u64, crate::topo::capacity(cpu) as u64]);
            }
            super::classes::on_reserved(idx, &r);
            // N7: the task is DL now; where it waits, it re-sorts.
            super::classes::pi_attr_changed(idx);
            azos_records::kprintln!(
                "[SCHED-RT] admitted tid={} hart={} runtime_us={} period_us={} deadline_us={} \
                 hard band={} level={} density_ppm={} hart_load_ppm={} band_load_ppm={}",
                tid, cpu, r.runtime_us, r.period_us, r.deadline_us, r.band, r.level, density, load.total_ppm, load.band_ppm,
            );
            Ok(cpu)
        }
        Err(why) => {
            REFUSALS.fetch_add(1, Ordering::Relaxed);
            let load = *ADMIT.lock_irqsave();
            azos_records::kwarn!(
                "[SCHED-RT] admission REFUSED tid={} reason={} status=-{} runtime_us={} period_us={} \
                 deadline_us={} band={} mask={:#x} hart0_load_ppm={} hart0_band_ppm={} band_limit_ppm={}",
                tid, why.name(), why.status().code(), r.runtime_us, r.period_us, r.deadline_us, r.band,
                r.cpu_mask, load[0].total_ppm, load[0].band_ppm, BAND_LIMIT_PPM,
            );
            // The receipt (Kconfig DECISION_REFUSALS_DURABLE / DECISION_RECORDS_DEV):
            // the budget and period asked and what the best hart could still
            // give. After the `ADMIT` guard above is gone: the sink may queue
            // a flight-recorder record, and an RT caller's is only queued.
            // (A refusal by the Domain's row leaves no record here: the effect
            // gate wrote it.)
            crate::rt_receipt::record_refusal(
                tid,
                why,
                rt_core::Ask { runtime_us: r.runtime_us, period_us: r.period_us, deadline_us: r.deadline_us, band: r.band },
                &load[..online],
                asked_mask,
                BAND_LIMIT_PPM,
            );
            Err(why)
        }
    }
}

/// Ktest: slot `idx` is in `cpu`'s set, or out of it, with no budget behind it:
/// what `reserved_here` answers and nothing more. Whether that was done.
#[cfg(feature = "ktest")]
pub(super) fn ktest_mark_reserved(cpu: usize, idx: usize, on: bool) -> bool {
    let (from, to) = if on { (usize::MAX, idx) } else { (idx, usize::MAX) };
    let Some(k) = set_of(cpu).iter().position(|s| s.load(Ordering::Relaxed) == from) else {
        return false;
    };
    set_of(cpu)[k].store(to, Ordering::Release);
    if on {
        FLAGS[cpu].fetch_or(F_RESV, Ordering::Release);
    } else {
        clear_resv_if_empty(cpu);
    }
    true
}

/// `cpu`'s set has just lost a slot: the flag goes when no slot is left.
fn clear_resv_if_empty(cpu: usize) {
    if set_of(cpu).iter().all(|s| s.load(Ordering::Relaxed) == usize::MAX) {
        FLAGS[cpu].fetch_and(!F_RESV, Ordering::Release);
    }
}

/// Drop task `idx`'s reservation, if it has one: out of its hart's set and
/// ledger. Called when the slot is freed (exit) and when it is reused.
pub(super) fn release(idx: usize) {
    if idx < MAX_TASKS {
        EXEMPT[idx].store(false, Ordering::Relaxed);
    }
    unbook(idx, true);
}

/// [`release`]'s walk: `reset_class` also returns the task's scheduling class
/// to fair; an admission taken back before `on_reserved` ran keeps its own.
fn unbook(idx: usize, reset_class: bool) {
    // Only the CPUs this boot has: admission sets `F_RESV` below `ncpu()`
    // alone. Walking all `MAX_CPUS` (the Kconfig ceiling, 64 by default) on
    // every slot free and reuse cost thread create+join ~+700 instructions
    // at `-smp 1` when NR_CPUS replaced the fixed 8.
    if FLAGS[..ncpu().min(MAX_CPUS)].iter().all(|f| f.load(Ordering::Relaxed) & F_RESV == 0) {
        return;
    }
    let mut load = ADMIT.lock_irqsave();
    for cpu in 0..ncpu() {
        let Some(k) = slot_of(cpu, idx) else { continue };
        set_of(cpu)[k].store(usize::MAX, Ordering::Release);
        if reset_class {
            super::classes::on_released(idx);
        }
        let r = unsafe { res(cpu, k) };
        load[cpu].total_ppm = load[cpu].total_ppm.saturating_sub(r.density_ppm);
        if r.band {
            load[cpu].band_ppm = load[cpu].band_ppm.saturating_sub(r.density_ppm);
        }
        #[cfg(feature = "energy")]
        ADMITTED_PPM[cpu].store(load[cpu].total_ppm, Ordering::Relaxed);
        refresh_band_cap(cpu);
        clear_resv_if_empty(cpu);
        if cpu == crate::smp::current_cpu_id() {
            let o = unsafe { &mut *owner_of(cpu) };
            // Its own task or a proxy running on it.
            if o.cur == idx || (o.cur < MAX_TASKS && o.cur_slot == k) {
                o.cur = usize::MAX;
            }
        }
    }
}

// ── Interrupt lines served by a reservation (L5) ───────────────────────────
//
// An interrupt line's handler runs as a thread with a scheduling context: the
// thread of the task that bound the line, on its hard reservation (CBS). The
// reservation is admitted like any other, so the line's cost is inside the
// hart's booked load; what the line adds is that the reservation running out
// stops the line. The line table (`azos_irq::lines`, below this crate) masks
// the lines of a throttled reservation and unmasks them when it is
// replenished; the two edges are told to it by a direct call on this build's
// controller, and only for an SC that serves a line (`sc.irq != 0`), so a
// reservation without lines pays the one test at each edge.

/// Task `idx`'s reservation was throttled (`throttled`) or replenished: tell
/// the line table if its SC serves a line. Owner hart, interrupts off. The
/// test stays inline at both edges; the table's walk is out of line, so a
/// reservation without lines pays no call.
#[inline(always)]
fn irq_sc_changed(idx: usize, throttled: bool) {
    if super::classes::sc_of(idx).is_none_or(|sc| sc.irq_lines() == 0) {
        return;
    }
    irq_sc_edge(unsafe { task_ref(idx) }.tid, throttled);
}

#[inline(never)]
fn irq_sc_edge(tid: u32, throttled: bool) {
    azos_irq::lines::irq_sc_throttle(&azos_irq::CHIP, tid, throttled);
}

/// Why a task cannot serve an interrupt line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqScRefusal {
    /// The task holds no reservation (or no longer exists): its run time is
    /// not budgeted, so a storm on its line would be unbounded.
    NoReservation,
}

/// Task `tid` will serve one more interrupt line on its reservation: its SC
/// counts it, and the hart the reservation was admitted on is returned (the
/// line is routed there, so the top half and the handler share a hart) with
/// whether the reservation is throttled at this instant (the binding starts
/// in that state).
pub fn irq_attach(tid: u32) -> Result<(usize, bool), IrqScRefusal> {
    let idx = super::idx_for_tid(tid).ok_or(IrqScRefusal::NoReservation)?;
    for cpu in 0..ncpu() {
        let Some(k) = slot_of(cpu, idx) else { continue };
        // SAFETY: a published slot; only its owner hart writes `throttled`.
        let r = unsafe { &*(res(cpu, k) as *const Cbs) };
        let sc = super::classes::sc_of(idx).ok_or(IrqScRefusal::NoReservation)?;
        if !sc.irq_attach() {
            return Err(IrqScRefusal::NoReservation);
        }
        return Ok((cpu, r.throttled));
    }
    Err(IrqScRefusal::NoReservation)
}

/// Task `tid` serves one line fewer ([`irq_attach`]'s undo). A task that no
/// longer exists serves none.
pub fn irq_detach(tid: u32) {
    if let Some(sc) = super::idx_for_tid(tid).and_then(super::classes::sc_of) {
        sc.irq_detach();
    }
}

/// Counters for the rows: `(band_throttles, cbs_exhausted, admitted,
/// refused, arm_calls, arm_writes)`.
pub fn stats() -> (u32, u32, u32, u32, u32, u32) {
    (
        BAND_THROTTLES.load(Ordering::Relaxed),
        CBS_EXHAUSTED.load(Ordering::Relaxed),
        ADMITTED.load(Ordering::Relaxed),
        REFUSALS.load(Ordering::Relaxed),
        ARM_CALLS.load(Ordering::Relaxed),
        ARM_WRITES.load(Ordering::Relaxed),
    )
}

/// What hart `cpu` has admitted now (the ledger [`reserve`] tests and
/// [`release`] gives back), empty past the harts this boot has. A snapshot:
/// a reservation admitted or released after the call changes it. Takes the
/// admission lock, so not from the tick (the energy governor reads
/// `ADMITTED_PPM` there).
pub fn hart_load(cpu: usize) -> HartLoad {
    if cpu >= ncpu() {
        return HartLoad::default();
    }
    ADMIT.lock_irqsave()[cpu]
}

/// `(overruns, throttled, absolute deadline)` of task `idx`'s reservation.
pub fn task_reservation(idx: usize) -> Option<(u32, bool, u64)> {
    for cpu in 0..ncpu() {
        if let Some(k) = slot_of(cpu, idx) {
            let r = unsafe { res(cpu, k) };
            return Some((r.overruns, r.throttled, r.deadline));
        }
    }
    None
}

/// The reservation the task in slot `idx` runs on, if it is the task running
/// on this hart and it runs on one: `(budget left, absolute deadline)` of its
/// current server period, counter ticks (a throttled reservation has none
/// left). What a call with a deadline lends its server
/// (`azos_syscall::ipc_deadline::Lent`). Owner state, read on this hart with
/// interrupts off.
pub fn running_reservation(idx: usize) -> Option<(u64, u64)> {
    use azos_arch::Interrupts as _;
    let s = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    let mut out = None;
    if idx < MAX_TASKS && cpu < ncpu() && FLAGS[cpu].load(Ordering::Relaxed) & F_RESV != 0 {
        let o = unsafe { &*owner_of(cpu) };
        if o.cur == idx {
            let r = unsafe { res(cpu, o.cur_slot) };
            let left = if r.throttled { 0 } else { r.budget.saturating_sub(now().saturating_sub(o.cur_since)) };
            out = Some((left, r.deadline));
        }
    }
    azos_arch::ARCH.restore(s);
    out
}

/// Dry run of [`reserve`] for a task that does not exist yet (`SYS_SPAWN_EX`
/// decides before it creates the child): the hart `r` would be placed on, or
/// why it would be refused. Nothing is booked; the caller reserves for real
/// once the task exists, and that call can still refuse (another reservation
/// may land in between), loudly, as every refusal is.
pub fn check(r: &Reservation) -> Result<usize, Refusal> {
    let density = rt_core::density_ppm(r.runtime_us, r.period_us, r.deadline_us)?;
    let online = crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire).clamp(1, MAX_CPUS);
    let online_mask = if online >= 64 { u64::MAX } else { (1u64 << online) - 1 };
    let mask = if r.cpu_mask == 0 { online_mask } else { r.cpu_mask & online_mask };
    let load = ADMIT.lock_irqsave();
    if !ADMIT_ON {
        return if mask != 0 { Ok(mask.trailing_zeros() as usize) } else { Err(Refusal::NoRoom) };
    }
    let cand = booked(r, density);
    rt_core::first_fit_by(&load[..online], mask, density, r.band, BAND_LIMIT_PPM, |h| levels_ok(h, cand))
}

/// Undo what [`reserve`] and [`set_base_priority`] gave the running task `idx`
/// through `SYS_SCHEDCTL`: its reservation, if any, goes and its base priority
/// is `base` again.
pub fn withdraw(idx: usize, base: u32) {
    release(idx);
    set_base_priority(idx, base);
}

/// Give task `idx` the base priority `prio`, re-bucketing it if it is queued,
/// under its donation lock (a donation in progress keeps its boost; the base
/// lands when the last one returns). For a task that is not running: a
/// spawned child that is still parked enters the band this way once its
/// reservation is admitted.
pub fn set_base_priority(idx: usize, prio: u32) {
    use crate::donation::DonationCell;
    if idx >= MAX_TASKS {
        return;
    }
    super::classes::on_base_priority(idx, prio);
    let c = super::TaskDonation::new(idx, 0);
    c.lock();
    unsafe { task_ref(idx) }.base_priority.store(prio, Ordering::Relaxed);
    if c.count() == 0 && c.prio() != prio {
        c.apply_prio(prio);
    }
    c.unlock();
    // N7: a boost the wait graph holds comes back on top of the new base.
    super::classes::pi_attr_changed(idx);
}
