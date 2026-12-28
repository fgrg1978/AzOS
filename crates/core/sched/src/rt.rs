// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Real-time admission and budgets: EDF plus CBS reservations, and declared fixed-priority tasks. The band is never throttled: a ready band task runs before every fair task. A task enters the band from ring 3 only by declaring a budget and a period ([`declare`]); admission is a response-time analysis per hart over every declared task and every reservation, and a declared task that runs more than its budget in one period ([`rt_core::Budget`]) is recorded and demoted to fair alone. Band tasks the kernel creates (its own threads) are part of the image and declare nothing. Kernel safety loops are the stop class. An admitted reservation is policed by its CBS.
//! A reservation ranks above every band level (canary `sched-dl-in-level` ranks it inside its own), earliest deadline first, and is a hard CBS: out of budget, skipped until the deadline.
//! A passive server blocked in a call runs on the caller's reservation when it has none of its own, charged to the caller's budget, and only if it sits on that hart. `IPC_CALL_BUDGET_ENFORCE` stops the donation when the call's own budget is spent. The holder's budget stays. Its deadline does not.
//! Enforcement instants are armed with `timebase::arm_if_earlier` after the tick and the idle boundary, so a later program cannot overwrite an earlier one. Direct IPC is refused while [`FLAGS`] is set or either side is a band task, because that path skips the pick.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[path = "rt/admit.rs"]
mod admit;
#[path = "rt/declare.rs"]
mod declare;
#[path = "rt/lend.rs"]
mod lend;
#[path = "rt/owed.rs"]
mod owed;
#[path = "rt/payer.rs"]
mod payer;
#[path = "rt/roam.rs"]
mod roam;
#[path = "rt/row.rs"]
mod row;
#[path = "rt/share.rs"]
mod share;
#[path = "rt/terms.rs"]
mod terms;

use admit::{admit_changed, admit_fit, analysis, overtaken, raced, Cand};
pub use declare::{declare, declare_and_enter, reserve_where_room};
use declare::{drain_notes, LATCH, LATCH_NOTE};
use owed::{Debt, Ledger};
#[cfg(feature = "ktest")]
pub use payer::{ktest_payer, ktest_worst_hold};
pub use payer::{canary_lend_caller_queues, canary_lend_off, canary_lend_unpaid};
pub(super) use payer::{forget_lend, gives_way, left_out, lend_cpu, lent_level, open_lend, relend, told};
#[cfg(feature = "driver-swap")]
pub(super) use row::domain_changed;
use row::{owe, Asked};
use terms::{Decl, Mine, Resv};

use crate::domain;
use crate::rt_core::{self, Cbs, FpDecl, HartLoad, Interf, Lead, Refusal};
use crate::rt_receipt::held_by_row;
use crate::sc::{Class, Step};
use crate::task::{TaskState, IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};
use crate::whole::Whole;

use super::classes::PickCtx;
use super::{
    cpu_remove, cpu_remove_at, ncpu, prio_bucket, task_domain, task_mut, task_ref, CpuLockGuard, MAX_CPUS, MAX_TASKS, PER_CPU,
};

/// Reservations one hart can hold.
pub const SET_CAP: usize = 16;

/// Ready-bitmap levels of the band.
const BAND_LEVELS: u32 = (1u32 << RT_PRIORITY_THRESHOLD) - 1;
/// Ready-bitmap levels outside the band, idle excluded (idle is always ready).
const NONBAND_LEVELS: u32 = !BAND_LEVELS & !(1u32 << IDLE_PRIORITY);

/// `FLAGS` bits. Owner-hart bits are set and cleared with RMWs because
/// admission sets [`F_RESV`] and [`F_FP`] from another hart.
const F_FP: u32 = 1;
const F_FP_RUN: u32 = 2;
const F_RESV: u32 = 4;
/// The owner charges a reservation or holds a timeout, budget stop or demotion not yet delivered.
const F_CHARGE: u32 = 8;
/// The pick took a task with a lend, or the running one has a lend that is not good here: the switch and the tick look at it, on a CPU
/// with no declared task too.
const F_LENT: u32 = 16;
const OWNER_BITS: u32 = F_FP_RUN | F_CHARGE | F_LENT;

/// Declared fixed-priority tasks one hart can hold.
const FP_CAP: usize = SET_CAP;

/// Admission limit for the band's reservations and declared tasks on one hart, ppm.
const BAND_LIMIT_PPM: u32 = (azos_limits::RT_BAND_CAP_PCT as u32).saturating_mul(10_000);

/// `rt-cbs-canary`: reservations are never charged, so an overrun is never
/// throttled and its deadline never moves.
const CBS_ON: bool = !cfg!(feature = "rt-cbs-canary");
/// `rt-edf-canary`: inside a level the reservation tasks are taken FIFO.
const EDF_ON: bool = !cfg!(feature = "rt-edf-canary");
/// `rt-admit-canary`: run-time admission accepts every well-formed reservation.
const ADMIT_ON: bool = !cfg!(feature = "rt-admit-canary");

static FLAGS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// One hart's real-time state, in its per-CPU area: a few KiB, which a `[_; MAX_CPUS]` static would charge for every CPU of the Kconfig
/// ceiling. What was booked, which any hart reads, is apart from the budgets, which only the hart that spends them touches ([`Own`]).
/// Touched only after `FLAGS[cpu]` says the hart has a booking, or by admission under [`ADMIT`] for a CPU below `ncpu()`.
pub(crate) struct RtCpu {
    /// Reservation set (`usize::MAX` = empty slot). Written under [`ADMIT`];
    /// read lock-free by the owner hart (`Acquire` pairs with the publishing
    /// `Release`, so the terms are complete when read).
    set: [AtomicUsize; SET_CAP],
    /// What admission booked in each `set` slot, as [`terms::Resv`]: written under [`ADMIT`] before the slot is published, copied by any hart.
    booked: terms::Booked<SET_CAP>,
    shown: [Shown; SET_CAP],
    /// Declared tasks (`usize::MAX` = empty slot), published like [`RtCpu::set`].
    fp_set: [AtomicUsize; FP_CAP],
    /// What admission booked in each `fp_set` slot, as [`terms::Decl`]: written and copied like [`RtCpu::booked`].
    declared: terms::Booked<FP_CAP>,
    /// Per `fp_set` slot: the task is charged when it runs. One that declared itself is not, until its priority is set ([`begin_charging`]).
    /// Written under [`ADMIT`].
    armed: [AtomicBool; FP_CAP],
    /// One more after every change of `set` or `fp_set`: the owner hart looks at them again at its next step ([`Held::take`]).
    changes: AtomicU32,
    own: core::cell::UnsafeCell<Own>,
}

/// What any hart may read of a reservation's budget. Written by the owner hart where the budget changes ([`Held::show`]), and cleared by
/// admission before the slot is published; each word is whole, two of them may be of two steps.
struct Shown {
    /// Used up.
    spent: AtomicBool,
    overruns: AtomicU32,
    deadline: AtomicU64,
}

/// Owner-hart state: touched only by the hart it describes, with interrupts off (dispatch, tick), so it needs no lock ([`Held`]).
struct Own {
    o: Owner,
    /// The reservations and their servers. Not in `Task`: the TCB is layout-frozen (`TASK_SATP_OFFSET`) and sized per `MAX_TASKS` slot,
    /// while reservations are a handful per hart.
    res: Mine<Cbs, SET_CAP>,
    /// The declared tasks and their budgets.
    fp: Mine<rt_core::Budget, FP_CAP>,
}

/// Initial state, written in place when a CPU's area is attached.
unsafe fn rt_cpu_init(p: *mut RtCpu) {
    // SAFETY: the caller hands a zeroed, aligned, exclusive slot.
    unsafe {
        p.write(RtCpu {
            set: [const { AtomicUsize::new(terms::FREE) }; SET_CAP],
            booked: [const { Whole::new() }; SET_CAP],
            shown: [const { Shown { spent: AtomicBool::new(false), overruns: AtomicU32::new(0), deadline: AtomicU64::new(0) } }; SET_CAP],
            fp_set: [const { AtomicUsize::new(terms::FREE) }; FP_CAP],
            declared: [const { Whole::new() }; FP_CAP],
            armed: [const { AtomicBool::new(false) }; FP_CAP],
            changes: AtomicU32::new(0),
            own: core::cell::UnsafeCell::new(Own {
                o: Owner {
                    seen: 0, fp_cur: usize::MAX, fp_slot: 0, due: rt_core::DueSet::EMPTY,
                    cur: usize::MAX, cur_slot: 0, cur_since: 0, timeout_due: usize::MAX,
                    budget_due: usize::MAX, budget_spent: 0, budget_limit: 0, stale_lend: false,
                },
                res: Mine::new(Cbs::NONE),
                fp: Mine::new(rt_core::Budget::NONE),
            }),
        })
    };
}

/// Every hart's [`RtCpu`].
///
/// Scope: not one of `azos_sync::scope`'s yet (a bare `PerCpuRemote`): [`Own`] wants a `PerCpu`, the rest is atomic and any hart reads
/// it lock-free (a `PerCpu<_, true>` read); admission writes it under `ADMIT`.
pub(crate) static RT_CPU: azos_percpu::PerCpuRemote<RtCpu> = azos_percpu::PerCpuRemote::with_init(rt_cpu_init);

/// `cpu`'s [`RtCpu`]. `cpu < ncpu()`.
#[inline(always)]
fn rt_cpu(cpu: usize) -> &'static RtCpu {
    // SAFETY: attached at boot for every CPU below `ncpu()`, never freed.
    unsafe { &*RT_CPU.ptr(cpu) }
}

/// `cpu`'s reservation set. `cpu < ncpu()`.
#[inline(always)]
fn set_of(cpu: usize) -> &'static [AtomicUsize; SET_CAP] {
    &rt_cpu(cpu).set
}

/// The owner state of one hart for one step of its dispatch, held by the owner hart with interrupts off, so nothing else touches it. The
/// steps of a dispatch take it one after the other, never two at once for one hart, and none is live across a call that may wake a task.
pub(super) struct Held<'a> {
    cpu: usize,
    o: &'a mut Owner,
    res: &'a mut Mine<Cbs, SET_CAP>,
    fp: &'a mut Mine<rt_core::Budget, FP_CAP>,
}

impl Held<'_> {
    /// SAFETY: the caller is the owner hart of `cpu` (`cpu < ncpu()`) with interrupts off, and no other `Held` of `cpu` is live.
    #[inline(always)]
    unsafe fn take(cpu: usize) -> Held<'static> {
        let c = rt_cpu(cpu);
        // SAFETY: the contract above; the area is attached for the life of the kernel.
        let own = unsafe { &mut *c.own.get() };
        let mut h = Held { cpu, o: &mut own.o, res: &mut own.res, fp: &mut own.fp };
        let changes = c.changes.load(Ordering::Acquire);
        if h.o.seen != changes {
            h.follow(changes);
        }
        h
    }

    /// Bring the budgets in line with what is booked. A run on a booking that is gone ends here and is charged to nobody: the slot may
    /// be another task's by now.
    #[cold]
    #[inline(never)]
    fn follow(&mut self, changes: u32) {
        self.o.seen = changes;
        let (c, now) = (rt_cpu(self.cpu), now());
        let res = self.res.follow(&c.set, &c.booked, |w| {
            let r = Resv::of(w);
            Cbs {
                band: r.band,
                level: u32::from(r.level),
                ..Cbs::admitted(r.q, r.t, r.d, self.cpu as u8, r.density_ppm)
            }
        });
        let fp = self.fp.follow(&c.fp_set, &c.declared, |w| {
            let d = Decl::of(w);
            rt_core::Budget::new(d.c, d.t, now)
        });
        for k in self.res.live().filter(|&k| res.has(k)) {
            self.show(k);
        }
        if self.o.cur < MAX_TASKS && res.has(self.o.cur_slot) {
            self.o.cur = usize::MAX;
        }
        if self.o.fp_cur < MAX_TASKS && fp.has(self.o.fp_slot) {
            self.o.fp_cur = usize::MAX;
        }
    }

    /// Publish what other harts may read of reservation `k`.
    #[inline]
    fn show(&self, k: usize) {
        let (r, s) = (&self.res[k], &rt_cpu(self.cpu).shown[k]);
        s.overruns.store(r.overruns, Ordering::Relaxed);
        s.deadline.store(r.deadline, Ordering::Relaxed);
        s.spent.store(r.throttled, Ordering::Release);
    }

    /// Task `idx` runs on reservation `k` from `now`: released if it blocked since it last ran, or never ran.
    fn run_on(&mut self, k: usize, idx: usize, now: u64) {
        if self.res[k].release_due {
            wake(&mut self.res[k], now);
        }
        self.o.cur = idx;
        self.o.cur_slot = k;
        self.o.cur_since = now;
        self.show(k);
    }
}

/// What is booked in declared slot `k` of `cpu`. Under [`ADMIT`], which no writer is outside of.
fn decl(cpu: usize, k: usize) -> Decl {
    Decl::of(rt_cpu(cpu).declared[k].own())
}

/// What is booked in reservation slot `k` of `cpu`. As [`decl`].
fn resv(cpu: usize, k: usize) -> Resv {
    Resv::of(rt_cpu(cpu).booked[k].own())
}

/// Task `idx`'s priority.
fn prio_of(idx: usize) -> u32 {
    task_ref(idx).priority.load(Ordering::Relaxed)
}

/// Task `idx`'s tid, or 0 for no task.
fn tid_of(idx: usize) -> u32 {
    if idx < MAX_TASKS {
        task_ref(idx).tid()
    } else {
        0
    }
}

/// `cpu`'s declared tasks as `(slot, task index)`.
#[inline]
fn fp_iter(cpu: usize) -> impl Iterator<Item = (usize, usize)> {
    let n = if FLAGS[cpu].load(Ordering::Acquire) & F_FP != 0 { FP_CAP } else { 0 };
    rt_cpu(cpu).fp_set[..n].iter().enumerate()
        .map(|(k, s)| (k, s.load(Ordering::Acquire)))
        .filter(|&(_, i)| i < MAX_TASKS)
}

/// The slot of declared task `idx` on `cpu`.
#[inline]
fn fp_slot_of(cpu: usize, idx: usize) -> Option<usize> {
    fp_iter(cpu).find(|&(_, i)| i == idx).map(|(k, _)| k)
}

/// What runs on one hart and what its dispatch still has to do.
struct Owner {
    /// [`RtCpu::changes`] when the budgets were last brought in line.
    seen: u32,
    /// The declared task whose budget is charged now (`usize::MAX` = none) and its slot: the one running, or the caller of the server
    /// running ([`payer`]).
    fp_cur: usize,
    fp_slot: usize,
    /// Declared tasks that overran, demoted at the next pick ([`flush_demote`]).
    due: rt_core::DueSet<FP_CAP>,
    /// The reservation task running now (`usize::MAX` = none) and its slot.
    cur: usize,
    cur_slot: usize,
    /// When `cur` was last charged.
    cur_since: u64,
    /// A reservation that ran out while a proxy ran on it: its holder, whose
    /// call's server is told once the dispatch path is left
    /// ([`Notices::tell`]). `usize::MAX` = none.
    timeout_due: usize,
    /// A proxy that used up its call's budget: its slot, its spent and its
    /// budget in ticks, whose server is told once the dispatch path is left
    /// ([`Notices::tell`]). `usize::MAX` = none.
    budget_due: usize,
    budget_spent: u64,
    budget_limit: u64,
    /// The task switched in has a lend that is not good here, or one whose caller is awake: the next look sees to it.
    stale_lend: bool,
}

/// Per-hart admitted load, and what bookings that ended still count for. Admission and release only.
static ADMIT: azos_sync::SpinLock<Ledger<MAX_CPUS>> = azos_sync::SpinLock::new(Ledger::new());

/// A lock-free copy of each hart's admitted density
/// (`ADMIT[cpu].total_ppm`), written under [`ADMIT`] after every change, read
/// by the energy governor and the fair balancer from the tick (where `ADMIT` must not be taken).
pub static ADMITTED_PPM: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Invariant I3: the slack, in counter ticks from `now`, to the
/// nearest real-time deadline a reservation on `cpu` can have — for each
/// reservation, its relative deadline `d` (a release at any instant from now
/// on gets a deadline at least that far), or the time left to its current
/// absolute deadline when that is closer. `u64::MAX` with none.
///
/// From any hart, no lock. A reservation being booked now may start at any instant: no slack.
#[cfg(feature = "energy")]
pub fn rt_slack(cpu: usize, now: u64) -> u64 {
    let mut slack = u64::MAX;
    if cfg!(feature = "energy-slack-canary") || cpu >= ncpu() || FLAGS[cpu].load(Ordering::Acquire) & F_RESV == 0 {
        return slack;
    }
    for (k, _) in set_iter(cpu) {
        let Some((_, w)) = rt_cpu(cpu).booked[k].try_read() else { return 0 };
        let deadline = rt_cpu(cpu).shown[k].deadline.load(Ordering::Relaxed);
        slack = slack.min(Resv::of(w).d);
        if deadline > now {
            slack = slack.min(deadline - now);
        }
    }
    slack
}

/// Counters, read by [`stats`].
static DEMOTIONS: AtomicU32 = AtomicU32::new(0);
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
static EXEMPT: crate::stop_loops::StopLoops<MAX_TASKS> = crate::stop_loops::StopLoops::new();

#[cfg(feature = "wcet")]
static STOP_TIME: [crate::stop_timing::Timing; MAX_TASKS] = [const { crate::stop_timing::Timing::new() }; MAX_TASKS];

/// Start an iteration of the current kernel safety loop.
#[inline]
pub fn stop_turn() {
    #[cfg(feature = "wcet")]
    super::on_this_hart(|cpu| {
        let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        if EXEMPT.has(idx) {
            STOP_TIME[idx].turn(now());
        }
    });
}

#[cfg(feature = "wcet")]
pub(super) fn stop_switch(prev: usize, next: usize) {
    let (left, entered) = (EXEMPT.has(prev), EXEMPT.has(next));
    if left || entered {
        let at = now();
        if left { STOP_TIME[prev].leave(at); }
        if entered { STOP_TIME[next].enter(at); }
    }
}

/// Shortest observed iteration spacing and longest on-CPU iteration, in timebase ticks.
pub fn report_stop_times() {
    #[cfg(feature = "wcet")]
    for (idx, timing) in STOP_TIME.iter().enumerate() {
        let sample = super::budget::task_at(idx, |tid, t| timing.observed().map(|times| (tid, t.name, times)));
        if let Some((tid, name, (period, ran))) = sample.flatten() {
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            azos_records::kconsoleln!("[WCET] stop {} tid={} min_period_ticks={} max_run_ticks={}",
                core::str::from_utf8(&name[..end]).unwrap_or("?"), tid, period, ran);
        }
    }
}

/// Whether task `idx` is exempt from the band budget. `rt-exempt-canary`:
/// nobody is.
#[inline(always)]
fn exempt(idx: usize) -> bool {
    !cfg!(feature = "rt-exempt-canary")
        && EXEMPT.has(idx)
}

/// Exempt kernel task `idx` from the band budget: it is never skipped by the
/// pick while the band is exhausted, and its run time is not charged to the
/// band. **Kernel-only**: for the safety loops (actuation, e-stop, watchdog),
/// called once at their creation. Not reachable from ring 3 or the topology —
/// do not add a caller that a user request or a configuration key can drive.
pub fn exempt_from_band_cap(idx: usize) {
    if idx < MAX_TASKS {
        EXEMPT.mark(idx);
        // It may be queued already.
        for cpu in (0..ncpu()).filter(|&cpu| super::PER_CPU_QUEUES.attached(cpu)) {
            let _g = CpuLockGuard::acquire(cpu);
            let band = &super::cpu_queues(cpu)[..RT_PRIORITY_THRESHOLD as usize];
            if band.iter().any(|q| q.iter(&super::RQ_LINKS).any(|i| i == idx)) {
                EXEMPT.join(idx, super::stop_waiting(cpu));
            }
        }
        // An exempt loop's SC is the stop class.
        let base = task_ref(idx).base_priority.load(Ordering::Relaxed);
        super::classes::on_base_priority(idx, base);
    }
}

/// `idx` joined list `level` of `cpu`. Caller holds that CPU's lock.
#[inline(always)]
pub(super) fn stop_joined(cpu: usize, idx: usize, level: usize) {
    if level < RT_PRIORITY_THRESHOLD as usize {
        EXEMPT.join(idx, super::stop_waiting(cpu));
    }
}

/// `idx` left list `level` of `cpu`. Caller holds that CPU's lock, and the task is still claimed.
#[inline(always)]
pub(super) fn stop_left(cpu: usize, idx: usize, level: usize) {
    if level < RT_PRIORITY_THRESHOLD as usize {
        EXEMPT.leave(idx, super::stop_waiting(cpu));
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

/// Whether `cpu` has band work in hand: a declared task running, a reservation being charged, or a stop not yet delivered.
/// An admission alone is not: it costs capacity ([`ADMITTED_PPM`]), not the hart.
#[inline(always)]
pub(super) fn busy(cpu: usize) -> bool {
    let own = if CANARY_RESV_OUT_OF_BALANCE.load(Ordering::Relaxed) { !0 } else { OWNER_BITS };
    FLAGS[cpu].load(Ordering::Relaxed) & own != 0
}

static CANARY_RESV_OUT_OF_BALANCE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `resv-out-of-balance` runtime canary (boot only): any admission keeps its hart out of fair balancing and EAS.
pub fn canary_resv_out_of_balance() {
    CANARY_RESV_OUT_OF_BALANCE.store(true, Ordering::Relaxed);
}

/// Must the direct IPC switch on `cpu` from `cur` to `next` be refused? It skips
/// [`pick_begin`] and [`on_switch_prio`], which only the band clock and the
/// reservation being charged, due or touched by the pair need.
#[inline(always)]
pub(super) fn holds_direct_switch(cpu: usize, cur: usize, cur_prio: u32, next: usize, next_prio: u32) -> bool {
    let f = FLAGS[cpu].load(Ordering::Relaxed);
    let band = is_band(cur_prio) || is_band(next_prio);
    if f & F_RESV == 0 || CANARY_DIRECT_RESV.load(Ordering::Relaxed) {
        return band || f != 0;
    }
    super::ipc_direct::rt_holds(
        band || f & OWNER_BITS != 0,
        set_iter(cpu).map(|(_, h)| h),
        cur,
        next,
        proxy_of,
    )
}

static CANARY_DIRECT_RESV: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-direct-resv` runtime canary (boot only): any reservation on a
/// hart refuses its direct switches.
pub fn canary_direct_resv() {
    CANARY_DIRECT_RESV.store(true, Ordering::Relaxed);
}

/// Bring the owner bits of `FLAGS[cpu]` in line with `o`.
#[inline]
fn sync_flags(cpu: usize, o: &Owner) {
    let charging = o.cur < MAX_TASKS || o.timeout_due != usize::MAX || o.budget_due != usize::MAX
        || !o.due.is_empty();
    let want = if o.fp_cur < MAX_TASKS { F_FP_RUN } else { 0 } | if charging { F_CHARGE } else { 0 } | if o.stale_lend { F_LENT } else { 0 };
    let have = FLAGS[cpu].load(Ordering::Relaxed) & OWNER_BITS;
    if have != want {
        FLAGS[cpu].fetch_xor(have ^ want, Ordering::Relaxed);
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
        |t| task_ref(t).state() == TaskState::Blocked,
        |t| hook(t).filter(|&s| s < MAX_TASKS && !call_is_over(s)),
        |t| super::classes::class_of(t) == Some(crate::sc::Class::Dl),
    )
}

/// The task that runs reservation `k` of `cpu` (holder `holder`) when one of
/// the two is queued and ready here: the holder itself, else its proxy.
#[inline]
fn runner(cpu: usize, holder: usize) -> Option<usize> {
    let ready_here = |i: usize| {
        let t = task_ref(i);
        t.queued.load(Ordering::Relaxed) && t.state() == TaskState::Ready
    };
    if ready_here(holder) {
        return Some(holder);
    }
    proxy_of(holder).filter(|&s| ready_here(s) && task_ref(s).last_cpu() == cpu)
}

/// The slot of the hart whose reservation `idx` runs on: its own, else the one
/// it is the proxy of.
#[inline]
fn charged_slot(h: &Held, idx: usize) -> Option<usize> {
    h.res.slot_of(idx).or_else(|| h.res.live().find(|&k| proxy_of(h.res.task(k)) == Some(idx)))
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

/// The turn budget the scheduler holds the server in slot `idx` to on a borrowed reservation, counter ticks: the `call_budget_us` its call
/// was admitted against (`azos_syscall::ipc_deadline`), so what admission promises is what is enforced. 0 = none declared.
#[inline]
fn call_limit(idx: usize) -> u64 {
    rt_core::turn_limit(super::classes::sc_of(idx).map_or(0, |sc| sc.call_budget_us()), azos_time::TIMER_FREQ)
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

/// What a step of the dispatch found for the server of a call: a reservation that ran out under it (its holder, [`Owner::timeout_due`]),
/// a call that used up its budget (the server, ticks spent, budget; [`Owner::budget_due`]).
struct Notices {
    timed_out: Option<usize>,
    over_budget: Option<(usize, u64, u64)>,
}

impl Owner {
    /// Take the notices held for the end of the step.
    #[inline]
    fn notices(&mut self) -> Notices {
        let take = |due: &mut usize| Some(core::mem::replace(due, usize::MAX)).filter(|&i| i != usize::MAX);
        let over = take(&mut self.budget_due);
        // The proxy no longer runs on the reservation: its run time is not charged
        // to the holder from here (the next switch finds no reservation to book).
        if over == Some(self.cur) {
            self.cur = usize::MAX;
        }
        Notices { timed_out: take(&mut self.timeout_due), over_budget: over.map(|s| (s, self.budget_spent, self.budget_limit)) }
    }
}

impl Notices {
    /// Called by the pick and the tick once no [`Held`] is live and before a run-queue lock is taken: the hooks wake a port's waiters, as an
    /// interrupt's delivery does.
    #[inline]
    fn tell(self) {
        if let (Some(holder), Some(hook)) = (self.timed_out, PROXY_TIMEOUT_HOOK.get()) {
            hook(holder);
        }
        if let Some((s, spent, limit)) = self.over_budget {
            CALL_BUDGET_STOPS.fetch_add(1, Ordering::Relaxed);
            if let Some(hook) = CALL_BUDGET_HOOK.get() {
                hook(s, spent, limit);
            }
        }
    }
}

/// Must a server `idx` woken on `cpu` by `waker` stay there, whatever
/// outranks its own priority (`wake::ipc_wake_target_cpu`)? Yes when the
/// waker holds a reservation on `cpu` and the server none: the server runs
/// on the waker's reservation there ([`proxy_of`]).
#[cfg(any(test, feature = "sched-ipc-affinity"))]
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

/// Does any hart hold a reservation or a declared budget for `idx`?
pub(super) fn booked_anywhere(idx: usize) -> bool {
    (0..ncpu()).any(|c| reserved_here(c, idx) || fp_slot_of(c, idx).is_some())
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
fn refresh_set(h: &mut Held, now: u64) {
    for k in h.res.live() {
        let refilled = h.res.refill(k, now);
        let idx = h.res.task(k);
        let r = &mut h.res[k];
        let woke = r.release_due && task_ref(idx).state() == TaskState::Ready;
        if woke {
            wake(r, now);
        }
        if refilled.is_some() || woke {
            h.show(k);
        }
        if let Some(holder) = refilled {
            irq_sc_changed(holder, false);
        }
    }
}

/// Arm the earliest enforcement instant of `cpu` (see the module doc).
/// `slice_end` is one more instant folded in (`u64::MAX`: none): the end of a fair slice, so the dispatch writes the comparator once.
fn arm(h: &Held, now: u64, slice_end: u64) {
    let o = &*h.o;
    let mut at = slice_end;
    if o.fp_cur < MAX_TASKS {
        at = at.min(h.fp[o.fp_slot].run_left(now).saturating_add(now));
    }
    if CBS_ON && o.cur < MAX_TASKS {
        let r = &h.res[o.cur_slot];
        if !r.throttled {
            let mut run = r.budget;
            // A proxy is also bounded by what is left of its call's budget.
            if budget_on() && is_proxy_run(h) {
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
    for k in h.res.live() {
        let r = &h.res[k];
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

/// One look at the budgets of the hart the caller runs on, from outside its dispatch: `f` with interrupts off. `None` if nothing is
/// booked there.
fn here<R>(f: impl FnOnce(&mut Held) -> R) -> Option<R> {
    use azos_arch::Interrupts as _;
    let irqs = azos_arch::ARCH.disable_all();
    let cpu = crate::smp::current_cpu_id();
    let out = (cpu < ncpu() && active(cpu)).then(|| {
        // SAFETY: this hart with interrupts off, and no step of its dispatch is running.
        f(&mut unsafe { Held::take(cpu) })
    });
    azos_arch::ARCH.restore(irqs);
    out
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
    here(|h| {
        if h.o.cur == idx && is_proxy_run(h) {
            arm(h, now(), u64::MAX);
        }
    });
}

/// Re-arm after something reprogrammed this hart's comparator (the idle
/// boundary's `set_next_tick_tickless`): a throttled reservation or an
/// exhausted window must not be slept past.
#[inline(always)]
pub(super) unsafe fn rearm(cpu: usize) {
    if active(cpu) {
        // SAFETY: the caller is the owner hart of `cpu` with interrupts off.
        let h = unsafe { Held::take(cpu) };
        arm(&h, now(), u64::MAX);
    }
}

/// Is the task running on a reservation of the hart a proxy (its slot's holder is
/// another task)?
#[inline]
fn is_proxy_run(h: &Held) -> bool {
    let holder = h.res.task(h.o.cur_slot);
    holder != h.o.cur && holder < MAX_TASKS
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
fn charge_cur(h: &mut Held, now: u64, running: bool) -> bool {
    let (k, proxy) = (h.o.cur_slot, is_proxy_run(h));
    // The interrupt this may run in is not the task's time.
    let up_to = super::irq_time::task_now(h.cpu, now);
    let ran = up_to.saturating_sub(h.o.cur_since);
    if budget_on() && proxy {
        charge_call(h.o, ran);
    }
    h.o.cur_since = up_to;
    let r = &mut h.res[k];
    let (out, exhausted) = match (CBS_ON, running) {
        (false, _) => (false, false),
        (true, true) => r.charge_running(ran, now),
        (true, false) => (r.charge(ran), false),
    };
    if exhausted {
        ran_out(h, k);
        // A proxy ran it out: the holder's call has used the budget it lent.
        if proxy {
            h.o.timeout_due = h.res.task(k);
        }
    }
    out
}

/// Reservation `k` has just used its budget up, whoever ran on it: the lines its holder serves stop with it.
fn ran_out(h: &Held, k: usize) {
    CBS_EXHAUSTED.fetch_add(1, Ordering::Relaxed);
    h.show(k);
    if let Some(holder) = h.res.stopped(k) {
        irq_sc_changed(holder, true);
    }
}

/// An interrupt came on `cpu`, the calling one, interrupts still off: what runs there is not charged for it.
pub(super) fn interrupted(cpu: usize, left: &azos_sched_core::irq_time::Left) {
    if cpu >= ncpu() || !active(cpu) {
        return;
    }
    // SAFETY: this CPU's own state, interrupts off, as the tick takes it.
    let h = unsafe { Held::take(cpu) };
    if h.o.cur < MAX_TASKS {
        h.o.cur_since = left.past(h.o.cur_since);
    }
    if h.o.fp_cur < MAX_TASKS {
        h.fp[h.o.fp_slot].interrupted(left);
    }
}

/// Charge `ticks` of interrupt work to the reservation of `idx`, whose line it served, if that reservation is `cpu`'s: the budget rule then
/// holds its lines as for an overrun of its own. Called as [`interrupted`] is.
pub(super) fn charge_interrupt(cpu: usize, idx: usize, ticks: u64) {
    if !CBS_ON || cpu >= ncpu() || !active(cpu) {
        return;
    }
    let now = now();
    // SAFETY: as in `interrupted`.
    let h = unsafe { Held::take(cpu) };
    let Some(k) = h.res.slot_of(idx) else { return };
    let (_, exhausted) = h.res[k].charge_running(ticks, now);
    if exhausted {
        ran_out(&h, k);
    }
    arm(&h, now, u64::MAX);
}

/// Charge the declared task running on the hart up to `now`; `stop` when it leaves the hart. Whether it overran: it is held for the
/// next pick ([`flush_demote`]) and charged until that demotion lands, so no overrun is lost; the hart's other declared tasks are
/// untouched (canary `rt-demote-band-canary`: all of them go). A slot another hart emptied (exit, withdraw) is no longer charged
/// ([`Held::follow`]).
#[inline]
fn charge_fp(h: &mut Held, now: u64, stop: bool) -> bool {
    let o = &mut *h.o;
    if o.fp_cur >= MAX_TASKS {
        return false;
    }
    let b = &mut h.fp[o.fp_slot];
    let over = if stop { b.stop(now) } else { b.charge(super::irq_time::task_now(h.cpu, now)) };
    if over {
        o.due.mark(o.fp_cur);
    }
    if stop {
        o.fp_cur = usize::MAX;
    }
    over
}

/// Demote every declared task of `due` ([`Owner::due`]): out of the hart's set and ledger, back to its fair priority, one record and
/// a latch against declaring again ([`LATCH`]). A task another path already took out is not demoted twice. From the pick, before
/// a run-queue lock is taken and with no [`Held`] live; the console line waits for [`drain_notes`].
fn flush_demote(cpu: usize, due: ([usize; FP_CAP], usize)) {
    let (mut list, mut n) = due;
    if cfg!(feature = "rt-demote-band-canary") {
        n = 0;
        for (_, i) in fp_iter(cpu) {
            list[n] = i;
            n += 1;
        }
    }
    for &idx in &list[..n] {
        let Some(k) = fp_slot_of(cpu, idx) else { continue };
        let Some(f) = unbook_fp(cpu, k, idx, true) else { continue };
        DEMOTIONS.fetch_add(1, Ordering::Relaxed);
        LATCH[idx].store(rt_core::latch_until(now(), f.t) << 2 | LATCH_NOTE, Ordering::Relaxed);
        azos_decision::record(azos_decision::Rule::RtOverrun, azos_decision::Verdict::Deny, tid_of(idx),
            [f.c, f.t, u64::from(f.level)]);
        set_base_priority(idx, f.back);
    }
}

/// The dispatch tail: `cpu` switches from `old_idx` (`usize::MAX` for none)
/// to `next_idx`. Called right before `context_switch`, after every other
/// comparator write of the switch.
#[inline(always)]
pub(super) unsafe fn on_switch(cpu: usize, next_idx: usize) {
    unsafe { on_switch_prio(cpu, next_idx, u64::MAX) };
}

/// The switch to `next_idx`. `slice_end` is when the fair slice it starts is due (`u64::MAX`: none): armed here with the enforcement
/// instant, so a dispatch is one comparator write whichever of the two is earlier.
#[inline(always)]
pub(super) unsafe fn on_switch_prio(cpu: usize, next_idx: usize, slice_end: u64) {
    if FLAGS[cpu].load(Ordering::Relaxed) == 0 {
        if slice_end != u64::MAX {
            azos_time::arm_if_earlier(slice_end);
        }
        return;
    }
    unsafe { on_switch_slow(cpu, next_idx, slice_end) };
}

#[inline(never)]
unsafe fn on_switch_slow(cpu: usize, next_idx: usize, slice_end: u64) {
    let now = now();
    // SAFETY: the caller is the owner hart of `cpu` with interrupts off.
    let mut h = unsafe { Held::take(cpu) };
    charge_fp(&mut h, now, true);
    if h.o.cur < MAX_TASKS {
        let st = task_ref(h.o.cur).state();
        // Blocked: the CBS release rule runs when it is picked again.
        // Preempted (Ready) with nothing left: the overrun the tick or the
        // one-shot caught a little late.
        let running = st != TaskState::Blocked && st != TaskState::Zombie;
        charge_cur(&mut h, now, running);
        let k = h.o.cur_slot;
        if st == TaskState::Blocked {
            h.res[k].release_due = true;
        }
        h.o.cur = usize::MAX;
    }
    let slot = charged_slot(&h, next_idx);
    payer::switch_in(&mut h, next_idx, now);
    if let Some(k) = slot {
        h.run_on(k, next_idx, now);
    }
    sync_flags(cpu, h.o);
    // A lend that is not good here ends at the tick this asks for, and a server with its caller awake gives way at it.
    let slice_end = if h.o.stale_lend { now.saturating_add(1) } else { slice_end };
    arm(&h, now, slice_end);
}

/// Is `idx` a throttled reservation of `cpu`?
#[inline]
fn throttled(h: &Held, idx: usize) -> bool {
    h.res.slot_of(idx).is_some_and(|k| h.res[k].throttled)
}

/// Ready queue `level` of `cpu`: the first entry that is not a throttled
/// reservation. Caller holds `CPU_LOCKS[cpu]`.
fn ring_first_eligible(h: &Held, level: usize, resv: bool) -> Option<usize> {
    let q = &super::cpu_queues(h.cpu)[level];
    q.iter(&super::RQ_LINKS).find(|&idx| idx < MAX_TASKS && !(resv && throttled(h, idx)))
}

/// Ring `level` of `cpu`: the first exempt entry that is not a throttled
/// reservation. Caller holds `CPU_LOCKS[cpu]`.
fn ring_first_exempt(h: &Held, level: usize, resv: bool) -> Option<usize> {
    let q = &super::cpu_queues(h.cpu)[level];
    q.iter(&super::RQ_LINKS).find(|&idx| exempt(idx) && !(resv && throttled(h, idx)))
}

/// Ready-bitmap levels of the band, outside it (idle excluded), and idle.
pub(super) const LEVELS_BAND: u32 = BAND_LEVELS;
pub(super) const LEVELS_NONBAND: u32 = NONBAND_LEVELS;
pub(super) const LEVELS_IDLE: u32 = 1u32 << IDLE_PRIORITY;

/// The absolute deadline of `idx`'s reservation on `cpu`, as the owner hart last wrote it.
pub(super) fn dl_deadline(cpu: usize, idx: usize) -> Option<u64> {
    slot_of(cpu, idx).map(|k| rt_cpu(cpu).shown[k].deadline.load(Ordering::Relaxed))
}

/// The most urgent queued exempt band loop of `cpu` (its level, its task),
/// throttled reservations skipped. Caller holds `CPU_LOCKS[cpu]`; `bm` is
/// the ready bitmap read under it.
fn first_exempt(h: &Held, bm: u32, resv: bool) -> Option<(u32, usize)> {
    if !super::stop_waiting(h.cpu).any() {
        return None;
    }
    let mut bl = bm & BAND_LEVELS;
    while bl != 0 {
        let l = bl.trailing_zeros() as usize;
        if let Some(idx) = ring_first_exempt(h, l, resv) {
            return Some((l as u32, idx));
        }
        bl &= bl - 1;
    }
    None
}

/// The pick's charging on a hart with RT state ([`active`]), once per
/// `do_schedule` and before the run-queue lock: the running declared task's
/// budget, the running reservation's budget, the reservation set, the demotion, the flags, the proxy timeouts.
/// `prev` is the task current on `cpu`, still `Running` if it was preempted.
pub(super) unsafe fn pick_begin(cpu: usize, prev: usize) {
    let now = now();
    // SAFETY: the caller is the owner hart of `cpu` with interrupts off.
    let mut h = unsafe { Held::take(cpu) };
    if prev < MAX_TASKS && task_ref(prev).state() == TaskState::Running {
        payer::look(&mut h, prev, now);
        if h.o.cur == prev {
            charge_cur(&mut h, now, true);
        }
    }
    refresh_set(&mut h, now);
    if !h.o.due.is_empty() {
        flush_demote(cpu, h.o.due.take());
        // SAFETY: as above; the one taken before the demotions is not used again.
        h = unsafe { Held::take(cpu) };
    }
    sync_flags(cpu, h.o);
    h.o.notices().tell();
}

/// The RT state of one pick, read under `CPU_LOCKS[cpu]`: whether the running
/// task must go even to a worse class (its reservation is throttled), and the
/// rank and deadline it keeps the hart with if it is a reservation that still
/// comes first.
pub(super) unsafe fn pick_state(ctx: &mut PickCtx) {
    let cpu = ctx.cpu;
    // SAFETY: the caller is the owner hart of `cpu` with interrupts off.
    let h = unsafe { Held::take(cpu) };
    let o = &*h.o;
    ctx.resv = FLAGS[cpu].load(Ordering::Relaxed) & F_RESV != 0;
    // Every reservation ranks above the band (`rt_core::dl_rank`).
    ctx.classes = super::classes::dl_above_band();
    let prev = ctx.prev;
    if prev < MAX_TASKS {
        let t = task_ref(prev);
        if t.state() == TaskState::Running {
            let p = prio_bucket(t.priority.load(Ordering::Relaxed)) as u32;
            let r = if o.cur == prev { Some(&h.res[o.cur_slot]) } else { None };
            let boost = super::classes::dl_boost(prev);
            if let Some(r) = r {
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
        Some(prio_bucket(prio_of(ctx.prev)) as u32)
    } else {
        None
    };
    // SAFETY: the caller is the owner hart of `ctx.cpu` with interrupts off.
    let h = unsafe { Held::take(ctx.cpu) };
    let queued = first_exempt(&h, ctx.bm, ctx.resv);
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
    // SAFETY: the caller is the owner hart of `cpu` with interrupts off.
    let h = unsafe { Held::take(cpu) };
    let mut best = usize::MAX;
    let (mut bp, mut bd) = (u32::MAX, u64::MAX);
    let mut best_level = 0u32;
    for k in h.res.live() {
        let r = &h.res[k];
        if r.throttled {
            continue;
        }
        let Some(idx) = runner(cpu, h.res.task(k)) else { continue };
        let t = task_ref(idx);
        let p = prio_bucket(t.priority.load(Ordering::Relaxed)) as u32;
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
            if idx >= MAX_TASKS || h.res.slot_of(idx).is_some() {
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
        if ctx.bm != 0 { ctx.bm.trailing_zeros() } else { u32::MAX }
    };
    if ctx.keep.is_none() && ctx.prev_class.is_some() {
        l = l.min(prio_bucket(prio_of(ctx.prev)) as u32);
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
        ring_first_eligible(&h, best_level as usize, ctx.resv).unwrap_or(best)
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
/// level, FIFO inside a level, whatever else is ready. A running band task keeps the hart against a
/// worse level and gives it up to its own (round robin). Canary `rt-band-throttle-canary`: the band yields to a ready fair task.
pub(super) unsafe fn step_band(ctx: &mut PickCtx) -> Step {
    // SAFETY: the caller is the owner hart of `ctx.cpu` with interrupts off.
    let h = unsafe { Held::take(ctx.cpu) };
    let prev_band = ctx.prev_class.is_some()
        && ctx.keep.is_none()
        && !matches!(ctx.prev_class, Some(Class::Stop))
        && prio_of(ctx.prev) < RT_PRIORITY_THRESHOLD;
    if cfg!(feature = "rt-band-throttle-canary") && ctx.bm & NONBAND_LEVELS != 0 {
        return Step::Pass;
    }
    {
        let mut levels = ctx.bm & BAND_LEVELS;
        while levels != 0 {
            let l = levels.trailing_zeros() as usize;
            if let Some(idx) = ring_first_eligible(&h, l, ctx.resv) {
                if prev_band
                    && prio_of(idx)
                        > prio_of(ctx.prev)
                {
                    return Step::Keep;
                }
                // Off the ring it was found in, whatever its priority says now.
                if unsafe { cpu_remove_at(ctx.cpu, idx, l) } {
                    if lent_level(idx) != u32::MAX {
                        FLAGS[ctx.cpu].fetch_or(F_LENT, Ordering::Relaxed);
                    }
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
    // SAFETY: the caller is the owner hart of `ctx.cpu` with interrupts off.
    let h = unsafe { Held::take(ctx.cpu) };
    match ring_first_eligible(&h, IDLE_PRIORITY as usize, ctx.resv) {
        Some(idx) if unsafe { cpu_remove_at(ctx.cpu, idx, IDLE_PRIORITY as usize) } => Step::Run { idx, force: ctx.force },
        _ => Step::Pass,
    }
}

/// The running task `idx` was booked after its switch, by another hart: it is charged from `now`, and its run before that to nobody. What it
/// ran on for another's call is charged up to here.
fn charge_late(h: &mut Held, idx: usize, now: u64) {
    if let Some(k) = h.res.uncharged(idx, (h.o.cur == idx).then_some(h.o.cur_slot)) {
        if h.o.cur < MAX_TASKS {
            charge_cur(h, now, true);
        }
        h.run_on(k, idx, now);
    }
    let armed = &rt_cpu(h.cpu).armed;
    let late = h.fp.uncharged(idx, (h.o.fp_cur == idx).then_some(h.o.fp_slot)).filter(|&k| armed[k].load(Ordering::Relaxed));
    // A caller that pays for the run goes on paying ([`payer::look`]).
    if let Some(k) = late.filter(|_| h.o.fp_cur >= MAX_TASKS && !cfg!(feature = "rt-self-declare-unowned-canary")) {
        h.fp[k].start(now);
        h.o.fp_cur = idx;
        h.o.fp_slot = k;
    }
}

/// The timer tick (and reschedule IPI) on `cpu` with `cur_idx` running
/// (`usize::MAX` when nothing real runs). Charges, rolls, replenishes and
/// arms; returns whether the current task must be preempted.
pub(super) unsafe fn tick(cpu: usize, cur_idx: usize) -> bool {
    let now = now();
    // SAFETY: the caller is the owner hart of `cpu` with interrupts off.
    let mut h = unsafe { Held::take(cpu) };
    charge_late(&mut h, cur_idx, now);
    let mut preempt = payer::look(&mut h, cur_idx, now);
    let mut cur_res: Option<(u32, u64)> = None;
    if h.o.cur < MAX_TASKS && h.o.cur == cur_idx {
        if charge_cur(&mut h, now, true) || h.o.budget_due != usize::MAX {
            preempt = true;
        }
        let r = &h.res[h.o.cur_slot];
        let p = prio_bucket(prio_of(cur_idx)) as u32;
        let d = super::classes::dl_boost(cur_idx).map_or(r.deadline, |b| b.min(r.deadline));
        cur_res = Some((p, d));
    } else if let Some(b) = super::classes::dl_boost(cur_idx) {
        // A DL waiter boosts it: reservations are ordered against its
        // donor's deadline, as the pick does.
        let p = prio_bucket(prio_of(cur_idx)) as u32;
        cur_res = Some((p, b));
    }
    refresh_set(&mut h, now);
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
            // Read with no lock first: a loop that joins after this rings the CPU itself or waits for the next tick, as with the lock.
            let queued = super::stop_waiting(cpu).any() && {
                let _g = CpuLockGuard::acquire(cpu);
                let bm = PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed);
                first_exempt(&h, bm, resv).is_some()
            };
            if rt_core::stop_preempts(cur_exempt, queued) {
                preempt = true;
            }
        }
        let cp = if cur_idx < MAX_TASKS {
            prio_bucket(prio_of(cur_idx)) as u32
        } else {
            u32::MAX
        };
        for k in h.res.live() {
            let r = &h.res[k];
            if preempt || cur_exempt || r.throttled {
                continue;
            }
            let Some(idx) = runner(cpu, h.res.task(k)) else { continue };
            if idx == cur_idx {
                continue;
            }
            let t = task_ref(idx);
            let p = prio_bucket(t.priority.load(Ordering::Relaxed)) as u32;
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
    sync_flags(cpu, h.o);
    arm(&h, now, u64::MAX);
    h.o.notices().tell();
    preempt
}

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
/// it binds only under fixed priority between levels. Under `ADMIT`.
fn levels_ok(cpu: usize, cand: rt_core::Booked) -> bool {
    if !ADMIT_ON {
        return true;
    }
    let mut b = [cand; SET_CAP + 1];
    let mut n = 1;
    for (k, _) in set_iter(cpu) {
        let r = resv(cpu, k);
        b[n] = rt_core::Booked { level: u32::from(r.level), q: r.q, d: r.d, density_ppm: r.density_ppm };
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

/// Ktest: the hart task `idx` is running on now, if any.
#[cfg(feature = "ktest")]
pub fn ktest_running_on(idx: usize) -> Option<usize> {
    running_other_than(idx, usize::MAX)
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

/// The `cause=` of a `Busy` refusal in the admission log, which `Refusal::Busy` alone does not tell apart.
const BUSY_BOOKED: &str = "already-booked";
const BUSY_RUNNING_ELSEWHERE: &str = "running-elsewhere";
const BUSY_SET_FULL: &str = "set-full";
const BUSY_CPU_LEFT: &str = "cpu-offline";
const BUSY_DOMAIN_CHANGED: &str = "domain-changed";

/// Where a request for task `idx` may go: `mask` the harts it may be placed on, `span` the ones it names before the caller's own hart
/// narrows it, `explicit` whether the request or the task's pin named them, `here` whether the task is the one running on `me`. A
/// running task that names no hart is booked where it runs: one class. `SYS_SCHEDCTL` takes the task to a hart with room first
/// ([`roam::admit`]).
struct Place {
    t: &'static mut crate::task::Task,
    mask: u64,
    span: u64,
    explicit: bool,
    here: bool,
}

/// The caller holds the task on its hart (a preempt-off section), so `me` is where the task runs if it is the caller.
fn place(idx: usize, me: usize, online: usize, cpu_mask: u64) -> Place {
    let t = unsafe { task_mut(idx) };
    let here = PER_CPU[me].current_idx.load(Ordering::Relaxed) == idx;
    let online_mask = if online >= 64 { u64::MAX } else { (1u64 << online) - 1 };
    let mut mask = if cpu_mask == 0 { online_mask } else { cpu_mask & online_mask };
    let mut explicit = cpu_mask != 0 || t.pinned().is_some();
    let mut span = mask;
    if let Some(pin) = t.pinned() {
        mask &= u32::try_from(pin).ok().and_then(|p| 1u64.checked_shl(p)).unwrap_or(0);
        span = mask;
    } else if here {
        mask &= 1u64.checked_shl(me as u32).unwrap_or(0);
        if cpu_mask == 0 {
            span = mask;
            explicit = true;
        }
    }
    Place { t, mask, span, explicit, here }
}

/// The caller declared itself, booked in slot `k` of `cpu` (this hart): it is the task running here, and no switch will charge it
/// unless it is booked as running.
fn start_running(cpu: usize, k: usize, idx: usize) {
    use azos_arch::Interrupts as _;
    let irqs = azos_arch::ARCH.disable_all();
    // An interrupt between the start and the booking below would be charged to the task.
    let at = now();
    // SAFETY: `cpu` is this hart, which holds the task (a preempt-off section), with interrupts off: the owner hart between two steps of its dispatch.
    let mut h = unsafe { Held::take(cpu) };
    // The slot may be another task's since the caller looked, or nobody's.
    if h.fp.task(k) == idx {
        // Who paid for its run until here, as the caller it serves does, pays for that much.
        charge_fp(&mut h, at, true);
        h.fp[k].start(at);
        h.o.fp_cur = idx;
        h.o.fp_slot = k;
        sync_flags(cpu, h.o);
        arm(&h, at, u64::MAX);
    }
    azos_arch::ARCH.restore(irqs);
}

/// The caller reserved slot `k` of `cpu` (this hart) for itself: it is charged from here, for no switch will do it while it runs on.
/// A reservation it ran on for another's call is charged up to here.
fn start_reserved(cpu: usize, k: usize, idx: usize) {
    use azos_arch::Interrupts as _;
    let irqs = azos_arch::ARCH.disable_all();
    let at = now();
    // SAFETY: as in `start_running`: `cpu` is this hart, held by a preempt-off section, with interrupts off.
    let mut h = unsafe { Held::take(cpu) };
    if h.o.cur < MAX_TASKS {
        charge_cur(&mut h, at, true);
    }
    if h.res.task(k) == idx {
        h.run_on(k, idx, at);
    }
    sync_flags(cpu, h.o);
    arm(&h, at, u64::MAX);
    azos_arch::ARCH.restore(irqs);
}

/// The priority of declared task `idx` is set: it is charged from here, as the running task if it is the caller (`here`) on this hart.
/// Until then no switch charges it, so the declaration's own console line and its move cannot count against its budget.
fn begin_charging(idx: usize, here: bool) {
    let _held = azos_sync::preempt::critical_section();
    let me = crate::smp::current_cpu_id();
    let Some((cpu, k)) = (0..ncpu()).find_map(|c| fp_slot_of(c, idx).map(|k| (c, k))) else { return };
    {
        let _booked = ADMIT.lock_irqsave();
        if rt_cpu(cpu).fp_set[k].load(Ordering::Relaxed) != idx {
            return;
        }
        rt_cpu(cpu).armed[k].store(true, Ordering::Relaxed);
    }
    if rt_core::starts_here(here, cpu, me) && !cfg!(feature = "rt-self-declare-unowned-canary") {
        start_running(cpu, k, idx);
    }
}

/// The hart other than `cpu` that is running task `idx` now, if any.
fn running_elsewhere(idx: usize, cpu: usize) -> Option<usize> {
    if CANARY_RUNNING_ELSEWHERE.load(Ordering::Relaxed) {
        return None;
    }
    running_other_than(idx, cpu)
}

/// What the canary blinds admission to, so a ktest can still observe where the task runs.
fn running_other_than(idx: usize, cpu: usize) -> Option<usize> {
    (0..ncpu()).filter(|&c| c != cpu).find(|&c| PER_CPU[c].current_idx.load(Ordering::Relaxed) == idx)
}

/// Task `idx` was just admitted on `cpu`, pinned there. A task already
/// sitting in another hart's ready queue (an unpinned child created before its
/// reservation) moves to `cpu`'s queue, after `ADMIT` is released (a CPU lock
/// is never taken under it). If another hart took it off its queue before the
/// move found it and runs it, its budget would be charged to nothing there:
/// the admission is taken back and the request is `Busy`. `here`: the task is the caller.
fn move_ready_task(idx: usize, cpu: usize, prev_affinity: i8, here: bool) -> Result<(), Refusal> {
    if task_ref(idx).state() == TaskState::Ready {
        if unsafe { super::cpu_remove_anywhere(idx) }.is_some() {
            unsafe { super::cpu_enqueue_locked::<false>(cpu, idx) };
        }
    }
    if running_elsewhere(idx, cpu).is_some() {
        unbook(idx, false);
        task_ref(idx).set_affinity(prev_affinity);
        crate::scheduler::band_reaccount(idx);
        return Err(Refusal::Busy);
    }
    // Running there already: the next tick charges it (`charge_late`), so a tick stopped for it as a lone task starts again. The caller is
    // charged from its booking and needs no doorbell.
    if !here && super::tickless(cpu) && PER_CPU[cpu].current_idx.load(Ordering::Relaxed) == idx {
        super::kick_hart(cpu);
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
    reserve_asked(idx, r, &Asked::new(idx, r.runtime_us, r.period_us, r.deadline_us))
}

/// [`reserve`], once the row of the task's Domain has answered.
fn reserve_asked(idx: usize, r: Reservation, asked: &Asked) -> Result<usize, Refusal> {
    let tid = tid_of(idx);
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
    let mut cause = "-";
    let res_ = (|| {
        if let Some(why) = asked.held {
            return Err(why);
        }
        if asked.was_booked {
            cause = BUSY_BOOKED;
            return Err(Refusal::Busy);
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
        let Place { t, mask, span, explicit, here } = place(idx, me, online, r.cpu_mask);
        asked_mask = mask;
        if crate::topo::ASYM && crate::topo::differs() && !canary_class_skipped() {
            rt_core::single_class(explicit, span, crate::topo::class)?;
        }
        let cand = booked(&r, density);
        let (mut load, cpu) = if ADMIT_ON {
            admit_fit(Cand { fp: None, dl: Some(interf(&r)) }, online, mask, density, r.band, |h| levels_ok(h, cand))
                .map_err(|e| raced(e, &mut cause))?
        } else if mask != 0 {
            (ADMIT.lock_irqsave(), mask.trailing_zeros() as usize)
        } else {
            return Err(Refusal::NoRoom);
        };
        if let Some(why) = overtaken(asked, idx, cpu) {
            cause = why;
            return Err(Refusal::Busy);
        }
        let k = set_of(cpu).iter().position(|s| s.load(Ordering::Relaxed) == usize::MAX)
            .ok_or_else(|| {
                cause = BUSY_SET_FULL;
                Refusal::Busy
            })?;
        let booked = Resv {
            q: cand.q, t: rt_core::us_to_ticks(r.period_us, azos_time::TIMER_FREQ), d: cand.d,
            density_ppm: density, level: cand.level as u16, band: r.band,
        };
        rt_cpu(cpu).booked[k].write(booked.words());
        // What the slot's last booking left, until its hart looks at this one.
        rt_cpu(cpu).shown[k].overruns.store(0, Ordering::Relaxed);
        rt_cpu(cpu).shown[k].deadline.store(0, Ordering::Relaxed);
        rt_cpu(cpu).shown[k].spent.store(false, Ordering::Relaxed);
        let prev_affinity = t.affinity();
        t.set_affinity(cpu as i8);
        crate::scheduler::band_reaccount(idx);
        load[cpu].total_ppm = load[cpu].total_ppm.saturating_add(density);
        if r.band {
            load[cpu].band_ppm = load[cpu].band_ppm.saturating_add(density);
        }
        ADMITTED_PPM[cpu].store(load[cpu].total_ppm, Ordering::Relaxed);
        asked.keep(idx);
        set_of(cpu)[k].store(idx, Ordering::Release);
        FLAGS[cpu].fetch_or(F_RESV, Ordering::Release);
        admit_changed(cpu);
        Ok((cpu, density, load[cpu], prev_affinity, here, k))
    })();
    // Still on this hart, the admission lock released: the charge may reach the line table.
    if let Ok((cpu, .., here, k)) = res_ {
        if rt_core::starts_here(here, cpu, me) {
            start_reserved(cpu, k, idx);
        }
    }
    // Pinned (or refused): the task may move again, to wherever its pin says.
    drop(admission);
    let res_ = res_.and_then(|(cpu, density, load, prev_affinity, here, _)| {
        move_ready_task(idx, cpu, prev_affinity, here).inspect_err(|_| cause = BUSY_RUNNING_ELSEWHERE)?;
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
            let load = ADMIT.lock_irqsave().booked(now());
            azos_records::kwarn!(
                "[SCHED-RT] admission REFUSED tid={} reason={} cause={} status=-{} runtime_us={} period_us={} \
                 deadline_us={} band={} mask={:#x} hart0_load_ppm={} hart0_band_ppm={} band_limit_ppm={}",
                tid, why.name(), cause, why.status().code(), r.runtime_us, r.period_us, r.deadline_us, r.band,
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

/// `r` as the fixed-priority tasks see it: an interferer of budget `runtime` per `period`.
fn interf(r: &Reservation) -> Interf {
    let f = azos_time::TIMER_FREQ;
    Interf { q: rt_core::us_to_ticks(r.runtime_us, f), t: rt_core::us_to_ticks(r.period_us, f) }
}

/// The response time, in ticks, the analysis bounds declared task `idx` by on its hart, for the rows to compare against.
pub fn response_bound(idx: usize) -> Option<u64> {
    let (a, me) = {
        let _booked = ADMIT.lock_irqsave();
        (0..ncpu()).find_map(|cpu| fp_slot_of(cpu, idx).map(|k| (analysis(cpu, None, None), decl(cpu, k))))?
    };
    let i = a.fp[..a.nf].iter().position(|f| f.level == me.level && f.c == me.c && f.t == me.t)?;
    rt_core::rta_response(&a.fp[..a.nf], i, &a.dl[..a.nd], a.blocking)
}

static CANARY_ENDED_OWES_NOTHING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `rt-ended-owes-nothing` runtime canary (boot only): a booking that ends is free at once, however far its task ran ahead.
pub fn canary_ended_owes_nothing() {
    CANARY_ENDED_OWES_NOTHING.store(true, Ordering::Relaxed);
}

/// Declared task `idx` in slot `k` of `cpu` is gone (exit, demotion, a request taken back): out of the hart's set and ledger. The
/// slot is checked again under [`ADMIT`], so a second path to the same slot, or a slot another task has taken since, changes
/// nothing: the slot's contents if this call freed it. `used`: the task may have run on it, and its share stays booked for as long as it
/// ran ahead of its rate ([`owed`]).
fn unbook_fp(cpu: usize, k: usize, idx: usize, used: bool) -> Option<Decl> {
    let lead = if used { lead_here(idx) } else { Some(Lead::NONE) };
    let mut load = ADMIT.lock_irqsave();
    let f = decl(cpu, k);
    if !rt_core::unbook_once(rt_cpu(cpu).fp_set[k].load(Ordering::Acquire), idx, &mut load[cpu], f.density_ppm) {
        return None;
    }
    rt_cpu(cpu).fp_set[k].store(usize::MAX, Ordering::Release);
    let at = now();
    let lead = lead.unwrap_or(Lead { until: at.saturating_add(f.t), ran: f.c });
    owe(&mut load, cpu, idx, Debt::new(lead, f.density_ppm, true), at);
    admit_changed(cpu);
    ADMITTED_PPM[cpu].store(load[cpu].total_ppm, Ordering::Relaxed);
    if rt_cpu(cpu).fp_set.iter().all(|s| s.load(Ordering::Relaxed) == usize::MAX) {
        FLAGS[cpu].fetch_and(!F_FP, Ordering::Release);
    }
    Some(f)
}

/// Whether task `idx` is a declared real-time task, and the share of its hart it booked, in ppm.
pub fn task_declared(idx: usize) -> Option<u32> {
    (0..ncpu()).find_map(|cpu| fp_slot_of(cpu, idx).map(|k| Decl::of(rt_cpu(cpu).declared[k].read()).density_ppm))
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
    admit_changed(cpu);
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
        EXEMPT.forget(idx);
        #[cfg(feature = "wcet")]
        STOP_TIME[idx].clear();
        LATCH[idx].store(0, Ordering::Relaxed);
    }
    unbook(idx, true);
}

/// How far the task in slot `idx` is ahead of the rate it booked on this hart, its run charged up to now. `None`: it has no booking here,
/// and what it ran is only known to the hart that has it.
fn lead_here(idx: usize) -> Option<Lead> {
    here(|h| {
        let now = now();
        if h.o.cur < MAX_TASKS && h.res.task(h.o.cur_slot) == idx {
            charge_cur(h, now, false);
        }
        if h.o.fp_cur == idx {
            h.fp[h.o.fp_slot].charge(super::irq_time::task_now(h.cpu, now));
        }
        h.res.slot_of(idx).map(|k| h.res[k].lead()).or_else(|| h.fp.slot_of(idx).map(|k| h.fp[k].lead(now)))
    })
    .flatten()
}

/// [`release`]'s walk. `used`: the task may have run on what it booked, so its scheduling class goes back to fair and its share is free
/// once its rate has caught up ([`owed`]); an admission taken back before `on_reserved` ran keeps the class and owes nothing.
fn unbook(idx: usize, used: bool) {
    // Only the CPUs this boot has: admission sets `F_RESV` below `ncpu()`
    // alone. Walking all `MAX_CPUS` (the Kconfig ceiling, 64 by default) on
    // every slot free and reuse cost thread create+join ~+700 instructions
    // at `-smp 1` when NR_CPUS replaced the fixed 8.
    if FLAGS[..ncpu().min(MAX_CPUS)].iter().all(|f| f.load(Ordering::Relaxed) & (F_RESV | F_FP) == 0) {
        return;
    }
    for cpu in 0..ncpu() {
        if let Some(k) = fp_slot_of(cpu, idx) {
            unbook_fp(cpu, k, idx, used);
        }
    }
    let lead = if used { lead_here(idx) } else { Some(Lead::NONE) };
    let mut load = ADMIT.lock_irqsave();
    for cpu in 0..ncpu() {
        let Some(k) = slot_of(cpu, idx) else { continue };
        set_of(cpu)[k].store(usize::MAX, Ordering::Release);
        admit_changed(cpu);
        if used {
            super::classes::on_released(idx);
        }
        let r = resv(cpu, k);
        // Asked from another hart: until its deadline, as if all of the budget was used. One that never ran has no deadline.
        let lead = lead.unwrap_or(Lead { until: rt_cpu(cpu).shown[k].deadline.load(Ordering::Relaxed), ran: r.q });
        owe(&mut load, cpu, idx, Debt::new(lead, r.density_ppm, r.band), now());
        load[cpu].total_ppm = load[cpu].total_ppm.saturating_sub(r.density_ppm);
        if r.band {
            load[cpu].band_ppm = load[cpu].band_ppm.saturating_sub(r.density_ppm);
        }
        ADMITTED_PPM[cpu].store(load[cpu].total_ppm, Ordering::Relaxed);
        clear_resv_if_empty(cpu);
    }
}

// A bound line runs as its task's thread on that task's hard reservation. Running out stops the line: the line table masks a throttled reservation and unmasks it on replenishment, and only when `sc.irq != 0`.

/// Task `idx`'s reservation was throttled (`throttled`) or replenished: tell
/// the line table if its SC serves a line. Owner hart, interrupts off. The
/// test stays inline at both edges; the table's walk is out of line, so a
/// reservation without lines pays no call.
#[inline(always)]
fn irq_sc_changed(idx: usize, throttled: bool) {
    if super::classes::sc_of(idx).is_none_or(|sc| sc.irq_lines() == 0) {
        return;
    }
    irq_sc_edge(task_ref(idx).tid(), throttled);
}

#[inline(never)]
fn irq_sc_edge(tid: u32, throttled: bool) {
    azos_irq::lines::irq_sc_throttle(&azos_irq::CHIP, tid, throttled);
}

/// Has the reservation of task `tid` budget left? `None` for a task with none, or that is gone. From any hart, no lock: the answer
/// is the owner hart's last charge or replenishment.
pub fn window_open(tid: u32) -> Option<bool> {
    let idx = super::idx_for_tid(tid)?;
    (0..ncpu()).find_map(|cpu| slot_of(cpu, idx).map(|k| !rt_cpu(cpu).shown[k].spent.load(Ordering::Acquire)))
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
        let sc = super::classes::sc_of(idx).ok_or(IrqScRefusal::NoReservation)?;
        if !sc.irq_attach() {
            return Err(IrqScRefusal::NoReservation);
        }
        return Ok((cpu, rt_cpu(cpu).shown[k].spent.load(Ordering::Acquire)));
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

/// Counters for the rows: `(demotions, cbs_exhausted, admitted,
/// refused, arm_calls, arm_writes)`.
pub fn stats() -> (u32, u32, u32, u32, u32, u32) {
    drain_notes();
    (
        DEMOTIONS.load(Ordering::Relaxed),
        CBS_EXHAUSTED.load(Ordering::Relaxed),
        ADMITTED.load(Ordering::Relaxed),
        REFUSALS.load(Ordering::Relaxed),
        ARM_CALLS.load(Ordering::Relaxed),
        ARM_WRITES.load(Ordering::Relaxed),
    )
}

/// Waits, by calls of `nap`, until no hart counts a booking that ended ([`owed`]), for `ticks` at most. Whether it came to that.
pub fn drained_within(ticks: u64, nap: impl Fn()) -> bool {
    owed::drained_by(now().saturating_add(ticks), now, || ADMIT.lock_irqsave().is_draining(now()), nap)
}

/// What hart `cpu` has admitted now, without what bookings that ended still count for (the ledger [`reserve`] tests and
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

/// `(overruns, throttled, absolute deadline)` of task `idx`'s reservation, as its hart last wrote them.
pub fn task_reservation(idx: usize) -> Option<(u32, bool, u64)> {
    (0..ncpu()).find_map(|cpu| slot_of(cpu, idx).map(|k| {
        let s = &rt_cpu(cpu).shown[k];
        let spent = s.spent.load(Ordering::Acquire);
        (s.overruns.load(Ordering::Relaxed), spent, s.deadline.load(Ordering::Relaxed))
    }))
}

/// The reservation the task in slot `idx` runs on, if it is the task running
/// on this hart and it runs on one: `(budget left, absolute deadline)` of its
/// current server period, counter ticks (a throttled reservation has none
/// left). What a call with a deadline lends its server
/// (`azos_syscall::ipc_deadline::Lent`). Owner state, read on this hart with
/// interrupts off.
pub fn running_reservation(idx: usize) -> Option<(u64, u64)> {
    if idx >= MAX_TASKS {
        return None;
    }
    here(|h| {
        (h.o.cur == idx).then(|| {
            let r = &h.res[h.o.cur_slot];
            let left = if r.throttled { 0 } else { r.budget.saturating_sub(now().saturating_sub(h.o.cur_since)) };
            (left, r.deadline)
        })
    })
    .flatten()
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
    if !ADMIT_ON {
        return if mask != 0 { Ok(mask.trailing_zeros() as usize) } else { Err(Refusal::NoRoom) };
    }
    let cand = booked(r, density);
    admit_fit(Cand { fp: None, dl: Some(interf(r)) }, online, mask, density, r.band, |h| levels_ok(h, cand))
        .map(|(_, h)| h)
}

pub(super) fn leaving_realtime(idx: usize, task: &crate::task::Task) {
    let base = task.base_priority.load(Ordering::Relaxed);
    if crate::task::is_rt_priority(base) || crate::class::SchedClass::raw_is_realtime(task.sched_class_raw) {
        let tid = task.tid();
        crate::task_hooks::rt_left(crate::group::proc_of(idx, tid), tid, base);
    }
}

/// Undo what [`reserve`] and [`set_base_priority`] gave the running task `idx`
/// through `SYS_SCHEDCTL`: its reservation, if any, goes and its base priority
/// is `base` again.
pub fn withdraw(idx: usize, base: u32) {
    drain_notes();
    unbook(idx, true);
    set_base_priority(idx, base);
}

/// Give task `idx` the base priority `prio`, re-bucketing it if it is queued,
/// under its slot lock (a boost the wait graph holds stays on top of it). For a task that is not running: a
/// spawned child that is still parked enters the band this way once its
/// reservation is admitted.
pub fn set_base_priority(idx: usize, prio: u32) {
    use crate::donation::DonationCell;
    if idx >= MAX_TASKS {
        return;
    }
    if !crate::task::is_rt_priority(prio) && !crate::class::SchedClass::raw_is_realtime(task_ref(idx).sched_class_raw) {
        leaving_realtime(idx, task_ref(idx));
    }
    let c = super::TaskDonation::new(idx, 0);
    c.lock();
    // Class, base and bucket under one hold: a wake or a pick sees the old three or the new three.
    super::classes::on_base_priority(idx, prio);
    task_ref(idx).base_priority.store(prio, Ordering::Relaxed);
    crate::donation::settle(&c);
    c.unlock();
    // N7: a boost the wait graph holds comes back on top of the new base.
    super::classes::pi_attr_changed(idx);
}
