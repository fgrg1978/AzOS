// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! While a suspend freeze is on, a user task whose row is still frozen stops at its next return to user mode and waits. Kernel tasks never return there.
//! A wake source, or a call from a thawed row, thaws a set and queues an [`Event`]. Off, no return reaches the freeze point: [`FREEZING`] raises the work word when it goes up.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use azos_sync::{preempt::critical_section, SpinLock};

pub use crate::freeze_rule::Event;
use crate::freeze_rule::{self, Cause, Events, FullWake, RowMask, Source, Verdict, EMPTY, ROW_WORDS};
use crate::task::{TaskState, WaitReason};

use super::{proc_slot, MAX_TASKS};

/// Kconfig `SUSPEND_WAKE_SOURCES`.
pub const SOURCES_MAX: usize = azos_limits::SUSPEND_WAKE_SOURCES;

static FREEZING: AtomicBool = AtomicBool::new(false);
static THAWED: [AtomicU64; ROW_WORDS] = [const { AtomicU64::new(0) }; ROW_WORDS];
static PARKED: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
static CAUSE: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
static WOKE: AtomicBool = AtomicBool::new(false);
static FULL: FullWake = FullWake::new();

struct Sources {
    list: [Source; SOURCES_MAX],
    /// How long a timer source's holder parks.
    period_ticks: [u64; SOURCES_MAX],
    n: usize,
}

static SOURCES: SpinLock<Sources> = SpinLock::new(Sources {
    list: [Source { kind: freeze_rule::SourceKind::Irq, holder: 0, root: 0, set: EMPTY }; SOURCES_MAX],
    period_ticks: [0; SOURCES_MAX],
    n: 0,
});

static EVENTS: SpinLock<Events> = SpinLock::new(Events::new());
static NOTIFY: SpinLock<Option<fn()>> = SpinLock::new(None);

#[inline(always)]
pub fn pending() -> bool {
    azos_limits::SUSPEND_FREEZER && FREEZING.load(Ordering::Relaxed)
}

/// Boot, once. Sources past [`SOURCES_MAX`] are dropped. Returns how many were kept.
pub fn install_sources(list: &[(Source, u64)]) -> usize {
    let mut s = SOURCES.lock_irqsave();
    let n = list.len().min(SOURCES_MAX);
    for (i, (src, period)) in list[..n].iter().enumerate() {
        s.list[i] = *src;
        s.period_ticks[i] = *period;
    }
    s.n = n;
    n
}

pub fn sources() -> u32 {
    SOURCES.lock_irqsave().n as u32
}

pub fn set_notify(f: fn()) {
    *NOTIFY.lock_irqsave() = Some(f);
}

/// Every row frozen, and no event yet. A full wake since [`set_full_waker`] stands: its line is masked and rings no more.
pub fn freeze() {
    for w in &THAWED {
        w.store(0, Ordering::Relaxed);
    }
    *EVENTS.lock_irqsave() = Events::new();
    WOKE.store(false, Ordering::Relaxed);
    FREEZING.store(true, Ordering::SeqCst);
    crate::syscall_work::freeze(true);
    azos_time::machine_sleeps();
}

/// User tasks that have not come to the freeze point yet, on any CPU.
pub fn still_running() -> u32 {
    let (now, me) = (thawed(), super::my_idx());
    let awaited = |&idx: &usize| {
        super::tid_for_idx(idx).is_some() && {
            let t = &super::TASKS[idx];
            let runnable = matches!(t.state(), TaskState::Ready | TaskState::Running);
            freeze_rule::awaited(runs_user(idx), freeze_rule::has(&now, row_of(idx)), runnable, idx == me)
        }
    };
    (0..MAX_TASKS).filter(awaited).count() as u32
}

/// Interrupt every other CPU: a task that computes there passes the freeze point on its way back, also where the tick stopped.
pub fn call_in() {
    // It stays on this CPU until the last call: moved after the read, it would leave one CPU out.
    let _here = critical_section();
    // percpu-hint: preemption is off
    let me = super::current_cpu_id();
    azos_percpu::online().iter().filter(|&c| c != me).for_each(super::kick_hart);
}

pub fn thaw_all() {
    azos_time::machine_wakes();
    FREEZING.store(false, Ordering::SeqCst);
    crate::syscall_work::freeze(false);
    FULL.disarm();
    wake_parked(|_| true);
}

/// The row of `tid` runs on under the freeze, and whoever it calls, until [`freeze_rest`].
pub fn let_run(tid: u32) {
    let Some(idx) = super::idx_for_tid(tid) else { return };
    let mut m = EMPTY;
    freeze_rule::add(&mut m, row_of(idx));
    thaw(&m);
}

/// The rows [`let_run`] kept stop too. The rows they called are no wake; a wake source that fired meanwhile stands.
pub fn freeze_rest() {
    redark();
    let mut events = EVENTS.lock_irqsave();
    events.forget_widens();
    // Under the lock: `push_event` raises the word after its push, so a wake that comes now is not lost.
    WOKE.store(events.any(), Ordering::Release);
}

/// Every row is frozen again. A task that woke just now and computes on another CPU stops too.
pub fn redark() {
    for w in &THAWED {
        w.store(0, Ordering::SeqCst);
    }
    azos_time::machine_sleeps();
    call_in();
}

pub fn wake_seen() -> bool {
    WOKE.load(Ordering::Acquire) || FULL.seen()
}

/// `Power` op `wake_all`. `false` when no freeze is on.
pub fn request_full() -> bool {
    if !pending() {
        return false;
    }
    FULL.ring();
    notify();
    true
}

/// The suspend's caller: from now on, before the freeze too, an interrupt on a line it binds is a full wake. 0: nobody.
pub fn set_full_waker(tid: u32) {
    FULL.arm(tid);
}

/// `owner` is the task whose port got the interrupt.
#[inline]
pub fn irq_delivered(owner: u32) {
    if azos_limits::SUSPEND_FREEZER && FULL.delivered(owner) && pending() {
        notify();
    }
}

pub fn full_requested() -> bool {
    FULL.seen()
}

pub fn event_ready() -> bool {
    EVENTS.lock_irqsave().any()
}

/// The task has an address space of its own: it returns to user mode. riscv64 and x86_64 give a kernel task the kernel's root.
fn runs_user(idx: usize) -> bool {
    crate::timeprot::runs_user_code(super::TASKS[idx].task_satp, crate::kernel_task_satp())
}

/// A user task whose row is not thawed.
pub fn would_freeze(idx: usize) -> bool {
    pending()
        && idx < MAX_TASKS
        && super::tid_for_idx(idx).is_some()
        && runs_user(idx)
        && !freeze_rule::has(&thawed(), row_of(idx))
}

fn notify() {
    let f = *NOTIFY.lock_irqsave();
    if let Some(f) = f {
        f();
    }
}

pub fn take_event() -> Option<Event> {
    EVENTS.lock_irqsave().take()
}

fn push_event(e: Event) {
    EVENTS.lock_irqsave().push(e);
    WOKE.store(true, Ordering::Release);
    notify();
}

fn thawed() -> RowMask {
    let mut m = EMPTY;
    for (o, w) in m.iter_mut().zip(&THAWED) {
        *o = w.load(Ordering::Acquire);
    }
    m
}

fn thaw(set: &RowMask) {
    azos_time::machine_wakes();
    for (w, add) in THAWED.iter().zip(set) {
        w.fetch_or(*add, Ordering::AcqRel);
    }
    let now = thawed();
    wake_parked(|row| freeze_rule::has(&now, row));
}

/// The process leader's row.
fn row_of(idx: usize) -> u16 {
    super::TASKS[proc_slot(idx)].mem.row.load(Ordering::Relaxed)
}

/// The caller has stored the thaw.
fn wake_parked(runs: impl Fn(u16) -> bool) {
    fence(Ordering::SeqCst);
    for idx in 0..MAX_TASKS {
        if PARKED[idx].load(Ordering::Acquire) && runs(row_of(idx)) {
            PARKED[idx].store(false, Ordering::Release);
            if let Some(tid) = super::tid_for_idx(idx) {
                super::wq_wake_by_tid(tid);
            }
        }
    }
}

/// What woke `tid`, for its freeze point. `waker` is the slot that was running.
#[cold]
pub(super) fn note_wake(tid: u32, timer: bool, event: bool, call: bool, waker: usize) {
    let Some(idx) = super::idx_for_tid(tid) else { return };
    let cause = if call {
        Cause::Call { from: if waker < MAX_TASKS { row_of(waker) } else { 0 } }
    } else if timer {
        Cause::Timer
    } else if event {
        Cause::Event
    } else {
        Cause::None
    };
    if let Some(c) = CAUSE.get(idx) {
        c.store(freeze_rule::cause_word(cause), Ordering::Relaxed);
    }
}

/// Return to user mode. Waits while this row is frozen, unless the wake was a wake source or a call from a thawed row.
pub fn freeze_point() {
    if !pending() {
        return;
    }
    let idx = super::my_idx();
    if idx >= MAX_TASKS {
        return;
    }
    let row = row_of(idx);
    loop {
        if !pending() {
            return;
        }
        let cause = freeze_rule::cause_of(CAUSE[idx].swap(0, Ordering::Relaxed));
        let (list, periods, n) = {
            let s = SOURCES.lock_irqsave();
            (s.list, s.period_ticks, s.n)
        };
        let verdict = freeze_rule::decide(row, cause, &list[..n], &thawed());
        let own_timer = list[..n].iter().position(|x| x.kind == freeze_rule::SourceKind::Timer && x.holder == row);
        let period = own_timer.map_or(0, |t| periods[t]);
        match verdict {
            Verdict::Run => return,
            Verdict::Thaw(i) => {
                thaw(&list[i].set);
                push_event(Event::Partial { root: list[i].root });
                return;
            }
            Verdict::Widen => {
                let mut m = EMPTY;
                freeze_rule::add(&mut m, row);
                thaw(&m);
                push_event(Event::Widen { row });
                return;
            }
            Verdict::Park if cfg!(feature = "freezer-no-park-canary") => return,
            Verdict::Park => park(idx, row, period),
        }
    }
}

/// A timer source's holder waits out `period_ticks`, so its own timer can still wake the machine.
fn park(idx: usize, row: u16, period_ticks: u64) {
    if period_ticks != 0 {
        let until = azos_time::now().saturating_add(period_ticks);
        crate::wait::task_block(WaitReason::Timer(until));
        return;
    }
    PARKED[idx].store(true, Ordering::SeqCst);
    // Against the fence of `wake_parked`: this sees the thaw, or the thaw sees `PARKED`.
    fence(Ordering::SeqCst);
    if pending() && !freeze_rule::has(&thawed(), row) {
        super::wq_block_current();
    }
    PARKED[idx].store(false, Ordering::Release);
}

/// Some task of a thawed row is not blocked. The woken set is idle when this is false.
pub fn set_busy() -> bool {
    let m = thawed();
    (0..MAX_TASKS).any(|idx| {
        super::tid_for_idx(idx).is_some() && {
            let t = &super::TASKS[idx];
            runs_user(idx) && freeze_rule::has(&m, row_of(idx)) && matches!(t.state(), TaskState::Ready | TaskState::Running)
        }
    })
}

pub fn parked() -> u32 {
    PARKED.iter().filter(|p| p.load(Ordering::Relaxed)).count() as u32
}
