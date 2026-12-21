// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! While a suspend freeze is on, a user task whose row is still frozen stops at its next return to user mode and waits. Kernel tasks never return there.
//! A wake source, or a call from a thawed row, thaws a set and queues an [`Event`]. Off, every entry is one load of [`FREEZING`].

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_sync::SpinLock;

use crate::freeze_rule::{self, Cause, RowMask, Source, Verdict, EMPTY, ROW_WORDS};
use crate::task::{TaskState, WaitReason};

use super::{proc_slot, MAX_TASKS};

/// Kconfig `SUSPEND_WAKE_SOURCES`.
pub const SOURCES_MAX: usize = azos_limits::SUSPEND_WAKE_SOURCES;

static FREEZING: AtomicBool = AtomicBool::new(false);
static THAWED: [AtomicU64; ROW_WORDS] = [const { AtomicU64::new(0) }; ROW_WORDS];
static PARKED: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
static CAUSE: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
static WOKE: AtomicBool = AtomicBool::new(false);
static FULL: AtomicBool = AtomicBool::new(false);
/// Interrupt on one of this task's lines is a full wake: the suspend's caller.
static WAKER: AtomicU32 = AtomicU32::new(0);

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

/// One thaw, for the suspend sequence's records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Wake source rooted at `root`.
    Partial { root: u16 },
    /// A call added `row`.
    Widen { row: u16 },
}

const EVENTS: usize = 8;
static EVENT_RING: [AtomicU32; EVENTS] = [const { AtomicU32::new(0) }; EVENTS];
static EVENT_HEAD: AtomicUsize = AtomicUsize::new(0);
static EVENT_TAIL: AtomicUsize = AtomicUsize::new(0);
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

/// Every row frozen. No event and no wake seen.
pub fn freeze() {
    for w in &THAWED {
        w.store(0, Ordering::Relaxed);
    }
    EVENT_TAIL.store(EVENT_HEAD.load(Ordering::Relaxed), Ordering::Relaxed);
    WOKE.store(false, Ordering::Relaxed);
    FULL.store(false, Ordering::Relaxed);
    FREEZING.store(true, Ordering::SeqCst);
}

pub fn thaw_all() {
    FREEZING.store(false, Ordering::SeqCst);
    wake_parked(|_| true);
}

/// The woken set went idle. Every row is frozen again.
pub fn redark() {
    for w in &THAWED {
        w.store(0, Ordering::SeqCst);
    }
}

pub fn wake_seen() -> bool {
    WOKE.load(Ordering::Acquire)
}

/// `Power` op `wake_all`. `false` when no freeze is on.
pub fn request_full() -> bool {
    if !pending() {
        return false;
    }
    FULL.store(true, Ordering::Release);
    WOKE.store(true, Ordering::Release);
    notify();
    true
}

/// The suspend's caller. An interrupt on a line it binds ends the sleep.
pub fn set_full_waker(tid: u32) {
    WAKER.store(tid, Ordering::Release);
}

/// `owner` is the task whose port got the interrupt.
#[cold]
pub fn irq_delivered(owner: u32) {
    if owner != 0 && owner == WAKER.load(Ordering::Acquire) && !cfg!(feature = "freezer-irq-ignored-canary") {
        request_full();
    }
}

pub fn full_requested() -> bool {
    FULL.load(Ordering::Acquire)
}

pub fn event_ready() -> bool {
    EVENT_TAIL.load(Ordering::Acquire) != EVENT_HEAD.load(Ordering::Acquire)
}

/// A user task (`task_satp != 0`) whose row is not thawed.
pub fn would_freeze(idx: usize) -> bool {
    pending()
        && idx < MAX_TASKS
        && super::tid_for_idx(idx).is_some()
        && super::TASKS[idx].task_satp != 0
        && !freeze_rule::has(&thawed(), row_of(idx))
}

fn notify() {
    let f = *NOTIFY.lock_irqsave();
    if let Some(f) = f {
        f();
    }
}

pub fn take_event() -> Option<Event> {
    let t = EVENT_TAIL.load(Ordering::Acquire);
    if t == EVENT_HEAD.load(Ordering::Acquire) {
        return None;
    }
    let w = EVENT_RING[t % EVENTS].load(Ordering::Relaxed);
    EVENT_TAIL.store(t + 1, Ordering::Release);
    let row = (w & 0xFFFF) as u16;
    Some(if w >> 16 == 1 { Event::Partial { root: row } } else { Event::Widen { row } })
}

fn push_event(e: Event) {
    let w = match e {
        Event::Partial { root } => 1 << 16 | root as u32,
        Event::Widen { row } => 2 << 16 | row as u32,
    };
    let h = EVENT_HEAD.fetch_add(1, Ordering::AcqRel);
    EVENT_RING[h % EVENTS].store(w, Ordering::Release);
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

fn wake_parked(runs: impl Fn(u16) -> bool) {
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
            t.task_satp != 0 && freeze_rule::has(&m, row_of(idx)) && matches!(t.state(), TaskState::Ready | TaskState::Running)
        }
    })
}

pub fn parked() -> u32 {
    PARKED.iter().filter(|p| p.load(Ordering::Relaxed)).count() as u32
}
