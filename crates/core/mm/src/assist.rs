// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A first touch that finds no frame asks for reclaim before it fails.
//!
//! The caller holds no mm lock: it is the fault path after `fault_once` returned. A task that is not real-time first gives back
//! clean page-cache frames (no I/O), then raises the reclaim kick and sleeps until the reclaim task ends a pass that began after it started to wait, for at most
//! `MM_ALLOC_WAIT_MS` in all. A real-time task, a task told to stop, and a boot with no hooks fail at once.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;

use crate::pmm;

const WAIT_MS: u64 = azos_limits::MM_ALLOC_WAIT_MS as u64;

/// Clean cache frames one failed allocation gives back before it sleeps.
const DROP_BATCH: usize = 16;

/// What the scheduler knows of the calling task.
#[derive(Clone, Copy)]
pub struct Caller {
    /// A real-time task: it never waits for memory.
    pub rt: bool,
    /// A signal, a kill or the task's deadline asks it to stop waiting.
    pub stop: bool,
    /// The monotonic clock in milliseconds.
    pub now_ms: u64,
    /// The Domain's frame budget, whose stall clock runs while the task sleeps for reclaim.
    pub budget: Option<&'static crate::budget::PageBudget>,
    /// The clock the stall time is kept in.
    pub now_ticks: fn() -> u64,
    /// The Domain's tasks that are ready or running now, the caller among them.
    pub runnable: fn() -> u32,
}

azos_common::ro_hook! {
    /// The calling task.
    static CALLER_HOOK: fn() -> Caller;
}
azos_common::ro_hook! {
    /// Give back up to `n` clean, unmapped page-cache frames without I/O; how many were given.
    static DROP_HOOK: fn(usize) -> usize;
}

azos_common::ro_hook! {
    /// Sleep this many milliseconds by the clock.
    static NAP_HOOK: fn(u64);
}

/// Longest an allocation naps when the wait queue gave it no place: the queue holds a few sleepers, the rest would spin.
const NAP_MS: u64 = 1;

/// Boot, once. Without it an allocation the queue has no place for tries again at once.
pub fn set_nap_hook(f: fn(u64)) {
    NAP_HOOK.set(f);
}

/// Sleep one [`NAP_MS`] for a page another step holds. A boot without the hook tries again at once.
pub fn nap() {
    if let Some(f) = NAP_HOOK.get() {
        f(NAP_MS);
    }
}

/// `mm` cannot name the scheduler or the page cache. Boot, once. Without both hooks no allocation waits.
pub fn set_assist_hooks(caller: fn() -> Caller, drop_clean: fn(usize) -> usize) {
    CALLER_HOOK.set(caller);
    DROP_HOOK.set(drop_clean);
}

static BEGUN: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
static SLEEPS: AtomicU32 = AtomicU32::new(0);
static WAITING: AtomicU32 = AtomicU32::new(0);
static PROGRESS_WAIT: WaitQueue = WaitQueue::new();

/// The reclaim task starts a pass. Passes are one at a time.
pub fn pass_begin() {
    BEGUN.fetch_add(1, Ordering::AcqRel);
}

/// The reclaim task ended the pass it began: wake the allocations that sleep for it.
pub fn progress() {
    DONE.store(BEGUN.load(Ordering::Acquire), Ordering::Release);
    PROGRESS_WAIT.wake_all();
}

/// The pass a sleeper waits for: the first one that begins after now. A pass already running began before the sleeper found no frame.
pub fn wait_mark() -> u32 {
    let begun = BEGUN.load(Ordering::Acquire);
    if cfg!(feature = "reclaim-stale-pass-canary") { begun } else { begun.wrapping_add(1) }
}

/// Has the pass `mark` names ended?
pub fn served(mark: u32) -> bool {
    (DONE.load(Ordering::Acquire).wrapping_sub(mark) as i32) >= 0
}

/// Allocations asleep for reclaim right now.
pub fn waiting() -> u32 {
    WAITING.load(Ordering::Relaxed)
}

/// Does a pass that was asked for keep the next kicks off for a poll? Only when it gave nothing back: the free level says nothing,
/// other CPUs may have taken more than the pass freed. A sleeper is never held off.
pub fn hold_off(kicked: bool, freed: usize, free_before: usize, free_after: usize, waiting: u32) -> bool {
    if cfg!(feature = "reclaim-level-judged-canary") {
        return kicked && free_after <= free_before;
    }
    kicked && freed == 0 && waiting == 0
}

/// Is this round one for upkeep (the swap file's idle tail, compaction)? The machine has memory and the pass took nothing. Not "no Domain
/// is over its watermark": one that stands over its own with nothing to give would put the upkeep off for good.
pub fn upkeep_due(system_low: bool, freed: usize) -> bool {
    !system_low && freed == 0
}

/// How many times an allocation has gone to sleep for reclaim since boot.
pub fn sleeps() -> u32 {
    SLEEPS.load(Ordering::Relaxed)
}

/// One failed allocation's patience: the deadline starts at its first [`retry`](Self::retry).
pub struct Patience {
    end: Option<u64>,
}

impl Patience {
    pub const fn new() -> Self {
        Self { end: None }
    }

    /// `true`: memory may have come back, allocate again. `false`: report the failure. `want` is how many frames the caller needs.
    pub fn retry(&mut self, want: usize) -> bool {
        if WAIT_MS == 0 || cfg!(feature = "alloc-no-wait-canary") {
            return false;
        }
        let Some(who) = CALLER_HOOK.get().map(|f| f()) else { return false };
        if (who.rt && !cfg!(feature = "rt-alloc-waits-canary")) || who.stop {
            return false;
        }
        let end = *self.end.get_or_insert(who.now_ms.saturating_add(WAIT_MS));
        if who.now_ms >= end {
            return false;
        }
        if DROP_HOOK.get().is_some_and(|f| f(want.max(DROP_BATCH)) != 0) {
            return true;
        }
        let mark = wait_mark();
        WAITING.fetch_add(1, Ordering::AcqRel);
        pmm::raise_low_kick();
        SLEEPS.fetch_add(1, Ordering::Relaxed);
        let seat = who.budget.map(|b| b.stall.enter((who.now_ticks)(), (who.runnable)().saturating_sub(1)));
        PROGRESS_WAIT.wait_if_for(Site::ReclaimWait, || !served(mark));
        if !served(mark) && !cfg!(feature = "alloc-full-queue-spins-canary") {
            Self::nap_if_not_slept(who.now_ms, end);
        }
        if let (Some(b), Some(seat)) = (who.budget, seat) {
            b.stall.leave((who.now_ticks)(), (who.runnable)(), seat);
        }
        WAITING.fetch_sub(1, Ordering::AcqRel);
        true
    }
}

impl Patience {
    /// The wait returned and the clock did not move: the queue was full, and the caller would spin until its deadline.
    fn nap_if_not_slept(since: u64, end: u64) {
        let (Some(nap), Some(caller)) = (NAP_HOOK.get(), CALLER_HOOK.get()) else { return };
        let now = caller().now_ms;
        if now == since {
            nap(NAP_MS.min(end.saturating_sub(now)).max(1));
        }
    }
}

impl Default for Patience {
    fn default() -> Self {
        Self::new()
    }
}
