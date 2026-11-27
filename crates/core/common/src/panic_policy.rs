// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Contain parks the culprit. Reset does not. Read the context before masking interrupts, or the enabled-IRQ evidence is gone.
//! A safety task is never contained: if its control loop faults, the reset path is what stops feeding the watchdog.
use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Reset,
    Contain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Culprit {
    NoTask,
    /// Parking it would leave the hart nothing to run.
    Idle,
    User,
    Safety,
    /// The only containable kind.
    Kernel,
}

/// Everything the predicate reads, captured before interrupts are masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicContext {
    pub in_isr: bool,
    /// One per held `SpinLock` guard.
    pub preempt_depth: u32,
    pub irqs_were_enabled: bool,
    pub mutex_held: u32,
    /// The global panic flag: some hart already took the reset path.
    pub already_panicked: bool,
    pub culprit: Culprit,
}

/// [`Reason::as_str`] is the token in `[PANIC] policy=... verdict=reset reason=<as_str>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    PolicyReset,
    AlreadyPanicked,
    InIsr,
    SpinLockHeld,
    IrqsOff,
    MutexHeld,
    NoTask,
    IdleTask,
    UserTask,
    SafetyTask,
}

impl Reason {
    /// The gate rows match this string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::PolicyReset => "policy-reset",
            Reason::AlreadyPanicked => "already-panicked",
            Reason::InIsr => "in-isr",
            Reason::SpinLockHeld => "spinlock-held",
            Reason::IrqsOff => "irqs-off",
            Reason::MutexHeld => "mutex-held",
            Reason::NoTask => "no-task",
            Reason::IdleTask => "idle-task",
            Reason::UserTask => "user-task",
            Reason::SafetyTask => "safety-task",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Contain,
    Reset(Reason),
}

/// [`Policy::Reset`] ignores the context. [`Policy::Contain`] names the first check that fails.
pub const fn decide(policy: Policy, ctx: &PanicContext) -> Verdict {
    if let Policy::Reset = policy {
        return Verdict::Reset(Reason::PolicyReset);
    }
    if ctx.already_panicked {
        return Verdict::Reset(Reason::AlreadyPanicked);
    }
    if ctx.in_isr {
        return Verdict::Reset(Reason::InIsr);
    }
    if ctx.preempt_depth != 0 {
        return Verdict::Reset(Reason::SpinLockHeld);
    }
    if !ctx.irqs_were_enabled {
        return Verdict::Reset(Reason::IrqsOff);
    }
    if ctx.mutex_held != 0 {
        return Verdict::Reset(Reason::MutexHeld);
    }
    match ctx.culprit {
        Culprit::NoTask => Verdict::Reset(Reason::NoTask),
        Culprit::Idle => Verdict::Reset(Reason::IdleTask),
        Culprit::User => Verdict::Reset(Reason::UserTask),
        Culprit::Safety => Verdict::Reset(Reason::SafetyTask),
        Culprit::Kernel => Verdict::Contain,
    }
}

/// A full table makes [`register_safety_task`] return false.
pub const MAX_SAFETY_TASKS: usize = 8;

/// TIDs of the safety tasks. An empty slot is 0, and TID 0 is not a task.
static SAFETY_TIDS: [AtomicU32; MAX_SAFETY_TASKS] = [const { AtomicU32::new(0) }; MAX_SAFETY_TASKS];

pub fn register_safety_task(tid: u32) -> bool {
    if tid == 0 {
        return false;
    }
    for slot in SAFETY_TIDS.iter() {
        if slot.load(Ordering::Acquire) == tid {
            return true;
        }
        if slot.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return true;
        }
    }
    false
}

pub fn is_safety_task(tid: u32) -> bool {
    tid != 0 && SAFETY_TIDS.iter().any(|s| s.load(Ordering::Acquire) == tid)
}

/// Separate from `wdt::crash_counter_*`, which only the reset path increments.
static CONTAINED: AtomicU32 = AtomicU32::new(0);
/// TID of the last task a contained panic parked. 0 means none yet.
static LAST_CONTAINED_TID: AtomicU32 = AtomicU32::new(0);

/// Stored before the culprit is parked. A reader can see the new count while that task still runs, and cannot see the parked task under the old count.
pub fn note_contained(tid: u32) -> u32 {
    LAST_CONTAINED_TID.store(tid, Ordering::Release);
    CONTAINED.fetch_add(1, Ordering::AcqRel).saturating_add(1)
}

#[inline]
pub fn contained_count() -> u32 {
    CONTAINED.load(Ordering::Acquire)
}

#[inline]
pub fn last_contained_tid() -> u32 {
    LAST_CONTAINED_TID.load(Ordering::Acquire)
}
