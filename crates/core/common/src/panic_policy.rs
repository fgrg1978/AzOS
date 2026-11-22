// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which panics may be contained, and which take the reset path. Containing
//! a panic parks the culprit task and leaves the machine running.
//!
//! Kconfig `PANIC_POLICY_CONTAIN` picks the policy. This module only decides,
//! so [`decide`] is a pure function of the captured context.
//! `tests/host/panic-policy-tests` pins the verdicts.
//!
//! [`Policy::Reset`] is the ground-robot default. Every panic takes the reset
//! path: actuators to the safe state (lock-free), the global panic flag, the
//! crash record, then halt or reboot.
//!
//! [`Policy::Contain`] is the flying profile, with ESCs armed. A kernel panic
//! in a non-safety kernel task whose context passes the predicate parks that
//! task only. The global flag stays clear, the actuator stop does not run,
//! the other harts keep going, and the flight controller answers with `Land`
//! then `Disarm` (`azos_safety_core::flight_ctrl`). Anything the predicate
//! rejects takes the same reset path as [`Policy::Reset`].
//!
//! The handler reads the predicate before it masks interrupts. Masking would
//! wipe the evidence that interrupts were enabled. Under [`Policy::Contain`],
//! [`decide`] walks the checks in this order, and the first failure is the
//! [`Reason`] the reset path prints. Contain only when all of them hold. No
//! hart has already taken the reset path. The hart is not in an interrupt
//! (`isr_depth == 0`). It holds no `SpinLock` (`preempt::depth() == 0`,
//! because every guard raises the depth, and abandoning the task must not
//! leak a lock). Interrupts were enabled on entry, so this is not an IRQ-save
//! section or a trap that runs with them masked. The culprit holds no `Mutex`
//! (`held::held_by`). The culprit is a kernel task, and not idle, not a
//! ring-3 task inside a system call, and not a registered safety task.
//! A safety task is a control loop.
//! If one faults, nothing left in the kernel can keep flying. The external
//! ESC failsafe is the backstop, because the reset path stops feeding the
//! watchdog.
//!
//! A panic inside the panic handler never reaches the predicate. The handler
//! marks the hart first and halts that case with one line (`kernel/src/panic.rs`,
//! `nested`).

use core::sync::atomic::{AtomicU32, Ordering};

/// Panic policy chosen when the kernel is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Every panic takes the reset path. Ground profile, and the default.
    Reset,
    /// Park a task the predicate accepts. Everything else resets. Flying profile.
    Contain,
}

/// Which kind of task was current when the panic hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Culprit {
    /// No task is current on this hart (boot code, before the scheduler).
    NoTask,
    /// A per-hart idle task: parking it would leave the hart nothing to run.
    Idle,
    /// A ring-3 task, inside the kernel on its behalf (a system call).
    User,
    /// A registered safety task (rt-motor, flight-ctrl).
    Safety,
    /// Any other kernel task: the only containable kind.
    Kernel,
}

/// Everything the predicate reads, captured before interrupts are masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicContext {
    /// This hart's interrupt-handler depth (`isr_depth`).
    pub in_isr: bool,
    /// This hart's preemption-disable depth: one per held `SpinLock` guard.
    pub preempt_depth: u32,
    /// Interrupts were enabled when the panic handler was entered.
    pub irqs_were_enabled: bool,
    /// `Mutex` acquisitions the culprit has not released.
    pub mutex_held: u32,
    /// Some hart already took the reset path (the global panic flag).
    pub already_panicked: bool,
    /// The running task.
    pub culprit: Culprit,
}

/// Why a panic takes the reset path. [`Reason::as_str`] is the token in
/// `[PANIC] policy=... verdict=reset reason=<as_str>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The build's policy is [`Policy::Reset`].
    PolicyReset,
    /// Another hart already took the reset path.
    AlreadyPanicked,
    /// The panic hit inside an interrupt handler.
    InIsr,
    /// This hart holds a `SpinLock`.
    SpinLockHeld,
    /// Interrupts were masked when the handler was entered.
    IrqsOff,
    /// The culprit still holds a `Mutex`.
    MutexHeld,
    /// No task is current on this hart.
    NoTask,
    /// The current task is the per-hart idle task.
    IdleTask,
    /// A ring-3 task panicked inside a system call.
    UserTask,
    /// A registered safety task panicked.
    SafetyTask,
}

impl Reason {
    /// Token the panic handler prints. The gate rows match this string.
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

/// What the policy wants done with this panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Park the culprit; the machine keeps running.
    Contain,
    /// Take the reset path, for this reason.
    Reset(Reason),
}

/// Same context, same verdict. [`Policy::Reset`] ignores the context.
/// [`Policy::Contain`] names the first check that fails.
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

/// Room for eight safety tasks. rt-motor and flight-ctrl are the ones that
/// register. A full table makes [`register_safety_task`] return false.
pub const MAX_SAFETY_TASKS: usize = 8;

/// TIDs of the safety tasks. An empty slot is 0, and TID 0 is not a task.
static SAFETY_TIDS: [AtomicU32; MAX_SAFETY_TASKS] = [const { AtomicU32::new(0) }; MAX_SAFETY_TASKS];

/// Remember `tid` as a safety task. A panic in it is never contained.
/// False when `tid` is 0 or the registry is full.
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

/// Whether `tid` was passed to [`register_safety_task`]. `0` is never one.
pub fn is_safety_task(tid: u32) -> bool {
    tid != 0 && SAFETY_TIDS.iter().any(|s| s.load(Ordering::Acquire) == tid)
}

/// Panics contained since boot. Separate from `wdt::crash_counter_*`, the
/// boot-loop counter, which only the reset path increments.
static CONTAINED: AtomicU32 = AtomicU32::new(0);
/// TID of the last task a contained panic parked. 0 means none yet.
static LAST_CONTAINED_TID: AtomicU32 = AtomicU32::new(0);

/// Count one contained panic of `tid` and return the new total. The count is
/// stored before the culprit is parked. A reader can observe the new count
/// while that task is still running, and cannot observe the parked task
/// under the old count.
pub fn note_contained(tid: u32) -> u32 {
    LAST_CONTAINED_TID.store(tid, Ordering::Release);
    CONTAINED.fetch_add(1, Ordering::AcqRel).saturating_add(1)
}

/// How many panics have been contained since boot. The flight controller
/// polls this every tick and starts `Land`, then `Disarm`, when it grows.
#[inline]
pub fn contained_count() -> u32 {
    CONTAINED.load(Ordering::Acquire)
}

/// Last task a contained panic parked, or 0 if that has not happened.
#[inline]
pub fn last_contained_tid() -> u32 {
    LAST_CONTAINED_TID.load(Ordering::Acquire)
}
