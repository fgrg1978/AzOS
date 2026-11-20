// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scheduling context and dispatch classes. [`SchedContext`]'s layout is
//! frozen: the size is a compile-time assertion.
//!
//! [`Class`] precedence is `stop > DL > RT > fair > idle`. It is not
//! `azos_sched::class::SchedClass` (Adaptive Partitioning budgets and fair
//! group weights). This one picks which class's queue takes the CPU.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU8, AtomicUsize, Ordering};

/// A dispatch class. The discriminant is the precedence rank: lower runs
/// first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    /// Per-CPU stop work (stop-machine, migration). Preempts everything.
    Stop = 0,
    /// Deadline: tasks holding an admitted EDF + CBS reservation.
    Dl = 1,
    /// Fixed-priority real-time band (`priority < RT_PRIORITY_THRESHOLD`).
    Rt = 2,
    /// Every other task.
    Fair = 3,
    /// The per-CPU idle task.
    Idle = 4,
}

impl Class {
    pub const COUNT: usize = 5;
    /// The fixed precedence, highest first.
    pub const PRECEDENCE: [Class; Class::COUNT] =
        [Class::Stop, Class::Dl, Class::Rt, Class::Fair, Class::Idle];

    /// From the raw discriminant; `None` for an unknown one.
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Class> {
        match raw {
            0 => Some(Class::Stop),
            1 => Some(Class::Dl),
            2 => Some(Class::Rt),
            3 => Some(Class::Fair),
            4 => Some(Class::Idle),
            _ => None,
        }
    }

    /// The precedence rank: 0 runs first.
    #[inline]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Does `self` take the CPU from `other`? Two tasks of one class are ordered inside that class.
    #[inline]
    pub const fn preempts(self, other: Class) -> bool {
        (self as u8) < (other as u8)
    }

    /// The name `schedctl` uses.
    pub const fn name(self) -> &'static str {
        match self {
            Class::Stop => "stop",
            Class::Dl => "dl",
            Class::Rt => "rt",
            Class::Fair => "fair",
            Class::Idle => "idle",
        }
    }

    /// The inverse of [`name`](Self::name).
    pub fn from_name(name: &[u8]) -> Option<Class> {
        Class::PRECEDENCE.into_iter().find(|c| c.name().as_bytes() == name)
    }
}

/// Class from priority and state. `stop`: per-CPU stop task. `reserved`: an
/// admitted EDF + CBS reservation. Otherwise `prio` against the RT threshold and the idle priority.
#[inline]
pub const fn classify(prio: u32, reserved: bool, stop: bool, rt_threshold: u32, idle_prio: u32) -> Class {
    if stop {
        Class::Stop
    } else if reserved {
        Class::Dl
    } else if prio >= idle_prio {
        Class::Idle
    } else if prio < rt_threshold {
        Class::Rt
    } else {
        Class::Fair
    }
}

/// Mixed-criticality level of an SC (`C_LO` / `C_HI` budgets).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Criticality {
    /// Runs only in LO mode once the system switches to HI.
    Lo = 0,
    /// Keeps running with its `C_HI` budget in HI mode.
    Hi = 1,
}

pub use azos_abi::syscall_nr::{QOS_BACKGROUND, QOS_DEFAULT, QOS_LATENCY, QOS_THROUGHPUT};
/// The highest QoS hint.
pub const QOS_MAX: u32 = QOS_BACKGROUND;
/// How many QoS hints there are (the length of a per-tier table).
pub const QOS_LEVELS: usize = QOS_MAX as usize + 1;

/// [`SchedContext::flags`] bit: the topology row says `timer_slack = true`.
/// Set where the row is applied, cleared when the slot is reused. Under
/// [`SlackMode::Rows`] this is what gives the task's timers a slack window.
pub const SC_FLAG_TIMER_SLACK: u8 = 1;

/// Who gets timer slack (`QOS_TIMER_TOLERANCE`, `QOS_TIMER_TOLERANCE_ROWS_ONLY`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlackMode {
    /// Nobody: every timer fires at its deadline.
    Off,
    /// Only a task whose topology row says `timer_slack = true`.
    Rows,
    /// Every task whose class allows it (desktop, IoT, wearable).
    All,
}

/// Microseconds a timer of `class` at QoS `qos` may fire late: `tiers_us`
/// indexed by [`QOS_DEFAULT`]..=[`QOS_BACKGROUND`] (above [`QOS_MAX`] reads
/// the last), or 0. Only fair has slack; stop, deadline, real-time and idle
/// are 0, because a window there is a missed deadline. The class is tested
/// before the mode or the table (`qos-rt-slack-canary` removes the test).
pub const fn timer_slack_us(
    class: Class,
    qos: u32,
    row_opt_in: bool,
    mode: SlackMode,
    tiers_us: &[u32; QOS_LEVELS],
) -> u32 {
    let allowed = match class {
        Class::Fair => true,
        // The canary build gives the real-time classes the fair rule.
        Class::Stop | Class::Dl | Class::Rt => cfg!(feature = "qos-rt-slack-canary"),
        Class::Idle => false,
    };
    if !allowed {
        return 0;
    }
    match mode {
        SlackMode::Off => 0,
        SlackMode::Rows if !row_opt_in => 0,
        SlackMode::Rows | SlackMode::All => {
            tiers_us[if qos > QOS_MAX { QOS_MAX } else { qos } as usize]
        }
    }
}

/// `on_cpu` of an SC that runs nowhere.
pub const NO_CPU: u16 = u16::MAX;

/// Every field is an atomic. Times are microseconds, one machine word: a
/// target without 64-bit atomics has no wider cell, and [`SchedContext::set_times`]
/// saturates above `u32::MAX` microseconds. A reserved field has no writer yet;
/// giving it one must not move it.
#[repr(C)]
pub struct SchedContext {
    /// Budget per period (DL runtime, RT band share; 0 = none). With no period:
    /// a passive server's budget per call ([`SchedContext::set_call_budget`]).
    pub budget_us: AtomicUsize,
    /// Replenishment period (0 = none).
    pub period_us: AtomicUsize,
    /// Relative deadline (0 = the period).
    pub deadline_us: AtomicUsize,
    /// Mixed-criticality LO-mode budget (reserved: admission with criticality).
    pub c_lo_us: AtomicUsize,
    /// Mixed-criticality HI-mode budget (reserved: admission with criticality).
    pub c_hi_us: AtomicUsize,
    /// Address of the `PiWaiters` this task is blocked on, 0 = none. A plain
    /// address so this file stays free of kernel crates. The graph is the only writer.
    pub blocked_on: AtomicUsize,
    /// RT/DL: the priority level. Fair: the EEVDF weight.
    pub prio_or_weight: AtomicU32,
    /// QoS hint ([`QOS_DEFAULT`] .. [`QOS_BACKGROUND`]), set with `SYS_SCHEDCTL`.
    /// The timer heap reads it for [`timer_slack_us`].
    pub qos_id: AtomicU32,
    /// The CPU the SC runs on, [`NO_CPU`] = none. Written at every switch.
    pub on_cpu: AtomicU16,
    /// Interrupt lines this SC serves, 0 = none. Overrun and replenishment
    /// tell `irq_bind` only when this is non-zero.
    pub irq: AtomicU16,
    /// [`Class`] discriminant.
    pub class: AtomicU8,
    /// [`Criticality`] discriminant.
    pub criticality: AtomicU8,
    /// CPU cluster the SC is admitted to (0 = the general cluster).
    pub cluster: AtomicU8,
    /// Flag bits: [`SC_FLAG_TIMER_SLACK`]; the rest reserved.
    pub flags: AtomicU8,
}

/// Frozen size. The word-sized fields (five times, `blocked_on`) are half as
/// wide on a 32-bit target. Changing the layout means editing these lines.
#[cfg(target_pointer_width = "64")]
pub const SC_SIZE: usize = 64;
/// 32-bit size: 6 words of 4 bytes, then 16 bytes of narrower fields.
#[cfg(target_pointer_width = "32")]
pub const SC_SIZE: usize = 40;
const _: () = assert!(core::mem::size_of::<SchedContext>() == SC_SIZE);
// The word-sized fields come first, so every field behind them sits at the
// same offset in words and the 32-bit fields keep one order on both widths.
const _: () = assert!(core::mem::offset_of!(SchedContext, blocked_on) == 5 * core::mem::size_of::<usize>());
const _: () = assert!(core::mem::offset_of!(SchedContext, prio_or_weight) == 6 * core::mem::size_of::<usize>());
const _: () = assert!(core::mem::offset_of!(SchedContext, flags) == SC_SIZE - 1);

/// A time in microseconds as the SC's word: the value, or the word's maximum.
#[inline]
const fn word_us(us: u64) -> usize {
    if us > usize::MAX as u64 { usize::MAX } else { us as usize }
}

impl SchedContext {
    /// An SC in `class` with no time parameters.
    pub const fn new(class: Class) -> Self {
        Self {
            budget_us: AtomicUsize::new(0),
            period_us: AtomicUsize::new(0),
            deadline_us: AtomicUsize::new(0),
            c_lo_us: AtomicUsize::new(0),
            c_hi_us: AtomicUsize::new(0),
            blocked_on: AtomicUsize::new(0),
            prio_or_weight: AtomicU32::new(0),
            qos_id: AtomicU32::new(0),
            on_cpu: AtomicU16::new(NO_CPU),
            irq: AtomicU16::new(0),
            class: AtomicU8::new(class as u8),
            criticality: AtomicU8::new(Criticality::Lo as u8),
            cluster: AtomicU8::new(0),
            flags: AtomicU8::new(0),
        }
    }

    #[inline]
    pub fn class(&self) -> Class {
        Class::from_raw(self.class.load(Ordering::Relaxed)).unwrap_or(Class::Fair)
    }

    /// Put the SC in `class` at level/weight `prio`.
    #[inline]
    pub fn set_class(&self, class: Class, prio: u32) {
        self.prio_or_weight.store(prio, Ordering::Relaxed);
        self.class.store(class as u8, Ordering::Relaxed);
    }

    #[inline]
    pub fn qos(&self) -> u32 {
        self.qos_id.load(Ordering::Relaxed)
    }

    /// Record a QoS hint. `false` (nothing stored) above [`QOS_MAX`].
    #[inline]
    pub fn set_qos(&self, qos: u32) -> bool {
        if qos > QOS_MAX {
            return false;
        }
        self.qos_id.store(qos, Ordering::Relaxed);
        true
    }

    /// Does the task's topology row say `timer_slack = true`?
    #[inline]
    pub fn timer_slack_row(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & SC_FLAG_TIMER_SLACK != 0
    }

    /// Record the row's `timer_slack` (where the row is applied).
    #[inline]
    pub fn set_timer_slack_row(&self, on: bool) {
        if on {
            self.flags.fetch_or(SC_FLAG_TIMER_SLACK, Ordering::Relaxed);
        } else {
            self.flags.fetch_and(!SC_FLAG_TIMER_SLACK, Ordering::Relaxed);
        }
    }

    /// Record admitted time parameters. A value above the word is stored as the word's maximum.
    #[inline]
    pub fn set_times(&self, budget_us: u64, period_us: u64, deadline_us: u64) {
        self.budget_us.store(word_us(budget_us), Ordering::Relaxed);
        self.period_us.store(word_us(period_us), Ordering::Relaxed);
        self.deadline_us.store(word_us(deadline_us), Ordering::Relaxed);
    }

    /// Record a passive server's budget per call: the budget with no period.
    /// Nothing if the SC holds a reservation.
    pub fn set_call_budget(&self, call_budget_us: u64) {
        if self.class() == Class::Dl || self.period_us() != 0 {
            return;
        }
        self.set_times(call_budget_us, 0, 0);
    }

    /// Budget per call, microseconds. 0 if the SC has a period, a reservation, or none declared.
    #[inline]
    pub fn call_budget_us(&self) -> u64 {
        if self.class() == Class::Dl || self.period_us() != 0 {
            return 0;
        }
        self.budget_us()
    }

    #[inline]
    pub fn irq_lines(&self) -> u16 {
        self.irq.load(Ordering::Relaxed)
    }

    /// Count one more interrupt line. `false` (nothing stored) at the field's width.
    #[inline]
    pub fn irq_attach(&self) -> bool {
        self.irq
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| n.checked_add(1))
            .is_ok()
    }

    /// This SC serves one line fewer. A count already at 0 stays there.
    #[inline]
    pub fn irq_detach(&self) {
        let _ = self.irq.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| n.checked_sub(1));
    }

    #[inline]
    pub fn budget_us(&self) -> u64 {
        self.budget_us.load(Ordering::Relaxed) as u64
    }

    #[inline]
    pub fn period_us(&self) -> u64 {
        self.period_us.load(Ordering::Relaxed) as u64
    }

    #[inline]
    pub fn deadline_us(&self) -> u64 {
        self.deadline_us.load(Ordering::Relaxed) as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Dispatch `idx`, already off its queue. `force`: the running task yields even to a worse class.
    Run { idx: usize, force: bool },
    /// The running task stays: nothing this class or a later one holds beats it.
    Keep,
    /// Nothing of this class runs here: the next class is asked.
    Pass,
}

/// The state of one pick that the walk reads besides the classes.
pub trait WalkCtx {
    /// Class the running task competes in. `None` if it is blocked or its class throttled it.
    fn prev_class(&self) -> Option<Class>;
    /// `canary=sched-class-invert`: the walk runs the precedence backwards.
    #[inline(always)]
    fn inverted(&self) -> bool {
        false
    }
}

/// One class's step of the walk over `C` (under that CPU's run-queue lock).
pub trait ClassStep<C> {
    const CLASS: Class;
    /// Compiled in (`SCHED_CLASS_*`). A class that is not folds out of the walk.
    const ON: bool = true;
    /// Take this class's next task, or keep the running one if it still comes first.
    fn pick_next(ctx: &mut C) -> Step;
}

/// Classes as `(A, (B, (C, ())))`, highest first. Generic, so the walk is unrolled: no indirect call per class.
pub trait ClassSet<C> {
    fn walk_fwd(ctx: &mut C) -> Step;
    /// The classes backwards (`canary=sched-class-invert`).
    fn walk_rev(ctx: &mut C) -> Step;
}

impl<C> ClassSet<C> for () {
    #[inline(always)]
    fn walk_fwd(_: &mut C) -> Step { Step::Pass }
    #[inline(always)]
    fn walk_rev(_: &mut C) -> Step { Step::Pass }
}

impl<C: WalkCtx, A: ClassStep<C>, R: ClassSet<C>> ClassSet<C> for (A, R) {
    #[inline(always)]
    fn walk_fwd(ctx: &mut C) -> Step {
        if A::ON {
            // The running task outranks this class and every later one.
            if ctx.prev_class().is_some_and(|p| p.preempts(A::CLASS)) {
                return Step::Keep;
            }
            match A::pick_next(ctx) {
                Step::Pass => {}
                s => return s,
            }
        }
        R::walk_fwd(ctx)
    }

    #[inline(always)]
    fn walk_rev(ctx: &mut C) -> Step {
        match R::walk_rev(ctx) {
            Step::Pass => {}
            s => return s,
        }
        if A::ON {
            if ctx.prev_class().is_some_and(|p| A::CLASS.preempts(p)) {
                return Step::Keep;
            }
            return A::pick_next(ctx);
        }
        Step::Pass
    }
}

/// The first class in precedence whose step does not pass. If every class passes, the running task stays.
#[inline(always)]
pub fn walk<C: WalkCtx, S: ClassSet<C>>(ctx: &mut C) -> Step {
    let s = if ctx.inverted() { S::walk_rev(ctx) } else { S::walk_fwd(ctx) };
    if s == Step::Pass { Step::Keep } else { s }
}
