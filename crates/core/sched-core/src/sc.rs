// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`SchedContext`] layout is frozen (the size is a compile-time assertion).
//! Precedence is `stop > DL > RT > fair > idle`. This is not `azos_sched::class::SchedClass`.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU8, AtomicUsize, Ordering};

/// Discriminant is the precedence rank: lower runs first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    /// Per-CPU stop work. Preempts everything.
    Stop = 0,
    /// Admitted EDF + CBS reservation.
    Dl = 1,
    /// `priority < RT_PRIORITY_THRESHOLD`.
    Rt = 2,
    Fair = 3,
    Idle = 4,
}

impl Class {
    pub const COUNT: usize = 5;
    pub const PRECEDENCE: [Class; Class::COUNT] =
        [Class::Stop, Class::Dl, Class::Rt, Class::Fair, Class::Idle];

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

    #[inline]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn preempts(self, other: Class) -> bool {
        (self as u8) < (other as u8)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Class::Stop => "stop",
            Class::Dl => "dl",
            Class::Rt => "rt",
            Class::Fair => "fair",
            Class::Idle => "idle",
        }
    }

    pub fn from_name(name: &[u8]) -> Option<Class> {
        Class::PRECEDENCE.into_iter().find(|c| c.name().as_bytes() == name)
    }
}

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

/// `C_LO` / `C_HI` budgets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Criticality {
    /// Dropped once the system switches to HI.
    Lo = 0,
    /// Keeps its `C_HI` budget in HI mode.
    Hi = 1,
}

pub use azos_abi::syscall_nr::{QOS_BACKGROUND, QOS_DEFAULT, QOS_LATENCY, QOS_THROUGHPUT};
pub const QOS_MAX: u32 = QOS_BACKGROUND;
pub const QOS_LEVELS: usize = QOS_MAX as usize + 1;

/// Topology row `timer_slack = true`. Cleared when the slot is reused.
/// Under [`SlackMode::Rows`] this is what opens the slack window.
pub const SC_FLAG_TIMER_SLACK: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlackMode {
    Off,
    /// Only a row with `timer_slack = true`.
    Rows,
    /// Every task whose class allows it.
    All,
}

/// Microseconds a timer may fire late, or 0. Only fair has slack: a window elsewhere misses the deadline. The class is tested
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

/// Times are microseconds in one machine word. [`SchedContext::set_times`] saturates above `u32::MAX` microseconds.
/// A reserved field has no writer yet; giving it one must not move it.
#[repr(C)]
pub struct SchedContext {
    /// Per period, or a passive server's budget per call when `period_us` is 0.
    pub budget_us: AtomicUsize,
    /// 0 = none.
    pub period_us: AtomicUsize,
    /// 0 means the period.
    pub deadline_us: AtomicUsize,
    /// Reserved until admission with criticality.
    pub c_lo_us: AtomicUsize,
    /// Reserved until admission with criticality.
    pub c_hi_us: AtomicUsize,
    /// `PiWaiters` address, 0 = none. A plain address so this file stays free of kernel crates.
    pub blocked_on: AtomicUsize,
    /// RT/DL priority, or the EEVDF weight for fair.
    pub prio_or_weight: AtomicU32,
    pub qos_id: AtomicU32,
    pub on_cpu: AtomicU16,
    /// Overrun and replenishment tell `irq_bind` only when this is non-zero.
    pub irq: AtomicU16,
    pub class: AtomicU8,
    pub criticality: AtomicU8,
    /// 0 = the general cluster.
    pub cluster: AtomicU8,
    pub flags: AtomicU8,
}

#[cfg(target_pointer_width = "64")]
pub const SC_SIZE: usize = 64;
#[cfg(target_pointer_width = "32")]
pub const SC_SIZE: usize = 40;
const _: () = assert!(core::mem::size_of::<SchedContext>() == SC_SIZE);
// The word-sized fields come first, so every field behind them sits at the
// same offset in words and the 32-bit fields keep one order on both widths.
const _: () = assert!(core::mem::offset_of!(SchedContext, blocked_on) == 5 * core::mem::size_of::<usize>());
const _: () = assert!(core::mem::offset_of!(SchedContext, prio_or_weight) == 6 * core::mem::size_of::<usize>());
const _: () = assert!(core::mem::offset_of!(SchedContext, flags) == SC_SIZE - 1);

#[inline]
const fn word_us(us: u64) -> usize {
    if us > usize::MAX as u64 { usize::MAX } else { us as usize }
}

impl SchedContext {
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

    #[inline]
    pub fn set_class(&self, class: Class, prio: u32) {
        self.prio_or_weight.store(prio, Ordering::Relaxed);
        self.class.store(class as u8, Ordering::Relaxed);
    }

    #[inline]
    pub fn qos(&self) -> u32 {
        self.qos_id.load(Ordering::Relaxed)
    }

    /// `false`, and nothing stored, above [`QOS_MAX`].
    #[inline]
    pub fn set_qos(&self, qos: u32) -> bool {
        if qos > QOS_MAX {
            return false;
        }
        self.qos_id.store(qos, Ordering::Relaxed);
        true
    }

    #[inline]
    pub fn timer_slack_row(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & SC_FLAG_TIMER_SLACK != 0
    }

    #[inline]
    pub fn set_timer_slack_row(&self, on: bool) {
        if on {
            self.flags.fetch_or(SC_FLAG_TIMER_SLACK, Ordering::Relaxed);
        } else {
            self.flags.fetch_and(!SC_FLAG_TIMER_SLACK, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn set_times(&self, budget_us: u64, period_us: u64, deadline_us: u64) {
        self.budget_us.store(word_us(budget_us), Ordering::Relaxed);
        self.period_us.store(word_us(period_us), Ordering::Relaxed);
        self.deadline_us.store(word_us(deadline_us), Ordering::Relaxed);
    }

    /// No-op when the SC holds a reservation or already has a period.
    pub fn set_call_budget(&self, call_budget_us: u64) {
        if self.class() == Class::Dl || self.period_us() != 0 {
            return;
        }
        self.set_times(call_budget_us, 0, 0);
    }

    /// Microseconds. 0 if the SC has a period, a reservation, or none declared.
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

    #[inline]
    pub fn irq_attach(&self) -> bool {
        self.irq
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| n.checked_add(1))
            .is_ok()
    }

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

pub trait WalkCtx {
    /// Class the running task competes in. `None` if it is blocked or its class throttled it.
    fn prev_class(&self) -> Option<Class>;
    /// `canary=sched-class-invert`: the walk runs the precedence backwards.
    #[inline(always)]
    fn inverted(&self) -> bool {
        false
    }
}

/// Called under that CPU's run-queue lock.
pub trait ClassStep<C> {
    const CLASS: Class;
    /// A class compiled out (`SCHED_CLASS_*`) folds out of the walk.
    const ON: bool = true;
    fn pick_next(ctx: &mut C) -> Step;
}

/// `(A, (B, (C, ())))`, highest first. Generic so the walk is unrolled.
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

/// If every class passes, the running task stays.
#[inline(always)]
pub fn walk<C: WalkCtx, S: ClassSet<C>>(ctx: &mut C) -> Step {
    let s = if ctx.inverted() { S::walk_rev(ctx) } else { S::walk_fwd(ctx) };
    if s == Step::Pass { Step::Keep } else { s }
}
