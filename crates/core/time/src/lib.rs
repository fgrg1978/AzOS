// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Monotonic ticks since reset, never wall time. Nothing steers this counter,
//! and a reading does not compare across a reboot. Units are platform-defined
//! ([`TIMER_FREQ`] converts). Tests shim this crate so flight-recorder bytes
//! stay stable.

#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 5;

use azos_arch::ARCH;
use azos_arch_api::{Cpu, Interrupts};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub mod awake;
pub mod nohz;
pub mod source;
pub mod timer_arm;
pub mod watchdog;

/// PLL/FLL on the wall-clock offset. No hardware.
pub mod clockdisc;

pub use source::TimeSource;

/// Kernel [`TimeSource`]: the ISA counter and comparator. Zero-sized, so every call inlines.
#[derive(Clone, Copy)]
pub struct ArchTime;

/// The source this build uses. A `const`, not a hook: one per ISA, chosen at compile time.
pub const SOURCE: ArchTime = ArchTime;

impl TimeSource for ArchTime {
    #[inline(always)]
    fn hz(&self) -> u64 {
        ARCH.timer_freq()
    }
    #[inline(always)]
    fn now_ticks(&self) -> u64 {
        ARCH.now_ticks()
    }
    #[inline(always)]
    fn arm(&self, deadline_ticks: u64) {
        ARCH.set_timer_deadline(deadline_ticks);
    }
}

/// True once [`now`] runs at [`TIMER_FREQ`]. False only on x86_64 before TSC
/// calibration, while those stamps still run fast.
#[inline]
pub fn calibrated() -> bool {
    ARCH.clock_calibrated()
}

/// Monotonic tick counter since reset.
#[inline(always)]
pub fn now() -> u64 {
    SOURCE.now_ticks()
}

/// Instant `ns` nanoseconds from now, rounded up.
#[inline]
pub fn deadline_after_ns(ns: u64) -> u64 {
    source::deadline_after_ns(&SOURCE, ns)
}

/// Instant `ms` milliseconds from now, rounded up.
#[inline]
pub fn deadline_after_ms(ms: u64) -> u64 {
    source::deadline_after_ms(&SOURCE, ms)
}

/// Milliseconds since reset, truncated.
#[inline]
pub fn now_ms() -> u64 {
    source::now_ms(&SOURCE)
}

static AWAKE: awake::Awake = awake::Awake::new();

/// [`now`] without the time the machine was suspended: the clock of a rule that calls something dead after a silence. It stands while a
/// suspend freezes every row, and runs in a partial wake. Not for a deadline: the timer does not follow it.
#[inline]
pub fn awake_now() -> u64 {
    if azos_limits::SUSPEND_FREEZER { AWAKE.read(now) } else { now() }
}

/// [`awake_now`] for a caller that read the counter with interrupts masked, and still has them so.
#[inline]
pub fn awake_at(ticks: u64) -> u64 {
    if azos_limits::SUSPEND_FREEZER { AWAKE.at(ticks) } else { ticks }
}

/// Milliseconds of [`awake_now`], truncated.
#[inline]
pub fn awake_now_ms() -> u64 {
    source::ticks_to_ms(awake_now(), SOURCE.hz())
}

/// [`now`] value up to which the last suspend reaches: `u64::MAX` during one, 0 before the first. An order given before it is void.
#[inline]
pub fn slept_until() -> u64 {
    if azos_limits::SUSPEND_FREEZER { AWAKE.slept_until() } else { 0 }
}

/// Every row is frozen, on the one CPU online. The freezer only.
pub fn machine_sleeps() {
    // Masked: a stamp taken between the counter and the word would lie ahead of a clock that stands.
    let prev = ARCH.disable_all();
    AWAKE.sleep(now());
    ARCH.restore(prev);
}

/// Rows run again, some or all. The freezer and the suspend sequence only.
pub fn machine_wakes() {
    let prev = ARCH.disable_all();
    AWAKE.wake(now());
    ARCH.restore(prev);
}

/// [`now`] as vDSO nanoseconds (`azos_abi::sensor_sample`). 0 stays 0: unknown.
pub const fn vdso_ns(ticks: u64) -> u64 {
    if ticks == 0 { 0 } else { azos_abi::time::ticks_to_ns(ticks, TIMER_FREQ) }
}

/// Ticks per second of [`now`]. Per board, not per ISA (QEMU `virt` is
/// 10 MHz; the VF2 and K1 differ), so a raw tick count is not a duration.
/// Kconfig `TIMER_FREQ`. The board tables carry the same number. aarch64 and
/// x86_64 scale their counters to it, whatever `CNTFRQ_EL0` or the TSC runs at.
pub const TIMER_FREQ: u64 = azos_limits::TIMER_FREQ as u64;

/// [`now`], as the clock a kit driver bounds its waits by.
#[derive(Clone, Copy)]
pub struct Timebase;

impl azos_drvkit::Ticks for Timebase {
    #[inline(always)]
    fn now(&self) -> u64 {
        now()
    }
    #[inline(always)]
    fn freq_hz(&self) -> u64 {
        TIMER_FREQ
    }
}

/// Ticks per second of [`now`] (`ArchEntry::timebase_hz` on the vDSO page).
#[inline(always)]
pub fn freq() -> u64 {
    SOURCE.hz()
}

/// Rate of the raw hardware counter, for readers that do not scale it
/// (tracer stamps, a device clocked by that counter).
#[inline(always)]
pub fn counter_freq() -> u64 {
    ARCH.counter_freq()
}

// Lives here rather than in `azos_sched`: `set_next_tick` reads this rate for the deadline.

static SCHED_HZ: AtomicU32 = AtomicU32::new(100);

/// Scheduler tick in Hz. Only 10..=10_000 is stored. 0 would divide by zero
/// in `set_next_tick`, and 10^9 would spend the CPU in the timer ISR.
#[inline(always)]
pub fn sched_hz_set(hz: u64) {
    if (10..=10_000).contains(&hz) {
        SCHED_HZ.store(hz as u32, Ordering::Relaxed);
    }
}

/// Scheduler tick rate in Hz.
#[inline(always)]
pub fn sched_hz_get() -> u64 {
    SCHED_HZ.load(Ordering::Relaxed) as u64
}

/// Runtime canary `tick-rate-fixed`: the tick keeps the rate it booted with (ktest `tick_follows_the_rate_that_is_set`).
static CANARY_FIXED_TICK: AtomicBool = AtomicBool::new(false);

/// See [`CANARY_FIXED_TICK`].
pub fn canary_fixed_tick() {
    CANARY_FIXED_TICK.store(true, Ordering::Relaxed);
}

/// One scheduler tick in clock ticks. Read at every re-arm, so [`sched_hz_set`] takes effect at the next tick.
#[inline]
pub fn tick_period() -> u64 {
    let fixed = azos_limits::CANARY_RUNTIME && CANARY_FIXED_TICK.load(Ordering::Relaxed);
    TIMER_FREQ / if fixed { 100 } else { sched_hz_get() }
}

// The record stays at or above the comparator it describes. If it sat lower,
// [`arm_if_earlier`] would skip a write it needed. Comparator first, then the
// record, interrupts masked across both. A timer interrupt in the gap stores
// its own value, and our store would replace only the record. A high record
// costs one extra write. Index is the calling hart (`tp` / `TPIDR_EL1`),
// never the `hart` argument: boot's id is not the scheduler's index.

/// One record per CPU id this build can run (Kconfig `NR_CPUS`).
const ARM_HARTS: usize = azos_limits::NR_CPUS;

/// Runtime canary `timer-record-16` (`kernel/src/canary_rt.rs`): a CPU id from 16
/// up has no record, so its comparator never moves for a sleeper or an RT
/// instant (ktest `timer_record_on_the_last_cpu`, in a row of more than 16).
static CANARY_RECORD_16: AtomicBool = AtomicBool::new(false);

/// See [`CANARY_RECORD_16`].
pub fn canary_record_16() {
    CANARY_RECORD_16.store(true, Ordering::Relaxed);
}

#[inline(always)]
fn record(cpu: usize) -> Option<&'static AtomicU64> {
    if azos_limits::CANARY_RUNTIME && cpu >= 16 && CANARY_RECORD_16.load(Ordering::Relaxed) {
        return None;
    }
    PROGRAMMED.get(cpu)
}

/// Last value each hart programmed ([`timer_arm::NOT_ARMED`] until the first arm).
static PROGRAMMED: [AtomicU64; ARM_HARTS] = [const { AtomicU64::new(timer_arm::NOT_ARMED) }; ARM_HARTS];

static RAMP_END: timer_arm::RampEnd = timer_arm::RampEnd::new();

/// The clock discipline publishes under its IRQ-saving lock, in counter ticks.
/// Zero clears the bound; otherwise this CPU's comparator is advanced if needed.
pub fn set_clock_ramp_end(end: u64) {
    // percpu-hint: the discipline's lock masks interrupts
    RAMP_END.publish(end, ARCH.hart_id(), |end| { arm_if_earlier(end); });
}

/// CPU `from` stops: `to` ends the pending ramp. `true` when the caller must ring `to`.
pub fn clock_ramp_leaves(from: usize, to: usize) -> bool {
    RAMP_END.leaves(from, to)
}

/// The pending ramp's end in counter ticks, or zero.
pub fn clock_ramp_end() -> u64 {
    RAMP_END.get()
}

/// The only comparator write: `stimecmp` or SBI `set_timer` (riscv64),
/// `CNTV_CVAL_EL0` (aarch64), TSC deadline (x86_64). `_hart` is unused.
/// Only [`program`] and [`arm_if_earlier`] may call it. Another caller lets a sleeper skip an arm.
#[inline(always)]
fn set_timer(_hart: u32, time: u64) {
    SOURCE.arm(time);
}

/// Program `event.at` and record it, with the tick's own instant beside it. Skip the write when the record already
/// matches (block-then-idle computes the same instant twice). `stopped`
/// marks a stopped tick ([`tick_stopped`]); `false` ends one. `fired`: the
/// timer interrupt asks ([`timer_arm::must_write`]). Returns the
/// actual deadline, including the clock ramp's bound.
#[inline]
fn program(event: timer_arm::Event, stopped: bool, fired: bool) -> u64 {
    // Mask before the hart id is read. A tick between the two would file
    // this hart's write under another hart's slot.
    let prev = ARCH.disable_all();
    let cpu = ARCH.hart_id();
    let next = RAMP_END.bound(cpu, event.at, now, tick_period);
    if let Some(flag) = STOPPED.get(cpu) {
        flag.store(stopped, Ordering::Relaxed);
    }
    if let Some(due) = TICK_DUE.get(cpu) {
        due.store(event.tick, Ordering::Relaxed);
    }
    match record(cpu) {
        Some(slot) => {
            if timer_arm::must_write(slot.load(Ordering::Relaxed), next, fired) {
                set_timer(cpu as u32, next);
                slot.store(next, Ordering::Relaxed);
            }
        }
        None => set_timer(cpu as u32, next),
    }
    ARCH.restore(prev);
    next
}

/// Program `deadline` when it is strictly earlier than the record. Returns
/// whether it wrote. The common path is a load and a compare.
///
/// Callers run with interrupts masked (block commit, dispatch, tick handlers),
/// so the hart id cannot move. Mask around the call if yours are not. An
/// interrupt after an unmasked read programs at most this deadline. The write
/// checks again under one mask.
#[inline]
pub fn arm_if_earlier(deadline: u64) -> bool {
    // percpu-hint: every caller is masked (dispatch, tick handlers, wake commit), so the hart cannot move. This read is the record, not a stale-id hint.
    let cpu = ARCH.hart_id();
    let Some(slot) = record(cpu) else { return false };
    if !timer_arm::earlier_than_programmed(slot.load(Ordering::Relaxed), deadline) {
        return false;
    }
    let prev = ARCH.disable_all();
    let wrote = timer_arm::earlier_than_programmed(slot.load(Ordering::Relaxed), deadline);
    if wrote {
        set_timer(cpu as u32, deadline);
        slot.store(deadline, Ordering::Relaxed);
    }
    ARCH.restore(prev);
    wrote
}

/// The one busy-tick instant: the earlier of `nearest` and one period after `from`, saturating.
#[inline]
fn busy_event(from: u64, nearest: Option<u64>) -> timer_arm::Event {
    timer_arm::next_tick_event(from, nearest, timer_arm::Cap::Busy, tick_period(), 0, 0)
}

/// From the timer interrupt: the next periodic tick, one period after `from`, the instant the interrupt read. If the
/// tick may stop, arm [`stop_bound`] from now instead.
#[inline]
pub fn set_next_tick_from(from: u64) {
    if stop_wanted() {
        program(timer_arm::Event::alone(now().saturating_add(stop_bound())), true, true);
    } else {
        program(busy_event(from, None), false, true);
    }
}

/// What this hart last programmed ([`timer_arm::NOT_ARMED`] if it never has).
pub fn programmed() -> u64 {
    // percpu-hint: callers read this before a decision they take masked (dispatch, tick, idle)
    record(ARCH.hart_id())
        .map_or(timer_arm::NOT_ARMED, |s| s.load(Ordering::Relaxed))
}

/// Per hart: the periodic tick's own next instant, with no sleeper folded in ([`timer_arm::NOT_ARMED`] while none runs).
static TICK_DUE: [AtomicU64; ARM_HARTS] = [const { AtomicU64::new(timer_arm::NOT_ARMED) }; ARM_HARTS];

/// This hart's next periodic tick ([`TICK_DUE`]). Read it masked: the record is this hart's.
pub fn tick_due() -> u64 {
    // percpu-hint: the one reader (ktest `tick_follows_the_rate_that_is_set`) masks around it
    TICK_DUE.get(ARCH.hart_id()).map_or(timer_arm::NOT_ARMED, |s| s.load(Ordering::Relaxed))
}

/// [`timer_arm::overdue`] of CPU `cpu`, from any CPU.
pub fn timer_overdue(cpu: usize, now: u64) -> u64 {
    timer_arm::overdue(PROGRAMMED.get(cpu).map_or(timer_arm::NOT_ARMED, |s| s.load(Ordering::Relaxed)), now)
}

azos_common::ro_hook! {
    /// `fn() -> bool`. May this hart's periodic tick stop? Called from the
    /// tick handler, interrupts off, on that hart. Registered once
    /// ([`set_tick_stop_hook`]). Unset means never.
    static TICK_STOP_HOOK: fn() -> bool;
}

/// Per hart: the comparator holds a stopped tick. Written only by that hart.
static STOPPED: [AtomicBool; ARM_HARTS] = [const { AtomicBool::new(false) }; ARM_HARTS];

/// Register the tick-stop hook once isolcpus is known (Kconfig `NOHZ_FULL`).
pub fn set_tick_stop_hook(f: fn() -> bool) {
    TICK_STOP_HOOK.set(f);
}

/// Whether this hart's comparator holds a stopped tick.
#[inline(always)]
pub fn tick_stopped() -> bool {
    // percpu-hint: callers are masked (`tick_restart` masks; dispatch and the tick handlers run with interrupts off)
    STOPPED.get(ARCH.hart_id()).is_some_and(|f| f.load(Ordering::Relaxed))
}

/// Whether the hook allows this hart's tick to stop. The hook advances the
/// scheduler's per-CPU count of lone ticks, so call it once per re-arm.
#[inline]
fn stop_wanted() -> bool {
    if !azos_limits::NOHZ_FULL {
        return false;
    }
    match TICK_STOP_HOOK.get() {
        Some(f) => f(),
        None => false,
    }
}

/// How far out a stopped tick sleeps, in counter ticks. The residual, cut
/// to hart 0's watchdog keepalive and to [`IDLE_POLL_US`] while idle-poll
/// or a stranded console asks.
#[inline]
fn stop_bound() -> u64 {
    // percpu-hint: only `program`'s callers reach this, and they are masked (tick handlers, dispatch)
    let keepalive = if ARCH.hart_id() == 0 { idle_keepalive_ticks() } else { None };
    let poll = if idle_poll_wanted() {
        Some(TIMER_FREQ.saturating_mul(IDLE_POLL_US) / 1_000_000)
    } else {
        None
    };
    nohz::stop_bound(
        TIMER_FREQ.saturating_mul(azos_limits::NOHZ_FULL_RESIDUAL_MS as u64) / 1_000,
        keepalive,
        poll,
    )
}

/// End a stopped tick: a task became ready, or the doorbell rang. Arm the
/// earlier of the held instant and one period out. No-op while the tick is
/// already running. Safe from the queue's caller: no scheduler state is read.
#[inline]
pub fn tick_restart() {
    // Masked. The flag, the record, and the write belong to this hart, and a
    // wake can move this task between those steps.
    let prev = ARCH.disable_all();
    if tick_stopped() {
        let held = programmed();
        program(busy_event(now(), (held != timer_arm::NOT_ARMED).then_some(held)), false, false);
    }
    ARCH.restore(prev);
}

/// Arm the next periodic tick at [`sched_hz_get`] (default 100 Hz).
pub fn set_next_tick() {
    program(busy_event(now(), None), false, false);
}

/// From the timer interrupt: the earlier of `nearest_deadline` (`azos_sched::nearest_timer_deadline()`,
/// a `WaitReason::Timer`; `None` is the periodic tick) and one period.
/// Where the tick may stop, that clamp is [`stop_bound`].
pub fn set_next_tick_smart(nearest_deadline: Option<u64>) {
    if stop_wanted() {
        program(timer_arm::next_tick_event(
            now(), nearest_deadline, timer_arm::Cap::IdleKeepalive,
            tick_period(), stop_bound(), 0,
        ), true, true);
    } else {
        program(busy_event(now(), nearest_deadline), false, true);
    }
}

/// Hart 0's idle keepalive in ticks. `None` when no watchdog is armed.
/// Only hart 0 feeds it, from its timer interrupt, and only while one is
/// armed. The period is the timeout over [`timer_arm::KEEPALIVES_PER_TIMEOUT`].
#[inline]
fn idle_keepalive_ticks() -> Option<u64> {
    timer_arm::keepalive_us(watchdog_armed_ms())
        .map(|us| TIMER_FREQ.saturating_mul(us) / 1_000_000)
}

/// [`watchdog::Armed::word`] of the watchdog in force. The driver publishes it
/// ([`set_watchdog`]); idle hart 0 sizes its keepalive from its timeout.
static WATCHDOG: AtomicU64 = AtomicU64::new(0);

/// A console residual is stranded (a budget-limited release with no later
/// writer). An idle hart must not sleep out to its ceiling.
static CONSOLE_STRANDED: AtomicBool = AtomicBool::new(false);

/// The watchdog in force; [`watchdog::Armed::None`] when disarmed.
#[inline]
pub fn set_watchdog(armed: watchdog::Armed) {
    WATCHDOG.store(armed.word(), Ordering::Release);
}

/// The watchdog in force, as the boot line and the power view tell it.
#[inline]
pub fn watchdog() -> watchdog::Armed {
    watchdog::Armed::from_word(WATCHDOG.load(Ordering::Acquire))
}

/// Armed watchdog timeout in ms. 0 means none is armed.
#[inline]
pub fn watchdog_armed_ms() -> u32 {
    watchdog().ms()
}

/// Publish whether the console still holds a stranded residual.
#[inline]
pub fn set_console_stranded(stranded: bool) {
    CONSOLE_STRANDED.store(stranded, Ordering::Relaxed);
}

/// Whether the console still holds a stranded residual.
#[inline]
pub fn console_stranded() -> bool {
    CONSOLE_STRANDED.load(Ordering::Relaxed)
}

/// Longest an idle hart sleeps, in microseconds, while the idle-poll hook is true.
pub const IDLE_POLL_US: u64 = 100_000;

azos_common::ro_hook! {
    /// `fn() -> bool`. Is a deadline pending that only a timer interrupt will
    /// see? Registered once at boot ([`set_idle_poll_hook`]). Unset means never.
    static IDLE_POLL_HOOK: fn() -> bool;
}

/// Register the idle-poll hook. See [`IDLE_POLL_US`].
pub fn set_idle_poll_hook(f: fn() -> bool) {
    IDLE_POLL_HOOK.set(f);
}

#[inline]
fn idle_poll_wanted() -> bool {
    if CONSOLE_STRANDED.load(Ordering::Relaxed) {
        return true;
    }
    match IDLE_POLL_HOOK.get() {
        Some(f) => f(),
        None => false,
    }
}

/// Hart 0's idle keepalive in microseconds, for the boot log.
/// `None` when no watchdog is armed.
pub fn idle_keepalive_us() -> Option<u64> {
    timer_arm::keepalive_us(watchdog_armed_ms())
}

/// Backstop for an idle hart other than 0 with nothing pending. Wakes arrive
/// by IPI (`cpu_enqueue_locked` → `Interrupts::send_ipi`). This only bounds a
/// missed doorbell, far outside the latency budget.
const IDLE_HART_CEILING_US: u64 = 60_000_000;

/// Arm the timer from the caller's own idle test. Returns the deadline
/// programmed, in [`now`]'s units.
///
/// `nearest_deadline` is `azos_sched::nearest_timer_deadline()`. `hart_idle`
/// is true when `do_schedule`'s pick, or the task it switched from, has
/// `IDLE_PRIORITY`. That already means nothing higher was ready. Busy: one
/// period, folded with the nearest sleeper. Idle with a watchdog keepalive,
/// or with idle-poll or a stranded console: that bound, folded the same way.
/// Otherwise the nearest sleeper, or [`IDLE_HART_CEILING_US`] if none (a wake
/// arrives by IPI or a device interrupt). The clock ramp can advance any of
/// these deadlines. Saturating: an overflow here would panic the timer ISR
/// into a reset.
pub fn set_next_tick_tickless(hart: u32, nearest_deadline: Option<u64>, hart_idle: bool) -> u64 {
    let keepalive = if hart_idle && hart == 0 { idle_keepalive_ticks() } else { None };
    let bound = nohz::idle_bound(
        keepalive,
        hart_idle && idle_poll_wanted(),
        TIMER_FREQ.saturating_mul(IDLE_POLL_US) / 1_000_000,
    );
    let cap = if !hart_idle {
        timer_arm::Cap::Busy
    } else if bound.is_some() {
        timer_arm::Cap::IdleKeepalive
    } else {
        timer_arm::Cap::IdleCeiling
    };
    let next = timer_arm::next_tick_event(
        now(), nearest_deadline, cap,
        tick_period(),
        bound.unwrap_or(u64::MAX),
        TIMER_FREQ.saturating_mul(IDLE_HART_CEILING_US) / 1_000_000,
    );
    program(next, false, false)
}
