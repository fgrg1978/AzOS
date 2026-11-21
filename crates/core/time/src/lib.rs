// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Monotonic ticks since reset, never wall-clock: nothing steers it, and a
//! reading does not compare across a reboot. Units are platform-defined
//! ([`TIMER_FREQ`] converts). Tests shim this crate so flight-recorder bytes
//! stay stable. [`set_watchdog_armed_ms`] (`azos_wdt`) and
//! [`set_console_stranded`] (`azos_console::uart`) are the only writers of
//! the two words published from above.

#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 1;

use azos_arch::ARCH;
use azos_arch_api::{Cpu, Interrupts};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub mod nohz;
pub mod source;
pub mod timer_arm;

/// PLL/FLL on the wall-clock offset. No hardware.
pub mod clockdisc;

pub use source::TimeSource;

/// The kernel's [`TimeSource`]: ISA counter and comparator, zero-sized so every call inlines.
#[derive(Clone, Copy)]
pub struct ArchTime;

/// The installed source. A `const`, not a hook: one per ISA, chosen at compile time.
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

/// Does [`now`] already run at [`TIMER_FREQ`]? False only on x86_64 before
/// the TSC is calibrated, when its stamps run fast.
#[inline]
pub fn calibrated() -> bool {
    ARCH.clock_calibrated()
}

/// Read the monotonic tick counter.
#[inline(always)]
pub fn now() -> u64 {
    SOURCE.now_ticks()
}

/// The instant `ns` nanoseconds from now, rounded up.
#[inline]
pub fn deadline_after_ns(ns: u64) -> u64 {
    source::deadline_after_ns(&SOURCE, ns)
}

/// The instant `ms` milliseconds from now, rounded up.
#[inline]
pub fn deadline_after_ms(ms: u64) -> u64 {
    source::deadline_after_ms(&SOURCE, ms)
}

/// Milliseconds since reset.
#[inline]
pub fn now_ms() -> u64 {
    source::now_ms(&SOURCE)
}

/// [`now`] ticks as vDSO nanoseconds (`azos_abi::sensor_sample`). 0 stays 0, "unknown".
pub const fn vdso_ns(ticks: u64) -> u64 {
    if ticks == 0 { 0 } else { azos_abi::time::ticks_to_ns(ticks, TIMER_FREQ) }
}

/// Ticks per second of [`now`]. Per-board, not per-ISA (10 MHz is QEMU's
/// `virt`; the VF2 and K1 differ), so a raw tick count is not a duration.
/// Kconfig `TIMER_FREQ` (board tables carry the same number). aarch64 and
/// x86_64 scale their counters to it, whatever `CNTFRQ_EL0` or the TSC runs at.
pub const TIMER_FREQ: u64 = azos_limits::TIMER_FREQ as u64;

/// [`now`] as the clock a kit driver bounds its waits by.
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
/// (tracer stamps, a device clocked by it).
#[inline(always)]
pub fn counter_freq() -> u64 {
    ARCH.counter_freq()
}

// Under `azos_sched` because `set_next_tick` reads this rate for the deadline.

static SCHED_HZ: AtomicU32 = AtomicU32::new(100);

/// Set the scheduler tick rate in Hz (10..=10_000). Out-of-range is ignored —
/// a tick rate of 0 would divide by zero in `set_next_tick`, and one of
/// 10^9 would spend the whole CPU in the timer ISR.
#[inline(always)]
pub fn sched_hz_set(hz: u64) {
    if (10..=10_000).contains(&hz) {
        SCHED_HZ.store(hz as u32, Ordering::Relaxed);
    }
}

/// Get the scheduler tick rate in Hz.
#[inline(always)]
pub fn sched_hz_get() -> u64 {
    SCHED_HZ.load(Ordering::Relaxed) as u64
}

// The record is never below the comparator it describes, or [`arm_if_earlier`]
// skips a write it needed. Write the comparator first, then the record,
// interrupts masked across both: a timer interrupt in between records its own
// value and ours would overwrite only the record. A high record costs one
// extra write. Indexed by the calling hart (`tp` / `TPIDR_EL1`), never the
// `hart` argument — boot's id need not be the scheduler's index.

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

/// Last value each hart programmed ([`timer_arm::NOT_ARMED`] until its first arm).
static PROGRAMMED: [AtomicU64; ARM_HARTS] = [const { AtomicU64::new(timer_arm::NOT_ARMED) }; ARM_HARTS];

/// The one comparator write: `stimecmp` or SBI `set_timer` (riscv64),
/// `CNTV_CVAL_EL0` (aarch64), TSC deadline (x86_64). `_hart` is unused.
/// Only [`program`] and [`arm_if_earlier`] may call it, or a sleeper skips an arm.
#[inline(always)]
fn set_timer(_hart: u32, time: u64) {
    SOURCE.arm(time);
}

/// Program `next` and record it. An equal record is not written again
/// (block-then-idle computes the same instant twice). `stopped` marks a
/// stopped tick ([`tick_stopped`]); `false` ends any stop.
#[inline]
fn program(next: u64, stopped: bool) {
    // Masked before the hart id is read: a tick between the two would record
    // this hart's write under another hart's slot.
    let prev = ARCH.disable_all();
    let cpu = ARCH.hart_id();
    if let Some(flag) = STOPPED.get(cpu) {
        flag.store(stopped, Ordering::Relaxed);
    }
    match record(cpu) {
        Some(slot) => {
            if slot.load(Ordering::Relaxed) != next {
                set_timer(cpu as u32, next);
                slot.store(next, Ordering::Relaxed);
            }
        }
        None => set_timer(cpu as u32, next),
    }
    ARCH.restore(prev);
}

/// Program `deadline` when it is strictly earlier than the record. Returns
/// whether it wrote. The common path is a load and a compare.
///
/// Callers run with interrupts masked (block commit, dispatch, tick handlers),
/// so the hart id stays put; mask around the call if they are not. An interrupt
/// after the unmasked read programs at most this deadline, and the write
/// re-checks under one mask.
#[inline]
pub fn arm_if_earlier(deadline: u64) -> bool {
    // percpu-hint: contract: every caller runs with interrupts masked (the dispatch, the tick handlers, the wake commit), so the hart cannot change; the record read is not a hint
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

/// Program an absolute instant and record it. If the tick may stop, arm
/// [`stop_bound`] from now instead of `next`.
#[inline]
pub fn program_at(_hart: u32, next: u64) {
    if stop_wanted() {
        program(now().saturating_add(stop_bound()), true);
    } else {
        program(next, false);
    }
}

/// What the calling hart last programmed ([`timer_arm::NOT_ARMED`] if never).
pub fn programmed() -> u64 {
    // percpu-hint: read for a decision its callers take masked (dispatch, tick, idle)
    record(ARCH.hart_id())
        .map_or(timer_arm::NOT_ARMED, |s| s.load(Ordering::Relaxed))
}

azos_common::ro_hook! {
    /// `fn() -> bool`: may the calling hart's periodic tick stop? Called from
    /// the tick handler, interrupts off, on that hart. Registered once
    /// ([`set_tick_stop_hook`]); unset means never.
    static TICK_STOP_HOOK: fn() -> bool;
}

/// Per hart: the comparator holds a stopped tick. Written only by that hart.
static STOPPED: [AtomicBool; ARM_HARTS] = [const { AtomicBool::new(false) }; ARM_HARTS];

/// Register the tick-stop hook once isolcpus is known (Kconfig NOHZ_FULL).
pub fn set_tick_stop_hook(f: fn() -> bool) {
    TICK_STOP_HOOK.set(f);
}

/// Whether the calling hart's comparator holds a stopped tick.
#[inline(always)]
pub fn tick_stopped() -> bool {
    // percpu-hint: its callers are masked (tick_restart masks, the dispatch and the tick handlers run with interrupts off)
    STOPPED.get(ARCH.hart_id()).is_some_and(|f| f.load(Ordering::Relaxed))
}

/// Whether the hook says this hart's tick may stop. The hook advances the
/// scheduler's per-CPU count of lone ticks, so call this once per re-arm.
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

/// How far out a stopped tick sleeps, in counter ticks: the residual, cut to
/// hart 0's watchdog keepalive and to [`IDLE_POLL_US`] while idle-poll or a
/// stranded console asks.
#[inline]
fn stop_bound() -> u64 {
    // percpu-hint: only called by the callers of program(), which are masked (tick handlers, dispatch)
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

/// End a stopped tick: a task became ready, or the doorbell rang. Arms the
/// earlier of the held instant and one period out. No-op while the tick is
/// running, and safe under the queue's caller: no scheduler state is read.
#[inline]
pub fn tick_restart() {
    // Masked: the flag, the record and the write are this hart's, and a wake
    // can move this task between them.
    let prev = ARCH.disable_all();
    if tick_stopped() {
        let period_end = now().saturating_add(TIMER_FREQ / sched_hz_get());
        let held = programmed();
        program(if held != timer_arm::NOT_ARMED && held < period_end { held } else { period_end }, false);
    }
    ARCH.restore(prev);
}

/// Schedule the next periodic tick at the configured rate (default 100 Hz).
pub fn set_next_tick(_hart: u32) {
    program(now() + TIMER_FREQ / sched_hz_get(), false);
}

/// Earlier of `nearest_deadline` (`azos_sched::nearest_timer_deadline()`,
/// a `WaitReason::Timer`; `None` is the periodic tick) and one period.
/// Where the tick may stop, that clamp is [`stop_bound`].
pub fn set_next_tick_smart(_hart: u32, nearest_deadline: Option<u64>) {
    if stop_wanted() {
        program(timer_arm::next_event(
            now(), nearest_deadline, timer_arm::Cap::IdleKeepalive,
            TIMER_FREQ / sched_hz_get(), stop_bound(), 0,
        ), true);
    } else {
        program(timer_arm::next_event(
            now(), nearest_deadline, timer_arm::Cap::Busy,
            TIMER_FREQ / sched_hz_get(), 0, 0,
        ), false);
    }
}

/// Hart 0's idle keepalive in ticks, `None` when no watchdog is armed.
/// Only hart 0 feeds it, from its timer interrupt, and only while one is
/// armed: the period is the timeout over [`timer_arm::KEEPALIVES_PER_TIMEOUT`].
#[inline]
fn idle_keepalive_ticks() -> Option<u64> {
    timer_arm::keepalive_us(watchdog_armed_ms())
        .map(|us| TIMER_FREQ.saturating_mul(us) / 1_000_000)
}

/// Armed watchdog timeout in ms, 0 if none. The driver publishes it
/// ([`set_watchdog_armed_ms`]); idle hart 0 sizes its keepalive from it.
static WATCHDOG_ARMED_MS: AtomicU32 = AtomicU32::new(0);

/// A console residual is stranded (a budget-limited release with no later
/// writer): an idle hart must not sleep to its ceiling.
static CONSOLE_STRANDED: AtomicBool = AtomicBool::new(false);

/// Publish the armed watchdog's timeout, 0 when it is disarmed.
#[inline]
pub fn set_watchdog_armed_ms(ms: u32) {
    WATCHDOG_ARMED_MS.store(ms, Ordering::Release);
}

/// The armed watchdog's timeout in ms, 0 with none armed.
#[inline]
pub fn watchdog_armed_ms() -> u32 {
    WATCHDOG_ARMED_MS.load(Ordering::Acquire)
}

/// Publish whether the console holds a stranded residual.
#[inline]
pub fn set_console_stranded(stranded: bool) {
    CONSOLE_STRANDED.store(stranded, Ordering::Relaxed);
}

/// Whether the console holds a stranded residual.
#[inline]
pub fn console_stranded() -> bool {
    CONSOLE_STRANDED.load(Ordering::Relaxed)
}

/// While the idle-poll hook answers `true`, an idle hart sleeps at most this long.
pub const IDLE_POLL_US: u64 = 100_000;

azos_common::ro_hook! {
    /// `fn() -> bool`: is a deadline pending that only a timer interrupt will
    /// observe? Registered once at boot ([`set_idle_poll_hook`]); unset means never.
    static IDLE_POLL_HOOK: fn() -> bool;
}

/// Register the idle-poll hook (see [`IDLE_POLL_US`]).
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

/// Hart 0's idle keepalive in microseconds for the boot log, `None` if no
/// watchdog is armed.
pub fn idle_keepalive_us() -> Option<u64> {
    timer_arm::keepalive_us(watchdog_armed_ms())
}

/// Self-heal for an idle non-0 hart with nothing pending. Wakes come by IPI
/// (`cpu_enqueue_locked` → `Interrupts::send_ipi`); this only bounds a missed
/// doorbell, far outside the latency budget.
const IDLE_HART_CEILING_US: u64 = 60_000_000;

/// Schedule the timer from the caller's own idle test. Returns the deadline
/// programmed, in [`now`]'s units.
///
/// `nearest_deadline` is `azos_sched::nearest_timer_deadline()`. `hart_idle`
/// is true when `do_schedule`'s pick, or the task it switched from, has
/// `IDLE_PRIORITY`, which already proves nothing higher was ready. Not idle:
/// one period, folded with the nearest sleeper. Idle with a watchdog
/// keepalive, or with idle-poll or a stranded console: that bound, folded
/// the same way. Otherwise the nearest sleeper, or [`IDLE_HART_CEILING_US`]
/// if none (a wake arrives by IPI or a device interrupt). Saturating: an
/// overflow here panics the timer ISR into a reset.
pub fn set_next_tick_tickless(hart: u32, nearest_deadline: Option<u64>, hart_idle: bool) -> u64 {
    let keepalive = if hart_idle && hart == 0 { idle_keepalive_ticks() } else { None };
    let poll = hart_idle && keepalive.is_none() && idle_poll_wanted();
    let cap = if !hart_idle {
        timer_arm::Cap::Busy
    } else if keepalive.is_some() || poll {
        timer_arm::Cap::IdleKeepalive
    } else {
        timer_arm::Cap::IdleCeiling
    };
    let keepalive = match keepalive {
        Some(k) => k,
        None => TIMER_FREQ.saturating_mul(IDLE_POLL_US) / 1_000_000,
    };
    let next = timer_arm::next_event(
        now(), nearest_deadline, cap,
        TIMER_FREQ / sched_hz_get(),
        keepalive,
        TIMER_FREQ.saturating_mul(IDLE_HART_CEILING_US) / 1_000_000,
    );
    program(next, false);
    next
}
