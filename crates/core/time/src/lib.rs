// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The monotonic clock, under a name that is not a RISC-V device.
//!
//! # Why this module exists
//!
//! 129 call sites across the tree read the clock as `clint::get_time()`. The
//! CLINT is a RISC-V interrupt controller, and on aarch64 there is no such
//! device — so every one of those sites was a blocker for building this kernel
//! on a second ISA, for no reason but the name.
//!
//! The name was never accurate even here: the read is `rdtime`, an unprivileged
//! CSR read, not an access to the CLINT's MMIO at all.
//!
//! # Why it is here and not in `arch`
//!
//! The primitive lives in `arch-api`'s `Cpu` trait,
//! and [`now`] delegates straight to it — the implementation IS arch's, on both
//! ISAs.
//!
//! What stays here is the **test seam**. Test crates
//! (`behavior-tests`, `fs-tests`, `syscall-tests`, `topology-tests`) shim
//! `azos_drv_sys` and `azos_time` and pin this clock so the flight recorder's records
//! decode reproducibly — a wall-clock stamp would make the bytes a test
//! asserts on different every run. Pointing the call sites at
//! `azos_arch::ARCH.now_ticks()` directly would have needed three NEW arch
//! shim crates and scattered that one override across four more places.
//!
//! So: the primitive is arch's, the seam stays where the tests already reach
//! it, and the call sites stop naming a device that only one ISA has.
//!
//! # What this is not
//!
//! Monotonic ticks since reset, never wall-clock. Nothing steers it — no NTP,
//! no RTC — and comparing readings across a reboot is meaningless. Units are
//! platform-defined (`TIMER_FREQ` converts; a raw tick count is a per-board
//! number, not a duration).
//!
//! # Two mailboxes from above
//!
//! The idle-tick policy here ([`set_next_tick_tickless`], the idle keepalive)
//! and the console's idle drain read two words that drivers above this crate
//! publish; each has exactly one writer:
//!
//! - [`set_watchdog_armed_ms`]: `azos_drv_sys::wdt`, when it arms and disarms
//!   the hardware watchdog (an idle hart 0 sizes its keepalive from it);
//! - [`set_console_stranded`]: `azos_drv_sys::uart`, when a console residual is
//!   stranded or drained (an idle hart must not sleep to its ceiling then).
//!
//! Nothing else may call either setter.
//!
//! `azos_drv_sys::timebase` is a transitional re-export of this crate for the
//! call sites not yet moved here.

#![no_std]
#![forbid(unsafe_code)]

use azos_arch::ARCH;
use azos_arch_api::{Cpu, Interrupts};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub mod nohz;
pub mod source;
pub mod timer_arm;

/// The clock discipline (PLL/FLL on the wall clock's offset), with no hardware
/// in it (host-tested in `tests/host/drivers-tests`).
pub mod clockdisc;

pub use source::TimeSource;

/// The kernel's clock: the ISA's counter and comparator behind
/// [`TimeSource`], a zero-sized type so every call inlines to the read.
#[derive(Clone, Copy)]
pub struct ArchTime;

/// The installed source. A `const`, not a hook: there is one per ISA and it is
/// chosen at compile time.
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

/// An acquisition stamp in [`now`] ticks as the vDSO clock's nanoseconds, the
/// unit a sensor sample carries (`azos_abi::sensor_sample`); 0 stays 0,
/// "unknown".
pub const fn vdso_ns(ticks: u64) -> u64 {
    if ticks == 0 { 0 } else { azos_abi::time::ticks_to_ns(ticks, TIMER_FREQ) }
}

/// Ticks per second of the counter [`now`] reads.
///
/// A **per-board** number, not a per-ISA one: 10 MHz is QEMU's `virt`, and the
/// VF2 and K1 differ. A raw tick count is therefore never a duration — divide
/// by this, always.
///
/// Kconfig `TIMER_FREQ`, the one place the tree reads it (the board
/// descriptions in `azos_drv_base::platform::hw` carry the same value).
///
/// [`now`] counts at this rate on every ISA: aarch64 and x86_64 scale their
/// counters to it, whatever `CNTFRQ_EL0` or the TSC runs at.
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

/// Ticks per second of [`now`]. The rate the vDSO page publishes
/// (`ArchEntry::timebase_hz`).
#[inline(always)]
pub fn freq() -> u64 {
    SOURCE.hz()
}

/// The rate of the raw hardware counter, for what reads it unscaled: the
/// tracer's stamps, a device clocked by it (`Cpu::counter_freq`).
#[inline(always)]
pub fn counter_freq() -> u64 {
    ARCH.counter_freq()
}

// ── Scheduler tick rate ────────────────────────────────────────────────────
//
// This has **no ISA content whatsoever**: a `u32` between 10 and 10_000 that
// says how often the kernel wants to be interrupted.
//
// It stays here rather than in `azos_sched`, which is where it conceptually
// belongs, because `set_next_tick` reads it to compute the next deadline and
// this crate sits below `sched`. Moving it would invert that for a single
// integer.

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

// ── Scheduling the next tick ───────────────────────────────────────────────
//
// **Moved here from `clint`, not copied.** The arithmetic below — "now plus
// one tick period", "the earlier of that and the nearest sleeping deadline" —
// is scheduling policy with no ISA content at all. What IS per-ISA is the last
// line of each: programming the hardware, which on RISC-V means choosing
// between the `stimecmp` CSR and an SBI ecall (inside `set_timer_deadline`) and on
// aarch64 means writing `CNTV_CVAL_EL0`.
//
// Keeping the policy in a module named after a RISC-V interrupt controller is
// what made these two functions read as ISA-specific when only one line of
// each is.

// ── The comparator's one writer ──────────
//
// Every write of this hart's timer comparator goes through [`program`], which
// records the instant in [`PROGRAMMED`] (one word per hart, written only by
// that hart). The record is what lets a task that blocks on a timer deadline
// move the comparator only when its deadline is EARLIER than what is already
// programmed ([`arm_if_earlier`]) — before this, the comparator was moved only
// by the timer interrupt and on the idle boundary, so a deadline on a hart
// that stayed busy was seen at the next scheduler tick, up to one period late.
//
// The invariant is that a record is never BELOW the comparator it describes: a
// low record would make `arm_if_earlier` skip a write it needed. So the write
// comes first and the record second, with interrupts masked across both (a
// timer interrupt in between would program and record its own value, and ours
// would then overwrite only the record). A record above the comparator costs at
// most one redundant write. Every caller passes its `hart` for the hardware's
// sake (unused by both mechanisms); the record is indexed by the calling hart's
// own id (`tp` / `TPIDR_EL1`, the read `current_cpu_id()` makes), never by that
// argument — boot passes a hart id that need not be the scheduler's index.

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

/// The record of CPU `cpu`.
#[inline(always)]
fn record(cpu: usize) -> Option<&'static AtomicU64> {
    if azos_limits::CANARY_RUNTIME && cpu >= 16 && CANARY_RECORD_16.load(Ordering::Relaxed) {
        return None;
    }
    PROGRAMMED.get(cpu)
}

/// The comparator value each hart last programmed, in [`now`]'s units.
/// [`timer_arm::NOT_ARMED`] until the hart's first tick is armed.
static PROGRAMMED: [AtomicU64; ARM_HARTS] = [const { AtomicU64::new(timer_arm::NOT_ARMED) }; ARM_HARTS];

/// Write the calling hart's timer comparator with the contract's one deadline
/// write (`ARCH.set_timer_deadline`): the `stimecmp` CSR or SBI `set_timer` on
/// riscv64 (chosen at boot), `CNTV_CVAL_EL0` write + enable on aarch64, the TSC
/// deadline on x86_64. The comparator is per CPU, so `_hart` is unused.
///
/// Called only by [`program`] and [`arm_if_earlier`]: a write from anywhere
/// else leaves the hart's record of its comparator wrong, and a task blocking
/// on a timer deadline then skips a write it needed.
#[inline(always)]
fn set_timer(_hart: u32, time: u64) {
    SOURCE.arm(time);
}

/// Program the calling hart's comparator for `next` and record it. A value
/// equal to the record is not written again (the block-then-idle sequence
/// computes the same instant twice). `stopped` says whether `next` is a
/// busy hart's stopped tick ([`tick_stopped`]); every other caller passes
/// `false`, so any ordinary re-arm ends the stop.
#[inline]
fn program(next: u64, stopped: bool) {
    // Masked BEFORE the hart is read: the comparator written below is the
    // executing hart's, and the records are indexed by the id, so a tick
    // between the two (a task context) would record this hart's write under
    // another hart's slot.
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

/// A task on this hart is about to block until `deadline`: program the
/// comparator for it if it is earlier than what the hart has programmed.
/// Returns whether it wrote. On the common path (the deadline is not earlier)
/// this is a load and a compare: no CSR, SBI call or system-register write.
///
/// The common path reads the record without masking interrupts: every caller
/// is a committed timer sleeper (or the tick handler's nearest sleeper), so an
/// interrupt that programs the comparator after this read programs at most
/// this deadline (each writer takes the nearest sleeper into account). The
/// write path re-checks and writes under one interrupt mask, so an interrupt
/// cannot program an earlier instant between the check and the write that
/// this would then overwrite.
///
/// Every caller runs with interrupts already masked (the block commit and the
/// dispatch in the scheduler, the tick handlers), which is what keeps the hart
/// read first the hart of the comparator written last; a caller with them on
/// would have to mask around the call.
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

/// Program the calling hart's comparator for an absolute instant, recorded.
/// For the aarch64 tick handler, which arms the next tick before the end of
/// interrupt and the nearest sleeper (through [`arm_if_earlier`]) after its
/// wake sweep.
#[inline]
pub fn program_at(_hart: u32, next: u64) {
    if stop_wanted() {
        program(now().saturating_add(stop_bound()), true);
    } else {
        program(next, false);
    }
}

/// What the calling hart last programmed ([`timer_arm::NOT_ARMED`] if
/// never).
pub fn programmed() -> u64 {
    // percpu-hint: read for a decision its callers take masked (dispatch, tick, idle)
    record(ARCH.hart_id())
        .map_or(timer_arm::NOT_ARMED, |s| s.load(Ordering::Relaxed))
}

// ── A busy hart's stopped tick (Kconfig NOHZ_FULL) ─────────────────────────
//
// The scheduler tells this file, through a hook it registers once the
// topology's `isolcpus` is known, that the calling hart runs one real-time
// task alone and nothing needs its periodic tick. The three places that
// re-arm the tick of a busy hart ([`set_next_tick_smart`], the riscv64
// handler's; [`program_at`], aarch64's and x86_64's) then program the later
// instant [`stop_bound`] gives, and record that the tick is stopped. Every
// other programming of the comparator clears the record: a stop lasts until
// the next ordinary re-arm, which the scheduler's enqueue and switch paths
// ([`tick_restart`], `set_next_tick_tickless`) and the stopped tick's own
// interrupt all are.

azos_common::ro_hook! {
    /// `fn() -> bool`: may the calling hart's periodic tick stop now? Called
    /// from the tick handler, interrupts off, on the hart in question. Registered
    /// once ([`set_tick_stop_hook`]); unset = never.
    static TICK_STOP_HOOK: fn() -> bool;
}

/// Per hart: the comparator holds a stopped tick's instant, not a periodic
/// one. Written only by that hart ([`program`]).
static STOPPED: [AtomicBool; ARM_HARTS] = [const { AtomicBool::new(false) }; ARM_HARTS];

/// Register the tick-stop hook (once, when the scheduler learns which CPUs
/// are isolated; Kconfig NOHZ_FULL).
pub fn set_tick_stop_hook(f: fn() -> bool) {
    TICK_STOP_HOOK.set(f);
}

/// Does the calling hart's comparator hold a stopped tick? One relaxed load.
#[inline(always)]
pub fn tick_stopped() -> bool {
    // percpu-hint: its callers are masked (tick_restart masks, the dispatch and the tick handlers run with interrupts off)
    STOPPED.get(ARCH.hart_id()).is_some_and(|f| f.load(Ordering::Relaxed))
}

/// Does the hook say the calling hart's tick may stop? Note the hook advances
/// the scheduler's per-CPU count of ticks that saw the same lone task, so
/// this is called once per re-arm.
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

/// How far out a stopped tick sleeps, in counter ticks ([`nohz::stop_bound`]):
/// `NOHZ_FULL_RESIDUAL_MS`, cut to the watchdog keepalive on hart 0 while one
/// is armed and to [`IDLE_POLL_US`] while the idle-poll hook (or a stranded
/// console) asks, as an idle hart's sleep is.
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

/// A task became ready on the calling hart, or its doorbell rang: end a
/// stopped tick. The
/// comparator moves to the earlier of what it holds (the nearest timer
/// deadline or enforcement instant, kept by [`arm_if_earlier`]) and one tick
/// period out. Nothing when the tick is running; no scheduler state is read,
/// so it is safe under the queue's caller.
#[inline]
pub fn tick_restart() {
    // Masked: the flag, the record and the write are this hart's, and a task
    // context (a wake on the CPU it runs on) can be moved between them.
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

/// Tickless timer — schedule the timer at the earliest useful deadline.
///
/// `nearest_deadline` is the earliest pending `WaitReason::Timer(t)` deadline
/// from the scheduler (pass `azos_sched::nearest_timer_deadline()`).
/// If `None`, falls back to the standard periodic tick.
///
/// Programs the hardware timer at `min(nearest_deadline, next_periodic_tick)`
/// so sleeping tasks wake at exactly the right time while preemption still
/// fires.
///
/// On a CPU the scheduler says may stop its tick ([`set_tick_stop_hook`]) the
/// periodic clamp is replaced by [`stop_bound`]: the same call, the same
/// nearest-deadline fold, a later cap.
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

// ── true tickless ──────────────────
//
// `set_next_tick_smart` above is the M03 "tickless" scheduler's actual
// behaviour: `now() + TIMER_FREQ / sched_hz_get()` is computed and folded
// into the `min` UNCONDITIONALLY, so an idle hart is reprogrammed for "one
// ordinary tick period from now" forever — the periodic clamp this module's
// own doc calls out as never dropped. That is the gap in the claim
// that it does: an idle hart never actually sleeps past one tick.
//
// [`set_next_tick_tickless`] is the fix. It is a distinct function, not a
// rewrite of `set_next_tick_smart` in place, because `set_next_tick_smart`'s
// signature is called from `kernel/src/entry/riscv64/irq.rs` (riscv64's timer ISR,
// outside this wave's file ownership) and changing that call site is not
// this wave's to make. The real caller for the new behaviour is
// `crates/core/sched/src/scheduler.rs`'s `do_schedule()`, at the two places a
// hart's dispatch enters or leaves the idle task — see that function's own
// comments for why THAT is the correct hook and not the ISR: the idle
// task's own loop (`wfi(); task_yield();`) runs `do_schedule()` on every
// wakeup regardless of what triggered it (tick or IPI), so re-arming there
// with a freshly-computed `nearest_timer_deadline()` is strictly more
// current than anything the ISR could compute before that same tick's own
// wake/reap sweep has even run — and it is reached whether the hart went
// idle from a tick, a yield, or a block.

/// Hart 0's idle keepalive.
///
/// Hart 0 alone feeds the hardware watchdog, from its timer interrupt
/// (`azos_actuation::watchdog::feed_from_timer_tick`, gated
/// `hart_id() == 0`), so an idle hart 0 must still take a timer interrupt
/// often enough to feed it — **but only while a watchdog is armed**
/// ([`watchdog_armed_ms`]). The period is the armed timeout over
/// [`timer_arm::KEEPALIVES_PER_TIMEOUT`] (4): 125 ms for the 500 ms default
/// `watchdog_ms`, so three consecutive keepalives can be lost or late before
/// the watchdog fires. With none armed (QEMU, K1: no watchdog node) an idle
/// hart 0 is as tickless as the others.
///
/// What the old fixed 100 ms keepalive also carried, and where it went:
///
/// * the vDSO timing page: refreshed when an idle hart wakes (the idle loop),
///   and by every timer interrupt as before;
/// * the deadlines only the tick observes (the K-C25 reaper of
///   orphaned wake stamps, a stranded console residual): the kernel registers
///   [`set_idle_poll_hook`]; while it answers `true` an idle hart arms at most
///   [`IDLE_POLL_US`] out, the old keepalive's bound.
#[inline]
fn idle_keepalive_ticks() -> Option<u64> {
    timer_arm::keepalive_us(watchdog_armed_ms())
        .map(|us| TIMER_FREQ.saturating_mul(us) / 1_000_000)
}

/// The armed hardware watchdog's timeout in ms, 0 with none armed: the watchdog
/// driver publishes it ([`set_watchdog_armed_ms`]) and an idle hart 0 sizes its
/// keepalive from it.
static WATCHDOG_ARMED_MS: AtomicU32 = AtomicU32::new(0);

/// A console residual is stranded (a budget-limited release with no later
/// writer): an idle hart must not sleep to its ceiling. Published by the
/// console ([`set_console_stranded`]).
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

/// Whether the console holds a stranded residual (one relaxed load).
#[inline]
pub fn console_stranded() -> bool {
    CONSOLE_STRANDED.load(Ordering::Relaxed)
}

/// While the idle-poll hook answers `true`, an idle hart sleeps at most this
/// long (the bound the old fixed keepalive gave).
pub const IDLE_POLL_US: u64 = 100_000;

azos_common::ro_hook! {
    /// `fn() -> bool`: is some deadline pending that only a timer interrupt will
    /// observe? Registered once by the kernel at boot ([`set_idle_poll_hook`]);
    /// unset = never.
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

/// Hart 0's idle keepalive period in microseconds, `None` with no watchdog
/// armed (for the boot log).
pub fn idle_keepalive_us() -> Option<u64> {
    timer_arm::keepalive_us(watchdog_armed_ms())
}

/// Ceiling on how long a genuinely idle NON-hart-0 hart may go without its
/// own timer firing, when nothing is sleeping and nothing is ready to run on
/// it. The real wake path for such a hart is the cross-hart IPI/SGI
/// (`cpu_enqueue_locked` → `Interrupts::send_ipi`) — this ceiling is a
/// self-heal bound against a missed or lost doorbell, not the intended wake
/// mechanism, so it is set far outside any latency budget this kernel
/// measures (vsbench's worst-case `ipc-rt` lane is single-digit
/// ms): a hart can never go PERMANENTLY silent from this path, whatever else
/// is wrong, but it also never fires "for no reason" at any rate a
/// benchmark would notice.
const IDLE_HART_CEILING_US: u64 = 60_000_000;

/// true tickless — schedule the timer for a hart whose idle/busy state
/// is already known to the caller.
///
/// `nearest_deadline` is `azos_sched::nearest_timer_deadline()`, as for
/// [`set_next_tick_smart`]. `hart_idle` is the caller's own "no runnable
/// task" test — see `crates/core/sched/src/scheduler.rs::do_schedule()`'s two
/// call sites for the exact test used (the task the scheduler just picked,
/// or the task it just switched away from, has `IDLE_PRIORITY`) and why
/// nothing coarser (a ready-queue peek alone) is needed: `do_schedule()`
/// already proves "nothing higher-priority was ready" by construction
/// whenever its own pick IS the idle task.
///
/// - Not idle: identical to [`set_next_tick_smart`] — the periodic quantum
///   clamp `min`-ed with the nearest sleep deadline. Unchanged behaviour,
///   for RR/quantum preemption once a real task is dispatched.
/// - Idle, hart 0, a watchdog armed: clamped to the keepalive derived from
///   its timeout (`idle_keepalive_ticks`), `min`-ed with the nearest sleep
///   deadline, so the feed still gets a timer interrupt.
/// - Idle, any hart, the idle-poll hook (or a stranded console) asking:
///   clamped to [`IDLE_POLL_US`].
/// - Idle otherwise (hart 0 included when no watchdog is armed): no periodic
///   clamp — armed at the nearest sleep deadline if one exists, else
///   [`IDLE_HART_CEILING_US`] out. A wake arrives by IPI or device interrupt.
///
/// `saturating_mul`/`saturating_add` throughout: this runs with
/// `overflow-checks = true` in the same build as the timer ISR, and a
/// panicking arithmetic overflow here is a board reset, not a bug report.
///
/// Returns the absolute deadline actually programmed (`now()`'s units) for
/// the caller's own measurement.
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
