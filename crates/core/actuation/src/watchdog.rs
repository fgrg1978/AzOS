// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tick counter, control heartbeat and hardware-watchdog feed.
//!
//! `tick`, `halt_if_panicked` and `feed_from_timer_tick` run inside the timer
//! ISR. They touch atomics, `hart_id` and `wdt_kick` only. All three are
//! `#[inline]`: the ISR calls them across a crate boundary and the release
//! profile has `lto = false`.

use azos_arch::Cpu as _;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use azos_records::kprintln;

/// Total timer ticks received across all CPUs (for verification).
///
/// Written only by [`tick`], from the timer ISR. Outside this crate it is read
/// through [`ticks`]; `sys_wdt` reads it directly.
pub(crate) static TICK_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Timer ISR: count one tick and return the new total.
///
/// Returns the count this increment produced, which the ISR hands to
/// `vdso_update`; a separate [`ticks`] load could already include another
/// hart's tick. Wraps at `u64::MAX`, as the atomic itself does, so the path has
/// no overflow check.
#[inline]
pub fn tick() -> u64 {
    (TICK_COUNT.fetch_add(1, Ordering::Relaxed) as u64).wrapping_add(1)
}

/// The current tick total.
#[inline]
pub fn ticks() -> u64 {
    TICK_COUNT.load(Ordering::Relaxed) as u64
}

/// Liveness counter, once per `rt_motor_task` iteration. The timer ISR feeds
/// the hardware watchdog only while this advances, so a hung control task
/// lets the board reset. Zero: no control task has run, and the feed does
/// not stall on it.
pub static CONTROL_HEARTBEAT: AtomicU32 = AtomicU32::new(0);

/// The control heartbeat, read-only: completed `rt_motor_task` iterations.
/// For measurement (the SCHED-RT rows read how long it stood still).
#[inline]
pub fn control_heartbeat() -> u32 {
    CONTROL_HEARTBEAT.load(Ordering::Relaxed)
}
/// The enforcement task's liveness counter: one per pass of
/// `enforce::enforce_task`. The feed stalls on it as on [`CONTROL_HEARTBEAT`],
/// so a hung enforcer (whose verdict the drivetrain then reads as stale and
/// caps to 0) also lets the WDT reset the board. Zero: no enforcer runs.
pub static ENFORCE_HEARTBEAT: AtomicU32 = AtomicU32::new(0);

/// Both heartbeats as the feeder last saw them (hart-0-owned).
static WDT_FEED: crate::liveness::Feed = crate::liveness::Feed::new();
/// Ticks the control task may stall before the watchdog stops being fed.
/// ~400 ms at 100 Hz, above the control task's period.
const WDT_CONTROL_STALL_LIMIT: u32 = 40;
/// The same grace in time. Timer interrupts are not 100 Hz: each handler
/// programs the nearest sleeper, and a 1 ms sleeper makes forty ticks ~40 ms.
/// The feed continues while either bound holds, so the grace is never under 400 ms.
const WDT_CONTROL_STALL_GRACE_MS: u64 = 400;

/// Timer ISR and the IPI handler (the panic handler's stop IPI): if any hart
/// has panicked, stop this hart's actuators and park it.
#[inline]
pub fn halt_if_panicked() {
    if azos_common::is_panicked() {
        // The extension's lock-free stop, installed at boot.
        crate::gate::run_panic_stops();
        // The panicking CPU waits for this bit before it prints (Kconfig
        // PANIC_QUIESCE): from here on this CPU writes nothing.
        // percpu-hint: the watchdog tick runs in the timer interrupt: interrupts off
        azos_common::note_parked(azos_arch::ARCH.hart_id());
        // `Cpu::halt`: stopped for good, never the machine's power-off or
        // reset. A CPU parked here must not end the machine before the
        // panicking CPU has reported (a ktest's `not ok` and its status 3, a
        // reset policy's record).
        azos_arch::ARCH.halt()
    }
}

/// Timer ISR: hardware-watchdog feed, gated on both heartbeats.
#[inline]
pub fn feed_from_timer_tick() {
    // Hart 0 only, and only while both heartbeats advance. An unconditional
    // kick would leave the motors at their last command. A heartbeat still at
    // 0 never stalls the feed. The feed continues while either bound holds.
    // No second timer trap runs between the loads and stores: the trap path
    // does not set `sstatus.SIE` before `schedule()`.
    // percpu-hint: the watchdog tick runs in the timer interrupt: interrupts off
    if azos_arch::ARCH.hart_id() == 0 {
        let grace = azos_time::TIMER_FREQ.saturating_mul(WDT_CONTROL_STALL_GRACE_MS) / 1_000;
        if WDT_FEED.kick(CONTROL_HEARTBEAT.load(Ordering::Relaxed), ENFORCE_HEARTBEAT.load(Ordering::Relaxed),
                         azos_time::now(), WDT_CONTROL_STALL_LIMIT, grace) {
            azos_wdt::wdt_kick();
        }
    }
}

/// Arm the hardware watchdog with the configured timeout. Called by the kernel
/// immediately before `sched::start()`.
pub fn hw_init() {
    let wdt_ms = azos_config::CFG_WATCHDOG_MS.load(Ordering::Relaxed);
    azos_wdt::wdt_init(wdt_ms);
    if azos_wdt::wdt_has_hardware() {
        kprintln!("[WDT] Hardware watchdog initialized ({} ms timeout)", wdt_ms);
        kprintln!("[WDT] Counter = {}", azos_wdt::wdt_counter());
    } else {
        kprintln!("[WDT] No hardware WDT (QEMU) — software watchdog active");
    }
}
