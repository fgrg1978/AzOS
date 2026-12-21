// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `tick`, `halt_if_panicked` and `feed_from_timer_tick` run inside the timer ISR: atomics, `hart_id` and `wdt_kick` only.
//! `#[inline]` on the ISR entries: the release profile has `lto = false`.

use azos_arch::Cpu as _;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use azos_records::kprintln;

pub(crate) static TICK_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Count one tick and return the new total: the ISR hands it to `vdso_update`, and a separate `ticks` load could already include another hart's tick.
#[inline]
pub fn tick() -> u64 {
    (TICK_COUNT.fetch_add(1, Ordering::Relaxed) as u64).wrapping_add(1)
}

#[inline]
pub fn ticks() -> u64 {
    TICK_COUNT.load(Ordering::Relaxed) as u64
}

/// One per `rt_motor_task` iteration. The timer ISR feeds the hardware watchdog only while it advances. Zero: no control task has run yet, and the feed does not stall on it.
pub static CONTROL_HEARTBEAT: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn control_heartbeat() -> u32 {
    CONTROL_HEARTBEAT.load(Ordering::Relaxed)
}
/// One per pass of `enforce::enforce_task`. The feed stalls on it as on [`CONTROL_HEARTBEAT`].
pub static ENFORCE_HEARTBEAT: AtomicU32 = AtomicU32::new(0);

static WDT_FEED: crate::liveness::Feed = crate::liveness::Feed::new();
const WDT_CONTROL_STALL_LIMIT: u32 = 40;
/// Not 100 Hz: forty ticks can be ~40 ms. Either bound holding keeps the grace at 400 ms.
const WDT_CONTROL_STALL_GRACE_MS: u64 = 400;

#[inline]
pub fn halt_if_panicked() {
    if azos_common::is_panicked() {
        crate::gate::run_panic_stops();
        // PANIC_QUIESCE: the panicking CPU waits for this bit; this CPU writes nothing after it.
        // percpu-hint: the watchdog tick runs in the timer interrupt: interrupts off
        azos_common::note_parked(azos_arch::ARCH.hart_id());
        // `Cpu::halt` parks, and must not power off or reset before the panic report.
        azos_arch::ARCH.halt()
    }
}

#[inline]
pub fn feed_from_timer_tick() {
    // Hart 0. A stuck non-zero heartbeat stops the kick, or the last motor command stays. No second trap before `schedule()` (`sstatus.SIE` stays clear).
    // percpu-hint: the watchdog tick runs in the timer interrupt: interrupts off
    if azos_arch::ARCH.hart_id() == 0 {
        let grace = azos_time::TIMER_FREQ.saturating_mul(WDT_CONTROL_STALL_GRACE_MS) / 1_000;
        if WDT_FEED.kick(CONTROL_HEARTBEAT.load(Ordering::Relaxed), ENFORCE_HEARTBEAT.load(Ordering::Relaxed),
                         azos_time::now(), WDT_CONTROL_STALL_LIMIT, grace) {
            azos_wdt::wdt_kick();
        }
    }
}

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
