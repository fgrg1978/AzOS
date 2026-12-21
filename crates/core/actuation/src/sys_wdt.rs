// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The system watchdog task.

use core::sync::atomic::Ordering;
use azos_records::kprintln;

use crate::watchdog::TICK_COUNT;

azos_common::ro_hook! {
    /// OTA boot-good mark, delay in [`BOOT_GOOD_DELAY_S`]. Uninstalled, the task never marks. Installed, it marks once on the first pass after `delay_s` seconds of uptime. Until then BOOTMETA `boot_count` is never reset.
    static BOOT_GOOD_HOOK: fn();
}
azos_common::ro_hook! {
    /// Closed capability-denial summaries, written before each pass's flush. A flood that stopped has no further denial to close its window.
    static DENIAL_FLUSH_HOOK: fn();
}
/// What a hung-task or stuck-CPU report does besides the warning and the record (Kconfig `HUNG_ACTION`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HungAction {
    None = 0,
    /// Stop the ring-3 task the hung one waits on, so its supervisor respawns it.
    Restart = 1,
    /// Latch the e-stop.
    SafeStop = 2,
}

/// The build's [`HungAction`].
pub const HUNG_ACTION: HungAction = if azos_limits::HUNG_ACTION_SAFE_STOP {
    HungAction::SafeStop
} else if azos_limits::HUNG_ACTION_RESTART {
    HungAction::Restart
} else {
    HungAction::None
};

static SCANS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Detector passes since boot, by the watchdog and by a test.
pub fn hung_scans() -> u32 {
    SCANS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Detectors for the watchdog pass (`azos_sched::hung`). It is their only scanner.
static HUNG: azos_sched::hung::Hung = azos_sched::hung::Hung::new();

/// One detector pass at timebase `now`. Timeouts are milliseconds. Returns how many findings there were.
pub fn hung_pass(h: &azos_sched::hung::Hung, now: u64, task_ms: u64, cpu_ms: u64, action: HungAction) -> u32 {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let mut found = 0;
    SCANS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    h.scan(now, task_ms.saturating_mul(per_ms), cpu_ms.saturating_mul(per_ms), |f| {
        hung_report(&f, action, per_ms);
        found += 1;
    });
    found
}

static SKIP_ACTION: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Gate canary `hung-action-skip`: a finding is warned and recorded, and its action is not run.
pub fn canary_skip_action() {
    SKIP_ACTION.store(true, core::sync::atomic::Ordering::Relaxed);
}

fn hung_report(f: &azos_sched::hung::Finding, action: HungAction, per_ms: u64) {
    use azos_sched::hung::Kind;
    let waited_ms = f.waited / per_ms;
    let culprit = f.culprit.or_else(|| {
        let server = azos_ipc::fastcall::call_server_of(f.slot).filter(|_| f.kind == Kind::Call)?;
        azos_sched::tid_for_idx(server)
    });
    let (what, mark) = match f.kind {
        Kind::Call => ("task blocked on a call", 0),
        Kind::Owner => ("task blocked on an owner", 0),
        Kind::Cpu => ("cpu in the kernel with no progress", 1 << 31),
    };
    azos_records::kwarn!(
        "[HUNG] {} {}: {} ms, culprit tid {}, detail {:#x}, action {:?}",
        what, f.subject, waited_ms, culprit.unwrap_or(0), f.detail, action
    );
    let acted = match action {
        _ if SKIP_ACTION.load(core::sync::atomic::Ordering::Relaxed) => HungAction::None,
        HungAction::None => HungAction::None,
        HungAction::Restart => match culprit {
            // A forced stop ends a ring-3 task at its next syscall or return to user mode. A kernel task has neither, so it is left.
            Some(tid) if azos_sched::tid_holds_address_space(tid) && azos_sched::scheduler::task_stop(tid, true, azos_sched::scheduler::StopReason::SUPERVISOR) => {
                HungAction::Restart
            }
            _ => HungAction::None,
        },
        HungAction::SafeStop => {
            // The detector reports a hang once. A new hang on a held latch re-arms it (`estop_stop`). A persisting one does nothing.
            let detail = f.subject | mark;
            if crate::estop::estop_stop(crate::estop::ESTOP_ACTION_HANG, detail) {
                let _ = crate::logger::log_safety_violation_durable(
                    crate::logger::SAFETY_ESTOP, crate::estop::ESTOP_ACTION_HANG, detail);
            }
            HungAction::SafeStop
        }
    };
    azos_decision::record(
        azos_decision::Rule::Hang,
        if acted == HungAction::None { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse },
        f.subject,
        [
            waited_ms,
            (f.kind as u64) << 32 | culprit.unwrap_or(0) as u64,
            (acted as u64) << 32 | f.detail as u64,
        ],
    );
}

/// Seconds after boot the mark waits for ([`set_boot_good_hook`]).
static BOOT_GOOD_DELAY_S: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Install the denial windows' pass ([`DENIAL_FLUSH_HOOK`]).
pub(crate) fn set_denial_flush_hook(flush: fn()) {
    DENIAL_FLUSH_HOOK.set(flush);
}

/// Install the OTA boot-good mark. Called once, before `system_wdt_task` is spawned.
pub fn set_boot_good_hook(delay_s: u32, mark: fn()) {
    BOOT_GOOD_DELAY_S.store(delay_s, core::sync::atomic::Ordering::Relaxed);
    BOOT_GOOD_HOOK.set(mark);
}

/// One pass every `WDT_PASS_MS`, blocking on a scheduler timer.
/// Stack canaries: `stack_canary_check` latches the e-stop when a canary was overwritten.
/// This pass is the timer of the effect-deadline watch (`safe_state::sweep`): a stalled device is driven to its safe state within its deadline plus one pass.
/// With `effect-spec`, `effect_spec::sweep` also drops the chains held past their deadline.
pub fn system_wdt_task(_: usize) {
    kprintln!("[WDT] Phase 16 system watchdog running");
    let mut last_tick    = TICK_COUNT.load(Ordering::Relaxed);
    let mut frozen_count = 0u32;
    let mut boot_good_marked = false;
    let mut tick_source_reported = false;
    // Delay is `azos_time::now()` / `TIMER_FREQ` (`mtime` on RISC-V, `CNTVCT_EL0` on aarch64). `TICK_COUNT` is one global every hart increments, so ticks per hz is not wall seconds.
    let boot_start_count = azos_time::now();

    loop {
        // One pass per `WDT_PASS_MS` on a scheduler timer. A yield spin would starve the hart at RT priority.
        let check_interval = azos_time::TIMER_FREQ * azos_limits::WDT_PASS_MS as u64 / 1000;
        let check_start = azos_time::now();
        azos_sched::task_block(azos_sched::WaitReason::Timer(
            check_start + check_interval));

        // A timer interrupt that stops outright stops this pass too. The hardware watchdog covers that (`CONTROL_HEARTBEAT`, `ENFORCE_HEARTBEAT`). This check is a timer that stalls between wakes.

        // Before the rest of the pass: the sweep is lock-free and bounded by the watch table.
        #[cfg(feature = "effect-gate")]
        crate::safe_state::sweep(azos_time::now());
        #[cfg(feature = "effect-spec")]
        crate::effect_spec::sweep(azos_time::now());

        // Stack canary check.
        let (ok, total) = azos_sched::stack_canary_check();
        if crate::estop::stack_overflow_needs_latch(ok, total, crate::estop::estop_is_active()) {
            // Latch, not a bare motor stop: `motor_envelope` refuses commands only while the e-stop holds, and the next `rt_motor_task` tick would rewrite the wheels.
            azos_records::kerr!("[WDT] STACK OVERFLOW: {}/{} canaries intact — motors stopped, envelope latched",
                ok, total);
            crate::gate::latch_and_stop();
            let _ = crate::logger::log_safety_violation_durable(
                crate::logger::SAFETY_ESTOP,
                crate::estop::ESTOP_ACTION_STACK_OVERFLOW,
                (total - ok) as u32);
        }

        // Three stalls on hardware. QEMU TCG can wall-stall several yields with no timer fault, so that threshold is 200.
        #[cfg(feature = "qemu")]
        const WDT_FROZEN_THRESHOLD: u32 = 200;
        #[cfg(not(feature = "qemu"))]
        const WDT_FROZEN_THRESHOLD: u32 = 3;

        let now_tick = TICK_COUNT.load(Ordering::Relaxed);
        // Still 0 while this task runs means unfed, not frozen: a timer interrupt is what schedules it, so a frozen timer is never still 0. Say so once. A missing stall line would otherwise read as a healthy timer.
        if now_tick == 0 {
            if !tick_source_reported {
                tick_source_reported = true;
                azos_records::kwarn!("[WDT] timer liveness INERT: watchdog::TICK_COUNT is \
                           not being fed — the stall check is skipped, not passing");
            }
        } else {
            if !tick_source_reported {
                // The gate reads this line. An absent INERT line is also a task that never ran, or a renamed marker.
                tick_source_reported = true;
                kprintln!("[WDT] timer liveness ACTIVE: watchdog::TICK_COUNT={}",
                          now_tick);
            }
            if now_tick == last_tick {
                frozen_count += 1;
                // Log the first stall and the stop. A line per pass costs milliseconds and makes the stall look worse.
                if frozen_count == 1 {
                    azos_records::kwarn!("[WDT] Timer stall starting (tick_count={})", now_tick);
                }
                if frozen_count == WDT_FROZEN_THRESHOLD {
                    // stack-canary branch: latch, not a bare `motor_stop` the next control tick undoes.
                    azos_records::kerr!("[WDT] Timer FROZEN after {} stalls — SAFE STOP, envelope latched",
                              frozen_count);
                    crate::gate::latch_and_stop();
                    let _ = crate::logger::log_safety_violation_durable(
                        crate::logger::SAFETY_ESTOP,
                        crate::estop::ESTOP_ACTION_TIMER_FROZEN,
                        frozen_count);
                }
            } else {
                if frozen_count > 0 {
                    azos_records::kwarn!("[WDT] Timer resumed after {} stalls", frozen_count);
                    frozen_count = 0;
                }
                last_tick = now_tick;
            }
        }

        // The ring flushes itself only when half full, so a rare safety record would sit in RAM across the reset it explains. The write runs in `log-flush`, outside this RT task.
        if let Some(flush) = DENIAL_FLUSH_HOOK.get() {
            flush();
        }
        // RT priority 11. This only wakes `log-flush`. It never does block I/O.
        crate::logger::logger_request_flush();

        // `last_heartbeat` is milliseconds. Pass `now()` / (`TIMER_FREQ` / 1000), not raw ticks.
        let now_ms = azos_time::now()
            / (azos_time::TIMER_FREQ / 1000);
        azos_sched::driver_check_health(now_ms);

        if azos_sched::hung::ON {
            hung_pass(
                &HUNG,
                azos_time::now(),
                azos_limits::HUNG_TASK_TIMEOUT_MS as u64,
                azos_limits::HUNG_CPU_TIMEOUT_MS as u64,
                HUNG_ACTION,
            );
        }

        if !boot_good_marked {
            let elapsed_s = azos_time::now()
                .wrapping_sub(boot_start_count)
                / azos_time::TIMER_FREQ;
            if let Some(mark_boot_good) = BOOT_GOOD_HOOK.get() {
                let boot_good_delay_s = BOOT_GOOD_DELAY_S.load(core::sync::atomic::Ordering::Relaxed);
                // BOOTMETA is block I/O, deferred to `log-flush`. A full job table retries next pass.
                if elapsed_s >= boot_good_delay_s as u64
                    && crate::logger::logger_defer_io(mark_boot_good)
                {
                    boot_good_marked = true;
                }
            }
        }

    }
}
