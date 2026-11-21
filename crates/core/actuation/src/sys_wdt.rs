// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The system watchdog task: deadlines, stack canaries, timer liveness, the
//! flush, driver health, hung tasks, and the OTA boot-good mark.

use core::sync::atomic::Ordering;
use azos_records::kprintln;

use crate::watchdog::TICK_COUNT;

azos_common::ro_hook! {
    /// The OTA boot-good mark, with its delay in [`BOOT_GOOD_DELAY_S`].
    /// `azos_ota` is scaffolding, so the kernel installs this with
    /// [`set_boot_good_hook`]. Unset, the task never marks the boot good and
    /// `ota_boot_validate` rolls the slot back after `CFG_OTA_MAX_BOOT_ATTEMPTS`.
    static BOOT_GOOD_HOOK: fn();
}
azos_common::ro_hook! {
    /// Closed capability-denial windows, written before each flush: a flood
    /// that stopped has no further denial to close its window.
    static DENIAL_FLUSH_HOOK: fn();
}
/// What a hung-task or stuck-CPU report does besides the warning and the
/// decision record (Kconfig `HUNG_ACTION`).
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

/// Detector passes made since boot, by the watchdog and by a test.
pub fn hung_scans() -> u32 {
    SCANS.load(core::sync::atomic::Ordering::Relaxed)
}

/// The watchdog pass's detectors (`azos_sched::hung`); it is their only scanner.
static HUNG: azos_sched::hung::Hung = azos_sched::hung::Hung::new();

/// One pass of the hung-task and stuck-CPU detectors at timebase `now`, with
/// the timeouts in ms and `action` to take. Each finding is warned, recorded
/// (`Rule::Hang`) and acted on; returns how many there were.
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

/// Gate canary `hung-action-skip` (`kernel/src/drv_supervisor.rs`, `hung_act`): a
/// finding is warned and recorded, and its action is not run.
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
            // A forced stop wakes the culprit out of its wait and ends it at its
            // next syscall or return to user mode: a ring-3 task. A kernel task
            // has neither, so it is left as it is.
            Some(tid) if azos_sched::tid_holds_address_space(tid) && azos_sched::scheduler::task_stop(tid, true, azos_sched::scheduler::StopReason::SUPERVISOR) => {
                HungAction::Restart
            }
            _ => HungAction::None,
        },
        HungAction::SafeStop => {
            // A finding is already an edge: the detector reports a hang once,
            // until the task runs or the CPU moves again. A new hang on a held
            // latch arms it again (`estop_stop`), a persisting one does nothing.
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

/// Install the OTA boot-good mark. Called once by the kernel, before it spawns
/// `system_wdt_task`.
pub fn set_boot_good_hook(delay_s: u32, mark: fn()) {
    BOOT_GOOD_DELAY_S.store(delay_s, core::sync::atomic::Ordering::Relaxed);
    BOOT_GOOD_HOOK.set(mark);
}

/// One pass every 500 ms: effect deadlines, stack canaries, timer liveness,
/// the denial flush, driver health, hung tasks, and the OTA boot-good mark.
pub fn system_wdt_task(_: usize) {
    kprintln!("[WDT] Phase 16 system watchdog running");
    let mut last_tick    = TICK_COUNT.load(Ordering::Relaxed);
    let mut frozen_count = 0u32;
    let mut boot_good_marked = false;
    // Set once, the first time the tick source reads as unfed (`now_tick == 0`).
    let mut tick_source_reported = false;
    // Monotonic counter, not `TICK_COUNT`: every hart's timer ISR increments
    // that global, and aarch64's ISR did not. `azos_time::now()` / `TIMER_FREQ`
    // is seconds on either ISA, with no per-hart term.
    let boot_start_count = azos_time::now();

    loop {
        // ~500 ms. Blocks rather than spinning: this task is RT, and a yield
        // spin would starve its hart. A frozen timer ISR is the hardware
        // watchdog's job. This check sees a timer that stalls between wakes.
        const WDT_CHECK_INTERVAL_DIV: u64 = 2; // TIMER_FREQ / 2 = 500 ms
        let check_interval = azos_time::TIMER_FREQ / WDT_CHECK_INTERVAL_DIV;
        let check_start = azos_time::now();
        azos_sched::task_block(azos_sched::WaitReason::Timer(
            check_start + check_interval));

        // Before the slower checks: the sweep is lock-free and bounded by the watch table.
        #[cfg(feature = "effect-gate")]
        crate::safe_state::sweep(azos_time::now());
        #[cfg(feature = "effect-spec")]
        crate::effect_spec::sweep(azos_time::now());

        // Stack canary check.
        let (ok, total) = azos_sched::stack_canary_check();
        if crate::estop::stack_overflow_needs_latch(ok, total, crate::estop::estop_is_active()) {
            // Latch, not a bare motor stop: the next control tick would
            // rewrite the wheels, and the envelope only refuses while the
            // latch holds. A corrupted stack is not trusted until an operator clears it.
            azos_records::kerr!("[WDT] STACK OVERFLOW: {}/{} canaries intact — motors stopped, envelope latched",
                ok, total);
            crate::gate::latch_and_stop();
            let _ = crate::logger::log_safety_violation_durable(
                crate::logger::SAFETY_ESTOP,
                crate::estop::ESTOP_ACTION_STACK_OVERFLOW,
                (total - ok) as u32);
        }

        // 3 stalls on hardware. QEMU TCG wall-stalls without a timer fault,
        // so the threshold is 200: a false SAFE STOP hides the boot log.
        #[cfg(feature = "qemu")]
        const WDT_FROZEN_THRESHOLD: u32 = 200;
        #[cfg(not(feature = "qemu"))]
        const WDT_FROZEN_THRESHOLD: u32 = 3;

        let now_tick = TICK_COUNT.load(Ordering::Relaxed);
        // 0 is an unfed counter, not a frozen clock: this task runs only
        // because a timer interrupt is preempting someone, so a frozen timer
        // leaves a non-zero count. Reported once. The ACTIVE line is what the
        // gate greps: absence of INERT proves nothing.
        if now_tick == 0 {
            if !tick_source_reported {
                tick_source_reported = true;
                azos_records::kwarn!("[WDT] timer liveness INERT: watchdog::TICK_COUNT is \
                           not being fed — the stall check is skipped, not passing");
            }
        } else {
            if !tick_source_reported {
                // The gate greps this line, not the absence of INERT.
                tick_source_reported = true;
                kprintln!("[WDT] timer liveness ACTIVE: watchdog::TICK_COUNT={}",
                          now_tick);
            }
            if now_tick == last_tick {
                frozen_count += 1;
                // First stall and the SAFE STOP only: a line per pass worsens the stall.
                if frozen_count == 1 {
                    azos_records::kwarn!("[WDT] Timer stall starting (tick_count={})", now_tick);
                }
                if frozen_count == WDT_FROZEN_THRESHOLD {
                    // Same as the stack-canary branch: latch, not a bare stop the next tick undoes.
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

        // Safety records are rare and the ring flushes at half full, so without
        // this they die in the reset they exist to explain. The write runs in
        // `log-flush`; this RT task only wakes it. A flood that stopped has no
        // further denial to close its window, so write that count now.
        if let Some(flush) = DENIAL_FLUSH_HOOK.get() {
            flush();
        }
        // This task is RT: it never does block I/O. `log-flush` writes the ring.
        crate::logger::logger_request_flush();

        // `last_heartbeat` is in milliseconds. Raw ticks would crash-loop a
        // driver the moment one heartbeats.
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
            // Monotonic counter, not `TICK_COUNT` (see `boot_start_count`).
            let elapsed_s = azos_time::now()
                .wrapping_sub(boot_start_count)
                / azos_time::TIMER_FREQ;
            if let Some(mark_boot_good) = BOOT_GOOD_HOOK.get() {
                let boot_good_delay_s = BOOT_GOOD_DELAY_S.load(core::sync::atomic::Ordering::Relaxed);
                // BOOTMETA is block I/O, handed to `log-flush`. A full job table retries next pass.
                if elapsed_s >= boot_good_delay_s as u64
                    && crate::logger::logger_defer_io(mark_boot_good)
                {
                    boot_good_marked = true;
                }
            }
        }

    }
}
