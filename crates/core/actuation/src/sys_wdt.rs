// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The system watchdog task.

use core::sync::atomic::Ordering;
use azos_records::kprintln;
use azos_sched::hung_chain::{held_up_by, Blame};
use azos_sync::waitgraph::PI_MAX_DEPTH;
use azos_time::TIMER_FREQ;

use crate::watchdog::TICK_COUNT;

azos_common::ro_hook! {
    /// OTA boot-good mark, delay in [`BOOT_GOOD_DELAY_S`]. Uninstalled, the task never marks. Installed, it asks on the first pass after `delay_s` seconds of uptime and again once a second until it answers `true` (settled: confirmed, or refused for good). Until then BOOTMETA `boot_count` is never reset.
    static BOOT_GOOD_HOOK: fn() -> bool;
}
azos_common::ro_hook! {
    /// Closed capability-denial summaries, written before each pass's flush. A flood that stopped has no further denial to close its window.
    static DENIAL_FLUSH_HOOK: fn();
}
azos_common::ro_hook! {
    /// Has a periodic row's output gone stale (`now` in ticks awake)? Atomics only: runs in every pass.
    static STALE_OUTPUT_DUE: fn(u64) -> bool;
}
azos_common::ro_hook! {
    /// Drive the stale rows to their safe state: bus I/O, so it runs on the flusher ([`logger::logger_defer_io`]), never in the pass.
    static STALE_OUTPUT_APPLY: fn();
}
static STALE_OUTPUT_QUEUED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Install the stale-output watch of periodic rows: `due` is asked each pass, `apply` runs on the flusher when it says so.
pub fn set_stale_output_hooks(due: fn(u64) -> bool, apply: fn()) {
    STALE_OUTPUT_DUE.set(due);
    STALE_OUTPUT_APPLY.set(apply);
}

fn stale_output_job() {
    if let Some(apply) = STALE_OUTPUT_APPLY.get() {
        apply();
    }
    STALE_OUTPUT_QUEUED.store(false, core::sync::atomic::Ordering::Release);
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

/// One detector pass at `now` (`azos_time::awake_now`). Timeouts are milliseconds. Returns how many findings there were.
pub fn hung_pass(h: &azos_sched::hung::Hung, now: u64, task_ms: u64, cpu_ms: u64, action: HungAction) -> u32 {
    let per_ms = (TIMER_FREQ / 1000).max(1);
    let mut found = 0;
    SCANS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let reader = azos_console::uart::INPUT_READER.load(Ordering::Acquire);
    let input_wait = |slot, tid| reader != 0 && azos_console::uart::CONSOLE_RX.owner() == reader
        && azos_ipc::ep_queue::waiting_for_input(slot, tid, reader);
    let task_ticks = task_ms.saturating_mul(per_ms);
    let link = |tid: u32| h.link(tid, now, input_wait);
    h.scan(now, task_ticks, cpu_ms.saturating_mul(per_ms), input_wait, |f| {
        found += u32::from(!f.again);
        hung_report(&f, action, per_ms, |first| held_up_by(first, PI_MAX_DEPTH, task_ticks, link))
    });
    found
}

static SKIP_ACTION: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Gate canary `hung-action-skip`: a finding is warned and recorded, and its action is not run.
pub fn canary_skip_action() {
    SKIP_ACTION.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// `, owner tid T` on a call finding; nothing on the others.
struct OwnerTid(Option<u32>);

impl core::fmt::Display for OwnerTid {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(tid) => write!(out, ", owner tid {}", tid),
            None => Ok(()),
        }
    }
}

/// The stop of a fault this task found. Its latch outlives a reset.
fn fault_stop(source: u8, detail: u32) -> crate::fault_stop::Outcome {
    crate::fault_stop::stop(crate::fault_stop::Fault { source, detail, durable: true })
}

fn said(outcome: crate::fault_stop::Outcome) -> &'static str {
    match outcome {
        crate::fault_stop::Outcome::Landing { .. } => "in the air: landing, latched once down",
        _ => "motors stopped, envelope latched",
    }
}

/// Whether the hang is settled. Only a restart needs somebody to blame: with one still open the wait is asked about again each pass, and a
/// line is written once more when that names a task. The other actions are done at the first report.
fn hung_report(f: &azos_sched::hung::Finding, action: HungAction, per_ms: u64, blame: impl Fn(u32) -> Blame) -> bool {
    use azos_sched::hung::Kind;
    let waited_ms = f.waited / per_ms;
    // Printed only: the owner a call names may be an idle shell, so it never drives the action.
    let owner = (f.kind == Kind::Call).then(|| azos_ipc::fastcall::call_owner_of(f.slot)).flatten();
    let first = f.culprit.or_else(|| {
        let server = azos_ipc::fastcall::call_server_of(f.slot).filter(|_| f.kind == Kind::Call)?;
        azos_sched::tid_for_idx(server)
    });
    let blamed = first.map_or(Blame::Nobody, blame);
    let settled = blamed != Blame::NotYet || action != HungAction::Restart;
    if f.again && !settled {
        return false;
    }
    let culprit = if let Blame::Task(tid) = blamed { Some(tid) } else { None };
    let (what, mark) = match f.kind {
        Kind::Call => ("task blocked on a call", 0),
        Kind::Owner => ("task blocked on an owner", 0),
        Kind::Cpu => ("cpu in the kernel with no progress", 1 << 31),
    };
    azos_records::kwarn!(
        "[HUNG] {} {}: {} ms, culprit tid {}{}, detail {:#x}, action {:?}",
        what, f.subject, waited_ms, culprit.unwrap_or(0),
        OwnerTid((f.kind == Kind::Call).then(|| owner.unwrap_or(0))), f.detail, action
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
            // The detector reports a hang once. A new hang on a held latch re-arms it. A persisting one does nothing.
            let detail = f.subject | mark;
            let _ = fault_stop(crate::estop::ESTOP_ACTION_HANG, detail);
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
    settled
}

/// Seconds after boot the mark waits for ([`set_boot_good_hook`]).
static BOOT_GOOD_DELAY_S: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static BOOT_GOOD_ASK: crate::boot_good_ask::BootGoodAsk = crate::boot_good_ask::BootGoodAsk::new();

/// The flusher's end of the boot-good ask: block I/O the watchdog must not do.
fn boot_good_job() {
    BOOT_GOOD_ASK.done(BOOT_GOOD_HOOK.get().is_some_and(|ask| ask()));
}

/// Install the denial windows' pass ([`DENIAL_FLUSH_HOOK`]).
pub(crate) fn set_denial_flush_hook(flush: fn()) {
    DENIAL_FLUSH_HOOK.set(flush);
}

/// Install the OTA boot-good mark. Called once, before `system_wdt_task` is spawned.
pub fn set_boot_good_hook(delay_s: u32, mark: fn() -> bool) {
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
    let mut tick_source_reported = false;
    // Seconds awake: a sleep is no proof that the image is good. `TICK_COUNT` is one global every hart increments, so ticks per hz is not wall seconds.
    let boot_start_count = azos_time::awake_now();

    loop {
        // One pass per `WDT_PASS_MS` on a scheduler timer. A yield spin would starve the hart at RT priority.
        let check_interval = TIMER_FREQ * azos_limits::WDT_PASS_MS as u64 / 1000;
        let check_start = azos_time::now();
        azos_sched::task_block(azos_sched::WaitReason::Timer(
            check_start + check_interval));

        azos_sched::rt::stop_turn();
        // A timer interrupt that stops outright stops this pass too. The hardware watchdog covers that (`CONTROL_HEARTBEAT`, `ENFORCE_HEARTBEAT`). This check is a timer that stalls between wakes.

        // Before the rest of the pass: the sweep is lock-free and bounded by the watch table.
        #[cfg(feature = "effect-gate")]
        crate::safe_state::sweep(azos_time::now());
        #[cfg(feature = "effect-spec")]
        crate::effect_spec::sweep(azos_time::now());
        crate::estop::say_stall();

        // Stack canary check.
        let (ok, total) = azos_sched::stack_canary_check();
        if crate::estop::stack_overflow_needs_latch(ok, total, crate::estop::estop_is_active()) {
            // Latch, not a bare motor stop: `motor_envelope` refuses commands only while the e-stop holds, and the next `rt_motor_task` tick would rewrite the wheels.
            let outcome = fault_stop(crate::estop::ESTOP_ACTION_STACK_OVERFLOW, (total - ok) as u32);
            if outcome.is_new() {
                azos_records::kerr!("[WDT] STACK OVERFLOW: {}/{} canaries intact — {}", ok, total, said(outcome));
            }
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
                    let outcome = fault_stop(crate::estop::ESTOP_ACTION_TIMER_FROZEN, frozen_count);
                    azos_records::kerr!("[WDT] Timer FROZEN after {} stalls — {}", frozen_count, said(outcome));
                }
                if frozen_count >= WDT_FROZEN_THRESHOLD && crate::watchdog::dead_flight_is_cut(azos_time::awake_now()) && crate::fault_stop::waiting() {
                    crate::fault_stop::landed();
                    azos_records::kerr!("[WDT] the flight loop is dead too: nobody flies the landing, envelope latched");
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

        azos_sched::driver_check_health(azos_time::awake_now_ms());

        if azos_sched::hung::ON {
            hung_pass(
                &HUNG,
                azos_time::awake_now(),
                azos_limits::HUNG_TASK_TIMEOUT_MS as u64,
                azos_limits::HUNG_CPU_TIMEOUT_MS as u64,
                HUNG_ACTION,
            );
        }

        // A stale output is driven on the flusher: the safe state of a bus device is bus I/O.
        if STALE_OUTPUT_DUE.get().is_some_and(|due| due(azos_time::awake_now()))
            && !STALE_OUTPUT_QUEUED.swap(true, Ordering::AcqRel)
            && !crate::logger::logger_defer_io(stale_output_job)
        {
            STALE_OUTPUT_QUEUED.store(false, Ordering::Release);
        }

        // BOOTMETA is block I/O, deferred to `log-flush`.
        let elapsed_s = azos_time::awake_now().wrapping_sub(boot_start_count) / TIMER_FREQ;
        BOOT_GOOD_ASK.pass(
            elapsed_s,
            BOOT_GOOD_DELAY_S.load(Ordering::Relaxed) as u64,
            BOOT_GOOD_HOOK.get().is_some(),
            || crate::logger::logger_defer_io(boot_good_job),
        );
    }
}
