// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task that dies commanding a wheel leaves it at a SAFE STOP.
//!
//! The duty is read from the stop's own report: `rt_motor_task` writes that wheel every control tick.
//! `SAFETY_ESTOP` / action 14 record and its `[MOTOR] commander ... SAFE STOP` line.
//! Canary `commander-exit-nostop-canary`: the wheel is taken and never stopped, so the test reports `not ok`.
//! Runtime canary `commander-exit-late`: the hook stops the wheels after the releases, and the test reports `not ok`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const WHEEL: u32 = 0;
/// Mid-band: the probe only writes the wheel and returns.
const PROBE_PRIO: u32 = 10;
static TID: AtomicU32 = AtomicU32::new(0);
/// The probe's command was taken and left the probe named as the wheel's commander.
static NOTED: AtomicBool = AtomicBool::new(false);
static RELEASED: AtomicU32 = AtomicU32::new(0);
/// `(tid << 1) | 1` when the stop came after that task's own releases, `tid << 1` when it came first.
static STOPPED: AtomicU64 = AtomicU64::new(0);

/// The exit hook of `tid` has run its releases (writeback, devices, display).
pub(crate) fn note_released(tid: u32) {
    RELEASED.store(tid, Ordering::Release);
}

/// The exit hook of `tid` has stopped the wheels it commanded.
/// A TID is never reused while its hook runs, so a match is this task's own releases.
pub(crate) fn note_stopped(tid: u32) {
    let late = RELEASED.load(Ordering::Acquire) == tid;
    STOPPED.store(((tid as u64) << 1) | late as u64, Ordering::Release);
}

fn commander(_: usize) {
    let me = azos_sched::current_task_tid();
    let done = azos_syscall::motor_host::wheel_speed(WHEEL, me, 30);
    let noted = matches!(done, Ok((rc, _)) if rc >= 0) && azos_syscall::motor_commander::commander(WHEEL) == me;
    if !noted {
        azos_records::kprintln!("# cmdr-probe: wheel_speed={:?} commander={} halted={} estop={}",
            done, azos_syscall::motor_commander::commander(WHEEL), azos_robot::motor::motor_halted(),
            azos_behavior::safety::estop_is_active());
    }
    NOTED.store(noted, Ordering::Release);
    TID.store(me, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn motor_commander_exit_stops_its_wheels() {
        if !azos_limits::MOTOR_COMMANDER_EXIT_STOP {
            return Err("Kconfig MOTOR_COMMANDER_EXIT_STOP is off in this build");
        }
        azos_sched::task_create_affinity("cmdr-probe", commander, 0, PROBE_PRIO, 1);
        crate::ktest::wait("the commander probe never ran", || TID.load(Ordering::Acquire) != 0)?;
        let tid = TID.load(Ordering::Acquire);
        if !NOTED.load(Ordering::Acquire) {
            crate::smokes::wheel_guard::wheel_is_free(WHEEL)?;
            return Err("the probe's 30 % command named no commander (refused, or it skipped the typed op's path)");
        }
        crate::ktest::wait("the commander's exit never took its wheel", || {
            azos_syscall::motor_commander::last_exit_stop().0 == tid
        })?;
        crate::ktest::wait("the commander's exit hook never noted its stop", || {
            STOPPED.load(Ordering::Acquire) >> 1 == tid as u64
        })?;
        let (_, stopped) = azos_syscall::motor_commander::last_exit_stop();
        if azos_syscall::motor_commander::commander(WHEEL) == tid {
            Err("the dead task still commands the wheel")
        } else if stopped & (1 << WHEEL) == 0 {
            Err("the dead commander's wheel was not set to duty 0")
        } else if STOPPED.load(Ordering::Acquire) & 1 != 0 {
            Err("the dead commander's wheel was stopped after its releases, not first")
        } else {
            Ok(())
        }
    }
}

static CMD_TID: AtomicU32 = AtomicU32::new(0);
static CMD_TAKEN: AtomicBool = AtomicBool::new(false);

fn drivetrain_commander(_: usize) {
    let me = azos_sched::current_task_tid();
    let taken = azos_syscall::motor_host::drivetrain_command(40, 40, me).is_ok()
        && azos_syscall::motor_commander::commander(WHEEL) == me;
    CMD_TAKEN.store(taken, Ordering::Release);
    CMD_TID.store(me, Ordering::Release);
}

// Canary `commander-exit-nostop-canary`: nothing is stopped, the 40 % command stands, `not ok`.
azos_ktest::ktest_late! {
    fn a_dead_engines_drivetrain_command_is_stopped_and_the_loop_runs() {
        if !azos_limits::MOTOR_COMMANDER_EXIT_STOP {
            return Err("Kconfig MOTOR_COMMANDER_EXIT_STOP is off in this build");
        }
        azos_sched::task_create("cmd-probe", drivetrain_commander, 0, PROBE_PRIO);
        crate::ktest::wait("the drivetrain probe never ran", || CMD_TID.load(Ordering::Acquire) != 0)?;
        let tid = CMD_TID.load(Ordering::Acquire);
        if !CMD_TAKEN.load(Ordering::Acquire) {
            return Err("the probe's drivetrain command was refused or named no commander");
        }
        crate::ktest::wait("the probe's exit never took its wheels", || {
            azos_syscall::motor_commander::last_exit_stop().0 == tid
        })?;
        let cmd = azos_robot::motor_cmd_read();
        if (cmd.speed_l, cmd.speed_r) != (0, 0) {
            return Err("the dead engine's drivetrain command still stands");
        }
        let beat = azos_actuation::watchdog::CONTROL_HEARTBEAT.load(Ordering::Relaxed);
        crate::ktest::wait("the drivetrain's effect loop stopped after the engine died", || {
            azos_actuation::watchdog::CONTROL_HEARTBEAT.load(Ordering::Relaxed) != beat
        })
    }
}
