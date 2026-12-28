// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel RT motor task, and the wheel write it goes through.

use azos_actuation::{held, held_op, kind::KIND_MOTOR, liveness::Loop};
use core::sync::atomic::Ordering;
use azos_records::kprintln;

use crate::txn::{txn_arm, txn_note_tick_complete};
use crate::watchdog::CONTROL_HEARTBEAT;

/// Nominal 1 kHz tick. PID, the watchdog, and the envelope use CLINT time. `encoder_tick` scales with how often this runs.
const RT_MOTOR_TICK_INTERVAL: u64 = azos_time::TIMER_FREQ / 1000;

/// Kernel wheel write. Smoke duty comes from the write itself: two writers share each channel, and this loop rewrites both wheels every tick.
#[inline]
fn control_apply_wheel(permit: azos_common::order::Permit, id: u32, dir: azos_robot::MotorDir, speed_pct: u32) {
    let (dir, speed_pct) = control_command(id, dir, speed_pct);
    let (_rc, _applied) = azos_robot::motor::motor_set_reporting_at(permit, id, dir, speed_pct);
    #[cfg(feature = "actuation-smoke")]
    actsmoke_kernel_apply(id, _applied);
}

/// The computed command, or the wheel's safe state at duty 0 while `azos_actuation::held` after a missed deadline.
/// The hold outlasts every stop and lifts only with the operator's release. Writing the command again each tick would undo the safe-state drive.
pub fn control_command(id: u32, dir: azos_robot::MotorDir, speed_pct: u32) -> (azos_robot::MotorDir, u32) {
    match held_op(KIND_MOTOR, id) {
        Some(op) if azos_syscall::motor_host::rests_at_brake(op) => (azos_robot::MotorDir::Brake, 0),
        Some(_) => (azos_robot::MotorDir::Coast, 0),
        None => (dir, speed_pct),
    }
}

/// The direction in which wheel `id` rests now: Coast, unless it is held at its brake.
fn rest(id: u32) -> azos_robot::MotorDir {
    control_command(id, azos_robot::MotorDir::Coast, 0).0
}

/// The wheels held at their brake, a bit each.
fn braked() -> u32 {
    (0..2).filter(|&id| rest(id) == azos_robot::MotorDir::Brake).fold(0, |all, id| all | (1 << id))
}

/// Log the applied duty only when it changes. A line every tick floods the UART and shifts the measurement.
#[cfg(feature = "actuation-smoke")]
fn actsmoke_kernel_apply(id: u32, applied: Option<u32>) {
    use core::sync::atomic::{AtomicI32, Ordering as O};
    static LAST: [AtomicI32; 2] = [AtomicI32::new(-2), AtomicI32::new(-2)];
    let v = applied.map(|d| d as i32).unwrap_or(-1);
    if let Some(slot) = LAST.get(id as usize) {
        if slot.swap(v, O::Relaxed) != v {
            kprintln!("[ACTSMOKE] kernel motor id={} duty={}", id, v);
        }
    }
}

/// Set by [`request_canary_panic`]. `rt_motor_task` panics on its next tick.
#[cfg(feature = "rt-panic-canary-safety")]
static CANARY_PANIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// RT7 canary (`rt-panic-canary-safety`): make rt-motor panic on its next tick.
#[cfg(feature = "rt-panic-canary-safety")]
pub fn request_canary_panic() {
    CANARY_PANIC.store(true, Ordering::Release);
}

/// One `SAFETY_RT_WATCHDOG` repeats record (and console line) at most per window. 5 s under `rtwd-window-smoke`.
/// While set, [`rt_motor_task`] makes no pass, as a wheel loop that hangs.
#[cfg(feature = "loop-stall-smoke")]
pub static STALLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

const RT_WD_WINDOW_S: u64 = if cfg!(feature = "rtwd-window-smoke") { 5 } else { 60 };

/// `SAFETY_RT_WATCHDOG` for one transition. SAFE STOP is flushed before return: the motors are already stopped, and a reset often follows. Clear and repeats go through the ring, so this loop does not wait on the block device.
/// `rtwd-record-canary` (gate canary) prints and does not record.
fn rt_watchdog_report(action: u8, detail: u32) {
    use azos_behavior::logger as log;
    match action {
        log::RTWD_ACTION_STOP =>
            azos_records::kwarn!("[RT-MOTOR] Watchdog! No command >500 ms → SAFE STOP"),
        log::RTWD_ACTION_CLEAR =>
            azos_records::kwarn!("[RT-MOTOR] Watchdog cleared — resuming"),
        _ => {
            let (n, stopped) = log::rtwd_repeats_from_detail(detail);
            azos_records::kwarn!(
                "[RT-MOTOR] Watchdog: {} repeat(s) in the last {} s (SAFE STOP / cleared transitions); now {}",
                n, RT_WD_WINDOW_S, if stopped { "SAFE STOP" } else { "running" });
        }
    }
    if cfg!(feature = "rtwd-record-canary") {
        return;
    }
    if action == log::RTWD_ACTION_STOP {
        let _ = log::log_safety_violation_durable(log::SAFETY_RT_WATCHDOG, action, detail);
    } else {
        log::log_safety_violation(log::SAFETY_RT_WATCHDOG, action, detail);
    }
}

pub fn rt_motor_task(_: usize) {
    // A recoverable (misaligned) fault mid-tick restarts here: safe-stop, then continue, rather than halting the kernel.
    // The reset SP is the clean pre-prologue stack top, so each restart runs the prologue once and does not leak a frame. The abort budget bounds a fault that keeps coming back.
    txn_arm(
        azos_sched::current_task_stack_top(),
        rt_motor_task as fn(usize) as usize,
    );
    kprintln!("[RT-MOTOR] Starting (watchdog timeout=500 ms, PID velocity control)");
    let mut safe_mode = false;
    // Wheels that refused the safe stop, a bit each.
    let mut turning = 0;
    let mut wd_reports = azos_behavior::logger::RtWatchdogReports::new(
        azos_time::now(), RT_WD_WINDOW_S * azos_time::TIMER_FREQ);
    // Edge-triggered. A command that stays over the cap logs once.
    let mut envelope_clamping = false;

    const MOTOR_ID_LEFT: u32 = 0;
    const MOTOR_ID_RIGHT: u32 = 1;

    let mut seen_arming = azos_robot::motor_arming();
    // A stop, or its release, holds both wheels at 0 under a manual override until both sticks are neutral: from boot, across a stop or a containment, and after the signed release. The companion's own zeros never do: the sticks stay above the engine.
    let mut sticks_held = true;
    loop {
        azos_sched::rt::stop_turn();
        #[cfg(feature = "loop-stall-smoke")]
        while STALLED.load(Ordering::Acquire) {
            azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + RT_MOTOR_TICK_INTERVAL));
        }
        // Before the command, the sticks and the halt query: every wheel write of this tick is retracted if a stop and its signed release land after it.
        let arming = azos_robot::motor_arming();
        let permit = azos_common::order::Permit::at(arming);
        // The integral and the previous output of a loop that ran under a latch, or across a stop, must not drive the wheel at the release.
        if arming != seen_arming || azos_behavior::safety::estop_is_active() {
            azos_drv_actuator::motor_pid::motor_pid_reset();
            seen_arming = arming;
            sticks_held = true;
        }
        if azos_robot::motor_halted() {
            sticks_held = true;
        }
        let now = azos_time::now();
        let rc = crate::enforce::rc_override(now).map(|sticks| {
            let (cmd, held) = azos_robot::motor_cmd::rc_after_release(sticks, sticks_held);
            sticks_held = held;
            cmd
        });
        let fired = rc.is_none() && azos_robot::motor_watchdog_fired();

        if fired && !safe_mode {
            turning = azos_robot::motor_rest_wheels(crate::actuation::WHEELS, rest);
            azos_drv_actuator::motor_pid::motor_pid_reset();
            // After the stop. The record is durable, and its flush must not sit between the watchdog and the motors.
            if let Some((action, detail)) = wd_reports.stop() {
                rt_watchdog_report(action, detail);
            }
            if turning != 0 {
                azos_records::kerr!("[RT-MOTOR] SAFE STOP refused by wheels {:#x}: asked again on every tick", turning);
            }
            safe_mode = true;
        } else if fired {
            // Safe mode writes only to a wheel that has not stopped yet. Without the recap, a per-wheel hold would keep its duty after the stop.
            turning = azos_robot::motor_rest_wheels(turning, rest);
            azos_robot::motor::motor_recap();
        } else {
            if safe_mode {
                if let Some((action, detail)) = wd_reports.clear() {
                    rt_watchdog_report(action, detail);
                }
                safe_mode = false;
            }
            let mut cmd = match rc {
                Some((l, r)) => azos_robot::MotorCmd { speed_l: l, speed_r: r },
                None => azos_robot::motor_cmd_read(),
            };
            if rc.is_some() || azos_robot::motor_cmd_is_valid() {
                let cap = crate::enforce::l0_cap(now);
                cmd.speed_l = cmd.speed_l.clamp(-cap, cap);
                cmd.speed_r = cmd.speed_r.clamp(-cap, cap);
                // Hard e-stop and the per-type speed cap, on magnitude. Sensor-reactive L0 does not apply those.
                // Other `motor_set` callers, including the syscall, skip this. The gate inside `motor_set` is what makes the limit unavoidable.
                let (env_l, env_r) = azos_behavior::safety::motor_envelope(
                    cmd.speed_l, cmd.speed_r);

                // Compared with the command that was asked for: e-stop, per-type cap, low-confidence cap, or degrade level.
                let clamped = env_l != cmd.speed_l || env_r != cmd.speed_r;
                if clamped && !envelope_clamping {
                    azos_records::kwarn!(
                        "[ENVELOPE] refused: asked ({},{}) applied ({},{})",
                        cmd.speed_l, cmd.speed_r, env_l, env_r
                    );
                    // The console line is gone after reboot. One record per clamp, not one per tick.
                    azos_behavior::logger::log_safety_violation(
                        azos_behavior::logger::SAFETY_ENVELOPE_REFUSED, 0,
                        ((cmd.speed_l as u16 as u32) << 16) | (env_l as u16 as u32));
                    envelope_clamping = true;
                } else if !clamped && envelope_clamping {
                    azos_records::kwarn!("[ENVELOPE] within bounds again");
                    azos_behavior::logger::log_safety_violation(
                        azos_behavior::logger::SAFETY_ENVELOPE_REFUSED, 1,
                        ((cmd.speed_l as u16 as u32) << 16) | (env_l as u16 as u32));
                    envelope_clamping = false;
                }

                cmd.speed_l = env_l;
                cmd.speed_r = env_r;
                // A held wheel is zeroed here too, so its encoder and PID target stay at 0. Lifting the hold releases no windup.
                if held(KIND_MOTOR, MOTOR_ID_LEFT) {
                    cmd.speed_l = 0;
                }
                if held(KIND_MOTOR, MOTOR_ID_RIGHT) {
                    cmd.speed_r = 0;
                }

                azos_robot::encoder_tick(cmd.speed_l, cmd.speed_r, azos_time::now());

                if azos_drv_actuator::motor_pid::motor_pid_enabled() {
                    // Target is the command, in ticks/s.
                    azos_drv_actuator::motor_pid::motor_pid_set_target(
                        cmd.speed_l as i16,
                        cmd.speed_r as i16,
                    );

                    let (ticks_l, ticks_r) = azos_robot::encoder_read();
                    let now = azos_time::now();
                    let (pwm_l, pwm_r) =
                        azos_drv_actuator::motor_pid::motor_pid_tick(ticks_l, ticks_r, now);

                    let (dir_l, spd_l) = if pwm_l >= 0 {
                        (azos_robot::MotorDir::Forward,  pwm_l as u32)
                    } else {
                        (azos_robot::MotorDir::Backward, (-pwm_l) as u32)
                    };
                    let (dir_r, spd_r) = if pwm_r >= 0 {
                        (azos_robot::MotorDir::Forward,  pwm_r as u32)
                    } else {
                        (azos_robot::MotorDir::Backward, (-pwm_r) as u32)
                    };
                    control_apply_wheel(permit, MOTOR_ID_LEFT, dir_l, spd_l);
                    control_apply_wheel(permit, MOTOR_ID_RIGHT, dir_r, spd_r);
                } else {
                    let (dir_l, spd_l) = if cmd.speed_l >= 0 {
                        (azos_robot::MotorDir::Forward,  cmd.speed_l as u32)
                    } else {
                        (azos_robot::MotorDir::Backward, (-cmd.speed_l) as u32)
                    };
                    let (dir_r, spd_r) = if cmd.speed_r >= 0 {
                        (azos_robot::MotorDir::Forward,  cmd.speed_r as u32)
                    } else {
                        (azos_robot::MotorDir::Backward, (-cmd.speed_r) as u32)
                    };
                    control_apply_wheel(permit, MOTOR_ID_LEFT, dir_l, spd_l);
                    control_apply_wheel(permit, MOTOR_ID_RIGHT, dir_r, spd_r);
                }
            }
        }

        // In every mode: a stop and a dying commander coast every wheel, and one on a slope would roll until the release.
        let _ = azos_robot::motor_rest_wheels(braked(), rest);

        // A finished iteration is this task's pulse. The timer ISR feeds the hardware watchdog only while this advances.
        crate::watchdog::ran_here(Loop::Wheels);
        CONTROL_HEARTBEAT.fetch_add(1, Ordering::Relaxed);
        azos_actuation::estop::say_stall();

        // canary: a panic in a safety task, at a point that holds no lock (no SpinLock, no Mutex, interrupts on), so the only containment check it fails is "a safety task".
        #[cfg(feature = "rt-panic-canary-safety")]
        if CANARY_PANIC.load(Ordering::Acquire) {
            panic!("rt-panic-canary: deliberate panic in rt-motor (a safety task)");
        }

        // Injected recoverable fault, at the same lock-free point `txn_try_rollback` requires. It restarts the task.
        #[cfg(feature = "ktest")]
        crate::txn::txn_take_injected();

        // A completed tick clears the restart streak. The abort budget counts consecutive restarts that made no progress.
        txn_note_tick_complete();

        // Sleep until the next 1 ms deadline, and program the hart timer when this deadline is the sooner one.
        // The heartbeat above still advances every iteration, inside the feeder's stall grace (40 ticks and 400 ms).
        let now = azos_time::now();
        if let Some((action, detail)) = wd_reports.tick(now, safe_mode) {
            rt_watchdog_report(action, detail);
        }
        let dl = now + RT_MOTOR_TICK_INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
    }
}
