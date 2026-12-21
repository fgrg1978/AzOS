// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! QuadX loop: sticks, failsafes, mixer, ESC outputs.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_records::kprintln;

/// Iterations finished, armed or not. A contained panic's period stays visible here.
pub static FLIGHT_TICKS: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn flight_ticks() -> u32 {
    FLIGHT_TICKS.load(Ordering::Relaxed)
}

/// `PANIC_POLICY_CONTAIN`: hold `Land` for `PANIC_CONTAIN_LAND_MS`, then disarm. No reset.
struct ContainedPanicLanding {
    /// Last `contained_count()` this task has handled.
    seen: u32,
    /// Tick time when Land began. `None` if not landing.
    since: Option<u64>,
}

impl ContainedPanicLanding {
    const LAND_TICKS: u64 = azos_limits::PANIC_CONTAIN_LAND_MS as u64
        * (azos_time::TIMER_FREQ / 1000);

    fn new() -> Self {
        Self { seen: azos_common::panic_policy::contained_count(), since: None }
    }

    /// Runs before the armed and e-stop exits, so a landing ends or is abandoned here.
    fn tick(&mut self, now: u64) {
        use azos_flight::{flight_disarm, flight_mode, is_armed, set_flight_mode, FlightMode};
        if !azos_limits::PANIC_POLICY_CONTAIN {
            return;
        }
        let count = azos_common::panic_policy::contained_count();
        if count != self.seen {
            self.seen = count;
            if !is_armed() {
                azos_records::kerr!("[FLIGHT] contained kernel panic #{}: not armed, nothing to land", count);
            } else if self.since.is_none() {
                azos_records::kerr!("[FLIGHT] contained kernel panic #{}: Land", count);
                set_flight_mode(FlightMode::Land);
                self.since = Some(now);
            } else {
                azos_records::kerr!("[FLIGHT] contained kernel panic #{}: already landing", count);
            }
        }
        let Some(t0) = self.since else { return };
        if !is_armed() {
            azos_records::kerr!("[FLIGHT] contained kernel panic: disarmed during Land");
            self.since = None;
        } else if now.wrapping_sub(t0) >= Self::LAND_TICKS {
            azos_records::kerr!("[FLIGHT] contained kernel panic: Land done after {} ms, Disarm",
                azos_limits::PANIC_CONTAIN_LAND_MS);
            flight_disarm();
            azos_robot_drivers::esc::esc_disarm();
            self.since = None;
        } else if flight_mode() != FlightMode::Land {
            // Land stays put. A mode change does not cut it short.
            set_flight_mode(FlightMode::Land);
        }
    }
}

/// While `asserted`, disarm, cut the ESCs, and latch `Held::FlightFailsafe` on that edge. Drop the edge when it clears.
/// The reason goes to the ring. This loop is hard real-time and cannot wait on a durable write.
fn failsafe_disarm(asserted: bool) {
    use azos_actuation::estop::Held;
    if asserted {
        azos_flight::flight_disarm();
        azos_robot_drivers::esc::esc_disarm();
    }
    if Held::FlightFailsafe.stop(asserted, 0) == Some(true) {
        azos_behavior::logger::log_safety_violation(
            azos_behavior::logger::SAFETY_ESTOP, Held::FlightFailsafe.action(), 0);
    }
}

/// Wakes on a 1 kHz timer. `dt_us` is still clock time, so the sleep only sets the sample rate.
pub fn flight_control_task(_: usize) {
    /// Sole publisher for `CH_RC_INPUT`. Static: a transactional restart re-enters without dropping locals, and the channel refuses a second handle.
    static RC_TX: azos_sync::SpinLock<Option<azos_channel::Publisher<'static, RcInput>>> =
        azos_sync::SpinLock::new(None);

    use azos_flight::*;
    use azos_ahrs::{CH_ATTITUDE, CH_IMU};

    /// Design rate, 1 kHz. The tickless grid wakes slower than this.
    const FLIGHT_TICK_INTERVAL: u64 = azos_time::TIMER_FREQ / 1000;
    #[inline]
    fn flight_tick_sleep() {
        let dl = azos_time::now() + FLIGHT_TICK_INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
    }

    kprintln!("[FLIGHT] Phase J+K: flight controller starting (QuadX, cascaded PID)");

    let mut pid = FlightPid::new();
    let frame = FrameType::QuadX;
    let mut last_time = azos_time::now();
    let mut contained = ContainedPanicLanding::new();

    loop {
        FLIGHT_TICKS.fetch_add(1, Ordering::Relaxed);
        let now = azos_time::now();
        contained.tick(now);
        let dt_ticks = now.wrapping_sub(last_time);
        let dt_us = (dt_ticks * 1_000_000 / azos_time::TIMER_FREQ) as u32;
        last_time = now;

        if dt_us == 0 || dt_us > 1_000_000 {
            flight_tick_sleep();
            continue;
        }

        if let Some((channels, failsafe)) = azos_robot_drivers::rc::rc_read() {
            // A failsafe frame is a lost link. Publishing it would refresh the age, so RTL would not fire and Stabilize would fly those sticks.
            if rc_frame_is_fresh_input(failsafe) {
                let rc = RcInput {
                    channels,
                    rssi: 100,
                    failsafe,
                };
                RC_TX
                    .lock()
                    .get_or_insert_with(|| CH_RC_INPUT.publisher().expect("CH_RC_INPUT: second publisher"))
                    .publish(rc, now);
            }
        }

        if !is_armed() {
            // Drop a handoff left over from the flight that just ended.
            azos_behavior::link_watch::flight_handoff_clear();
            for i in 0..4u8 {
                azos_robot_drivers::esc::esc_set_throttle(i, 0);
            }
            flight_tick_sleep();
            continue;
        }

        // The latch can close after arm, and `flight_arm` can power the ESCs again while it holds. Same `estop_is_active` the envelope reads.
        if azos_behavior::safety::estop_is_active() {
            for i in 0..4u8 {
                azos_robot_drivers::esc::esc_set_throttle(i, 0);
            }
            flight_tick_sleep();
            continue;
        }

        // Until the first publish, `age` is `u64::MAX`. `overflow-checks` aborts on `age * 1_000_000`.
        // `CH_RC_INPUT` is published only when `rc_read` returns `Some`. `RcMode::Sbus` returns `None`.
        let att_age = CH_ATTITUDE.age_us(now, azos_time::TIMER_FREQ);
        let rc_age = CH_RC_INPUT.age_us(now, azos_time::TIMER_FREQ);
        let srv_age = CH_FLIGHT_TARGET.age_us(now, azos_time::TIMER_FREQ);

        // A lost companion link holds a server-driven flight, then lands it. Motors stay up until the ground or an e-stop.
        let held = azos_behavior::link_watch::flight_handoff_since().map(|t| now.wrapping_sub(t));
        let server_driven = matches!(flight_mode(), FlightMode::Auto | FlightMode::PosHold);
        let fs = flight_failsafe(att_age, rc_age, srv_age, server_driven, held, azos_time::TIMER_FREQ);
        match fs {
            FailsafeAction::Disarm => {
                azos_records::kerr!("[FLIGHT] FAILSAFE: Disarm (critical failure)");
                failsafe_disarm(true);
                flight_tick_sleep();
                continue;
            }
            FailsafeAction::Land => {
                if flight_mode() != FlightMode::Land {
                    azos_records::kerr!("[FLIGHT] FAILSAFE: Land (attitude loss)");
                    set_flight_mode(FlightMode::Land);
                }
            }
            FailsafeAction::RTL => {
                if flight_mode() != FlightMode::RTL && flight_mode() != FlightMode::Land {
                    azos_records::kerr!("[FLIGHT] FAILSAFE: RTL (RC link loss)");
                    set_flight_mode(FlightMode::RTL);
                }
            }
            FailsafeAction::PosHold => {
                if flight_mode() == FlightMode::Auto {
                    set_flight_mode(FlightMode::PosHold);
                }
            }
            FailsafeAction::None => {}
        }

        let target = match flight_mode() {
            FlightMode::Manual | FlightMode::Stabilize | FlightMode::AltHold => {
                let rc = CH_RC_INPUT.read().val;
                rc_to_target(&rc)
            }
            FlightMode::Auto | FlightMode::PosHold => {
                CH_FLIGHT_TARGET.read().val
            }
            FlightMode::RTL | FlightMode::Land => {
                // Level attitude. Land holds a lower throttle than RTL.
                FlightTarget {
                    roll_cdeg: 0,
                    pitch_cdeg: 0,
                    yaw_rate_mdps: 0,
                    throttle: if flight_mode() == FlightMode::Land { 300 } else { 400 },
                    alt_mm: 0,
                }
            }
            FlightMode::Disarmed => {
                FlightTarget::new()
            }
        };

        let att = CH_ATTITUDE.read().val;
        let imu = CH_IMU.read().val;

        let roll_corr = pid.update_axis(
            target.roll_cdeg - att.roll_cdeg,
            imu.gyro_mdps[0],
            0, dt_us);
        let pitch_corr = pid.update_axis(
            target.pitch_cdeg - att.pitch_cdeg,
            imu.gyro_mdps[1],
            1, dt_us);
        let yaw_corr = pid.rate_pid[2].update(
            (target.yaw_rate_mdps as i64 - imu.gyro_mdps[2] as i64)
                .clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            dt_us);

        let mix = mixer_compute(frame, target.throttle as i32, roll_corr, pitch_corr, yaw_corr);

        // An ESC that refused its throttle (wheel channel, or the effect gate) means this tick cannot command that motor.
        let refused = (0..mix.count as u8).find(|&i| !azos_robot_drivers::esc::esc_set_throttle(i, mix.motors[i as usize]));
        if let Some(i) = refused {
            azos_records::kerr!("[FLIGHT] FAILSAFE: ESC {} refused its throttle, Disarm", i);
        }
        failsafe_disarm(refused.is_some());

        flight_tick_sleep();
    }
}
