// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! QuadX loop: sticks, failsafes, mixer, ESC outputs.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_actuation::{estop, fault_stop, watchdog};
use azos_records::kprintln;
use azos_time::TIMER_FREQ;

/// Iterations finished, armed or not. A contained panic's period stays visible here.
pub static FLIGHT_TICKS: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn flight_ticks() -> u32 {
    FLIGHT_TICKS.load(Ordering::Relaxed)
}

/// `PANIC_POLICY_CONTAIN`: no reset, and the drone lands as for any other cause.
struct ContainedPanics {
    /// Last `contained_count()` this task has handled.
    seen: u32,
}

impl ContainedPanics {
    fn new() -> Self {
        Self { seen: azos_common::panic_policy::contained_count() }
    }

    fn tick(&mut self) {
        let count = azos_common::panic_policy::contained_count();
        if !azos_limits::PANIC_POLICY_CONTAIN || count == self.seen {
            return;
        }
        self.seen = count;
        if !azos_flight::is_armed() {
            azos_records::kerr!("[FLIGHT] contained kernel panic #{}: not armed, nothing to land", count);
            return;
        }
        azos_records::kerr!("[FLIGHT] contained kernel panic #{}: landing asked for", count);
        estop::request_land();
        let _ = azos_behavior::logger::log_safety_violation_durable(
            azos_behavior::logger::SAFETY_LANDING, azos_behavior::landing::LandCause::ContainedPanic as u8, count);
    }
}

/// While `asserted`, disarm, cut the ESCs, and latch `Held::FlightFailsafe` on that edge. Drop the edge when it clears.
/// The record wakes the flusher and does not wait: this loop is hard real-time.
fn failsafe_disarm(asserted: bool) {
    if asserted {
        azos_flight::flight_disarm();
        azos_robot_drivers::esc::esc_disarm();
    }
    latch_failsafe(asserted);
}

fn latch_failsafe(asserted: bool) {
    use azos_actuation::estop::Held;
    if Held::FlightFailsafe.stop(asserted, 0) == Some(true) {
        let _ = azos_behavior::logger::log_safety_violation_durable(
            azos_behavior::logger::SAFETY_ESTOP, Held::FlightFailsafe.action(), 0);
    }
}

/// How long the cancel gesture is held.
const LAND_CANCEL_HOLD_MS: u64 = 1_000;

/// How long a fresh link and matching sticks are seen before the pilot takes back a landing the lost link started.
const LINK_BACK_MS: u64 = 500;

/// The ESCs of a flight that is over. A zero an armed ESC refused is not left standing: they are disarmed, which asks again through the holding write. The flight is disarmed already, so this cuts nothing a person or a crash did not.
/// An ESC that refuses both is asked again on every tick, and the first refusal takes the e-stop.
fn zero_escs() {
    let refused = !azos_robot_drivers::esc::esc_zero_or_disarm(4);
    if azos_robot_drivers::esc::esc_refusal_is_new(refused) {
        azos_records::kerr!("[FLIGHT] an ESC refused its zero and its disarm: e-stop");
        latch_failsafe(true);
    }
}

/// Bring an armed vehicle down in `mode`. `false`: it never left the ground, so it is disarmed instead.
fn come_down(mode: azos_flight::FlightMode) -> bool {
    if !azos_behavior::landing::descends(azos_flight::is_airborne()) {
        azos_records::kerr!("[FLIGHT] still on the ground: disarm");
        azos_flight::flight_disarm();
        azos_robot_drivers::esc::esc_disarm();
        return false;
    }
    azos_flight::set_flight_mode(mode);
    true
}

/// Full travel of a roll or pitch stick, and the most any target may lean the vehicle, both axes together.
const STICK_LEAN_CDEG: i32 = azos_limits::DRONE_STICK_LEAN_DEG as i32 * 100;
const _: () = assert!(
    azos_limits::DRONE_STICK_LEAN_DEG + 5 <= azos_limits::DRONE_TILT_LAND_DEG,
    "DRONE_STICK_LEAN_DEG must stay 5 degrees under DRONE_TILT_LAND_DEG: a stick could ask for a lean that lands the drone");

/// The least throttle a companion flies an airborne drone with. No more than the landing's, or it could not bring the drone down.
const COMPANION_FLOOR: u16 = azos_limits::DRONE_COMPANION_THROTTLE_PCT as u16 * 10;
const _: () = assert!(COMPANION_FLOOR >= azos_flight::STEER_THROTTLE && COMPANION_FLOOR > azos_flight::failsafe::LEFT_GROUND_THROTTLE && COMPANION_FLOOR <= azos_flight::LAND_THROTTLE,
    "DRONE_COMPANION_THROTTLE_PCT must hold the attitude, leave the ground's range and not pass the landing's throttle");

/// The rates from the IMU's own hard real-time task, while they are fresh. The fusion reads the same chip, and then the barometer, the GPS and the rangefinders: it can stand still alone.
fn imu_task_rates() -> Option<[i32; 3]> {
    let imu = &azos_robot_sensors::IMU_SENSOR;
    let sample = imu.latest()?;
    // The clock after the sample: one taken since the top of the tick is not from the future.
    let now_ns = azos_time::vdso_ns(azos_time::now());
    if !azos_abi::sensor_sample::sample_is_fresh_ns(sample.acq_ns, now_ns, azos_flight::ATTITUDE_STALE_US * 1_000) {
        return None;
    }
    let rate = |axis: usize| azos_drv_base::sensors::value(imu.channels(), &sample, 3 + axis).map(|v| v as i32);
    Some([rate(0)?, rate(1)?, rate(2)?])
}

/// Wakes on a 1 kHz timer. `dt_us` is still clock time, so the sleep only sets the sample rate.
pub fn flight_control_task(_: usize) {
    /// Sole publisher for `CH_RC_INPUT`. Static: a transactional restart re-enters without dropping locals, and the channel refuses a second handle.
    static RC_TX: azos_sync::SpinLock<Option<azos_channel::Publisher<'static, RcInput>>> =
        azos_sync::SpinLock::new(None);

    /// Stamp of the sample last published: the loop publishes a frame once.
    static RC_PUBLISHED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

    use azos_flight::*;
    use azos_ahrs::{CH_ATTITUDE, CH_IMU};

    /// The stick sample is no older than this to count in the cancel gesture.
    const RC_FRESH_US: u64 = 200_000;
    /// Design rate, 1 kHz. The tickless grid wakes slower than this.
    const FLIGHT_TICK_INTERVAL: u64 = TIMER_FREQ / 1000;
    #[inline]
    fn flight_tick_sleep() {
        let dl = azos_time::now() + FLIGHT_TICK_INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
    }

    kprintln!("[FLIGHT] Phase J+K: flight controller starting (QuadX, cascaded PID)");

    let mut pid = FlightPid::new();
    let mut last_time = azos_time::now();
    let mut contained = ContainedPanics::new();
    let mut pilot_disarm = StickDisarm::default();
    // The mode before a landing, and how far the pilot's cancel has come.
    let mut land_prior: Option<FlightMode> = None;
    // The landing under way began with a lost RC link: a fresh link may end it.
    let mut link_landing = false;
    let mut cancel = azos_actuation::liveness::Cancel::default();

    loop {
        azos_sched::rt::stop_turn();
        FLIGHT_TICKS.fetch_add(1, Ordering::Relaxed);
        watchdog::ran_here(azos_actuation::liveness::Loop::Flight);
        watchdog::FLIGHT_HEARTBEAT.fetch_add(1, Ordering::Relaxed);
        // The timer judges this loop, and calls a stalled wheel loop a landing, only while the ESCs are armed: this loop runs on every robot, wheels only included.
        // Read once: a throttle is written only in a tick that published "armed", so a loop that dies right after an arm is judged.
        let armed = azos_flight::is_armed();
        // Before anything that may leave this tick: a person's stop does not wait for the enforcement task, which may be dead.
        #[cfg(feature = "rc-input")]
        crate::enforce::rc_kill(azos_time::now());
        fault_stop::set_drone(azos_behavior::landing::is_drone());
        watchdog::FLIGHT_ARMED.store(armed, Ordering::Release);
        if !armed {
            estop::land_clear();
            fault_stop::landed();
        }
        // The timer found the wheel loops dead and this loop alive, or a task found a cause to come down: land, with the ESCs up. Each records its own cause.
        if (estop::take_land_request() || fault_stop::waiting()) && armed && azos_flight::flight_mode() != azos_flight::FlightMode::Land {
            azos_records::kerr!("[FLIGHT] landing asked for: Land");
            let prior = azos_flight::flight_mode();
            if !come_down(azos_flight::FlightMode::Land) {
                flight_tick_sleep();
                continue;
            }
            land_prior = Some(prior);
        }
        if armed && azos_flight::flight_mode() != azos_flight::FlightMode::Land {
            azos_actuation::estop::land_clear();
        }
        if !armed || azos_flight::flight_mode() != azos_flight::FlightMode::Land || !estop::landing() {
            land_prior = None;
            link_landing = false;
            cancel = azos_actuation::liveness::Cancel::default();
        }
        // The pilot may end a landing once the loops have been calm long enough: a deliberate gesture on a fresh link, held, arms the cancel. A landing a lost RC link started ends with a fresh link held for a moment. Either way the controls change hands when the sticks are back at centre with the throttle where the landing holds it; until then the landing goes on.
        let calm_since = azos_actuation::estop::ground_calm_since().filter(|_| azos_limits::ESTOP_LAND_CALM_MS != 0);
        // Not one a fault of the machine asked for: that one ends on the ground, or with a person's stop.
        let hand_back = match (land_prior.filter(|_| !fault_stop::waiting()), link_landing, calm_since) {
            (Some(prior), true, _) => Some((prior, None)),
            (Some(prior), false, Some(calm_since)) => Some((prior, Some(calm_since))),
            _ => None,
        };
        match hand_back {
            Some((prior, stall_calm)) => {
                let pilot_now = azos_time::now();
                let rc = CH_RC_INPUT.read().val;
                let (roll, pitch, yaw) = (rc.channel_signed(RC_CH_ROLL), rc.channel_signed(RC_CH_PITCH), rc.channel_signed(RC_CH_YAW));
                let calm_ticks = azos_time::TIMER_FREQ.saturating_mul(azos_limits::ESTOP_LAND_CALM_MS as u64) / 1_000;
                let sticks = azos_actuation::liveness::Pilot {
                    calm: stall_calm.map_or(true, |since| azos_actuation::liveness::calm_enough(since, pilot_now, calm_ticks)),
                    fresh: !rc.failsafe && CH_RC_INPUT.age_us(pilot_now, azos_time::TIMER_FREQ) < RC_FRESH_US,
                    gesture: stall_calm.is_none() || azos_actuation::liveness::land_cancel_sticks(roll, pitch, yaw),
                    matched: sticks_match(roll, pitch, yaw, rc.channel_unsigned(RC_CH_THROTTLE) as i32, LAND_THROTTLE as i32),
                };
                let hold_ms = if stall_calm.is_none() { LINK_BACK_MS } else { LAND_CANCEL_HOLD_MS };
                let (next, hand_over) = azos_actuation::liveness::cancel_step(cancel, sticks, pilot_now, azos_time::TIMER_FREQ / 1_000 * hold_ms);
                cancel = next;
                if hand_over {
                    azos_records::kerr!("[FLIGHT] landing cancelled by the pilot");
                    // Before the mode: a stall between the two asks for a landing of its own.
                    azos_actuation::estop::land_clear();
                    azos_flight::set_flight_mode(azos_flight::handback_mode(prior));
                    land_prior = None;
                }
            }
            None => cancel = azos_actuation::liveness::Cancel::default(),
        }
        // Before the sticks, the attitude and the mixer: a throttle computed from them is written under this number or retracted.
        let permit = azos_common::order::Permit::at(estop::estop_arming());
        let now = azos_time::now();
        contained.tick();
        let dt_ticks = now.wrapping_sub(last_time);
        let dt_us = (dt_ticks * 1_000_000 / TIMER_FREQ) as u32;
        last_time = now;

        if dt_us == 0 || dt_us > 1_000_000 {
            flight_tick_sleep();
            continue;
        }

        let taken_at = azos_robot_drivers::rc::rc_last_update();
        if let Some((channels, failsafe)) = azos_robot_drivers::rc::rc_read() {
            if let Some(stamp) = rc_publish_step(&RC_PUBLISHED, failsafe, azos_robot_drivers::rc::rc_frames_seen(), taken_at, now) {
                let rc = RcInput {
                    channels,
                    rssi: 100,
                    failsafe,
                };
                RC_TX
                    .lock()
                    .get_or_insert_with(|| CH_RC_INPUT.publisher().expect("CH_RC_INPUT: second publisher"))
                    .publish(rc, stamp);
            }
        }

        if !armed {
            // A flight failure ends with the flight: the latch it took waits for the operator, the source does not hold the release back.
            failsafe_disarm(false);
            // Drop a handoff left over from the flight that just ended.
            azos_behavior::link_watch::flight_handoff_clear();
            zero_escs();
            flight_tick_sleep();
            continue;
        }

        // The latch can close after arm. The flight ends with it: the release leaves a disarmed vehicle.
        if stopped_under(azos_behavior::safety::estop_is_active(), azos_robot_drivers::esc::esc_is_armed()) {
            flight_disarm();
            zero_escs();
            flight_tick_sleep();
            continue;
        }

        // Until the first publish, `age` is `u64::MAX`. `overflow-checks` aborts on `age * 1_000_000`.
        // `CH_RC_INPUT` is published only when `rc_read` returns `Some`. `RcMode::Sbus` returns `None`.
        let att_age = CH_ATTITUDE.age_us(now, TIMER_FREQ);
        let rc_age = CH_RC_INPUT.age_us(now, TIMER_FREQ);
        let srv_age = CH_FLIGHT_TARGET.age_us(now, TIMER_FREQ);

        // A lost companion link holds a server-driven flight, then lands it. Motors stay up until the ground or an e-stop.
        let held = azos_behavior::link_watch::flight_handoff_since().map(|t| now.wrapping_sub(t));
        let fs = flight_failsafe(att_age, rc_age, srv_age, server_driven(), held, TIMER_FREQ);
        match fs {
            FailsafeAction::Disarm => {
                azos_records::kerr!("[FLIGHT] FAILSAFE: Disarm (critical failure)");
                failsafe_disarm(true);
                flight_tick_sleep();
                continue;
            }
            FailsafeAction::Land => {
                if flight_mode() != FlightMode::Land {
                    azos_records::kerr!("[FLIGHT] FAILSAFE: Land (attitude or companion loss)");
                    let prior = flight_mode();
                    if !come_down(FlightMode::Land) {
                        flight_tick_sleep();
                        continue;
                    }
                    land_prior = Some(prior);
                    azos_actuation::estop::request_land();
                }
            }
            FailsafeAction::RTL => {
                if flight_mode() != FlightMode::RTL && flight_mode() != FlightMode::Land {
                    // The tree has no home position to return to: the vehicle comes down, and the pilot may take it back once the link is.
                    azos_records::kerr!("[FLIGHT] FAILSAFE: RC link loss, no home position: Land");
                    let prior = flight_mode();
                    if !come_down(FlightMode::Land) {
                        flight_tick_sleep();
                        continue;
                    }
                    land_prior = Some(prior);
                    link_landing = true;
                    azos_actuation::estop::request_land();
                }
            }
            FailsafeAction::PosHold => {
                if flight_mode() == FlightMode::Auto {
                    set_flight_mode(FlightMode::PosHold);
                }
            }
            FailsafeAction::None => {}
        }

        // While the kernel or the companion flies, the pilot's low stick is not the throttle: a person's stop ends that flight.
        let mode = flight_mode();
        let sticks_fly = matches!(mode, FlightMode::Manual | FlightMode::Stabilize | FlightMode::AltHold);
        let sticks = CH_RC_INPUT.read().val;
        let asked = sticks_fly && rc_link_usable(Some(rc_age), ARM_LINK_US)
            && sticks_ask_disarm(sticks.channel_unsigned(RC_CH_THROTTLE), sticks.channel_signed(RC_CH_YAW));
        if pilot_disarm.step(asked, now, TIMER_FREQ) {
            azos_records::kwarn!("[FLIGHT] the pilot held the disarm sticks: disarm");
            flight_disarm();
            azos_robot_drivers::esc::esc_disarm();
            flight_tick_sleep();
            continue;
        }

        let target = match mode {
            FlightMode::Manual | FlightMode::Stabilize | FlightMode::AltHold => {
                let rc = CH_RC_INPUT.read().val;
                rc_to_target(&rc, STICK_LEAN_CDEG)
            }
            FlightMode::Auto | FlightMode::PosHold => {
                let asked = CH_FLIGHT_TARGET.read().val;
                note_throttle(asked.throttle);
                FlightTarget { throttle: companion_throttle(asked.throttle, is_airborne(), COMPANION_FLOOR), ..asked }
            }
            FlightMode::RTL | FlightMode::Land => {
                // Level attitude. Land holds a lower throttle than RTL.
                FlightTarget {
                    roll_cdeg: 0,
                    pitch_cdeg: 0,
                    yaw_rate_mdps: 0,
                    throttle: if mode == FlightMode::Land { LAND_THROTTLE } else { RTL_THROTTLE },
                    alt_mm: 0,
                }
            }
            FlightMode::Disarmed => {
                FlightTarget::new()
            }
        };

        note_throttle(target.throttle);
        // Whoever asks, sticks or companion.
        let [roll_cdeg, pitch_cdeg] = azos_flight_math::trig::lean_capped(target.roll_cdeg, target.pitch_cdeg, STICK_LEAN_CDEG);

        // Only the sticks may ask for a correction that adds lift: whatever else flies the vehicle can then bring it down.
        let ask = Ask { lean_cdeg: [roll_cdeg, pitch_cdeg], yaw_rate_mdps: target.yaw_rate_mdps, throttle: target.throttle, keep_thrust: !sticks_fly };
        let held = if att_age <= ATTITUDE_STALE_US {
            let att = CH_ATTITUDE.read().val;
            Held { lean_cdeg: Some([att.roll_cdeg, att.pitch_cdeg]), gyro_mdps: Some(CH_IMU.read().val.gyro_mdps) }
        } else {
            // One task publishes both channels: with the angle, its gyro is old too.
            Held { lean_cdeg: None, gyro_mdps: imu_task_rates() }
        };
        let mix = steer(&mut pid, FRAME, mixer_floor(), ask, held, dt_us);

        // An ESC that refused its throttle (wheel channel, or the effect gate) means this tick cannot command that motor.
        let refused = throttle_all(mix.count, |i| azos_robot_drivers::esc::esc_set_throttle_at(i, mix.motors[i as usize], permit));
        // A stop or a disarm that landed in this tick refuses it too: the next tick ends that flight.
        let failed = refusal_is_failure(refused.is_some() && is_armed(), estop::estop_is_active(), permit.holds(estop::estop_arming()));
        let lands = failed && azos_behavior::landing::refused_throttle(azos_flight::is_airborne()) == azos_behavior::landing::Answer::Land;
        if let (Some(i), true) = (refused, failed) {
            if !lands {
                azos_records::kerr!("[FLIGHT] FAILSAFE: ESC {} refused its throttle, Disarm", i);
            } else if fault_stop::stop(fault_stop::Fault {
                source: estop::Held::FlightFailsafe.action(), detail: i as u32 + 1, durable: true,
            }).is_new() {
                azos_records::kerr!("[FLIGHT] FAILSAFE: ESC {} refused its throttle in the air, Land", i);
            }
        }
        failsafe_disarm(failed && !lands);

        flight_tick_sleep();
    }
}
