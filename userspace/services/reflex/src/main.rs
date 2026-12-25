// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Obstacle reflex beside companion_client. Tilt stops the motors, then a close obstacle backs up, then a warning turns. Otherwise the companion drives.
//! It overrides the companion's commands when triggered, and works with the companion unreachable or its link down.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use sys::dev::{outcome, MotorCall, MotorClient, Regs, StopTaken};

#[path = "../../companion_client/src/stopask.rs"]
mod stopask;

const OBSTACLE_CRITICAL_MM: u16 = 150;
const OBSTACLE_WARNING_MM: u16 = 400;
const OBSTACLE_CLEAR_MM: u16 = 600;

/// Lateral acceleration, milli-g, about 45 degrees.
const TILT_ESTOP_MG: i32 = 700;

// `speed` is an unsigned percent and always drives forward. `motor_set` clamps with `speed_pct.min(100)`, so a sign-extended -30 (0xFFFF...E2) becomes 100.
// Direction is `drive`. `speed` is forward only, and `direction` is a fixed 50%.
const BACKUP_SPEED_PCT: u32 = 30;
const TURN_SPEED_PCT: u32 = 40;

const REFLEX_PERIOD_MS: u64 = 25; // 40 Hz. The companion loop is 20 Hz.
const BACKUP_DURATION_MS: u64 = 500;
const TURN_DURATION_MS: u64 = 400;
const ESTOP_HOLD_MS: u64 = 2000;

use sys::{SENSOR_INSTANCE_IMU, SENSOR_INSTANCE_RANGE};

/// Oldest sample still accepted: five periods of the stream rate, never under this floor. A read returns the newest sample, not a measurement taken during the call.
const SAMPLE_FLOOR_NS: u64 = 200_000_000;

fn fresh(acq_ns: u64, rate_hz: u32) -> bool {
    azos_abi::sensor_sample::sample_is_fresh_ns(
        acq_ns,
        sys::vdso_now_ns(),
        azos_abi::sensor_sample::max_age_ns(rate_hz, SAMPLE_FLOOR_NS),
    )
}

const MOTOR_LEFT: u64 = 0;
const MOTOR_RIGHT: u64 = 1;

struct ReflexSensors {
    range_front: u16,
    range_right: u16,
    accel_x_mg: i32,
    accel_y_mg: i32,
    accel_z_mg: i32,
}

impl ReflexSensors {
    fn new() -> Self {
        Self {
            range_front: u16::MAX, // clear until the first read
            range_right: u16::MAX,
            accel_x_mg: 0,
            accel_y_mg: 0,
            accel_z_mg: 1000, // upright, 1 g on Z
        }
    }

    fn read(&mut self) {
        let mut range_buf = [0u8; 4];
        // SAFETY: written once by `motor_caps_init` before this loop runs.
        if matches!(sys::dev::sensor_read(unsafe { CAP_RANGE }, &mut range_buf),
                    Ok(s) if s.len >= 4 && fresh(s.acq_ns, azos_limits::SENSOR_SLOW_HZ as u32)) {
            self.range_front = u16::from_le_bytes([range_buf[0], range_buf[1]]);
            self.range_right = u16::from_le_bytes([range_buf[2], range_buf[3]]);
        }

        let mut imu_buf = [0u8; 24];
        if matches!(sys::dev::sensor_read(unsafe { CAP_IMU }, &mut imu_buf),
                    Ok(s) if s.len >= 12 && fresh(s.acq_ns, azos_limits::SENSOR_IMU_HZ as u32)) {
            self.accel_x_mg = i32::from_le_bytes([
                imu_buf[0], imu_buf[1], imu_buf[2], imu_buf[3],
            ]);
            self.accel_y_mg = i32::from_le_bytes([
                imu_buf[4], imu_buf[5], imu_buf[6], imu_buf[7],
            ]);
            self.accel_z_mg = i32::from_le_bytes([
                imu_buf[8], imu_buf[9], imu_buf[10], imu_buf[11],
            ]);
        }
    }

    fn is_tilted(&self) -> bool {
        abs_i32(self.accel_x_mg) > TILT_ESTOP_MG
            || abs_i32(self.accel_y_mg) > TILT_ESTOP_MG
    }

    fn obstacle_front(&self) -> bool {
        self.range_front > 0 && self.range_front < OBSTACLE_WARNING_MM
    }

    fn obstacle_critical(&self) -> bool {
        self.range_front > 0 && self.range_front < OBSTACLE_CRITICAL_MM
    }

    fn front_clear(&self) -> bool {
        self.range_front == 0 || self.range_front >= OBSTACLE_CLEAR_MM
    }
}

fn abs_i32(v: i32) -> i32 {
    if v < 0 { -v } else { v }
}

/// Looked up once: the lookup is a syscall on the stop path. Nothing revokes these, so a live handle does not go stale.
/// `0` is `Cap::NULL` and is refused as stale, so check it before use.
static mut CAP_LEFT: sys::HandleWord = 0;
static mut CAP_RIGHT: sys::HandleWord = 0;

/// Sensor endpoints, looked up with the motors.
static mut CAP_RANGE: sys::HandleWord = 0;
static mut CAP_IMU: sys::HandleWord = 0;

/// `false` if a motor or sensor grant is missing. No fallback: a reflex that cannot stop the motors must not look like it is running.
fn motor_caps_init() -> bool {
    let l = sys::dev::lookup(sys::dev::key::MOTOR, MOTOR_LEFT as u32);
    let r = sys::dev::lookup(sys::dev::key::MOTOR, MOTOR_RIGHT as u32);
    // At startup, so a missing grant fails here instead of a silent read in the loop.
    let rng = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_INSTANCE_RANGE as u32);
    let imu = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_INSTANCE_IMU as u32);
    let (Some(l), Some(r), Some(rng), Some(imu)) = (l, r, rng, imu) else { return false };
    // No rangefinder means NOT_READY (a simulated distance exists only under QEMU). Starting anyway would call a blind robot watched.
    // The stream may not have published yet, so wait a few of its periods.
    let mut probe = [0u8; 4];
    let mut reports = false;
    for _ in 0..10 {
        reports = matches!(sys::dev::sensor_read(rng, &mut probe), Ok(s) if s.len >= 4);
        if reports {
            break;
        }
        sys::sleep(1000 / azos_limits::SENSOR_SLOW_HZ as u64);
    }
    if !reports {
        sys::println(b"[reflex] UNAVAILABLE: no rangefinder reports on this board");
        return false;
    }
    // SAFETY: single-threaded ring-3 program, written once before `run()` reads them and never again.
    unsafe {
        CAP_LEFT = l;
        CAP_RIGHT = r;
        CAP_RANGE = rng;
        CAP_IMU = imu;
    }
    true
}

/// `speed(0)` actuates now. `pid_target` only aims the control loop at zero, which arrives when the loop converges.
/// Both wheels are asked each time; a zero either refused is asked again, then the e-stop latch.
fn motor_stop() -> stopask::Stop<StopTaken> {
    // SAFETY: written once by `motor_caps_init` before `run()` starts.
    let (l, r) = unsafe { (CAP_LEFT, CAP_RIGHT) };
    let did = stopask::stop_or_latch(
        || {
            let left = stopask::at_rest(sys::dev::value(MotorClient::new(Regs(l)).speed(0)));
            let right = stopask::at_rest(sys::dev::value(MotorClient::new(Regs(r)).speed(0)));
            left && right
        },
        || sys::dev::value(MotorClient::new(Regs(l)).estop()).ok().filter(|did| *did != StopTaken::NotTaken),
    );
    if !did.taken() {
        sys::print(b"[reflex] STOP UNCONFIRMED: the zero and the e-stop were both refused\n");
    }
    did
}

/// One manoeuvre: both wheels driven, held for `ms`, then stopped. A drive either wheel refused is not held: the wheels stop at once.
fn manoeuvre(left: u32, right: u32, pct: u32, ms: u64) {
    // SAFETY: written once by `motor_caps_init` before `run()` starts.
    let (l, r) = unsafe { (CAP_LEFT, CAP_RIGHT) };
    let driven_l = sys::dev::value(MotorClient::new(Regs(l)).drive(left, pct)).is_ok();
    let driven_r = sys::dev::value(MotorClient::new(Regs(r)).drive(right, pct)).is_ok();
    if driven_l && driven_r {
        sys::sleep(ms);
    }
    motor_stop();
}

/// `drive` carries direction and speed. `speed` cannot reverse.
fn motor_backup() {
    manoeuvre(sys::dev::motor::DIR_BACKWARD, sys::dev::motor::DIR_BACKWARD, BACKUP_SPEED_PCT, BACKUP_DURATION_MS);
}

/// Spin in place: left reverses, right drives.
fn motor_turn_away() {
    manoeuvre(sys::dev::motor::DIR_BACKWARD, sys::dev::motor::DIR_FORWARD, TURN_SPEED_PCT, TURN_DURATION_MS);
}

fn run() {
    sys::println(b"[reflex] Starting reflex daemon (obstacle avoidance)");

    // Without the motor caps this daemon cannot stop the machine. A reflex that starts and cannot act looks like it is watching.
    if !motor_caps_init() {
        sys::println(b"[reflex] FATAL missing motor or sensor capabilities - refusing to run");
        sys::exit(1);
    }

    let mut sensors = ReflexSensors::new();
    let mut overriding = false;

    loop {
        sensors.read();

        if sensors.is_tilted() {
            if !overriding {
                sys::print(b"[reflex] TILT DETECTED -E-STOP\n");
            }
            motor_stop();
            overriding = true;
            sys::sleep(ESTOP_HOLD_MS);
            continue;
        }

        if sensors.obstacle_critical() {
            if !overriding {
                sys::print(b"[reflex] CRITICAL OBSTACLE -BACKUP\n");
            }
            overriding = true;
            motor_backup();
            continue;
        }

        if sensors.obstacle_front() {
            if !overriding {
                sys::print(b"[reflex] OBSTACLE WARNING -TURNING\n");
            }
            overriding = true;
            motor_turn_away();
            continue;
        }

        if overriding && sensors.front_clear() {
            sys::print(b"[reflex] Clear -releasing control\n");
            overriding = false;
            // Leave the motors alone so companion_client can drive again.
        }

        sys::sleep(REFLEX_PERIOD_MS);
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    run();
    sys::exit(0);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::print(b"[reflex] PANIC -stopping motors\n");
    motor_stop();
    sys::exit(1);
}
