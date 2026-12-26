// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Obstacle reflex beside companion_client. Tilt stops the motors, then a silent sensor does, then a close obstacle backs up, then a warning turns. Otherwise the companion drives.
//! It overrides the companion's commands when triggered, and works with the companion unreachable or its link down.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_libsys as sys;
use sys::dev::{outcome, MotorCall, MotorClient, Regs, StopTaken};

#[path = "../../companion_client/src/stopask.rs"]
mod stopask;

mod decide;
use decide::{Act, Reflex, Sensors};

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

/// The newest sample of each stream, taken only when whole and fresh. A failed read is a refused reply of no bytes.
fn read_sensors(on: &Caps, s: &mut Sensors) {
    let mut range_buf = [0u8; decide::RANGE_LEN];
    let (len, new) = sys::dev::sensor_read(on.range, &mut range_buf)
        .map_or((0, false), |r| (r.len, fresh(r.acq_ns, azos_limits::SENSOR_SLOW_HZ as u32)));
    s.take_range(&range_buf, len, new);
    let mut imu_buf = [0u8; 24];
    let (len, new) = sys::dev::sensor_read(on.imu, &mut imu_buf)
        .map_or((0, false), |r| (r.len, fresh(r.acq_ns, azos_limits::SENSOR_IMU_HZ as u32)));
    s.take_imu(&imu_buf, len, new);
}

/// The two motors, for the panic handler: it has no other way to them. 0 is no handle, and a call through it is refused.
static WHEELS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

/// Looked up once: the lookup is a syscall on the stop path. Nothing revokes these, so a live handle does not go stale.
struct Caps {
    left: sys::HandleWord,
    right: sys::HandleWord,
    range: sys::HandleWord,
    imu: sys::HandleWord,
}

/// `None` if a motor or sensor grant is missing. No fallback: a reflex that cannot stop the motors must not look like it is running.
fn caps_init() -> Option<Caps> {
    let left = sys::dev::lookup(sys::dev::key::MOTOR, MOTOR_LEFT as u32)?;
    let right = sys::dev::lookup(sys::dev::key::MOTOR, MOTOR_RIGHT as u32)?;
    WHEELS[0].store(left, Ordering::Relaxed);
    WHEELS[1].store(right, Ordering::Relaxed);
    // At startup, so a missing grant fails here instead of a silent read in the loop.
    let range = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_INSTANCE_RANGE as u32)?;
    let imu = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_INSTANCE_IMU as u32)?;
    // No rangefinder means NOT_READY (a simulated distance exists only under QEMU). Starting anyway would call a blind robot watched.
    // The stream may not have published yet, so wait a few of its periods.
    let mut probe = [0u8; 4];
    let mut reports = false;
    for _ in 0..10 {
        reports = matches!(sys::dev::sensor_read(range, &mut probe), Ok(s) if s.len >= 4);
        if reports {
            break;
        }
        sys::sleep(1000 / azos_limits::SENSOR_SLOW_HZ as u64);
    }
    if !reports {
        sys::println(b"[reflex] UNAVAILABLE: no rangefinder reports on this board");
        return None;
    }
    Some(Caps { left, right, range, imu })
}

/// `speed(0)` actuates now. `pid_target` only aims the control loop at zero, which arrives when the loop converges.
/// Both wheels are asked each time; a zero either refused is asked again, then the e-stop latch.
fn motor_stop(left: sys::HandleWord, right: sys::HandleWord) -> stopask::Stop<StopTaken> {
    let did = stopask::stop_or_latch(
        || {
            let left_rests = stopask::at_rest(sys::dev::value(MotorClient::new(Regs(left)).speed(0)));
            let right_rests = stopask::at_rest(sys::dev::value(MotorClient::new(Regs(right)).speed(0)));
            left_rests && right_rests
        },
        || sys::dev::value(MotorClient::new(Regs(left)).estop()).ok().filter(|did| *did != StopTaken::NotTaken),
    );
    if !did.taken() {
        sys::print(b"[reflex] STOP UNCONFIRMED: the zero and the e-stop were both refused\n");
    }
    did
}

/// One manoeuvre: both wheels driven, held for `ms`, then stopped. A drive either wheel refused is not held: the wheels stop at once.
fn manoeuvre(on: &Caps, left: u32, right: u32, pct: u32, ms: u64) {
    let driven_l = sys::dev::value(MotorClient::new(Regs(on.left)).drive(left, pct)).is_ok();
    let driven_r = sys::dev::value(MotorClient::new(Regs(on.right)).drive(right, pct)).is_ok();
    if driven_l && driven_r {
        sys::sleep(ms);
    }
    motor_stop(on.left, on.right);
}

/// `drive` carries direction and speed. `speed` cannot reverse.
fn motor_backup(on: &Caps) {
    manoeuvre(on, sys::dev::motor::DIR_BACKWARD, sys::dev::motor::DIR_BACKWARD, BACKUP_SPEED_PCT, BACKUP_DURATION_MS);
}

/// Spin in place: left reverses, right drives.
fn motor_turn_away(on: &Caps) {
    manoeuvre(on, sys::dev::motor::DIR_BACKWARD, sys::dev::motor::DIR_FORWARD, TURN_SPEED_PCT, TURN_DURATION_MS);
}

fn run() {
    sys::println(b"[reflex] Starting reflex daemon (obstacle avoidance)");

    // Without the motor caps this daemon cannot stop the machine. A reflex that starts and cannot act looks like it is watching.
    let Some(on) = caps_init() else {
        sys::println(b"[reflex] FATAL missing motor or sensor capabilities - refusing to run");
        sys::exit(1);
    };

    let mut sensors = Sensors::new();
    let mut reflex = Reflex::new();

    loop {
        read_sensors(&on, &mut sensors);
        let (act, first) = reflex.step(&sensors);
        match act {
            Act::Stop => {
                if first {
                    sys::print(b"[reflex] TILT DETECTED -E-STOP\n");
                }
                motor_stop(on.left, on.right);
                sys::sleep(ESTOP_HOLD_MS);
            }
            Act::Blind => {
                if first {
                    sys::print(b"[reflex] SENSOR LOST -STOP\n");
                }
                motor_stop(on.left, on.right);
                sys::sleep(REFLEX_PERIOD_MS);
            }
            Act::Backup => {
                if first {
                    sys::print(b"[reflex] CRITICAL OBSTACLE -BACKUP\n");
                }
                motor_backup(&on);
            }
            Act::Turn => {
                if first {
                    sys::print(b"[reflex] OBSTACLE WARNING -TURNING\n");
                }
                motor_turn_away(&on);
            }
            Act::Release => {
                sys::print(b"[reflex] Clear -releasing control\n");
                // The motors are left alone so companion_client can drive again.
                sys::sleep(REFLEX_PERIOD_MS);
            }
            Act::Watch => sys::sleep(REFLEX_PERIOD_MS),
        }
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
    motor_stop(WHEELS[0].load(Ordering::Relaxed), WHEELS[1].load(Ordering::Relaxed));
    sys::exit(1);
}
