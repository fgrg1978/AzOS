// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lift a drone gets while no person's stick flies it: what it was asked for, whatever the attitude needs. And what it flies by when its samples are old.

use super::failsafe::{LAND_THROTTLE, RTL_THROTTLE, STEER_THROTTLE};
use super::mixer::{mix, mix_within, FrameType, MixerOutput, THROTTLE_IDLE, THROTTLE_MAX};
use super::pid::{FlightPid, Pid};
use super::steer::{steer, Ask, Held, FRAME};
use super::tilt;

const FRAMES: [FrameType; 8] = [
    FrameType::QuadX, FrameType::QuadPlus, FrameType::Hex, FrameType::Octo,
    FrameType::Tri, FrameType::Y6, FrameType::HexX, FrameType::Coax,
];

/// Both ends of the rate loops' output, and what lies between.
const CORRECTIONS: [i32; 8] = [-500, -240, -35, 0, 1, 90, 333, 500];

fn motors(out: &MixerOutput) -> Vec<i32> {
    out.motors[..out.count as usize].iter().map(|&m| m as i32).collect()
}

/// Every throttle in steps of 50 with every triple of [`CORRECTIONS`].
fn sweep(mut each: impl FnMut(i32, [i32; 3])) {
    for throttle in (0..=THROTTLE_MAX as i32).step_by(50) {
        for roll in CORRECTIONS {
            for pitch in CORRECTIONS {
                for yaw in CORRECTIONS {
                    each(throttle, [roll, pitch, yaw]);
                }
            }
        }
    }
}

/// Roll, pitch and yaw a QuadX is given, in the units of the corrections.
fn turned(out: &MixerOutput) -> [f64; 3] {
    let m = out.motors.map(f64::from);
    [(m[1] + m[2] - m[0] - m[3]) / 4.0, (m[0] + m[1] - m[2] - m[3]) / 4.0, (m[1] + m[3] - m[0] - m[2]) / 4.0]
}

/// What a correction may be over the mean and under it, and the mean it leaves alone.
fn room(level: i32, floor: i32) -> (i32, i32, i32) {
    let top = THROTTLE_MAX as i32;
    let keep = (top - floor) / 4;
    ((top - level).max(keep), level.min(top - keep) - floor, level.min(top - keep))
}

/// On every airframe and every throttle: no motor under the floor, none past full, and the mean within one step of what was asked. Past three quarters of full a correction may take it down to there, and no further.
///
/// Mutants `thrust-room-ignored`, `thrust-lift-lost`, `thrust-lift-uncounted`, `thrust-past-full`.
#[test]
fn correction_keeps_the_lift() {
    for (at, frame) in FRAMES.into_iter().enumerate() {
        for floor in [0, THROTTLE_IDLE] {
            sweep(|throttle, [roll, pitch, yaw]| {
                let level = (mix(frame, 0, throttle, 0, 0, 0).motors[0] as i32).max(floor as i32);
                let m = motors(&mix_within(frame, floor, throttle, roll, pitch, yaw));
                let (sum, count) = (m.iter().sum::<i32>(), m.len() as i32);
                let case = format!("frame {at}, floor {floor}, throttle {throttle}, corrections {roll} {pitch} {yaw}: {m:?}");
                assert!(m.iter().all(|&v| v >= floor as i32), "a motor under its floor. {case}");
                assert!(m.iter().all(|&v| v <= THROTTLE_MAX as i32), "a motor past full. {case}");
                assert!(sum <= count * level, "more lift than asked. {case}");
                assert!(sum > count * (room(level, floor as i32).2 - 1), "less lift than asked. {case}");
            });
        }
    }
}

/// A correction with room is flown whole. Without it, yaw takes at most a quarter of the room from roll and pitch, and never loses that quarter to them.
///
/// Mutants `thrust-whole-shrunk`, `thrust-yaw-first`, `thrust-yaw-starved`, `thrust-no-room-kept`.
#[test]
fn attitude_comes_before_yaw() {
    let (floor, top) = (THROTTLE_IDLE as i32, THROTTLE_MAX as i32);
    sweep(|throttle, [roll, pitch, yaw]| {
        let case = format!("throttle {throttle}, corrections {roll} {pitch} {yaw}");
        let flown = mix_within(FRAME, THROTTLE_IDLE, throttle, roll, pitch, yaw);
        if [-roll + pitch - yaw, roll + pitch + yaw, roll - pitch - yaw, -roll - pitch + yaw].iter().all(|d| (floor..=top).contains(&(throttle + d))) {
            assert_eq!(flown.motors, mix(FRAME, THROTTLE_IDLE, throttle, roll, pitch, yaw).motors, "a correction with room was cut. {case}");
        }
        let [r, p, y] = turned(&flown);
        let [r0, p0, _] = turned(&mix_within(FRAME, THROTTLE_IDLE, throttle, roll, pitch, 0));
        assert!(r.abs() * 4.0 >= r0.abs() * 3.0 - 8.0 && p.abs() * 4.0 >= p0.abs() * 3.0 - 8.0, "yaw took the attitude's room. {case}");
        let (up, down, _) = room(throttle.max(floor), floor);
        let share = up.min(down) / 4;
        assert!(y.abs() >= (yaw.abs().min(share) - 1) as f64, "nothing holds the heading. {case}");
        assert!(r * roll as f64 >= 0.0 && p * pitch as f64 >= 0.0 && y * yaw as f64 >= 0.0, "a correction the wrong way. {case}");
    });
}

/// Square law: lift goes with the square of a motor's speed, which takes 30 ms to follow its command. Lean and rate in the IMU's axes: right, forward, and to the left.
struct Air {
    /// Throttle that holds its weight.
    hover: f64,
    /// Turn that one unit of correction gives, milli-degrees per second in each millisecond.
    grip: f64,
    lean: [f64; 2],
    rate: [f64; 3],
    motors: [f64; 4],
    /// Metres per second.
    sink: f64,
}

impl Air {
    fn ms(&mut self, out: &MixerOutput) {
        for (now, &asked) in self.motors.iter_mut().zip(&out.motors) {
            *now += (asked as f64 - *now) / 30.0;
        }
        let [a, b, c, d] = self.motors;
        self.rate[0] += (b + c - a - d) * self.grip;
        self.rate[1] += (c + d - a - b) * self.grip;
        self.rate[2] += (a + c - b - d) * self.grip / 8.0;
        for (lean, rate) in self.lean.iter_mut().zip(self.rate) {
            *lean += rate / 10_000.0;
        }
        let upright = self.lean.iter().map(|l| (l / 100.0).to_radians().cos()).product::<f64>();
        self.sink += 9.81 * (1.0 - self.lift() * upright) / 1_000.0;
    }

    /// In weights of the vehicle, along its own axis.
    fn lift(&self) -> f64 {
        self.motors.iter().map(|m| m * m).sum::<f64>() / 4.0 / (self.hover * self.hover)
    }

    fn held(&self, gyro: &mut Gyro) -> Held {
        Held { lean_cdeg: Some(self.lean.map(|l| l as i32)), gyro_mdps: Some(self.rate.map(|r| gyro.read(r))) }
    }

    fn lean_deg(&self) -> f64 {
        self.lean[0].abs().max(self.lean[1].abs()) / 100.0
    }
}

/// The gyro's reading with its noise. The same sequence on every run.
struct Gyro {
    seed: u64,
    noise_mdps: i32,
}

impl Gyro {
    fn read(&mut self, rate: f64) -> i32 {
        self.seed = (self.seed * 1_103_515_245 + 12_345) % (1 << 31);
        rate as i32 + (self.seed >> 8) as i32 % (2 * self.noise_mdps + 1) - self.noise_mdps
    }
}

/// Level, as the kernel asks in a landing and after a lost link, and at the least throttle a companion flies with. From a hover, still or thrown, over the airframe's strength, the sensor's rate and its noise, the drone falls faster with each second and comes upright.
///
/// Mutant `thrust-ask-ignored`.
#[test]
fn landing_descends_and_levels() {
    let still = ([0.0; 2], [0.0; 3]);
    let thrown = ([2_000.0, -1_500.0], [60_000.0, -40_000.0, 30_000.0]);
    for (throttle, hover) in [(STEER_THROTTLE, 400.0), (LAND_THROTTLE, 400.0), (RTL_THROTTLE, 500.0)] {
        for grip in [0.1, 0.4, 1.0] {
            for sample_ms in [1, 2, 10] {
                for noise_mdps in [0, 50, 1_000] {
                    for (lean, rate) in [still, thrown] {
                        let case = format!("throttle {throttle}, hover {hover}, grip {grip}, a sample every {sample_ms} ms, noise {noise_mdps}, lean {lean:?}");
                        let mut air = Air { hover, grip, lean, rate, motors: [hover; 4], sink: 0.0 };
                        let mut gyro = Gyro { seed: 1, noise_mdps };
                        let mut pid = FlightPid::new();
                        let mut held = air.held(&mut gyro);
                        let level = Ask { lean_cdeg: [0; 2], yaw_rate_mdps: 0, throttle, keep_thrust: true };
                        let (mut sank, mut worst) = (0.0, 0.0f64);
                        for ms in 0..4_000 {
                            if ms > 0 && ms % sample_ms == 0 {
                                held = air.held(&mut gyro);
                            }
                            let out = steer(&mut pid, FRAME, THROTTLE_IDLE, level, held, 1_000);
                            assert!(out.motors[..4].iter().all(|&m| m >= THROTTLE_IDLE), "a motor stopped in the air. {case}");
                            air.ms(&out);
                            worst = worst.max(air.lean_deg());
                            if ms % 1_000 == 999 {
                                assert!(air.sink > sank + 1.0, "it does not fall: {sank} then {} m/s down. {case}", air.sink);
                                sank = air.sink;
                            }
                        }
                        // The weakest airframe has too little push at these throttles to recover from the throw in this time.
                        if grip > 0.1 {
                            assert!(worst < 55.0 && air.lean_deg() < 8.0, "leaned to {worst}, at last {}. {case}", air.lean_deg());
                        }
                    }
                }
            }
        }
    }
}

/// A height hold that may ask for everything: noise and a throw do not cost a drone its height, however near full it hovers.
///
/// Mutant `thrust-lift-lost`.
#[test]
fn height_is_held_near_full() {
    for hover in [550.0, 600.0, 650.0] {
        for grip in [0.4, 1.0] {
            for (lean, rate) in [([0.0; 2], [0.0; 3]), ([2_000.0, -1_500.0], [60_000.0, -40_000.0, 30_000.0])] {
                let mut air = Air { hover, grip, lean, rate, motors: [hover; 4], sink: 0.0 };
                let mut gyro = Gyro { seed: 1, noise_mdps: 50 };
                let mut pid = FlightPid::new();
                let (mut lost, mut most) = (0.0, 0.0f64);
                for _ in 0..4_000 {
                    let throttle = (hover + lost * 300.0 + air.sink * 300.0).clamp(300.0, 1_000.0) as u16;
                    let level = Ask { lean_cdeg: [0; 2], yaw_rate_mdps: 0, throttle, keep_thrust: true };
                    let held = air.held(&mut gyro);
                    air.ms(&steer(&mut pid, FRAME, THROTTLE_IDLE, level, held, 1_000));
                    lost += air.sink / 1_000.0;
                    most = most.max(lost);
                }
                assert!(most < 0.5 && air.sink.abs() < 0.5, "lost {most} m, at last {} m/s down. hover {hover}, grip {grip}, lean {lean:?}", air.sink);
            }
        }
    }
}

/// The kernel's fusion task at 100 Hz: the real filter, and the time since the last sample it took.
struct Fusion {
    lean_cdeg: [i32; 2],
    last_ms: i32,
}

impl Fusion {
    /// `None`: the gap is too long to bridge, and this sample only starts the clock.
    fn take(&mut self, ms: i32, air: &Air, gyro_mdps: [i32; 3]) -> Option<[i32; 2]> {
        let gap_ms = std::mem::replace(&mut self.last_ms, ms);
        if !(1..=1_000).contains(&(ms - gap_ms)) {
            return None;
        }
        // In the air the accelerometer reads the thrust.
        let accel_mg = [0, 0, (air.lift() * 1_000.0) as i32];
        self.lean_cdeg = tilt::step(self.lean_cdeg, accel_mg, gyro_mdps, (ms - gap_ms) as u32 * 1_000, 980);
        Some(self.lean_cdeg)
    }
}

/// The IMU falls silent in a landing. With no rates either, every motor turns alike at the landing's throttle; with the rates of the IMU's own task, the vehicle stops turning. What the fusion makes of the first samples back levels it again.
///
/// Mutants `stale-integral-kept`, `stale-lean-undamped`.
#[test]
fn stale_attitude_is_not_flown() {
    let level = Ask { lean_cdeg: [0; 2], yaw_rate_mdps: 0, throttle: LAND_THROTTLE, keep_thrust: true };
    let drift = ([0.0; 2], [20_000.0, 0.0, 0.0]);
    let thrown = ([1_000.0, -500.0], [30_000.0, -20_000.0, 10_000.0]);
    for grip in [0.1, 0.4, 1.0] {
        for (with_rates, blind_ms, (lean, rate)) in [(false, 900, drift), (false, 300, thrown), (false, 900, thrown), (true, 900, thrown), (true, 3_000, thrown)] {
            let case = format!("grip {grip}, rates {with_rates}, blind for {blind_ms} ms, rate {rate:?}");
            let mut air = Air { hover: 400.0, grip, lean, rate, motors: [400.0; 4], sink: 0.0 };
            let mut gyro = Gyro { seed: 1, noise_mdps: 50 };
            let mut pid = FlightPid::new();
            let mut fusion = Fusion { lean_cdeg: lean.map(|l| l as i32), last_ms: 0 };
            let mut held = Held { lean_cdeg: None, gyro_mdps: None };
            let mut worst = 0.0f64;
            for ms in 0..blind_ms + 6_000 {
                let blind = ms < blind_ms;
                if ms % 10 == 0 {
                    let rates = air.rate.map(|r| gyro.read(r));
                    let lean_cdeg = if blind { None } else { fusion.take(ms, &air, rates) };
                    held = Held { lean_cdeg, gyro_mdps: (with_rates || lean_cdeg.is_some()).then_some(rates) };
                }
                let out = steer(&mut pid, FRAME, THROTTLE_IDLE, level, held, 1_000);
                assert!(motors(&out).iter().all(|&m| m >= THROTTLE_IDLE as i32), "a motor stopped in the air. {case}");
                if blind && !with_rates {
                    assert_eq!(motors(&out), [LAND_THROTTLE as i32; 4], "an old sample is flown. {case}");
                }
                air.ms(&out);
                worst = worst.max(air.lean_deg());
            }
            assert!(worst < 50.0, "leaned to {worst}. {case}");
            assert!(air.lean_deg() < 10.0, "not level again: {}. {case}", air.lean_deg());
        }
    }
    let mut pid = FlightPid::new();
    let calm = Held { lean_cdeg: Some([0; 2]), gyro_mdps: Some([50, -50, 0]) };
    let first = steer(&mut FlightPid::new(), FRAME, THROTTLE_IDLE, level, calm, 1_000).motors;
    for _ in 0..500 {
        steer(&mut pid, FRAME, THROTTLE_IDLE, level, Held { lean_cdeg: Some([3_000, 3_000]), gyro_mdps: Some([20_000; 3]) }, 1_000);
    }
    steer(&mut pid, FRAME, THROTTLE_IDLE, level, Held { lean_cdeg: None, gyro_mdps: None }, 1_000);
    let again = steer(&mut pid, FRAME, THROTTLE_IDLE, level, calm, 1_000).motors;
    assert_eq!(again, first, "the flight before the gap is still in the loops");
    assert!(again[..4].iter().all(|m| m.abs_diff(LAND_THROTTLE) <= 130), "it takes over with a jump: {again:?}");
}

/// A first sample, or the first after a reset, has no slope: its value alone is answered.
///
/// Mutant `pid-first-sample-kicks`.
#[test]
fn first_sample_has_no_slope() {
    let mut pid = Pid::new(1_200, 0, 100, -500, 500);
    assert_eq!(pid.update(50, 1_000), 60);
    assert_eq!(pid.update(60, 1_000), 500, "the slope is gone altogether");
    pid.reset();
    assert_eq!(pid.update(50, 1_000), 60);
}

/// The fusion's clock moves only with a sample it took, or past a gap it cannot bridge: the turn made while the IMU was silent is counted.
///
/// Mutant `fusion-gap-forgotten`.
#[test]
fn fusion_counts_the_gap() {
    let code: String = include_str!("../../../../crates/domains/robot/safety-core/src/sensor_tasks.rs")
        .lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    assert_eq!(code.matches("last_time=now;").count(), 2, "the clock moves without a sample");
    assert!(code.contains("ifdt_us==0||dt_us>1_000_000{last_time=now;"));
    assert!(code.contains("letatt=ahrs.update(&imu,baro_pa,dt_us);last_time=now;"));
}

/// The flight loop judges the age before it steers, and takes the rates of the IMU's own task when the fusion stands still.
///
/// Mutants `stale-attitude-steers`, `stale-imu-task-unread`.
#[test]
fn flight_loop_asks_the_age() {
    let code = flight_ctrl();
    assert!(code.contains("letheld=ifatt_age<=ATTITUDE_STALE_US{letatt=CH_ATTITUDE.read().val;Held{lean_cdeg:Some([att.roll_cdeg,att.pitch_cdeg]),gyro_mdps:Some(CH_IMU.read().val.gyro_mdps)}}else{Held{lean_cdeg:None,gyro_mdps:imu_task_rates()}};"));
    assert!(code.contains("if!azos_abi::sensor_sample::sample_is_fresh_ns(sample.acq_ns,now_ns,azos_flight::ATTITUDE_STALE_US*1_000){returnNone;}"));
    assert!(code.contains("COMPANION_FLOOR>=azos_flight::STEER_THROTTLE&&"));
}

fn flight_ctrl() -> String {
    include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs")
        .lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
}

/// A pilot's stick keeps the whole correction, and the lift that comes with it. Whatever else flies the vehicle does not.
///
/// Mutants `thrust-landing-climbs`, `thrust-pilot-cut`.
#[test]
fn only_sticks_add_lift() {
    let held = Held { lean_cdeg: Some([2_000, -1_500]), gyro_mdps: Some([0; 3]) };
    let ask = |keep_thrust| Ask { lean_cdeg: [0; 2], yaw_rate_mdps: 0, throttle: LAND_THROTTLE, keep_thrust };
    let mean = |keep_thrust| motors(&steer(&mut FlightPid::new(), FRAME, THROTTLE_IDLE, ask(keep_thrust), held, 1_000)).iter().sum::<i32>() / 4;
    assert!(mean(false) > LAND_THROTTLE as i32, "the pilot lost the correction");
    assert!(mean(true) <= LAND_THROTTLE as i32);
    let code = flight_ctrl();
    assert!(code.contains("letmode=flight_mode();letsticks_fly=matches!(mode,FlightMode::Manual|FlightMode::Stabilize|FlightMode::AltHold);"));
    assert!(code.contains("lettarget=matchmode{"));
    assert!(code.contains("throttle:target.throttle,keep_thrust:!sticks_fly};"));
    assert!(code.contains("letmix=steer(&mutpid,FRAME,mixer_floor(),ask,held,dt_us);"));
}
