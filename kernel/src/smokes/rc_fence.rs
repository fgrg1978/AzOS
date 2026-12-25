// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One property per boot: a latched e-stop would mask the next.
//! The receiver and the GPS are board-blocked, so the feeders push bytes through the UART receive functions.
//! The rows also read the kernel's own lines (`[RC] ...`, `[ENVELOPE] refused: ...`, `[SAFETY]` geofence breach).

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};

fn sleep_ms(ms: u64) {
    azos_sched::task_block(azos_sched::WaitReason::Timer(now() + ms * (TIMER_FREQ / 1000).max(1)));
}

/// How long the boot's tasks get to reach their loops first.
const SETTLE_MS: u64 = 2_000;

/// The latch is taken before its durable record is written, so a probe that sees the e-stop can still be ahead of the write.
#[cfg(any(feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke"))]
fn poll_record(find: impl Fn() -> (bool, u32)) -> (bool, u32) {
    let t0 = now();
    loop {
        let r = find();
        if r.0 || now() - t0 > 5 * TIMER_FREQ { return r; }
        sleep_ms(200);
    }
}

fn wait_enforcer() -> bool {
    sleep_ms(SETTLE_MS);
    let start = azos_safety_core::enforce::passes();
    let t0 = now();
    while azos_safety_core::enforce::passes() < start.saturating_add(3) {
        if now() - t0 > 60 * TIMER_FREQ {
            kprintln!("[RCSMOKE] FAIL setup: the robot enforcer made no pass in 60 s");
            return false;
        }
        sleep_ms(50);
    }
    true
}
/// Gap between two fed SBUS frames (a receiver sends one every 7-14 ms).
#[cfg(any(feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke", feature = "rc-stick-smoke"))]
const FRAME_GAP_MS: u64 = 10;

#[cfg(any(feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke", feature = "rc-stick-smoke"))]
fn frame(set: &[(usize, u16)], failsafe: bool) -> [u8; azos_robot_drivers::rc::SBUS_FRAME_LEN] {
    use azos_robot_drivers::rc::{sbus_encode, sbus_us_to_raw, SbusFrame};
    let mut channels = [sbus_us_to_raw(1500); 16];
    for &(ch, us) in set {
        if (1..=16).contains(&ch) { channels[ch - 1] = sbus_us_to_raw(us); }
    }
    sbus_encode(&SbusFrame { channels, failsafe, frame_lost: false, ch17: false, ch18: false })
}

#[cfg(any(feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke", feature = "rc-stick-smoke"))]
fn feed_for(f: &[u8; azos_robot_drivers::rc::SBUS_FRAME_LEN], ms: u64) -> u32 {
    let end = now() + ms * (TIMER_FREQ / 1000).max(1);
    let mut applied = 0;
    while now() < end {
        for &b in f.iter() {
            if azos_robot_drivers::rc::rc_feed_byte(b) { applied += 1; }
        }
        sleep_ms(FRAME_GAP_MS);
    }
    applied
}

/// Switch channels at "off": the mode and kill switches low.
#[cfg(feature = "rc-failsafe-smoke")]
const SWITCHES_OFF: [(usize, u16); 2] = [
    (azos_limits::RC_MODE_CHANNEL, 1000),
    (azos_limits::RC_KILL_CHANNEL, 1000),
];

/// The switches at "off" and the throttle stick down.
#[cfg(feature = "rc-failsafe-smoke")]
const ARM_STICKS: [(usize, u16); 3] = [
    (azos_limits::RC_MODE_CHANNEL, 1000),
    (azos_limits::RC_KILL_CHANNEL, 1000),
    (3, 1000),
];

/// As [`ARM_STICKS`] with the throttle stick at mid travel.
#[cfg(feature = "rc-failsafe-smoke")]
const RAISED_STICKS: [(usize, u16); 3] = [
    (azos_limits::RC_MODE_CHANNEL, 1000),
    (azos_limits::RC_KILL_CHANNEL, 1000),
    (3, 1500),
];

/// A drone armed on the ground loses its link: the flight loop disarms it, and only then does the loss latch the e-stop and leave its record.
/// Built with RC_FAILSAFE_ESTOP. Disk shows SAFETY_ESTOP / RC_LINK_LOSS with detail 0 (the receiver's verdict).
#[cfg(feature = "rc-failsafe-smoke")]
pub(crate) fn rc_failsafe_smoke_task(_arg: usize) {
    use azos_behavior::logger::SAFETY_ESTOP;
    use azos_behavior::safety::{estop_is_active, ESTOP_ACTION_RC_LINK_LOSS};
    if !azos_limits::RC_FAILSAFE_ESTOP || !azos_behavior::landing::is_drone() {
        kprintln!("[RCSMOKE] FAIL failsafe: build it for a drone with RC_FAILSAFE_ESTOP=y: no other type arms, and no other image latches on the loss");
        return;
    }
    if !wait_enforcer() { return; }
    // Before the first frame: the wait for the pin would lose the link.
    if let Err(why) = super::wire_the_stop_pin() {
        kprintln!("[RCSMOKE] FAIL failsafe: {}", why);
        return;
    }
    let good = feed_for(&frame(&SWITCHES_OFF, false), 1_000);
    if good == 0 || !azos_robot_drivers::rc::rc_frames_seen() {
        kprintln!("[RCSMOKE] FAIL failsafe: the byte source applied no frame");
        return;
    }
    if estop_is_active() {
        kprintln!("[RCSMOKE] FAIL failsafe: the e-stop was latched before the link was lost");
        return;
    }
    kprintln!("[RCSMOKE] link up: {} frames applied, e-stop clear", good);
    if let Err(why) = super::wheels_off_the_esc_channels() {
        kprintln!("[RCSMOKE] FAIL failsafe: {}", why);
        return;
    }
    // Only the actuator domain's stop hooks disarm the ESC. The motors' gated writes drop to 0 on the latch alone, so they cannot tell.
    // ESCs before the controller: its next tick treats an unarmed ESC's refusal as the Disarm failsafe.
    if !azos_robot_drivers::esc::esc_arm() {
        kprintln!("[RCSMOKE] FAIL failsafe: the ESC did not arm");
        return;
    }
    // An arm needs a link no older than a few frames, with the throttle stick down.
    let _ = feed_for(&frame(&RAISED_STICKS, false), 100);
    if azos_flight::flight_arm() {
        kprintln!("[RCSMOKE] FAIL failsafe: the flight controller armed with the throttle stick raised");
        azos_flight::flight_disarm();
        return;
    }
    let _ = feed_for(&frame(&ARM_STICKS, false), 50);
    sleep_ms(250);
    if azos_flight::flight_arm() {
        kprintln!("[RCSMOKE] FAIL failsafe: the flight controller armed on a link 250 ms old");
        azos_flight::flight_disarm();
        return;
    }
    let _ = feed_for(&frame(&ARM_STICKS, false), 100);
    if !azos_flight::flight_arm() {
        kprintln!("[RCSMOKE] FAIL failsafe: the flight controller refused the arm");
        return;
    }
    // A Disarm failsafe here would latch and disarm on its own, and the loss below would prove nothing.
    let _ = feed_for(&frame(&ARM_STICKS, false), 200);
    if estop_is_active() || !azos_robot_drivers::esc::esc_is_armed() || !azos_flight::is_armed() {
        kprintln!("[RCSMOKE] FAIL failsafe: the flight stopped before the link was lost: estop={} esc_armed={} \
                   flight_armed={} wheel refusals={}",
                  estop_is_active(), azos_robot_drivers::esc::esc_is_armed(), azos_flight::is_armed(),
                  azos_robot_drivers::esc::esc_wheel_refusals());
        return;
    }
    // The bit stays set until the latch: the flight loop calls the link lost after a second, and the record must still name the receiver's verdict.
    let t0 = now();
    while !estop_is_active() && now() - t0 < 10 * TIMER_FREQ {
        let _ = feed_for(&frame(&ARM_STICKS, true), 20);
    }
    let latched = estop_is_active();
    if latched && now() - t0 < 900 * (TIMER_FREQ / 1000).max(1) {
        kprintln!("[RCSMOKE] FAIL failsafe: the loss latched with the drone still armed");
        return;
    }
    let disarmed = !azos_robot_drivers::esc::esc_is_armed();
    let (recorded, records) = poll_record(|| super::find_safety_record_detail_on_disk(
        SAFETY_ESTOP, ESTOP_ACTION_RC_LINK_LOSS, Some(0)));
    if latched && disarmed && recorded {
        kprintln!("[RCSMOKE] PASS failsafe: receiver failsafe disarmed the drone, then latched the e-stop; \
                   SAFETY_ESTOP action {} detail 0 on disk ({} records)",
                  ESTOP_ACTION_RC_LINK_LOSS, records);
    } else {
        kprintln!("[RCSMOKE] FAIL failsafe: latched={} disarmed={} recorded={} ({} records)",
                  latched, disarmed, recorded, records);
    }
}

/// A stick command reaches the motors only through the motor envelope.
#[cfg(feature = "rc-stick-smoke")]
pub(crate) fn rc_stick_smoke_task(_arg: usize) {
    if !wait_enforcer() { return; }
    let full = azos_limits::RC_STICK_FULL_SCALE_PCT as i32;
    let f = frame(&[
        (azos_limits::RC_MODE_CHANNEL, 2000),
        (azos_limits::RC_KILL_CHANNEL, 1000),
        (azos_limits::RC_DRIVE_CHANNEL, 2000),
        (azos_limits::RC_STEER_CHANNEL, 1500),
    ], false);
    // The wheels start held until both sticks have been neutral once.
    let _ = feed_for(&frame(&[(azos_limits::RC_MODE_CHANNEL, 2000), (azos_limits::RC_KILL_CHANNEL, 1000)], false), 300);
    let end = now() + 3 * TIMER_FREQ;
    let mut seen = false;
    let mut last = (0, 0);
    while now() < end && !seen {
        let _ = feed_for(&f, 100);
        last = azos_safety_core::enforce::rc_override(now()).unwrap_or((0, 0));
        seen = last == (full, full);
    }
    // Keep the sticks on so rt_motor's clamp line lands while the override still stands.
    let _ = feed_for(&f, 500);
    let (env_l, env_r) = azos_behavior::safety::motor_envelope(full, full);
    if seen && !azos_behavior::safety::estop_is_active() {
        kprintln!("[RCSMOKE] PASS stick: the override asked ({},{}) from the sticks; envelope bound ({},{})",
                  full, full, env_l, env_r);
    } else {
        kprintln!("[RCSMOKE] FAIL stick: the override never carried the sticks (last ({},{}), estop={})",
                  last.0, last.1, azos_behavior::safety::estop_is_active());
    }
}

#[cfg(feature = "fence-refuse-smoke")]
fn fence_wait(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = now() + ms * (TIMER_FREQ / 1000).max(1);
    while !done() {
        if now() > end { return false; }
        sleep_ms(5);
    }
    true
}

/// The drone leaves its fence in flight. The silent receiver lands it, the breach is a cause of its own for that
/// landing, and nothing cuts the motors, a disarm asked for in the air included; disarmed out there, it does not arm again.
#[cfg(feature = "fence-refuse-smoke")]
fn drone_fence_flight() -> Result<&'static str, &'static str> {
    use azos_actuation::estop;
    use azos_abi::families::{FLIGHT_OP_ARM, FLIGHT_OP_DISARM};
    use azos_behavior::landing::{ArmRefusal, LandCause};
    use azos_behavior::logger::SAFETY_LANDING;
    use azos_behavior::safety::ESTOP_ACTION_GEOFENCE;
    use azos_syscall::authority_host::StopTaken;
    use azos_flight::{flight_mode, is_airborne, is_armed, FlightMode};
    use azos_robot_drivers::esc::{esc_disarm, esc_is_armed};
    let sticks = |throttle_us: u16| frame(&[
        (azos_limits::RC_MODE_CHANNEL, 1000),
        (azos_limits::RC_KILL_CHANNEL, 1000),
        (azos_flight::RC_CH_THROTTLE + 1, throttle_us),
    ], false);
    super::wire_the_stop_pin()?;
    if feed_for(&sticks(1000), 1_000) == 0 { return Err("the byte source applied no frame"); }
    super::wheels_off_the_esc_channels()?;
    if azos_safety_core::console::flight(FLIGHT_OP_ARM) != 0 { return Err("the console's arm was refused"); }
    // Off the ground: a drone that never raised its throttle is disarmed instead of landed.
    let _ = feed_for(&sticks(1500), 200);
    if estop::estop_is_active() || estop::landing() || !esc_is_armed() || !is_armed() || !is_airborne() {
        return Err("the flight ended, was landing, or never began, inside the fence");
    }

    if !fence_wait(4_000, || flight_mode() == FlightMode::Land) { return Err("the receiver went silent and the drone flew its last sticks"); }

    let mut accepted = false;
    for &b in super::OUTSIDE_GGA { accepted |= azos_gps::gps_feed_byte(b); }
    if !accepted { return Err("the GPS driver rejected the outside fix"); }
    if !fence_wait(20_000, || estop::Held::Geofence.asserted() || estop::estop_is_active()) {
        return Err("the drone left its fence and nothing happened");
    }

    if !fence_wait(1_000, || flight_mode() == FlightMode::Land) { return Err("the flight loop gave the landing up"); }
    sleep_ms(3_000);
    if estop::estop_is_active() || !is_armed() || !esc_is_armed() { return Err("the motors were cut in the air"); }
    if azos_safety_core::console::flight(FLIGHT_OP_DISARM) != StopTaken::Landing as i64 { return Err("a disarm in the air was not answered as a landing"); }
    sleep_ms(200);
    if !is_armed() || !esc_is_armed() { return Err("a disarm cut the motors in the air"); }
    let (recorded, _) = poll_record(|| super::find_safety_record_on_disk(SAFETY_LANDING, ESTOP_ACTION_GEOFENCE));
    if !recorded { return Err("no SAFETY_LANDING record of the breach on disk"); }

    azos_flight::flight_disarm();
    esc_disarm();
    let _ = feed_for(&sticks(1000), 200);
    if azos_behavior::landing::arm_refusal(false) != Some(ArmRefusal::Cause(LandCause::Geofence)) {
        return Err("the arm is not barred by the geofence");
    }
    if azos_flight::flight_arm() {
        azos_flight::flight_disarm();
        return Err("the drone armed outside its fence");
    }
    Ok("the breach landed the drone with its motors on past the bound, recorded, and it does not arm out there")
}

/// Never calls `geofence_set`: the behavior loop arms the fence at the home fix.
/// SAFETY_ESTOP / GEOFENCE must be on the disk.
#[cfg(feature = "fence-refuse-smoke")]
pub(crate) fn fence_refuse_smoke_task(_arg: usize) {
    use azos_behavior::logger::SAFETY_ESTOP;
    use azos_behavior::safety::{estop_is_active, geofence_armed, ESTOP_ACTION_GEOFENCE};
    use azos_robot::motor::{motor_set_reporting, motor_state, MotorDir, MOTOR_REFUSED_HALTED};
    if !wait_enforcer() { return; }
    let t0 = now();
    while !geofence_armed() && now() - t0 < 10 * TIMER_FREQ { sleep_ms(100); }
    if !geofence_armed() {
        kprintln!("[RCSMOKE] FAIL fence: the boot never armed the geofence");
        return;
    }
    if azos_behavior::safety::safety_robot_type() == azos_behavior::safety::ROBOT_TYPE_DRONE {
        match drone_fence_flight() {
            Ok(what) => kprintln!("[RCSMOKE] PASS fence: {}", what),
            Err(why) => kprintln!("[RCSMOKE] FAIL fence: {}", why),
        }
        return;
    }
    while motor_state(0).is_none() && now() - t0 < 20 * TIMER_FREQ { sleep_ms(50); }
    if estop_is_active() {
        kprintln!("[RCSMOKE] FAIL fence: the e-stop was latched while inside the fence");
        return;
    }
    let (rc_in, applied_in) = motor_set_reporting(0, MotorDir::Forward, 40);
    if rc_in != 0 || applied_in.unwrap_or(0) == 0 {
        kprintln!("[RCSMOKE] FAIL fence: inside the fence motor 0 forward 40% answered rc={} applied={:?}",
                  rc_in, applied_in);
        return;
    }
    let mut accepted = false;
    for &b in super::OUTSIDE_GGA { accepted |= azos_gps::gps_feed_byte(b); }
    if !accepted {
        kprintln!("[RCSMOKE] FAIL fence: the GPS driver rejected the outside fix");
        return;
    }
    // The fix reaches the bus on the next GPS publish, the breach on the next behavior pass. A loaded host stretches both.
    let t1 = now();
    while !estop_is_active() && now() - t1 < 20 * TIMER_FREQ { sleep_ms(20); }
    let latched = estop_is_active();
    if !latched {
        kprintln!("[RCSMOKE] FAIL fence: no e-stop within 20 s of the outside fix");
        return;
    }
    let (rc_out, applied_out) = motor_set_reporting(0, MotorDir::Forward, 40);
    let (recorded, records) = poll_record(|| super::find_safety_record_on_disk(
        SAFETY_ESTOP, ESTOP_ACTION_GEOFENCE));
    if rc_out == MOTOR_REFUSED_HALTED && applied_out == Some(0) && recorded {
        kprintln!("[RCSMOKE] PASS fence: inside admitted 40% (applied {:?}); outside refused \
                   (rc={}, applied 0%); SAFETY_ESTOP action {} on disk ({} records)",
                  applied_in, rc_out, ESTOP_ACTION_GEOFENCE, records);
    } else {
        kprintln!("[RCSMOKE] FAIL fence: outside, e-stop latched: rc={} applied={:?} recorded={}",
                  rc_out, applied_out, recorded);
    }
}

#[cfg(feature = "loop-stall-smoke")]
fn within(ms: u64, mut done: impl FnMut() -> bool) -> Option<u64> {
    let per_ms = (TIMER_FREQ / 1000).max(1);
    let t0 = now();
    while !done() {
        if now() - t0 > ms * per_ms { return None; }
        sleep_ms(5);
    }
    Some((now() - t0) / per_ms)
}

/// One flight of a drone, three losses. The receiver goes silent: a landing, which a fresh link with matching sticks ends. The wheel loop stands still: a landing with the ESCs up.
/// No clock ends it. The receiver's kill switch does: ESCs cut, disarmed, latched, and re-armed on every tick of the stall, so no release takes while it lasts.
/// Runtime canary `stall-bounds-unset`: the image's stall bounds are taken back, and no landing is asked for.
#[cfg(feature = "loop-stall-smoke")]
pub(crate) fn loop_stall_smoke_task(_arg: usize) {
    if !wait_enforcer() { return; }
    if canary!("stall-bounds-unset") {
        azos_actuation::watchdog::set_stall_bounds(u64::MAX, u64::MAX, true);
    }
    let r = loop_stall_scene();
    azos_safety_core::rt_motor::STALLED.store(false, core::sync::atomic::Ordering::Release);
    match r {
        Ok((lost_ms, land_ms, down_ms)) => kprintln!(
            "[RCSMOKE] PASS stall: silent receiver -> landing after {} ms, controls back on a fresh link; stalled wheel loop -> landing after {} ms, \
             no cut in 5 s; kill switch -> ESCs cut after {} ms and the latch re-armed each tick", lost_ms, land_ms, down_ms),
        Err(why) => kprintln!("[RCSMOKE] FAIL stall: {}", why),
    }
}

#[cfg(feature = "loop-stall-smoke")]
fn loop_stall_scene() -> Result<(u64, u64, u64), &'static str> {
    use azos_actuation::{estop, watchdog};
    use azos_flight::{flight_mode, is_armed, set_flight_mode, FlightMode};
    use azos_robot_drivers::esc::esc_is_armed;
    use core::sync::atomic::Ordering;
    let sticks = |throttle_us: u16| frame(&[
        (azos_limits::RC_MODE_CHANNEL, 1000),
        (azos_limits::RC_KILL_CHANNEL, 1000),
        (azos_flight::RC_CH_THROTTLE + 1, throttle_us),
    ], false);
    if azos_limits::RC_FAILSAFE_ESTOP {
        return Err("this image stops on a lost link: build it with RC_FAILSAFE_ESTOP=n");
    }
    super::wire_the_stop_pin()?;
    if feed_for(&sticks(1000), 1_000) == 0 { return Err("the byte source applied no frame"); }
    super::wheels_off_the_esc_channels()?;
    // ESCs before the controller, as in the failsafe smoke.
    if !azos_robot_drivers::esc::esc_arm() { return Err("the ESCs refused the arm"); }
    if !azos_flight::flight_arm() { return Err("the flight controller refused the arm"); }
    // Off the ground: a drone that never raised its throttle is disarmed instead of landed.
    let _ = feed_for(&sticks(1500), 200);
    if estop::estop_is_active() || !esc_is_armed() || !is_armed() || !azos_flight::is_airborne() {
        return Err("the flight stopped before anything was lost");
    }

    // A late attitude on a loaded host asks for a landing of its own: the few that come before the link is old are flown on.
    let (silent, mut early) = (now(), 0u32);
    let lost_ms = within(4_000, || {
        if flight_mode() != FlightMode::Land { return false; }
        if now() - silent >= 900 * (TIMER_FREQ / 1000).max(1) { return true; }
        early += 1;
        set_flight_mode(FlightMode::Stabilize);
        false
    }).ok_or("the receiver went silent and the vehicle did not land")?;
    if early > 20 { return Err("the vehicle landed before the link was a second old"); }

    let holds = sticks(1000 + azos_flight::LAND_THROTTLE);
    let returned = (0..50).any(|_| {
        let _ = feed_for(&holds, 100);
        flight_mode() == FlightMode::Stabilize
    });
    if !returned { return Err("a fresh link with matching sticks did not give the controls back"); }

    azos_safety_core::rt_motor::STALLED.store(true, Ordering::Release);
    let land_ms = within(5_000, || {
        let _ = feed_for(&holds, FRAME_GAP_MS);
        estop::landing() && flight_mode() == FlightMode::Land
    }).ok_or("the wheel loop stood still and no landing was asked for")?;
    if !esc_is_armed() || estop::estop_is_active() {
        return Err("the stalled wheel loop cut the ESCs in the air");
    }
    if within(5_000, || estop::estop_is_active() || !is_armed() || !esc_is_armed()).is_some() {
        return Err("a clock cut the motors under a live flight loop");
    }
    let kill = frame(&[(azos_limits::RC_MODE_CHANNEL, 1000), (azos_limits::RC_KILL_CHANNEL, 2000)], false);
    let _ = feed_for(&kill, 50);
    let down_ms = within(1_000, || !is_armed() && estop::estop_is_active() && !esc_is_armed())
        .ok_or("the receiver's kill switch did not end the landing")?;
    let arming = estop::estop_arming();
    if within(1_000, || estop::estop_arming() != arming).is_none() {
        return Err("the stall lasts and the latch is not re-armed: a release would take");
    }

    azos_safety_core::rt_motor::STALLED.store(false, Ordering::Release);
    let beat = watchdog::control_heartbeat();
    within(5_000, || watchdog::control_heartbeat() != beat).ok_or("the wheel loop did not come back")?;
    if !estop::estop_is_active() { return Err("the latch opened by itself when the loop came back"); }
    let (recorded, _) = poll_record(|| {
        let _ = azos_behavior::logger::logger_flush();
        super::find_safety_record_detail_on_disk(
            azos_behavior::logger::SAFETY_ESTOP, estop::ESTOP_ACTION_LOOP_STALL, Some(estop::STALL_GROUND))
    });
    if !recorded { return Err("no record of the stall on disk"); }
    Ok((lost_ms, land_ms, down_ms))
}
