// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Robot enforcer. A check latches the e-stop or caps a motor write. It does not pick a motion.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_actuation::verdict::Stamped;
use azos_behavior::safety::SafetyAction;
use azos_behavior::types::SensorState;

const PERIOD_MS: u32 = 100;

pub static ROBOT_ENFORCER: azos_ext_api::Enforcer = azos_ext_api::Enforcer {
    name: "robot",
    period_ms: PERIOD_MS,
    tick,
};

/// Sentinel: the safety layer set no cap.
const NO_CAP: i32 = i32::MAX;

/// A verdict stays fresh for two periods. Past that the enforcer has stalled, and what it guards stops.
fn fresh_ticks() -> u64 {
    2 * PERIOD_MS as u64 * azos_time::freq() / 1000
}

/// Latest wheel cap, in percent. 0 stops the wheel. [`NO_CAP`] leaves the command alone.
static L0: Stamped = Stamped::new();

/// Cap on every motor write at `now`: the fresh verdict, or 0 before the first one and after a stall.
pub fn l0_cap(now: u64) -> i32 {
    L0.fresh(now, fresh_ticks()).unwrap_or(0)
}

/// Wheel cap for `action`. Stop, land, and return-to-launch force 0. A speed limit clamps.
pub fn cap_of(action: SafetyAction) -> i32 {
    match action {
        SafetyAction::None => NO_CAP,
        SafetyAction::EmergencyStop | SafetyAction::LandNow | SafetyAction::ReturnToLaunch => 0,
        SafetyAction::SpeedLimit(n) => n.clamp(0, 100),
    }
}

/// Manual-override sticks, packed `(left << 16) | right` as two `i16`.
static RC_OVERRIDE: Stamped = Stamped::new();

/// Fresh stick drive in manual override.
/// The drivetrain uses it instead of the behaviour command, and skips that command's watchdog, so a dead engine does not drop the operator. The safety cap and the envelope still apply.
pub fn rc_override(now: u64) -> Option<(i32, i32)> {
    let v = RC_OVERRIDE.fresh(now, fresh_ticks())? as u32;
    Some(((v >> 16) as u16 as i16 as i32, v as u16 as i16 as i32))
}

/// Passes since boot. Smokes wait on this.
static PASSES: AtomicU32 = AtomicU32::new(0);

pub fn passes() -> u32 {
    PASSES.load(Ordering::Acquire)
}

fn tick(now: u64) {
    azos_behavior::payload::payload_tick();
    #[cfg(feature = "estop-legacy-uart")]
    bridge_estop();
    crate::frames::link_tick(now);
    if azos_actuation::estop_line::take_dead() {
        azos_actuation::gate::latch_and_stop();
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_ESTOP, azos_actuation::estop::ESTOP_ACTION_LINE_DEAD, 0);
    }
    let mut state = SensorState::new();
    azos_behavior::sensor_bus::SENSOR_BUS.snapshot(&mut state);
    state.timestamp = now;
    L0.publish(cap_of(azos_behavior::safety::safety_check(&state).action), now);
    azos_robot::motor::motor_recap();
    #[cfg(feature = "rc-input")]
    {
        rc_enforce(now);
        static MANUAL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        let mut manual = MANUAL.load(Ordering::Relaxed);
        let sticks = rc_sticks(now, &mut manual);
        #[cfg(feature = "effect-gate")]
        rc_record(sticks);
        match sticks {
            Some((l, r)) => {
                RC_OVERRIDE.publish((((l as i16 as u16 as u32) << 16) | r as i16 as u16 as u32) as i32, now);
            }
            None => RC_OVERRIDE.withdraw(),
        }
        MANUAL.store(manual, Ordering::Relaxed);
    }
    #[cfg(feature = "geofence")]
    fence_tick(&state);
    let _ = PASSES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_add(1)));
}

#[cfg(feature = "rc-input")]
fn rc_verdict(now: u64) -> azos_behavior::rc_link::RcVerdict {
    use azos_behavior::rc_link::{rc_evaluate, RcPolicy};
    use azos_robot_drivers::rc;
    const POLICY: RcPolicy = RcPolicy::from_limits(azos_time::TIMER_FREQ as u64);
    let verdict = rc_evaluate(&POLICY, rc::rc_frames_seen(), rc::rc_read(), rc::rc_last_update(), now);
    #[cfg(feature = "rc-failsafe-canary")]
    let verdict = match verdict {
        azos_behavior::rc_link::RcVerdict::LinkLoss { .. } => azos_behavior::rc_link::RcVerdict::Passive,
        v => v,
    };
    verdict
}

/// One edge per source (`Held`). Link loss and a held kill switch each latch once. A latch another source still holds is armed again, however long the condition lasts.
#[cfg(feature = "rc-input")]
fn rc_stop(src: azos_actuation::estop::Held, asserted: bool, detail: u32, what: &str) {
    if src.stop(asserted, detail) == Some(true) {
        let _ = azos_behavior::logger::log_safety_violation_durable(
            azos_behavior::logger::SAFETY_ESTOP, src.action(), detail);
        azos_records::kwarn!("[RC] {} — e-stop latched (SAFETY_ESTOP action {} detail {})", what, src.action(), detail);
    }
}

/// Link loss (`RC_FAILSAFE_ESTOP`) and the kill switch latch the e-stop. Any other verdict clears both edges.
#[cfg(feature = "rc-input")]
fn rc_enforce(now: u64) {
    use azos_actuation::estop::Held;
    use azos_behavior::rc_link::{link_loss_detail, RcVerdict};
    let verdict = rc_verdict(now);
    let (lost, what) = match verdict {
        RcVerdict::LinkLoss { age_ms } => (Some(link_loss_detail(age_ms)),
            if age_ms.is_none() { "link lost (receiver failsafe)" } else { "link lost (no frame within RC_LINK_TIMEOUT_MS)" }),
        _ => (None, ""),
    };
    let lost = lost.filter(|_| azos_limits::RC_FAILSAFE_ESTOP);
    rc_stop(Held::RcLinkLoss, lost.is_some(), lost.unwrap_or(0), what);
    let kill = match verdict {
        RcVerdict::Kill { pulse_us } => Some(pulse_us as u32),
        _ => None,
    };
    rc_stop(Held::RcKill, kill.is_some(), kill.unwrap_or(0), "kill switch");
}

/// Stick drive in manual override, or `None`. `manual` remembers the previous state so the console logs the edges.
#[cfg(feature = "rc-input")]
fn rc_sticks(now: u64, manual: &mut bool) -> Option<(i32, i32)> {
    use azos_behavior::rc_link::RcVerdict;
    let sticks = match rc_verdict(now) {
        RcVerdict::Manual { left, right } => Some((left, right)),
        _ => None,
    };
    match (*manual, sticks) {
        (true, None) => azos_records::kwarn!("[RC] manual override off"),
        (false, Some((l, r))) => azos_records::kwarn!("[RC] manual override on: sticks ask ({},{})", l, r),
        _ => {}
    }
    *manual = sticks.is_some();
    if cfg!(feature = "rc-stick-canary") { None } else { sticks }
}

/// Same admission path as `motor_host`: each wheel is recorded when the override starts and whenever the sticks change.
/// A full queue drops the record, not the operator's control. The next pass tries again. Nothing is recorded while halted, because nothing moves (`motor_host::through_gate`).
/// Leaving override is not an effect. The loop goes back to the command channel.
#[cfg(all(feature = "rc-input", feature = "effect-gate"))]
fn rc_record(sticks: Option<(i32, i32)>) {
    use core::sync::atomic::AtomicU64;
    // Two i16 sticks fit in 32 bits, so this cannot be a real pair.
    const NONE: u64 = u64::MAX;
    static LAST: AtomicU64 = AtomicU64::new(NONE);
    let Some((l, r)) = sticks else {
        LAST.store(NONE, Ordering::Relaxed);
        return;
    };
    let packed = (l as i16 as u16 as u64) << 16 | r as i16 as u16 as u64;
    if LAST.load(Ordering::Relaxed) == packed || azos_robot::motor_halted() {
        return;
    }
    let tid = azos_sched::current_task_tid();
    let mut recorded = true;
    for (wheel, v) in [(0, l), (1, r)] {
        let (effect, _) = crate::actuation::gate_pair(&azos_syscall::motor_host::command_effect(wheel, v, tid, 0));
        recorded &= azos_actuation::effect_gate::record_unrefused(&effect);
    }
    if recorded {
        LAST.store(packed, Ordering::Relaxed);
    }
}

/// Arms on the first good fix. A breach latches the e-stop and writes one durable record. `Held::Geofence` blocks a second latch.
#[cfg(feature = "geofence")]
fn fence_tick(state: &SensorState) {
    #[cfg(not(feature = "fence-arm-canary"))]
    if let Some((lat, lon, radius)) = azos_behavior::safety::geofence_arm_home(state) {
        azos_records::kprintln!("[GEOFENCE] armed at home fix ({},{}) udeg, radius {} m", lat, lon, radius);
    }
    if let Some(overshoot_m) = azos_behavior::safety::geofence_breach_latch(state) {
        let _ = azos_behavior::logger::log_safety_violation_durable(
            azos_behavior::logger::SAFETY_ESTOP, azos_behavior::safety::ESTOP_ACTION_GEOFENCE, overshoot_m);
        azos_records::kwarn!("[SAFETY] geofence breach — motors stopped, envelope latched ({} m beyond the fence)",
                             overshoot_m);
    }
}

/// Each `PKT_ESTOP` on this line latches in the kernel. No ring-3 program and no TCP sit on the path.
/// From `actuation::install` the line belongs to the kernel and carries nothing else on a robot. The enforcer polls it; the ring holds several frames between polls, and each poll drains it.
/// `ESTOP_LEGACY_UART` frames have no key. Under `ESTOP_INGRESS_UART` the ingress reads the line and passes the bytes to [`legacy_estop_bytes`].
#[cfg(feature = "estop-legacy-uart")]
fn bridge_estop() {
    use azos_drv_bus::uart_bridge as bridge;
    use azos_behavior::companion_protocol::take_estop_frames;
    if cfg!(feature = "estop-ingress-uart") || !bridge::bridge_is_ready() {
        return;
    }
    let estops = {
        let mut g = LINE.lock();
        let (buf, len) = &mut *g;
        let mut estops = 0;
        // Spare room means the ring is empty. The cap keeps a noisy line from stalling the enforcer.
        for _ in 0..16 {
            let room = buf.len() - *len;
            let n = (bridge::bridge_recv(&mut buf[*len..]).max(0) as usize).min(room);
            let (found, keep) = take_estop_frames(buf, *len + n);
            estops += found;
            *len = keep;
            if n < room {
                break;
            }
        }
        estops
    };
    if estops > 0 {
        crate::frames::authority_frame(azos_behavior::companion_protocol::PKT_ESTOP, &[]);
    }
}

/// Receive buffer for the CRC8 `PKT_ESTOP` reader.
#[cfg(feature = "estop-legacy-uart")]
static LINE: azos_sync::SpinLock<([u8; 256], usize)> = azos_sync::SpinLock::new(([0; 256], 0));

/// CRC8 `PKT_ESTOP` parse of bytes the ingress already took off the line.
#[cfg(all(feature = "estop-ingress-uart", feature = "estop-legacy-uart"))]
pub(crate) fn legacy_estop_bytes(mut bytes: &[u8]) {
    use azos_behavior::companion_protocol::take_estop_frames;
    let estops = {
        let mut g = LINE.lock();
        let (buf, len) = &mut *g;
        let mut estops = 0;
        while !bytes.is_empty() {
            let n = bytes.len().min(buf.len() - *len);
            buf[*len..*len + n].copy_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            let (found, keep) = take_estop_frames(buf, *len + n);
            estops += found;
            *len = keep;
            if n == 0 {
                break;
            }
        }
        estops
    };
    if estops > 0 {
        crate::frames::authority_frame(azos_behavior::companion_protocol::PKT_ESTOP, &[]);
    }
}
