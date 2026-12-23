// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tightening is always admitted: an e-stop, arming degraded mode, a higher semantic level, the low-confidence cap.
//! Clearing degraded mode, lowering the level, or, while contained, a payload or config frame that turns something on or moves it, needs the operator's warrant, checked like an e-stop release. Spray, buzzer, and camera power off stay unsigned.

use azos_behavior::companion_protocol::*;
use azos_behavior::logger;
use azos_behavior::safety;
use azos_records::kprintln;
use azos_syscall::authority_host::StopTaken;

azos_common::ro_hook! {
    static BUZZER_BEEP_FN: fn() -> bool;
}
azos_common::ro_hook! {
    static BUZZER_SIREN_FN: fn() -> bool;
}
azos_common::ro_hook! {
    static BUZZER_OFF_FN: fn() -> bool;
}

/// The buzzer's three calls. The kernel sets them once, at boot.
pub fn set_buzzer(beep: fn() -> bool, siren: fn() -> bool, off: fn() -> bool) {
    BUZZER_BEEP_FN.set(beep);
    BUZZER_SIREN_FN.set(siren);
    BUZZER_OFF_FN.set(off);
}

pub fn submitted(kind: u8, payload: &[u8], _tid: u32) -> StopTaken {
    authority_frame(kind, payload)
}

/// What a stop frame did, `NotTaken` for the other kinds and for a refused frame.
pub fn authority_frame(kind: u8, payload: &[u8]) -> StopTaken {
    let contained = azos_caps::cap::degraded_active();
    let body = match relax_body_len(kind, payload, contained, azos_caps::cap::degrade_level()) {
        None => payload,
        Some(n) => match warranted(kind, payload, n) {
            Some(body) => body,
            None => {
                safety::record_unsigned_relax(kind, payload.first().copied().unwrap_or(0));
                azos_records::kwarn!("[COMPANION] frame 0x{:02x} refused: relaxing needs the operator's warrant", kind);
                return StopTaken::NotTaken;
            }
        },
    };
    match kind {
        PKT_ACTUATOR => {
            azos_behavior::link_watch::LINK.heard(azos_time::now());
            // The companion's own doubt only tightens. It sets the cap. Only the operator's degrade clear lifts it.
            if decode_actuator_cmd(body).is_some_and(|c| c.is_low_confidence()) {
                safety::cmd_set_low_confidence(true);
            }
        }
        PKT_CONFIG => {
            if let Some(cfg) = decode_config_cmd(body) {
                config(cfg);
            }
        }
        PKT_PAYLOAD => {
            if let Some(cmd) = decode_payload_cmd(body) {
                azos_behavior::payload::payload_exec(cmd);
            }
        }
        PKT_ESTOP => {
            use azos_actuation::fault_stop::{self, Outcome};
            let did = fault_stop::by_companion();
            match did {
                Outcome::Stopped => azos_records::kwarn!("[COMPANION] ESTOP received — motors stopped"),
                Outcome::Landing { first: true } => azos_records::kwarn!("[COMPANION] ESTOP received in the air — landing, latched once down"),
                Outcome::Held | Outcome::Landing { first: false } => {}
            }
            return StopTaken::of(did.is_landing());
        }
        PKT_DEGRADE => degrade(body),
        PKT_LINK_STATE => link_state(body),
        PKT_SEMANTIC_LEVEL => {
            let malformed = body.is_empty();
            let level = body.first().copied().unwrap_or(azos_caps::cap::DEGRADE_LEVEL_CONTAINED);
            let previous = azos_caps::cap::degrade_level();
            azos_caps::cap::degrade_level_set(level);
            let effective = azos_caps::cap::degrade_level();
            kprintln!("[COMPANION] semantic level set to {}", effective);
            if let Some((v, a, d)) = logger::semantic_level_record(malformed, effective, previous) {
                logger::log_safety_violation(v, a, d);
            }
        }
        PKT_MODE => {
            if !hold_release_frame(body) {
                if let Some(m) = decode_mode_cmd(body) {
                    mode(m, body);
                }
            }
        }
        _ => logger::log_safety_violation(logger::SAFETY_UNKNOWN_PKT, kind, payload.len() as u32),
    }
    StopTaken::NotTaken
}

/// The first `n` bytes, once the nonce and signature that follow verify for `kind` and exactly those bytes.
fn warranted(kind: u8, payload: &[u8], n: usize) -> Option<&[u8]> {
    if payload.len() < n + safety::RELEASE_PROOF_BYTES {
        return None;
    }
    let (body, proof) = payload.split_at(n);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&proof[..8]);
    let mut sig = [0u8; safety::RELEASE_SIG_BYTES];
    sig.copy_from_slice(&proof[8..8 + safety::RELEASE_SIG_BYTES]);
    safety::verify_operator_relax(kind, body, u64::from_be_bytes(nonce), &sig).ok().map(|_| body)
}

fn config(cfg: ConfigCmd) {
    match cfg.config_key {
        CFG_KEY_BUZZER => {
            let call = match cfg.value {
                BUZZER_BEEP => BUZZER_BEEP_FN.get(),
                BUZZER_SIREN => BUZZER_SIREN_FN.get(),
                BUZZER_OFF => BUZZER_OFF_FN.get(),
                _ => None,
            };
            if let Some(f) = call {
                let _ = f();
            }
        }
        CFG_KEY_CAMERA => {
            if cfg.value == CAMERA_PWR_ON {
                azos_drv_sensor::csi::csi_power_on();
            } else if cfg.value == CAMERA_PWR_OFF {
                azos_drv_sensor::csi::csi_power_off();
            }
        }
        _ => {}
    }
}

/// A loss report arms the profile's containment. A session reported up arms the silence watch (`link_tick`).
/// A new session after one that ended lets a drone's flight handoff lapse. Containment stays up until the operator's signed degrade clear.
fn link_state(body: &[u8]) {
    let now = azos_time::now();
    let report = azos_behavior::link_watch::LINK.report(body, now);
    if report.reconnected {
        azos_behavior::link_watch::flight_handoff_clear();
    }
    if let Some(loss) = report.loss {
        companion_lost(loss, now);
    }
}

/// A session that was reported up and then went quiet: the engine is gone.
pub fn link_tick(now: u64) {
    let silence = azos_behavior::containment::LINK_SILENCE_MS * azos_time::TIMER_FREQ / 1000;
    if let Some(loss) = azos_behavior::link_watch::LINK.tick(now, silence) {
        companion_lost(loss, now);
    }
}

/// An unknown robot type is contained as a ground robot.
fn companion_lost(loss: azos_behavior::link_watch::Loss, now: u64) {
    contain(now);
    azos_records::kwarn!("[COMPANION] link lost ({:?}): containment armed", loss);
    logger::log_safety_violation(logger::SAFETY_DEGRADE, 1, DEGRADE_REASON_COMPANION_LOST as u32);
}

pub(crate) fn contain(now: u64) {
    use azos_behavior::containment::Profile;
    let fx = Profile::from_id(safety::safety_robot_type()).unwrap_or(Profile::Wheeled).effects();
    if fx.flight_handoff {
        azos_behavior::link_watch::flight_handoff_request(now);
    }
    if fx.posture_hold {
        hold_posture();
    }
    if fx.stop_drive {
        azos_caps::cap::degraded_set(true);
    }
}

/// Humanoid posture hold. There is no posture code. Degraded mode, which `companion_lost` arms next, stops every drive through the motor gate.
fn hold_posture() {}

/// Any reason arms degraded mode. A missing reason byte counts as malformed.
/// `DEGRADE_CLEAR` reaches here only with the operator's warrant, and lifts degraded mode and the low-confidence cap.
fn degrade(body: &[u8]) {
    let malformed = body.is_empty();
    let reason = body.first().copied().unwrap_or(DEGRADE_REASON_MALFORMED);
    if reason == DEGRADE_CLEAR {
        azos_caps::cap::degraded_set(false);
        azos_behavior::link_watch::flight_handoff_clear();
        safety::cmd_set_low_confidence(false);
        azos_records::kwarn!("[COMPANION] degraded mode cleared by verified operator authority");
        logger::log_safety_violation(logger::SAFETY_DEGRADE, 0, 0);
    } else {
        azos_caps::cap::degraded_set(true);
        if malformed {
            azos_records::kwarn!("[COMPANION] degraded mode armed — reason byte missing");
        } else {
            azos_records::kwarn!("[COMPANION] degraded mode armed — reason {}", reason);
        }
        logger::log_safety_violation(logger::SAFETY_DEGRADE, 1, reason as u32);
    }
}

/// The e-stop clears only with the operator's verified release proof.
/// A mode change does not lift degraded mode. Only the signed `PKT_DEGRADE` clear does. The attempt is refused and recorded.
fn mode(m: ModeCmd, payload: &[u8]) {
    if let Some((should_clear, action_code)) = mode_estop_record(m.mode_id, safety::estop_is_active()) {
        if should_clear {
            // The warrant names the arming it releases, and the signature covers that name.
            let mut arming = 0u64;
            let released = if payload.len() >= 1 + safety::LATCH_PROOF_BYTES {
                arming = u64::from_be_bytes(payload[1..9].try_into().unwrap());
                let nonce = u64::from_be_bytes(payload[9..17].try_into().unwrap());
                let mut sig = [0u8; safety::RELEASE_SIG_BYTES];
                sig.copy_from_slice(&payload[17..17 + safety::RELEASE_SIG_BYTES]);
                safety::release_by_warrant(arming, None, nonce, &sig).ok()
            } else {
                None
            };
            if let Some(released) = released {
                match released {
                    safety::Release::Cleared | safety::Release::ClearedPastDead(_) => {
                        azos_records::kwarn!("[COMPANION] ESTOP cleared by verified operator authority");
                        let _ = logger::log_safety_violation_durable(logger::SAFETY_ESTOP, action_code, m.mode_id as u32);
                    }
                    safety::Release::NotAtArming => {
                        azos_records::kwarn!("[COMPANION] ESTOP release refused: the latch is not armed at arming {}", arming);
                        let _ = logger::log_safety_violation_durable(
                            logger::SAFETY_ESTOP, safety::ESTOP_ACTION_RELEASE_RACED, arming as u32);
                    }
                    safety::Release::Relatched(held) => azos_records::kwarn!(
                        "[COMPANION] ESTOP release refused: {:?} still holds, the latch is armed again at arming {}",
                        held, safety::arming_of(safety::estop_state())),
                }
            } else if let Some(n) = safety::note_refused_estop_clear() {
                azos_records::kwarn!("[COMPANION] ESTOP_RESET recorded as a REQUEST — no verified operator authority, \
                    ESTOP stays armed at arming {} (refusal #{})", safety::arming_of(safety::estop_state()), n);
                let _ = logger::log_safety_violation_durable(
                    logger::SAFETY_ESTOP, safety::ESTOP_ACTION_REFUSED_MIRROR, (n << 8) | m.mode_id as u32);
            }
        } else if let Some(n) = safety::note_refused_estop_clear() {
            azos_records::kwarn!("[COMPANION] MODE mode_id={} is not the reset id — ESTOP stays armed (refusal #{})",
                m.mode_id, n);
            let _ = logger::log_safety_violation_durable(logger::SAFETY_ESTOP, action_code, (n << 8) | m.mode_id as u32);
        }
    }
    if let Some((should_clear, action_code, detail)) = mode_degrade_record(m.mode_id, azos_caps::cap::degraded_active()) {
        if should_clear {
            safety::record_unsigned_relax(PKT_MODE, m.mode_id);
            azos_records::kwarn!("[COMPANION] MODE does not clear degraded mode: the operator's signed degrade clear does");
        } else {
            logger::log_safety_violation(logger::SAFETY_DEGRADE, action_code, detail);
        }
    }
}

/// Reserved reset mode id, then the operator's release proof and the device (`safe_state::release_from_frame`).
/// Returns `true` when the frame was one of those. The e-stop latch and degraded mode stay untouched.
/// `Rule::SafeState` records the release and each refusal. Printing only. A refusal is metered like a refused e-stop clear.
#[cfg(feature = "effect-gate")]
fn hold_release_frame(payload: &[u8]) -> bool {
    use azos_actuation::safe_state::ReleaseError;
    let Some((&mode_id, body)) = payload.split_first() else { return false };
    if !mode_clears_containment(mode_id) {
        return false;
    }
    match azos_actuation::safe_state::release_from_frame(body) {
        None => false,
        Some(Ok(())) => {
            azos_records::kwarn!("[COMPANION] device hold released by verified operator authority");
            true
        }
        Some(Err(e)) => {
            if let Some(n) = safety::note_refused_estop_clear() {
                let why = match e {
                    ReleaseError::NotHeld => "not held",
                    ReleaseError::TooEarly { .. } => "inside the minimum hold",
                    ReleaseError::NoWarrant(_) => "no valid warrant",
                };
                azos_records::kwarn!("[COMPANION] device hold release refused: {} (refusal #{})", why, n);
            }
            true
        }
    }
}

#[cfg(not(feature = "effect-gate"))]
fn hold_release_frame(_payload: &[u8]) -> bool {
    false
}
