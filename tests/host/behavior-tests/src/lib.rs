// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A reachable panic in these parsers resets the board, because they run with panic = "abort".
//! A wrong actuator decode is a movement the robot performs, not an error it reports.

// Every driver name below is the one host stand-in `beh_test_drivers`.
extern crate beh_test_drivers as azos_drv_actuator;
extern crate beh_test_drivers as azos_drv_base;
extern crate beh_test_drivers as azos_drv_gpio;
extern crate beh_test_drivers as azos_drv_irqchip;
extern crate beh_test_drivers as azos_time;
extern crate beh_test_drivers as azos_console;
extern crate beh_test_drivers as azos_wcet;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[cfg(test)]
#[path = "../../../../userspace/services/companion_client/src/behave.rs"]
mod behave;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[cfg(test)]
#[path = "../../../../userspace/services/companion_client/src/wire.rs"]
mod wire;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[cfg(test)]
#[path = "../../../../userspace/services/companion_client/src/camera.rs"]
mod camera;
#[cfg(test)]
mod camera_tests;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[cfg(test)]
#[path = "../../../../userspace/services/companion_client/src/ml.rs"]
mod ml;
#[cfg(test)]
mod ml_tests;
#[cfg(test)]
mod behave_tests;
// `stopask.rs` names the outcomes as its two programs import them.
#[cfg(test)]
use azos_devif::outcome;
#[cfg(test)]
#[path = "../../../../userspace/services/companion_client/src/stopask.rs"]
mod stopask;
#[cfg(test)]
mod stopask_tests;
#[cfg(test)]
#[path = "../../../../userspace/services/reflex/src/decide.rs"]
mod reflex_decide;
#[cfg(test)]
mod reflex_tests;
#[cfg(test)]
mod refused_writes;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/containment.rs"]
mod containment;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/link_watch.rs"]
mod link_watch;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/flight/src/failsafe.rs"]
mod failsafe;
#[cfg(test)]
mod containment_tests;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/companion_protocol.rs"]
mod companion_protocol;

#[cfg(test)]
mod framing {
    use super::companion_protocol::*;

    /// Magic, type, little-endian length, payload, then CRC-8 over the header and payload.
    fn packet(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![MAGIC[0], MAGIC[1], kind,
                         (payload.len() & 0xFF) as u8,
                         (payload.len() >> 8) as u8];
        p.extend_from_slice(payload);
        let crc = crc8(&p[..5 + payload.len()]);
        p.push(crc);
        p
    }

    #[test]
    fn a_well_formed_packet_parses_to_its_payload_window() {
        let pkt = packet(PKT_ACTUATOR, &[1, 2, 3, 4]);
        let (kind, off, len, total) = parse_packet(&pkt).expect("valid packet");
        assert_eq!(kind, PKT_ACTUATOR);
        assert_eq!(&pkt[off..off + len], &[1, 2, 3, 4]);
        assert_eq!(total, pkt.len());
    }

    /// Either a changed payload bit or a changed checksum must invalidate the frame.
    #[test]
    fn a_corrupt_packet_is_refused() {
        let good = packet(PKT_ACTUATOR, &[1, 2, 3, 4]);
        let mut bit = good.clone();
        bit[6] ^= 0x01;
        assert!(parse_packet(&bit).is_none(), "payload bit flip must fail CRC");
        let mut crc = good.clone();
        let last = crc.len() - 1;
        crc[last] ^= 0xFF;
        assert!(parse_packet(&crc).is_none(), "wrong CRC must be refused");
    }

    /// Each magic byte is checked even when the frame has a valid CRC.
    #[test]
    fn a_wrong_magic_is_refused() {
        for i in 0..MAGIC.len() {
            let mut p = packet(PKT_ACTUATOR, &[1]);
            p[i] ^= 1;
            let last = p.len() - 1;
            p[last] = crc8(&p[..last]);
            assert!(parse_packet(&p).is_none(), "accepted invalid magic byte {i}");
        }
    }

    /// A frame claiming the maximum payload length must fit before the parser reads its CRC.
    #[test]
    fn a_length_beyond_the_buffer_is_refused_not_read() {
        let mut p = packet(PKT_ACTUATOR, &[1, 2, 3, 4]);
        p[3] = 0xFF;
        p[4] = 0xFF;
        assert!(parse_packet(&p).is_none());
    }

    /// A stream read can end at any byte in a frame.
    #[test]
    fn every_truncation_is_refused_without_panicking() {
        let full = packet(PKT_ACTUATOR, &[1, 2, 3, 4]);
        for n in 0..full.len() {
            assert!(parse_packet(&full[..n]).is_none(),
                    "a {n}-byte prefix must not parse");
        }
        assert!(parse_packet(&full).is_some(), "the whole packet still parses");
    }
}

#[cfg(test)]
mod bridge_estop_frames {
    use super::companion_protocol::*;

    fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; FRAME_OVERHEAD + payload.len()];
        let n = build_packet(kind, payload, &mut out);
        out.truncate(n);
        out
    }

    /// Noise, a corrupt frame and other kinds are skipped, and a split e-stop counts once when it completes.
    /// **Canary.** Count every whole frame: the actuator frame counts.
    #[test]
    fn only_whole_estop_frames_count() {
        let estop = frame(PKT_ESTOP, &[]);
        let act = frame(PKT_ACTUATOR, &[0x01, 0x02, 0x00, 0x10, 0x00, 0x10, 0x00]);
        let mut bad = frame(PKT_ESTOP, &[]);
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let mut buf = [0u8; 256];
        let mut line: Vec<u8> = vec![0x00, 0x42, 0x7F];
        line.extend(&act);
        line.extend(&bad);
        line.extend(&estop);
        line.extend(&estop[..3]);
        buf[..line.len()].copy_from_slice(&line);
        let (n, keep) = take_estop_frames(&mut buf, line.len());
        assert_eq!((n, keep), (1, 3), "one e-stop, and the start of the next kept");
        buf[keep..keep + estop.len() - 3].copy_from_slice(&estop[3..]);
        assert_eq!(take_estop_frames(&mut buf, keep + estop.len() - 3), (1, 0), "the split e-stop counted once");
        let junk = [0x10u8; 40];
        buf[..40].copy_from_slice(&junk);
        assert_eq!(take_estop_frames(&mut buf, 40), (0, 0), "noise was kept");
    }

    /// A truncated header must not hide the e-stop inside its claim,
    /// and a start longer than one e-stop frame is not kept.
    /// **Canary.** Stop the scan at the first frame start that does not parse: the e-stop counts 0.
    #[test]
    fn a_truncated_header_does_not_hide_an_estop() {
        let estop = frame(PKT_ESTOP, &[]);
        let mut buf = [0u8; 256];
        for kind in [PKT_ACTUATOR, PKT_ESTOP] {
            let mut line = vec![MAGIC[0], MAGIC[1], kind, 64, 0];
            line.extend(&estop);
            buf[..line.len()].copy_from_slice(&line);
            assert_eq!(take_estop_frames(&mut buf, line.len()), (1, 0), "kind {kind:#x}: an e-stop behind a truncated header");
        }
        let mut line = estop[..4].to_vec();
        line.extend(&estop);
        buf[..line.len()].copy_from_slice(&line);
        assert_eq!(take_estop_frames(&mut buf, line.len()), (1, 0), "an e-stop behind a truncated e-stop header");
        let line = [MAGIC[0], MAGIC[1], PKT_ACTUATOR, 7];
        buf[..4].copy_from_slice(&line);
        assert_eq!(take_estop_frames(&mut buf, 4), (0, 0), "the start of a frame that is not an e-stop was kept");
        let line = [MAGIC[0], MAGIC[1], PKT_ESTOP, 200, 0];
        buf[..5].copy_from_slice(&line);
        assert_eq!(take_estop_frames(&mut buf, 5), (0, 0), "an e-stop header longer than an e-stop frame was kept");
    }
}

#[cfg(test)]
mod relax_classification {
    use super::companion_protocol::*;

    /// Tightening needs no warrant; clearing degrade, lowering the level,
    /// or an effect while contained asks for the body.
    /// **Canary.** Treat a lower level as tightening: the relax passes unsigned.
    #[test]
    fn only_a_relaxation_asks_for_a_warrant() {
        assert_eq!(relax_body_len(PKT_DEGRADE, &[DEGRADE_REASON_MALFORMED], false, 0), None);
        assert_eq!(relax_body_len(PKT_DEGRADE, &[], false, 0), None, "a missing reason arms, it does not clear");
        assert_eq!(relax_body_len(PKT_DEGRADE, &[DEGRADE_CLEAR], true, 3), Some(1));
        assert_eq!(relax_body_len(PKT_SEMANTIC_LEVEL, &[2], false, 1), None, "raising the level is tightening");
        assert_eq!(relax_body_len(PKT_SEMANTIC_LEVEL, &[1], false, 1), None, "the same level relaxes nothing");
        assert_eq!(relax_body_len(PKT_SEMANTIC_LEVEL, &[0], false, 3), Some(1));
        assert_eq!(relax_body_len(PKT_SEMANTIC_LEVEL, &[], false, 3), None, "a missing level contains");
        assert_eq!(relax_body_len(PKT_PAYLOAD, &[0; 5], false, 0), None);
        assert_eq!(relax_body_len(PKT_PAYLOAD, &[PAYLOAD_TYPE_SPRAY, 0, 1, 0, 0], true, 3), Some(PAYLOAD_PAYLOAD_SIZE));
        assert_eq!(relax_body_len(PKT_CONFIG, &[CFG_KEY_BUZZER, BUZZER_BEEP, 0, 0], true, 0), Some(CONFIG_PAYLOAD_SIZE));
        assert_eq!(relax_body_len(PKT_ESTOP, &[], true, 3), None, "an e-stop is never a relaxation");
    }

    /// While contained, an off that makes the machine safer passes unsigned,
    /// and a frame too short to read asks like an act.
    /// **Canary.** Count every payload and config frame as acting while contained: spray off asks for a warrant.
    #[test]
    fn contained_an_off_frame_needs_no_warrant() {
        let pl = |t: u8, v: u8| [t, 0, v, 0, 0];
        let cf = |k: u8, v: u8| [k, v, 0, 0];
        assert_eq!(relax_body_len(PKT_PAYLOAD, &pl(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF), true, 3), None, "spray off asked for a warrant");
        assert_eq!(relax_body_len(PKT_CONFIG, &cf(CFG_KEY_BUZZER, BUZZER_OFF), true, 3), None, "buzzer off asked for a warrant");
        assert_eq!(relax_body_len(PKT_CONFIG, &cf(CFG_KEY_CAMERA, CAMERA_PWR_OFF), true, 3), None, "camera power off asked for a warrant");
        assert_eq!(relax_body_len(PKT_PAYLOAD, &pl(PAYLOAD_TYPE_SPRAY, 1), true, 3), Some(PAYLOAD_PAYLOAD_SIZE));
        assert_eq!(relax_body_len(PKT_PAYLOAD, &pl(PAYLOAD_TYPE_GRIPPER, PAYLOAD_OFF), true, 3), Some(PAYLOAD_PAYLOAD_SIZE), "a gripper move is an act");
        assert_eq!(relax_body_len(PKT_PAYLOAD, &pl(PAYLOAD_TYPE_CAM_TRIGGER, PAYLOAD_OFF), true, 3), Some(PAYLOAD_PAYLOAD_SIZE));
        assert_eq!(relax_body_len(PKT_CONFIG, &cf(CFG_KEY_CAMERA, CAMERA_PWR_ON), true, 3), Some(CONFIG_PAYLOAD_SIZE));
        assert_eq!(relax_body_len(PKT_PAYLOAD, &[PAYLOAD_TYPE_SPRAY, 0], true, 3), Some(PAYLOAD_PAYLOAD_SIZE), "a short frame passed unsigned");
        assert_eq!(relax_body_len(PKT_PAYLOAD, &pl(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF), false, 0), None);
    }
}

#[cfg(test)]
mod actuator {
    use super::companion_protocol::*;

    /// A byte-order or sign mistake still yields a legal PWM value, so the motor turns the wrong way.
    #[test]
    fn channels_are_signed_little_endian() {
        let mut p = vec![0u8, 2, 0];
        p.extend_from_slice(&(-300i16).to_le_bytes());
        p.extend_from_slice(&(300i16).to_le_bytes());
        let c = decode_actuator_cmd(&p).expect("well-formed command");
        assert_eq!(c.n_channels, 2);
        assert_eq!(c.channels[0], -300, "reverse must stay reverse");
        assert_eq!(c.channels[1], 300);
    }

    /// `n` is one attacker-controlled byte against eight channels; a short payload or a longer write is out of bounds.
    #[test]
    fn an_oversized_channel_count_cannot_overflow_the_array() {
        let mut p = vec![0u8, 255, 0];
        for i in 0..255i16 { p.extend_from_slice(&i.to_le_bytes()); }
        let c = decode_actuator_cmd(&p).expect("long but well-formed");
        assert_eq!(c.n_channels as usize, MAX_CHANNELS,
                   "only MAX_CHANNELS may be accepted");
        assert!(decode_actuator_cmd(&[0, 255, 0]).is_none(),
                "a count the payload cannot back must be refused");
    }

    /// Indexing a payload shorter than the three-byte header would panic.
    #[test]
    fn a_short_payload_is_refused() {
        for n in 0..3usize {
            assert!(decode_actuator_cmd(&vec![0u8; n]).is_none(),
                    "{n} bytes is shorter than the 3-byte header");
        }
        let c = decode_actuator_cmd(&[0, 0, 0]).expect("zero channels is legal");
        assert_eq!(c.n_channels, 0);
    }

    /// Slicing `[len - 1]` on an empty predict payload underflows and panics, which resets the board.
    #[test]
    fn an_empty_predict_payload_does_not_underflow() {
        assert!(decode_predict_cmd(&[]).is_none());
    }
}

#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/types.rs"]
mod types;


#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/safety.rs"]
mod safety;

#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/landing.rs"]
mod landing;

// `safety.rs` re-exports this latch, so the kernel and this crate share the same file.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/core/actuation/src/estop.rs"]
mod estop;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/core/actuation/src/providers.rs"]
mod providers;
#[allow(dead_code, reason = "Only the landing clock is used here; the loop watch has its own suite")]
#[path = "../../../../crates/core/actuation/src/liveness.rs"]
mod liveness;

// The companion may request an e-stop release and must never clear the latch.
// `cfg(test)` because `ReleaseAuthority::for_test` exists only under `cfg(test)`.
#[cfg(test)]
mod estop_release_authority;
#[cfg(test)]
mod motor_stop_latch;
mod estop_races; mod geofence_policy; #[cfg(test)] mod drone_landing; #[cfg(test)] mod flight_ops; #[cfg(test)] mod tilt_limits;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/core/actuation/src/operator_key.rs"]
mod operator_key;
#[cfg(test)]
mod operator_key_source;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/core/actuation/src/operator_rotation.rs"]
mod operator_rotation;
#[cfg(test)]
mod operator_rotation_tests;




#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/payload.rs"]
mod payload;



// `snapshot` converts units and applies staleness before `safety.rs` sees a fix.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/sensor_bus.rs"]
mod sensor_bus;



#[cfg(test)]
mod envelope {
    use super::safety::*;

    /// Process-wide e-stop, robot type, confidence and degrade: `geofence` shares them, so this lock is `pub(super)`.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Each test states its own preconditions, so this restores the permissive default.
    fn reset() {
        estop_release(ReleaseAuthority::for_test());
        safety_set_robot_type(ROBOT_TYPE_WHEELED);
        cmd_set_low_confidence(false);
        azos_caps::shim_set_level(0);
        set_thermal_level(0, false);
    }

    // REQ-008
    /// E-stop forces zero, not a low cap, checked against a command that would otherwise be legal.
    #[test]
    fn estop_forces_zero_whatever_else_is_set() {
        let _g = serial();
        reset();
        assert_eq!(motor_envelope(10, -10), (10, -10), "baseline: a small command passes");
        estop_activate();
        assert_eq!(motor_envelope(10, -10), (0, 0), "e-stop must zero a legal command");
        assert_eq!(motor_envelope(100, 100), (0, 0));
        assert_eq!(motor_envelope(i32::MAX, i32::MIN), (0, 0), "including extremes");
        estop_release(ReleaseAuthority::for_test());
        assert_eq!(motor_envelope(10, -10), (10, -10), "and it must be releasable");
    }

    /// Containment after a lost companion link is no way around the e-stop.
    #[test]
    fn estop_cuts_under_every_robot_type() {
        let _g = serial();
        for ty in [ROBOT_TYPE_WHEELED, ROBOT_TYPE_DRONE, ROBOT_TYPE_HUMANOID, ROBOT_TYPE_ACKERMANN] {
            reset();
            safety_set_robot_type(ty);
            estop_activate();
            assert_eq!(motor_envelope(10, 10), (0, 0), "type {ty}");
        }
        reset();
    }

    /// A clamp on only the positive side passes every forward test and lets full-speed reverse through.
    #[test]
    fn the_cap_is_symmetric() {
        let _g = serial();
        reset();
        let cap = SAFETY_WHEELED_MAX_SPEED_PCT as i32;
        assert_eq!(motor_envelope(100, 100), (cap, cap));
        assert_eq!(motor_envelope(-100, -100), (-cap, -cap), "reverse must be capped");
        assert_eq!(motor_envelope(i32::MIN, i32::MAX), (-cap, cap),
                   "extremes must saturate, not wrap");
    }

    /// Low confidence tightens the wheeled cap until confidence recovers.
    #[test]
    fn the_tighter_of_two_caps_wins() {
        let _g = serial();
        reset();
        let low = SAFETY_LOW_CONFIDENCE_CAP_PCT as i32;
        cmd_set_low_confidence(true);
        assert_eq!(motor_envelope(100, -100), (low, -low),
                   "low confidence must beat the wheeled cap");
        cmd_set_low_confidence(false);
        assert_eq!(motor_envelope(100, -100),
                   (SAFETY_WHEELED_MAX_SPEED_PCT as i32,
                    -(SAFETY_WHEELED_MAX_SPEED_PCT as i32)),
                   "and clearing it must restore the wider cap");
    }

    /// A worse degrade level must never permit more speed than a better one; a per-level table breaks that easily.
    #[test]
    fn a_worse_degrade_level_never_permits_more_speed() {
        let _g = serial();
        reset();
        let mut prev = i32::MAX;
        for level in 0..=4u8 {
            azos_caps::shim_set_level(level);
            let (l, _) = motor_envelope(100, 100);
            assert!(l <= prev, "level {level} permits {l} after {prev}");
            assert!(l >= 0, "a cap must never be negative");
            prev = l;
        }
    }

    #[test]
    fn thermal_level_caps_wheels() {
        let _g = serial();
        reset();
        let full = motor_envelope(100, -100);
        set_thermal_level(2, false);
        let slow = motor_envelope(100, -100);
        assert!(slow.0 < full.0 && slow.0 > 0);
        azos_caps::shim_set_level(0);
        assert_eq!(motor_envelope(100, -100), slow);
        set_thermal_level(3, false);
        assert_eq!(motor_envelope(100, -100), (0, 0));
        azos_caps::shim_set_level(2);
        set_thermal_level(0, false);
        assert_eq!(motor_envelope(100, -100), slow);
        reset();
    }

    /// An unknown degrade level fails closed to zero, not to the permissive default.
    #[test]
    fn an_unknown_degrade_level_fails_closed() {
        let _g = serial();
        reset();
        for level in [200u8, 255] {
            azos_caps::shim_set_level(level);
            assert_eq!(motor_envelope(100, 100), (0, 0),
                       "unknown level {level} must not permit motion");
        }
    }

    /// A cap that replaces the command rather than bounding it turns a gentle command into a full-speed one.
    #[test]
    fn the_envelope_never_amplifies() {
        let _g = serial();
        reset();
        for v in [0i32, 1, 5, 37, 79, 80, 81, 100] {
            let (l, r) = motor_envelope(v, -v);
            assert!(l <= v && -r <= v, "input {v} produced ({l}, {r})");
        }
    }
}

// These tests exercise the mode classification helpers. The dispatcher verifies an e-stop
// release warrant. Clearing degraded mode requires a separate signed PKT_DEGRADE command.

#[cfg(test)]
mod mode_reset {
    use super::companion_protocol::*;
    use super::safety::*;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        super::envelope::serial()
    }

    /// Reserve a reset id outside the common operating modes and the zero-fill value.
    #[test]
    fn the_reserved_id_is_not_zero_or_a_small_value() {
        assert_ne!(MODE_ID_ESTOP_RESET, 0);
        assert!(MODE_ID_ESTOP_RESET > 2,
                "small ids are the likeliest candidates for real operating modes");
    }

    /// An unarmed e-stop records `None`, rather than agreeing with whatever the caller assumes.
    #[test]
    fn an_unarmed_estop_records_nothing() {
        assert_eq!(mode_estop_record(MODE_ID_ESTOP_RESET, false), None);
        assert_eq!(mode_estop_record(0, false), None);
    }

    /// The reserved id must say clear, and acting on that answer must clear the real latch.
    #[test]
    fn the_reserved_id_clears_an_armed_estop() {
        let _g = serial();
        estop_release(ReleaseAuthority::for_test());
        estop_activate();
        assert!(estop_is_active(), "precondition: armed");

        let mode = decode_mode_cmd(&[MODE_ID_ESTOP_RESET]).expect("1-byte payload");
        let (should_clear, action_code) = mode_estop_record(mode.mode_id, estop_is_active())
            .expect("estop is armed, so this must record something");
        assert!(should_clear, "the reserved id must say 'clear'");
        assert_eq!(action_code, 3, "a real clear must not be confused with a refusal");
        if should_clear {
            estop_release(ReleaseAuthority::for_test());
        }
        assert!(!estop_is_active(), "reserved id must clear the e-stop");
    }

    /// Every other id, including 0 from a zeroed payload, must leave the latch armed.
    /// A test of only the reserved id stays green if every id clears.
    #[test]
    fn any_other_mode_id_leaves_an_armed_estop_armed() {
        let _g = serial();
        for id in (u8::MIN..=u8::MAX).filter(|&id| id != MODE_ID_ESTOP_RESET) {
            estop_release(ReleaseAuthority::for_test());
            estop_activate();
            assert!(estop_is_active(), "precondition: armed");

            let mode = decode_mode_cmd(&[id]).expect("1-byte payload");
            let (should_clear, action_code) = mode_estop_record(mode.mode_id, estop_is_active())
                .expect("estop is armed, so this must record something");
            assert!(!should_clear, "mode_id={id} must say 'do not clear'");
            assert_eq!(action_code, 4, "a refusal must not be confused with a real clear");
            if should_clear {
                estop_release(ReleaseAuthority::for_test());
            }
            assert!(estop_is_active(), "mode_id={id} must NOT clear the e-stop");
        }
        estop_release(ReleaseAuthority::for_test());
    }

    /// An empty payload is refused, not indexed and not treated as mode id 0.
    #[test]
    fn an_empty_mode_payload_is_refused_not_defaulted() {
        assert!(decode_mode_cmd(&[]).is_none());
    }

    /// Same reserved id as the e-stop gate; a refusal must not collide with degrade 0 (cleared) or 1 (armed).
    #[test]
    fn degraded_mode_is_gated_on_the_same_reserved_id() {
        assert_eq!(mode_degrade_record(MODE_ID_ESTOP_RESET, false), None,
                   "not active: nothing to clear or refuse");

        let (clear, action, detail) = mode_degrade_record(MODE_ID_ESTOP_RESET, true)
            .expect("active, so this must record something");
        assert!(clear, "the reserved id identifies a clear request");
        assert_eq!((action, detail), (0, 1));

        for id in [0u8, 1, 2, 0x7F, 0x80, 0xFE] {
            let (clear, action, detail) = mode_degrade_record(id, true)
                .expect("active, so this must record something");
            assert!(!clear, "mode_id={id} must NOT clear degraded mode");
            assert_eq!(action, 2, "a refusal must not collide with 0 (cleared) or 1 (armed)");
            assert_eq!(detail, id as u32, "detail must carry the rejected mode_id");
        }
    }
}



#[cfg(test)]
mod geofence {
    use super::safety::*;
    use super::types::*;

    /// Shares the envelope lock: `safety_check` reads the same e-stop and robot-type statics, plus `GEOFENCE`.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        super::envelope::serial()
    }

    /// Puts every input back to a known permissive baseline.
    fn reset() {
        estop_release(ReleaseAuthority::for_test());
        safety_set_robot_type(ROBOT_TYPE_WHEELED);
        geofence_disable();
        geofence_test_forget_positions();
        // `IMU_INVALID_SINCE` follows the real clock, which this module does not pin.
        // An earlier test that pinned the clock can leave a bogus elapsed, so reset it here.
        test_reset_imu_incoherence();
    }

    /// A default snapshot has `gps_fix = 0`, so each test opts into a trusted fix explicitly.
    fn far_outside_fix() -> SensorState {
        let mut s = SensorState::new();
        s.gps_fix = 3;
        s.gps_satellites = 8;
        s.gps_lat_udeg = 0;
        s.gps_lon_udeg = 10_000_000; // 10 deg east of centre ~= 1110 km
        s
    }

    /// About 1110 km from a 10 m fence is unambiguously outside; if this misses, the math or the wiring is broken.
    #[test]
    fn a_configured_fence_catches_a_position_far_outside_it() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let r = safety_check(&far_outside_fix());
        assert_eq!(r.violation, SafetyViolation::GeofenceViolation,
            "~1110 km outside a 10 m fence must be flagged");
        assert_eq!(r.action, SafetyAction::EmergencyStop,
            "wheeled cannot RTL, so a breach must e-stop");
    }

    /// The centre must be compliant, or the far-outside test passes against a violation on every position.
    #[test]
    fn a_configured_fence_passes_a_position_at_its_centre() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let mut s = SensorState::new();
        s.gps_fix = 3;
        s.gps_satellites = 8;
        s.gps_lat_udeg = 0;
        s.gps_lon_udeg = 0;
        let r = safety_check(&s);
        assert_eq!(r.violation, SafetyViolation::None,
            "the fence centre itself must read as inside");
        assert_eq!(r.action, SafetyAction::None);
    }

    /// A breach latches the stop and reports how far outside the position was.
    #[test]
    fn a_breach_latches_the_estop_and_reports_the_overshoot() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let s = far_outside_fix();
        let overshoot = geofence_breach_latch(&s)
            .expect("a position outside the fence must latch the stop");
        assert!(estop_is_active(), "the breach must hold the machine");
        assert!(overshoot > 1_000_000,
                "~1110 km beyond a 10 m fence, got {overshoot} m");
        reset();
    }

    static BREACH_STOPS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    static BREACH_PROVIDER: azos_ext_api::Manifest = azos_ext_api::Manifest {
        name: "breach",
        api_level: azos_ext_api::API_LEVEL,
        providers: &[azos_ext_api::Provider {
            name: "breach actuators",
            kinds: &[],
            stop: || { BREACH_STOPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst); },
            panic_stop: || {},
            on_latch: None,
            ready: None,
        }],
        hooks: &[],
    };

    /// The provider stop runs once, after the latch is set.
    /// Canary `geofence-latch-only-canary`: the latch alone, no stop.
    #[test]
    fn a_breach_runs_the_providers_stops() {
        use std::sync::atomic::Ordering;
        let _g = serial();
        reset();
        super::providers::clear_for_tests();
        assert_eq!(super::providers::install(&BREACH_PROVIDER), Ok(()));
        BREACH_STOPS.store(0, Ordering::SeqCst);
        geofence_set(0, 0, 10);
        assert!(geofence_breach_latch(&far_outside_fix()).is_some());
        assert!(estop_is_active());
        assert_eq!(BREACH_STOPS.load(Ordering::SeqCst), 1, "the latch ran no stop");
        super::providers::clear_for_tests();
        reset();
    }

    /// One record per breach: a 10 Hz loop would otherwise fill the recorder and evict everything else.
    #[test]
    fn a_held_latch_does_not_report_the_same_breach_again() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let s = far_outside_fix();
        assert!(geofence_breach_latch(&s).is_some(), "first breach latches");
        assert!(geofence_breach_latch(&s).is_none(),
                "a held latch must not be recorded a second time");
        reset();
    }

    /// A latch another source holds is armed once across 100 ticks outside; a stale fix does not end it.
    /// Coming back inside does, so a release signed before the next breach is stale.
    /// Canary `estop-held-per-tick-canary`.
    #[test]
    fn a_breach_held_for_100_ticks_arms_a_held_latch_once() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let out = far_outside_fix();
        let mut inside = far_outside_fix();
        inside.gps_lon_udeg = 0;
        let mut stale = far_outside_fix();
        stale.gps_fix = 0;
        stale.gps_satellites = 0;
        assert_eq!(geofence_breach_latch(&inside), None);
        assert!(estop_stop(ESTOP_ACTION_RING3, 1), "another source holds the latch");
        let a0 = estop_state() >> 1;
        for _ in 0..100 {
            assert_eq!(geofence_breach_latch(&out), None, "a restop is not the breach's own record");
        }
        assert_eq!(estop_state() >> 1, a0 + 1, "100 ticks outside arm the latch once");
        assert_eq!(geofence_breach_latch(&stale), None);
        assert_eq!(geofence_breach_latch(&out), None);
        assert_eq!(estop_state() >> 1, a0 + 1, "a stale fix does not end the breach");
        let before = estop_state();
        assert_eq!(geofence_breach_latch(&inside), None);
        for _ in 0..100 {
            let _ = geofence_breach_latch(&out);
        }
        assert_eq!(estop_state() >> 1, a0 + 2, "back inside and out again: a new breach");
        assert!(!estop_release_if(ReleaseAuthority::for_test_arming(before >> 1)).cleared(),
                "a release signed before the second breach is stale");
        assert!(estop_is_active());
        reset();
    }

    /// A UWB fix, a position source other than GNSS.
    fn uwb(lon_udeg: i32, quality: FixQuality, age_ms: u32) -> PositionFix {
        PositionFix { source: PositionSource::Uwb, quality, age_ms, lat_udeg: 0, lon_udeg }
    }

    /// A held breach ends only on a good, fresh fix inside from a trusted source; one outside starts its own.
    /// Canary `geofence-any-fix-canary` (a stale or poor fix counts).
    #[test]
    fn a_held_breach_ends_only_on_a_good_fresh_fix_of_a_trusted_source() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        geofence_test_trust(PositionSource::Gnss.bit() | PositionSource::Uwb.bit());
        let mut stale_gnss = far_outside_fix();
        stale_gnss.gps_fix = 0;
        stale_gnss.gps_satellites = 0;
        assert!(geofence_breach_latch(&far_outside_fix()).is_some(), "a GNSS fix outside latches");
        let arming = || estop_state() >> 1;
        for fix in [uwb(0, FixQuality::Good, 5_000), uwb(0, FixQuality::Poor, 0), uwb(0, FixQuality::None, 0)] {
            geofence_report_position(fix);
            assert_eq!(geofence_breach_latch(&stale_gnss), None);
            assert_eq!(estop_release_if(ReleaseAuthority::for_test_arming(arming())), Release::Relatched(Held::Geofence),
                       "{fix:?} ended the breach");
        }
        geofence_test_trust(PositionSource::Gnss.bit());
        geofence_report_position(uwb(0, FixQuality::Good, 0));
        assert_eq!(geofence_breach_latch(&stale_gnss), None);
        assert_eq!(estop_release_if(ReleaseAuthority::for_test_arming(arming())), Release::Relatched(Held::Geofence),
                   "a source the fence does not trust ended the breach");
        geofence_test_trust(PositionSource::Gnss.bit() | PositionSource::Uwb.bit());
        assert_eq!(geofence_breach_latch(&stale_gnss), None);
        assert!(estop_release_if(ReleaseAuthority::for_test_arming(arming())).cleared(),
                "a good, fresh UWB fix inside ended the breach");
        geofence_report_position(uwb(10_000_000, FixQuality::Good, 0));
        assert!(geofence_breach_latch(&stale_gnss).is_some(), "a trusted UWB fix outside is a breach of its own");
        assert_eq!(geofence_status(&stale_gnss), GeofenceStatus::Outside);
        reset();
    }

    #[test]
    fn a_fix_outside_wins_over_one_inside_and_a_stale_one_is_no_evidence() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let both = PositionSource::Gnss.bit() | PositionSource::Uwb.bit();
        let gnss_in = PositionFix { source: PositionSource::Gnss, quality: FixQuality::Good, age_ms: 0, lat_udeg: 0, lon_udeg: 0 };
        let uwb_out = uwb(10_000_000, FixQuality::Good, 0);
        assert_eq!(geofence_judge(&[Some(gnss_in), Some(uwb_out)], both).0, GeofenceStatus::Outside);
        assert_eq!(geofence_judge(&[Some(gnss_in), Some(uwb_out)], PositionSource::Gnss.bit()).0, GeofenceStatus::Inside);
        let old = azos_limits::GEOFENCE_FIX_MAX_AGE_MS as u32 + 1;
        assert_eq!(geofence_judge(&[Some(uwb(0, FixQuality::Good, old))], both).0, GeofenceStatus::Unknown);
        assert_eq!(geofence_judge(&[None, Some(uwb(0, FixQuality::Good, 0))], both).0, GeofenceStatus::Inside);
        reset();
    }

    /// Once latched, the stop holds when the reading leaves `Outside`, including a stale fix reading `Unknown`.
    /// Only an operator clear releases it.
    #[test]
    fn the_latch_holds_after_the_reading_stops_saying_outside() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        assert!(geofence_breach_latch(&far_outside_fix()).is_some());

        let mut stale = far_outside_fix();
        stale.gps_fix = 0; // what `SensorBus::snapshot` leaves on a stale fix
        stale.gps_satellites = 0;
        assert_eq!(geofence_status(&stale), GeofenceStatus::Unknown,
                   "a stale fix is not a position");
        assert!(geofence_breach_latch(&stale).is_none(),
                "no second breach to report");
        assert!(estop_is_active(),
                "the latch must survive the reading going Unknown");

        let mut inside = far_outside_fix();
        inside.gps_lon_udeg = 0;
        assert_eq!(geofence_status(&inside), GeofenceStatus::Inside);
        assert!(estop_is_active(),
                "coming back inside must not release an operator-cleared latch");
        reset();
        assert!(!estop_is_active(), "an operator clear releases it");
    }

    /// Qualities 6, 7 and 8 are dead reckoning, a typed position and a simulator, not a measured fix.
    /// Acting on them stops on a typed number or trusts a drift; quality 3 (PPS) stays in.
    #[test]
    fn only_measured_fix_qualities_move_the_fence() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        for q in [1u8, 2, 3, 4, 5] {
            let mut s = far_outside_fix();
            s.gps_fix = q;
            assert_eq!(geofence_status(&s), GeofenceStatus::Outside,
                       "quality {q} is a measured fix and must be acted on");
        }
        for q in [0u8, 6, 7, 8] {
            let mut s = far_outside_fix();
            s.gps_fix = q;
            assert_eq!(geofence_status(&s), GeofenceStatus::Unknown,
                       "quality {q} is not a measured position");
            assert!(geofence_breach_latch(&s).is_none(),
                    "quality {q} must not stop the machine");
        }
        assert!(!estop_is_active());
        reset();
    }

    /// With `gps_fix = 0` the same far position produces no geofence action, neither safe nor outside.
    #[test]
    fn a_configured_fence_with_no_gps_fix_does_not_act() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        let mut s = far_outside_fix();
        s.gps_fix = 0;
        s.gps_satellites = 0;
        let r = safety_check(&s);
        assert_eq!(r.violation, SafetyViolation::None,
            "an untrustworthy fix must not trigger the fence");
        assert_eq!(r.action, SafetyAction::None);
    }

    /// A disabled fence (`radius_m == 0`) must not measure distance; a bool would conflate that with compliant.
    #[test]
    fn a_disabled_fence_never_triggers_even_with_a_real_fix() {
        let _g = serial();
        reset();
        let mut s = SensorState::new();
        s.gps_fix = 3;
        s.gps_satellites = 8;
        s.gps_lat_udeg = 89_000_000;
        s.gps_lon_udeg = 179_000_000;
        let r = safety_check(&s);
        assert_eq!(r.violation, SafetyViolation::None,
            "a disabled fence must not evaluate distance at all");
    }

    /// A drone's breach has one owner, `geofence_breach`: it lands, and the sensor check says nothing of its own.
    #[test]
    fn drone_outside_fence_lands() {
        let _g = serial();
        reset();
        geofence_test_reset();
        safety_set_robot_type(ROBOT_TYPE_DRONE);
        geofence_set(0, 0, 10);
        assert_eq!(safety_check(&far_outside_fix()).action, SafetyAction::None);
        assert!(geofence_breach(&far_outside_fix()).is_some());
        assert!(super::estop::take_land_request(), "a drone outside its fence is asked to land");
        assert!(!estop_is_active(), "and is not stopped in the air");
        super::estop::land_clear();
        geofence_test_reset();
        super::estop::test_reset_held();
        reset();
    }

    /// Quality 1 with 4 satellites is the weakest trusted fix; one less of either is unknown.
    /// The cases use literals, not the constants, so moving a threshold fails here.
    #[test]
    fn the_fence_acts_on_quality_one_with_four_satellites_and_nothing_less() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        for (fix, sats, acts) in [(1u8, 4u8, true), (0, 9, false), (1, 3, false), (2, 12, true)] {
            let mut s = far_outside_fix();
            s.gps_fix = fix;
            s.gps_satellites = sats;
            let r = safety_check(&s);
            if acts {
                assert_eq!(r.violation, SafetyViolation::GeofenceViolation,
                    "quality {fix} with {sats} satellites must be trusted");
                assert_eq!(geofence_status(&s), GeofenceStatus::Outside);
            } else {
                assert_eq!(r.violation, SafetyViolation::None,
                    "quality {fix} with {sats} satellites must not be trusted");
                assert_eq!(geofence_status(&s), GeofenceStatus::Unknown);
            }
        }
    }

    use super::sensor_bus::{deg7_to_udeg, sample_is_fresh, SensorBus, Sources};
    use azos_drv_base::sensors::{stream as new_stream, Producer, Sensor, Source};
    use azos_robot_sensors as board;

    /// The board's streams are single-producer statics, so a test builds its own.
    struct Rig {
        bus: SensorBus,
        imu: Producer<'static>,
        gps: Producer<'static>,
        battery: Producer<'static>,
        range: Producer<'static>,
    }

    fn stream(of: &Sensor) -> &'static Sensor {
        Box::leak(Box::new(Sensor::new(of.channels(), Source::Stream(Box::leak(Box::new(new_stream()))))))
    }

    fn rig() -> Rig {
        rig_with_imu(&board::IMU_CHANNELS)
    }

    /// The IMU channels are a parameter so a test can set its own rate.
    fn rig_with_imu(imu_channels: &'static [azos_drv_base::sensors::Channel]) -> Rig {
        let imu: &'static Sensor =
            Box::leak(Box::new(Sensor::new(imu_channels, Source::Stream(Box::leak(Box::new(new_stream()))))));
        let (gps, battery, range) = (stream(&board::GPS_SENSOR), stream(&board::BATTERY_SENSOR), stream(&board::RANGE_SENSOR));
        Rig {
            bus: SensorBus::new(Sources {
                imu,
                imu_temp: stream(&board::IMU_TEMP_SENSOR),
                odom: stream(&board::ODOM_SENSOR),
                encoder: stream(&board::ENCODER_SENSOR),
                range,
                battery,
                flags: stream(&board::FLAGS_SENSOR),
                gps,
            }),
            imu: imu.producer().unwrap(),
            gps: gps.producer().unwrap(),
            battery: battery.producer().unwrap(),
            range: range.producer().unwrap(),
        }
    }

    impl Rig {
        /// Publishes one IMU sample stamped `acq_ns`.
        fn imu(&mut self, accel: [i64; 3], gyro: [i64; 3], acq_ns: u64) {
            let v = [accel[0], accel[1], accel[2], gyro[0], gyro[1], gyro[2]];
            self.imu.publish(board::IMU_SENSOR.pack(&v, 0, acq_ns));
        }

        /// One fix in the driver's units, stamped `acq_ns`.
        fn gps(&mut self, lat_deg7: i32, lon_deg7: i32, fix: u8, sats: u8, acq_ns: u64) {
            let v = [lat_deg7 as i64, lon_deg7 as i64, 0, fix as i64, sats as i64];
            self.gps.publish(board::GPS_SENSOR.pack(&v, 0, acq_ns));
        }
    }

    const MS: u64 = 1_000_000;

    /// IMU channels at 1 Hz, the lowest rate Kconfig allows, so the age bound must follow the rate.
    static ONE_HZ_IMU: [azos_drv_base::sensors::Channel; 6] = {
        let mut c = board::IMU_CHANNELS;
        let mut i = 0;
        while i < 6 {
            c[i].rate_hz = 1;
            i += 1;
        }
        c
    };

    /// The kernel simulated fix (`gps_init`): 48.1351000° N, 11.5820000° E, quality 1, 9 satellites.
    const SIM_LAT_DEG7: i32 = 481_351_000;
    const SIM_LON_DEG7: i32 = 115_820_000;
    /// The same point in micro-degrees, written out so the conversion is not checked against itself.
    const SIM_LAT_UDEG: i32 = 48_135_100;
    const SIM_LON_UDEG: i32 = 11_582_000;
    /// 0.009° north of it, ~1 km, in the driver's units.
    const NORTH_1KM_LAT_DEG7: i32 = 481_441_000;

    /// A published fix reaches the snapshot whole, in micro-degrees.
    #[test]
    fn a_published_fix_reaches_the_snapshot_in_micro_degrees() {
        let mut r = rig();
        r.gps(SIM_LAT_DEG7, SIM_LON_DEG7, 1, 9, 5 * MS);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, 5 * MS);
        assert_eq!((s.gps_lat_udeg, s.gps_lon_udeg), (SIM_LAT_UDEG, SIM_LON_UDEG),
            "the snapshot must carry the position in micro-degrees");
        assert_eq!((s.gps_fix, s.gps_satellites), (1, 9),
            "the snapshot must carry the fix quality and satellites");
        assert_eq!(deg7_to_udeg(-1_234_567_890), -123_456_789, "south and west too");
    }

    /// One nanosecond before the age limit the fix is fresh; at the limit quality and satellites are zero.
    #[test]
    fn a_fix_expires_exactly_at_its_age_limit() {
        let _g = serial();
        geofence_test_forget_positions();
        let mut r = rig();
        let t = 5 * MS;
        r.gps(SIM_LAT_DEG7, SIM_LON_DEG7, 1, 9, t);
        let max = r.bus.gps_max_age_ns();
        assert_eq!(max, 2_000_000_000, "2 s");

        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + max - 1);
        assert_eq!((s.gps_fix, s.gps_satellites), (1, 9), "one tick short of the limit is fresh");

        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + max);
        assert_eq!((s.gps_fix, s.gps_satellites), (0, 0), "at the limit the fix has expired");
        assert_eq!(geofence_status(&s), GeofenceStatus::Unknown);
    }

    /// The IMU is valid one tick before 200 ms and invalid at it, so the GPS limit was not bought by loosening this.
    #[test]
    fn an_imu_sample_expires_at_200_ms() {
        let mut r = rig();
        let t = 5 * MS;
        r.imu([0, 0, 1000], [0, 0, 0], t);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + 200 * MS - 1);
        assert!(s.imu_valid, "one tick short of 200 ms is fresh");
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + 200 * MS);
        assert!(!s.imu_valid, "at 200 ms the sample has expired");
    }

    /// A sample acquired 200 ms ago is already stale when it is handed over, however recently it reached the stream.
    /// **Canary.** Judge `imu_valid` by sample presence (`imu.is_some()`): the re-delivered frozen sample reads valid.
    #[test]
    fn an_imu_sample_ages_from_its_acquisition_stamp() {
        let mut r = rig();
        let acq = 50 * MS;
        r.imu([0, 0, 1000], [0, 0, 0], acq);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, acq + r.bus.imu_max_age_ns() - 1);
        assert!(s.imu_valid, "one tick short of the bound, by acquisition");
        // Same frozen acquisition stamp: still the old sample.
        r.imu([0, 0, 1000], [0, 0, 0], acq);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, acq + r.bus.imu_max_age_ns());
        assert!(!s.imu_valid, "a re-delivered old sample is stale");
    }

    /// With no sample yet the snapshot is an idle machine: 1 g upright, and nothing measured.
    /// **Canary.** Default `accel_mg[2]` to 0: the first assertion fails.
    #[test]
    fn a_stream_with_no_sample_reads_as_an_idle_machine() {
        let r = rig();
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, 1_000 * MS);
        assert_eq!(s.accel_mg, [0, 0, 1000]);
        assert_eq!(s.gyro_mdps, [0; 3]);
        assert!(!s.imu_valid);
        assert_eq!((s.gps_fix, s.gps_satellites, s.battery_mv, s.cam_dist_front), (0, 0, 0, 0));
    }

    /// Six axes equal the sample number, so a mix of two samples fails; separate stores were seen torn.
    /// **Canary.** Build with the rings crate's `canary-no-recheck`: the copy is not re-validated,
    /// and a torn sample gets through.
    #[test]
    fn a_snapshot_never_mixes_two_imu_samples() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let r = rig();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let mut imu = r.imu;
        let writer = std::thread::spawn(move || {
            let mut n = 1i64;
            while !stop2.load(Ordering::Relaxed) {
                let v = [n; 6];
                imu.publish(board::IMU_SENSOR.pack(&v, 0, n as u64 * MS));
                n += 1;
            }
        });
        let mut checked = 0u32;
        for _ in 0..200_000 {
            let mut s = SensorState::new();
            r.bus.snapshot_at(&mut s, u64::MAX / 2);
            if s.gyro_mdps[0] != 0 {
                let a = s.accel_mg[0];
                assert!(s.accel_mg.iter().chain(s.gyro_mdps.iter()).all(|&x| x == a), "{:?} {:?}", s.accel_mg, s.gyro_mdps);
                checked += 1;
            }
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert!(checked > 0, "the writer published nothing the reader could see");
    }

    /// A stale battery reads 0 (unknown), or one sag to 6400 mV would hold the low-battery stop for good.
    /// **Canary.** Read the battery through `Latest::of` (no age gate): the stale 6400 mV is still in the snapshot.
    #[test]
    fn a_battery_that_stops_publishing_reads_unknown() {
        let mut r = rig();
        let t = 5 * MS;
        r.battery.publish(board::battery_sample(Some(6400), t).unwrap());
        let max = SensorBus::max_age_ns(&board::BATTERY_SENSOR, SensorBus::SLOW_FLOOR_NS);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + max - 1);
        assert_eq!(s.battery_mv, 6400, "fresh");
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + max);
        assert_eq!(s.battery_mv, 0, "stale is unknown");
    }

    /// A stale "clear 2000 mm" must not stay past the obstacle check once the driver goes quiet.
    /// **Canary.** Read the range through `Latest::of`: the stale distance stays.
    #[test]
    fn a_range_that_stops_publishing_reads_unknown() {
        let mut r = rig();
        let t = 5 * MS;
        r.range.publish(board::range_sample(Some(2000), Some(1500), t).unwrap());
        let max = SensorBus::max_age_ns(&board::RANGE_SENSOR, SensorBus::SLOW_FLOOR_NS);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + max - 1);
        assert_eq!((s.cam_dist_front, s.cam_dist_right), (2000, 1500), "fresh");
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + max);
        assert_eq!((s.cam_dist_front, s.cam_dist_right), (0, 0), "stale is unknown");
    }

    /// A 1 Hz IMU is valid between samples and stale after `STALE_PERIODS`; a fixed 200 ms e-stops every tick.
    /// **Canary.** Judge the IMU against a fixed 200 ms (`IMU_FLOOR_NS` alone): the one-second-old sample reads stale.
    #[test]
    fn an_imu_at_one_hertz_is_valid_between_its_samples() {
        let mut r = rig_with_imu(&ONE_HZ_IMU);
        let t = 5 * MS;
        r.imu([0, 0, 1000], [0, 0, 0], t);
        assert_eq!(r.bus.imu_max_age_ns(), azos_abi::sensor_sample::STALE_PERIODS * 1_000 * MS);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + 1_000 * MS);
        assert!(s.imu_valid, "a sample one period old is current");
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + r.bus.imu_max_age_ns());
        assert!(!s.imu_valid, "several periods without one is a silent IMU");
    }

    /// The driver republishes its last sentence under that stamp, so a quiet receiver still expires.
    /// A fix with `acq == 0` was never parsed, so it is never fresh.
    /// **Canary.** Judge the GPS fix by sample presence: the re-published fix stays fresh and the fence stays `Inside`.
    #[test]
    fn a_republished_fix_ages_from_its_sentence() {
        let _g = serial();
        reset();
        geofence_set(SIM_LAT_UDEG, SIM_LON_UDEG, 100);
        let mut r = rig();
        let sentence = 3_000 * MS;
        r.gps(SIM_LAT_DEG7, SIM_LON_DEG7, 1, 9, sentence);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, sentence + 1);
        assert_eq!(geofence_status(&s), GeofenceStatus::Inside);
        // Republished later under the original sentence stamp.
        let later = sentence + r.bus.gps_max_age_ns() + 1_000 * MS;
        r.gps(SIM_LAT_DEG7, SIM_LON_DEG7, 1, 9, sentence);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, later);
        assert_eq!((s.gps_fix, s.gps_satellites), (0, 0), "the silent receiver's fix expired");
        assert_eq!(geofence_status(&s), GeofenceStatus::Unknown);

        r.gps(SIM_LAT_DEG7, SIM_LON_DEG7, 1, 9, 0);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, 1);
        assert_eq!(s.gps_fix, 0, "a fix never acquired is never fresh");
        reset();
    }

    /// Never-updated is never fresh, and the age bound is exclusive.
    #[test]
    fn freshness_is_exclusive_and_zero_is_never() {
        assert!(!sample_is_fresh(0, 0, 10), "zero is the never-updated sentinel");
        assert!(!sample_is_fresh(0, 5, 10));
        assert!(sample_is_fresh(100, 100, 10));
        assert!(sample_is_fresh(100, 109, 10));
        assert!(!sample_is_fresh(100, 110, 10));
    }

    /// The fence is set in micro-degrees and the stream is fed in the driver's units:
    /// inside, then 1 km north, then stale.
    #[test]
    fn a_bus_fix_drives_the_fence_inside_outside_and_stale() {
        let _g = serial();
        reset();
        geofence_set(SIM_LAT_UDEG, SIM_LON_UDEG, 100);
        let mut r = rig();

        let t = 10 * MS;
        r.gps(SIM_LAT_DEG7, SIM_LON_DEG7, 1, 9, t);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t);
        assert_eq!(geofence_status(&s), GeofenceStatus::Inside,
            "the fence centre, published through the bus, must read inside");
        assert_eq!(safety_check(&s).violation, SafetyViolation::None);

        let t = 20 * MS;
        r.gps(NORTH_1KM_LAT_DEG7, SIM_LON_DEG7, 1, 4, t);
        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t);
        let rep = safety_check(&s);
        assert_eq!(rep.violation, SafetyViolation::GeofenceViolation,
            "1 km outside a 100 m fence must be flagged");
        assert_eq!(rep.action, SafetyAction::EmergencyStop);

        let mut s = SensorState::new();
        r.bus.snapshot_at(&mut s, t + r.bus.gps_max_age_ns());
        assert_eq!(geofence_status(&s), GeofenceStatus::Unknown,
            "a stale fix must not keep reporting a position");
        assert_eq!(safety_check(&s).violation, SafetyViolation::None);
        reset();
    }
}

#[cfg(test)]
mod imu_incoherence {
    //! A dead IMU stops the robot only once invalidity persists past the grace period.
    //! Before the first sample, "nothing to check" is what the other boot fixtures rely on.
    use super::safety::*;
    use super::types::*;
    use azos_drv_irqchip::clint;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        super::envelope::serial()
    }

    fn reset() {
        estop_release(ReleaseAuthority::for_test());
        safety_set_robot_type(ROBOT_TYPE_WHEELED);
        test_reset_imu_incoherence();
        clint::clear_test_time();
    }

    /// Past the grace period a dead IMU is a violation; treating `!imu_valid` as safe leaves it unchecked.
    #[test]
    fn a_dead_imu_stops_the_robot_after_the_grace_period() {
        let _g = serial();
        reset();
        let s = SensorState::new();

        clint::set_test_time(1_000_000);
        assert_eq!(safety_check(&s).violation, SafetyViolation::None,
            "within the grace period, a missing sample is still just 'nothing to check yet'");

        clint::set_test_time(1_000_000 + IMU_INCOHERENT_AFTER_TICKS * 5); // 5 s further stale
        let r = safety_check(&s);
        assert_eq!(r.violation, SafetyViolation::SensorIncoherent,
            "a dead IMU must stop the robot once the grace period is exceeded");
        assert_eq!(r.action, SafetyAction::EmergencyStop);
    }

    /// One valid sample resets the grace period immediately, rather than waiting out the same window.
    #[test]
    fn one_valid_tick_resets_the_grace_period() {
        let _g = serial();
        reset();
        let mut s = SensorState::new();

        clint::set_test_time(1_000_000);
        let _ = safety_check(&s); // starts the invalid stretch.
        clint::set_test_time(1_000_000 + IMU_INCOHERENT_AFTER_TICKS - 1);
        assert_eq!(safety_check(&s).violation, SafetyViolation::None);

        s.imu_valid = true;
        s.accel_mg = [0, 0, 1000];
        assert_eq!(safety_check(&s).violation, SafetyViolation::None, "a valid sample is not itself a violation");

        // Stale again: the clock is past the old bound, but the invalid stretch just restarted.
        s.imu_valid = false;
        clint::set_test_time(1_000_000 + IMU_INCOHERENT_AFTER_TICKS + 500);
        assert_eq!(safety_check(&s).violation, SafetyViolation::None,
            "the grace period must restart from the recovery, not resume counting from before it");
    }
}



#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/core/actuation/src/logger.rs"]
mod logger;

/// The safety event codes, read off `logger.rs` itself.
#[cfg(test)]
mod safety_codes {
    const LOGGER: &str = include_str!("../../../../crates/core/actuation/src/logger.rs");

    /// Panics on a `SAFETY_*` constant it cannot parse, so a differently written code is not skipped.
    fn codes() -> Vec<(&'static str, u8)> {
        LOGGER
            .lines()
            .filter(|l| l.starts_with("pub const SAFETY_"))
            .map(|l| {
                let rest = &l["pub const ".len()..];
                let (name, value) = rest
                    .split_once(": u8 = 0x")
                    .unwrap_or_else(|| panic!("unparsed safety code: {l}"));
                let hex = value.trim_end_matches(';');
                let v = u8::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("unparsed value: {l}"));
                (name, v)
            })
            .collect()
    }

    /// Two codes with one number would make one event's record indistinguishable from the other's.
    /// **Canary.** Set `SAFETY_EXEC_REFUSED` to `0x0C`: the pair is reported.
    #[test]
    fn every_safety_code_names_one_event() {
        let codes = codes();
        assert!(codes.len() >= 13, "found only {codes:?}");
        for (i, (a, va)) in codes.iter().enumerate() {
            for (b, vb) in &codes[i + 1..] {
                assert_ne!(va, vb, "{a} and {b} share the code {va:#04x}");
            }
        }
    }

    /// The seccomp codes the profiles write match the compiled constants, so the source parse is checked.
    #[test]
    fn the_seccomp_codes_are_the_compiled_constants() {
        let codes = codes();
        let value = |n: &str| codes.iter().find(|(name, _)| *name == n).map(|(_, v)| *v);
        assert_eq!(value("SAFETY_SECCOMP_AUDIT"), Some(super::logger::SAFETY_SECCOMP_AUDIT));
        assert_eq!(value("SAFETY_EXEC_REFUSED"), Some(super::logger::SAFETY_EXEC_REFUSED));
        assert_eq!(value("SAFETY_CAP_DENIED_SUPPRESSED"), Some(super::logger::SAFETY_CAP_DENIED_SUPPRESSED));
    }

    /// An end under `restart = no` must not read as a give-up, nor a child's death as a restart.
    /// Canary: give `SUP_ACTION_CHILD_DIED` the value 1: red.
    #[test]
    fn the_supervisor_actions_are_distinct() {
        use super::logger::{
            SUP_ACTION_CHILD_DIED, SUP_ACTION_GAVE_UP, SUP_ACTION_NO_RESTART, SUP_ACTION_RESPAWN_FAILED,
            SUP_ACTION_RESTART,
        };
        let a = [SUP_ACTION_RESTART, SUP_ACTION_GAVE_UP, SUP_ACTION_RESPAWN_FAILED, SUP_ACTION_NO_RESTART,
                 SUP_ACTION_CHILD_DIED];
        for (i, x) in a.iter().enumerate() {
            assert!(!a[i + 1..].contains(x), "supervisor action {x} names two events");
        }
    }
}

/// Host stand-in for the flight recorder's `LogStorage` seam, not for `azos_fs`.
/// It can fail a write or return a short one, which a FAT32 driver does and the recorder must survive.
#[cfg(test)]
mod log_storage_mock {
    use super::logger::{LogHandle, LogStorage, LogStorageError};
    use std::sync::Mutex;

    /// One file the logger created, kept whole.
    #[derive(Clone, Debug, Default)]
    pub struct MockFile {
        pub bytes: Vec<u8>,
        pub closed: bool,
        pub fsyncs: usize,
        /// `safety_violations` at `open`, so the wrap notice is logged before the post-wrap file opens.
        pub safety_violations_at_open: u32,
    }

    #[derive(Default)]
    pub struct Recorder {
        pub files: Vec<MockFile>,
        pub writes: usize,
        /// `open` refuses, so init or a rotation fails and the logger stays inactive.
        pub open_fails: bool,
        /// The Nth `write` (0-based) fails, writing nothing.
        pub fail_write_at: Option<usize>,
        /// The Nth `write` (0-based) returns a short count: the torn-write case.
        pub short_write_at: Option<(usize, usize)>,
        /// Every `fsync` of this file (its index) fails.
        pub fail_fsync_of: Option<usize>,
        /// The next this many `fsync`s fail, of any file.
        pub fail_next_fsyncs: usize,
        /// Every `open` serial in call order, which can diverge from the call index.
        pub opened_serials: Vec<u32>,
    }

    static REC: Mutex<Option<Recorder>> = Mutex::new(None);

    /// Start a fresh recording. Every test must call this first.
    pub fn reset() {
        *REC.lock().unwrap() = Some(Recorder::default());
    }

    pub fn with<R>(f: impl FnOnce(&mut Recorder) -> R) -> R {
        let mut g = REC.lock().unwrap();
        f(g.as_mut().expect("call log_storage_mock::reset() first"))
    }

    /// All bytes of the file at `index`, in write order.
    pub fn file_bytes(index: usize) -> Vec<u8> {
        with(|r| r.files.get(index).map(|f| f.bytes.clone()).unwrap_or_default())
    }

    pub fn file_len(index: usize) -> usize {
        with(|r| r.files.get(index).map_or(0, |f| f.bytes.len()))
    }

    pub fn file_count() -> usize {
        with(|r| r.files.len())
    }

    /// The `serial` argument of every `open()` call, in call order.
    pub fn opened_serials() -> Vec<u32> {
        with(|r| r.opened_serials.clone())
    }

    /// Unit struct: the state lives in `REC`, so this is trivially `Sync`.
    pub struct MockStorage;
    pub static STORAGE: MockStorage = MockStorage;

    impl LogStorage for MockStorage {
        fn open(&self, serial: u32) -> Result<LogHandle, LogStorageError> {
            let sv = super::logger::logger_analytics().safety_violations;
            with(|r| {
                r.opened_serials.push(serial);
                if r.open_fails {
                    return Err(LogStorageError::Unavailable);
                }
                r.files.push(MockFile { safety_violations_at_open: sv, ..Default::default() });
                Ok(LogHandle((r.files.len() - 1) as u32))
            })
        }

        fn write(&self, handle: LogHandle, buf: &[u8]) -> Result<usize, LogStorageError> {
            with(|r| {
                let n = r.writes;
                r.writes += 1;
                if r.fail_write_at == Some(n) {
                    return Err(LogStorageError::Io);
                }
                let take = match r.short_write_at {
                    Some((at, len)) if at == n => len.min(buf.len()),
                    _ => buf.len(),
                };
                let f = r.files.get_mut(handle.0 as usize)
                    .ok_or(LogStorageError::Unavailable)?;
                f.bytes.extend_from_slice(&buf[..take]);
                Ok(take)
            })
        }

        fn fsync(&self, handle: LogHandle) -> Result<(), LogStorageError> {
            with(|r| {
                if r.fail_fsync_of == Some(handle.0 as usize) {
                    return Err(LogStorageError::Io);
                }
                if r.fail_next_fsyncs > 0 {
                    r.fail_next_fsyncs -= 1;
                    return Err(LogStorageError::Io);
                }
                let f = r.files.get_mut(handle.0 as usize)
                    .ok_or(LogStorageError::Unavailable)?;
                f.fsyncs += 1;
                Ok(())
            })
        }

        fn close(&self, handle: LogHandle) -> Result<(), LogStorageError> {
            with(|r| {
                let f = r.files.get_mut(handle.0 as usize)
                    .ok_or(LogStorageError::Unavailable)?;
                f.closed = true;
                Ok(())
            })
        }
    }
}

/// The motor-command watchdog record (`SAFETY_RT_WATCHDOG`): which transitions are reported, and the bytes back.
#[cfg(test)]
mod rt_watchdog_records {
    use super::logger::*;
    use super::log_storage_mock as fsmock;

    const WINDOW: u64 = 60 * 10_000_000; // 60 s at QEMU's 10 MHz

    /// The first stop and clear are reported; later flaps count once at the window's end, and a quiet window re-arms.
    /// Never more than three reports a window. Canary (by hand): `stop()` always `Some` turns it red.
    #[test]
    fn transitions_only_then_one_count_per_window() {
        let mut r = RtWatchdogReports::new(1_000, WINDOW);
        assert_eq!(r.stop(), Some((RTWD_ACTION_STOP, 0)));
        assert_eq!(r.clear(), Some((RTWD_ACTION_CLEAR, 0)));
        let mut reported = 2;
        for _ in 0..500 {
            reported += r.stop().is_some() as u32;
            reported += r.clear().is_some() as u32;
        }
        assert_eq!(reported, 2, "a flap after the first two was reported");
        assert_eq!(r.tick(1_000 + WINDOW - 1, true), None, "the window has not ended");
        assert_eq!(r.tick(1_000 + WINDOW, true),
                   Some((RTWD_ACTION_REPEATS, rtwd_repeats_detail(1_000, true))));
        // Still armed off: the window above was not quiet.
        assert_eq!(r.stop(), None);
        assert_eq!(r.tick(1_000 + 2 * WINDOW, false),
                   Some((RTWD_ACTION_REPEATS, rtwd_repeats_detail(1, false))));

        assert_eq!(r.tick(1_000 + 3 * WINDOW, false), None);
        assert_eq!(r.stop(), Some((RTWD_ACTION_STOP, 0)));
        assert_eq!(r.clear(), Some((RTWD_ACTION_CLEAR, 0)));
    }

    /// The count and the end state stay apart, and a count past 31 bits saturates instead of setting the state bit.
    #[test]
    fn the_repeats_detail_round_trips() {
        for (n, stopped) in [(0, false), (43, true), (43, false), (0x7FFF_FFFF, true)] {
            assert_eq!(rtwd_repeats_from_detail(rtwd_repeats_detail(n, stopped)), (n, stopped));
        }
        assert_eq!(rtwd_repeats_from_detail(rtwd_repeats_detail(u32::MAX, false)), (0x7FFF_FFFF, false));
    }

    /// The durable stop is on storage when the call returns; the clear and the count follow at the next flush.
    #[test]
    fn the_records_reach_storage_and_decode() {
        let _g = super::flight_recorder::begin(0);
        logger_init().expect("mount succeeds");
        log_safety_violation_durable(SAFETY_RT_WATCHDOG, RTWD_ACTION_STOP, 0)
            .expect("durable flush reaches the seam");
        assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES + LOG_RECORD_SIZE,
                   "the stop record was not on the storage when the call returned");
        log_safety_violation(SAFETY_RT_WATCHDOG, RTWD_ACTION_CLEAR, 0);
        log_safety_violation(SAFETY_RT_WATCHDOG, RTWD_ACTION_REPEATS, rtwd_repeats_detail(43, true));
        logger_flush().expect("flush");
        let bytes = fsmock::file_bytes(0);
        let body = &bytes[LOG_FILE_HEADER_BYTES..];
        assert_eq!(body.len(), 3 * LOG_RECORD_SIZE);
        let want = [(RTWD_ACTION_STOP, 0u32), (RTWD_ACTION_CLEAR, 0),
                    (RTWD_ACTION_REPEATS, rtwd_repeats_detail(43, true))];
        for (i, (action, detail)) in want.iter().enumerate() {
            let raw: &[u8; LOG_RECORD_SIZE] =
                body[i * LOG_RECORD_SIZE..(i + 1) * LOG_RECORD_SIZE].try_into().unwrap();
            let rec = LogRecord::decode(raw);
            let mut again = [0u8; LOG_RECORD_SIZE];
            rec.encode(&mut again);
            assert_eq!(&again, raw, "record {i} does not re-encode to its bytes");
            assert_eq!(rec.kind, LOG_EVT_SAFETY_VIOLATION);
            assert_eq!((rec.payload[0], rec.payload[1]), (SAFETY_RT_WATCHDOG, *action));
            let d = u32::from_le_bytes(rec.payload[4..8].try_into().unwrap());
            assert_eq!(d, *detail);
        }
        assert_eq!(rtwd_repeats_from_detail(rtwd_repeats_detail(43, true)), (43, true));
        logger_shutdown();
    }
}

/// Durable refusal receipt (`SAFETY_DECISION_REFUSED`, `DECISION_REFUSALS_DURABLE`): the sink `azos_decision` calls.
#[cfg(test)]
mod decision_receipts {
    use super::flight_recorder;
    use super::log_storage_mock as fsmock;
    use super::logger::*;

    /// One refusal with no image is four records, the parts of the compact receipt.
    const PARTS: usize = 4;

    fn rt_yes() -> bool { true }
    fn rt_no() -> bool { false }

    /// Records on the storage after the header, decoded.
    fn on_disk() -> Vec<LogRecord> {
        let bytes = fsmock::file_bytes(0);
        bytes[LOG_FILE_HEADER_BYTES..]
            .chunks(LOG_RECORD_SIZE)
            .map(|c| LogRecord::decode(c.try_into().unwrap()))
            .collect()
    }

    /// A non-RT refusal is on storage when the sink returns, and decodes to the rule, subject and numbers.
    /// **Canary.** Skip `push_durable_group` in `log_decision_provenance_durable`: no record, red.
    /// **Canary.** Swap two fields in `ProvenanceRecord::to_compact`: the decode assertions go red.
    #[test]
    fn a_refusal_is_one_record_on_the_storage_with_its_numbers() {
        let _g = flight_recorder::begin(0);
        logger_set_rt_probe(rt_no);
        logger_init().expect("mount succeeds");
        // rule 0 (deadline admission), verdict 1 (refuse), tid 7.
        // 5000/10000 us asked, 2000 us free, reason 2 packed above bit 32.
        let day = 86_400_000_000_000u64;
        let n = [5_000, day, 2_000 | 2u64 << 32];
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, n));
        let recs = on_disk();
        assert_eq!(recs.len(), PARTS, "one receipt, its parts together");
        assert!(recs.iter().all(|r| r.kind == LOG_EVT_SAFETY_VIOLATION));
        assert_eq!((recs[0].payload[0], recs[0].payload[1], recs[0].payload[2]), (SAFETY_DECISION_REFUSED, 0, 1));
        let parts: Vec<&[u8]> = recs.iter().map(|r| &r.payload[..]).collect();
        let q = azos_decision::ProvenanceRecord::from_compact(&parts).unwrap();
        assert_eq!((q.rule, q.verdict, q.subject, q.n), (0, 1, 7, n));
        assert_ne!(q.session_id, 0, "the receipt names its boot");
        logger_shutdown();
    }

    /// An RT caller's refusal stays on the ring until a non-RT flush; the caller does not write storage.
    /// **Canary.** `log_decision_refusal_durable` calls `logger_flush_now` instead of `logger_flush`:
    /// the storage assertion goes red.
    #[test]
    fn an_rt_callers_refusal_is_queued_not_written() {
        let _g = flight_recorder::begin(0);
        logger_init().expect("mount succeeds");
        logger_set_rt_probe(rt_yes);
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
        logger_set_rt_probe(rt_no);
        assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES,
                   "the RT caller wrote to the storage itself");
        assert_eq!(logger_ring_len(), PARTS, "the refusal was not queued");
        logger_flush().expect("the flusher's flush");
        let recs = on_disk();
        assert_eq!(recs.len(), PARTS);
        assert_eq!(recs[0].payload[0], SAFETY_DECISION_REFUSED);
        logger_shutdown();
    }

    /// Inside a SpinLock the refusal is queued, with no wake, until the flusher writes it.
    /// **Canary.** Drop the `may_block` test from `atomic_caller`: red.
    #[test]
    fn a_refusal_in_a_spinlock_section_is_queued_for_the_flusher() {
        static LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
        let _g = flight_recorder::begin(0);
        logger_set_rt_probe(rt_no);
        logger_init().expect("mount succeeds");
        azos_sync::waitqueue::set_caller_tid(7);
        let locked = LOCK.lock();
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
        assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES,
                   "the caller wrote to the storage holding a SpinLock");
        assert_eq!(logger_ring_len(), PARTS, "the refusal was not queued");
        assert!(durable_record_pending(), "the record is owed to the medium");
        drop(locked);
        logger_flusher_pass();
        assert_eq!(on_disk().len(), PARTS, "the flusher wrote it");
        assert!(!durable_record_pending());

        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
        assert_eq!(on_disk().len(), 2 * PARTS, "out of the section the caller writes");

        logger_canary_atomic_flush(true);
        let locked = LOCK.lock();
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
        drop(locked);
        logger_canary_atomic_flush(false);
        assert_eq!(on_disk().len(), 3 * PARTS, "the canary did not put the old behaviour back");
        azos_sync::waitqueue::set_caller_tid(u32::MAX);
        logger_shutdown();
    }

    /// A boot path under the lock still writes: no flusher may exist yet, and the boot may halt next.
    /// **Canary.** Drop the `caller_tid` test from `atomic_caller`: red.
    #[test]
    fn a_boot_path_under_a_lock_still_writes_its_record() {
        static LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
        let _g = flight_recorder::begin(0);
        logger_set_rt_probe(rt_no);
        logger_init().expect("mount succeeds");
        for tid in [0, u32::MAX] {
            azos_sync::waitqueue::set_caller_tid(tid);
            let _locked = LOCK.lock();
            log_safety_violation_durable(SAFETY_ESTOP, 2, 0).expect("written in the caller");
        }
        azos_sync::waitqueue::set_caller_tid(u32::MAX);
        assert_eq!(on_disk().len(), 2);
        logger_shutdown();
    }

    /// A latch record under a SpinLock stays owed until the flusher writes it; deferral may delay it, not lose it.
    /// **Canary.** Skip the latch tracking in `log_safety_violation_durable`: the pending assertion goes red.
    #[test]
    fn a_latch_record_in_a_spinlock_section_stays_pinned_for_the_flusher() {
        static LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
        let _g = flight_recorder::begin(0);
        logger_set_rt_probe(rt_no);
        logger_init().expect("mount succeeds");
        let (durable_before, _, _) = logger_latch_stats();
        azos_sync::waitqueue::set_caller_tid(7);
        let locked = LOCK.lock();
        assert_eq!(log_safety_violation_durable(SAFETY_ESTOP, 2, 0), Err(LogStorageError::Deferred));
        drop(locked);
        azos_sync::waitqueue::set_caller_tid(u32::MAX);
        assert!(logger_latch_stats().2, "the latch record is not pending");
        logger_flusher_pass();
        let (durable, _, pending) = logger_latch_stats();
        assert_eq!((durable - durable_before, pending), (1, false));
        assert_eq!(on_disk()[0].payload[0], SAFETY_ESTOP);
        logger_shutdown();
    }

    /// The drain waits only as long as allowed: an unserved flusher returns false and the record stays owed.
    /// **Canary.** Return from `logger_drain` without its wait: storage goes red.
    /// **Canary.** Ignore `expired`: the first call never returns.
    #[test]
    fn a_power_off_drain_is_bounded_and_ends_with_the_record_written() {
        use std::cell::Cell;
        let _g = flight_recorder::begin(0);
        logger_init().expect("mount succeeds");
        logger_set_rt_probe(rt_yes);
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
        logger_set_rt_probe(rt_no);
        let looks = Cell::new(0);
        assert!(!logger_drain(&|| looks.get() >= 3, &|| looks.set(looks.get() + 1)));
        assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES);
        assert!(logger_drain(&|| false, &|| { logger_flusher_pass(); }));
        assert_eq!(on_disk().len(), PARTS, "the drain ended with the record on the storage");
        logger_shutdown();
    }

    /// While held, a flusher pass leaves the ring alone and only the drain writes it.
    /// **Canary.** Skip the `LOG_FLUSHER_HELD` test: the first assertion goes red,
    /// and the drain canary stops discriminating.
    #[test]
    fn a_held_flusher_writes_only_for_the_drain() {
        let _g = flight_recorder::begin(0);
        logger_init().expect("mount succeeds");
        logger_set_rt_probe(rt_yes);
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
        logger_set_rt_probe(rt_no);
        logger_hold_flusher();
        logger_flusher_pass();
        assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES, "a held flusher wrote");
        assert!(logger_drain(&|| false, &|| { logger_flusher_pass(); }));
        assert_eq!(on_disk().len(), PARTS);
        logger_shutdown();
    }

    /// An image and a topology row add a fifth record; with no image that part is not written.
    /// **Canary.** Skip the image part in `to_compact`: the count goes red.
    /// **Canary.** Write the row at bytes 12..16 of part 2: the decoded row goes red.
    #[test]
    fn a_refusal_with_provenance_is_its_parts_and_the_image() {
        let _g = flight_recorder::begin(0);
        logger_set_rt_probe(rt_no);
        logger_init().expect("mount succeeds");
        let mut p = azos_decision::ProvenanceRecord::new(2, 1, 9, [11, 22, 33]);
        p.image_hash_prefix = 0x0123_4567_89AB_CDEF;
        p.topology_row_id = 4;
        p.set_authority(5, 6); // not durable in the compact form
        decision_refusal_sink(&p);
        let recs = on_disk();
        assert_eq!(recs.len(), PARTS + 1, "four parts + the image");
        assert_eq!((recs[0].payload[0], recs[1].payload[0]), (SAFETY_DECISION_REFUSED, SAFETY_DECISION_PROVENANCE));
        let parts: Vec<&[u8]> = recs.iter().map(|r| &r.payload[..]).collect();
        let q = azos_decision::ProvenanceRecord::from_compact(&parts).unwrap();
        assert_eq!((q.rule, q.verdict, q.subject, q.n), (2, 1, 9, [11, 22, 33]));
        assert_eq!((q.image_hash_prefix, q.topology_row_id), (0x0123_4567_89AB_CDEF, 4));
        assert_eq!((q.warrant, q.parent), (0, 0), "the authority does not fit the compact form");
        logger_shutdown();
        drop(_g);
        let _g2 = flight_recorder::begin(0);
        logger_init().expect("mount succeeds");
        decision_refusal_sink(&azos_decision::ProvenanceRecord::new(2, 1, 9, [11, 22, 33]));
        assert_eq!(on_disk().len(), PARTS, "an image part with nothing in it was written");
        logger_shutdown();
    }
}

#[cfg(test)]
mod flight_recorder {
    use super::logger::*;
    use super::log_storage_mock as fsmock;

    /// One lock for the logger and the mock: they are one process-wide state machine,
    /// and a second lock serializes nothing.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Envelope lock first. Fields drop in order, so the recorder lock is released before it.
    pub(crate) struct RecorderGuard {
        _recorder: std::sync::MutexGuard<'static, ()>,
        _envelope: std::sync::MutexGuard<'static, ()>,
    }

    /// Fresh recorder and logger, pinned clock. Also holds `envelope::serial()`.
    /// The shim clock, the logger ring and the e-stop latch are shared with those tests.
    pub(crate) fn begin(ts: u64) -> RecorderGuard {
        let envelope = super::envelope::serial();
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // This ring's tests generate their ordinary records with the telemetry encoders.
        telemetry_on_ring_for_test(true);

        // `LOG_SERIAL` has no public reset and stays past the wrap once a test seeds it.
        // Init then counts a wrap the ring never sees, so a later safety count is off by one.
        set_serial_for_test(0);

        // Overwrites the same pointer, so every `begin` may register it.
        logger_set_storage(&fsmock::STORAGE);

        // `logger_shutdown` returns at once when inactive, and the ring has no public clear.
        // Bring the logger up on a scratch volume and flush, or the next test inherits the ring.
        fsmock::reset();
        let _ = logger_init();
        let _ = logger_flush();
        logger_shutdown();

        // A flush that cannot empty the ring should fail here, not as a wrong count in a later test.
        assert_eq!(
            logger_ring_len(), 0,
            "the previous test left records in the ring and they could not be drained; \
             every assertion after this point would be reading them",
        );

        fsmock::reset();
        azos_drv_irqchip::clint::set_test_time(ts);
        logger_analytics_reset();
        // A wrap test leaves `LOG_SERIAL` past the wrap, so init would prepend `SAFETY_LOG_WRAPPED`.
        set_serial_for_test(0);
        RecorderGuard { _recorder: g, _envelope: envelope }
    }

    fn start() -> RecorderGuard {
        begin(0x1122_3344_5566_7788)
    }

    /// Records as a decoder sees them: fixed 32-byte frames after the header.
    pub(crate) fn decode_file(index: usize) -> Vec<LogRecord> {
        let bytes = fsmock::file_bytes(index);
        assert!(bytes.len() >= LOG_FILE_HEADER_BYTES, "file is missing its header");
        let body = &bytes[LOG_FILE_HEADER_BYTES..];
        assert_eq!(
            body.len() % LOG_RECORD_SIZE, 0,
            "a decoder reading fixed {LOG_RECORD_SIZE}-byte frames cannot resynchronise: \
             {} body bytes is not a whole number of records",
            body.len(),
        );
        body.chunks(LOG_RECORD_SIZE)
            .map(|c| {
                let mut b = [0u8; LOG_RECORD_SIZE];
                b.copy_from_slice(c);
                LogRecord::decode(&b)
            })
            .collect()
    }

    #[test]
    fn a_round_trip_puts_every_record_on_disk_in_order() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..10u16 {
            log_skill_start(i);
        }
        assert_eq!(logger_flush().unwrap(), 10);
        let recs = decode_file(0);
        assert_eq!(recs.len(), 10);
        for (i, r) in recs.iter().enumerate() {
            assert_eq!(r.kind, LOG_EVT_SKILL_START);
            assert_eq!(u16::from_le_bytes([r.payload[0], r.payload[1]]), i as u16);
        }
        logger_shutdown();
    }

    /// A failed write must leave the batch available for the next flush.
    #[test]
    fn a_failed_flush_does_not_destroy_the_records_it_could_not_write() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..5u16 {
            log_skill_start(i);
        }
        // The header was write 0, so this flush is write 1.
        fsmock::with(|r| r.fail_write_at = Some(1));
        assert!(logger_flush().is_err());
        assert_eq!(
            logger_ring_len(), 5,
            "the 5 records the write could not take must still be in the ring, \
             ready for the next flush",
        );

        fsmock::with(|r| r.fail_write_at = None);
        assert_eq!(logger_flush().unwrap(), 5);
        assert_eq!(decode_file(0).len(), 5);
        logger_shutdown();
    }

    /// A short write is a count, not a promise of `buf.len()`, and leaving the tear misframes every later record.
    #[test]
    fn a_short_write_is_completed_rather_than_leaving_a_torn_record() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..4u16 {
            log_skill_start(i);
        }
        // 80 of 128 bytes: two records and a half.
        fsmock::with(|r| r.short_write_at = Some((1, 80)));
        assert_eq!(logger_flush().unwrap(), 4, "the retry completes the chunk");

        // `decode_file` rejects a body that is not a whole number of fixed frames.
        let recs = decode_file(0);
        assert_eq!(recs.len(), 4);
        for (i, r) in recs.iter().enumerate() {
            assert_eq!(
                u16::from_le_bytes([r.payload[0], r.payload[1]]), i as u16,
                "record {i} is misframed",
            );
        }
        logger_shutdown();
    }

    /// A stall mid-record cannot be repaired, so the flush reports it and rotates; the next file starts on a boundary.
    #[test]
    fn a_device_that_stalls_mid_record_rotates_instead_of_corrupting_the_rest() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..4u16 {
            log_skill_start(i);
        }
        // Eighty bytes, then the retry writes nothing.
        fsmock::with(|r| {
            r.short_write_at = Some((1, 80));
            r.fail_write_at = Some(2);
        });
        assert!(logger_flush().is_err(), "a stalled device must be reported");
        assert_eq!(logger_analytics().flush_errors, 1);


        assert_eq!(logger_ring_len(), 2, "unwritten records stay on the ring");

        // The torn tail stays in the closed file, so nothing after the rotation is misframed.
        assert_eq!(fsmock::file_count(), 2, "the damaged file was rotated away");
        assert!(fsmock::with(|r| r.files[0].closed));
        assert_eq!(
            fsmock::file_bytes(1).len(), LOG_FILE_HEADER_BYTES,
            "the fresh file holds just its header, so it starts on a record boundary",
        );
        logger_shutdown();
    }

    /// Bound the batch size so flush buffers leave stack space for the storage driver.
    #[test]
    fn the_flush_buffers_do_not_eat_the_kernel_stack() {
        let batch = LOG_FLUSH_BATCH_MAX * core::mem::size_of::<LogRecord>();
        let encode = LOG_FLUSH_BATCH_MAX * LOG_RECORD_SIZE;
        assert!(
            batch + encode <= 2048,
            "logger_flush would hold {} bytes of buffers in one frame; the kernel \
             stack is 16 KiB and FAT32 buffers sectors below this call",
            batch + encode,
        );
    }

    /// An e-stop is often followed by a reset, so the durable record must reach storage before the call returns.
    /// The plain path must not reach storage on its own.
    #[test]
    fn log_safety_violation_durable_reaches_storage_before_returning() {
        let _g = start();
        logger_init().expect("mount succeeds");


        log_safety_violation(SAFETY_CAP_DENIED, 0, 0);
        assert_eq!(
            fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES,
            "a non-durable safety event must not reach the seam on its own",
        );


        log_safety_violation_durable(SAFETY_ESTOP, 2, 0xE570_0000)
            .expect("durable flush reaches the seam");
        assert_eq!(
            fsmock::file_bytes(0).len(),
            LOG_FILE_HEADER_BYTES + 2 * LOG_RECORD_SIZE,
            "both the earlier queued event and the e-stop record must be on \
             the seam by the time log_safety_violation_durable returns",
        );
        logger_shutdown();
    }

    /// Producers publish to lock-free queues while flushers contend for the file.
    /// A watchdog bounds the wait for all workers to finish.
    #[test]
    fn concurrent_flush_and_push_never_invert_the_file_ring_order() {
        let _g = start();
        logger_init().expect("mount succeeds");

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watchdog_done = done.clone();
        let watchdog = std::thread::spawn(move || {
            for _ in 0..100 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                if watchdog_done.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
            }
            eprintln!("Concurrent recorder writes and flushes did not finish within 5 seconds");
            std::process::exit(97);
        });

        const ITERS: usize = 4000;

        let flusher = std::thread::spawn(|| {
            for _ in 0..ITERS {
                let _ = logger_flush();
            }
        });
        let pusher_a = std::thread::spawn(|| {
            telemetry_on_ring_for_test(true);
            for i in 0..ITERS {
                log_skill_start(i as u16);
            }
        });
        let pusher_b = std::thread::spawn(|| {
            telemetry_on_ring_for_test(true);
            for i in 0..ITERS {
                log_mode_change((i % 4) as u8, ((i + 1) % 4) as u8);
            }
        });
        // A durable producer can also flush.
        let durable = std::thread::spawn(|| {
            for _ in 0..(ITERS / 4) {
                let _ = log_safety_violation_durable(SAFETY_CAP_DENIED, 0, 0);
            }
        });

        flusher.join().expect("flusher thread panicked");
        pusher_a.join().expect("pusher_a thread panicked");
        pusher_b.join().expect("pusher_b thread panicked");
        durable.join().expect("durable thread panicked");

        done.store(true, std::sync::atomic::Ordering::SeqCst);
        watchdog.join().expect("watchdog thread panicked");

        // `begin` requires an empty ring.
        let _ = logger_flush();
        logger_shutdown();
    }
}

/// An RT task never does block I/O: the ring is lock-free, and its flush is handed to the log flusher.
#[cfg(test)]
mod flight_recorder_rt {
    use super::logger::*;
    use super::flight_recorder::{begin, decode_file};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn rt_yes() -> bool { true }
    fn rt_no() -> bool { false }

    /// An RT caller's durable record returns `Deferred` and waits on the ring until one flusher pass writes it.
    #[test]
    fn an_rt_durable_record_is_written_by_the_flusher_not_the_caller() {
        let _g = begin(0x0A0B_0C0D);
        logger_init().expect("mount succeeds");
        let before = decode_file(0).len();
        logger_set_rt_probe(rt_yes);
        let r = log_safety_violation_durable(SAFETY_ESTOP, 9, 0xE57);
        logger_set_rt_probe(rt_no);
        assert_eq!(r, Err(LogStorageError::Deferred), "an RT caller must not flush");
        assert_eq!(decode_file(0).len(), before, "the RT caller wrote the medium");
        assert_eq!(logger_ring_len(), 1, "the record waits on the ring");
        logger_flusher_pass();
        let recs = decode_file(0);
        assert_eq!(recs.len(), before + 1, "one flusher pass writes it");
        let last = recs.last().unwrap();
        assert_eq!((last.kind, last.payload[0], last.payload[1]), (LOG_EVT_SAFETY_VIOLATION, SAFETY_ESTOP, 9));
        assert_eq!(logger_ring_len(), 0);
        logger_shutdown();
    }

    /// A pending latch record stays until an fsync covers it; a full queue drops other records, not the latch.
    #[test]
    fn a_pending_latch_record_survives_a_full_ring_and_is_announced_by_the_flusher() {
        let _g = begin(0x0A0B_0C10);
        logger_init().expect("mount succeeds");
        let (durable0, _, _) = logger_latch_stats();
        logger_set_rt_probe(rt_yes);
        let r = log_safety_violation_durable(SAFETY_ESTOP, 2, 30);
        assert_eq!(r, Err(LogStorageError::Deferred));
        assert!(logger_latch_stats().2, "the latch record is pending until fsync");
        for i in 0..(3 * LOG_QUEUE_CAPACITY) as i32 {
            log_waypoint(i, -i, i as u16, 0x77);
        }
        logger_set_rt_probe(rt_no);
        assert_eq!(logger_latch_stats().0, durable0, "announced before any write");
        logger_flusher_pass();
        let recs = decode_file(0);
        assert!(recs.iter().any(|r| r.kind == LOG_EVT_SAFETY_VIOLATION
                && r.payload[0] == SAFETY_ESTOP && r.payload[1] == 2),
            "a full ring evicted the pending latch record");
        let (durable, _, pending) = logger_latch_stats();
        assert_eq!((durable, pending), (durable0 + 1, false), "the flusher's fsync announces it once");
        logger_shutdown();
    }

    /// A non-RT durable record behind a full pinned queue is not dropped behind `Ok`: `Ok` advances the nonce floor.
    #[test]
    fn a_durable_record_behind_a_pinned_full_ring_still_lands_or_errs() {
        let _g = begin(0x0A0B_0C11);
        logger_init().expect("mount succeeds");
        logger_set_rt_probe(rt_yes);
        let _ = log_safety_violation_durable(SAFETY_ESTOP, 2, 31);
        for i in 0..(2 * LOG_QUEUE_CAPACITY) as i32 {
            log_waypoint(i, -i, i as u16, 0x77);
        }
        logger_set_rt_probe(rt_no);
        let r = log_release_nonce_floor_durable(0x1234_5678_9ABC);
        assert!(r.is_ok(), "the drain-and-repush path failed: {r:?}");
        let recs = decode_file(0);
        let safety = |r: &&_| { let r: &LogRecord = r; r.kind == LOG_EVT_SAFETY_VIOLATION };
        assert!(recs.iter().filter(safety).any(|r| r.payload[0] == SAFETY_RELEASE_NONCE),
            "Ok returned for a nonce record that is not on the medium");
        assert!(recs.iter().filter(safety).any(|r| r.payload[0] == SAFETY_ESTOP && r.payload[1] == 2));
        logger_shutdown();
    }

    static JOB_RAN: AtomicUsize = AtomicUsize::new(0);
    fn job() { JOB_RAN.fetch_add(1, Ordering::SeqCst); }

    /// A deferred I/O job runs on the flusher's next pass, and only once.
    #[test]
    fn a_deferred_io_job_runs_once_on_the_flusher() {
        let _g = begin(0x0A0B_0C0E);
        let n = JOB_RAN.load(Ordering::SeqCst);
        assert!(logger_defer_io(job));
        assert_eq!(JOB_RAN.load(Ordering::SeqCst), n, "the poster ran its own job");
        logger_flusher_pass();
        logger_flusher_pass();
        assert_eq!(JOB_RAN.load(Ordering::SeqCst), n + 1);
    }

    /// Past capacity, no record is torn or written twice, order holds, and every loss is counted.
    #[test]
    fn concurrent_producers_past_capacity_tear_nothing_and_lose_nothing_uncounted() {
        let _g = begin(0x0A0B_0C0F);
        logger_init().expect("mount succeeds");
        let dropped0 = logger_analytics().events_dropped;
        const PER: u32 = 4000;
        const THREADS: u32 = 4;
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let flusher = std::thread::spawn(move || {
            while !s2.load(Ordering::SeqCst) { let _ = logger_flush(); }
        });
        let pushers: Vec<_> = (0..THREADS).map(|t| std::thread::spawn(move || {
            telemetry_on_ring_for_test(true);
            for i in 0..PER {
                let x = ((t << 24) | i) as i32;
                log_waypoint(x, !x, (x as u16) ^ 0x5A5A, 0x77);
            }
        })).collect();
        for p in pushers { p.join().unwrap(); }
        stop.store(true, Ordering::SeqCst);
        flusher.join().unwrap();
        let _ = logger_flush();
        assert_eq!(logger_ring_len(), 0);
        let mut last = [None::<u32>; THREADS as usize];
        let mut written = 0u32;
        for r in decode_file(0).iter().filter(|r| r.kind == LOG_EVT_WAYPOINT) {
            let x = i32::from_le_bytes(r.payload[0..4].try_into().unwrap());
            let y = i32::from_le_bytes(r.payload[4..8].try_into().unwrap());
            let idx = u16::from_le_bytes([r.payload[8], r.payload[9]]);
            assert!(y == !x && idx == (x as u16) ^ 0x5A5A && r.payload[10] == 0x77, "torn record x={x:#x}");
            let (t, i) = ((x as u32) >> 24, (x as u32) & 0xFF_FFFF);
            if let Some(prev) = last[t as usize] {
                assert!(i > prev, "thread {t}: record {i} after {prev} (duplicate or reordered)");
            }
            last[t as usize] = Some(i);
            written += 1;
        }
        let dropped = logger_analytics().events_dropped - dropped0;
        assert!(written <= THREADS * PER);
        assert!(written + dropped >= THREADS * PER,
            "{} pushed, {written} written, {dropped} dropped: a loss went uncounted", THREADS * PER);
        logger_shutdown();
    }

    /// At the ordinary limit the newest record is refused and counted; nothing already queued is evicted.
    /// **Canary** `durable-full-canary`: the full queue answers as if it took the record and keeps nothing,
    /// so nothing is counted and this goes red.
    #[test]
    fn a_full_queue_refuses_the_newest_record_counted_and_keeps_the_rest() {
        let _g = begin(0x0A0B_0C10);
        logger_init().expect("mount succeeds");
        // A foreign flush may drain the queue inside the window, so the attempt is retried.
        // The broken count is 0 on every attempt.
        let mut seen = Vec::new();
        for attempt in 0..10u8 {
            let mark = 0x40 + attempt;
            let _ = logger_flush();
            cpu_for_test(Some(3));
            for i in 0..ORDINARY_QUEUE_LIMIT as i32 {
                log_waypoint(i, !i, 1, mark);
            }
            let d0 = logger_analytics().events_dropped;
            log_waypoint(-3, 2, 3, 0x33);
            log_safety_violation(SAFETY_CAP_DENIED, 0, 9);
            let refused = logger_analytics().events_dropped - d0;
            cpu_for_test(None);
            seen.push(refused);
            if refused < 2 {
                continue;
            }
            let _ = logger_flush();
            let recs = decode_file(0);
            let marks: Vec<i32> = recs.iter()
                .filter(|r| r.kind == LOG_EVT_WAYPOINT && r.payload[10] == mark)
                .map(|r| i32::from_le_bytes(r.payload[0..4].try_into().unwrap())).collect();
            assert_eq!(marks, (0..ORDINARY_QUEUE_LIMIT as i32).collect::<Vec<_>>(), "a queued record was evicted");
            assert!(!recs.iter().any(|r| r.kind == LOG_EVT_WAYPOINT && r.payload[10] == 0x33),
                "a record past the limit reached the medium");
            logger_shutdown();
            return;
        }
        let _ = logger_flush();
        logger_shutdown();
        panic!("a full queue took records past its limit, or lost them uncounted; refused per attempt: {seen:?}");
    }

    /// Under contention every push is on the medium or counted dropped.
    /// `>=` because a foreign push in the same window adds to the right side and never takes from it.
    #[test]
    fn a_saturated_queue_counts_every_refusal_under_contention() {
        let _g = begin(0x0A0B_0C11);
        logger_init().expect("mount succeeds");
        const PER: u32 = 20_000;
        const THREADS: u32 = 4;
        const MARK: u8 = 0x44;
        let d0 = logger_analytics().events_dropped as u64;
        let go = std::sync::Arc::new(std::sync::Barrier::new(THREADS as usize));
        let pushers: Vec<_> = (0..THREADS).map(|t| {
            let go = go.clone();
            std::thread::spawn(move || {
            telemetry_on_ring_for_test(true);
                go.wait();
                for i in 0..PER {
                    log_waypoint(((t << 24) | i) as i32, 0, 0, MARK);
                }
            })
        }).collect();
        for p in pushers { p.join().unwrap(); }
        let _ = logger_flush();
        assert_eq!(logger_ring_len(), 0);
        let dropped = logger_analytics().events_dropped as u64 - d0;
        let written = decode_file(0).iter()
            .filter(|r| r.kind == LOG_EVT_WAYPOINT && r.payload[10] == MARK).count() as u64;
        let pushed = (THREADS * PER) as u64;
        logger_shutdown();
        assert!(written + dropped >= pushed,
            "{pushed} pushed, {written} written, {dropped} dropped: a loss went uncounted");
    }
}

#[cfg(test)]
mod telemetry_ring;

#[cfg(test)]
mod durable_queues;

#[cfg(test)]
mod robot_sensor_tests;

#[cfg(test)]
mod flight_recorder_format {
    use super::logger::*;
    use super::log_storage_mock as fsmock;

    /// Same globals as `flight_recorder`, so the same lock: two locks over one state machine serialize nothing.

    fn start() -> super::flight_recorder::RecorderGuard {
        super::flight_recorder::begin(0x0102_0304_0506_0708)
    }

    /// The header includes the snapshot count, session serial and low word of the opening tick.
    #[test]
    fn the_file_header_is_the_documented_16_bytes() {
        let _g = start();
        logger_init().expect("mount succeeds");
        let bytes = fsmock::file_bytes(0);
        assert_eq!(bytes.len(), LOG_FILE_HEADER_BYTES);
        assert_eq!(&bytes[0..4], LOG_FILE_MAGIC, "magic must be RBL1");
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), LOG_FILE_VERSION);
        assert_eq!(bytes[6], 0, "no state records follow the header");
        assert_eq!(bytes[7], 0, "reserved");
        assert_eq!(u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]), 0, "the session serial");
        assert_eq!(u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]), 0x0506_0708, "open ticks, low word");
        logger_shutdown();
    }

    /// Record layout: `[ts u64 LE][kind u8][flags u8][pad u16][payload 20B]`.
    #[test]
    fn a_record_is_the_documented_32_bytes() {
        let mut payload = [0u8; LOG_PAYLOAD_BYTES];
        for (i, b) in payload.iter_mut().enumerate() { *b = i as u8 + 1; }
        let rec = LogRecord { ts: 0xDEAD_BEEF_1234_5678, kind: 0x42, flags: 0x99, payload };
        let mut buf = [0xFF; LOG_RECORD_SIZE];
        rec.encode(&mut buf);
        assert_eq!(&buf[0..8], &0xDEAD_BEEF_1234_5678u64.to_le_bytes());
        assert_eq!(buf[8], 0x42);
        assert_eq!(buf[9], 0x99);
        assert_eq!(&buf[10..12], &[0, 0], "the pad must be written, not left stale");
        assert_eq!(&buf[12..32], &payload);

        let back = LogRecord::decode(&buf);
        assert_eq!(back.ts, rec.ts);
        assert_eq!(back.kind, rec.kind);
        assert_eq!(back.flags, rec.flags);
        assert_eq!(back.payload, rec.payload);
    }

    /// Past `ORDINARY_QUEUE_LIMIT` the newest record is refused and counted, or a gap reads as a complete log.
    #[test]
    fn a_full_queue_refuses_the_newest_and_says_how_many() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..(ORDINARY_QUEUE_LIMIT + 5) {
            log_skill_start(i as u16);
        }
        assert_eq!(logger_ring_len(), ORDINARY_QUEUE_LIMIT, "the queue is bounded");
        assert_eq!(
            logger_analytics().events_dropped, 5,
            "every refused record must be counted",
        );
        // What remains is the oldest run, still in order.
        logger_flush().unwrap();
        let bytes = fsmock::file_bytes(0);
        let body = &bytes[LOG_FILE_HEADER_BYTES..];
        assert_eq!(body.len() / LOG_RECORD_SIZE, ORDINARY_QUEUE_LIMIT);
        let skill = |k: usize| {
            let mut b = [0u8; LOG_RECORD_SIZE];
            b.copy_from_slice(&body[k * LOG_RECORD_SIZE..(k + 1) * LOG_RECORD_SIZE]);
            let r = LogRecord::decode(&b);
            u16::from_le_bytes([r.payload[0], r.payload[1]])
        };
        assert_eq!((skill(0), skill(ORDINARY_QUEUE_LIMIT - 1)), (0, ORDINARY_QUEUE_LIMIT as u16 - 1),
            "the records past the limit were the ones refused");
        logger_shutdown();
    }

    /// One flush empties the ring even though each batch is 16 records; otherwise a busy robot never catches up.
    #[test]
    fn one_flush_empties_a_full_ring_despite_chunking() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..ORDINARY_QUEUE_LIMIT {
            log_skill_start(i as u16);
        }
        assert!(ORDINARY_QUEUE_LIMIT > LOG_FLUSH_BATCH_MAX, "otherwise this proves nothing");
        assert_eq!(logger_flush().unwrap(), ORDINARY_QUEUE_LIMIT);
        assert_eq!(logger_ring_len(), 0);
        logger_shutdown();
    }

    /// The name is `/LOG/LOGNNNNN.BIN` with a 5-digit serial; storage may lay paths out however it needs.
    #[test]
    fn log_files_are_named_by_serial() {
        let mut p = [0u8; 17];
        make_log_path(42, &mut p);
        assert_eq!(&p[0..LOG_DIR_PATH.len()], LOG_DIR_PATH, "must live under /LOG");
        assert_eq!(p[LOG_DIR_PATH.len()], b'/');
        assert_eq!(&p[13..17], b".BIN");
        assert_eq!(&p[8..13], b"00042", "the serial field is 5 zero-padded decimal digits");

        // Past `LOG_SERIAL_WRAP` the same filename is reused on purpose.
        let mut wrapped = [0u8; 17];
        make_log_path(LOG_SERIAL_WRAP + 42, &mut wrapped);
        assert_eq!(wrapped, p, "serial % LOG_SERIAL_WRAP must reuse the same filename");
    }

    /// The wrap notice is logged before `storage.open` truncates the post-wrap file.
    /// Rotation is forced by a torn write, with the logger already active.
    #[test]
    fn the_wrap_notice_is_logged_before_the_truncating_open() {
        let _g = start();
        set_serial_for_test(LOG_SERIAL_WRAP - 1);
        logger_init().expect("mount succeeds");
        log_skill_start(1);

        // Write 0 was the header. Write 1 takes half and write 2 fails, so the flush rotates.
        // A short write alone is completed by the retry and never tears.
        fsmock::with(|r| {
            r.short_write_at = Some((1, 16));
            r.fail_write_at = Some(2);
        });
        assert!(logger_flush().is_err(), "the torn write must be reported");

        // File 1 is past the wrap, so the notice had to be logged before its `open`.
        assert_eq!(fsmock::file_count(), 2, "the wrap must have opened a second file");
        let sv_at_open = fsmock::with(|r| r.files[1].safety_violations_at_open);
        assert!(
            sv_at_open >= 1,
            "storage.open() for the post-wrap file ran with safety_violations={sv_at_open}; \
             the wrap notice must be logged before the truncating open, not after",
        );

        // The notice describes the file being discarded, so it has to be in that file.
        // Scanned raw: the torn write means file 0 does not end on a record boundary.
        let old = fsmock::file_bytes(0);
        assert!(
            wrap_notice_offset(&old).is_some(),
            "the outgoing file must carry the notice describing its own end; \
             {} body bytes and no SAFETY_LOG_WRAPPED record in them",
            old.len() - LOG_FILE_HEADER_BYTES,
        );
        logger_shutdown();
    }

    /// Byte offset of the first `SAFETY_LOG_WRAPPED` record, or `None`.
    /// `kind` is byte 8 and the violation code is byte 12. Every offset, because the file may be torn.
    fn wrap_notice_offset(bytes: &[u8]) -> Option<usize> {
        (LOG_FILE_HEADER_BYTES..bytes.len().saturating_sub(LOG_RECORD_SIZE - 1))
            .find(|&i| {
                bytes[i + 8] == LOG_EVT_SAFETY_VIOLATION
                    && bytes[i + 12] == SAFETY_LOG_WRAPPED
            })
    }

    /// The notice sits at the tail, and one batch takes only `LOG_FLUSH_BATCH_MAX` from the head.
    /// A torn write stops without consuming, so a full batch ahead of the notice must still land in the old file.
    #[test]
    fn the_wrap_notice_still_lands_when_a_full_batch_is_queued_ahead_of_it() {
        let _g = start();
        set_serial_for_test(LOG_SERIAL_WRAP - 1);
        logger_init().expect("mount succeeds");

        let queued = LOG_FLUSH_BATCH_MAX * 2 + 1;
        assert!(
            queued + 1 < LOG_QUEUE_CAPACITY,
            "the notice must still fit on the ring, or this measures a drop instead",
        );
        for i in 0..queued { log_skill_start(i as u16); }

        // Write 0 was the header, write 1 takes half, write 2 fails. The drain consumed nothing.
        fsmock::with(|r| {
            r.short_write_at = Some((1, 16));
            r.fail_write_at = Some(2);
        });
        assert!(logger_flush().is_err(), "the torn write must be reported");
        assert_eq!(fsmock::file_count(), 2, "the tear must have rotated");

        assert!(
            wrap_notice_offset(&fsmock::file_bytes(0)).is_some(),
            "the notice must reach the outgoing file even with {queued} records \
             queued ahead of it — one batch pass is not a drain",
        );
        assert!(
            wrap_notice_offset(&fsmock::file_bytes(1)).is_none(),
            "and it must not also be sitting in the file that opened after it",
        );
        logger_shutdown();
    }

    /// The notice must sit in the file whose history the wrap discarded, not in the file that opened after it.
    /// Rotation here is by size, so the outgoing file is a whole number of records.
    #[test]
    fn the_wrap_notice_lands_in_the_file_whose_ending_it_describes() {
        let _g = start();
        set_serial_for_test(LOG_SERIAL_WRAP - 1);
        logger_init().expect("mount succeeds");

        // Fill until rotation. Stop at the second file so nothing is written into it by accident.
        let rounds = LOG_FILE_ROTATE_BYTES as usize / LOG_RECORD_SIZE / ORDINARY_QUEUE_LIMIT + 2;
        for _ in 0..rounds {
            if fsmock::file_count() > 1 { break; }
            for i in 0..ORDINARY_QUEUE_LIMIT { log_skill_start(i as u16); }
            logger_flush().expect("no faults are injected here");
        }
        assert_eq!(
            fsmock::file_count(), 2,
            "the size-driven rotation never happened, so this test proves nothing",
        );

        let old = super::flight_recorder::decode_file(0);
        let last = old.last().expect("the outgoing file must have records");
        assert_eq!(
            (last.kind, last.payload[0]),
            (LOG_EVT_SAFETY_VIOLATION, SAFETY_LOG_WRAPPED),
            "the LAST record of the file being retired must be the wrap notice; \
             found kind={:#04x} code={:#04x}", last.kind, last.payload[0],
        );
        let named = u32::from_le_bytes(last.payload[4..8].try_into().unwrap());
        assert_eq!(
            named, LOG_SERIAL_WRAP,
            "the notice must name the serial whose filename is being reused",
        );

        // And only in that file: give the next flush a record and check the notice is not in it.
        log_skill_start(7);
        logger_flush().expect("the new file is healthy");
        let new = super::flight_recorder::decode_file(1);
        assert!(
            !new.is_empty(), "the follow-up flush must have written something",
        );
        assert!(
            new.iter().all(|r| !(r.kind == LOG_EVT_SAFETY_VIOLATION
                                 && r.payload[0] == SAFETY_LOG_WRAPPED)),
            "the notice must not also appear in the file that opened after it",
        );
        logger_shutdown();
    }

    /// A refused open leaves the logger inactive, so later events do not pile up in a ring that will never flush.
    #[test]
    fn a_failed_open_leaves_the_logger_inactive() {
        let _g = start();
        fsmock::with(|r| r.open_fails = true);
        assert!(logger_init().is_err());
        log_skill_start(1);
        assert_eq!(logger_ring_len(), 0, "an inactive logger must not accumulate records");
        assert_eq!(fsmock::file_count(), 0);

        fsmock::with(|r| r.open_fails = false);
        logger_init().expect("now it opens");
        log_skill_start(1);
        assert_eq!(logger_ring_len(), 1);

        logger_init().expect("idempotent");
        assert_eq!(fsmock::file_count(), 1);
        logger_shutdown();
    }

    /// Distance accumulates only on a positive delta, battery is reported in mAh from µAh,
    /// and a reset zeroes all of it.
    #[test]
    fn the_analytics_counters_add_up_and_reset() {
        let _g = start();
        logger_init().expect("mount succeeds");
        log_sensor_snapshot(3700, 100, 1500, 0);
        log_sensor_snapshot(3700, 100, 0, 0);      // no distance to add
        log_sensor_snapshot(3700, 100, 500, 0);
        logger_add_battery_uah(2_500_000);
        log_safety_violation(1, 2, 3);
        log_safety_violation(1, 2, 4);

        let a = logger_analytics();
        assert_eq!(a.total_distance_mm, 2000);
        assert_eq!(a.battery_mah_used, 2500, "µAh -> mAh is integer division");
        assert_eq!(a.safety_violations, 2);
        assert_eq!(a.events_dropped, 0);
        assert_eq!(a.flush_errors, 0);

        logger_analytics_reset();
        let a = logger_analytics();
        assert_eq!(a.total_distance_mm, 0);
        assert_eq!(a.battery_mah_used, 0);
        assert_eq!(a.safety_violations, 0);
        logger_shutdown();
    }

    /// Shutdown is the last chance to get the tail onto the medium before power goes away.
    #[test]
    fn shutdown_flushes_what_is_still_in_the_ring() {
        let _g = start();
        logger_init().expect("mount succeeds");
        for i in 0..3u16 { log_skill_start(i); }
        assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES, "nothing written yet");
        logger_shutdown();
        assert_eq!(
            fsmock::file_bytes(0).len(),
            LOG_FILE_HEADER_BYTES + 3 * LOG_RECORD_SIZE,
            "the 3 pending records must reach the file",
        );
        assert!(fsmock::with(|r| r.files[0].closed), "and the file must be closed");
    }
}

// The link handlers are not reachable here. `semantic_level_record` is the decision both of them call.

#[cfg(test)]
mod semantic_level_records {
    use super::logger::{
        semantic_level_record, SAFETY_SEMANTIC_LEVEL, SAFETY_SEMANTIC_MALFORMED,
    };

    /// Every level change is recorded, not only containment: the grade is why the robot was moving slowly.
    #[test]
    fn every_level_change_is_recorded_not_just_containment() {
        for (prev, new) in [(0u8, 1u8), (1, 2), (2, 3), (3, 0), (0, 3), (2, 1)] {
            let r = semantic_level_record(false, new, prev);
            assert_eq!(
                r, Some((SAFETY_SEMANTIC_LEVEL, new, prev as u32)),
                "the transition {prev} -> {new} went unrecorded"
            );
        }
    }

    /// The record carries the level it replaced: dropping to a level and climbing to it are different events.
    #[test]
    fn the_record_carries_the_level_it_replaced() {
        let (_, action, detail) = semantic_level_record(false, 1, 3).unwrap();
        assert_eq!(action, 1, "action must carry the new level");
        assert_eq!(detail, 3, "detail must carry the level it replaced");
    }

    /// The level is sticky and the companion may resend it; recording repeats fills the circular log with non-events.
    #[test]
    fn restating_the_level_already_in_force_records_nothing() {
        for level in 0..=3u8 {
            assert_eq!(
                semantic_level_record(false, level, level), None,
                "a no-op repeat at level {level} was recorded"
            );
        }
    }

    /// A truncated packet is recorded even when the level does not change.
    /// The event is the fail-closed stop, not the transition.
    #[test]
    fn a_malformed_packet_is_recorded_even_when_the_level_does_not_change() {
        assert_eq!(
            semantic_level_record(true, 3, 3),
            Some((SAFETY_SEMANTIC_MALFORMED, 3, 3)),
            "a truncated packet arriving at an already-contained robot left no trace"
        );
    }

    /// A malformed packet is never filed as an ordinary level change: the two codes have to stay apart.
    #[test]
    fn a_malformed_packet_is_never_filed_as_an_ordinary_change() {
        for prev in 0..=3u8 {
            let (code, _, _) = semantic_level_record(true, 3, prev).unwrap();
            assert_eq!(
                code, SAFETY_SEMANTIC_MALFORMED,
                "a truncated packet over level {prev} was filed as a normal change"
            );
        }
    }
}



#[cfg(test)]
mod wire_golden {
    use super::companion_protocol::{build_packet, PKT_SEMANTIC_LEVEL, PKT_DEGRADE};

    /// Bytes `tools/gate/fake_companion.py` sends.
    /// A drifted CRC transcription is dropped before dispatch and looks like a kernel that ignored the frame.
    #[test]
    fn the_frames_the_fake_companion_sends_are_these_bytes() {
        let mut out = [0u8; 16];

        // Empty payload: the frame the fail-closed semantic-level branch exists for.
        let n = build_packet(PKT_SEMANTIC_LEVEL, &[], &mut out);
        assert_eq!(&out[..n], &[0x43, 0x4C, 0x8B, 0x00, 0x00, 0x3A],
            "the empty SEMANTIC_LEVEL frame changed; tools/gate/fake_companion.py sends \
             the old bytes and its frames will now be dropped at the CRC check \
             rather than reaching the dispatch");

        // One out-of-range byte, so the length field is not zero.
        let n = build_packet(PKT_SEMANTIC_LEVEL, &[200], &mut out);
        assert_eq!(&out[..n], &[0x43, 0x4C, 0x8B, 0x01, 0x00, 200, 0xA6],
            "the out-of-range SEMANTIC_LEVEL frame changed");

        // Empty DEGRADE: a missing reason used to clear containment.
        let n = build_packet(PKT_DEGRADE, &[], &mut out);
        assert_eq!(&out[..n], &[0x43, 0x4C, 0x8A, 0x00, 0x00, 0x7C],
            "the empty DEGRADE frame changed");
    }
}

// The UART bridge is `cfg(feature = "starfive")` and is not on QEMU, so only the decision is tested here.
// A camera trigger used to spin for 50 ms inside the payload dispatch; 23 coalesced frames stalled L0 for 1.15 s.
#[cfg(test)]
mod cam_trigger_does_not_spin {
    use super::payload::{
        cam_pulse_is_done, payload_cam_trigger, payload_cam_trigger_active,
        payload_tick, CAM_TRIGGER_PULSE_TICKS, PAYLOAD_GPIO_CAM_TRIGGER,
    };
    use azos_drv_gpio::gpio::gpio_read;

    /// A second trigger in the same dispatch loop, which is what a coalesced flood is, must not buy another pulse.
    #[test]
    fn a_second_trigger_inside_the_pulse_is_refused() {
        // The shim clock is shared. A descheduled thread or another test's pin would retire the pulse early.
        use azos_drv_irqchip::clint;
        let _g = super::envelope::serial();
        const T0: u64 = 1_000_000;
        clint::set_test_time(T0);
        assert!(payload_cam_trigger(), "the first trigger fires");
        assert_eq!(gpio_read(PAYLOAD_GPIO_CAM_TRIGGER), 1,
                   "and it really does raise the shutter line");
        for i in 0..23 {
            assert!(!payload_cam_trigger(),
                    "re-trigger #{} landed inside the in-flight pulse", i + 1);
        }
        assert!(payload_cam_trigger_active(), "the pulse is still in flight");
        assert_eq!(gpio_read(PAYLOAD_GPIO_CAM_TRIGGER), 1,
                   "and a refused re-trigger must not drop the line either");
        // One tick short of the width, the pulse is still in flight.
        clint::set_test_time(T0 + CAM_TRIGGER_PULSE_TICKS - 1);
        payload_tick();
        assert!(payload_cam_trigger_active(),
                "the pulse must last its full width, not until the next tick");

        clint::set_test_time(T0 + CAM_TRIGGER_PULSE_TICKS);
        payload_tick();
        assert!(!payload_cam_trigger_active(), "the pulse retires at its width");
        assert_eq!(gpio_read(PAYLOAD_GPIO_CAM_TRIGGER), 0, "and the shutter line drops");
        clint::clear_test_time();
    }

    /// The width as a pure function, so the deadline arithmetic is pinned without pinning the clock.
    #[test]
    fn the_pulse_lasts_its_full_width() {
        assert!(!cam_pulse_is_done(1_000, 1_000), "not at the instant it starts");
        assert!(!cam_pulse_is_done(1_000, 1_000 + CAM_TRIGGER_PULSE_TICKS - 1),
                "not one tick short of the width");
        assert!(cam_pulse_is_done(1_000, 1_000 + CAM_TRIGGER_PULSE_TICKS),
                "exactly at the width");
        assert!(cam_pulse_is_done(1_000, u64::MAX), "and after it");
    }
}

#[cfg(test)]
mod payload_refuses_while_latched {
    //! A latched e-stop must refuse a payload command: a 12 V spray pump otherwise keeps running.
    use super::payload::{payload_exec, payload_spray_active};
    use super::companion_protocol::{PayloadCmd, PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF};
    use super::safety::*;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        super::envelope::serial()
    }

    fn reset() {
        estop_release(ReleaseAuthority::for_test());
    }

    fn spray_on() -> PayloadCmd {
        PayloadCmd { payload_type: PAYLOAD_TYPE_SPRAY, channel: 0, value: PAYLOAD_OFF + 1, duration_ms: 0 }
    }

    /// While the latch holds, a spray command is refused and the pump stays off.
    #[test]
    fn a_spray_command_is_refused_while_latched() {
        let _g = serial();
        reset();
        estop_activate();
        assert!(!payload_exec(spray_on()), "a payload command must be refused while latched");
        assert!(!payload_spray_active(), "the pump must not have been turned on");
    }

    /// With the latch released, the same command is admitted and turns the pump on.
    #[test]
    fn a_spray_command_is_admitted_once_released() {
        let _g = serial();
        reset();
        assert!(payload_exec(spray_on()), "with the latch released, the command must be admitted");
        assert!(payload_spray_active(), "and must actually turn the pump on");

        assert!(super::payload::payload_spray(false));
    }

    /// The stop seam must cut a pump that is already running, not only refuse the next command.
    #[test]
    fn payload_emergency_stop_turns_an_already_running_pump_off() {
        let _g = serial();
        reset();
        assert!(payload_exec(spray_on()));
        assert!(payload_spray_active(), "precondition: the pump is running");
        estop_activate();
        super::payload::payload_emergency_stop();
        assert!(!payload_spray_active(), "the pump must stop immediately, not on the next command");
    }
}

#[cfg(test)]
mod payload_panic_stop {
    use super::payload::*;
    use super::companion_protocol::{PayloadCmd, PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF};
    use super::safety::*;

    /// **Canary** (`payload-panic-lock-canary`): the panic stop takes the GPIO lock, waits, and leaves the pump on.
    #[test]
    fn the_panic_stop_cuts_the_pump_while_the_gpio_lock_is_held() {
        let _g = super::flight_recorder::begin(0);
        estop_release(ReleaseAuthority::for_test());
        let on = PayloadCmd { payload_type: PAYLOAD_TYPE_SPRAY, channel: 0, value: PAYLOAD_OFF + 1, duration_ms: 0 };
        assert!(payload_exec(on));
        assert!(payload_spray_active(), "precondition: the pump is running");
        let lock = azos_drv_gpio::gpio::lock_pin_for_test(PAYLOAD_GPIO_SPRAY);
        let t0 = std::time::Instant::now();
        payload_emergency_stop_panic();
        let waited = t0.elapsed();
        drop(lock);
        assert_eq!(azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY), 0, "the pump line must be low");
        assert!(!payload_spray_active());
        assert!(waited < std::time::Duration::from_millis(100), "the panic stop waited on the lock: {waited:?}");
    }
}

#[cfg(test)]
mod payload_write_ahead {
    //! A payload command is an effect: the gate is asked first, and the device write is its op.
    use super::payload::*;
    use super::companion_protocol::*;
    use super::safety::*;
    use std::sync::Mutex;

    /// `(payload type, value, toward_safe, pump-line level when asked)`.
    static SEEN: Mutex<Vec<(u8, u8, bool, i32)>> = Mutex::new(Vec::new());
    static REFUSE: Mutex<bool> = Mutex::new(false);

    fn gate(e: &PayloadEffect, op: &mut dyn FnMut() -> bool) -> bool {
        let level = azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY);
        SEEN.lock().unwrap().push((e.payload_type, e.value, e.toward_safe, level));
        if *REFUSE.lock().unwrap() {
            return false;
        }
        op()
    }

    struct Gate;
    impl Gate {
        fn install(refuse: bool) -> Gate {
            SEEN.lock().unwrap().clear();
            *REFUSE.lock().unwrap() = refuse;
            set_payload_gate(gate);
            Gate
        }
    }
    impl Drop for Gate {
        fn drop(&mut self) {
            clear_payload_gate_for_test();
            let _ = payload_spray(false);
        }
    }

    fn cmd(payload_type: u8, value: u8) -> PayloadCmd {
        PayloadCmd { payload_type, channel: 0, value, duration_ms: 0 }
    }

    /// Holds the recorder guard, and so `envelope::serial()`: the latch and the logger queues are shared.
    fn fresh() -> super::flight_recorder::RecorderGuard {
        let g = super::flight_recorder::begin(0);
        estop_release(ReleaseAuthority::for_test());
        let _ = payload_spray(false);
        let _ = payload_gripper(GRIPPER_REST_POS);
        g
    }

    /// **Canary** (`payload-ungated-canary`): the write runs before the gate is asked,
    /// so the pump line is already high.
    #[test]
    fn a_payload_write_is_the_gates_op_and_runs_after_the_ask() {
        let _g = fresh();
        let _gate = Gate::install(false);
        assert!(payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF + 1)));
        assert_eq!(*SEEN.lock().unwrap(), vec![(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF + 1, false, 0)],
                   "the gate must be asked once, with the pump still off");
        assert!(payload_spray_active());
        assert_eq!(azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY), 1);
    }

    /// A refusal leaves the actuator untouched.
    #[test]
    fn a_refused_payload_command_writes_nothing() {
        let _g = fresh();
        let _gate = Gate::install(true);
        assert!(!payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF + 1)));
        assert!(!payload_spray_active());
        assert_eq!(azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY), 0);
        assert_eq!(GRIPPER_REST_POS, 0);
        assert!(!payload_exec(cmd(PAYLOAD_TYPE_GRIPPER, 60)));
        assert_eq!(payload_gripper_pos(), 0, "the gripper must not have moved");
    }

    /// Pump off and the gripper at rest are toward safe; anything else is not.
    /// An unknown type never reaches the gate.
    #[test]
    fn only_the_pump_off_and_the_gripper_at_rest_are_safe() {
        let _g = fresh();
        let _gate = Gate::install(false);
        assert!(payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF)));
        assert!(payload_exec(cmd(PAYLOAD_TYPE_GRIPPER, GRIPPER_REST_POS)));
        assert!(payload_exec(cmd(PAYLOAD_TYPE_GRIPPER, 60)));
        assert!(payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF + 1)));
        assert!(!payload_exec(cmd(0xEE, 1)));
        let safe: Vec<bool> = SEEN.lock().unwrap().iter().map(|e| e.2).collect();
        assert_eq!(safe, vec![true, true, false, false]);
    }

    /// Pump off and the gripper to rest still run under the latch; pump on and a gripper move are refused.
    /// Canary `payload-latch-blocks-safe-canary`: the latch refuses them all.
    #[test]
    fn a_payload_command_toward_safe_runs_under_the_latch() {
        let _g = fresh();
        let _gate = Gate::install(false);
        assert!(payload_exec(cmd(PAYLOAD_TYPE_GRIPPER, 60)));
        estop_activate();
        assert!(payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF)), "pump off must run under the latch");
        assert!(payload_exec(cmd(PAYLOAD_TYPE_GRIPPER, GRIPPER_REST_POS)), "gripper to rest must run under the latch");
        assert_eq!(payload_gripper_pos(), GRIPPER_REST_POS);
        assert!(!payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF + 1)));
        assert!(!payload_exec(cmd(PAYLOAD_TYPE_GRIPPER, 60)));
        assert_eq!(payload_gripper_pos(), GRIPPER_REST_POS);
        let safe: Vec<bool> = SEEN.lock().unwrap().iter().map(|e| e.2).collect();
        assert_eq!(safe, vec![false, true, true], "only the two safe commands reached the gate under the latch");
        estop_release(ReleaseAuthority::for_test());
    }

    /// The latch refuses before the gate is asked, so a command that cannot happen leaves no record.
    #[test]
    fn the_latch_refuses_before_the_gate_is_asked() {
        let _g = fresh();
        let _gate = Gate::install(false);
        estop_activate();
        assert!(!payload_exec(cmd(PAYLOAD_TYPE_SPRAY, PAYLOAD_OFF + 1)));
        assert!(SEEN.lock().unwrap().is_empty());
        estop_release(ReleaseAuthority::for_test());
    }
}

#[cfg(test)]
mod estop_release_race {
    use super::safety::*;

    static PROBED: std::sync::Mutex<Option<(bool, u64)>> = std::sync::Mutex::new(None);

    fn probe() {
        *PROBED.lock().unwrap() = Some((estop_is_active(), estop_cleared_at()));
    }

    /// The stamp is published before the latch bit drops, or a loop that sees the latch down applies a stale command.
    /// The probe runs between the two: the latch still holds and the stamp is already the release's.
    /// Canary `estop-stamp-after-canary`: the stamp follows the clear.
    #[test]
    fn a_release_is_stamped_before_the_latch_reads_clear() {
        let _g = super::flight_recorder::begin(0);
        super::estop::test_reset_held();
        estop_release(ReleaseAuthority::for_test());
        estop_activate();
        let seen = arming_of(estop_state());
        beh_test_drivers::clint::set_test_time(424_242);
        *PROBED.lock().unwrap() = None;
        super::estop::RELEASE_PROBE.set(probe);
        assert!(estop_release_if(ReleaseAuthority::for_test_arming(seen)).cleared());
        super::estop::RELEASE_PROBE.clear_for_tests();
        beh_test_drivers::clint::clear_test_time();
        assert_eq!(*PROBED.lock().unwrap(), Some((true, 424_242)),
                   "mid-release the latch must still hold and the stamp must be the release's");
    }

    // REQ: SC-ESTOP-004
    /// A warrant clears only the arming it was checked against; a latch taken inside the verify window stays armed.
    /// Canary `estop-release-race-canary`: the release clears the current arming whatever was seen.
    #[test]
    fn a_release_does_not_clear_a_latch_taken_after_it_was_checked() {
        let _g = super::flight_recorder::begin(0);
        super::estop::test_reset_held();
        estop_release(ReleaseAuthority::for_test());
        estop_activate();
        let seen = arming_of(estop_state());
        let racer = std::thread::spawn(estop_activate);
        racer.join().unwrap();
        assert!(!estop_release_if(ReleaseAuthority::for_test_arming(seen)).cleared(), "the release cleared a newer latch");
        assert!(estop_is_active(), "the latch taken inside the verify window was lost");
        let now = arming_of(estop_state());
        assert!(estop_release_if(ReleaseAuthority::for_test_arming(now)).cleared(), "a release of the current arming works");
        assert!(!estop_is_active());
    }
}


#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[cfg(test)]
#[path = "../../../../crates/drivers/rc-esc/src/esc.rs"]
mod esc;
#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[cfg(test)]
#[path = "../../../../crates/domains/robot/safety-core/src/esc_rule.rs"]
mod esc_rule;

#[cfg(test)]
mod esc_arm;

#[cfg(test)]
mod esc_guards {
    //! A wheel's PWM channel is refused, the gate and the envelope choose the throttle, and a step is a new record.
    use super::esc::*;
    use super::esc_rule::*;

    fn pwm_pct(ch: u32) -> Option<u32> {
        azos_drv_actuator::pwm::pwm_duty_pct(ch)
    }

    fn wheels_on_0_and_1() {
        // Wheel 0 owns PWM channel 0 and wheel 1 owns channel 1.
        assert_eq!(azos_robot::motor_init(0, 0, 0, 1), 0);
        assert_eq!(azos_robot::motor_init(1, 1, 2, 3), 0);
        set_wheel_channel_probe(azos_robot::motor_real::pwm_channel_is_wheel);
    }

    fn armed() {
        esc_init(4);
        esc_arm();
    }

    fn done() {
        esc_disarm();
        clear_hooks_for_test();
    }

    /// **Canary** (`esc-wheel-channel-canary`): the refusal is skipped, so a throttle lands on wheel 0's channel.
    #[test]
    fn a_throttle_on_a_wheels_channel_is_refused() {
        let _g = super::envelope::serial();
        wheels_on_0_and_1();
        armed();
        let before = esc_wheel_refusals();
        esc_set_throttle(0, 800);
        assert_eq!(pwm_pct(0), Some(0), "wheel 0's channel must not take a throttle");
        assert_eq!(esc_get_throttle(0), 0);
        esc_set_throttle(1, 800);
        assert_eq!(pwm_pct(1), Some(0), "wheel 1's channel must not take a throttle");
        assert_eq!(esc_wheel_refusals(), before + 2);
        esc_set_throttle(3, 500);
        assert_eq!(pwm_pct(3), Some(50), "a channel no wheel owns still takes it");
        assert_eq!(esc_get_throttle(3), 500);
        done();
    }

    /// A disarm that disables a wheel's channel leaves the wheel dead: only `motor_init` enables it.
    /// Canary `esc-disarm-wheel-canary`: arm and disarm treat every channel alike.
    #[test]
    fn a_disarm_leaves_a_wheels_pwm_channel_enabled() {
        let _g = super::envelope::serial();
        wheels_on_0_and_1();
        let pwm = |c| azos_drv_actuator::pwm::pwm_enabled(c);
        azos_drv_actuator::pwm::pwm_enable(0);
        azos_drv_actuator::pwm::pwm_enable(1);
        armed();
        assert!(pwm(2) && pwm(3), "arming enables the ESC's own channels");
        esc_disarm();
        assert!(pwm(0) && pwm(1), "a disarm must not disable a wheel's channel");
        assert!(!pwm(2) && !pwm(3), "and does disable the ESC's own");
        clear_hooks_for_test();
    }

    /// Panic disarm disables every ESC output, not only the duty: an enable left set restarts on the next write.
    /// Canary `esc-disarm-panic-enabled-canary`: the panic disarm skips the disable.
    #[test]
    fn panic_disarm_disables_outputs() {
        let _g = super::envelope::serial();
        wheels_on_0_and_1();
        let pwm = |c| azos_drv_actuator::pwm::pwm_enabled(c);
        azos_drv_actuator::pwm::pwm_enable(0);
        azos_drv_actuator::pwm::pwm_enable(1);
        armed();
        esc_set_throttle(2, 500);
        esc_set_throttle(3, 700);
        assert!(pwm(2) && pwm(3) && pwm_pct(3) == Some(70), "armed and driving");
        esc_disarm_panic();
        for ch in [2, 3] {
            assert!(!pwm(ch), "channel {ch} still enabled after the panic disarm");
            assert_eq!(pwm_pct(ch), Some(0), "channel {ch} duty");
        }
        assert!(pwm(0) && pwm(1), "a wheel's channel keeps its enable");
        assert!(!esc_is_armed());
        clear_hooks_for_test();
    }

    /// A refused throttle is reported, because the mixer flies on that answer.
    /// Canary `esc-refusal-silent-canary`: every write reports success.
    #[test]
    fn a_refused_throttle_reports_the_refusal() {
        let _g = super::envelope::serial();
        wheels_on_0_and_1();
        armed();
        assert!(!esc_set_throttle(0, 500), "a wheel's channel");
        assert!(esc_set_throttle(3, 500), "a free channel");
        fn refuse(_ch: u8, _asked: u16, _permit: azos_common::order::Permit, _write: &mut dyn FnMut(u16) -> bool) -> bool { false }
        set_throttle_gate(refuse);
        assert!(!esc_set_throttle(3, 100), "a refusal by the gate");
        esc_disarm();
        assert!(!esc_set_throttle(3, 100), "disarmed");
        clear_hooks_for_test();
    }

    /// The throttle kept is the one the channel took.
    /// Canary `esc-write-failure-kept-canary`: the refused 70 % is kept while the channel stays at 50 %.
    #[test]
    fn refused_throttle_keeps_last() {
        let _g = super::envelope::serial();
        clear_hooks_for_test();
        armed();
        assert!(esc_set_throttle(2, 500));
        let refusal = azos_drv_actuator::pwm::refuse_channel_for_test(2);
        assert!(!esc_set_throttle(2, 700), "a refused write was reported");
        drop(refusal);
        assert_eq!((esc_get_throttle(2), pwm_pct(2)), (500, Some(50)));
        done();
    }

    /// A flight that is over zeroes its ESCs, and a zero an armed ESC refused disarms them.
    /// Canary `esc-zero-refusal-ignored-canary`: the refused zero leaves the ESCs armed at 60 %.
    #[test]
    fn refused_zero_disarms_esc() {
        let _g = super::envelope::serial();
        clear_hooks_for_test();
        armed();
        assert!(esc_set_throttle(3, 600));
        assert!(esc_zero_or_disarm(4));
        assert!(esc_is_armed() && pwm_pct(3) == Some(0), "a zero that landed disarms nothing");
        assert!(esc_set_throttle(3, 600));
        fn refuse(_ch: u8, _asked: u16, _permit: azos_common::order::Permit, _write: &mut dyn FnMut(u16) -> bool) -> bool { false }
        set_throttle_gate(refuse);
        assert!(esc_zero_or_disarm(4));
        assert!(!esc_is_armed(), "an armed ESC kept a refused zero");
        assert_eq!((pwm_pct(3), esc_get_throttle(3)), (Some(0), 0));
        assert!(esc_zero_or_disarm(4), "disarmed ESCs refuse every throttle, and are at 0");
        done();
    }

    /// A disarm write the controller refused is asked again through the holding write.
    /// Canary `esc-disarm-unconfirmed-canary`: the channel stays at 60 % and the disarm reads as done.
    #[test]
    fn refused_disarm_is_retried() {
        let _g = super::envelope::serial();
        clear_hooks_for_test();
        armed();
        assert!(esc_set_throttle(3, 600));
        let refusal = azos_drv_actuator::pwm::refuse_channel_for_test(3);
        let zeroed = esc_disarm_confirmed();
        drop(refusal);
        assert!(zeroed);
        assert_eq!((pwm_pct(3), esc_get_throttle(3)), (Some(0), 0), "the disarm left the channel turning");
        done();
    }

    /// The installed gate chooses the throttle the write carries, and can refuse the write.
    #[test]
    fn the_installed_gate_chooses_and_can_refuse_the_throttle() {
        let _g = super::envelope::serial();
        wheels_on_0_and_1();
        armed();
        fn clamp(_ch: u8, asked: u16, _permit: azos_common::order::Permit, write: &mut dyn FnMut(u16) -> bool) -> bool {
            write(asked.min(300))
        }
        fn refuse(_ch: u8, _asked: u16, _permit: azos_common::order::Permit, _write: &mut dyn FnMut(u16) -> bool) -> bool {
            false
        }
        set_throttle_gate(clamp);
        esc_set_throttle(2, 900);
        assert_eq!(pwm_pct(2), Some(30));
        set_throttle_gate(refuse);
        esc_set_throttle(2, 100);
        assert_eq!(pwm_pct(2), Some(30), "a refused write leaves the channel as it was");
        assert_eq!(esc_get_throttle(2), 300);
        done();
    }

    /// **Canary** (`esc-disarm-print-canary`): the disarm the latch runs prints, which takes the UART lock.
    #[test]
    fn the_disarm_the_latch_runs_takes_no_console_lock() {
        let _g = super::envelope::serial();
        armed();
        let before = beh_test_drivers::KPRINTLN_CALLS.with(|c| c.get());
        esc_disarm();
        assert_eq!(beh_test_drivers::KPRINTLN_CALLS.with(|c| c.get()), before, "esc_disarm printed");
        assert!(!esc_is_armed());
    }

    /// **Canary** (`esc-halt-canary`): the halt rule is ignored, so a halted throttle is not forced to zero.
    #[test]
    fn a_halted_throttle_is_zero_and_the_envelope_caps_the_rest() {
        // The halt of a ground vehicle, or the e-stop latch. A drone in the air: `drone_landing`.
        assert_eq!(esc_allowed_tenths(800, true, 100), 0);
        assert_eq!(esc_allowed_tenths(800, false, 30), 300);
        assert_eq!(esc_allowed_tenths(200, false, 30), 200);
        assert_eq!(esc_allowed_tenths(800, false, 0), 0);
        assert_eq!(esc_allowed_tenths(1000, false, 250), 1000, "an envelope past 100 % is 100 %");
    }

    /// **Canary** (`esc-record-canary`): nothing past the step is recorded, so a flutter and a real move look alike.
    #[test]
    fn a_move_past_the_record_step_is_recorded_and_a_flutter_is_not() {
        assert!(esc_needs_record(0, 10), "leaving zero");
        assert!(esc_needs_record(500, 0), "reaching zero");
        assert!(esc_needs_record(500, 500 + ESC_RECORD_STEP_TENTHS));
        assert!(esc_needs_record(500, 500 - ESC_RECORD_STEP_TENTHS));
        assert!(!esc_needs_record(500, 500 + ESC_RECORD_STEP_TENTHS - 1));
        assert!(!esc_needs_record(500, 500));
    }
}

// A refused clear used to flush the recorder on every frame. Seven bytes, and 36 of them fit in one read.
#[cfg(test)]
mod refused_estop_clears_are_metered {
    use super::estop::refusal_is_worth_recording;

    /// The pure half. The counter around it resets wherever the latch changes.
    #[test]
    fn the_first_and_then_powers_of_ten_are_recorded() {
        // `prior` is the count before this refusal, so 0 is the first.
        assert!(refusal_is_worth_recording(0), "the first refusal is information");
        for prior in 1..9u32 {
            assert!(!refusal_is_worth_recording(prior),
                    "refusal #{} is a copy of the first", prior + 1);
        }
        assert!(refusal_is_worth_recording(9), "the 10th says it kept happening");
        for prior in 10..99u32 {
            assert!(!refusal_is_worth_recording(prior), "#{}", prior + 1);
        }
        assert!(refusal_is_worth_recording(99));
        assert!(refusal_is_worth_recording(999));
        assert!(refusal_is_worth_recording(9_999));
        assert!(!refusal_is_worth_recording(u32::MAX), "no overflow, no panic");
    }

    /// A peer that keeps sending must not make the recorder write more than a handful of times.
    /// Counted over 100 000 refusals: one per second for 45 s would be 45 records.
    #[test]
    fn a_flood_costs_a_bounded_number_of_records() {
        let n = (0..100_000u32).filter(|p| refusal_is_worth_recording(*p)).count();
        assert_eq!(n, 6,
                   "1st, 10th, 100th, 1000th, 10 000th, 100 000th — and nothing else");
    }
}

// A ring-3 program can latch again the instant an operator clears. The stop stays, and the record must name the task
// and say that it undid a clear, instead of sharing action 4 with a refused clear.
#[cfg(test)]
mod ring3_relatch_is_attributed {
    use super::estop::relatched_within_window;
    use super::safety::*;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        super::envelope::serial()
    }

    /// Both edges of the window, and the sentinels: never-cleared, and a clear that comes after the stop.
    #[test]
    fn the_window_is_inclusive_and_starts_at_the_clear() {
        assert!(!relatched_within_window(0, 5, 10), "never cleared is never a re-latch");
        assert!(relatched_within_window(100, 100, 10), "the same tick is inside");
        assert!(relatched_within_window(100, 110, 10), "the last tick of the window is inside");
        assert!(!relatched_within_window(100, 111, 10), "one past the window is outside");
        assert!(!relatched_within_window(100, 99, 10), "a clear after the stop released it");
    }

    /// An operator clear stamps the latch. A ring-3 stop inside the window sets the re-latch bit and names the task.
    /// One tick past it, only the task. The action is not the refused clear's 4.
    #[test]
    fn a_clear_is_stamped_and_a_ring3_stop_inside_the_window_says_so() {
        let _g = serial();
        estop_activate();
        estop_release(ReleaseAuthority::for_test());
        let cleared = estop_cleared_at();
        assert_ne!(cleared, 0, "an operator clear must stamp the latch");

        let w = ESTOP_RELATCH_WINDOW_TICKS;
        assert_eq!(w, 100_000_000, "10 s at the suite's 10 MHz timebase");
        assert_eq!(ring3_estop_record(42, cleared, cleared + w), (6, 0x8000_0000 | 42),
                   "a stop at the end of the window is a re-latch, and names task 42");
        assert_eq!(ring3_estop_record(42, cleared, cleared + w + 1), (6, 42),
                   "past the window it is an ordinary ring-3 stop, still attributed");
        assert_eq!(ring3_estop_record(u32::MAX, cleared, cleared + w + 1), (6, 0x7FFF_FFFF),
                   "a tid cannot forge the re-latch bit");
    }

    /// Arming the latch spends the operator clear.
    /// Otherwise a later ring-3 stop is recorded as undoing a clear another source already answered.
    #[test]
    fn arming_the_latch_again_spends_the_operator_clear() {
        let _g = serial();
        estop_activate();
        estop_release(ReleaseAuthority::for_test());
        let cleared = estop_cleared_at();
        assert_ne!(cleared, 0, "an operator clear must stamp the latch");

        estop_activate(); // another source stops the machine inside the window
        assert_eq!(estop_cleared_at(), 0,
                   "arming the latch must spend the clear it answered");
        assert_eq!(ring3_estop_record(42, estop_cleared_at(), cleared + 1), (6, 42),
                   "with the clear spent, a ring-3 stop is an ordinary stop");
        estop_release(ReleaseAuthority::for_test());
    }
}


// Boot reads the last `SAFETY_ESTOP` and starts latched if the previous session ended latched,
// or if a log cannot be read.
// Replay seeds the next serial before `logger_init` opens a file.
#[cfg(test)]
mod estop_latch_survives_a_reset {
    use super::logger::*;

    fn record(kind: u8, code: u8, action: u8) -> [u8; LOG_RECORD_SIZE] {
        let mut payload = [0u8; LOG_PAYLOAD_BYTES];
        payload[0] = code;
        payload[1] = action;
        let mut out = [0u8; LOG_RECORD_SIZE];
        LogRecord { ts: 1, kind, flags: 0, payload }.encode(&mut out);
        out
    }

    fn estop(action: u8) -> [u8; LOG_RECORD_SIZE] {
        record(LOG_EVT_SAFETY_VIOLATION, SAFETY_ESTOP, action)
    }

    /// A version-1 file: the 16-byte header, then records, and no state snapshot.
    fn file(records: &[[u8; LOG_RECORD_SIZE]]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(LOG_FILE_MAGIC);
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&[0u8; 10]);
        for r in records {
            v.extend_from_slice(r);
        }
        v
    }

    /// A file as the recorder writes it: session `serial`, opening state in `carried`
    /// (the header counts it), then records.
    fn state_file(serial: u32, carried: &[[u8; LOG_RECORD_SIZE]], records: &[[u8; LOG_RECORD_SIZE]]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(LOG_FILE_MAGIC);
        v.extend_from_slice(&LOG_FILE_VERSION.to_le_bytes());
        v.push(carried.len() as u8);
        v.push(0);
        v.extend_from_slice(&serial.to_le_bytes());
        v.extend_from_slice(&[0u8; 4]);
        for r in carried.iter().chain(records) {
            v.extend_from_slice(r);
        }
        v
    }

    fn nonce(n: u64) -> [u8; LOG_RECORD_SIZE] {
        let mut payload = [0u8; LOG_PAYLOAD_BYTES];
        payload[0] = SAFETY_RELEASE_NONCE;
        payload[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        payload[8..12].copy_from_slice(&((n >> 32) as u32).to_le_bytes());
        let mut out = [0u8; LOG_RECORD_SIZE];
        LogRecord { ts: 1, kind: LOG_EVT_SAFETY_VIOLATION, flags: 0, payload }.encode(&mut out);
        out
    }

    /// A file closed by rotation: `records`, then actuator records up to the rotation size.
    fn rotated(records: &[[u8; LOG_RECORD_SIZE]]) -> Vec<u8> {
        let mut v = file(records);
        let filler = record(LOG_EVT_ACTUATOR_CMD, 0, 0);
        while v.len() < LOG_FILE_ROTATE_BYTES as usize {
            v.extend_from_slice(&filler);
        }
        v
    }

    #[derive(Default)]
    struct Disk {
        files: Vec<Option<Vec<u8>>>,
        list_fails: bool,
        read_fails: bool,
        open: Option<(usize, usize)>,
        /// Every serial `open` was called with, in order.
        opened: Vec<u32>,
        /// Directory listings (`list`).
        lists: usize,
        /// The source keeps a stop state; without it boot decides from the log files.
        with_state: bool,
        copies: [Option<Vec<u8>>; 2],
        /// Reads of each copy that fail before one succeeds.
        copy_errs: [usize; 2],
        state_reads: usize,
    }

    impl Disk {
        fn of(files: Vec<Option<Vec<u8>>>) -> Self {
            Disk { files, ..Default::default() }
        }
    }

    impl LogReplaySource for Disk {
        fn state(&mut self, copy: u8, buf: &mut [u8; STOP_STATE_BYTES]) -> Result<Option<usize>, LogStorageError> {
            if !self.with_state {
                return Err(LogStorageError::Unavailable);
            }
            self.state_reads += 1;
            let c = copy as usize;
            if self.copy_errs[c] > 0 {
                self.copy_errs[c] -= 1;
                return Err(LogStorageError::Io);
            }
            Ok(self.copies[c].as_ref().map(|b| {
                let n = b.len().min(buf.len());
                buf[..n].copy_from_slice(&b[..n]);
                n
            }))
        }

        fn list(&mut self, f: &mut dyn FnMut(u32)) -> Result<(), LogStorageError> {
            self.lists += 1;
            if self.list_fails {
                return Err(LogStorageError::Io);
            }
            for (name, file) in self.files.iter().enumerate() {
                if file.is_some() {
                    f(name as u32);
                }
            }
            Ok(())
        }

        fn open(&mut self, serial: u32) -> Result<(), LogStorageError> {
            self.opened.push(serial);
            let name = (serial % LOG_SERIAL_WRAP) as usize;
            match self.files.get(name) {
                Some(Some(_)) => {
                    self.open = Some((name, 0));
                    Ok(())
                }
                _ => Err(LogStorageError::Unavailable),
            }
        }

        fn read(&mut self, buf: &mut [u8]) -> Result<usize, LogStorageError> {
            if self.read_fails {
                return Err(LogStorageError::Io);
            }
            let (idx, pos) = self.open.ok_or(LogStorageError::Unavailable)?;
            let bytes = self.files[idx].as_ref().unwrap();
            // Short on purpose: the seam promises `Ok(0)` only at end of file, and a full-read assumption misframes.
            let n = buf.len().min(bytes.len() - pos).min(100);
            buf[..n].copy_from_slice(&bytes[pos..pos + n]);
            self.open = Some((idx, pos + n));
            Ok(n)
        }

        fn close(&mut self) {
            self.open = None;
        }
    }

    fn boot(files: Vec<Option<Vec<u8>>>) -> BootLatch {
        replay_boot_latch(&mut Disk::of(files))
    }

    #[test]
    fn a_blank_medium_boots_released() {
        let b = boot(vec![]);
        assert_eq!(b, BootLatch::NoRecord);
        assert!(!b.latches());
    }

    #[test]
    fn a_session_that_ended_latched_boots_latched() {
        for source in [0u8, 1, 2, 4] {
            let b = boot(vec![Some(file(&[estop(source)]))]);
            assert_eq!(b, BootLatch::Armed(source), "source {}", source);
            assert!(b.latches());
        }
    }

    #[test]
    fn the_last_record_decides_not_the_first() {
        assert_eq!(boot(vec![Some(file(&[estop(2), estop(3)]))]), BootLatch::Released,
                   "stopped, then cleared by the operator");
        assert_eq!(boot(vec![Some(file(&[estop(3), estop(1)]))]), BootLatch::Armed(1),
                   "cleared, then stopped again");
    }

    /// Action 4 is a refused clear, and also an old ring-3 stop from before that stop had its own code.
    /// Both are written only while the latch holds, so both mean latched.
    #[test]
    fn a_refused_clear_leaves_the_latch_armed() {
        assert_eq!(boot(vec![Some(file(&[estop(0), estop(4)]))]), BootLatch::Armed(4));
    }

    /// The ring-3 stop's own code latches like every other stop, including one straight after an operator clear.
    #[test]
    fn a_ring3_stop_after_a_clear_restores_latched() {
        let ring3 = super::safety::ESTOP_ACTION_RING3;
        assert_eq!(estop_action_latches(ring3), Some(true));
        assert_eq!(boot(vec![Some(file(&[estop(3), estop(ring3)]))]), BootLatch::Armed(ring3));
    }

    /// A dead commander's safe stop is recorded and never latches, so the next boot still reads the record before it.
    #[test]
    fn a_commander_lost_record_neither_latches_nor_releases() {
        let lost = super::safety::ESTOP_ACTION_COMMANDER_LOST;
        assert_eq!(estop_action_latches(lost), None);
        assert_eq!(boot(vec![Some(file(&[estop(lost)]))]), BootLatch::Released);
        assert_eq!(boot(vec![Some(file(&[estop(0), estop(lost)]))]), BootLatch::Armed(0));
        assert_eq!(super::safety::commander_lost_detail(0x1234, 0b10), 0x0200_1234);
    }

    /// The self-check record is neither a stop nor a clear, so it leaves the record before it unchanged.
    #[test]
    fn the_self_check_record_is_neither_a_stop_nor_a_clear() {
        assert_eq!(boot(vec![Some(file(&[estop(0), estop(7)]))]), BootLatch::Armed(0));
        assert_eq!(boot(vec![Some(file(&[estop(3), estop(7)]))]), BootLatch::Released);
        assert_eq!(boot(vec![Some(file(&[estop(7)]))]), BootLatch::Released);
    }

    /// A restore writes action 5, and a second reset before a clear must still read latched.
    #[test]
    fn the_restore_record_survives_a_second_reset() {
        assert_eq!(estop_action_latches(ESTOP_ACTION_RESTORED), Some(true));
        assert_eq!(boot(vec![Some(file(&[estop(ESTOP_ACTION_RESTORED)]))]),
                   BootLatch::Armed(ESTOP_ACTION_RESTORED));
    }

    /// Only `SAFETY_ESTOP` records count. A degrade to level 3 and a mode change from 2 to 3 use those same bytes.
    #[test]
    fn only_estop_records_are_read() {
        let degrade_to_3 = record(LOG_EVT_SAFETY_VIOLATION, SAFETY_DEGRADE, 3);
        let mode_2_to_3 = record(LOG_EVT_MODE_CHANGE, SAFETY_ESTOP, 3);
        assert_eq!(boot(vec![Some(file(&[estop(0), degrade_to_3, mode_2_to_3]))]),
                   BootLatch::Armed(0));
    }

    #[test]
    fn a_recorder_that_cannot_be_read_boots_latched() {
        let mut bad_magic = file(&[estop(3)]);
        bad_magic[0] = b'X';
        assert_eq!(boot(vec![Some(bad_magic)]), BootLatch::Unreadable);

        let mut d = Disk::of(vec![Some(file(&[estop(3)]))]);
        d.read_fails = true;
        assert_eq!(replay_boot_latch(&mut d), BootLatch::Unreadable);

        let mut d = Disk::of(vec![Some(file(&[estop(3)]))]);
        d.list_fails = true;
        assert_eq!(replay_boot_latch(&mut d), BootLatch::Unreadable);

        assert!(BootLatch::Unreadable.latches());
    }

    /// An empty file at the tail serial is an aborted open, not a destroyed record, so the walk uses the file below it.
    #[test]
    fn a_crash_before_the_tail_files_header_falls_back_to_the_file_below_it() {
        assert_eq!(boot(vec![Some(file(&[estop(2)])), Some(Vec::new())]),
                   BootLatch::Armed(2));
    }

    /// The scan pulls sixteen records at a time and the seam may return short.
    /// A stop deep in the file is still seen, and a clear after it still wins.
    #[test]
    fn a_stop_deep_in_a_long_file_is_found() {
        let filler = record(LOG_EVT_ACTUATOR_CMD, 0, 0);
        let mut recs = vec![filler; 300];
        recs.push(estop(1));
        assert_eq!(boot(vec![Some(file(&recs))]), BootLatch::Armed(1));
        recs.extend(std::iter::repeat(filler).take(37));
        recs.push(estop(3));
        assert_eq!(boot(vec![Some(file(&recs))]), BootLatch::Released);
    }

    #[test]
    fn a_torn_last_record_does_not_hide_the_one_before_it() {
        let mut f = file(&[estop(2)]);
        f.extend_from_slice(&estop(3)[..10]);
        assert_eq!(boot(vec![Some(f)]), BootLatch::Armed(2));
    }

    /// After rotation the newest file holds no e-stop, and the stop in the file before it still counts.
    #[test]
    fn a_stop_in_an_older_file_of_the_same_session_still_counts() {
        assert_eq!(boot(vec![Some(rotated(&[estop(2)])), Some(file(&[]))]),
                   BootLatch::Armed(2));
    }

    /// Serials stay contiguous across reboots, so every file up to the tail is this lineage,
    /// and the newest decision wins.
    #[test]
    fn boot_numbering_is_contiguous_across_reboots_not_reset_to_zero() {
        let mut d = Disk::of(vec![
            Some(file(&[estop(0), estop(3)])),
            Some(file(&[estop(2)])),
        ]);
        assert_eq!(replay_boot_latch(&mut d), BootLatch::Armed(2));
        // The newest file decides the latch. The walk continues because neither file has a release-nonce floor.
        assert_eq!(d.opened, vec![0, 1, 0]);
    }

    /// The newest stop or clear decides the latch, but the walk continues to serial 0 when no file has a nonce floor.
    #[test]
    fn the_scan_stops_at_the_newest_file_that_decides() {
        let mut d = Disk::of(vec![
            Some(rotated(&[estop(3)])),
            Some(rotated(&[estop(0)])),
            Some(file(&[])),
        ]);
        assert_eq!(replay_boot_latch(&mut d), BootLatch::Armed(0));
        assert_eq!(d.opened, vec![0, 2, 1, 0]);
    }

    /// `n` files. File 10's stop is carried forward, a clear at `clear_at` ends it, and nonce 41 starts at file 20.
    fn lineage(n: u32, clear_at: Option<u32>) -> Vec<Option<Vec<u8>>> {
        (0..n)
            .map(|i| {
                let mut carried = Vec::new();
                let latched = i > 10 && clear_at.map_or(true, |c| i <= c);
                if latched {
                    carried.push(estop(2));
                }
                if i >= 20 {
                    carried.push(nonce(41));
                }
                let mut own = Vec::new();
                if i == 10 {
                    own.push(estop(2));
                }
                if Some(i) == clear_at {
                    own.push(estop(3));
                }
                Some(state_file(i, &carried, &own))
            })
            .collect()
    }

    /// Latch and nonce floor come from the newest of 300 files,
    /// and the directory is listed once, not once per file.
    /// **Canary.** Ignore `FileScan::snapshot` in `replay_boot`: the walk reads 64 files, red.
    #[test]
    fn a_long_history_costs_one_file_and_a_few_lookups() {
        let mut d = Disk::of(lineage(300, None));
        let r = replay_boot(&mut d);
        assert_eq!((r.latch, r.release_nonce_floor, r.next_serial), (BootLatch::Armed(2), 41, 300));
        assert_eq!(d.opened, vec![0, 299], "lowest header then newest snapshot");
        assert_eq!(d.lists, 1, "one listing");
    }

    /// The clear is the newest decision, so the walk does not go back to the older stop.
    /// The writer side is exercised by `a_rotation_after_a_clear_carries_no_latch`.
    #[test]
    fn a_clear_is_not_undone_by_an_older_stop() {
        let mut d = Disk::of(lineage(300, Some(12)));
        let r = replay_boot(&mut d);
        assert_eq!(r.latch, BootLatch::Released);
        assert_eq!(d.opened, vec![0, 299]);
    }

    /// Files without a snapshot cannot rule a stop out, so the latch is held rather than guessed released.
    /// **Canary.** Drop the `REPLAY_MAX_FILES` arm of `replay_boot`: the walk reaches file 0,
    /// `Armed(2)` at a cost of 100 files, so the `opened` bound is red.
    #[test]
    fn a_run_of_files_without_a_snapshot_is_bounded_and_fails_safe() {
        let mut files: Vec<Option<Vec<u8>>> = (0..100).map(|_| Some(file(&[]))).collect();
        files[0] = Some(file(&[estop(2)]));
        let mut d = Disk::of(files);
        let r = replay_boot(&mut d);
        assert!(r.latch.latches(), "{:?}", r.latch);
        assert_eq!(d.opened[0], 0, "lowest header");
        assert_eq!(d.opened[1..], (100 - REPLAY_MAX_FILES..100).rev().collect::<Vec<_>>());
    }

    /// Past the wrap the newest file is the one its header serial names, and an older lap's stop is not the latest.
    /// **Canary.** Take the last name as the newest: the replay reads file 99 999,
    /// `Armed(2)` and `next_serial` 100 000, red on both.
    #[test]
    fn after_the_wrap_the_newest_file_is_found_by_its_serial() {
        let w = LOG_SERIAL_WRAP;
        let files: Vec<Option<Vec<u8>>> = (0..w)
            .map(|name| {
                let serial = if name < 5_000 { w + name } else { name };
                let stale_stop = if name == w - 1 { vec![estop(2)] } else { vec![] };
                Some(state_file(serial, &[], &stale_stop))
            })
            .collect();
        let mut d = Disk::of(files);
        let r = replay_boot(&mut d);
        assert_eq!(r.next_serial, w + 5_000);
        assert_eq!(r.latch, BootLatch::Released, "the older lap's stop");
        assert!(d.opened.len() <= 17 + 4, "a bisection over the names, then the newest file: {}", d.opened.len());
        assert_eq!(d.lists, 1, "one listing");
    }

    mod boot_listing;
    mod boot_state;
}

#[cfg(test)]
mod logger_serial_survives_a_reboot {
    //! Boot 2 must not truncate boot 1's file. `begin` resets the serial, so this drives two inits itself.
    use super::logger::*;
    use super::log_storage_mock as fsmock;

    /// Reads `fsmock` files by open-call index, which these two inits make identical to the serial.
    struct MockReplay;
    impl LogReplaySource for MockReplay {
        fn list(&mut self, f: &mut dyn FnMut(u32)) -> Result<(), LogStorageError> {
            (0..fsmock::file_count() as u32).for_each(f);
            Ok(())
        }
        fn open(&mut self, _serial: u32) -> Result<(), LogStorageError> { Ok(()) }
        fn read(&mut self, _buf: &mut [u8]) -> Result<usize, LogStorageError> {
            // Unused: this test only needs `next_serial`, which comes from `size`.
            Ok(0)
        }
        fn close(&mut self) {}
    }

    #[test]
    fn boot_2_does_not_erase_boot_1s_actuator_record() {
        let _g = super::flight_recorder::begin(0);
        logger_seed_next_serial(0);
        logger_init().expect("boot 1 logger_init");
        log_actuator_cmd(0, 1 /* Backward */, 50, 0, 0);
        logger_flush().expect("boot 1 flush");
        logger_shutdown();
        let boot1_bytes = fsmock::file_bytes(0);
        assert!(
            boot1_bytes.len() >= LOG_FILE_HEADER_BYTES + LOG_RECORD_SIZE,
            "boot 1 must have written its record before boot 2 starts",
        );

        // Boot 2 seeds from a real scan, the way the kernel does.
        let next_serial = replay_boot(&mut MockReplay).next_serial;
        assert_eq!(next_serial, 1, "boot 2 must resume ONE PAST boot 1's serial, not reuse it");
        logger_seed_next_serial(next_serial);
        logger_init().expect("boot 2 logger_init");
        log_actuator_cmd(0, 0 /* Forward */, 0, 0, 0);
        logger_flush().expect("boot 2 flush");

        // Boot 1's file is a different file, and nothing opened it again.
        assert_eq!(fsmock::file_count(), 2, "boot 2 must open a NEW file, not reopen serial 0");
        assert_eq!(
            fsmock::file_bytes(0), boot1_bytes,
            "boot 1's file must be byte-for-byte unchanged by boot 2 — \
             under the old scheme this would be empty (TRUNCATEd) or hold boot 2's record instead",
        );
        assert_eq!(fsmock::opened_serials(), vec![0, 1], "boot 2 opened serial 1, never reusing 0");

        logger_shutdown();
    }

    // `log_storage_mock` indexes files by call order, so it cannot show a re-open truncating the same serial.
    // This disk is keyed by serial: `open` starts that serial's bytes over.
    struct SerialDisk { files: std::collections::HashMap<u32, Vec<u8>> }
    static SDISK: std::sync::Mutex<Option<SerialDisk>> = std::sync::Mutex::new(None);
    struct SerialStorage;
    static SSTORAGE: SerialStorage = SerialStorage;
    impl LogStorage for SerialStorage {
        fn open(&self, serial: u32) -> Result<LogHandle, LogStorageError> {
            let mut g = SDISK.lock().unwrap();
            let d = g.as_mut().expect("call reset_sdisk() first");
            d.files.insert(serial, Vec::new()); // CREATE | TRUNCATE.
            Ok(LogHandle(serial))
        }
        fn write(&self, h: LogHandle, buf: &[u8]) -> Result<usize, LogStorageError> {
            let mut g = SDISK.lock().unwrap();
            g.as_mut().unwrap().files.get_mut(&h.0)
                .ok_or(LogStorageError::Unavailable)?.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn fsync(&self, _h: LogHandle) -> Result<(), LogStorageError> { Ok(()) }
        fn close(&self, _h: LogHandle) -> Result<(), LogStorageError> { Ok(()) }
    }
    fn reset_sdisk() { *SDISK.lock().unwrap() = Some(SerialDisk { files: std::collections::HashMap::new() }); }
    fn sdisk_bytes(serial: u32) -> Vec<u8> {
        SDISK.lock().unwrap().as_ref().unwrap().files.get(&serial).cloned().unwrap_or_default()
    }

    /// Without the seed, boot 2 opens serial 0 again and `CREATE | TRUNCATE` erases boot 1's record.
    #[test]
    fn without_the_seed_boot_2_would_truncate_boot_1_serial_0_again() {
        let _g = super::flight_recorder::begin(0);
        reset_sdisk();
        logger_set_storage(&SSTORAGE);

        logger_seed_next_serial(0);
        logger_init().expect("boot 1 logger_init");
        log_actuator_cmd(0, 1, 50, 0, 0);
        logger_flush().expect("boot 1 flush");
        logger_shutdown();
        assert!(sdisk_bytes(0).len() > LOG_FILE_HEADER_BYTES,
            "boot 1 must have written its record before boot 2 starts");

        // A fresh process's serial is 0, and nothing seeds it from a scan.
        set_serial_for_test(0);
        logger_init().expect("boot 2 logger_init");
        assert!(
            sdisk_bytes(0).len() <= LOG_FILE_HEADER_BYTES,
            "boot 1's record is gone: boot 2's open() truncated the same file — \
             this IS the U08-3 defect, reproduced without the fix",
        );

        logger_shutdown();
        // Later tests go through `begin`, which registers `fsmock::STORAGE` itself.
    }
}


// `motor.rs` cannot be pulled in here: it needs a `SpinLock` this crate's `azos_sync` deliberately omits.

#[cfg(test)]
mod motor_gate_and_record {
    use azos_robot::motor_real as motor;
    use azos_robot::MotorDir;
    use std::sync::Mutex;

    const WHEEL:   u32 = 0;
    const WHEEL_CH: u32 = 0;
    const PIN_A:   u32 = 10;
    const PIN_B:   u32 = 11;

    /// A fresh motor, with no gate, halt or recorder: the state before install runs.
    fn begin() -> std::sync::MutexGuard<'static, ()> {
        let g = super::envelope::serial();
        motor::clear_motor_gate_for_test();
        motor::clear_motor_recorder_for_test();
        motor::set_motor_cap(|| 100);
        motor::set_motor_halt(|| false);
        assert_eq!(motor::motor_init(WHEEL, WHEEL_CH, PIN_A, PIN_B), 0);
        g
    }

    fn passthrough_gate(_id: u32, pct: u32) -> u32 { pct }

    /// An unset cap fails closed, so a write before install drives nothing.
    /// **Canary.** Make an unset cap pass the gated speed: the 60 % lands.
    #[test]
    fn no_cap_installed_clamps_every_speed_to_zero() {
        let _g = begin();
        motor::set_motor_gate(passthrough_gate);
        motor::clear_motor_cap_for_test();
        let (_, applied) = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60);
        motor::set_motor_cap(|| 100);
        assert_eq!(applied, Some(0), "an unset cap let a write drive");
    }

    /// With no gate installed, speed is clamped to zero. `None => speed_pct` would pass 77 through.
    #[test]
    fn no_gate_installed_clamps_every_speed_to_zero_not_passthrough() {
        let _g = begin();
        assert!(!motor::motor_gate_installed());
        let (rc, applied) = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 77);
        assert_eq!(rc, 0, "not refused — clamped");
        assert_eq!(applied, Some(0), "gate absent must clamp to 0, not pass 77 through");
        assert_eq!(motor::motor_state(WHEEL), Some((MotorDir::Forward, 0)));
    }

    /// An installed gate still decides the duty. Fail-closed is the default, not the mechanism.
    #[test]
    fn an_installed_gate_still_decides_the_duty() {
        let _g = begin();
        motor::set_motor_gate(passthrough_gate);
        assert!(motor::motor_gate_installed());
        let (rc, applied) = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 77);
        assert_eq!(rc, 0);
        assert_eq!(applied, Some(77));
    }

    static SEEN: Mutex<Vec<(u32, MotorDir, u32)>> = Mutex::new(Vec::new());

    fn test_recorder(id: u32, dir: MotorDir, speed_pct: u32) {
        SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((id, dir, speed_pct));
    }

    fn seen() -> Vec<(u32, MotorDir, u32)> {
        SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// A change is recorded and a repeat is not.
    /// **Canary.** Call `record_motor_change` on every write: the repeat is recorded too (`seen().len() == 2`).
    #[test]
    fn a_change_is_recorded_but_a_repeat_is_not() {
        let _g = begin();
        motor::set_motor_gate(passthrough_gate);
        motor::set_motor_recorder(test_recorder);
        SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();

        motor::motor_set_reporting(WHEEL, MotorDir::Forward, 40);
        assert_eq!(seen(), vec![(WHEEL, MotorDir::Forward, 40)], "a change must be recorded");

        motor::motor_set_reporting(WHEEL, MotorDir::Forward, 40);
        assert_eq!(seen().len(), 1, "a repeat of the same command must not add a second record");

        motor::motor_set_reporting(WHEEL, MotorDir::Forward, 41);
        assert_eq!(seen().len(), 2, "a real change after a repeat must still be recorded");
    }

    /// A halt that drops the duty to zero is a change, and that change is recorded once.
    #[test]
    fn a_halt_induced_drop_to_zero_is_recorded_once_not_on_repeat() {
        let _g = begin();
        motor::set_motor_gate(passthrough_gate);
        motor::set_motor_recorder(test_recorder);

        // Drive to 40% with the halt off, then arm it and watch the drop to 0.
        motor::motor_set_reporting(WHEEL, MotorDir::Forward, 40);
        SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
        motor::set_motor_halt(|| true);

        let (rc, applied) = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60);
        assert_eq!(rc, motor::MOTOR_REFUSED_HALTED);
        assert_eq!(applied, Some(0));
        assert_eq!(seen(), vec![(WHEEL, MotorDir::Forward, 0)], "the 40->0 drop must be recorded once");

        SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
        motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60);
        assert!(seen().is_empty(), "already at 0 — a repeated refusal must not record again");

        motor::set_motor_halt(|| false);
    }

    /// A wheel whose channel refuses its setup is not wired: no channel of it is a wheel's.
    /// **Canary** `motor-init-ignores-setup-canary`: the wheel is wired on a channel that does not exist.
    #[test]
    fn refused_channel_leaves_wheel_unwired() {
        let _g = begin();
        const MISSING_CH: u32 = 9;
        assert_eq!(motor::motor_init(3, MISSING_CH, 40, 41), -1, "a wheel was wired on a channel that refused its duty");
        assert!(!motor::pwm_channel_is_wheel(MISSING_CH));
        assert_eq!(motor::gpio_pin_motor_id(40), None);
    }

    /// A direction pin that refuses its level: the command is an error, the duty falls to 0, and the table holds what the pins hold.
    /// **Canary** `motor-write-failure-ignored-canary`: the command answers 0 and the table says backward at 50.
    #[test]
    fn refused_direction_preserves_pins() {
        let _g = begin();
        motor::set_motor_gate(passthrough_gate);
        assert_eq!(motor::motor_set_reporting(WHEEL, MotorDir::Forward, 30), (0, Some(30)));
        let lock = azos_drv_gpio::gpio::lock_pin_for_test(PIN_A);
        let (rc, applied) = motor::motor_set_reporting(WHEEL, MotorDir::Backward, 50);
        drop(lock);
        assert_eq!((rc, applied), (-1, Some(0)), "a refused pin was reported driven");
        assert_eq!(azos_drv_actuator::pwm::pwm_duty_pct(WHEEL_CH), Some(0), "the wheel kept a duty on a half-written bridge");
        // Pin A kept its forward level and pin B took the backward one: both high, a brake.
        assert_eq!(motor::motor_state(WHEEL), Some((MotorDir::Brake, 0)));
        assert_eq!(motor::motor_set_reporting(WHEEL, MotorDir::Coast, 0), (0, Some(0)));
    }
}

#[cfg(test)]
mod motor_actuation_reaches_the_flight_recorder {
    //! `begin` redirects actuator telemetry into the flight recorder to exercise queue and file behavior.
    //! The production destination is covered by `telemetry_ring`.
    use super::logger::*;
    use super::log_storage_mock as fsmock;
    use super::flight_recorder::begin;

    /// The recorder counts redirected actuator records that exceed its queue limit.
    #[test]
    fn a_motor_command_reaches_the_bounded_queue_and_is_refused_counted_past_its_limit() {
        let _g = begin(0x1000);
        let _ = logger_init();

        for i in 0..(ORDINARY_QUEUE_LIMIT + 5) {
            log_actuator_cmd(0, (i % 4) as i16, (i % 101) as i16, 0, 0);
        }
        assert_eq!(logger_ring_len(), ORDINARY_QUEUE_LIMIT, "the queue is bounded for actuator records too");
        assert_eq!(logger_analytics().events_dropped, 5, "5 pushed past capacity must be counted dropped");

        logger_shutdown();
    }

    /// The payload carries the motor id and the effective speed back out, not only the event kind.
    #[test]
    fn a_motor_record_carries_its_id_and_effective_speed_back_out() {
        let _g = begin(0x2000);
        let _ = logger_init();

        log_actuator_cmd(1, 0 /* Forward */, 73, 0, 0);
        let _ = logger_flush();

        assert_eq!(fsmock::file_count(), 1);
        let bytes = fsmock::file_bytes(0);
        assert!(bytes.len() >= LOG_FILE_HEADER_BYTES + LOG_RECORD_SIZE);
        let mut raw = [0u8; LOG_RECORD_SIZE];
        raw.copy_from_slice(&bytes[LOG_FILE_HEADER_BYTES .. LOG_FILE_HEADER_BYTES + LOG_RECORD_SIZE]);
        let rec = LogRecord::decode(&raw);
        assert_eq!(rec.kind, LOG_EVT_ACTUATOR_CMD);
        assert_eq!(rec.payload[0], 1, "actuator_type carries the motor id");
        let ch1 = i16::from_le_bytes([rec.payload[4], rec.payload[5]]);
        assert_eq!(ch1, 73, "ch1 carries the effective speed");

        logger_shutdown();
    }
}

#[cfg(test)]
mod geofence_home_arm {
    use super::safety::*;
    use super::types::*;

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        super::envelope::serial()
    }

    fn fix(q: u8, sats: u8, lat: i32, lon: i32) -> SensorState {
        let mut s = SensorState::new();
        s.gps_fix = q;
        s.gps_satellites = sats;
        s.gps_lat_udeg = lat;
        s.gps_lon_udeg = lon;
        s
    }

    fn reset() {
        estop_release(ReleaseAuthority::for_test());
        safety_set_robot_type(ROBOT_TYPE_WHEELED);
        test_reset_imu_incoherence();
        geofence_test_reset();
    }

    /// The first trusted fix arms a fence of `GEOFENCE_RADIUS_M` around it.
    #[test]
    fn the_first_trusted_fix_arms_the_fence_around_it() {
        let _g = serial();
        reset();
        let home = fix(1, GEOFENCE_MIN_SATELLITES, 48_135_100, 11_582_000);
        assert_eq!(geofence_arm_home(&home), Some((48_135_100, 11_582_000, 100)));
        assert!(geofence_armed());
        assert_eq!(geofence_status(&home), GeofenceStatus::Inside);
        // 0.009 degrees north is about 1 km, outside a 100 m fence.
        let away = fix(1, GEOFENCE_MIN_SATELLITES, 48_144_100, 11_582_000);
        assert_eq!(geofence_status(&away), GeofenceStatus::Outside);
        reset();
    }

    /// Quality 8 or too few satellites does not arm, and does not spend the one arm.
    #[test]
    fn an_untrusted_fix_does_not_arm() {
        let _g = serial();
        reset();
        assert_eq!(geofence_arm_home(&fix(8, 9, 1, 1)), None);
        assert_eq!(geofence_arm_home(&fix(1, GEOFENCE_MIN_SATELLITES - 1, 1, 1)), None);
        assert!(!geofence_armed());
        assert!(geofence_arm_home(&fix(1, GEOFENCE_MIN_SATELLITES, 1, 1)).is_some());
        reset();
    }

    /// Once per boot: a later fix does not move the centre, and a disable after the arm stays disabled.
    #[test]
    fn the_home_arm_happens_once() {
        let _g = serial();
        reset();
        assert!(geofence_arm_home(&fix(1, 8, 0, 0)).is_some());
        assert_eq!(geofence_arm_home(&fix(1, 8, 5_000_000, 0)), None);
        geofence_disable();
        assert_eq!(geofence_arm_home(&fix(1, 8, 0, 0)), None);
        assert!(!geofence_armed());
        reset();
    }

    /// A fence set before the first fix stands: the home arm is spent without moving it.
    #[test]
    fn an_explicit_fence_is_not_overwritten() {
        let _g = serial();
        reset();
        geofence_set(0, 0, 10);
        assert_eq!(geofence_arm_home(&fix(1, 8, 48_000_000, 11_000_000)), None);
        assert_eq!(geofence_status(&fix(1, 8, 0, 0)), GeofenceStatus::Inside);
        reset();
    }

    /// A breach of the home fence latches once, and the record's distance is the overshoot.
    #[test]
    fn a_breach_of_the_home_fence_latches_once() {
        let _g = serial();
        reset();
        assert!(geofence_arm_home(&fix(1, 8, 48_135_100, 11_582_000)).is_some());
        let away = fix(1, 8, 48_144_100, 11_582_000);
        let first = geofence_breach_latch(&away);
        assert!(matches!(first, Some(m) if m > 800 && m < 1000), "{:?}", first);
        assert!(estop_is_active());
        assert_eq!(geofence_breach_latch(&away), None, "one record per breach");
        reset();
    }
}



#[allow(dead_code, reason = "The host harness exercises a subset of the imported module")]
#[path = "../../../../crates/domains/robot/behavior/src/rc_link.rs"]
mod rc_link;

#[cfg(test)]
mod rc_link_policy {
    use super::rc_link::*;

    /// A 1 MHz timer: one tick per microsecond, 1000 per millisecond.
    const POLICY: RcPolicy = RcPolicy::from_limits(1_000_000);

    fn sticks(set: &[(usize, u16)]) -> [u16; 16] {
        let mut c = [1500u16; 16];
        c[4] = 1000; // mode switch off
        c[5] = 1000; // kill switch off
        for &(ch, us) in set { c[ch - 1] = us; }
        c
    }

    #[test]
    fn the_policy_comes_from_kconfig() {
        assert_eq!(POLICY.link_timeout_ticks, 500_000);
        assert_eq!((POLICY.mode_channel, POLICY.kill_channel), (5, 6));
        assert_eq!((POLICY.drive_channel, POLICY.steer_channel), (2, 1));
    }

    /// With no frame ever, the receiver has no say, whatever else is reported.
    #[test]
    fn no_link_before_the_first_frame() {
        assert_eq!(rc_evaluate(&POLICY, false, None, 0, 10_000_000), RcVerdict::NoLink);
        assert_eq!(rc_evaluate(&POLICY, false, Some((sticks(&[]), true)), 0, 10_000_000),
                   RcVerdict::NoLink);
    }

    /// The receiver's failsafe bit is link loss at once, with detail 0.
    #[test]
    fn the_receiver_failsafe_bit_is_link_loss() {
        let v = rc_evaluate(&POLICY, true, Some((sticks(&[]), true)), 1000, 1000);
        assert_eq!(v, RcVerdict::LinkLoss { age_ms: None });
        assert_eq!(link_loss_detail(None), 0);
    }

    /// A frame older than the timeout is link loss with its age; one at the timeout is not.
    #[test]
    fn a_silent_link_times_out() {
        let at = rc_evaluate(&POLICY, true, Some((sticks(&[]), false)), 0, 500_000);
        assert_eq!(at, RcVerdict::Passive);
        let past = rc_evaluate(&POLICY, true, Some((sticks(&[]), false)), 0, 700_000);
        assert_eq!(past, RcVerdict::LinkLoss { age_ms: Some(700) });
        assert_eq!(link_loss_detail(Some(700)), 700);
    }

    /// A driver that stopped handing out data after a link existed is link loss.
    #[test]
    fn a_driver_gone_quiet_after_a_link_is_loss() {
        assert_eq!(rc_evaluate(&POLICY, true, None, 0, 0), RcVerdict::LinkLoss { age_ms: None });
    }

    /// The kill switch outranks the mode switch, and the threshold itself is not above it.
    #[test]
    fn the_kill_switch_latches_over_manual() {
        let c = sticks(&[(6, 1900), (5, 2000), (2, 2000)]);
        assert_eq!(rc_evaluate(&POLICY, true, Some((c, false)), 0, 0),
                   RcVerdict::Kill { pulse_us: 1900 });
        let at = sticks(&[(6, 1700)]);
        assert_eq!(rc_evaluate(&POLICY, true, Some((at, false)), 0, 0), RcVerdict::Passive,
                   "at the threshold is not above it");
    }

    /// Full forward is full scale on both sides, full right spins in place, and the deadband asks 0.
    #[test]
    fn manual_mode_mixes_the_sticks() {
        let fwd = sticks(&[(5, 2000), (2, 2000)]);
        assert_eq!(rc_evaluate(&POLICY, true, Some((fwd, false)), 0, 0),
                   RcVerdict::Manual { left: 100, right: 100 });
        let spin = sticks(&[(5, 2000), (1, 2000)]);
        assert_eq!(rc_evaluate(&POLICY, true, Some((spin, false)), 0, 0),
                   RcVerdict::Manual { left: 100, right: -100 });
        let near = sticks(&[(5, 2000), (2, 1515), (1, 1485)]);
        assert_eq!(rc_evaluate(&POLICY, true, Some((near, false)), 0, 0),
                   RcVerdict::Manual { left: 0, right: 0 });
        let mode_off = sticks(&[(2, 2000)]);
        assert_eq!(rc_evaluate(&POLICY, true, Some((mode_off, false)), 0, 0), RcVerdict::Passive);
    }

    #[test]
    fn stick_scaling_and_mixing_are_bounded() {
        assert_eq!(stick_pct(1000, 20, 100), -100);
        assert_eq!(stick_pct(1750, 20, 100), 50);
        assert_eq!(stick_pct(2000, 0, 60), 60);
        assert_eq!(mix(100, 100, 100), (100, 0));
        assert_eq!(mix(-80, 50, 100), (-30, -100));
    }

    /// Channel 0 means none: no kill switch and no manual mode.
    #[test]
    fn channel_zero_disables_a_switch() {
        let p = RcPolicy { kill_channel: 0, mode_channel: 0, ..POLICY };
        let c = sticks(&[(6, 2000), (5, 2000)]);
        assert_eq!(rc_evaluate(&p, true, Some((c, false)), 0, 0), RcVerdict::Passive);
    }
}
