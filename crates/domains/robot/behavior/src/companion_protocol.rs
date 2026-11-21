// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Binary frames between the robot and the companion server.
//!
//! Frame: `MAGIC[2] | TYPE[1] | LEN[2 LE] | PAYLOAD | CRC8[1]`.
//! `LEN` is a full `u16`. A camera JPEG is larger than a typical MTU.
//! `parse_packet` only refuses a frame `buf` does not hold
//! (`buf.len() < total`). The caller's receive buffer is the cap.
//!
//! Robot → Server (0x01-0x7F):
//!   0x01  SENSOR_PACKET   64 bytes (wheeled: 34B header + 28B payload + 2B flags)
//!   0x02  CAMERA_FRAME    5B header + JPEG
//!   0x03  STATUS          8 bytes
//!
//! Server → Robot (0x80-0xFF):
//!   0x80  ACTUATOR_CMD    3 + 2*N bytes
//!   0x81  MODE_CMD        1 byte
//!   0x82  WAYPOINT_CMD    14 bytes
//!   0x83  CONFIG_CMD      4 bytes (key + value + reserved)
//!
//! SensorPacket common header (34 bytes, little-endian):
//!   timestamp_ms: u64   (8B)
//!   accel_mg[3]:  i32×3 (12B)
//!   gyro_mdps[3]: i32×3 (12B)
//!   battery_mv:   u16   (2B)
//!
//! SensorPacket wheeled extra (30 bytes):
//!   odom_dist_mm:  i32  (4B)
//!   odom_hdg_cdeg: i32  (4B)
//!   encoder_l:     i64  (8B)
//!   encoder_r:     i64  (8B)
//!   range_front:   u16  (2B)
//!   range_right:   u16  (2B)
//!   sensor_flags:  u16  (2B)  PIR, sound and IR trigger bits
//!
//! StatusPacket (8 bytes):
//!   mode:       u8
//!   tasks_ok:   u8
//!   canary_ok:  u8
//!   uptime_s:   u32 LE
//!   robot_type: u8
//!
//! ActuatorCmd payload (3 + 2*N bytes):
//!   actuator_type: u8  (0=diff_drive, 1=quad_rotor, 2=humanoid)
//!   n_channels:    u8
//!   flags:         u8  (bit0=emergency, bit1=alert)
//!   channels:      [i16; N] LE
//!
//! ConfigCmd payload (4 bytes):
//!   config_key: u8   subsystem (LED, buzzer, power, ...)
//!   value:      u8   command
//!   reserved:   u16  unused

// `#[wcet]` expands to calls under `cfg(target_os = "none")` only. Host
// tests pull this file in with `#[path]`, and those calls are gone there.
use wcet_macro::wcet;


pub const MAGIC: [u8; 2]       = *b"CL";

// Robot to server.
pub const PKT_SENSOR:  u8 = 0x01;
pub const PKT_CAMERA:  u8 = 0x02;
pub const PKT_STATUS:  u8 = 0x03;

pub const PKT_OTA_ACK:  u8 = 0x04;

/// Compact 20-byte sensor frame for a LoRa or other low-bandwidth link.
/// Keep it in lockstep with `protocol.SensorCompact` in AzOSRobotBrain.
///
/// Little-endian, struct format `<iiHHBBHH>`: `lat_deg7` i32 (degrees × 1e7),
/// `lon_deg7` i32, `alt_cm` u16, `battery_mv` u16, `mode` u8, `gps_fix` u8,
/// `speed_cms` u16, `heading_cdeg` u16.
pub const PKT_SENSOR_COMPACT: u8 = 0x05;

/// Capability declaration, both directions. The number is reserved so a
/// later implementation and a current build agree on what 0x06 means.
/// Nothing sends or handles it yet.
///
/// The payload will be `epoch u8 | n u8 | types [u8; n]`: the types this
/// side both parses and acts on. This tree decodes `PKT_WAYPOINT` and the
/// three OTA types and dispatches none of them, so a sender should treat
/// them as absent and must not declare them.
///
/// An arriving 0x06 is recorded on the same
/// `SAFETY_UNKNOWN_PKT` path as any other type this build does not act on.
/// That record is how an unknown type stays visible.
pub const PKT_CAPS: u8 = 0x06;

// Server to robot.
pub const PKT_ACTUATOR:  u8 = 0x80;
pub const PKT_MODE:      u8 = 0x81;
pub const PKT_WAYPOINT:  u8 = 0x82;
pub const PKT_CONFIG:    u8 = 0x83;
pub const PKT_OTA_BEGIN: u8 = 0x84;
pub const PKT_OTA_CHUNK: u8 = 0x85;
pub const PKT_OTA_END:   u8 = 0x86;
/// Companion to robot: drive an attached payload (spray, gripper, shutter).
pub const PKT_PAYLOAD:   u8 = 0x87;
pub const PKT_ESTOP:     u8 = 0x88;
/// Companion to robot: a predicted next actuator command plus a confidence
/// byte, so the kernel can move before the confirmed command arrives.
/// Gated by the safety envelope and `SPECULATIVE_ACTUATION`, default off.
/// Payload is `ActuatorCmd` bytes followed by one confidence byte, 0 to 255,
/// 255 meaning certain.
pub const PKT_PREDICT:   u8 = 0x89;
/// Companion to robot: arm degraded mode for a hazard only the companion
/// can see. Perception failing for several cycles is the usual one. In
/// degraded mode `CapTable::get` denies every user-task write and actuation.
/// The in-kernel loop keeps running and safe-stops as usual. Payload is one
/// `DEGRADE_*` reason byte. Reason 0 clears.
pub const PKT_DEGRADE:         u8 = 0x8A;
/// Companion to robot: pick a restriction level, 0 full through 3 contained
/// (stop, and deny caps). Payload is one level byte. An out-of-range index
/// clamps to contained. The level sticks until a later command. Comms loss
/// is the motor watchdog's 500 ms safe-stop, not this packet's.
pub const PKT_SEMANTIC_LEVEL: u8 = 0x8B;
/// The ring-3 behaviour engine's report of the companion link to the kernel
/// (engine to kernel only, never on the wire). Payload = 1 byte, one of
/// `containment::LINK_*`. A report of loss, or a session reported up that stops
/// being reported, arms the profile's containment (`containment.rs`).
pub const PKT_LINK_STATE: u8 = 0x8C;

pub const ROBOT_WHEELED:   u8 = 0;
pub const ROBOT_DRONE:     u8 = 1;
pub const ROBOT_HUMANOID:  u8 = 2;
pub const ROBOT_ACKERMANN: u8 = 3;

pub const FLAG_EMERGENCY: u8 = 0x01;
pub const FLAG_ALERT:     u8 = 0x02;
/// The companion marked this command low-confidence, a reactive step rather
/// than a scripted one. The kernel tightens the motor envelope.
pub const FLAG_LOW_CONFIDENCE: u8 = 0x04;

// `PKT_ESTOP` payload byte 0.
pub const ESTOP_REASON_OPERATOR:  u8 = 0;
pub const ESTOP_REASON_SAFETY:    u8 = 1;
pub const ESTOP_REASON_GEOFENCE:  u8 = 2;

// `PKT_DEGRADE` payload byte 0. Zero clears degraded mode. Any other value arms it.
pub const DEGRADE_CLEAR:                  u8 = 0;
pub const DEGRADE_REASON_PERCEPTION_BLIND: u8 = 1;
pub const DEGRADE_REASON_SENSOR_INCOHERENT: u8 = 2;
pub const DEGRADE_REASON_UNMODELLED_HAZARD: u8 = 3;
/// Recorded when the companion session or verdict was lost (`PKT_LINK_STATE`).
pub const DEGRADE_REASON_COMPANION_LOST: u8 = 4;
/// A `PKT_DEGRADE` arrived with no reason byte. Fail closed.
///
/// Reading the missing byte as [`DEGRADE_CLEAR`] would disarm containment.
/// `degraded_set` writes the same atomic as the graded level, so it would
/// also reset `CONTAINED` to `FULL`. `PKT_SEMANTIC_LEVEL` on that same
/// atomic, given the same short input, fails closed.
///
/// Its own value, not a reused reason, so the flight recorder can tell
/// "the companion said the sensors are incoherent" from "the reason byte
/// was not there".
pub const DEGRADE_REASON_MALFORMED: u8 = 0xFF;

// `PKT_OTA_ACK` payload byte 0.
pub const OTA_ACK_OK:    u8 = 0;
pub const OTA_ACK_ERROR: u8 = 1;

pub const ACT_DIFF_DRIVE: u8 = 0;

// Camera header: width(u16 LE) + height(u16 LE) + format(u8) = 5 bytes
pub const CAMERA_HDR_SIZE: usize = 5;
pub const CAMERA_FMT_GRAY8: u8 = 0;
pub const CAMERA_FMT_JPEG:  u8 = 1;

/// LED pattern.
pub const CFG_KEY_LED:       u8 = 0x10;
/// Power mode, ECO or ALERT.
pub const CFG_KEY_POWER:     u8 = 0x11;
/// Camera power GPIO.
pub const CFG_KEY_CAMERA:    u8 = 0x12;
/// ESP32 Wi-Fi sleep, batch or continuous.
pub const CFG_KEY_WIFI:      u8 = 0x13;
/// LiDAR scan rate in Hz.
pub const CFG_KEY_LIDAR_HZ:  u8 = 0x14;
/// Buzzer pattern id.
pub const CFG_KEY_BUZZER:    u8 = 0x15;
/// Siren module (12V MOSFET).
pub const CFG_KEY_SIREN:     u8 = 0x16;
/// LED 10W COB spotlight (MOSFET).
pub const CFG_KEY_SPOTLIGHT: u8 = 0x17;
/// Green laser 532nm (MOSFET).
pub const CFG_KEY_LASER:     u8 = 0x18;
/// Pan servo angle (0-180 degrees).
pub const CFG_KEY_SERVO_PAN: u8 = 0x19;
/// Tilt servo angle (0-180 degrees).
pub const CFG_KEY_SERVO_TILT: u8 = 0x1A;
/// Speaker clip id.
pub const CFG_KEY_SPEAKER:   u8 = 0x1B;

#[allow(dead_code)] pub const LED_OFF:          u8 = 0x00;
#[allow(dead_code)] pub const LED_GREEN:        u8 = 0x01;
#[allow(dead_code)] pub const LED_GREEN_BLINK:  u8 = 0x02;
#[allow(dead_code)] pub const LED_YELLOW:       u8 = 0x03;
#[allow(dead_code)] pub const LED_YELLOW_BLINK: u8 = 0x04;
#[allow(dead_code)] pub const LED_RED:          u8 = 0x05;
#[allow(dead_code)] pub const LED_RED_BLINK:    u8 = 0x06;
#[allow(dead_code)] pub const LED_RED_STROBE:   u8 = 0x07;
#[allow(dead_code)] pub const LED_BLUE:         u8 = 0x08;
#[allow(dead_code)] pub const LED_BLUE_BLINK:   u8 = 0x09;
#[allow(dead_code)] pub const LED_WHITE_FLASH:  u8 = 0x0A;

pub const BUZZER_OFF:   u8 = 0x00;
pub const BUZZER_BEEP:  u8 = 0x01;
pub const BUZZER_SIREN: u8 = 0x02;
#[allow(dead_code)] pub const BUZZER_CHIRP: u8 = 0x03;

#[allow(dead_code)] pub const POWER_ECO:   u8 = 0x00;
#[allow(dead_code)] pub const POWER_ALERT: u8 = 0x01;

pub const CAMERA_PWR_OFF: u8 = 0x00;
pub const CAMERA_PWR_ON:  u8 = 0x01;

#[allow(dead_code)] pub const WIFI_BATCH:      u8 = 0x00;
#[allow(dead_code)] pub const WIFI_CONTINUOUS: u8 = 0x01;

#[allow(dead_code)] pub const DEVICE_OFF:       u8 = 0x00;
#[allow(dead_code)] pub const DEVICE_ON:        u8 = 0x01;
#[allow(dead_code)] pub const SPOTLIGHT_STROBE: u8 = 0x02;

#[allow(dead_code)] pub const SPEAKER_STOP:     u8 = 0x00;
#[allow(dead_code)] pub const SPEAKER_WARNING:  u8 = 0x01;
#[allow(dead_code)] pub const SPEAKER_DOG_BARK: u8 = 0x02;
#[allow(dead_code)] pub const SPEAKER_SIREN_FX: u8 = 0x03;

#[allow(dead_code)] pub const SENSOR_FLAG_PIR:   u16 = 0x0001;
#[allow(dead_code)] pub const SENSOR_FLAG_SOUND: u16 = 0x0002;
#[allow(dead_code)] pub const SENSOR_FLAG_IR:    u16 = 0x0004;

pub const SENSOR_PAYLOAD_SIZE: usize = 64;   // 34 header + 28 wheeled + 2 flags
pub const STATUS_PAYLOAD_SIZE: usize = 8;
// Frame overhead: MAGIC(2) + TYPE(1) + LEN(2) + CRC(1) = 6
pub const FRAME_OVERHEAD: usize = 6;

pub const SENSOR_FRAME_SIZE: usize = SENSOR_PAYLOAD_SIZE + FRAME_OVERHEAD;  // 70
pub const STATUS_FRAME_SIZE: usize = STATUS_PAYLOAD_SIZE + FRAME_OVERHEAD;  // 14

/// Maximum channels in an ActuatorCmd.
pub const MAX_CHANNELS: usize = 8;

/// Actuator command from a `PKT_ACTUATOR` payload.
#[derive(Clone, Copy)]
pub struct ActuatorCmd {
    pub actuator_type: u8,
    pub n_channels:    u8,
    pub flags:         u8,
    pub channels:      [i16; MAX_CHANNELS],
}

impl ActuatorCmd {
    pub const fn zeroed() -> Self {
        ActuatorCmd {
            actuator_type: ACT_DIFF_DRIVE,
            n_channels:    0,
            flags:         0,
            channels:      [0i16; MAX_CHANNELS],
        }
    }

    pub fn is_emergency(&self) -> bool {
        self.flags & FLAG_EMERGENCY != 0
    }

    /// Companion marked this command low-confidence. The motor envelope
    /// tightens while this is set.
    pub fn is_low_confidence(&self) -> bool {
        self.flags & FLAG_LOW_CONFIDENCE != 0
    }

    /// For differential drive: (speed_l, speed_r) as i32, clamped -100..100.
    pub fn diff_drive(&self) -> (i32, i32) {
        if self.n_channels >= 2 {
            let l = (self.channels[0] as i32).clamp(-100, 100);
            let r = (self.channels[1] as i32).clamp(-100, 100);
            (l, r)
        } else {
            (0, 0)
        }
    }
}

/// CRC-8/MAXIM. Polynomial 0x31, init 0x00.
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = crc.wrapping_shl(1) ^ 0x31;
            } else {
                crc = crc.wrapping_shl(1);
            }
        }
    }
    crc
}

/// Write one framed packet into `out`.
///
/// `out` needs at least `payload.len() + 6` bytes. Returns the bytes written.
pub fn build_packet(pkt_type: u8, payload: &[u8], out: &mut [u8]) -> usize {
    let len = payload.len();
    out[0] = MAGIC[0];
    out[1] = MAGIC[1];
    out[2] = pkt_type;
    out[3] = (len & 0xFF) as u8;
    out[4] = (len >> 8) as u8;
    out[5..5 + len].copy_from_slice(payload);
    let crc = crc8(&out[..5 + len]);
    out[5 + len] = crc;
    6 + len
}

/// One frame from `buf`.
///
/// `Some((pkt_type, payload_start, payload_len, total_consumed))`, or `None`
/// when the buffer is short, the magic is wrong, or the CRC fails.
#[wcet(50_us)]
pub fn parse_packet(buf: &[u8]) -> Option<(u8, usize, usize, usize)> {
    if buf.len() < 6 { return None; }
    if buf[0] != MAGIC[0] || buf[1] != MAGIC[1] { return None; }
    let pkt_type = buf[2];
    let length   = (buf[3] as usize) | ((buf[4] as usize) << 8);
    let total    = 5 + length + 1;
    if buf.len() < total { return None; }
    let expected = crc8(&buf[..5 + length]);
    if buf[5 + length] != expected { return None; }
    Some((pkt_type, 5, length, total))
}

/// Wheeled sensor payload, 64 bytes, into `buf`.
#[allow(clippy::too_many_arguments)]
pub fn encode_sensor_packet(
    buf:            &mut [u8; SENSOR_PAYLOAD_SIZE],
    timestamp_ms:   u64,
    accel_mg:       [i32; 3],
    gyro_mdps:      [i32; 3],
    battery_mv:     u16,
    odom_dist_mm:   i32,
    odom_hdg_cdeg:  i32,
    encoder_l:      i64,
    encoder_r:      i64,
    range_front_mm: u16,
    range_right_mm: u16,
    sensor_flags:   u16,
) {
    // Common header, 34 bytes.
    put_u64(buf, 0,  timestamp_ms);
    put_i32(buf, 8,  accel_mg[0]);
    put_i32(buf, 12, accel_mg[1]);
    put_i32(buf, 16, accel_mg[2]);
    put_i32(buf, 20, gyro_mdps[0]);
    put_i32(buf, 24, gyro_mdps[1]);
    put_i32(buf, 28, gyro_mdps[2]);
    put_u16(buf, 32, battery_mv);
    // Wheeled fields, 28 bytes at offset 34.
    put_i32(buf, 34, odom_dist_mm);
    put_i32(buf, 38, odom_hdg_cdeg);
    put_i64(buf, 42, encoder_l);
    put_i64(buf, 50, encoder_r);
    put_u16(buf, 58, range_front_mm);
    put_u16(buf, 60, range_right_mm);
    // sensor_flags, 2 bytes at offset 62.
    put_u16(buf, 62, sensor_flags);
}

/// Status payload, 8 bytes, into `buf`. `canary_ok` is byte 2.
pub fn encode_status_packet(
    buf:        &mut [u8; STATUS_PAYLOAD_SIZE],
    mode:       u8,
    tasks_ok:   u8,
    canary_ok:  u8,
    uptime_s:   u32,
    robot_type: u8,
) {
    buf[0] = mode;
    buf[1] = tasks_ok;
    buf[2] = canary_ok;
    put_u32(buf, 3, uptime_s);
    buf[7] = robot_type;
}

/// `None` when `payload` is shorter than the 3-byte header plus `n` samples.
pub fn decode_actuator_cmd(payload: &[u8]) -> Option<ActuatorCmd> {
    if payload.len() < 3 { return None; }
    let actuator_type = payload[0];
    let n             = payload[1] as usize;
    let flags         = payload[2];
    if payload.len() < 3 + n * 2 { return None; }

    let mut channels = [0i16; MAX_CHANNELS];
    let n_clamped    = n.min(MAX_CHANNELS);
    for i in 0..n_clamped {
        channels[i] = i16::from_le_bytes([payload[3 + i * 2], payload[3 + i * 2 + 1]]);
    }

    Some(ActuatorCmd {
        actuator_type,
        n_channels: n_clamped as u8,
        flags,
        channels,
    })
}

/// A predicted next actuator command, and how sure the companion is.
#[derive(Clone, Copy)]
pub struct PredictCmd {
    /// The predicted command.
    pub cmd: ActuatorCmd,
    /// 0 to 255. 255 is certain, as with a scripted step.
    pub confidence: u8,
}

/// `PKT_PREDICT`: `ActuatorCmd` bytes, then one confidence byte.
///
/// `None` when the payload is empty or the command is short. The kernel
/// treats this as a hint, gated by the safety envelope and
/// `SPECULATIVE_ACTUATION` (default off). A bad or missing prediction means
/// no speculation.
pub fn decode_predict_cmd(payload: &[u8]) -> Option<PredictCmd> {
    if payload.is_empty() { return None; }
    // Confidence is the last byte. Everything before it is the ActuatorCmd.
    let (cmd_bytes, conf) = payload.split_at(payload.len() - 1);
    let cmd = decode_actuator_cmd(cmd_bytes)?;
    Some(PredictCmd { cmd, confidence: conf[0] })
}

/// 5-byte camera header: width u16 LE, height u16 LE, pixel format.
pub fn encode_camera_header(hdr_buf: &mut [u8; CAMERA_HDR_SIZE], width: u16, height: u16, fmt: u8) {
    put_u16(hdr_buf, 0, width);
    put_u16(hdr_buf, 2, height);
    hdr_buf[4] = fmt;
}

/// `PKT_MODE` payload, one mode id.
pub const MODE_PAYLOAD_SIZE: usize = 1;

/// The only `mode_id` that may clear an armed e-stop or leave degraded mode
/// through `PKT_MODE`. Every other id changes mode and leaves both
/// containment states alone.
///
/// `PKT_ESTOP` only arms, so `PKT_MODE` is the only rearm path. Both dispatch
/// sites live in `crates/domains/robot/safety-core/src/frames.rs`.
///
/// Not 0. A truncated payload, or a buffer that was zeroed and never filled,
/// reads as 0, and that is the usual malformed frame. 1 and 2 are where a
/// companion will put its first real mode ids, so a sentinel there collides
/// with an operating mode as soon as one exists. `0xFF` sits at the far end
/// of the byte, cannot come from a zeroed or short payload, and matches
/// [`DEGRADE_REASON_MALFORMED`].
///
/// Keep this in lockstep with `MODE_ID_ESTOP_RESET` in
/// `AzOSRobotBrain/protocol.py`.
pub const MODE_ID_ESTOP_RESET: u8 = 0xFF;

/// Mode id from a `PKT_MODE` payload.
#[derive(Clone, Copy, Debug)]
pub struct ModeCmd {
    pub mode_id: u8,
}

/// `None` when `payload` has no mode byte.
pub fn decode_mode_cmd(payload: &[u8]) -> Option<ModeCmd> {
    if payload.len() < MODE_PAYLOAD_SIZE { return None; }
    Some(ModeCmd { mode_id: payload[0] })
}

/// Whether `mode_id` is the one `PKT_MODE` value that may clear an e-stop
/// or degraded mode.
///
/// The TCP link and the `feature = "starfive"` UART bridge (absent from
/// every QEMU build) both dispatch in
/// `crates/domains/robot/safety-core/src/frames.rs`. The host tests need the
/// same answer, so the comparison lives here once.
pub fn mode_clears_containment(mode_id: u8) -> bool {
    mode_id == MODE_ID_ESTOP_RESET
}

/// What a `PKT_MODE` should do to an armed e-stop, and what to record.
///
/// `None` when the e-stop is not armed: nothing to clear, refuse, or record.
/// `Some((should_clear, action_code))` when it is. The caller calls
/// `estop_deactivate()` only if `should_clear` is true, and passes
/// `action_code` to [`crate::logger::log_safety_violation_durable`] with
/// `SAFETY_ESTOP` either way.
///
/// The kernel takes `PKT_MODE` at two sites, and neither is reachable from a
/// host test. Both live in `kernel`'s `no_std` binary. A test of this
/// function pins the decision those sites make. A test that repeats the
/// `if` locally still passes if the gate disappears from
/// `crates/domains/robot/safety-core/src/frames.rs`.
///
/// `action_code` 3 means cleared and 4 means refused, distinct from the
/// 0, 1 and 2 that TCP, UART and GPIO already pass for this event.
/// See `SAFETY_ESTOP` in `logger.rs`.
pub fn mode_estop_record(mode_id: u8, estop_armed: bool) -> Option<(bool, u8)> {
    if !estop_armed {
        return None;
    }
    if mode_clears_containment(mode_id) {
        Some((true, 3))
    } else {
        Some((false, 4))
    }
}

// `refusal_is_worth_recording` and `relatched_within_window` live in
// `azos_actuation::estop`.

/// What a `PKT_MODE` should do to degraded mode, and what to record.
///
/// Same shape as [`mode_estop_record`], for the other flag this handler
/// touches. Clearing degraded mode uses the same reserved id. The gate is
/// documented in `crates/domains/robot/safety-core/src/frames.rs`.
/// `None` when degraded mode is off. Otherwise
/// `Some((should_clear, action_code, detail))`. The caller calls
/// `degraded_set(false)` only if `should_clear` is true, and passes
/// `action_code` and `detail` to [`crate::logger::log_safety_violation`] with
/// `SAFETY_DEGRADE` either way.
///
/// `action_code` 0 is full authority, matching the `PKT_DEGRADE` clear.
/// `detail` 1 marks the source as MODE. `action_code` 2 is a refusal, and
/// `detail` is the mode id that was rejected.
pub fn mode_degrade_record(mode_id: u8, degraded_active: bool) -> Option<(bool, u8, u32)> {
    if !degraded_active {
        return None;
    }
    if mode_clears_containment(mode_id) {
        Some((true, 0, 1))
    } else {
        Some((false, 2, mode_id as u32))
    }
}

/// `PKT_WAYPOINT` payload: lat i32, lon i32, alt u16, speed u16, action, flags.
pub const WAYPOINT_PAYLOAD_SIZE: usize = 14;

const WP_OFF_LAT:       usize = 0;
const WP_OFF_LON:       usize = 4;
const WP_OFF_ALT:       usize = 8;
const WP_OFF_SPEED:     usize = 10;
const WP_OFF_ACTION:    usize = 12;
const WP_OFF_FLAGS:     usize = 13;

/// One waypoint from a `PKT_WAYPOINT` payload.
#[derive(Clone, Copy, Debug)]
pub struct WaypointCmd {
    pub lat_deg7:  i32,   // latitude × 1e7
    pub lon_deg7:  i32,   // longitude × 1e7
    pub alt_cm:    u16,   // altitude in cm
    pub speed_cms: u16,   // speed in cm/s
    pub action:    u8,
    pub flags:     u8,
}

/// `None` when `payload` is shorter than 14 bytes.
pub fn decode_waypoint_cmd(payload: &[u8]) -> Option<WaypointCmd> {
    if payload.len() < WAYPOINT_PAYLOAD_SIZE { return None; }
    Some(WaypointCmd {
        lat_deg7:  get_i32(payload, WP_OFF_LAT),
        lon_deg7:  get_i32(payload, WP_OFF_LON),
        alt_cm:    get_u16(payload, WP_OFF_ALT),
        speed_cms: get_u16(payload, WP_OFF_SPEED),
        action:    payload[WP_OFF_ACTION],
        flags:     payload[WP_OFF_FLAGS],
    })
}

/// `PKT_CONFIG` payload: key, value, and a reserved u16.
pub const CONFIG_PAYLOAD_SIZE: usize = 4;

const CFG_OFF_KEY:      usize = 0;
const CFG_OFF_VALUE:    usize = 1;
const CFG_OFF_RESERVED: usize = 2;

/// Config key, value, and a reserved little-endian u16.
#[derive(Clone, Copy, Debug)]
pub struct ConfigCmd {
    pub config_key: u8,
    pub value:      u8,
    pub reserved:   u16,
}

/// `None` when `payload` is shorter than 4 bytes.
pub fn decode_config_cmd(payload: &[u8]) -> Option<ConfigCmd> {
    if payload.len() < CONFIG_PAYLOAD_SIZE { return None; }
    Some(ConfigCmd {
        config_key: payload[CFG_OFF_KEY],
        value:      payload[CFG_OFF_VALUE],
        reserved:   get_u16(payload, CFG_OFF_RESERVED),
    })
}

/// Spray pump. Value is on or off.
pub const PAYLOAD_TYPE_SPRAY:       u8 = 0;
/// Gripper servo. 0 is closed, 100 is open.
pub const PAYLOAD_TYPE_GRIPPER:     u8 = 1;
/// External camera shutter. One GPIO pulse.
pub const PAYLOAD_TYPE_CAM_TRIGGER: u8 = 2;

/// Off, for spray and the other on/off payloads.
pub const PAYLOAD_OFF: u8 = 0;
/// On, for spray and the other on/off payloads.
pub const PAYLOAD_ON:  u8 = 1;

/// Gripper fully open.
pub const GRIPPER_OPEN:   u8 = 100;
/// Gripper fully closed.
pub const GRIPPER_CLOSED: u8 = 0;

/// `PKT_PAYLOAD` body: type, channel, value, duration u16 LE.
pub const PAYLOAD_PAYLOAD_SIZE: usize = 5;

const PL_OFF_TYPE:     usize = 0;
const PL_OFF_CHANNEL:  usize = 1;
const PL_OFF_VALUE:    usize = 2;
const PL_OFF_DURATION: usize = 3;

/// One `PKT_PAYLOAD` command.
#[derive(Clone, Copy, Debug)]
pub struct PayloadCmd {
    /// `PAYLOAD_TYPE_*`.
    pub payload_type: u8,
    /// Device index. 0 is the first of that type.
    pub channel:      u8,
    /// 0 or 1 for on/off. 0 to 100 for the gripper.
    pub value:        u8,
    /// Milliseconds. 0 means hold, or a one-shot with no timed release.
    pub duration_ms:  u16,
}

/// `None` when `payload` is shorter than [`PAYLOAD_PAYLOAD_SIZE`].
pub fn decode_payload_cmd(payload: &[u8]) -> Option<PayloadCmd> {
    if payload.len() < PAYLOAD_PAYLOAD_SIZE { return None; }
    Some(PayloadCmd {
        payload_type: payload[PL_OFF_TYPE],
        channel:      payload[PL_OFF_CHANNEL],
        value:        payload[PL_OFF_VALUE],
        duration_ms:  get_u16(payload, PL_OFF_DURATION),
    })
}

// `copy_from_slice` of `to_le_bytes()` lowers to one store on RV64.
// `put_u64` stays a byte loop, which keeps a bounds check per byte in some builds.

#[inline]
fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    let b = v.to_le_bytes();
    for i in 0..8 { buf[off + i] = b[i]; }
}

#[inline]
fn put_i64(buf: &mut [u8], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn get_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// How many body bytes an operator's warrant must cover when the frame
/// relaxes the machine.
///
/// `Some(n)` means the signed span is `body[..n]`, then the nonce, then the
/// signature. `None` means the frame tightens the restrictions, or leaves
/// them, and needs no warrant. Relaxing is clearing degraded mode (that
/// also lifts the low-confidence cap), lowering the semantic level toward
/// full operation, or, while `contained` is set, a payload or config frame
/// that turns something on or moves it. `level_now` is the level in force.
/// A frame that only stops or slows the machine is admitted without a
/// warrant. Spray off, buzzer off and camera power off are that kind.
pub fn relax_body_len(kind: u8, payload: &[u8], contained: bool, level_now: u8) -> Option<usize> {
    let spray_off = || decode_payload_cmd(payload)
        .is_some_and(|c| c.payload_type == PAYLOAD_TYPE_SPRAY && c.value == PAYLOAD_OFF);
    let config_off = || decode_config_cmd(payload).is_some_and(|c| matches!((c.config_key, c.value),
        (CFG_KEY_BUZZER, BUZZER_OFF) | (CFG_KEY_CAMERA, CAMERA_PWR_OFF)));
    match kind {
        PKT_DEGRADE => (payload.first() == Some(&DEGRADE_CLEAR)).then_some(1),
        PKT_SEMANTIC_LEVEL => match payload.first() {
            Some(&level) if level < level_now => Some(1),
            _ => None,
        },
        PKT_PAYLOAD if contained && !spray_off() => Some(PAYLOAD_PAYLOAD_SIZE),
        PKT_CONFIG if contained && !config_off() => Some(CONFIG_PAYLOAD_SIZE),
        _ => None,
    }
}

/// Longest e-stop frame the UART scanner will wait out: the header, a body
/// of at most 8 bytes, and the CRC. A header that claims more is not waited
/// for, so bytes lost to an overrun cannot hold the line.
pub const ESTOP_FRAME_MAX: usize = FRAME_OVERHEAD + 8;

/// Count whole `PKT_ESTOP` frames in the first `len` bytes of `buf`.
///
/// Every other frame is dropped. This line carries only the e-stop. The
/// scan starts at every byte, so a truncated header cannot hide a frame
/// inside the span it claims. The start of an e-stop frame still arriving,
/// at most [`ESTOP_FRAME_MAX`] bytes after the last whole frame, is moved
/// to the front of `buf`. Returns the e-stop count and how many bytes
/// were kept.
pub fn take_estop_frames(buf: &mut [u8], len: usize) -> (usize, usize) {
    let len = len.min(buf.len());
    let (mut at, mut estops, mut consumed) = (0usize, 0usize, 0usize);
    while at < len {
        if let Some((kind, _, _, total)) = parse_packet(&buf[at..len]) {
            estops += (kind == PKT_ESTOP) as usize;
            at += total;
            consumed = at;
        } else {
            at += 1;
        }
    }
    let from = (consumed..len).find(|&p| estop_arriving(&buf[p..len])).unwrap_or(len);
    buf.copy_within(from..len, 0);
    (estops, len - from)
}

/// Whether `rest` can still grow into a whole e-stop frame of at most
/// [`ESTOP_FRAME_MAX`] bytes.
fn estop_arriving(rest: &[u8]) -> bool {
    let claimed = |r: &[u8]| FRAME_OVERHEAD + ((r[3] as usize) | ((r[4] as usize) << 8));
    rest.len() < ESTOP_FRAME_MAX
        && rest[0] == MAGIC[0]
        && rest.get(1).map_or(true, |&b| b == MAGIC[1])
        && rest.get(2).map_or(true, |&k| k == PKT_ESTOP)
        && (rest.len() < 5 || (claimed(rest) <= ESTOP_FRAME_MAX && claimed(rest) > rest.len()))
}
