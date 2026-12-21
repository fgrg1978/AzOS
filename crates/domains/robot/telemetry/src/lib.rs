// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Every packet starts with `[magic:4][payload length:2 LE][type:1][seq:1]`.
//! A CRC-8 over the header and payload follows the payload. Robot packets use `TLMR` and server packets use `CMDS`.
//! The telemetry task sends attitude at 10 Hz and sensor readings at 5 Hz.
//! `TELEM_STATUS` and `CMD_CONFIG` are protocol IDs reserved for status reports and configuration updates.

/// Magic on packets the robot sends.
pub const TELEM_MAGIC: [u8; 4] = *b"TLMR";
/// Magic on packets the server sends.
pub const CMD_MAGIC: [u8; 4] = *b"CMDS";


pub const TELEM_ATTITUDE: u8 = 0x01;
pub const TELEM_SENSORS:  u8 = 0x02;
pub const TELEM_STATUS:   u8 = 0x03;

pub const CMD_ARM:      u8 = 0x10;
pub const CMD_MODE:     u8 = 0x11;
pub const CMD_TARGET:   u8 = 0x12;
pub const CMD_WAYPOINT: u8 = 0x13;
pub const CMD_CONFIG:   u8 = 0x14;

/// Length of the fixed header, in bytes.
pub const HEADER_SIZE: usize = 8;
/// Length of the trailing CRC, in bytes.
pub const CRC_SIZE: usize = 1;

/// On-wire prefix of every packet.
#[derive(Clone, Copy)]
pub struct Header {
    pub magic: [u8; 4],
    pub length: u16,
    pub pkt_type: u8,
    pub seq: u8,
}

impl Header {
    /// Writes the header and returns [`HEADER_SIZE`], or returns zero if `buf` is too short.
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        if buf.len() < HEADER_SIZE { return 0; }
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = (self.length & 0xFF) as u8;
        buf[5] = (self.length >> 8) as u8;
        buf[6] = self.pkt_type;
        buf[7] = self.seq;
        HEADER_SIZE
    }

    /// Reads a header from the front of `buf`.
    pub fn parse(buf: &[u8]) -> Option<Header> {
        if buf.len() < HEADER_SIZE { return None; }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&buf[0..4]);
        Some(Header {
            magic,
            length: buf[4] as u16 | ((buf[5] as u16) << 8),
            pkt_type: buf[6],
            seq: buf[7],
        })
    }
}

/// CRC-8 with polynomial 0x31, processed most significant bit first, with zero initial and final XOR values.
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ 0x31;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Sequence counter for outgoing packets.
static TELEM_SEQ: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Atomically allocates the next sequence byte, wrapping modulo 256.
fn next_seq() -> u8 {
    TELEM_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Stores a little-endian `i32` at `offset`.
fn put_i32(buf: &mut [u8], offset: usize, val: i32) {
    let bytes = val.to_le_bytes();
    buf[offset..offset + 4].copy_from_slice(&bytes);
}

/// Loads a little-endian `i32` from `offset`.
fn get_i32(buf: &[u8], offset: usize) -> i32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&buf[offset..offset + 4]);
    i32::from_le_bytes(bytes)
}

/// Loads a little-endian `u16` from `offset`.
fn get_u16(buf: &[u8], offset: usize) -> u16 {
    let mut bytes = [0u8; 2];
    bytes.copy_from_slice(&buf[offset..offset + 2]);
    u16::from_le_bytes(bytes)
}

/// Writes roll, pitch and yaw in centidegrees, altitude in cm, and latitude and longitude in 10⁻⁷ degrees
/// as little-endian `i32` values, followed by one byte each for mode, armed, satellites and fix.
pub fn serialize_attitude(
    buf: &mut [u8],
    att: &azos_ahrs::Attitude,
    gps: &azos_gps::GpsPosition,
    mode: u8,
    armed: bool,
) -> usize {
    const PAYLOAD_LEN: usize = 28;
    let total = HEADER_SIZE + PAYLOAD_LEN + CRC_SIZE;
    if buf.len() < total { return 0; }

    let hdr = Header {
        magic: TELEM_MAGIC,
        length: PAYLOAD_LEN as u16,
        pkt_type: TELEM_ATTITUDE,
        seq: next_seq(),
    };
    hdr.serialize(buf);

    let p = HEADER_SIZE;
    put_i32(buf, p,      att.roll_cdeg);
    put_i32(buf, p + 4,  att.pitch_cdeg);
    put_i32(buf, p + 8,  att.yaw_cdeg);
    put_i32(buf, p + 12, att.alt_cm);
    put_i32(buf, p + 16, gps.lat_deg7);
    put_i32(buf, p + 20, gps.lon_deg7);
    buf[p + 24] = mode;
    buf[p + 25] = armed as u8;
    buf[p + 26] = gps.sats;
    buf[p + 27] = gps.fix;

    buf[HEADER_SIZE + PAYLOAD_LEN] = crc8(&buf[..HEADER_SIZE + PAYLOAD_LEN]);

    total
}

/// Writes three accelerometer readings in mg, three gyro readings in millidegrees per second,
/// and pressure in Pa, each as a little-endian `i32`.
pub fn serialize_sensors(
    buf: &mut [u8],
    imu: &azos_imu::ImuData,
    pressure_pa: u32,
) -> usize {
    const PAYLOAD_LEN: usize = 28;
    let total = HEADER_SIZE + PAYLOAD_LEN + CRC_SIZE;
    if buf.len() < total { return 0; }

    let hdr = Header {
        magic: TELEM_MAGIC,
        length: PAYLOAD_LEN as u16,
        pkt_type: TELEM_SENSORS,
        seq: next_seq(),
    };
    hdr.serialize(buf);

    let p = HEADER_SIZE;
    put_i32(buf, p,      imu.accel_mg[0]);
    put_i32(buf, p + 4,  imu.accel_mg[1]);
    put_i32(buf, p + 8,  imu.accel_mg[2]);
    put_i32(buf, p + 12, imu.gyro_mdps[0]);
    put_i32(buf, p + 16, imu.gyro_mdps[1]);
    put_i32(buf, p + 20, imu.gyro_mdps[2]);
    put_i32(buf, p + 24, pressure_pa as i32);

    buf[HEADER_SIZE + PAYLOAD_LEN] = crc8(&buf[..HEADER_SIZE + PAYLOAD_LEN]);

    total
}

/// A command parsed from a server packet.
#[derive(Clone, Copy)]
pub enum ServerCmd {
    /// Arms the motors when true, and disarms them when false.
    Arm(bool),
    /// Flight mode to apply, as one byte.
    Mode(u8),
    /// Attitude and throttle target.
    Target {
        roll_cdeg: i32,
        pitch_cdeg: i32,
        yaw_rate_mdps: i32,
        throttle: u16,
    },
    /// One mission waypoint to upload.
    Waypoint {
        lat_deg7: i32,
        lon_deg7: i32,
        alt_mm: i32,
        speed_cms: u16,
    },
}

/// Returns `None` when the packet is malformed or the CRC fails.
pub fn parse_command(buf: &[u8]) -> Option<ServerCmd> {
    let hdr = Header::parse(buf)?;

    if hdr.magic != CMD_MAGIC { return None; }

    let payload_start = HEADER_SIZE;
    let payload_end = HEADER_SIZE + hdr.length as usize;
    let total = payload_end + CRC_SIZE;
    if buf.len() < total { return None; }

    let expected_crc = crc8(&buf[..payload_end]);
    if buf[payload_end] != expected_crc { return None; }

    let payload = &buf[payload_start..payload_end];

    match hdr.pkt_type {
        CMD_ARM => {
            if payload.is_empty() { return None; }
            Some(ServerCmd::Arm(payload[0] != 0))
        }
        CMD_MODE => {
            if payload.is_empty() { return None; }
            Some(ServerCmd::Mode(payload[0]))
        }
        CMD_TARGET => {
            if payload.len() < 14 { return None; }
            Some(ServerCmd::Target {
                roll_cdeg: get_i32(payload, 0),
                pitch_cdeg: get_i32(payload, 4),
                yaw_rate_mdps: get_i32(payload, 8),
                throttle: get_u16(payload, 12),
            })
        }
        CMD_WAYPOINT => {
            if payload.len() < 14 { return None; }
            Some(ServerCmd::Waypoint {
                lat_deg7: get_i32(payload, 0),
                lon_deg7: get_i32(payload, 4),
                alt_mm: get_i32(payload, 8),
                speed_cms: get_u16(payload, 12),
            })
        }
        _ => None,
    }
}

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static TELEM_ACTIVE: AtomicBool = AtomicBool::new(false);
static TELEM_PORT: AtomicU32 = AtomicU32::new(5000);
static TELEM_PACKETS_SENT: AtomicU32 = AtomicU32::new(0);

/// Starts sending telemetry on UDP port `port`.
pub fn telem_start(port: u16) {
    TELEM_PORT.store(port as u32, Ordering::Relaxed);
    TELEM_ACTIVE.store(true, Ordering::Release);
    azos_records::kprintln!("[TELEM] Started on UDP port {}", port);
}

/// Stops sending telemetry.
pub fn telem_stop() {
    TELEM_ACTIVE.store(false, Ordering::Release);
    azos_records::kprintln!("[TELEM] Stopped");
}

/// Returns whether telemetry is sending.
pub fn telem_is_active() -> bool {
    TELEM_ACTIVE.load(Ordering::Acquire)
}

/// Returns the UDP port stored by `telem_start`.
pub fn telem_port() -> u16 {
    TELEM_PORT.load(Ordering::Relaxed) as u16
}

/// Increments the packets-sent counter and returns its previous value.
pub fn telem_inc_sent() -> u32 {
    TELEM_PACKETS_SENT.fetch_add(1, Ordering::Relaxed)
}

/// Returns how many packets have been sent.
pub fn telem_packets_sent() -> u32 {
    TELEM_PACKETS_SENT.load(Ordering::Relaxed)
}

/// Prints whether telemetry is active, its port, and how many packets were sent.
pub fn telem_info() {
    let active = TELEM_ACTIVE.load(Ordering::Acquire);
    let port = TELEM_PORT.load(Ordering::Relaxed);
    let sent = TELEM_PACKETS_SENT.load(Ordering::Relaxed);
    azos_records::kconsoleln!("[TELEM] Active: {}  Port: {}  Packets sent: {}",
        active, port, sent);
}
