// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frame layout: magic, type, length (2, little-endian), payload, CRC-8.

use azos_devif::StopTaken;

pub const MAGIC: [u8; 2] = *b"CL";
pub const FRAME_OVERHEAD: usize = 6;
pub const PAYLOAD_AT: usize = 5;

/// CRC-8/MAXIM polynomial.
const CRC8_POLY: u8 = 0x31;

pub fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ CRC8_POLY;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

pub fn put_u16_le(buf: &mut [u8], off: usize, v: u16) {
    let b = v.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
}

pub fn build_frame(frame: &mut [u8], pkt_type: u8, payload: &[u8]) -> usize {
    frame[PAYLOAD_AT..PAYLOAD_AT + payload.len()].copy_from_slice(payload);
    seal_in_place(frame, pkt_type, payload.len())
}

/// Header and CRC around the `payload_len` bytes already at `frame[PAYLOAD_AT..]`.
pub fn seal_in_place(frame: &mut [u8], pkt_type: u8, payload_len: usize) -> usize {
    frame[0] = MAGIC[0];
    frame[1] = MAGIC[1];
    frame[2] = pkt_type;
    put_u16_le(frame, 3, payload_len as u16);
    let crc = crc8(&frame[..PAYLOAD_AT + payload_len]);
    frame[PAYLOAD_AT + payload_len] = crc;
    FRAME_OVERHEAD + payload_len
}

pub const PKT_STATUS: u8 = 0x03;
pub const STATUS_PAYLOAD_SIZE: usize = 8;
pub const STATUS_FRAME_SIZE: usize = STATUS_PAYLOAD_SIZE + FRAME_OVERHEAD;
/// Robot-type byte. This engine does not know the kernel's configured type, and says so.
const ROBOT_TYPE_UNREPORTED: u8 = 0xFF;

/// Mode byte of a status frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Running = 1,
    /// Answers a stop: the latch holds.
    Stopped = 2,
    /// Answers a stop: a drone in the air lands with its motors on, and latches once it is disarmed.
    Landing = 3,
}

impl Mode {
    /// What the kernel did with the companion's stop. `None`: it took none, so there is nothing to report as done.
    pub fn of_stop(did: StopTaken) -> Option<Mode> {
        match did {
            StopTaken::NotTaken => None,
            StopTaken::Stopped => Some(Mode::Stopped),
            StopTaken::Landing => Some(Mode::Landing),
        }
    }
}

pub fn status_frame(frame: &mut [u8; STATUS_FRAME_SIZE], mode: Mode, now_ms: u64) -> usize {
    let mut st = [0u8; STATUS_PAYLOAD_SIZE];
    st[0] = mode as u8;
    st[3..7].copy_from_slice(&((now_ms / 1000) as u32).to_le_bytes());
    st[7] = ROBOT_TYPE_UNREPORTED;
    build_frame(frame, PKT_STATUS, &st)
}
