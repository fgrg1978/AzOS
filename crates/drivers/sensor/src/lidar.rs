// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! LD19 (LD-06) UART LiDAR at 230400 baud, about 10 Hz. A packet is 47 bytes: header `0x54`, verlen `0x2C` (version and 12 points), speed (u16 LE, degrees/sec × 100), start angle (u16 LE, centidegrees).
//! Then 12 points (distance mm u16 LE, intensity u8), end angle (u16 LE, centidegrees), timestamp (u16 LE, ms) and CRC-8.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

const LD19_HEADER: u8 = 0x54;
const LD19_VERLEN: u8 = 0x2C;
const LD19_POINTS_PER_PACKET: usize = 12;
const LD19_PACKET_SIZE: usize = 47;
/// Full turn in centidegrees. The LD19 reports angles in 0.01° steps.
const LD19_FULL_TURN_CDEG: u16 = 36000;

pub const SCAN_BUF_MAX_POINTS: usize = 360;

/// Bytes per point: `angle_cdeg` then `distance_mm`, both `u16` little-endian.
pub const SCAN_POINT_SIZE: usize = 4;

pub const SCAN_DATA_MAX_BYTES: usize = SCAN_BUF_MAX_POINTS * SCAN_POINT_SIZE;

/// LD19 CRC-8 table. Polynomial 0x4D.
const CRC_TABLE: [u8; 256] = crc8_table();

#[derive(Copy, Clone, Default)]
pub struct ScanPoint {
    pub angle_cdeg: u16,
    pub distance_mm: u16,
}

/// One finished revolution. Points, count, and acquisition time all come from that turn.
#[derive(Copy, Clone)]
struct Scan {
    count: u16,
    /// Ticks when this revolution's first packet was parsed. Age starts at the oldest point, so it is not reported short.
    acq: u64,
    pts: [ScanPoint; SCAN_BUF_MAX_POINTS],
}

const NO_SCAN: Scan = Scan {
    count: 0,
    acq: 0,
    pts: [ScanPoint { angle_cdeg: 0, distance_mm: 0 }; SCAN_BUF_MAX_POINTS],
};

static SCAN: Log<Scan, 1> = Log::new(NO_SCAN);

/// Sole writer for `SCAN`, created on the first revolution. Only the parser publishes. The lock masks preemption for the store.
static SCAN_TX: SpinLock<Option<Writer<'static, Scan, 1>>> = SpinLock::new(None);

/// Revolution in progress. The parser owns it; nothing else reads it.
static mut ACC: [ScanPoint; SCAN_BUF_MAX_POINTS] =
    [ScanPoint { angle_cdeg: 0, distance_mm: 0 }; SCAN_BUF_MAX_POINTS];
static ACC_COUNT: AtomicU32 = AtomicU32::new(0);
/// Ticks of [`ACC`]'s first packet.
static ACC_ACQ: AtomicU64 = AtomicU64::new(0);
static SCAN_READY: AtomicBool = AtomicBool::new(false);
static LIDAR_INITIALIZED: AtomicBool = AtomicBool::new(false);

static mut PKT_BUF: [u8; LD19_PACKET_SIZE] = [0; LD19_PACKET_SIZE];
static mut PKT_IDX: usize = 0;
static mut LAST_END_ANGLE: u16 = 0;

/// Call once at boot.
pub fn lidar_init() {
    unsafe {
        PKT_IDX = 0;
        LAST_END_ANGLE = 0;
        ACC_COUNT.store(0, Ordering::Relaxed);
    }
    SCAN_READY.store(false, Ordering::Release);
    LIDAR_INITIALIZED.store(true, Ordering::Release);
}

pub fn lidar_is_initialized() -> bool {
    LIDAR_INITIALIZED.load(Ordering::Acquire)
}

pub fn lidar_feed(data: &[u8]) {
    if !lidar_is_initialized() { return; }

    for &byte in data {
        unsafe { feed_byte(byte); }
    }
}

/// Write `angle_cdeg`, `distance_mm` pairs (`u16` LE) into `buf`. Bytes written, or 0 when no scan is ready.
pub fn lidar_read_scan(buf: &mut [u8]) -> usize {
    lidar_read_scan_stamped(buf).0
}

/// [`lidar_read_scan`] plus the ticks when that revolution's first packet was parsed. 0 when no scan is ready.
pub fn lidar_read_scan_stamped(buf: &mut [u8]) -> (usize, u64) {
    if !SCAN_READY.load(Ordering::Acquire) {
        return (0, 0);
    }

    // One copy, into this local. `latest()` would copy the revolution twice.
    let mut scan = NO_SCAN;
    SCAN.latest_into(&mut scan);
    (lidar_copy_scan(buf, &scan), scan.acq)
}

fn lidar_copy_scan(buf: &mut [u8], scan: &Scan) -> usize {
    let count = scan.count as usize;
    let needed = count * SCAN_POINT_SIZE;
    if buf.len() < needed {
        return 0;
    }
    for (i, pt) in scan.pts[..count].iter().enumerate() {
        let off = i * SCAN_POINT_SIZE;
        buf[off..off + 2].copy_from_slice(&pt.angle_cdeg.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&pt.distance_mm.to_le_bytes());
    }

    needed
}

pub fn lidar_scan_count() -> usize {
    if !SCAN_READY.load(Ordering::Acquire) {
        return 0;
    }
    let mut scan = NO_SCAN;
    SCAN.latest_into(&mut scan);
    scan.count as usize
}

unsafe fn feed_byte(byte: u8) {
    let idx = PKT_IDX;

    if idx == 0 {
        if byte == LD19_HEADER {
            PKT_BUF[0] = byte;
            PKT_IDX = 1;
        }
        return;
    }

    if idx == 1 && byte != LD19_VERLEN {
        PKT_IDX = 0;
        return;
    }

    PKT_BUF[idx] = byte;
    PKT_IDX = idx + 1;

    if PKT_IDX >= LD19_PACKET_SIZE {
        PKT_IDX = 0;
        process_packet();
    }
}

unsafe fn process_packet() {
    let crc = crc8_compute(&PKT_BUF[..LD19_PACKET_SIZE - 1]);
    if crc != PKT_BUF[LD19_PACKET_SIZE - 1] {
        return;
    }

    let start_angle = u16::from_le_bytes([PKT_BUF[4], PKT_BUF[5]]);
    let end_angle = u16::from_le_bytes([PKT_BUF[42], PKT_BUF[43]]);

    // CRC-8 misses an angle past a full turn. The u32 math below still comes out exact; the bad angle would still corrupt the interpolated points.
    if start_angle >= LD19_FULL_TURN_CDEG || end_angle >= LD19_FULL_TURN_CDEG {
        return;
    }

    // `end_angle` dropping below `LAST_END_ANGLE` closes the revolution. Publish it in one store so `lidar_read_scan` never sees half of it.
    if end_angle < LAST_END_ANGLE && ACC_COUNT.load(Ordering::Relaxed) > 0 {
        let count = ACC_COUNT.load(Ordering::Relaxed) as usize;
        let acq = ACC_ACQ.load(Ordering::Relaxed);
        let acc = &*core::ptr::addr_of!(ACC);
        SCAN_TX
            .lock()
            .get_or_insert_with(|| SCAN.writer().expect("LiDAR: second scan writer"))
            .publish(Scan { count: count as u16, acq, pts: *acc });
        ACC_COUNT.store(0, Ordering::Relaxed);
        SCAN_READY.store(true, Ordering::Release);
    }
    LAST_END_ANGLE = end_angle;

    // u32: `LD19_FULL_TURN_CDEG + end_angle` does not fit in a u16.
    let angle_step: u32 = if end_angle >= start_angle {
        (end_angle as u32 - start_angle as u32) / LD19_POINTS_PER_PACKET as u32
    } else {
        (LD19_FULL_TURN_CDEG as u32 + end_angle as u32 - start_angle as u32)
            / LD19_POINTS_PER_PACKET as u32
    };

    // Each point is 3 bytes (distance mm `u16` LE, then intensity). Readers only see a published revolution.
    let back_idx = ACC_COUNT.load(Ordering::Relaxed) as usize;
    if back_idx == 0 {
        // First packet of this revolution: stamp the acquisition time.
        ACC_ACQ.store(azos_time::now(), Ordering::Relaxed);
    }
    let data_start = 6; // after header, verlen, speed, and start angle

    for i in 0..LD19_POINTS_PER_PACKET {
        let pt_idx = back_idx + i;
        if pt_idx >= SCAN_BUF_MAX_POINTS {
            break;
        }

        let off = data_start + i * 3;
        let distance_mm = u16::from_le_bytes([PKT_BUF[off], PKT_BUF[off + 1]]);
        // intensity byte at off + 2, unused

        let angle_cdeg =
            ((start_angle as u32 + i as u32 * angle_step) % LD19_FULL_TURN_CDEG as u32) as u16;

        ACC[pt_idx] = ScanPoint { angle_cdeg, distance_mm };
    }

    let new_count = (back_idx + LD19_POINTS_PER_PACKET).min(SCAN_BUF_MAX_POINTS);
    ACC_COUNT.store(new_count as u32, Ordering::Relaxed);
}

fn crc8_compute(data: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    for &b in data {
        crc = CRC_TABLE[(crc ^ b) as usize];
    }
    crc
}

const fn crc8_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i: usize = 0;
    while i < 256 {
        let mut crc = i as u8;
        let mut j = 0;
        while j < 8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ 0x4D;
            } else {
                crc <<= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}
