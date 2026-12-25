// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One sensor instance. The badge is the instance, so a task cannot ask for a sensor it was not granted.
//! A reading is the sample header and at most [`SAMPLE_BYTES`] of record. Every op observes and needs `READ`.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

/// Interface id, ASCII "SENS".
pub const SENSOR_ID: u32 = 0x5345_4E53;

/// The board's own sensors by instance number, the badge of a `sensor.<n>` endpoint: the default numbering of a robot board,
/// not part of the frozen ABI. The first [`COUNT`] numbers are reserved on every image
/// (`azos_drv_base::sensors::reserve_board_block`): the producer built in attaches its own, the others read as not ready.
pub mod instance {
    /// The accelerometer and gyroscope.
    pub const IMU: u32 = 0;
    /// The dead-reckoned distance and heading.
    pub const ODOM: u32 = 1;
    /// The wheel encoder counts.
    pub const ENCODER: u32 = 2;
    /// The front and right rangefinders.
    pub const RANGE: u32 = 3;
    /// The battery voltage.
    pub const BATTERY: u32 = 4;
    /// The position fix.
    pub const GPS: u32 = 5;
    /// The LiDAR scan (no sample record).
    pub const LIDAR: u32 = 6;
    /// The digital lines: PIR, sound, IR.
    pub const FLAGS: u32 = 7;
    /// The camera frame (no sample record).
    pub const CAMERA: u32 = 8;
    /// The power monitor.
    pub const POWER: u32 = 9;
    /// The IMU's die temperature.
    pub const IMU_TEMP: u32 = 10;
    /// Numbers reserved for the above. A thermal zone's temperature sensors follow.
    pub const COUNT: usize = 11;
}

/// `sensor.<n>` endpoints a topology can name. An image keeps Kconfig `SENSOR_INSTANCES` of them, at most these: a
/// capability on one past its limit answers `BAD_ARGUMENT`.
pub const INSTANCES_MAX: u32 = 255;
/// Words of record in a reading.
pub const SAMPLE_WORDS: usize = 3;
/// Most bytes of record a reading carries.
pub const SAMPLE_BYTES: usize = SAMPLE_WORDS * 8;

/// One reading: the record and when it was acquired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Bytes of record that are meaningful.
    pub len: u32,
    /// `azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_*`.
    pub flags: u32,
    /// Acquisition time on the vDSO clock, nanoseconds. 0 means unknown.
    pub acq_ns: u64,
    /// The record, little-endian. The rest is zero.
    pub w: [u64; SAMPLE_WORDS],
}

impl Sample {
    /// No record and no stamp. What a stream holds before its first sample.
    pub const EMPTY: Sample = Sample { len: 0, flags: 0, acq_ns: 0, w: [0; SAMPLE_WORDS] };

    pub fn copy_to(&self, out: &mut [u8]) -> usize {
        let n = (self.len as usize).min(SAMPLE_BYTES).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = (self.w[i / 8] >> ((i % 8) * 8)) as u8;
        }
        n
    }

    /// A reading of `data`, at most [`SAMPLE_BYTES`] of it.
    pub fn new(data: &[u8], flags: u32, acq_ns: u64) -> Sample {
        let n = data.len().min(SAMPLE_BYTES);
        let mut s = Sample { len: n as u32, flags, acq_ns, w: [0; SAMPLE_WORDS] };
        for (i, b) in data[..n].iter().enumerate() {
            s.w[i / 8] |= (*b as u64) << ((i % 8) * 8);
        }
        s
    }
}

/// What one value of a sensor's record is. The values follow each other in the record, in channel order, with no gap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Channel {
    /// `azos_abi::sensor_sample::quantity`: what is measured, and its base unit.
    pub quantity: u16,
    /// Bytes of the record the value takes: 1, 2, 4 or 8.
    pub width: u8,
    pub signed: bool,
    /// Samples per second the sensor is acquired at; 0 when it is read on request.
    pub rate_hz: u32,
    /// The value times `num / den` is in the quantity's base unit.
    pub num: i32,
    pub den: i32,
    /// The values the part can measure. A reading outside is not one.
    pub min: i64,
    pub max: i64,
}

impl Channel {
    /// The value at the start of `rec`, and what follows it. `None` when the record ends before it does.
    pub fn split<'r>(&self, rec: &'r [u8]) -> Option<(i64, &'r [u8])> {
        let (v, rest) = rec.split_at_checked(self.width as usize)?;
        Some((raw_value(v, self.signed)?, rest))
    }
}

/// A little-endian value of `bytes`' width, 1 to 8.
pub fn raw_value(bytes: &[u8], signed: bool) -> Option<i64> {
    let mut raw = [0u8; 8];
    raw.get_mut(..bytes.len())?.copy_from_slice(bytes);
    let spare = 64 - 8 * bytes.len() as u32;
    let v = u64::from_le_bytes(raw).checked_shl(spare)?;
    Some(if signed { v as i64 >> spare } else { (v >> spare) as i64 })
}

impl Wire for Channel {
    const WORDS: usize = 4;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        let shape = self.quantity as u64 | ((self.width as u64) << 16) | ((self.signed as u64) << 24);
        (shape | ((self.rate_hz as u64) << 32)).put(w);
        (self.num as u32 as u64 | ((self.den as u32 as u64) << 32)).put(w);
        self.min.put(w);
        self.max.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let shape = u64::get(r);
        let scale = u64::get(r);
        Channel {
            quantity: shape as u16,
            width: (shape >> 16) as u8,
            signed: (shape >> 24) & 1 != 0,
            rate_hz: (shape >> 32) as u32,
            num: scale as u32 as i32,
            den: (scale >> 32) as u32 as i32,
            min: i64::get(r),
            max: i64::get(r),
        }
    }
}

impl Wire for Sample {
    const WORDS: usize = 3 + SAMPLE_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.len.put(w);
        self.flags.put(w);
        self.acq_ns.put(w);
        self.w.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let len = u32::get(r);
        let flags = u32::get(r);
        let acq_ns = u64::get(r);
        Sample { len, flags, acq_ns, w: <[u64; SAMPLE_WORDS]>::get(r) }
    }
}

#[azos_interface(id = 0x5345_4E53, level = 2)]
pub trait Sensor {
    /// Current reading. `NOT_READY` when the driver has nothing to give yet. `UNSUPPORTED` when the record does not fit [`SAMPLE_BYTES`]. Needs `READ`.
    #[idempotent]
    fn read(&self) -> Out<Sample>;
    /// Publish this sensor on the caller's vDSO page. Readings land in its slot with no call, for as long as the caller keeps the capability it asked through: the first publication after it is gone clears the slot.
    /// `true` when the timer interrupt refreshes the slot from the sensor's stream. `false` when only `read` samples it: the sensor is read when asked, or the capability has a deadline or a caveat. `NOT_READY` when the caller has not mapped its page, or the image has no producer for the sensor (as `read` answers). `BAD_ARGUMENT` for an instance with no slot. Needs `READ`.
    fn bind_vdso(&mut self) -> Out<bool>;
    /// Channel `index` of the sensor's record, from 0. `UNSUPPORTED` past its last. `NOT_READY` when the image has no producer for the sensor. Needs `READ`.
    #[idempotent]
    fn describe(&self, index: u32) -> Out<Channel>;
}
