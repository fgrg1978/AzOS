// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One sensor instance. The badge is the instance, so a task cannot ask for a sensor it was not granted.
//! A reading is the sample header and at most [`SAMPLE_BYTES`] of record. Every op observes and needs `READ`.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

/// Interface id, ASCII "SENS".
pub const SENSOR_ID: u32 = 0x5345_4E53;

/// `sensor.<n>` endpoints a topology can name: 0 (IMU) to 9 (power monitor).
pub const TYPES: u32 = 10;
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

#[azos_interface(id = 0x5345_4E53, level = 1)]
pub trait Sensor {
    /// Current reading. `NOT_READY` when the driver has nothing to give yet. `UNSUPPORTED` when the record does not fit [`SAMPLE_BYTES`]. Needs `READ`.
    #[idempotent]
    fn read(&self) -> Out<Sample>;
    /// Publish this sensor on the caller's vDSO page. Readings land in the sample slot with no call.
    /// `true` when the timer interrupt refreshes the slot (the encoder and the odometry). `false` when it is bound but has no interrupt-safe source, so only `read` samples it. `NOT_READY` when the caller has not mapped its page, or the sensor needs the Robot domain and the image is built without it (as `read` answers). Needs `READ`.
    fn bind_vdso(&mut self) -> Out<bool>;
}
