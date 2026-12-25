// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Task-hosted, so it is not in [`crate::IFACES`], and it is not `Sensor` because it also answers [`PowerStats`]. [`ENDPOINT_NAME`] is [`ENDPOINT`] without the `endpoint.` prefix, which is how the kernel finds the grant. [`module::EXPORTS`] is the order a host asks for the symbols.
//! The record is `azos_abi::sensor_sample::power_record`, in a [`Sample`] timed when the register reads completed.

use crate::outcome::Out;
use crate::sensor::Sample;
use azos_abi::sensor_sample::{power_record, sample_is_fresh_ns, sample_is_sound, SENSOR_SAMPLE_FLAG_OVERRANGE};
use azos_idl::{azos_interface, Reader, Wire, Writer};

pub const POWERMON_ID: u32 = 0x504D_4F4E;

pub const ENDPOINT: &str = "endpoint.powermon";

pub const ENDPOINT_NAME: &str = "powermon";

pub const RECORD_BYTES: usize = power_record::BYTES;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub voltage_mv: u32,
    /// Positive from the source into the load.
    pub current_ma: i32,
    /// Net since the count `epoch` names began.
    pub charge_mah: i32,
    pub epoch: u32,
    /// The current was over the part's range: `current_ma` is the end of it, and the count is a lower bound from here on.
    pub overrange: bool,
}

impl Record {
    pub fn encode(&self) -> [u8; RECORD_BYTES] {
        let mut b = [0u8; RECORD_BYTES];
        let mut put = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        put(power_record::VOLTAGE_MV, &self.voltage_mv.to_le_bytes());
        put(power_record::CURRENT_MA, &self.current_ma.to_le_bytes());
        put(power_record::CHARGE_MAH, &self.charge_mah.to_le_bytes());
        put(power_record::EPOCH, &self.epoch.to_le_bytes());
        put(power_record::STATUS, &[if self.overrange { power_record::STATUS_OVERRANGE } else { 0 }]);
        b
    }

    /// `None` for a record of another length.
    pub fn decode(b: &[u8]) -> Option<Record> {
        let b: &[u8; RECORD_BYTES] = b.try_into().ok()?;
        let word = |at: usize| [b[at], b[at + 1], b[at + 2], b[at + 3]];
        Some(Record {
            voltage_mv: u32::from_le_bytes(word(power_record::VOLTAGE_MV)),
            current_ma: i32::from_le_bytes(word(power_record::CURRENT_MA)),
            charge_mah: i32::from_le_bytes(word(power_record::CHARGE_MAH)),
            epoch: u32::from_le_bytes(word(power_record::EPOCH)),
            overrange: b[power_record::STATUS] & power_record::STATUS_OVERRANGE != 0,
        })
    }

    /// The record of a reading to act on at `now_ns`. `None` for one `max_age_ns` old or of unknown time (a monitor whose
    /// bus died answers its last record for ever), and for one with a flag that takes trust away. Over the range is not
    /// one of those: [`overrange`](Self::overrange) says it.
    pub fn current(s: &Sample, now_ns: u64, max_age_ns: u64) -> Option<Record> {
        if !sample_is_fresh_ns(s.acq_ns, now_ns, max_age_ns) || !sample_is_sound(s.flags, SENSOR_SAMPLE_FLAG_OVERRANGE) {
            return None;
        }
        let mut b = [0u8; RECORD_BYTES];
        let n = s.copy_to(&mut b);
        Record::decode(b.get(..n)?)
    }
}

/// The reading a host answers with: `rec`, flagged as its status says, so a module's record and a chip's say the same.
pub fn sample(rec: &[u8; RECORD_BYTES], acq_ns: u64) -> Sample {
    let over = rec[power_record::STATUS] & power_record::STATUS_OVERRANGE != 0;
    Sample::new(rec, if over { SENSOR_SAMPLE_FLAG_OVERRANGE } else { 0 }, acq_ns)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerStats {
    pub samples: u32,
    pub failures: u32,
    pub configured: bool,
    /// Net, with the sign of the record's current.
    pub charge_ma_us: i64,
}

impl Wire for PowerStats {
    const WORDS: usize = 4;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.samples.put(w);
        self.failures.put(w);
        self.configured.put(w);
        self.charge_ma_us.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let samples = u32::get(r);
        let failures = u32::get(r);
        let configured = bool::get(r);
        PowerStats { samples, failures, configured, charge_ma_us: i64::get(r) }
    }
}

#[azos_interface(id = 0x504D_4F4E, level = 1)]
pub trait PowerMon {
    /// The last sample. `NOT_READY` while the chip has not accepted its configuration, or no host has sampled. Never a fabricated reading.
    #[idempotent]
    fn read(&mut self) -> Out<Sample>;
    #[idempotent]
    fn stats(&mut self) -> Out<PowerStats>;
}

/// Ops that only read, by name, for a caller that must say whether a call acts (`azos_syscall::kcall::Purpose`). Every op not named here, a new one included, acts.
pub const OBSERVING_OPS: &[&str] = &["read", "stats"];

pub fn request_observes(h: u64) -> bool {
    azos_idl::header_id(h) == POWERMON_ID
        && PowerMonIdl::OPS.iter().any(|o| o.op == azos_idl::header_op(h) && OBSERVING_OPS.contains(&o.name))
}

pub mod module {
    /// `extern "C" fn() -> bool`: write the chip's configuration again (a resume, or a chip that did not answer at the entry).
    pub const INIT: &[u8] = b"azmod_init";
    /// `extern "C" fn(now_us: u64)`: take one sample at the host's clock.
    pub const POLL: &[u8] = b"azmod_poll";
    /// `extern "C" fn(buf: *mut u8, len: usize) -> usize`: the last sample's record, 0 bytes while the chip is unconfigured.
    pub const READ: &[u8] = b"azmod_read";
    /// `extern "C" fn(out: *mut u64)`: four words, the samples, the failed transfers, 1 when configured, the charge in mA x us integrated between samples (an `i64`).
    pub const STATS: &[u8] = b"azmod_stats";
    pub const EXPORTS: [&[u8]; 4] = [INIT, POLL, READ, STATS];
}
