// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Task-hosted, so it is not in [`crate::IFACES`], and it is not `Sensor` because it also answers [`PowerStats`]. [`ENDPOINT_NAME`] is [`ENDPOINT`] without the `endpoint.` prefix, which is how the kernel finds the grant. [`module::EXPORTS`] is the order a host asks for the symbols.
//! The `SENSOR_TYPE_POWER` record is 12 bytes, little-endian, in a [`Sample`] timed when the register reads completed: voltage_mv u16, current_ma u16, mah_used u32, capacity_pct u8, sag u8, failsafe u8, pad u8.

use crate::outcome::Out;
use crate::sensor::Sample;
use azos_idl::{azos_interface, Reader, Wire, Writer};

pub const POWERMON_ID: u32 = 0x504D_4F4E;

pub const ENDPOINT: &str = "endpoint.powermon";

pub const ENDPOINT_NAME: &str = "powermon";

pub const RECORD_BYTES: usize = 12;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerStats {
    pub samples: u32,
    pub failures: u32,
    pub configured: bool,
    pub charge_ma_us: u64,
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
        PowerStats { samples, failures, configured, charge_ma_us: u64::get(r) }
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
    /// `extern "C" fn(out: *mut u64)`: four words, the samples, the failed transfers, 1 when configured, the charge in mA x us integrated between samples.
    pub const STATS: &[u8] = b"azmod_stats";
    pub const EXPORTS: [&[u8]; 4] = [INIT, POLL, READ, STATS];
}
