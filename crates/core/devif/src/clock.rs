// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only the wall clock moves (the monotonic clock never does, so no op names a clock). The real-time clock seeds it once at boot and is written back when a reference steps it. Slew, filter, step, and refuse are `azos_time::clockdisc`'s. This interface carries the numbers and says what was done.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

pub const CLOCK_ID: u32 = 0x434C_434B;

pub const SLEWED: u32 = 0;
pub const STEPPED: u32 = 1;
/// [`Clock::sample`] did not use the sample (a delay out of range, or the first of a step that needs confirming).
pub const FILTERED: u32 = 2;

/// [`Status::state`]: no source has set the clock. `REAL` and `TAI` read like the monotonic clock.
pub const STATE_UNSET: u32 = 0;
pub const STATE_SYNCED: u32 = 1;
/// [`Status::state`]: the wall clock was seeded from the real-time clock at boot and is awaiting agreeing reference samples before its first reference step.
pub const STATE_SEEDED: u32 = 2;

pub const SOURCE_NTP: u32 = 1;
pub const SOURCE_PTP: u32 = 2;
/// The badge of `clock.ptp.pinned`: PTP samples from a master the signed topology pins (`[clock] trusted`). The kernel trusts the label only when the topology pins one.
pub const SOURCE_PTP_PINNED: u32 = 3;
/// The badge of `clock.rtc`: the right to write the real-time clock chip.
pub const ROLE_RTC: u32 = 4;
/// The badge of `clock.step`: the right to step the wall clock as the operator. Badge 0, `clock`, only reads.
pub const ROLE_STEP: u32 = 5;
/// [`Status::source`]: a satellite receiver the kernel reads (`[sensor.NAME]`, `azos,nmea-gnss`). No capability carries it.
pub const SOURCE_GNSS: u32 = 6;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub state: u32,
    pub source: u32,
    /// The standing frequency correction, ppb. Positive when the counter runs slow against the reference.
    pub freq_ppb: i64,
    pub phase_ns: i64,
    pub steps: u32,
    pub rejected: u32,
}

impl Wire for Status {
    const WORDS: usize = 6;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.state.put(w);
        self.source.put(w);
        self.freq_ppb.put(w);
        self.phase_ns.put(w);
        self.steps.put(w);
        self.rejected.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let state = u32::get(r);
        let source = u32::get(r);
        let freq_ppb = i64::get(r);
        let phase_ns = i64::get(r);
        let steps = u32::get(r);
        Status { state, source, freq_ppb, phase_ns, steps, rejected: u32::get(r) }
    }
}

#[azos_interface(id = 0x434C_434B, level = 1)]
pub trait Clock {
    /// Offer a measurement: `offset_ns` (reference minus wall clock, signed), `delay_ns` (the exchange's round trip) and `source` ([`SOURCE_NTP`], [`SOURCE_PTP`] or [`SOURCE_PTP_PINNED`]; else `BAD_ARGUMENT`), which must be the source the capability's badge names (`DENIED` otherwise). Answers [`SLEWED`], [`STEPPED`] or [`FILTERED`]. `REFUSED` when the offset is a step the clock will not make (a clock that was set does not jump by a thousand seconds). A step is recorded (`Rule::ClockStep`). Needs `WRITE` on `clock.ntp`, `clock.ptp` or `clock.ptp.pinned`: it moves time.
    fn sample(&mut self, offset_ns: i64, delay_ns: u64, source: u32) -> Out<u32>;
    #[idempotent]
    fn status(&self) -> Out<Status>;
    /// The real-time clock's time, UTC seconds since 1970-01-01. `NO_RESOURCE` when the machine has no RTC, `NOT_READY` when the chip says its time is lost (a dead battery, a stopped oscillator), `FAULT` when the bus failed. Needs `READ`.
    #[idempotent]
    fn rtc_read(&self) -> Out<u64>;
    /// Set the real-time clock to `unix_secs`. The wall clock is not moved (only a reference does that, through [`Clock::sample`]); the RTC is the time the next boot starts from. A persistent state change, so it is an effect (`KIND_CLOCK`): its record is written before the chip is. `BAD_ARGUMENT` for a time the chip cannot hold (before 1970, past its last year), `NO_RESOURCE` without an RTC, `FAULT` on a bus failure, `REFUSED` when the effect gate refuses the record. `BUSY` when the chip was written less than `RTC_WRITEBACK_MIN_S` ago (a step's write-back counts). Needs `WRITE` on `clock.rtc`.
    fn rtc_set(&mut self, unix_secs: u64) -> Out<()>;
    /// The operator moves the wall clock to `unix_secs`: the one step that needs no trusted source, no window and no floor. Answers [`STEPPED`]. `BAD_ARGUMENT` for a time the clock cannot hold. Recorded (`Rule::ClockStep`, `Admit`, cause operator) and written back to the chip. Needs `WRITE` on `clock.step`.
    fn operator_step(&mut self, unix_secs: u64) -> Out<u32>;
}
