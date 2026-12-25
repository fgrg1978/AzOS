// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stamp of a sensor sample (`azos_devif::Sample`, the `Sensor`
//! interface's reading): the time the value was acquired and how it was
//! obtained, beside the record in the byte format of the sensor type.
//!
//! ## The clock
//!
//! `acq_ns` is the monotonic clock ring 3 reads through the vDSO
//! (`azos_libsys::vdso_now_ns`): the free-running counter the kernel calls
//! `timebase::now()`, converted with [`crate::time::ticks_to_ns`] at the
//! frequency the vDSO page publishes. A reader can therefore compare it with
//! its own `vdso_now_ns()` without any conversion.
//!
//! ## Where the stamp is taken
//!
//! At acquisition, not at delivery: the counter is read right after the
//! device transfer that produced the value completes (an I2C burst, an ADC
//! conversion, a GPIO read), or, for a value a producer caches (a GPS fix
//! parsed from the receiver's stream, a LiDAR revolution, odometry integrated
//! by its task, the ring-3 power monitor's last sample), when the producer
//! filled the cache. A value read twice from the same cache carries the same
//! stamp both times. Where a record joins several reads (two rangefinders,
//! three GPIO lines) the stamp is that of the FIRST, so the age a reader
//! computes is never smaller than the age of any field.
//!
//! `acq_ns == 0` means the acquisition time is unknown (a producer that does
//! not report one): such a sample is never fresh.

/// The value was not measured by a device: a simulated source stands in for
/// the sensor (QEMU's fixed GPS fix, the simulated rangefinder). The stamp is
/// when the simulation produced it. A battery with no ADC is not simulated:
/// it has no reading.
///
/// A sample's flags are a `u32` in two halves. A bit of [`SENSOR_SAMPLE_DISTRUST`]
/// takes trust away: a reader that acts on a value refuses a sample with one it
/// does not handle, known to it or not ([`sample_is_sound`]). A bit above says
/// more about a sound sample, and a reader that does not know it ignores it. Bit
/// 1 is reserved for samples lost before this one, bits 16 and 17 for a stamp
/// taken in the interrupt and an authenticated position.
pub const SENSOR_SAMPLE_FLAG_SYNTHETIC: u32 = 1 << 0;

/// A quantity was outside what the part can measure: at least one channel of
/// the record is the end of the part's range, not a reading.
pub const SENSOR_SAMPLE_FLAG_OVERRANGE: u32 = 1 << 3;

/// The flags that take trust away, named or not.
pub const SENSOR_SAMPLE_DISTRUST: u32 = 0xFFFF;

/// Whether a reader may act on a sample with `flags`: none takes trust away but
/// the ones it `handles`.
pub const fn sample_is_sound(flags: u32, handles: u32) -> bool {
    flags & SENSOR_SAMPLE_DISTRUST & !handles == 0
}

/// Whether a sample acquired at `acq_ns` is still usable at `now_ns`: the
/// staleness rule every consumer of a stamp applies. `0` (unknown) is never
/// fresh; a stamp from the future (a clock that is not the same as the
/// reader's) is not either. Strictly less than `max_age_ns`.
pub const fn sample_is_fresh_ns(acq_ns: u64, now_ns: u64, max_age_ns: u64) -> bool {
    acq_ns != 0 && acq_ns <= now_ns && now_ns - acq_ns < max_age_ns
}

/// Encoder counts and their derived odometry have no reading until the first integration tick.
pub fn wheel_reading(reading: ((i64, i64), u64)) -> Option<((i64, i64), u64)> {
    (reading.1 != 0).then_some(reading)
}

/// What a channel of a sensor's record measures. Each number names a physical
/// quantity and fixes its base unit; the channel's own scale, a fraction, takes
/// a raw value to it, so two parts that count in different steps need one
/// number. Numbers are only appended. 0 is no quantity.
pub mod quantity {
    /// Metres per second squared.
    pub const ACCELERATION: u16 = 1;
    /// Degrees per second.
    pub const ANGULAR_RATE: u16 = 2;
    /// Metres.
    pub const DISTANCE: u16 = 3;
    /// Degrees.
    pub const ANGLE: u16 = 4;
    /// A plain count.
    pub const COUNT: u16 = 5;
    /// Volts.
    pub const VOLTAGE: u16 = 6;
    /// Amperes.
    pub const CURRENT: u16 = 7;
    /// Ampere hours.
    pub const CHARGE: u16 = 8;
    /// A fraction of one.
    pub const RATIO: u16 = 9;
    /// Degrees Celsius.
    pub const TEMPERATURE: u16 = 10;
    /// Degrees of latitude or longitude.
    pub const COORDINATE: u16 = 11;
    /// One meaning per bit, given by the sensor.
    pub const FLAGS: u16 = 12;
    /// A record its own interface describes (a frame, a scan).
    pub const OPAQUE: u16 = 13;
}

/// The record of a power monitor, little-endian: what was measured, and no
/// judgement of it (the capacity of a pack and what to do at a level belong to
/// whoever knows the pack).
pub mod power_record {
    /// `u32`, millivolts at the bus.
    pub const VOLTAGE_MV: usize = 0;
    /// `i32`, milliamps: positive from the source into the load, negative into
    /// the source (a pack that charges, a motor that brakes).
    pub const CURRENT_MA: usize = 4;
    /// `i32`, milliamp hours: the current over time since the count began, net,
    /// with its sign.
    pub const CHARGE_MAH: usize = 8;
    /// `u32`: which count [`CHARGE_MAH`] is, the monotonic millisecond it began
    /// in. Another value is a count that began again from 0 (the driver
    /// restarted), never charge that came back.
    pub const EPOCH: usize = 12;
    /// `u8`, `STATUS_*`; the bytes behind it are 0.
    pub const STATUS: usize = 16;
    /// Bytes of the record.
    pub const BYTES: usize = 20;

    /// The current was over the part's range. [`CURRENT_MA`] is the end of the
    /// range, so the true one is at least that, and [`CHARGE_MAH`] counts the
    /// interval at it: from here the count is a lower bound of what was drawn.
    /// The sample carries [`SENSOR_SAMPLE_FLAG_OVERRANGE`](super::SENSOR_SAMPLE_FLAG_OVERRANGE).
    pub const STATUS_OVERRANGE: u8 = 1 << 0;
}

/// Periods of a stream a sample may be old before a reader treats it as
/// stale: a producer that missed a few is late, one that stopped is gone.
pub const STALE_PERIODS: u64 = 5;

/// How old a sample of a stream published `rate_hz` times a second may be
/// before it is stale: [`STALE_PERIODS`] of its period, and never less than
/// `floor_ns` (a reader's own tolerance for scheduling hiccups). A stream with
/// no rate (0) is bounded by the floor alone.
pub const fn max_age_ns(rate_hz: u32, floor_ns: u64) -> u64 {
    let periods = if rate_hz == 0 { 0 } else { STALE_PERIODS * 1_000_000_000 / rate_hz as u64 };
    if periods > floor_ns { periods } else { floor_ns }
}
