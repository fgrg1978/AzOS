// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A sensor is channels plus a stream, an on-demand read, or a record that is not a sample.
//! [`Sensor::producer`] returns the one writer once. Publish leaves preemption on: with two slots or more no reader waits for a store in progress.

use crate::instances::{Instances, Lease, RegisterError};
pub use azos_devif::sensor::instance;
pub use azos_devif::sensor::Sample;
use azos_rings::{Log, Next, Reader, Writer};

pub const STREAM_DEPTH: usize = azos_limits::SENSOR_STREAM_DEPTH as usize;

/// All zero, so a `static` of it is `.bss`. A field of [`Sensor`] would not be zero and would land the log in `.data`.
pub type Stream = Log<Sample, STREAM_DEPTH>;

pub const fn stream() -> Stream {
    Log::new(Sample::EMPTY)
}

pub const INSTANCES: usize = azos_limits::SENSOR_INSTANCES as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quantity {
    Acceleration,
    AngularRate,
    Distance,
    Angle,
    Count,
    Voltage,
    Current,
    Charge,
    Ratio,
    Temperature,
    Coordinate,
    Flags,
    /// A record that is not a sample: a frame or a scan.
    Image,
}

impl Quantity {
    /// `azos_abi::sensor_sample::quantity`.
    pub const fn number(self) -> u16 {
        use azos_abi::sensor_sample::quantity as q;
        match self {
            Quantity::Acceleration => q::ACCELERATION,
            Quantity::AngularRate => q::ANGULAR_RATE,
            Quantity::Distance => q::DISTANCE,
            Quantity::Angle => q::ANGLE,
            Quantity::Count => q::COUNT,
            Quantity::Voltage => q::VOLTAGE,
            Quantity::Current => q::CURRENT,
            Quantity::Charge => q::CHARGE,
            Quantity::Ratio => q::RATIO,
            Quantity::Temperature => q::TEMPERATURE,
            Quantity::Coordinate => q::COORDINATE,
            Quantity::Flags => q::FLAGS,
            Quantity::Image => q::OPAQUE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    MilliG,
    MilliDegPerSec,
    Millimeter,
    CentiDegree,
    Ticks,
    MilliVolt,
    MilliAmp,
    MilliAmpHour,
    Percent,
    DegreeE7,
    MilliDegC,
    CentiDegC,
    Bits,
    None,
}

impl Unit {
    /// The fraction that takes a value to its quantity's base unit. A standard gravity is 9.80665 m/s^2 by definition, so
    /// a milli-g is exact.
    pub const fn scale(self) -> (i32, i32) {
        match self {
            Unit::MilliG => (980_665, 100_000_000),
            Unit::MilliDegPerSec | Unit::Millimeter | Unit::MilliVolt | Unit::MilliAmp | Unit::MilliAmpHour | Unit::MilliDegC => (1, 1_000),
            Unit::CentiDegree | Unit::CentiDegC | Unit::Percent => (1, 100),
            Unit::DegreeE7 => (1, 10_000_000),
            Unit::Ticks | Unit::Bits | Unit::None => (1, 1),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    pub quantity: Quantity,
    pub unit: Unit,
    /// Bytes of the record the value takes: 1, 2, 4 or 8.
    pub width: u8,
    pub signed: bool,
    /// The values the part can measure. A reading outside is not one.
    pub min: i64,
    pub max: i64,
    /// Samples per second the sensor is acquired at; 0 = when asked.
    pub rate_hz: u32,
}

impl Channel {
    pub const fn new(quantity: Quantity, unit: Unit, width: u8, signed: bool, min: i64, max: i64, rate_hz: u32) -> Self {
        Channel { quantity, unit, width, signed, min, max, rate_hz }
    }

    pub const fn admits(&self, v: i64) -> bool {
        self.min <= v && v <= self.max
    }

    /// The channel as the `Sensor` interface describes it.
    pub const fn describe(&self) -> azos_devif::sensor::Channel {
        let (num, den) = self.unit.scale();
        azos_devif::sensor::Channel {
            quantity: self.quantity.number(),
            width: self.width,
            signed: self.signed,
            rate_hz: self.rate_hz,
            num,
            den,
            min: self.min,
            max: self.max,
        }
    }
}

/// Channel `idx` of `sample`, laid out as `chans` say. `None` when the record does not reach it.
pub fn value(chans: &[Channel], sample: &Sample, idx: usize) -> Option<i64> {
    let ch = chans.get(idx)?;
    let off: usize = chans[..idx].iter().map(|c| c.width as usize).sum();
    let mut all = [0u8; azos_devif::sensor::SAMPLE_BYTES];
    let len = sample.copy_to(&mut all);
    azos_devif::sensor::raw_value(all[..len].get(off..off + ch.width as usize)?, ch.signed)
}

/// A sample of `vals` in channel order, each little-endian and as wide as its channel (the inverse of [`value`]).
pub fn pack(chans: &[Channel], vals: &[i64], flags: u32, acq_ns: u64) -> Sample {
    let mut rec = [0u8; azos_devif::sensor::SAMPLE_BYTES];
    let mut off = 0;
    for (c, v) in chans.iter().zip(vals) {
        let w = c.width as usize;
        if off + w > rec.len() {
            break;
        }
        rec[off..off + w].copy_from_slice(&v.to_le_bytes()[..w]);
        off += w;
    }
    Sample::new(&rec[..off], flags, acq_ns)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Nothing yet: no producer has published, or the device has no reading.
    NotReady,
    Unsupported,
    /// The device or its transport failed, or delivered a value its channel cannot hold.
    Io,
}

pub trait SensorChip: Sync {
    fn read(&self) -> Result<Sample, ReadError>;
    /// Whether [`read`](Self::read) may sleep.
    /// `false` only for bounded register access or a copy, so an io_ring pass can serve that sensor (`OP_CALL`).
    /// A sensor that may sleep is reached through the typed call.
    fn may_sleep(&self) -> bool;
}

#[derive(Clone, Copy)]
pub enum Source {
    Stream(&'static Stream),
    Chip(&'static dyn SensorChip),
    Unsupported,
}

pub struct Sensor {
    channels: &'static [Channel],
    source: Source,
}

impl Sensor {
    pub const fn new(channels: &'static [Channel], source: Source) -> Self {
        Sensor { channels, source }
    }

    pub const fn channels(&self) -> &'static [Channel] {
        self.channels
    }

    pub fn pack(&self, vals: &[i64], flags: u32, acq_ns: u64) -> Sample {
        pack(self.channels, vals, flags, acq_ns)
    }

    pub fn source(&self) -> Source {
        self.source
    }

    pub fn may_sleep(&self) -> bool {
        match self.source {
            Source::Chip(c) => c.may_sleep(),
            Source::Stream(_) | Source::Unsupported => false,
        }
    }

    pub fn stream(&self) -> Option<&'static Stream> {
        match self.source {
            Source::Stream(s) => Some(s),
            Source::Chip(_) | Source::Unsupported => None,
        }
    }

    /// The one writer. `None` when it is already out, or the sensor has no stream.
    pub fn producer(&self) -> Option<Producer<'static>> {
        self.stream()?.writer().map(|w| Producer { w, published: 0 })
    }

    pub fn published(&self) -> u64 {
        self.stream().map_or(0, |s| s.head())
    }

    /// The newest sample, or `None` before the first and for a sensor with no stream.
    pub fn latest(&self) -> Option<Sample> {
        let (seq, s) = self.stream()?.latest();
        (seq != 0).then_some(s)
    }

    /// A reader of samples published from now on. `None` when the sensor has no stream.
    pub fn cursor(&self) -> Option<Cursor<'static>> {
        Some(Cursor { r: self.stream()?.reader(), delivered: 0, overrun: 0 })
    }

    pub fn read(&self) -> Result<Sample, ReadError> {
        match self.source {
            Source::Stream(_) => self.latest().ok_or(ReadError::NotReady),
            Source::Chip(c) => c.read(),
            Source::Unsupported => Err(ReadError::Unsupported),
        }
    }
}

/// The only handle that publishes into a sensor's stream. Not `Clone`.
pub struct Producer<'a> {
    w: Writer<'a, Sample, STREAM_DEPTH>,
    published: u64,
}

impl Producer<'_> {
    /// Publish one acquisition. Never waits. Returns the sample's number.
    #[cfg(not(feature = "sensor-drop-canary"))]
    pub fn publish(&mut self, s: Sample) -> u64 {
        self.published += 1;
        self.w.publish(s)
    }

    /// Canary: every 10th sample is dropped before it reaches the stream.
    #[cfg(feature = "sensor-drop-canary")]
    pub fn publish(&mut self, s: Sample) -> u64 {
        self.published += 1;
        if self.published % 10 == 0 {
            return self.w.head();
        }
        self.w.publish(s)
    }

    pub fn acquired(&self) -> u64 {
        self.published
    }
}

pub struct Cursor<'a> {
    r: Reader<'a, Sample, STREAM_DEPTH>,
    delivered: u64,
    overrun: u64,
}

impl Cursor<'_> {
    /// The next sample this reader has not seen.
    /// Past the stream's depth, jump to the oldest retained sample and add the gap to [`overrun`](Self::overrun).
    pub fn next(&mut self) -> Option<Sample> {
        loop {
            match self.r.next() {
                Next::Item(s) => {
                    self.delivered += 1;
                    return Some(s);
                }
                Next::Empty => return None,
                Next::Overrun(n) => self.overrun += n,
            }
        }
    }

    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    pub fn overrun(&self) -> u64 {
        self.overrun
    }
}

static SENSORS: Instances<Sensor, INSTANCES> = Instances::empty();

/// Sensor `n`, if one is registered, held for the read while the lease lives.
pub fn get(n: u32) -> Option<Lease<'static, Sensor>> {
    SENSORS.get(n)
}

/// Register the board's sensors as a consecutive run, or none. Returns the first instance number.
pub fn register_boards(sensors: &[&'static Sensor]) -> Result<u32, RegisterError> {
    SENSORS.register_boards(sensors)
}

/// Reserve the topology's sensor endpoint numbers before any sensor registers, so a temperature sensor cannot take one when the producer is absent.
pub fn reserve_board_block() -> Result<(), RegisterError> {
    SENSORS.reserve_boards(instance::COUNT)
}

pub fn attach_board(n: u32, sensor: &'static Sensor) -> Result<(), RegisterError> {
    SENSORS.attach_board(n, sensor)
}

const _: () = assert!(INSTANCES >= instance::COUNT, "Kconfig SENSOR_INSTANCES is below the board's own sensors");
const _: () = assert!(INSTANCES <= azos_devif::sensor::INSTANCES_MAX as usize, "Kconfig SENSOR_INSTANCES is past what a topology can name");

/// Thermal-zone temperature in milli-degrees Celsius, wider than any part can measure.
/// A reading past the range is a transport fault, not a temperature to act on.
pub static TEMPERATURE_CHANNELS: [Channel; 1] =
    [Channel::new(Quantity::Temperature, Unit::MilliDegC, 4, true, -100_000, 300_000, 0)];

/// A thermal sample, milli-degrees Celsius.
pub fn temperature_sample(mdeg: i32, acq_ns: u64) -> Sample {
    pack(&TEMPERATURE_CHANNELS, &[mdeg as i64], 0, acq_ns)
}

/// The channels of `azos_abi::sensor_sample::power_record`: voltage, current into the load, net charge, the count it belongs
/// to, status.
pub static POWER_CHANNELS: [Channel; 5] = [
    Channel::new(Quantity::Voltage, Unit::MilliVolt, 4, false, 0, u32::MAX as i64, 0),
    Channel::new(Quantity::Current, Unit::MilliAmp, 4, true, i32::MIN as i64, i32::MAX as i64, 0),
    Channel::new(Quantity::Charge, Unit::MilliAmpHour, 4, true, i32::MIN as i64, i32::MAX as i64, 0),
    Channel::new(Quantity::Count, Unit::None, 4, false, 0, u32::MAX as i64, 0),
    Channel::new(Quantity::Flags, Unit::Bits, 1, false, 0, 1, 0),
];

/// Temperature from sensor `n`, milli-degrees Celsius. The first channel must be that unit and admit the value.
/// A reading outside the channel is `Io`, not a temperature. An unregistered sensor is [`ReadError::NotReady`].
pub fn temperature_mdeg(n: u32) -> Result<i32, ReadError> {
    let s = get(n).ok_or(ReadError::NotReady)?;
    let ch = *s.channels().first().ok_or(ReadError::Unsupported)?;
    if ch.quantity != Quantity::Temperature || ch.unit != Unit::MilliDegC {
        return Err(ReadError::Unsupported);
    }
    let sample = s.read()?;
    let v = value(s.channels(), &sample, 0).ok_or(ReadError::NotReady)?;
    if !ch.admits(v) {
        return Err(ReadError::Io);
    }
    i32::try_from(v).map_err(|_| ReadError::Io)
}
