// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! INA219 current and voltage monitor: the chip logic, for either placement.
//!
//! No syscalls and no statics. The bus is the kit's I2C device and the time
//! is an argument, so each host owns its one instance.
//!
//! Where it is and what its shunt is come from the board's `[sensor.NAME]` row. Registers, all 16-bit big-endian: config
//! (0x00), shunt voltage (0x01), bus voltage (0x02), power (0x03), current
//! (0x04), calibration (0x05).

pub use crate::board::{INA219_POLL_HZ, POWER_DATA_SIZE};
use azos_devif::i2c::{chip::INA219, Row};
use azos_devif::powermon::Record;

const REG_CONFIG: u8 = 0x00;
const REG_BUS_VOLTAGE: u8 = 0x02;
const REG_CURRENT: u8 = 0x04;
const REG_CALIBRATION: u8 = 0x05;

/// Bus voltage register, bit 1: a conversion has finished since the configuration was written.
const CNVR: u16 = 1 << 1;
/// Bus voltage register, bit 0: the current is over the range the calibration gives it.
const OVF: u16 = 1 << 0;

/// Set the 32 V range, +-320 mV shunt, 12-bit resolution, and continuous conversion.
const CONFIG_DEFAULT: u16 = 0x399F;

/// What turns the shunt voltage into a current.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Calibration {
    register: u16,
    /// Microamps of one count of the current register.
    lsb_ua: u32,
}

impl Calibration {
    /// For a shunt of `shunt_uohm` that carries at most `max_current_ma`. The count is the smallest that holds the current in
    /// 15 bits, rounded up to one significant digit as the data sheet advises. `None` when the 16-bit register cannot hold
    /// the result, 0.04096 / (count x shunt).
    pub const fn of(shunt_uohm: u32, max_current_ma: u32) -> Option<Calibration> {
        let least_ua = (max_current_ma as u64 * 1000).div_ceil(1 << 15);
        // The limit keeps a full-scale count within an i32 of milliamps.
        if shunt_uohm == 0 || least_ua == 0 || max_current_ma > i32::MAX as u32 / 4 {
            return None;
        }
        let mut unit = 1;
        while least_ua.div_ceil(unit) > 10 {
            unit *= 10;
        }
        let lsb_ua = least_ua.div_ceil(unit) * unit;
        // Bit 0 of the register is not writable.
        let register = 40_960_000_000 / (lsb_ua * shunt_uohm as u64) & !1;
        if register == 0 || register > u16::MAX as u64 {
            return None;
        }
        Some(Calibration { register: register as u16, lsb_ua: lsb_ua as u32 })
    }

    /// From the device's row. `None` when the row is another part's or its shunt fits no calibration.
    pub fn of_row(row: &Row) -> Option<Calibration> {
        if row.chip != INA219 {
            return None;
        }
        Calibration::of(row.shunt_uohm, row.max_current_ma)
    }

    /// The current register when the shunt voltage is at the end of its range (320 mV), where the part holds it however much
    /// more flows; the end of the register when that comes first.
    fn full_scale(&self) -> i32 {
        (32_000 * i32::from(self.register) / 4096).min(i32::from(i16::MAX))
    }

    fn current_ma(&self, counts: i32) -> i32 {
        (i64::from(counts) * i64::from(self.lsb_ua) / 1000) as i32
    }
}

/// Microseconds in an hour, so milliamp-microseconds divide into milliamp-hours.
const US_PER_HOUR: i64 = 3_600_000_000;

pub use azos_drvkit::I2cDev as Bus;

/// One monitor's state. It is `Copy` so a host can publish a snapshot and not hold a lock across a device access.
#[derive(Clone, Copy)]
pub struct Ina219 {
    cal: Calibration,
    initialized: bool,
    voltage_mv: u32,
    /// Positive from the source into the load.
    current_ma: i32,
    overrange: bool,
    /// Net milliamp-microseconds since the first sample: current times the gap
    /// since the previous published sample. Dividing each sample would truncate to zero.
    charge_ma_us: i64,
    /// The millisecond of the first sample: tells this count from the one a restarted host begins.
    epoch: u32,
    /// Clock of the last published sample, in microseconds. `None` before the first, which adds no charge.
    last_sample_us: Option<u64>,
    sample_count: u32,
    /// Transfers that did not deliver a whole register. With `sample_count`
    /// it says whether the published sample is fresh or only the last one.
    read_failures: u32,
}

impl Ina219 {
    /// The chip has not been configured.
    pub const fn new(cal: Calibration) -> Self {
        Ina219 {
            cal,
            initialized: false,
            voltage_mv: 0,
            current_ma: 0,
            overrange: false,
            charge_ma_us: 0,
            epoch: 0,
            last_sample_us: None,
            sample_count: 0,
            read_failures: 0,
        }
    }

    /// Write calibration and configuration. Ready only when both writes were
    /// accepted, so a chip that is not there stays unconfigured and [`Ina219::read_power`] reports no data.
    pub fn init<B: Bus>(&mut self, bus: &mut B) -> bool {
        let c = self.cal.register.to_be_bytes();
        let f = CONFIG_DEFAULT.to_be_bytes();
        let ok = bus.write(&[REG_CALIBRATION, c[0], c[1]])
            && bus.write(&[REG_CONFIG, f[0], f[1]]);
        self.initialized = ok;
        ok
    }

    /// Whether both the calibration and the configuration writes were accepted.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Read bus voltage and current at `now_us` (the monotonic clock) and add this current times the gap since the previous
    /// published sample to the charge. A failed transfer publishes nothing, so the next sample covers the whole gap; a gap
    /// that ends over the range counts at the end of it, the least that can have flowed. Voltage first: a dead bus costs
    /// one failed transfer per poll, not two.
    pub fn poll<B: Bus>(&mut self, bus: &mut B, now_us: u64) {
        if !self.initialized {
            return;
        }
        let Some(raw_v) = self.read_register(bus, REG_BUS_VOLTAGE) else { return };
        if raw_v & CNVR == 0 {
            return;
        }
        let Some(raw_i) = self.read_register(bus, REG_CURRENT) else { return };
        let raw_i = i32::from(raw_i as i16);
        let full = self.cal.full_scale();
        self.overrange = raw_v & OVF != 0 || raw_i.abs() >= full;
        // Bus voltage: bits [15:3] x 4 mV.
        self.voltage_mv = (raw_v >> 3) as u32 * 4;
        // A register that overflowed has no sign to believe: out of the pack is the safe one.
        self.current_ma = self.cal.current_ma(if raw_v & OVF != 0 { full } else { raw_i.clamp(-full, full) });

        match self.last_sample_us {
            Some(prev_us) => {
                let dt_us = i64::try_from(now_us.saturating_sub(prev_us)).unwrap_or(i64::MAX);
                self.charge_ma_us = self.charge_ma_us.saturating_add((self.current_ma as i64).saturating_mul(dt_us));
            }
            None => self.epoch = (now_us / 1_000) as u32,
        }
        self.last_sample_us = Some(now_us);
        self.sample_count = self.sample_count.wrapping_add(1);
    }

    fn read_register<B: Bus>(&mut self, bus: &mut B, reg: u8) -> Option<u16> {
        let mut buf = [0u8; 2];
        if !bus.read(reg, &mut buf) {
            self.read_failures = self.read_failures.wrapping_add(1);
            return None;
        }
        Some(u16::from_be_bytes(buf))
    }

    /// How many samples have been published.
    pub fn sample_count(&self) -> u32 {
        self.sample_count
    }
    /// How many register transfers failed.
    pub fn read_failures(&self) -> u32 {
        self.read_failures
    }
    /// Last published bus voltage, in millivolts.
    pub fn voltage_mv(&self) -> u32 {
        self.voltage_mv
    }
    /// Last published current, in milliamps, positive into the load.
    pub fn current_ma(&self) -> i32 {
        self.current_ma
    }
    /// Net charge since the first sample, in milliamp-microseconds.
    pub fn charge_ma_us(&self) -> i64 {
        self.charge_ma_us
    }
    /// Net milliamp-hours since the first sample.
    pub fn charge_mah(&self) -> i32 {
        (self.charge_ma_us / US_PER_HOUR).clamp(i32::MIN as i64, i32::MAX as i64) as i32
    }

    /// Write the last sampled power record. Return zero if the
    /// chip is unconfigured, the first sample is pending, or the buffer is too short.
    pub fn read_power(&self, buf: &mut [u8]) -> usize {
        if buf.len() < POWER_DATA_SIZE || !self.initialized || self.last_sample_us.is_none() {
            return 0;
        }
        let rec = Record {
            voltage_mv: self.voltage_mv,
            current_ma: self.current_ma,
            charge_mah: self.charge_mah(),
            epoch: self.epoch,
            overrange: self.overrange,
        };
        buf[..POWER_DATA_SIZE].copy_from_slice(&rec.encode());
        POWER_DATA_SIZE
    }
}
