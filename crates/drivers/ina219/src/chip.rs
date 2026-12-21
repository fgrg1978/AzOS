// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! INA219 current and voltage monitor: the chip logic, for either placement.
//!
//! No syscalls and no statics. The bus is the kit's I2C device and the time
//! is an argument, so each host owns its one instance.
//!
//! Address 0x40 (A0 = A1 = GND). Registers, all 16-bit big-endian: config
//! (0x00), shunt voltage (0x01), bus voltage (0x02), power (0x03), current
//! (0x04), calibration (0x05).

pub use crate::board::{INA219_ADDR, INA219_BUS, INA219_POLL_HZ, POWER_DATA_SIZE};


const REG_CONFIG: u8 = 0x00;
const REG_BUS_VOLTAGE: u8 = 0x02;
const REG_CURRENT: u8 = 0x04;
const REG_CALIBRATION: u8 = 0x05;

/// Set the 32 V range, +-320 mV shunt, 12-bit resolution, and continuous conversion.
const CONFIG_DEFAULT: u16 = 0x399F;
/// Cal = 0.04096 / (current_lsb x R_shunt); 100 mOhm shunt, 0.1 mA LSB.
const CALIBRATION: u16 = 4096;

/// A voltage drop greater than this many millivolts counts as a sag.
pub const VOLTAGE_SAG_THRESHOLD_MV: u16 = 500;
/// Nominal battery capacity in milliamp-hours, for a 2S3P pack.
pub const BATTERY_NOMINAL_MAH: u32 = 3600;

/// Microseconds in an hour, so milliamp-microseconds divide into milliamp-hours.
const US_PER_HOUR: u64 = 3_600_000_000;

/// Warning level, as a percentage of nominal capacity.
pub const FAILSAFE_WARNING_PCT: u8 = 25;
/// Return-to-launch level, as a percentage of nominal capacity.
pub const FAILSAFE_RTL_PCT: u8 = 15;
/// Land level, as a percentage of nominal capacity.
pub const FAILSAFE_LAND_PCT: u8 = 10;
/// Kill level, as a percentage of nominal capacity.
pub const FAILSAFE_KILL_PCT: u8 = 5;


/// The kit's I2C device, which does the write and the read this chip needs.
pub use azos_drvkit::I2cDev as Bus;

/// One monitor's state. It is `Copy` so a host can publish a snapshot and not hold a lock across a device access.
#[derive(Clone, Copy)]
pub struct Ina219 {
    initialized: bool,
    voltage_mv: u16,
    current_ma: u16,
    /// Milliamp-microseconds since the first sample: current times the gap
    /// since the previous published sample. Dividing each sample would truncate to zero.
    charge_ma_us: u64,
    /// Clock of the last published sample, in microseconds. `None` before the first, which adds no charge.
    last_sample_us: Option<u64>,
    prev_voltage_mv: u16,
    sag: bool,
    sample_count: u32,
    /// Transfers that did not deliver a whole register. With `sample_count`
    /// it says whether the published sample is fresh or only the last one.
    read_failures: u32,
}

impl Ina219 {
    /// The chip has not been configured.
    pub const fn new() -> Self {
        Ina219 {
            initialized: false,
            voltage_mv: 0,
            current_ma: 0,
            charge_ma_us: 0,
            last_sample_us: None,
            prev_voltage_mv: 0,
            sag: false,
            sample_count: 0,
            read_failures: 0,
        }
    }

    /// Write calibration and configuration. Ready only when both writes were
    /// accepted, so a chip that is not there stays unconfigured and [`Ina219::read_power`] reports no data.
    pub fn init<B: Bus>(&mut self, bus: &mut B) -> bool {
        let c = CALIBRATION.to_be_bytes();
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

    /// Read bus voltage and current at `now_us` (the monotonic clock), then update charge and sag.
    /// Charge grows by this sample's current times the gap since the previous
    /// published sample (a late wake-up, a park cut short, or failed reads).
    /// A clock that went backwards adds nothing. Both registers or neither: a
    /// failed transfer publishes nothing, does not advance `sample_count` or
    /// the sample time, and counts one failure, so the next sample covers the
    /// whole gap. Voltage is read first, so a dead bus costs one failed
    /// transfer per poll, not two.
    pub fn poll<B: Bus>(&mut self, bus: &mut B, now_us: u64) {
        if !self.initialized {
            return;
        }
        let Some(raw_v) = self.read_register(bus, REG_BUS_VOLTAGE) else { return };
        let Some(raw_i) = self.read_register(bus, REG_CURRENT) else { return };
        // Bus voltage: bits [15:3] x 4 mV.
        let voltage_mv = ((raw_v >> 3) as u32 * 4) as u16;
        // Current in 0.1 mA units (from the calibration).
        let current_ma = raw_i / 10;

        let prev = self.prev_voltage_mv;
        self.sag = prev > 0 && (voltage_mv as u32) + (VOLTAGE_SAG_THRESHOLD_MV as u32) < prev as u32;
        self.prev_voltage_mv = voltage_mv;
        if let Some(prev_us) = self.last_sample_us {
            let dt_us = now_us.saturating_sub(prev_us);
            self.charge_ma_us = self.charge_ma_us.saturating_add((current_ma as u64).saturating_mul(dt_us));
        }
        self.last_sample_us = Some(now_us);
        self.voltage_mv = voltage_mv;
        self.current_ma = current_ma;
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
    pub fn voltage_mv(&self) -> u16 {
        self.voltage_mv
    }
    /// Last published current, in milliamps.
    pub fn current_ma(&self) -> u16 {
        self.current_ma
    }
    /// Charge since the first sample, in milliamp-microseconds.
    pub fn charge_ma_us(&self) -> u64 {
        self.charge_ma_us
    }
    /// Milliamp-hours consumed since the first sample.
    pub fn mah_used(&self) -> u32 {
        (self.charge_ma_us / US_PER_HOUR).min(u32::MAX as u64) as u32
    }
    /// Remaining capacity, as a percentage of nominal.
    pub fn capacity_pct(&self) -> u8 {
        let used = self.mah_used();
        if used >= BATTERY_NOMINAL_MAH {
            return 0;
        }
        (((BATTERY_NOMINAL_MAH - used) * 100) / BATTERY_NOMINAL_MAH) as u8
    }
    /// Whether the last published sample was a sag.
    pub fn sag_detected(&self) -> bool {
        self.sag
    }
    /// Returns 0 when ok, 1 at warning, 2 at return-to-launch, 3 at land, and 4 at kill.
    pub fn failsafe_level(&self) -> u8 {
        let pct = self.capacity_pct();
        if pct <= FAILSAFE_KILL_PCT { 4 }
        else if pct <= FAILSAFE_LAND_PCT { 3 }
        else if pct <= FAILSAFE_RTL_PCT { 2 }
        else if pct <= FAILSAFE_WARNING_PCT { 1 }
        else { 0 }
    }

    /// Write the last sampled `SENSOR_TYPE_POWER` record. Return zero if the
    /// chip is unconfigured, the first sample is pending, or the buffer is too short.
    pub fn read_power(&self, buf: &mut [u8]) -> usize {
        if buf.len() < POWER_DATA_SIZE || !self.initialized || self.last_sample_us.is_none() {
            return 0;
        }
        buf[0..2].copy_from_slice(&self.voltage_mv.to_le_bytes());
        buf[2..4].copy_from_slice(&self.current_ma.to_le_bytes());
        buf[4..8].copy_from_slice(&self.mah_used().to_le_bytes());
        buf[8] = self.capacity_pct();
        buf[9] = self.sag as u8;
        buf[10] = self.failsafe_level();
        buf[11] = 0;
        POWER_DATA_SIZE
    }
}
