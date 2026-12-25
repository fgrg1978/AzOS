// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! BMP280 logic over an [`I2cCall`]. No statics, no clock, no kernel function.
//! The host owns the bus, the acquisition stamp and the calibration it keeps between reads.

use azos_devif::i2c::{read_regs, write_bytes};
use azos_devif::I2cCall;

/// The chip's default 7-bit address (SDO low).
pub const BMP280_ADDR: u8 = 0x76;

const REG_CHIP_ID: u8 = 0xD0;
const REG_CTRL_MEAS: u8 = 0xF4;
const REG_CONFIG: u8 = 0xF5;
const REG_PRESS_MSB: u8 = 0xF7; // 6 bytes: pressure(3) + temperature(3)
const REG_CALIB_00: u8 = 0x88; // 26 bytes of calibration data
const REG_STATUS: u8 = 0xF3; // bit 3 = "measuring", bit 0 = "im_update"

/// osrs_t x2, osrs_p x16, forced mode: triggers one measurement.
const CTRL_MEAS_FORCED: u8 = 0x55;

/// Poll ceiling for a forced conversion (worst case ~40ms at osrs_t=x2 + osrs_p=x16), not a timed guarantee.
/// If "measuring" never clears (wedged), the read fails: the registers hold the conversion before it.
pub const MEASURING_POLL_MAX_ITERS: u32 = 1000;

pub const BURST_LEN: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaroData {
    /// Pressure in Pascals (e.g. 101325 = 1013.25 hPa = standard atmosphere).
    pub pressure_pa: u32,
    /// Temperature in centi-degrees Celsius (e.g. 2530 = 25.30 C).
    pub temp_cdeg: i32,
}

/// Calibration coefficients from the chip's NVM (trimming parameters).
#[derive(Clone, Copy)]
pub struct Calib {
    dig_t1: u16,
    dig_t2: i16,
    dig_t3: i16,
    dig_p1: u16,
    dig_p2: i16,
    dig_p3: i16,
    dig_p4: i16,
    dig_p5: i16,
    dig_p6: i16,
    dig_p7: i16,
    dig_p8: i16,
    dig_p9: i16,
}

impl Calib {
    /// Before the chip's own coefficients.
    pub const ZERO: Calib = Calib {
        dig_t1: 0, dig_t2: 0, dig_t3: 0,
        dig_p1: 0, dig_p2: 0, dig_p3: 0, dig_p4: 0, dig_p5: 0,
        dig_p6: 0, dig_p7: 0, dig_p8: 0, dig_p9: 0,
    };

    /// The 26 bytes from register `0x88`.
    pub fn from_nvm(cal: &[u8; 26]) -> Calib {
        let u16le = |i: usize| -> u16 { cal[i] as u16 | (cal[i + 1] as u16) << 8 };
        let i16le = |i: usize| -> i16 { u16le(i) as i16 };
        Calib {
            dig_t1: u16le(0),
            dig_t2: i16le(2),
            dig_t3: i16le(4),
            dig_p1: u16le(6),
            dig_p2: i16le(8),
            dig_p3: i16le(10),
            dig_p4: i16le(12),
            dig_p5: i16le(14),
            dig_p6: i16le(16),
            dig_p7: i16le(18),
            dig_p8: i16le(20),
            dig_p9: i16le(22),
        }
    }
}

/// Why [`Bmp280::probe`] did not leave the chip configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// The chip id could not be read.
    NotFound,
    WrongId(u8),
    /// The calibration block could not be read.
    Calibration,
    /// A configuration register refused its write.
    Write(&'static str),
}

pub struct Bmp280<B: I2cCall> {
    bus: B,
    cal: Calib,
}

impl<B: I2cCall> Bmp280<B> {
    pub fn with_calibration(bus: B, cal: Calib) -> Self {
        Bmp280 { bus, cal }
    }

    /// BMP280 is id 0x58, BME280 is 0x60. `CONFIG` 0x00 is no filter, then forced mode. The id comes back with the chip.
    pub fn probe(mut bus: B) -> Result<(Self, u8), InitError> {
        let mut id = [0u8; 1];
        read_regs(&mut bus, REG_CHIP_ID, &mut id).map_err(|_| InitError::NotFound)?;
        if id[0] != 0x58 && id[0] != 0x60 {
            return Err(InitError::WrongId(id[0]));
        }
        let mut nvm = [0u8; 26];
        read_regs(&mut bus, REG_CALIB_00, &mut nvm).map_err(|_| InitError::Calibration)?;
        write_bytes(&mut bus, &[REG_CONFIG, 0x00]).map_err(|_| InitError::Write("CONFIG"))?;
        write_bytes(&mut bus, &[REG_CTRL_MEAS, CTRL_MEAS_FORCED]).map_err(|_| InitError::Write("CTRL_MEAS"))?;
        Ok((Bmp280 { bus, cal: Calib::from_nvm(&nvm) }, id[0]))
    }

    pub fn calibration(&self) -> Calib {
        self.cal
    }

    /// Forced measurement, then the data burst. A failed trigger leaves the previous
    /// conversion in the registers, so the error is that transfer's outcome code; so does a
    /// measurement that never ends, which is a `FAULT`.
    pub fn read_raw(&mut self) -> Result<[u8; BURST_LEN], u32> {
        write_bytes(&mut self.bus, &[REG_CTRL_MEAS, CTRL_MEAS_FORCED])?;
        let mut status = [0u8; 1];
        let mut polls = 0;
        loop {
            read_regs(&mut self.bus, REG_STATUS, &mut status)?;
            if status[0] & 0x08 == 0 {
                break;
            }
            polls += 1;
            if polls == MEASURING_POLL_MAX_ITERS {
                return Err(azos_devif::outcome::FAULT);
            }
        }
        let mut raw = [0u8; BURST_LEN];
        read_regs(&mut self.bus, REG_PRESS_MSB, &mut raw)?;
        Ok(raw)
    }
}

/// The pressures the part measures: 300 to 1100 hPa.
pub const PRESSURE_PA: core::ops::RangeInclusive<u32> = 30_000..=110_000;

/// Why a conversion is not a reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The compensation has no answer: the coefficients are not a BMP280's.
    Calibration,
    /// The pressure, in pascals, is outside [`PRESSURE_PA`].
    OutOfRange(i64),
}

/// Integer compensation from the BMP280 datasheet (section 4.2.3).
pub fn compensate(cal: &Calib, raw: &[u8; BURST_LEN]) -> Result<BaroData, Fault> {
    let adc_p = ((raw[0] as i32) << 12) | ((raw[1] as i32) << 4) | ((raw[2] as i32) >> 4);
    let adc_t = ((raw[3] as i32) << 12) | ((raw[4] as i32) << 4) | ((raw[5] as i32) >> 4);

    // i64: a marginal or corrupt calibration can overflow the i32 products (diff*dig_t2, diff*diff) and abort the kernel.
    let var1 = ((((adc_t >> 3) as i64 - ((cal.dig_t1 as i64) << 1))
                 * (cal.dig_t2 as i64)) >> 11) as i32;
    let dt = (adc_t >> 4) as i64 - (cal.dig_t1 as i64);
    let var2 = ((((dt * dt) >> 12) * (cal.dig_t3 as i64)) >> 14) as i32;
    let t_fine = var1 + var2;
    let temp_cdeg = ((t_fine * 5 + 128) >> 8) as i32; // in 0.01 C

    let pa = pressure_q24_8(cal, adc_p, t_fine).ok_or(Fault::Calibration)? / 256;
    match u32::try_from(pa) {
        Ok(pressure_pa) if PRESSURE_PA.contains(&pressure_pa) => Ok(BaroData { pressure_pa, temp_cdeg }),
        _ => Err(Fault::OutOfRange(pa)),
    }
}

/// Pa x 256 (datasheet 4.2.3, 64-bit). `None` for a zero divisor or a step past `i64`, which only a corrupt
/// calibration reaches.
fn pressure_q24_8(cal: &Calib, adc_p: i32, t_fine: i32) -> Option<i64> {
    // |t_fine| < 2^22.1 for any calibration, so each step not taken through `mul` stays under 2^61.
    let v = i64::from(t_fine) - 128000;
    let var2 = v * v * i64::from(cal.dig_p6) + ((v * i64::from(cal.dig_p5)) << 17) + (i64::from(cal.dig_p4) << 35);
    let var1 = ((v * v * i64::from(cal.dig_p3)) >> 8) + ((v * i64::from(cal.dig_p2)) << 12);
    let var1 = mul((1i64 << 47) + var1, i64::from(cal.dig_p1))? >> 33;
    if var1 == 0 {
        return None;
    }
    let p = (1_048_576 - i64::from(adc_p)) << 31;
    let p = mul(p - var2, 3125)?.checked_div(var1)?;
    let v1 = mul(mul(i64::from(cal.dig_p9), p >> 13)?, p >> 13)? >> 25;
    let v2 = mul(i64::from(cal.dig_p8), p)? >> 19;
    Some((p.checked_add(v1)?.checked_add(v2)? >> 8) + (i64::from(cal.dig_p7) << 4))
}

#[cfg(not(feature = "bmp280-unchecked-canary"))]
fn mul(a: i64, b: i64) -> Option<i64> {
    a.checked_mul(b)
}
#[cfg(feature = "bmp280-unchecked-canary")]
fn mul(a: i64, b: i64) -> Option<i64> {
    Some(a * b)
}
