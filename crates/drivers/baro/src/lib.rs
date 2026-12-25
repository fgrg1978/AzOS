// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! BMP280 over I2C. [`chip`] is the chip, over an `I2cCall`, with no kernel calls.
//! This file hosts the one barometer: bus, address, calibration kept across reads, and the acquisition stamp.

pub mod chip;
pub mod health;

use core::sync::atomic::{AtomicU8, AtomicBool, Ordering};
use azos_devif::i2c::I2cDirect;
use azos_drv_bus::i2c_port::I2cPort;
use azos_sync::SpinLock;
use chip::{Bmp280, Calib, InitError};
use health::Health;

pub use chip::{BaroData, BMP280_ADDR};

fn port(bus: u8, addr: u8) -> I2cDirect<I2cPort> {
    I2cDirect(I2cPort::new(bus, addr))
}

static BARO_BUS:   AtomicU8   = AtomicU8::new(0);
static BARO_ADDR:  AtomicU8   = AtomicU8::new(BMP280_ADDR);
static BARO_READY: AtomicBool = AtomicBool::new(false);
static BARO_CALIB: SpinLock<Calib> = SpinLock::new(Calib::ZERO);
static BARO_HEALTH: SpinLock<Health> = SpinLock::new(Health::Good);

/// Chip id 0x58, then calibration and forced mode. `true` when that succeeds.
pub fn baro_init(bus: u8, addr: u8) -> bool {
    let (chip, id) = match Bmp280::probe(port(bus, addr)) {
        Ok(found) => found,
        Err(InitError::NotFound) => {
            azos_records::kwarn!("[BARO] BMP280 @ bus={} addr=0x{:02x} — not found", bus, addr);
            return false;
        }
        Err(InitError::WrongId(id)) => {
            azos_records::kwarn!("[BARO] chip_id mismatch: expected 0x58, got 0x{:02x}", id);
            return false;
        }
        Err(InitError::Calibration) => {
            azos_records::kerr!("[BARO] Failed to read calibration data");
            return false;
        }
        Err(InitError::Write(reg)) => {
            azos_records::kerr!("[BARO] Failed to write {} register", reg);
            return false;
        }
    };
    *BARO_CALIB.lock() = chip.calibration();
    *BARO_HEALTH.lock() = Health::Good;

    BARO_BUS.store(bus, Ordering::Relaxed);
    BARO_ADDR.store(addr, Ordering::Relaxed);
    BARO_READY.store(true, Ordering::Release);

    azos_records::kprintln!("[BARO] BMP280 @ bus={} addr=0x{:02x} — initialized (id=0x{:02x})",
        bus, addr, id);
    true
}

/// Calibrated pressure (Pa) and temperature (centi-degrees C), datasheet integer compensation. `None` with no chip, for a
/// failed transfer, and for a chip whose answer is not a reading ([`Health`]).
pub fn baro_read() -> Option<BaroData> {
    baro_read_stamped().map(|(d, _)| d)
}

/// [`baro_read`] plus `timebase::now()` ticks, taken right after the data-register burst.
/// A consumer ages the sample from that read, not from when it is delivered.
pub fn baro_read_stamped() -> Option<(BaroData, u64)> {
    let bus   = BARO_BUS.load(Ordering::Relaxed);
    let addr  = BARO_ADDR.load(Ordering::Relaxed);
    let ready = BARO_READY.load(Ordering::Acquire);
    if !ready || *BARO_HEALTH.lock() == Health::Uncalibrated { return None; }

    // The calibration is copied out: no lock is held across the bus.
    let cal = *BARO_CALIB.lock();
    let mut chip = Bmp280::with_calibration(port(bus, addr), cal);
    let raw = chip.read_raw().ok()?;
    let acq = azos_time::now();
    let place = (bus as u32) << 8 | addr as u32;
    // The record is written with the lock free: the fusion task is the one reader.
    let mut health = *BARO_HEALTH.lock();
    let reading = health.admit(chip::compensate(&cal, &raw), place);
    *BARO_HEALTH.lock() = health;
    reading.map(|d| (d, acq))
}

pub fn baro_info() {
    let bus   = BARO_BUS.load(Ordering::Relaxed);
    let addr  = BARO_ADDR.load(Ordering::Relaxed);
    let ready = BARO_READY.load(Ordering::Acquire);
    if ready {
        let state = match *BARO_HEALTH.lock() {
            Health::Good => "ready",
            Health::OutOfRange => "bad: out of range",
            Health::Uncalibrated => "bad: corrupt calibration",
        };
        azos_records::kconsoleln!("[BARO] BMP280 @ bus={} addr=0x{:02x} — {}", bus, addr, state);
    } else {
        azos_records::kconsoleln!("[BARO] Not initialized");
    }
}
