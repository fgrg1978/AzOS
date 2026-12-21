// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! MPU-6050 over I2C. [`chip`] talks to the device. This file holds the bus, the address, the acquisition stamp, the calibration offsets, and the queued read.

pub mod chip;

use core::sync::atomic::{AtomicU8, AtomicBool, Ordering};
use azos_devif::i2c::I2cDirect;
use azos_drv_bus::i2c;
use azos_drv_bus::i2c_port::I2cPort;
use chip::{InitError, Mpu6050, BURST_LEN, REG_ACCEL_XOUT_H};

pub use chip::{ImuData, MPU6050_ADDR};

fn imu(bus: u8, addr: u8) -> Mpu6050<I2cDirect<I2cPort>> {
    Mpu6050::new(I2cDirect(I2cPort::new(bus, addr)))
}

static IMU_BUS:   AtomicU8   = AtomicU8::new(0);
static IMU_ADDR:  AtomicU8   = AtomicU8::new(MPU6050_ADDR);
static IMU_READY: AtomicBool = AtomicBool::new(false);

/// Verify WHO_AM_I, clear the SLEEP bit, and set ±2 g / ±250 °/s with DLPF at ~44 Hz. `false` if the chip is missing or a write fails.
pub fn imu_init(bus: u8, addr: u8) -> bool {
    match imu(bus, addr).init() {
        Ok(()) => {}
        Err(InitError::NotFound) => {
            azos_records::kwarn!("[IMU] MPU-6050 @ bus={} addr=0x{:02x} — not found", bus, addr);
            return false;
        }
        Err(InitError::WrongId(id)) => {
            azos_records::kwarn!("[IMU] WHO_AM_I mismatch: expected 0x68, got 0x{:02x}", id);
            return false;
        }
        Err(InitError::Write(reg)) => {
            azos_records::kerr!("[IMU] Failed to write {} register", reg);
            return false;
        }
    }

    IMU_BUS.store(bus, Ordering::Relaxed);
    IMU_ADDR.store(addr, Ordering::Relaxed);
    IMU_READY.store(true, Ordering::Release);

    azos_records::kprintln!("[IMU] MPU-6050 @ bus={} addr=0x{:02x} — initialized (±2g, ±250°/s)", bus, addr);
    true
}

/// Burst-read 14 raw bytes: accel XYZ (6) + temp (2) + gyro XYZ (6).
pub fn imu_read_raw() -> Option<[u8; BURST_LEN]> {
    imu_read_raw_stamped().map(|(raw, _)| raw)
}

/// [`imu_read_raw`] plus the timebase tick (`timebase::now()`) taken right after the burst returns, the first instant the kernel holds the value.
pub fn imu_read_raw_stamped() -> Option<([u8; BURST_LEN], u64)> {
    let (bus, addr, ready) = (IMU_BUS.load(Ordering::Relaxed), IMU_ADDR.load(Ordering::Relaxed), IMU_READY.load(Ordering::Acquire));
    if !ready { return None; }

    let burst = imu(bus, addr).read_raw();
    let acq = azos_time::now();
    Some((burst.ok()?, freeze::stamp(acq)))
}

/// The stale-sample canary (`freeze-acq-stamp`, kernel feature `sensor-ts-freeze`): readings keep arriving, each carrying the first acquisition stamp, so a check on acquisition time fires and one on delivery cannot.
#[cfg(feature = "freeze-acq-stamp")]
mod freeze {
    use core::sync::atomic::{AtomicU64, Ordering};
    static FIRST: AtomicU64 = AtomicU64::new(0);
    pub fn stamp(t: u64) -> u64 {
        match FIRST.compare_exchange(0, t, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => t,
            Err(first) => first,
        }
    }
}
#[cfg(not(feature = "freeze-acq-stamp"))]
mod freeze {
    #[inline(always)]
    pub fn stamp(t: u64) -> u64 { t }
}

/// Scaled sample. `accel_mg` is milli-g (±2 g range, 16384 LSB/g). `gyro_mdps` is milli-degrees/sec (±250 °/s range, 131 LSB/(°/s)). `temp_cdeg` is centi-degrees Celsius (MPU-6050 datasheet).
pub fn imu_read_scaled() -> Option<ImuData> {
    imu_read_scaled_stamped().map(|(d, _)| d)
}

/// [`imu_read_scaled`] and its acquisition time in timebase ticks (see [`imu_read_raw_stamped`]).
pub fn imu_read_scaled_stamped() -> Option<(ImuData, u64)> {
    let (raw, acq) = imu_read_raw_stamped()?;
    Some((scale(&raw), acq))
}

/// Queue the 14-byte burst read (Kconfig `IMU_SAMPLE_QUEUED`) on the IMU's bus. Never waits for the wire. The ticket goes to [`imu_take`].
/// `None` before `imu_init` found the chip, or when the bus queue refuses (full).
pub fn imu_submit(now: u64) -> Option<u32> {
    let (bus, addr, ready) = (IMU_BUS.load(Ordering::Relaxed), IMU_ADDR.load(Ordering::Relaxed), IMU_READY.load(Ordering::Acquire));
    if !ready { return None; }
    i2c::i2c_submit_read(bus, addr, REG_ACCEL_XOUT_H, BURST_LEN, now)
}

/// `None` while `ticket` is on the wire, `Some(None)` when it finished without a full burst (NACK, timeout), `Some(Some(..))` with the scaled sample.
/// Acquisition time is the clock of the step that collected the last byte, as [`imu_read_raw_stamped`] stamps right after its transfer returns.
pub fn imu_take(ticket: u32) -> Option<Option<(ImuData, u64)>> {
    let c = i2c::i2c_take(IMU_BUS.load(Ordering::Relaxed), ticket)?;
    if !c.ok || (c.rd_len as usize) < BURST_LEN {
        return Some(None);
    }
    let mut raw = [0u8; BURST_LEN];
    raw.copy_from_slice(&c.rd[..BURST_LEN]);
    Some(Some((scale(&raw), freeze::stamp(c.at))))
}

/// The burst in physical units, calibration offsets applied.
fn scale(raw: &[u8; BURST_LEN]) -> ImuData {
    chip::scale(raw, [
        azos_config::CFG_IMU_OFFSET_AX.load(Ordering::Relaxed) as i32,
        azos_config::CFG_IMU_OFFSET_AY.load(Ordering::Relaxed) as i32,
        azos_config::CFG_IMU_OFFSET_AZ.load(Ordering::Relaxed) as i32,
    ])
}

pub fn imu_info() {
    let (bus, addr, ready) = (IMU_BUS.load(Ordering::Relaxed), IMU_ADDR.load(Ordering::Relaxed), IMU_READY.load(Ordering::Acquire));
    if ready {
        azos_records::kconsoleln!("[IMU] MPU-6050 @ bus={} addr=0x{:02x} — ready", bus, addr);
        azos_records::kconsoleln!("[IMU] Range: ±2 g, ±250 °/s, DLPF=44 Hz");
    } else {
        azos_records::kconsoleln!("[IMU] Not initialized");
    }
}
