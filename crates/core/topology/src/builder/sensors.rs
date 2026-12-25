// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[sensor.NAME]` rows of the built-in topology: the simulated chips of a QEMU image (`sim-sensors`), or what Kconfig
//! says the board has. An address of 0 is a chip the board does not have.

use crate::types::{MaybeStr, SensorChip, SensorPlace, SensorSpec, Shunt, Topology, I2C_DEVICE_ADDR, GNSS_BAUD, SHUNT_DROP_UV};

const SIM: bool = cfg!(feature = "sim-sensors");

const fn wired(sim: (u8, u8), bus: usize, addr: usize) -> (u8, u8) {
    if SIM { sim } else { (bus as u8, addr as u8) }
}

const MPU6050: (u8, u8) = wired((0, 0x68), azos_limits::SENSOR_MPU6050_BUS, azos_limits::SENSOR_MPU6050_ADDR);
const BMP280: (u8, u8) = wired((0, 0x76), azos_limits::SENSOR_BMP280_BUS, azos_limits::SENSOR_BMP280_ADDR);
/// Not simulated.
const ADS1115: (u8, u8) = wired((0, 0), azos_limits::SENSOR_ADS1115_BUS, azos_limits::SENSOR_ADS1115_ADDR);
const INA219: (u8, u8) = wired((1, 0x40), azos_limits::SENSOR_INA219_BUS, azos_limits::SENSOR_INA219_ADDR);
/// The simulated chip answers for a 100 mOhm shunt.
const INA219_SHUNT: Shunt = if SIM {
    Shunt { uohm: 100_000, max_current_ma: 3_200 }
} else {
    Shunt { uohm: azos_limits::SENSOR_INA219_SHUNT_UOHM as u32, max_current_ma: azos_limits::SENSOR_INA219_MAX_CURRENT_MA as u32 }
};

/// Does the built-in topology declare the INA219? Not without the value of its shunt.
pub const INA219_DECLARED: bool = INA219.1 != 0 && INA219_SHUNT.uohm != 0;

const fn addr_ok(addr: u8) -> bool {
    addr == 0 || (addr >= I2C_DEVICE_ADDR.0 && addr <= I2C_DEVICE_ADDR.1)
}

const _: () = {
    assert!(addr_ok(MPU6050.1) && addr_ok(BMP280.1) && addr_ok(ADS1115.1) && addr_ok(INA219.1), "a SENSOR_*_ADDR option is a reserved I2C address");
    let drop_uv = INA219_SHUNT.uohm as u64 * INA219_SHUNT.max_current_ma as u64 / 1000;
    assert!(!INA219_DECLARED || (drop_uv >= SHUNT_DROP_UV.0 && drop_uv <= SHUNT_DROP_UV.1), "SENSOR_INA219_SHUNT_UOHM and SENSOR_INA219_MAX_CURRENT_MA: the shunt must drop 20.5 to 320 mV");
    let baud = azos_limits::SENSOR_GNSS_BAUD as u32;
    assert!(baud == 0 || (baud >= GNSS_BAUD.0 && baud <= GNSS_BAUD.1), "SENSOR_GNSS_BAUD is not a receiver's rate");
};

/// `i2c.<bus>.0x<addr>`, and its length.
const fn i2c_target((bus, addr): (u8, u8)) -> ([u8; 12], usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = *b"i2c.\0\0\0\0\0\0\0\0";
    let mut n = 4;
    let mut unit = 100;
    while unit > 0 {
        if bus >= unit || unit == 1 {
            out[n] = b'0' + bus / unit % 10;
            n += 1;
        }
        unit /= 10;
    }
    let tail = [b'.', b'0', b'x', HEX[(addr >> 4) as usize], HEX[(addr & 15) as usize]];
    let mut i = 0;
    while i < tail.len() {
        out[n] = tail[i];
        n += 1;
        i += 1;
    }
    (out, n)
}

/// The INA219's device on its bus, as a grant spells it.
pub(super) const RESOURCE_I2C_INA219: &[u8] = {
    const TARGET: &([u8; 12], usize) = &i2c_target(INA219);
    TARGET.0.split_at(TARGET.1).0
};

pub(super) fn push_sensor_rows(topo: &mut Topology<'static>) {
    let mut push = |name: &'static [u8], chip, place, shunt, pps_gpio| {
        topo.push_sensor(SensorSpec { name: MaybeStr::from_bytes(name), chip, place, shunt, pps_gpio })
            .expect("default_minimal_topology: sensor row push failed (Kconfig SENSOR_*)");
    };
    for (name, chip, (bus, addr)) in [
        (&b"imu"[..], SensorChip::Mpu6050, MPU6050),
        (&b"barometer"[..], SensorChip::Bmp280, BMP280),
        (&b"adc"[..], SensorChip::Ads1115, ADS1115),
    ] {
        if addr != 0 {
            push(name, chip, SensorPlace::I2c { bus, addr }, None, None);
        }
    }
    if INA219_DECLARED {
        let (bus, addr) = INA219;
        push(b"power", SensorChip::Ina219, SensorPlace::I2c { bus, addr }, Some(INA219_SHUNT), None);
    }
    if azos_limits::SENSOR_GNSS_BAUD != 0 {
        let place = SensorPlace::Uart { port: azos_limits::SENSOR_GNSS_UART as u8, baud: azos_limits::SENSOR_GNSS_BAUD as u32 };
        let pps = azos_limits::SENSOR_GNSS_PPS_GPIO as u8;
        push(b"gnss", SensorChip::Gnss, place, None, (pps != 0).then_some(pps));
    }
}
