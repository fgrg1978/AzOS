// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sensors the kernel drives, started from the topology's `[sensor.NAME]` rows. No row, no driver.

#[cfg(any(feature = "use-robot", feature = "board-io"))]
use azos_topology::{SensorChip, SensorPlace};

#[cfg(all(feature = "qemu-dev-scenarios", any(feature = "starfive", feature = "spacemit", feature = "rpi5")))]
compile_error!("qemu-dev-scenarios in a board image: its simulated position is not one a board may fly by");

/// Once, after the topology is installed and before the tasks that read the sensors exist.
pub(crate) fn bring_up() {
    #[cfg(feature = "use-robot")]
    azos_gps::gps_init();
    let rows = azos_topology::get().map_or(&[][..], |t| t.sensors());
    for row in rows {
        match (row.chip, row.place) {
            #[cfg(feature = "use-robot")]
            (SensorChip::Mpu6050, SensorPlace::I2c { bus, addr }) => {
                azos_imu::imu_init(bus, addr);
            }
            #[cfg(feature = "use-robot")]
            (SensorChip::Bmp280, SensorPlace::I2c { bus, addr }) => {
                azos_baro::baro_init(bus, addr);
            }
            // Taken when its line comes up.
            #[cfg(all(feature = "use-robot", feature = "usb-cdc"))]
            (SensorChip::Gnss, SensorPlace::Uart { port, .. }) if port as u32 == azos_devhost::devices::LINE_PORT_BASE => {
                if let Some(pin) = row.pps_gpio {
                    crate::tasks::gnss::arm_pulse(pin as u32, super::blk_irq::enable_line);
                }
            }
            #[cfg(feature = "board-io")]
            (SensorChip::Ads1115, SensorPlace::I2c { bus, addr }) => azos_drv_sensor::ads1115::ads1115_init(bus, addr),
            // Its host starts it, in the ring its own row says (`powermon.rs`).
            #[cfg(feature = "board-io")]
            (SensorChip::Ina219, _) => {}
            _ => azos_records::kwarn!("[SENSOR] {} ({}): this image has no driver for it", row.name.as_str(), row.chip.as_str()),
        }
    }
}

/// Where the power monitor is, and the calibration its shunt needs. `None` without a row, or with one no calibration fits.
#[cfg(feature = "board-io")]
pub(crate) fn power_monitor() -> Option<((u8, u8), azos_drv_sensor::ina219::Calibration)> {
    let row = azos_topology::get()?.sensor(SensorChip::Ina219)?;
    let SensorPlace::I2c { bus, addr } = row.place else { return None };
    let cal = azos_drv_sensor::ina219::Calibration::of_row(&azos_devhost::devices::i2c_row(bus, addr)?)?;
    Some(((bus, addr), cal))
}
