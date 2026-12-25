// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `[sensor.NAME]`: which sensor chips the board has and how each is wired. A chip with no row is not started.

use super::{MaybeStr, Topology};
use crate::{AdmissionError, RowKind};

word_enum! {
    /// The part a `[sensor.NAME]` row describes (`compatible`), spelled as its device-tree binding where one exists.
    SensorChip {
        /// Power monitor on I2C.
        Ina219 = "ti,ina219",
        /// Four-channel converter on I2C.
        Ads1115 = "ti,ads1115",
        /// Accelerometer and gyroscope on I2C.
        Mpu6050 = "invensense,mpu6050",
        /// Barometer on I2C.
        Bmp280 = "bosch,bmp280",
        /// A satellite receiver that sends NMEA sentences on a serial line.
        Gnss = "azos,nmea-gnss",
    }
}

impl SensorChip {
    /// The part's number in the `I2c` interface (`azos_devif::i2c::chip`), 0 for a part that is not on I2C.
    /// Restated here because this crate does not depend on `azos_devif`; `topology-tests` holds the two together.
    pub const fn i2c_number(self) -> u32 {
        match self {
            SensorChip::Ina219 => 1,
            SensorChip::Ads1115 => 2,
            SensorChip::Mpu6050 => 3,
            SensorChip::Bmp280 => 4,
            SensorChip::Gnss => 0,
        }
    }
}

/// What a sensor hangs from. Each part has one kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SensorPlace {
    /// `bus` and `addr`: a 7-bit address on an I2C bus.
    I2c {
        /// I2C bus number.
        bus: u8,
        /// Seven-bit device address.
        addr: u8,
    },
    /// `uart` and `baud`: a serial port of the `Uart` interface (`uart.1`) and its rate.
    Uart {
        /// UART interface port number.
        port: u8,
        /// Serial line rate in baud.
        baud: u32,
    },
}

/// The resistor a current is measured across, and the current the board can draw through it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shunt {
    /// `shunt_uohm`.
    pub uohm: u32,
    /// `max_current_ma`.
    pub max_current_ma: u32,
}

/// The 7-bit addresses the I2C specification leaves to devices: the first and the last eight are reserved.
pub const I2C_DEVICE_ADDR: (u8, u8) = (0x08, 0x77);

/// Voltage across a power monitor's shunt at its largest current, in microvolts. Above, the INA219 clips (its widest range is
/// 320 mV); below, its 16-bit calibration register overflows.
pub const SHUNT_DROP_UV: (u64, u64) = (20_500, 320_000);

/// The line rates of NMEA 0183 and its high-speed variants.
pub const GNSS_BAUD: (u32, u32) = (4_800, 921_600);

/// The lines of GPIO controller 0 (`azos_devif::gpio::BOARD_PINS`).
const BOARD_PINS: u8 = 64;

/// One `[sensor.NAME]` row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SensorSpec<'a> {
    /// Name of the sensor row.
    pub name: MaybeStr<'a>,
    /// Compatible sensor part.
    pub chip: SensorChip,
    /// Bus or serial connection of the sensor.
    pub place: SensorPlace,
    /// Present exactly for a power monitor: a wrong resistor gives a believable wrong current, so there is no default.
    pub shunt: Option<Shunt>,
    /// `pps_gpio`: the line of GPIO controller 0 a receiver's pulse per second is wired to.
    pub pps_gpio: Option<u8>,
}

impl SensorSpec<'_> {
    /// An empty placeholder.
    pub(super) const EMPTY: Self =
        SensorSpec { name: MaybeStr::from_bytes(&[]), chip: SensorChip::Gnss, place: SensorPlace::Uart { port: 0, baud: 0 }, shunt: None, pps_gpio: None };

    fn is_valid(&self) -> bool {
        let place_ok = match (self.chip, self.place) {
            (SensorChip::Gnss, SensorPlace::Uart { baud, .. }) => (GNSS_BAUD.0..=GNSS_BAUD.1).contains(&baud),
            (SensorChip::Gnss, _) | (_, SensorPlace::Uart { .. }) => false,
            (_, SensorPlace::I2c { addr, .. }) => (I2C_DEVICE_ADDR.0..=I2C_DEVICE_ADDR.1).contains(&addr),
        };
        let shunt_ok = match (self.chip, self.shunt) {
            (SensorChip::Ina219, Some(s)) => {
                let drop_uv = s.uohm as u64 * s.max_current_ma as u64 / 1000;
                (SHUNT_DROP_UV.0..=SHUNT_DROP_UV.1).contains(&drop_uv)
            }
            (SensorChip::Ina219, None) => false,
            (_, shunt) => shunt.is_none(),
        };
        let pps_ok = self.pps_gpio.is_none_or(|pin| self.chip == SensorChip::Gnss && pin < BOARD_PINS);
        super::import_name_ok(self.name.as_bytes()) && place_ok && shunt_ok && pps_ok
    }
}

impl<'a> Topology<'a> {
    /// Borrow the declared `[sensor.NAME]` rows, in file order.
    pub fn sensors(&self) -> &[SensorSpec<'a>] {
        self.sensors.as_slice()
    }

    /// The row of `chip`: a driver runs one device, so there is at most one.
    pub fn sensor(&self, chip: SensorChip) -> Option<&SensorSpec<'a>> {
        self.sensors().iter().find(|s| s.chip == chip)
    }

    /// The row of the device at `addr` on I2C bus `bus`.
    pub fn sensor_on_i2c(&self, bus: u8, addr: u8) -> Option<&SensorSpec<'a>> {
        self.sensors().iter().find(|s| s.place == SensorPlace::I2c { bus, addr })
    }

    /// Append a `[sensor.NAME]` row. `Err(BadRow(Sensor))` for a name outside the endpoint alphabet, a part at a place of
    /// another kind, a reserved I2C address, a line rate no receiver uses, a power monitor whose shunt is missing or out of its range,
    /// or a pulse line on another part or past the board's lines;
    /// `Err(DuplicateRow(Sensor))` for a repeated name, part or place, or a full table.
    pub fn push_sensor(&mut self, spec: SensorSpec<'a>) -> Result<(), AdmissionError> {
        if !spec.is_valid() {
            return Err(AdmissionError::BadRow(RowKind::Sensor));
        }
        let taken = self.sensors().iter().any(|s| s.name == spec.name || s.chip == spec.chip || s.place == spec.place);
        if taken || !self.sensors.push(spec) {
            return Err(AdmissionError::DuplicateRow(RowKind::Sensor));
        }
        Ok(())
    }
}
