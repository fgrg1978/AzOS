// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `[sensor.NAME]`: which part is where, and what a driver cannot read from the part itself.

use crate::topo_rows::{leak, parse_with, round_trip, SCHED};
use azos_topology::minors::Minor;
use azos_topology::{AdmissionError, ParseError, RowKind, SensorChip, SensorPlace, Shunt, Topology};

const POWER: &str = "[sensor.power]\ncompatible = \"ti,ina219\"\nbus = 1\naddr = \"0x40\"\nshunt_uohm = 10000\nmax_current_ma = 32000\n";
const IMU: &str = "[sensor.imu]\ncompatible = \"invensense,mpu6050\"\nbus = 0\naddr = \"0x68\"\n";
const GNSS: &str = "[sensor.gnss]\ncompatible = \"azos,nmea-gnss\"\nuart = 1\nbaud = 9600\npps_gpio = 40\n";

fn read(minor: u16, body: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    parse_with(SCHED, leak(format!("format = \"1.{minor}\"\n{body}")))
}

fn refused(body: &str) -> ParseError {
    read(Minor::SensorRows.number(), body).1.expect_err(body)
}

const BAD: ParseError = ParseError::Admission(AdmissionError::BadRow(RowKind::Sensor));
const DUP: ParseError = ParseError::Admission(AdmissionError::DuplicateRow(RowKind::Sensor));

#[test]
fn sensor_rows_round_trip() {
    let (t, r) = read(Minor::SensorRows.number(), &[POWER, IMU, GNSS].concat());
    assert_eq!((r, round_trip(&t)), (Ok(()), None));
    let power = t.sensor(SensorChip::Ina219).expect("a power monitor");
    assert_eq!(power.shunt, Some(Shunt { uohm: 10_000, max_current_ma: 32_000 }));
    assert_eq!(t.sensor_on_i2c(1, 0x40).map(|s| s.name.as_str()), Some("power"));
    assert_eq!(t.sensor_on_i2c(0, 0x40), None, "the same address on another bus");
    assert_eq!(t.sensor(SensorChip::Gnss).map(|s| s.place), Some(SensorPlace::Uart { port: 1, baud: 9600 }));
    assert_eq!(t.sensor(SensorChip::Gnss).and_then(|s| s.pps_gpio), Some(40));
    assert_eq!(t.sensor(SensorChip::Bmp280), None);
    let mut t = t;
    t.clear();
    assert!(t.sensors().is_empty());
}

/// **Mutant** `sensor-shunt-optional`: a power monitor with no shunt is admitted.
#[test]
fn power_monitor_needs_its_shunt() {
    let without = |key: &str| POWER.lines().filter(|l| !l.starts_with(key)).map(|l| format!("{l}\n")).collect::<String>();
    for key in ["shunt_uohm", "max_current_ma", "compatible", "bus", "addr"] {
        assert_eq!(refused(&without(key)), ParseError::MissingField, "{key}");
    }
    let both = "[sensor.power]\ncompatible = \"ti,ina219\"\nbus = 1\naddr = \"0x40\"\n";
    assert_eq!(refused(both), ParseError::MissingField, "no default shunt");
    assert_eq!(refused(&format!("{IMU}shunt_uohm = 10000\nmax_current_ma = 32000\n")), BAD, "a shunt on a part that measures no current");
}

/// **Mutants** `sensor-shunt-unchecked`, `sensor-addr-unchecked`: any resistor, any address.
#[test]
fn impossible_sensor_values_refused() {
    let with = |a: &str, b: &str| POWER.replace(a, b);
    // The shunt drops 20.5 to 320 mV at the largest current.
    for (shunt, max) in [("0", "32000"), ("10000", "0"), ("10001", "32000"), ("10000", "2000"), ("4294967295", "4294967295")] {
        let row = with("= 10000", &format!("= {shunt}")).replace("= 32000", &format!("= {max}"));
        assert_eq!(refused(&row), BAD, "{shunt} uohm, {max} mA");
    }
    for addr in ["0x00", "0x07", "0x78", "0xff"] {
        assert_eq!(refused(&with("0x40", addr)), BAD, "{addr} is reserved");
    }
    for addr in ["40", "0x4", "0x+8", "64", "0x4g"] {
        assert_eq!(refused(&with("0x40", addr)), ParseError::BadValue, "{addr}");
    }
    assert_eq!(refused(&GNSS.replace("9600", "300")), BAD, "no receiver talks that slowly");
    assert_eq!(refused(&GNSS.replace("40", "64")), BAD, "the board has 64 lines");
    assert_eq!(refused(&format!("{IMU}pps_gpio = 40\n")), BAD, "a part with no pulse");
    assert_eq!(refused(&with("ti,ina219", "ti,ina260")), ParseError::UnknownEnumValue);
}

#[test]
fn part_has_its_own_place() {
    assert_eq!(refused("[sensor.gnss]\ncompatible = \"azos,nmea-gnss\"\nbus = 1\naddr = \"0x42\"\n"), BAD);
    assert_eq!(refused("[sensor.imu]\ncompatible = \"invensense,mpu6050\"\nuart = 1\nbaud = 9600\n"), BAD);
    assert_eq!(refused(&format!("{IMU}uart = 1\n")), ParseError::BadValue, "two places");
    assert_eq!(refused("[sensor.gnss]\ncompatible = \"azos,nmea-gnss\"\nuart = 1\n"), ParseError::MissingField);
}

/// A driver runs one device, so a second row of the part would be a sensor nobody starts.
#[test]
fn sensor_row_is_unique() {
    let second = |name: &str, chip: &str, addr: &str| format!("[sensor.{name}]\ncompatible = \"{chip}\"\nbus = 0\naddr = \"{addr}\"\n");
    assert_eq!(refused(&format!("{IMU}{}", second("imu2", "invensense,mpu6050", "0x69"))), DUP);
    assert_eq!(refused(&format!("{IMU}{}", second("baro", "bosch,bmp280", "0x68"))), DUP);
    assert_eq!(refused(&format!("{IMU}{}", second("imu", "bosch,bmp280", "0x76"))), DUP);
}

#[test]
fn sensor_rows_need_their_minor() {
    let n = Minor::SensorRows.number();
    assert_eq!((read(n - 1, IMU).1, read(n, IMU).1), (Err(ParseError::UnknownField), Ok(())));
}

/// The part numbers a driver is told are the interface's.
#[test]
fn chip_numbers_match_interface() {
    use azos_devif::i2c::chip;
    for (part, n) in [
        (SensorChip::Ina219, chip::INA219),
        (SensorChip::Ads1115, chip::ADS1115),
        (SensorChip::Mpu6050, chip::MPU6050),
        (SensorChip::Bmp280, chip::BMP280),
    ] {
        assert_eq!(part.i2c_number(), n, "{}", part.as_str());
    }
}

/// The built-in grant and the built-in row name one device.
#[test]
fn power_grant_matches_row() {
    let t = azos_topology::default_minimal();
    let (Some(row), Some(task)) = (
        t.sensor(SensorChip::Ina219),
        t.find_task(&azos_topology::MaybeStr::from_bytes(azos_topology::builder::TASK_INADRV_IMAGE)),
    ) else {
        assert!(!azos_topology::builder::INA219_DECLARED || !azos_topology::builder::INADRV_ROW);
        return;
    };
    let SensorPlace::I2c { bus, addr } = row.place else { panic!("an INA219 off the bus") };
    let (iface, badge) = azos_devif::parse_target(t.caps_of(task)[0].target.as_str()).expect("a device grant");
    assert_eq!((iface.key, badge), (azos_devif::key::I2C, azos_devif::i2c::badge(bus, addr)));
}
