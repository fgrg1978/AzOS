// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bosch BMP280 datasheet section 3.12: the calibration block and the worked example.

#[path = "../../../../crates/drivers/baro/src/chip.rs"]
pub(crate) mod chip;
#[path = "../../../../crates/drivers/baro/src/health.rs"]
mod health;

use crate::i2c_fake::{Dev, Op};
use chip::*;
use health::Health;

/// The datasheet's trimming values, in the NVM's little-endian order.
fn calibration_block() -> [u8; 26] {
    let mut b = [0u8; 26];
    let words: [i32; 12] = [27504, 26435, -1000, 36477, -10685, 3024, 2855, 140, -7, 15500, -14600, 6000];
    for (i, w) in words.iter().enumerate() {
        b[2 * i..2 * i + 2].copy_from_slice(&(*w as i16).to_le_bytes());
    }
    b
}

/// A BMP280 holding the datasheet's calibration and conversion
/// (adc_T 519888, adc_P 415148).
fn bmp() -> Dev {
    let d = Dev::new();
    d.set(0xD0, &[0x58]);
    d.set(0x88, &calibration_block());
    d.set(0xF7, &[0x65, 0x5A, 0xC0, 0x7E, 0xED, 0x00]);
    d
}

/// Forced mode is written last.
#[test]
fn probe_reads_the_calibration_then_configures() {
    let d = bmp();
    let (_, id) = Bmp280::probe(d.call()).ok().unwrap();
    assert_eq!(id, 0x58);
    assert_eq!(
        d.log(),
        [Op::Read(0xD0, 1), Op::Read(0x88, 26), Op::Write(vec![0xF5, 0x00]), Op::Write(vec![0xF4, 0x55])]
    );
}

#[test]
fn probe_accepts_the_bme280_and_refuses_other_parts() {
    let d = bmp();
    d.set(0xD0, &[0x60]);
    assert!(Bmp280::probe(d.call()).is_ok());
    let d = bmp();
    d.set(0xD0, &[0x61]);
    assert!(matches!(Bmp280::probe(d.call()), Err(InitError::WrongId(0x61))));
    assert_eq!(d.log(), [Op::Read(0xD0, 1)]);
}

/// Canary: the NAK check in `azos_devif::i2c::{read_regs, write_bytes}`
/// returns `Ok` whatever the code: these go red.
#[test]
fn a_nak_is_reported_at_every_step_of_probe() {
    let want = [
        InitError::NotFound,
        InitError::Calibration,
        InitError::Write("CONFIG"),
        InitError::Write("CTRL_MEAS"),
    ];
    for (i, w) in want.iter().enumerate() {
        let d = bmp();
        d.0.borrow_mut().nak_from = Some(i);
        assert_eq!(Bmp280::probe(d.call()).err(), Some(*w), "step {i}");
    }
}

/// Datasheet example: 25.08 C and 100653 Pa.
#[test]
fn compensation_reproduces_the_datasheet_example() {
    let d = bmp();
    let (mut chip, _) = Bmp280::probe(d.call()).ok().unwrap();
    let raw = chip.read_raw().unwrap();
    let r = compensate(&chip.calibration(), &raw).unwrap();
    assert_eq!(r.temp_cdeg, 2508);
    assert_eq!(r.pressure_pa, 100653);
}

/// STATUS bit 3 is measuring. The six data registers are one burst.
#[test]
fn a_read_triggers_polls_and_reads_one_burst() {
    let d = bmp();
    let (mut chip, _) = Bmp280::probe(d.call()).ok().unwrap();
    let before = d.log().len();
    d.0.borrow_mut().busy = Some((0xF3, 0x08, 3));
    chip.read_raw().unwrap();
    assert_eq!(
        d.log()[before..],
        [
            Op::Write(vec![0xF4, 0x55]),
            Op::Read(0xF3, 1),
            Op::Read(0xF3, 1),
            Op::Read(0xF3, 1),
            Op::Read(0xF3, 1),
            Op::Read(0xF7, 6),
        ],
        "three measuring polls, one that sees it done, then the burst"
    );
}

/// The registers still hold the last conversion: it is not this one. Canary `baro-wedged-reads-stale`.
#[test]
fn a_wedged_measuring_bit_is_bounded() {
    let d = bmp();
    let (mut chip, _) = Bmp280::probe(d.call()).ok().unwrap();
    let before = d.log().len();
    d.0.borrow_mut().busy = Some((0xF3, 0x08, u32::MAX));
    assert_eq!(chip.read_raw(), Err(azos_devif::outcome::FAULT), "the conversion before it is not a reading");
    let polls = d.log()[before..].iter().filter(|o| matches!(o, Op::Read(0xF3, 1))).count();
    assert_eq!(polls as u32, MEASURING_POLL_MAX_ITERS);
}

#[test]
fn a_nak_during_a_read_is_not_data() {
    for step in 0..3 {
        let d = bmp();
        let (mut chip, _) = Bmp280::probe(d.call()).ok().unwrap();
        let from = d.log().len() + step;
        d.0.borrow_mut().nak_from = Some(from);
        assert_eq!(chip.read_raw(), Err(azos_devif::outcome::FAULT), "step {step}");
    }
}

#[test]
fn a_host_that_keeps_the_calibration_reads_the_same() {
    let d = bmp();
    let (probed, _) = Bmp280::probe(d.call()).ok().unwrap();
    let mut again = Bmp280::with_calibration(d.call(), probed.calibration());
    let raw = again.read_raw().unwrap();
    assert_eq!(compensate(&probed.calibration(), &raw).unwrap().pressure_pa, 100653);
    assert_eq!(compensate(&Calib::ZERO, &raw), Err(Fault::Calibration), "no coefficients, no division by zero");
    assert_eq!(BMP280_ADDR, 0x76);
}

const RAW: [u8; BURST_LEN] = [0x65, 0x5A, 0xC0, 0x7E, 0xED, 0x00];

fn corrupt() -> Calib {
    let mut nvm = [0u8; 26];
    nvm[2..4].copy_from_slice(&i16::MAX.to_le_bytes());
    nvm[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
    nvm[10..12].copy_from_slice(&i16::MAX.to_le_bytes());
    Calib::from_nvm(&nvm)
}

/// A corrupt NVM read (t2 and p3 at their maximum, p1 all ones) takes `(2^47 + var1) * dig_p1` past `i64`: an error,
/// not a pressure and not an overflow panic.
#[test]
fn corrupt_calibration_is_no_reading() {
    assert_eq!(compensate(&corrupt(), &[0x65, 0x5A, 0xC0, 0xFF, 0xFF, 0xF0]), Err(Fault::Calibration));
}

/// A computed pressure the part cannot measure is an error that carries it.
#[test]
fn impossible_pressure_is_no_reading() {
    let cal = Calib::from_nvm(&calibration_block());
    assert_eq!(compensate(&cal, &[0xFF, 0xFF, 0xF0, 0x7E, 0xED, 0x00]), Err(Fault::OutOfRange(-6630)), "below nothing");
    assert_eq!(compensate(&cal, &[0x30, 0xD4, 0x00, 0x7E, 0xED, 0x00]), Err(Fault::OutOfRange(138_029)), "over 1100 hPa");
}

fn faults(place: u32) -> Vec<[u64; 3]> {
    let mut seen = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::SensorFault as u8 && r.subject == place {
            seen.push(r.n);
        }
    });
    seen
}

/// **A bad barometer gives nothing, and says so once.** A corrupt calibration stays bad even when a later conversion
/// lands in the range; one reading out of range is forgotten by the next good one, and a second episode is another record.
/// Canaries `baro-corrupt-forgiven` and `baro-fault-each-read`.
#[test]
fn bad_barometer_is_recorded_once() {
    let good = compensate(&Calib::from_nvm(&calibration_block()), &RAW);
    let mut h = Health::Good;
    assert_eq!(h.admit(good, 0x176), good.ok());
    for _ in 0..3 {
        assert_eq!(h.admit(Err(Fault::OutOfRange(7)), 0x176), None);
    }
    assert_eq!(h, Health::OutOfRange);
    assert_eq!(h.admit(good, 0x176), good.ok());
    assert_eq!(h.admit(Err(Fault::OutOfRange(-1)), 0x176), None);
    assert_eq!(faults(0x176), [[2, 7, 0], [2, u64::MAX, 0]]);

    let mut h = Health::Good;
    for r in [Err(Fault::Calibration), good, Err(Fault::OutOfRange(7)), Err(Fault::Calibration)] {
        assert_eq!(h.admit(r, 0x177), None, "{r:?}");
    }
    assert_eq!(h, Health::Uncalibrated);
    assert_eq!(faults(0x177), [[1, 0, 0]]);
}
