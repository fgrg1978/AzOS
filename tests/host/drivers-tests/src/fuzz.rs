// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Seeded fuzzing of the sensor code that takes device bytes: NMEA sentences, JPEG and YUYV frames,
//! BMP280 calibration, INA219 registers. Overflow checks are on, so an input that overflows panics here as it would
//! in the kernel. Deterministic: a fixed seed per target and a fixed number of inputs.

use super::baro_tests::chip::{compensate, Calib, BURST_LEN, PRESSURE_PA};
use super::ina219::{Bus, Ina219, POWER_DATA_SIZE};
use super::ina219_no_fabricated_battery::CAL;
use super::nmea::{parse, utc, GpsPosition, Line, Utc};
use super::pixels::{jpeg_size, yuyv_luma};

const RUNS: usize = 100_000;
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

const TARGETS: [(&str, fn(&mut Rng)); 5] = [
    ("nmea", nmea_target),
    ("jpeg", jpeg_target),
    ("yuyv", yuyv_target),
    ("bmp280", bmp280_target),
    ("ina219", ina219_target),
];

#[test]
fn every_sensor_parser_survives_seeded_input() {
    let mut ran = Vec::new();
    for (i, (name, target)) in (0u64..).zip(TARGETS) {
        if cfg!(feature = "fuzz-target-skipped-canary") && name == "jpeg" {
            continue;
        }
        target(&mut Rng(SEED ^ i));
        ran.push(name);
    }
    assert_eq!(ran, ["nmea", "jpeg", "yuyv", "bmp280", "ina219"], "every target ran");
}

/// xorshift64: no dependency, the same sequence on every host.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn fill(&mut self, b: &mut [u8]) {
        b.iter_mut().for_each(|x| *x = self.byte());
    }
}

/// Names the target and the input when one panics, so the failure can be replayed.
struct Input(&'static str, usize);

impl Drop for Input {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("fuzz target {} panicked at input {}", self.0, self.1);
        }
    }
}

fn each(name: &'static str, mut f: impl FnMut()) {
    for i in 0..RUNS {
        let _input = Input(name, i);
        f();
    }
}

const NMEA_SEEDS: [&[u8]; 5] = [
    b"GPZDA,235959.99,31,12,2026,00,00",
    b"GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
    b"GNGGA,000000.00,9000.000,S,18000.000,W,4,12,0.5,-30.2,M,0.0,M,1.0,0000",
    b"GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W",
    b"GNRMC,235959.99,A,0000.0000,N,00000.0000,E,0.0,359.99,010100,,",
];
const NMEA_BYTES: &[u8] = b"0123456789.,-*$NSEWAVMGPRCZD\r\n";

fn nmea_byte(rng: &mut Rng) -> u8 {
    if rng.below(4) == 0 { rng.byte() } else { NMEA_BYTES[rng.below(NMEA_BYTES.len())] }
}

/// A seed with a few bytes replaced, inserted or removed and runs of digits spliced in; the checksum mostly valid.
fn nmea_sentence(rng: &mut Rng) -> Vec<u8> {
    let mut body = NMEA_SEEDS[rng.below(NMEA_SEEDS.len())].to_vec();
    for _ in 0..rng.below(6) {
        let at = rng.below(body.len() + 1);
        match rng.below(4) {
            0 if at < body.len() => body[at] = nmea_byte(rng),
            1 => body.insert(at, nmea_byte(rng)),
            2 if at < body.len() => drop(body.remove(at)),
            _ => {
                for _ in 0..rng.below(24) {
                    body.insert(at, b'0' + rng.below(10) as u8);
                }
            }
        }
    }
    let mut s = vec![b'$'];
    s.extend_from_slice(&body);
    s.push(b'*');
    if rng.below(4) == 0 {
        s.extend([nmea_byte(rng), nmea_byte(rng)]);
    } else {
        let cs = body.iter().fold(0u8, |a, &b| a ^ b);
        s.extend_from_slice(format!("{cs:02X}").as_bytes());
    }
    s
}

fn position(p: &GpsPosition) -> (i32, i32, i32, u16, u8, u8, u16, u16) {
    (p.lat_deg7, p.lon_deg7, p.alt_mm, p.hdop, p.fix, p.sats, p.speed_cms, p.course_cdeg)
}

fn nmea_target(rng: &mut Rng) {
    let before = GpsPosition { lat_deg7: 1, lon_deg7: 2, alt_mm: 3, hdop: 4, fix: 5, sats: 6, speed_cms: 7, course_cdeg: 8 };
    let ends: [&[u8]; 3] = [b"\r\n", b"\n", b""];
    let mut line = Line::new();
    let mut accepted = 0;
    each("nmea", || {
        let junk: Vec<u8> = (0..rng.below(4)).map(|_| rng.byte()).collect();
        let s = nmea_sentence(rng);
        let end = ends[rng.below(ends.len())];
        for &b in junk.iter().chain(&s).chain(end) {
            let Some(sentence) = line.push(b) else { continue };
            if let Some(Utc::Rmc(ms) | Utc::Zda(ms)) = utc(sentence) {
                assert!(ms < 253_402_300_800_000, "past the year 9999");
            }
            let mut pos = before;
            if parse(sentence, &mut pos) {
                accepted += 1;
                assert!(
                    pos.lat_deg7.unsigned_abs() <= 900_000_000 && pos.lon_deg7.unsigned_abs() <= 1_800_000_000,
                    "off the globe: {:?}",
                    position(&pos)
                );
            } else {
                assert_eq!(position(&pos), position(&before), "a refused sentence changed the position");
            }
        }
    });
    assert!(accepted > RUNS / 50, "{accepted} sentences parsed: the generator no longer reaches the field parsers");
}

/// SOI, APP0, a short DQT, SOF0 of 320 x 240, SOS.
const JPEG_SEED: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    0x00, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0xF0, 0x01, 0x40, 0x03, 0x01, 0x22,
    0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0xFF, 0xDA, 0x00, 0x08,
];

fn jpeg_target(rng: &mut Rng) {
    assert_eq!(jpeg_size(JPEG_SEED), Some((320, 240)), "the seed parses");
    let (mut sized, mut refused) = (0, 0);
    each("jpeg", || {
        let mut j: Vec<u8> =
            if rng.below(4) == 0 { (0..rng.below(64)).map(|_| rng.byte()).collect() } else { JPEG_SEED.to_vec() };
        for _ in 0..rng.below(4) {
            if j.is_empty() {
                break;
            }
            let at = rng.below(j.len());
            j[at] = if rng.below(2) == 0 { 0xFF } else { rng.byte() };
        }
        if rng.below(4) == 0 {
            j.truncate(rng.below(j.len() + 1));
        }
        match jpeg_size(&j) {
            Some((w, h)) => {
                assert!(w != 0 && h != 0, "a zero size");
                sized += 1;
            }
            None => refused += 1,
        }
    });
    assert!(sized > 0 && refused > 0, "{sized} sized, {refused} refused");
}

/// Mostly small, sometimes any `usize`: the size product must be refused, not wrap.
fn dim(rng: &mut Rng) -> usize {
    if rng.below(16) == 0 { rng.next() as usize } else { rng.below(48) }
}

fn yuyv_target(rng: &mut Rng) {
    let mut src = vec![0u8; 4096];
    rng.fill(&mut src);
    let mut dst = vec![0u8; 2500];
    let mut framed = 0;
    each("yuyv", || {
        let (w, h) = (dim(rng), dim(rng));
        let (max_w, max_h) = (rng.below(50), rng.below(50));
        let len = rng.below(src.len() + 1);
        let room = rng.below(dst.len() + 1);
        if let Some((cw, ch)) = yuyv_luma(&src[..len], w, h, &mut dst[..room], max_w, max_h) {
            assert!(cw > 0 && ch > 0 && cw <= max_w && ch <= max_h && cw * ch <= room, "{cw} x {ch} from {w} x {h}");
            assert_eq!(dst[0], src[0], "the first luma sample");
            framed += 1;
        }
    });
    assert!(framed > 0, "no frame fitted");
}

fn bmp280_target(rng: &mut Rng) {
    let (mut read, mut refused) = (0, 0);
    each("bmp280", || {
        let mut nvm = [0u8; 26];
        let mut raw = [0u8; BURST_LEN];
        rng.fill(&mut nvm);
        rng.fill(&mut raw);
        match compensate(&Calib::from_nvm(&nvm), &raw) {
            Ok(d) => {
                assert!(PRESSURE_PA.contains(&d.pressure_pa), "{d:?}");
                read += 1;
            }
            Err(_) => refused += 1,
        }
    });
    assert!(read > 0 && refused > 0, "{read} read, {refused} refused");
}

/// Registers of any value; one transfer in eight fails, one write in sixteen is refused.
struct FuzzBus(Rng);

impl Bus for FuzzBus {
    fn write(&mut self, _: &[u8]) -> bool {
        self.0.below(16) != 0
    }

    fn read(&mut self, _: u8, buf: &mut [u8]) -> bool {
        self.0.fill(buf);
        self.0.below(8) != 0
    }
}

/// A clock that mostly advances, sometimes steps back or jumps anywhere.
fn ina219_target(rng: &mut Rng) {
    let mut chip = Ina219::new(CAL);
    let mut bus = FuzzBus(Rng(rng.next() | 1));
    let mut now = 0u64;
    each("ina219", || {
        if !chip.is_initialized() || rng.below(1024) == 0 {
            chip.init(&mut bus);
        }
        now = match rng.below(32) {
            0 => rng.next(),
            1 => now.saturating_sub(rng.below(1000) as u64),
            _ => now.saturating_add(rng.below(200_000) as u64),
        };
        chip.poll(&mut bus, now);
        let _ = chip.charge_mah();
        let mut rec = [0u8; POWER_DATA_SIZE];
        let n = chip.read_power(&mut rec);
        assert!(n == 0 || n == POWER_DATA_SIZE, "{n} bytes");
    });
    assert!(chip.sample_count() > 0 && chip.read_failures() > 0);
}
