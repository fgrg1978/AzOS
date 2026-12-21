// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! NMEA parser over UART (`$GPGGA`, `$GPRMC`), integer only.
//! With `simulated-fix` a fixed position is published at init. Otherwise nothing until a sentence parses.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use azos_channel::Channel;
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

pub static CH_GPS: Channel<GpsPosition> = Channel::new(GpsPosition::new());

#[derive(Clone, Copy)]
pub struct GpsPosition {
    /// Latitude in degrees × 10^7 (e.g. 48_1173000 = 48.1173000°).
    pub lat_deg7: i32,
    /// Longitude in degrees × 10^7 (e.g. 11_6324000 = 11.6324000°).
    pub lon_deg7: i32,
    /// Altitude above MSL in millimetres.
    pub alt_mm: i32,
    /// Horizontal dilution of precision × 100 (e.g. 120 = HDOP 1.20).
    pub hdop: u16,
    /// Fix quality: 0=none, 1=GPS, 2=DGPS, 4=RTK fixed, 5=RTK float.
    pub fix: u8,
    /// Number of satellites in use.
    pub sats: u8,
    /// Speed over ground in cm/s.
    pub speed_cms: u16,
    /// Course over ground in centi-degrees (0..36000).
    pub course_cdeg: u16,
}

impl GpsPosition {
    pub const fn new() -> Self {
        GpsPosition {
            lat_deg7: 0,
            lon_deg7: 0,
            alt_mm: 0,
            hdop: 9999,
            fix: 0,
            sats: 0,
            speed_cms: 0,
            course_cdeg: 0,
        }
    }

    pub const fn has_fix(&self) -> bool {
        self.fix > 0
    }
}

static GPS_UART_BUS: AtomicU8 = AtomicU8::new(0);
static GPS_READY: AtomicBool = AtomicBool::new(false);

/// NMEA sentence accumulator: the bytes of the sentence being received.
const NMEA_BUF_CAP: usize = 128;
struct Nmea {
    buf: [u8; NMEA_BUF_CAP],
    pos: usize,
}
static NMEA: SpinLock<Nmea> = SpinLock::new(Nmea { buf: [0u8; NMEA_BUF_CAP], pos: 0 });

/// Last position and when its sentence completed, published together so a reader never pairs a fix with another sentence's time.
#[derive(Clone, Copy)]
struct Parsed {
    pos: GpsPosition,
    /// Timebase ticks when the sentence behind `pos` completed (`max(1)`). 0 means none parsed yet.
    acq: u64,
}

static LAST: Log<Parsed, 1> = Log::new(Parsed { pos: GpsPosition::new(), acq: 0 });

/// `LAST`'s one writer, taken on the first publish. The lock masks preemption for the store.
static LAST_TX: SpinLock<Option<Writer<'static, Parsed, 1>>> = SpinLock::new(None);

fn last_publish(p: Parsed) {
    LAST_TX.lock().get_or_insert_with(|| LAST.writer().expect("GPS: second writer")).publish(p);
}

/// Bind the receiver to `uart_bus`.
/// With `simulated-fix` a fixed position is a fix at once. Otherwise [`gps_read`] stays `None` until a sentence parses, so a board never fences on a position nobody measured.
pub fn gps_init(uart_bus: u8, _baud: u32) -> bool {
    GPS_UART_BUS.store(uart_bus, Ordering::Relaxed);

    #[cfg(feature = "simulated-fix")]
    {
        last_publish(Parsed {
            pos: GpsPosition {
                lat_deg7:    481_351_000,
                lon_deg7:    115_820_000,
                alt_mm:      519_000,
                hdop:        110,
                fix:         1,
                sats:        9,
                speed_cms:   0,
                course_cdeg: 0,
            },
            acq: 0,
        });
        GPS_READY.store(true, Ordering::Release);
        azos_records::kprintln!("[GPS] Initialized on UART bus {} (simulated)", uart_bus);
    }
    #[cfg(not(feature = "simulated-fix"))]
    azos_records::kprintln!("[GPS] Initialized on UART bus {} (no position until a sentence parses)", uart_bus);
    true
}

pub fn gps_read() -> Option<GpsPosition> {
    gps_read_stamped().map(|s| s.pos)
}

#[derive(Clone, Copy)]
pub struct StampedFix {
    pub pos: GpsPosition,
    /// Timebase ticks when the receiver's sentence carrying it completed. 0 means no sentence has been parsed (a fix nobody measured).
    pub acq: u64,
    /// The fix comes from `simulated-fix`, not from a receiver.
    pub synthetic: bool,
}

/// [`gps_read`] plus when the fix was acquired. A silent receiver leaves its last fix, so the stamp is the parse and the geofence's two-second staleness bound can see it age.
/// With `simulated-fix` every read is a fresh emission, stamped now and marked synthetic.
pub fn gps_read_stamped() -> Option<StampedFix> {
    if !GPS_READY.load(Ordering::Acquire) {
        return None;
    }
    let (_, last) = LAST.latest();
    let (acq, synthetic) = if cfg!(feature = "simulated-fix") {
        (azos_time::now(), true)
    } else {
        (last.acq, false)
    };
    Some(StampedFix { pos: last.pos, acq, synthetic })
}

pub fn gps_info() {
    if !GPS_READY.load(Ordering::Acquire) {
        azos_records::kconsoleln!("[GPS] Not initialized");
        return;
    }
    let pos = LAST.latest().1.pos;
    let fix_str = match pos.fix {
        0 => "No fix",
        1 => "GPS",
        2 => "DGPS",
        4 => "RTK fixed",
        5 => "RTK float",
        _ => "Unknown",
    };
    azos_records::kconsoleln!("[GPS] Fix: {} ({} sats, HDOP {}.{:02})",
        fix_str, pos.sats, pos.hdop / 100, pos.hdop % 100);

    let (lat_sign, lat_abs) = if pos.lat_deg7 < 0 { ("S", (-pos.lat_deg7) as u32) } else { ("N", pos.lat_deg7 as u32) };
    let (lon_sign, lon_abs) = if pos.lon_deg7 < 0 { ("W", (-pos.lon_deg7) as u32) } else { ("E", pos.lon_deg7 as u32) };
    azos_records::kconsoleln!("[GPS] Lat: {}{}.{:07}  Lon: {}{}.{:07}",
        lat_sign, lat_abs / 10_000_000, lat_abs % 10_000_000,
        lon_sign, lon_abs / 10_000_000, lon_abs % 10_000_000);

    let alt_sign = if pos.alt_mm < 0 { "-" } else { "" };
    let alt_abs = pos.alt_mm.unsigned_abs();
    azos_records::kconsoleln!("[GPS] Alt: {}{}.{:03} m  Speed: {}.{:02} m/s  Course: {}.{:02} deg",
        alt_sign, alt_abs / 1000, alt_abs % 1000,
        pos.speed_cms / 100, pos.speed_cms % 100,
        pos.course_cdeg / 100, pos.course_cdeg % 100);
}

/// Feed one UART byte. On `\n`, parse the sentence. `true` when that parse updated the position.
pub fn gps_feed_byte(b: u8) -> bool {
    // Copied out and parsed with the accumulator lock released: the parse publishes under `LAST_TX`.
    let mut line = [0u8; NMEA_BUF_CAP];
    let len = {
        let mut n = NMEA.lock();
        match b {
            b'$' => {
                n.buf[0] = b;
                n.pos = 1;
                return false;
            }
            b'\n' | b'\r' => {
                let len = n.pos;
                n.pos = 0;
                if len <= 6 {
                    return false;
                }
                line[..len].copy_from_slice(&n.buf[..len]);
                len
            }
            _ => {
                if n.pos < NMEA_BUF_CAP {
                    let at = n.pos;
                    n.buf[at] = b;
                    n.pos += 1;
                }
                return false;
            }
        }
    };
    parse_sentence(&line[..len])
}

fn parse_sentence(sentence: &[u8]) -> bool {
    if !validate_checksum(sentence) {
        return false;
    }

    let data = strip_checksum(sentence);

    if data.len() < 7 { return false; }

    // The copy of the last position and this sentence's completion time are published together.
    let mut pos = LAST.latest().1.pos;
    let parsed = if field_match(&data[3..], b"GGA,") {
        parse_gga(data, &mut pos)
    } else if field_match(&data[3..], b"RMC,") {
        parse_rmc(data, &mut pos)
    } else {
        false
    };
    // Without `simulated-fix`, this is what makes `gps_read` answer.
    if parsed {
        // `max(1)`: 0 is "never parsed".
        last_publish(Parsed { pos, acq: azos_time::now().max(1) });
        GPS_READY.store(true, Ordering::Release);
    }
    parsed
}

/// `$GPGGA` or `$GNGGA`: `$GPGGA,hhmmss.ss,lat,N/S,lon,E/W,fix,sats,hdop,alt,M,geoid,M,age,ref*cs`.
fn parse_gga(data: &[u8], pos: &mut GpsPosition) -> bool {
    let fields = split_fields(data);
    if fields.len() < 10 { return false; }

    let fix = parse_u32_field(fields[6]).unwrap_or(0) as u8;

    let sats = parse_u32_field(fields[7]).unwrap_or(0) as u8;

    let hdop = parse_decimal_field(fields[8], 2).unwrap_or(9999) as u16;

    let alt_mm = parse_decimal_field(fields[9], 3).unwrap_or(0) as i32;

    let lat_deg7 = parse_nmea_coord(fields[2], fields[3]);

    let lon_deg7 = parse_nmea_coord(fields[4], fields[5]);

    pos.fix = fix;
    pos.sats = sats;
    pos.hdop = hdop;
    pos.alt_mm = alt_mm;
    if fix > 0 {
        pos.lat_deg7 = lat_deg7;
        pos.lon_deg7 = lon_deg7;
    }
    true
}

/// `$GPRMC` or `$GNRMC`: `$GPRMC,hhmmss.ss,status,lat,N/S,lon,E/W,speed_knots,course,ddmmyy,...*cs`.
fn parse_rmc(data: &[u8], pos: &mut GpsPosition) -> bool {
    let fields = split_fields(data);
    if fields.len() < 8 { return false; }

    // Field 2 status: `A` active, `V` void.
    if fields[2].is_empty() || fields[2][0] != b'A' {
        return false;
    }

    let lat_deg7 = parse_nmea_coord(fields[3], fields[4]);

    let lon_deg7 = parse_nmea_coord(fields[5], fields[6]);

    // Knots to cm/s: 1 knot = 51.444 cm/s, so milli-knots * 51444 / 1_000_000.
    let speed_mknots = parse_decimal_field(fields[7], 3).unwrap_or(0) as u32;
    let speed_cms = ((speed_mknots as u64 * 51444) / 1_000_000) as u16;

    let course_cdeg = parse_decimal_field(if fields.len() > 8 { fields[8] } else { b"" }, 2)
        .unwrap_or(0) as u16;

    pos.lat_deg7 = lat_deg7;
    pos.lon_deg7 = lon_deg7;
    pos.speed_cms = speed_cms;
    pos.course_cdeg = course_cdeg;
    true
}

fn validate_checksum(sentence: &[u8]) -> bool {
    if sentence.is_empty() || sentence[0] != b'$' { return false; }

    let mut star_pos = 0;
    for i in 1..sentence.len() {
        if sentence[i] == b'*' {
            star_pos = i;
            break;
        }
    }
    if star_pos == 0 || star_pos + 2 >= sentence.len() {
        // No valid checksum, so not trusted. Spoofed or garbage frames must not reach the RTL or failsafe.
        return false;
    }

    let mut cksum: u8 = 0;
    for &b in &sentence[1..star_pos] {
        cksum ^= b;
    }

    let expected = hex_byte(sentence[star_pos + 1], sentence[star_pos + 2]);
    cksum == expected
}

fn strip_checksum(sentence: &[u8]) -> &[u8] {
    for i in (0..sentence.len()).rev() {
        if sentence[i] == b'*' {
            return &sentence[..i];
        }
    }
    sentence
}

const MAX_FIELDS: usize = 20;
fn split_fields(data: &[u8]) -> [&[u8]; MAX_FIELDS] {
    let mut fields: [&[u8]; MAX_FIELDS] = [b""; MAX_FIELDS];
    let mut count = 0;
    let mut start = 0;

    for i in 0..data.len() {
        if data[i] == b',' {
            if count < MAX_FIELDS {
                fields[count] = &data[start..i];
                count += 1;
            }
            start = i + 1;
        }
    }
    if count < MAX_FIELDS && start <= data.len() {
        fields[count] = &data[start..];
    }
    fields
}

/// `DDMM.MMMM` plus hemisphere into degrees × 10^7. Minutes are fixed-point with 7 fractional digits, then divided by 60.
fn parse_nmea_coord(coord: &[u8], hemi: &[u8]) -> i32 {
    if coord.is_empty() { return 0; }

    let mut dot_pos = 0;
    for i in 0..coord.len() {
        if coord[i] == b'.' {
            dot_pos = i;
            break;
        }
    }
    if dot_pos < 2 { return 0; }

    let deg_end = dot_pos - 2;
    let degrees = parse_u32_slice(&coord[..deg_end]).unwrap_or(0);

    let min_int = parse_u32_slice(&coord[deg_end..dot_pos]).unwrap_or(0);
    let min_frac_str = if dot_pos + 1 < coord.len() { &coord[dot_pos + 1..] } else { b"" };

    let mut min_frac: u32 = 0;
    let mut mul = 1_000_000; // 7 digits for degree fraction
    for &b in min_frac_str {
        if b < b'0' || b > b'9' { break; }
        if mul > 0 {
            min_frac += (b - b'0') as u32 * mul;
            mul /= 10;
        }
    }
    // `min_frac` is already 7 fractional digits, same scale as `min_int * 10^7`.
    let min_total = min_int as u64 * 10_000_000 + min_frac as u64;
    let min_deg7 = (min_total / 60) as i32;

    let deg7 = degrees as i32 * 10_000_000 + min_deg7;

    if !hemi.is_empty() && (hemi[0] == b'S' || hemi[0] == b'W') {
        -deg7
    } else {
        deg7
    }
}

fn parse_u32_slice(s: &[u8]) -> Option<u32> {
    if s.is_empty() { return None; }
    let mut val: u32 = 0;
    for &b in s {
        if b < b'0' || b > b'9' { return None; }
        val = val * 10 + (b - b'0') as u32;
    }
    Some(val)
}

fn parse_u32_field(field: &[u8]) -> Option<u32> {
    if field.is_empty() { return None; }
    parse_u32_slice(field)
}

/// Decimal with `frac_digits` fractional digits: `"1.10"` at 2 is 110, `"519.0"` at 3 is 519000.
fn parse_decimal_field(field: &[u8], frac_digits: u32) -> Option<i32> {
    if field.is_empty() { return None; }

    let negative = field[0] == b'-';
    let start = if negative { 1 } else { 0 };

    let mut dot_pos = field.len();
    for i in start..field.len() {
        if field[i] == b'.' {
            dot_pos = i;
            break;
        }
    }

    let int_part = parse_u32_slice(&field[start..dot_pos]).unwrap_or(0) as i32;

    let frac_start = if dot_pos + 1 < field.len() { dot_pos + 1 } else { field.len() };
    let frac_bytes = &field[frac_start..];
    let mut frac_val: i32 = 0;
    let mut remaining = frac_digits;
    for &b in frac_bytes {
        if remaining == 0 { break; }
        if b < b'0' || b > b'9' { break; }
        frac_val = frac_val * 10 + (b - b'0') as i32;
        remaining -= 1;
    }
    for _ in 0..remaining {
        frac_val *= 10;
    }

    let mut multiplier: i32 = 1;
    for _ in 0..frac_digits {
        multiplier *= 10;
    }

    let result = int_part * multiplier + frac_val;
    Some(if negative { -result } else { result })
}

fn field_match(data: &[u8], pattern: &[u8]) -> bool {
    if data.len() < pattern.len() { return false; }
    data[..pattern.len()] == *pattern
}

fn hex_byte(hi: u8, lo: u8) -> u8 {
    (hex_digit(hi) << 4) | hex_digit(lo)
}

fn hex_digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'A'..=b'F' => c - b'A' + 10,
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    }
}
