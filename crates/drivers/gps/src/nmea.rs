// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! NMEA 0183 `GGA` and `RMC` sentences into a [`GpsPosition`], and `RMC` and `ZDA` into a time; integer only.
//! A field that does not parse or does not fit its unit rejects the whole sentence.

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

/// When a receiver that speaks once a second last did, for one that is simulated: two reads in one second are the same
/// sentence. Never 0, which is no sentence.
#[cfg(any(test, feature = "simulated-fix"))]
pub(crate) fn last_sentence(now: u64, ticks_per_s: u64) -> u64 {
    (now - now % ticks_per_s.max(1)).max(1)
}

pub(crate) const LINE_CAP: usize = 128;

/// Gathers one sentence from `$` to its line end. One longer than the buffer is dropped whole, never parsed cut.
/// The 82-character limit of NMEA 0183 is not enforced: high-precision receiver modes exceed it.
pub(crate) struct Line {
    buf: [u8; LINE_CAP],
    len: usize,
    over: bool,
}

impl Line {
    pub(crate) const fn new() -> Self {
        Line { buf: [0; LINE_CAP], len: 0, over: false }
    }

    /// The finished sentence, without its line end, when `b` ends one.
    pub(crate) fn push(&mut self, b: u8) -> Option<&[u8]> {
        match b {
            b'$' => {
                self.buf[0] = b;
                self.len = 1;
                self.over = false;
                None
            }
            b'\n' | b'\r' => {
                let len = core::mem::take(&mut self.len);
                let over = core::mem::take(&mut self.over);
                (len > 6 && !over).then(|| &self.buf[..len])
            }
            _ if self.len == 0 => None,
            _ => {
                match self.buf.get_mut(self.len) {
                    Some(slot) => {
                        *slot = b;
                        self.len += 1;
                    }
                    None => self.over = true,
                }
                None
            }
        }
    }
}

/// `$...*cs` without the line end. `pos` changes only when this returns `true`.
pub(crate) fn parse(sentence: &[u8], pos: &mut GpsPosition) -> bool {
    let Some(data) = checked_data(sentence) else {
        return false;
    };
    if data.len() < 7 { return false; }

    if field_match(&data[3..], b"GGA,") {
        parse_gga(data, pos).is_some()
    } else if field_match(&data[3..], b"RMC,") {
        parse_rmc(data, pos).is_some()
    } else {
        false
    }
}

/// `$GPGGA` or `$GNGGA`: `$GPGGA,hhmmss.ss,lat,N/S,lon,E/W,fix,sats,hdop,alt,M,geoid,M,age,ref*cs`.
fn parse_gga(data: &[u8], pos: &mut GpsPosition) -> Option<()> {
    let fields = split_fields(data);
    let fix = field_or(fields[6], 0, parse_u8)?;
    let sats = field_or(fields[7], 0, parse_u8)?;
    let hdop = field_or(fields[8], 9999, |f| u16::try_from(parse_decimal_field(f, 2)?).ok())?;
    let alt_mm = field_or(fields[9], 0, |f| parse_decimal_field(f, 3))?;
    let lat_deg7 = parse_nmea_coord(fields[2], fields[3], LAT)?;
    let lon_deg7 = parse_nmea_coord(fields[4], fields[5], LON)?;

    pos.fix = fix;
    pos.sats = sats;
    pos.hdop = hdop;
    pos.alt_mm = alt_mm;
    if fix > 0 {
        pos.lat_deg7 = lat_deg7;
        pos.lon_deg7 = lon_deg7;
    }
    Some(())
}

/// `$GPRMC` or `$GNRMC`: `$GPRMC,hhmmss.ss,status,lat,N/S,lon,E/W,speed_knots,course,ddmmyy,...*cs`.
fn parse_rmc(data: &[u8], pos: &mut GpsPosition) -> Option<()> {
    let fields = split_fields(data);
    // Field 2 status: `A` active, `V` void.
    if fields[2].first() != Some(&b'A') {
        return None;
    }
    let lat_deg7 = parse_nmea_coord(fields[3], fields[4], LAT)?;
    let lon_deg7 = parse_nmea_coord(fields[5], fields[6], LON)?;

    // Knots to cm/s: 1 knot = 51.444 cm/s, so milli-knots * 51444 / 1_000_000.
    let speed_mknots = field_or(fields[7], 0, |f| u64::try_from(parse_decimal_field(f, 3)?).ok())?;
    let speed_cms = u16::try_from(speed_mknots * 51444 / 1_000_000).ok()?;
    let course_cdeg = field_or(fields[8], 0, |f| u16::try_from(parse_decimal_field(f, 2)?).ok())?;

    pos.lat_deg7 = lat_deg7;
    pos.lon_deg7 = lon_deg7;
    pos.speed_cms = speed_cms;
    pos.course_cdeg = course_cdeg;
    Some(())
}

/// The time a sentence names, unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Utc {
    /// `RMC` of a receiver that has a fix. Two digits of a year: a year of the 2000s, and what that is not the clock's
    /// earliest time refuses.
    Rmc(u64),
    /// `ZDA`: the whole year, and no word on whether the receiver knows it.
    Zda(u64),
}

/// `$..RMC,hhmmss.ss,A,...,ddmmyy,...` (field 9) or `$..ZDA,hhmmss.ss,dd,mm,yyyy,...`. A leap second (`60`) is no time.
pub(crate) fn utc(sentence: &[u8]) -> Option<Utc> {
    let data = checked_data(sentence)?;
    let fields = split_fields(data);
    match data.get(3..7)? {
        b"RMC," if fields[2] == b"A" => {
            let &[d1, d0, m1, m0, y1, y0] = fields[9] else { return None };
            Some(Utc::Rmc(unix_ms(fields[1], &[d1, d0], &[m1, m0], &[b'2', b'0', y1, y0])?))
        }
        b"ZDA," if fields[2].len() == 2 && fields[3].len() == 2 && fields[4].len() == 4 => {
            Some(Utc::Zda(unix_ms(fields[1], fields[2], fields[3], fields[4])?))
        }
        _ => None,
    }
}

fn unix_ms(clock: &[u8], day: &[u8], month: &[u8], year: &[u8]) -> Option<u64> {
    let (hms, frac) = clock.split_at_checked(6)?;
    let ms = match frac {
        [] => 0,
        [b'.', ..] => u64::try_from(parse_decimal_field(clock.get(5..)?, 3)? % 1000).ok()?,
        _ => return None,
    };
    let two = |s: &[u8]| parse_u32_slice(s).map(u64::from);
    let (h, m, s) = (two(&hms[..2])?, two(&hms[2..4])?, two(&hms[4..])?);
    let (day, month, year) = (two(day)?, two(month)?, two(year)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let long = match month {
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u64::from(leap),
        1..=12 => 31,
        _ => return None,
    };
    if h > 23 || m > 59 || s > 59 || !(1..=long).contains(&day) || year < 1970 {
        return None;
    }
    // Days from 1970-01-01, counting years from March so the leap day is a year's last.
    let (y, mp) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * mp + 2) / 5 + day - 1 - 719_468;
    Some((days * 86_400 + h * 3_600 + m * 60 + s) * 1_000 + ms)
}

/// What a line may bring in a second: twice its rate, so a flood costs the parser no more than the receiver would.
pub struct Budget {
    limit: usize,
    since: u64,
    spent: usize,
}

impl Budget {
    /// For a line of `baud`, ten bits a byte.
    pub const fn new(baud: u32) -> Self {
        Budget { limit: baud as usize / 5, since: 0, spent: 0 }
    }

    /// May `n` more bytes in at `now`?
    pub fn take(&mut self, now: u64, ticks_per_s: u64, n: usize) -> bool {
        if now.wrapping_sub(self.since) >= ticks_per_s {
            (self.since, self.spent) = (now, 0);
        }
        let fits = n <= self.limit.saturating_sub(self.spent);
        if fits {
            self.spent += n;
        }
        fits
    }
}

/// An empty field is `default`; a field that does not parse is `None`.
fn field_or<T>(field: &[u8], default: T, parse: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
    if field.is_empty() { Some(default) } else { parse(field) }
}

/// `$` up to the first `*`, when exactly two hex digits follow it and they are the XOR of what lies between.
/// A sentence without a valid checksum is not trusted: spoofed or garbage frames must not reach the RTL or failsafe.
fn checked_data(sentence: &[u8]) -> Option<&[u8]> {
    if sentence.first() != Some(&b'$') { return None; }
    let star = sentence.iter().position(|&b| b == b'*')?;
    let &[hi, lo] = &sentence[star + 1..] else { return None };
    let expected = (hex_digit(hi)? << 4) | hex_digit(lo)?;
    let data = &sentence[..star];
    (data[1..].iter().fold(0u8, |a, &b| a ^ b) == expected).then_some(data)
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

/// Largest degrees, positive and negative hemisphere letters.
struct Axis(i32, u8, u8);
const LAT: Axis = Axis(90, b'N', b'S');
const LON: Axis = Axis(180, b'E', b'W');

/// `DDMM.MMMM` plus hemisphere into degrees × 10^7. Minutes are fixed-point with 7 fractional digits, then divided by 60.
fn parse_nmea_coord(coord: &[u8], hemi: &[u8], axis: Axis) -> Option<i32> {
    if coord.is_empty() { return Some(0); }

    let dot_pos = coord.iter().position(|&b| b == b'.')?;
    if dot_pos < 2 { return None; }

    let deg_end = dot_pos - 2;
    let degrees = field_or(&coord[..deg_end], 0, parse_u32_slice)?;
    let min_int = parse_u32_slice(&coord[deg_end..dot_pos])?;
    if min_int >= 60 { return None; }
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
    // Two minute digits and 7 fractional digits: below 10^9 / 60, so the cast is exact.
    let min_total = min_int as u64 * 10_000_000 + min_frac as u64;
    let min_deg7 = (min_total / 60) as i32;

    let deg7 = i32::try_from(degrees).ok()?.checked_mul(10_000_000)?.checked_add(min_deg7)?;
    if deg7 > axis.0 * 10_000_000 { return None; }

    match *hemi {
        [h] if h == axis.1 => Some(deg7),
        [h] if h == axis.2 => Some(-deg7),
        _ => None,
    }
}

fn parse_u32_slice(s: &[u8]) -> Option<u32> {
    if s.is_empty() { return None; }
    let mut val: u32 = 0;
    for &b in s {
        if b < b'0' || b > b'9' { return None; }
        #[cfg(not(feature = "nmea-unchecked-canary"))]
        { val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?; }
        #[cfg(feature = "nmea-unchecked-canary")]
        { val = val * 10 + (b - b'0') as u32; }
    }
    Some(val)
}

fn parse_u8(s: &[u8]) -> Option<u8> {
    u8::try_from(parse_u32_slice(s)?).ok()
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

    let int_part = field_or(&field[start..dot_pos], 0, parse_u32_slice)?;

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

    let result = i32::try_from(int_part).ok()?
        .checked_mul(10i32.checked_pow(frac_digits)?)?
        .checked_add(frac_val)?;
    Some(if negative { -result } else { result })
}

fn field_match(data: &[u8], pattern: &[u8]) -> bool {
    if data.len() < pattern.len() { return false; }
    data[..pattern.len()] == *pattern
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ if cfg!(feature = "nmea-hex-zero-canary") => Some(0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::format;

    fn parse_body(body: &[u8]) -> Option<GpsPosition> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut s = [0u8; 128];
        let n = 1 + body.len();
        s[0] = b'$';
        s[1..n].copy_from_slice(body);
        let cs = body.iter().fold(0u8, |a, &b| a ^ b);
        s[n] = b'*';
        s[n + 1] = HEX[(cs >> 4) as usize];
        s[n + 2] = HEX[(cs & 0xF) as usize];
        let mut pos = GpsPosition::new();
        parse(&s[..n + 3], &mut pos).then_some(pos)
    }

    fn time_of(body: &str) -> Option<Utc> {
        let cs = body.bytes().fold(0u8, |a, b| a ^ b);
        utc(format!("${body}*{cs:02X}").as_bytes())
    }

    /// 2019-04-07 is the day after the second rollover of the GPS week; a receiver that lost an epoch is 1024 weeks off and
    /// says a date of its own, which the clock refuses, not the parser.
    #[test]
    fn sentence_times_are_unix() {
        assert_eq!(time_of("GPRMC,000000,A,4807.038,N,01131.000,E,0,0,070419,,"), Some(Utc::Rmc(1_554_595_200_000)));
        assert_eq!(time_of("GNRMC,235959.250,A,4807.038,N,01131.000,E,0,0,290224,,"), Some(Utc::Rmc(1_709_251_199_250)));
        assert_eq!(time_of("GPZDA,120000.00,22,12,2026,00,00"), Some(Utc::Zda(1_797_940_800_000)));
        assert_eq!(time_of("GPZDA,000000,01,01,1970,00,00"), Some(Utc::Zda(0)));
        assert_eq!(time_of("GPZDA,000000,01,03,2100,00,00"), Some(Utc::Zda(4_107_542_400_000)), "2100 is not a leap year");
    }

    /// Mutant `gps-void-time`: the time of a receiver with no fix is taken.
    #[test]
    fn bad_times_are_none() {
        for body in [
            "GPRMC,120000,V,4807.038,N,01131.000,E,0,0,221226,,",
            "GPRMC,120000,A,4807.038,N,01131.000,E,0,0,22122,,",
            "GPRMC,120000,A,4807.038,N,01131.000,E,0,0,,,",
            "GPRMC,1200,A,4807.038,N,01131.000,E,0,0,221226,,",
            "GPZDA,240000,22,12,2026,00,00",
            "GPZDA,235960,31,12,2026,00,00",
            "GPZDA,120000,29,02,2026,00,00",
            "GPZDA,120000,31,04,2026,00,00",
            "GPZDA,120000,00,12,2026,00,00",
            "GPZDA,120000,22,13,2026,00,00",
            "GPZDA,120000,22,12,26,00,00",
            "GPZDA,120000,22,12,1969,00,00",
            "GPZDA,120000x,22,12,2026,00,00",
            "GPGGA,120000,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
        ] {
            assert_eq!(time_of(body), None, "{body}");
        }
        assert_eq!(utc(b"$GPZDA,120000,22,12,2026,00,00*00"), None, "a bad checksum");
    }

    /// Mutant `gps-flood-unbounded`: every byte is taken.
    #[test]
    fn flood_is_cut_to_rate() {
        let mut b = Budget::new(9_600);
        let taken = |b: &mut Budget, at: u64| (0..100).filter(|_| b.take(at, 1_000, 32)).count();
        assert_eq!((taken(&mut b, 5_000), taken(&mut b, 5_999), taken(&mut b, 6_000)), (60, 0, 60));
        assert!(!Budget::new(0).take(9_000, 1_000, 1));
    }

    /// Canary `gps-simulated-restamp`: each read is stamped with its own time.
    #[test]
    fn simulated_fix_keeps_its_stamp() {
        assert_eq!((last_sentence(3_000, 1_000), last_sentence(3_999, 1_000)), (3_000, 3_000));
        assert_eq!(last_sentence(4_000, 1_000), 4_000);
        assert_eq!(last_sentence(12, 1_000), 1);
    }

    #[test]
    fn oversized_digits_reject_sentence() {
        let gga = parse_body(b"GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,").expect("valid GGA");
        assert_eq!((gga.lat_deg7, gga.lon_deg7, gga.alt_mm, gga.hdop, gga.fix, gga.sats),
                   (481_173_000, 115_166_666, 545_400, 90, 1, 8));
        let rmc = parse_body(b"GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W").expect("valid RMC");
        assert_eq!((rmc.speed_cms, rmc.course_cdeg), (1152, 8440));

        const REJECTED: &[&[u8]] = &[
            b"GPGGA,123519,4807.038,N,01131.000,E,1,99999999999,0.9,545.4,M,46.9,M,,",
            b"GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,3000000.0,M,46.9,M,,",
            b"GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,4294967295.0,M,46.9,M,,",
            b"GPGGA,123519,30000.000,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
            b"GPGGA,123519,4807.038,N,01131.000,E,1,300,0.9,545.4,M,46.9,M,,",
            b"GPRMC,123519,A,4807.038,N,01131.000,E,99999.9,084.4,230394,003.1,W",
        ];
        for body in REJECTED {
            assert!(parse_body(body).is_none(), "accepted {}", core::str::from_utf8(body).unwrap());
        }
    }

    #[test]
    fn coordinates_outside_the_globe_reject_sentence() {
        const REJECTED: &[&[u8]] = &[
            b"GPGGA,123519,99999.0000,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
            b"GPGGA,123519,9100.000,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
            b"GPGGA,123519,4807.038,N,18100.000,E,1,08,0.9,545.4,M,46.9,M,,",
            b"GPGGA,123519,4875.000,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
            b"GPGGA,123519,4807.038,X,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
            b"GPRMC,123519,A,4807.038,N,01131.000,,022.4,084.4,230394,003.1,W",
        ];
        for body in REJECTED {
            assert!(parse_body(body).is_none(), "accepted {}", core::str::from_utf8(body).unwrap());
        }
        let edge = parse_body(b"GPGGA,123519,9000.000,S,18000.000,W,1,08,0.9,545.4,M,46.9,M,,").expect("the poles and the antimeridian");
        assert_eq!((edge.lat_deg7, edge.lon_deg7), (-900_000_000, -1_800_000_000));
    }

    /// A checksum of non-hex characters is no checksum, whatever the body's XOR.
    #[test]
    fn a_checksum_that_is_not_hex_rejects_sentence() {
        let gga = b"GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,,";
        let mut s = [0u8; 128];
        s[0] = b'$';
        s[1..1 + gga.len()].copy_from_slice(gga);
        let mut n = 1 + gga.len();
        let x = gga.iter().fold(0u8, |a, &b| a ^ b);
        let pad = (b'0'..=b'z').find(|&c| c.is_ascii_alphanumeric() && (x ^ c).is_ascii_alphanumeric())
            .expect("two alphanumerics zero the XOR");
        s[n] = pad;
        s[n + 1] = x ^ pad;
        n += 2;
        let mut pos = GpsPosition::new();
        s[n..n + 3].copy_from_slice(b"*00");
        assert!(parse(&s[..n + 3], &mut pos), "the padded body parses");
        for cs in [b"*ZZ", b"*0G", b"*  "] {
            s[n..n + 3].copy_from_slice(cs);
            assert!(!parse(&s[..n + 3], &mut pos), "accepted {}", core::str::from_utf8(cs).unwrap());
        }
        s[n..n + 4].copy_from_slice(b"*000");
        assert!(!parse(&s[..n + 4], &mut pos), "three checksum digits");
    }

    #[test]
    fn a_line_longer_than_the_buffer_is_dropped_whole() {
        let mut line = Line::new();
        let mut done = 0;
        for &b in b"junk$GPGGA,1*00\r\n" {
            if let Some(s) = line.push(b) {
                assert_eq!(s, b"$GPGGA,1*00", "from the dollar to the line end");
                done += 1;
            }
        }
        assert_eq!(done, 1);
        let long = [b'1'; LINE_CAP];
        let fed = b"$GPGGA,".iter().chain(long.iter()).chain(b"*00\n".iter());
        assert!(fed.filter_map(|&b| line.push(b).map(|s| s.len())).next().is_none(), "cut, so never parsed");
        assert!(b"$GPGGA,1*00\n".iter().any(|&b| line.push(b).is_some()), "the next sentence is whole again");
    }
}
