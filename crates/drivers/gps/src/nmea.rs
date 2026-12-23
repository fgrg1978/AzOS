// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! NMEA 0183 `GGA` and `RMC` sentences into a [`GpsPosition`], integer only.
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

/// `$...*cs` without the line end. `pos` changes only when this returns `true`.
pub(crate) fn parse(sentence: &[u8], pos: &mut GpsPosition) -> bool {
    if !validate_checksum(sentence) {
        return false;
    }
    let data = strip_checksum(sentence);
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
    let lat_deg7 = parse_nmea_coord(fields[2], fields[3])?;
    let lon_deg7 = parse_nmea_coord(fields[4], fields[5])?;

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
    let lat_deg7 = parse_nmea_coord(fields[3], fields[4])?;
    let lon_deg7 = parse_nmea_coord(fields[5], fields[6])?;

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

/// An empty field is `default`; a field that does not parse is `None`.
fn field_or<T>(field: &[u8], default: T, parse: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
    if field.is_empty() { Some(default) } else { parse(field) }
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
fn parse_nmea_coord(coord: &[u8], hemi: &[u8]) -> Option<i32> {
    if coord.is_empty() { return Some(0); }

    let dot_pos = coord.iter().position(|&b| b == b'.')?;
    if dot_pos < 2 { return None; }

    let deg_end = dot_pos - 2;
    let degrees = field_or(&coord[..deg_end], 0, parse_u32_slice)?;
    let min_int = parse_u32_slice(&coord[deg_end..dot_pos])?;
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

    Some(if !hemi.is_empty() && (hemi[0] == b'S' || hemi[0] == b'W') { -deg7 } else { deg7 })
}

fn parse_u32_slice(s: &[u8]) -> Option<u32> {
    if s.is_empty() { return None; }
    let mut val: u32 = 0;
    for &b in s {
        if b < b'0' || b > b'9' { return None; }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
