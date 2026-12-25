// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `sensors`: each value of a sensor's record in its quantity's base unit, from what the sensor says of its own channels.

use azos_abi::sensor_sample::{quantity as q, SENSOR_SAMPLE_FLAG_OVERRANGE, SENSOR_SAMPLE_FLAG_SYNTHETIC};
use azos_devif::sensor::{Channel, Sample, SAMPLE_BYTES};
use core::fmt::{self, Write};

/// The name of a quantity and the symbol of its base unit. A number this tool does not know prints as itself.
fn names(quantity: u16) -> Option<(&'static str, &'static str)> {
    Some(match quantity {
        q::ACCELERATION => ("acceleration", " m/s2"),
        q::ANGULAR_RATE => ("rate", " deg/s"),
        q::DISTANCE => ("distance", " m"),
        q::ANGLE => ("angle", " deg"),
        q::COUNT => ("count", ""),
        q::VOLTAGE => ("voltage", " V"),
        q::CURRENT => ("current", " A"),
        q::CHARGE => ("charge", " Ah"),
        q::RATIO => ("ratio", ""),
        q::TEMPERATURE => ("temperature", " C"),
        q::COORDINATE => ("coordinate", " deg"),
        q::FLAGS => ("flags", ""),
        _ => return None,
    })
}

/// `v * num / den` in decimal, with as many digits as `den` has zeros, seven at most.
pub fn write_scaled(w: &mut impl Write, v: i64, num: i32, den: i32) -> fmt::Result {
    let den = i128::from(den.max(1));
    let (mut digits, mut ten) = (0, 1i128);
    while ten < den && digits < 7 {
        digits += 1;
        ten *= 10;
    }
    let scaled = i128::from(v) * i128::from(num) * ten / den;
    if scaled < 0 {
        w.write_char('-')?;
    }
    let abs = scaled.unsigned_abs();
    write!(w, "{}", abs / ten as u128)?;
    if digits > 0 {
        write!(w, ".{:0digits$}", abs % ten as u128)?;
    }
    Ok(())
}

/// One line: `sensor.<n>  voltage 7.400 V  current 1.500 A ...`. `channel(i)` is what the sensor says of value `i`.
pub fn write_line(w: &mut impl Write, n: u32, s: &Sample, mut channel: impl FnMut(u32) -> Option<Channel>) -> fmt::Result {
    let mut rec = [0u8; SAMPLE_BYTES];
    let len = s.copy_to(&mut rec);
    let mut rest = &rec[..len];
    write!(w, "sensor.{n}")?;
    for i in 0.. {
        let Some(ch) = channel(i) else { break };
        let Some((v, after)) = ch.split(rest) else { break };
        rest = after;
        match names(ch.quantity) {
            Some((name, unit)) => {
                write!(w, "  {name} ")?;
                write_scaled(w, v, ch.num, ch.den)?;
                w.write_str(unit)?;
            }
            None => write!(w, "  quantity {} {v}", ch.quantity)?,
        }
    }
    if s.flags & SENSOR_SAMPLE_FLAG_SYNTHETIC != 0 {
        w.write_str("  (simulated)")?;
    }
    if s.flags & SENSOR_SAMPLE_FLAG_OVERRANGE != 0 {
        w.write_str("  (over range)")?;
    }
    w.write_char('\n')
}
