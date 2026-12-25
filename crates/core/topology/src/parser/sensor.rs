// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{claim, quoted_only, split_kv, uint_only, ParseError};
use crate::types::{MaybeStr, SensorChip, SensorPlace, SensorSpec, Shunt, Topology};

/// `0x40`: two hex digits, as the grant of the same device spells them.
fn i2c_addr(text: &[u8]) -> Result<u8, ParseError> {
    match text {
        [b'0', b'x', digits @ ..] if digits.len() == 2 && digits.iter().all(u8::is_ascii_hexdigit) => {
            core::str::from_utf8(digits).ok().and_then(|d| u8::from_str_radix(d, 16).ok()).ok_or(ParseError::BadValue)
        }
        _ => Err(ParseError::BadValue),
    }
}

/// A `[sensor.NAME]` section: `compatible`, then the keys of the part's place (`bus` and `addr`, or `uart` and `baud`) and, for a
/// power monitor, `shunt_uohm` and `max_current_ma`; a receiver may have `pps_gpio`. A key of another kind of part is refused, a missing one is not guessed.
pub(super) struct SensorStage<'a> {
    name: MaybeStr<'a>,
    chip: Option<SensorChip>,
    bus: Option<u8>,
    addr: Option<u8>,
    uart: Option<u8>,
    baud: Option<u32>,
    shunt_uohm: Option<u32>,
    max_current_ma: Option<u32>,
    pps_gpio: Option<u8>,
    seen: u16,
}

impl<'a> SensorStage<'a> {
    pub(super) fn new(name: MaybeStr<'a>) -> Self {
        SensorStage { name, chip: None, bus: None, addr: None, uart: None, baud: None, shunt_uohm: None, max_current_ma: None, pps_gpio: None, seen: 0 }
    }

    pub(super) fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let byte = || uint_only(after, u8::MAX as u64).map(|n| Some(n as u8));
        let word = || uint_only(after, u32::MAX as u64).map(|n| Some(n as u32));
        let bit = match key {
            b"compatible" => 1,
            b"bus" => 2,
            b"addr" => 4,
            b"uart" => 8,
            b"baud" => 16,
            b"shunt_uohm" => 32,
            b"max_current_ma" => 64,
            b"pps_gpio" => 128,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => {
                let word = quoted_only(after, crate::types::MAX_TASK_NAME_LEN)?;
                self.chip = Some(SensorChip::from_bytes(word).ok_or(ParseError::UnknownEnumValue)?);
            }
            2 => self.bus = byte()?,
            4 => self.addr = Some(i2c_addr(quoted_only(after, 4)?)?),
            8 => self.uart = byte()?,
            16 => self.baud = word()?,
            32 => self.shunt_uohm = word()?,
            64 => self.max_current_ma = word()?,
            _ => self.pps_gpio = byte()?,
        }
        Ok(())
    }

    pub(super) fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        let chip = self.chip.ok_or(ParseError::MissingField)?;
        let place = match ((self.bus, self.addr), (self.uart, self.baud)) {
            ((Some(bus), Some(addr)), (None, None)) => SensorPlace::I2c { bus, addr },
            ((None, None), (Some(port), Some(baud))) => SensorPlace::Uart { port, baud },
            ((None, None), _) | (_, (None, None)) => return Err(ParseError::MissingField),
            _ => return Err(ParseError::BadValue),
        };
        let shunt = match (self.shunt_uohm, self.max_current_ma) {
            (Some(uohm), Some(max_current_ma)) => Some(Shunt { uohm, max_current_ma }),
            (None, None) if chip != SensorChip::Ina219 => None,
            _ => return Err(ParseError::MissingField),
        };
        topology.push_sensor(SensorSpec { name: self.name, chip, place, shunt, pps_gpio: self.pps_gpio }).map_err(ParseError::Admission)
    }
}
