// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[pressure_service]` section of CAPS.TOML.

use super::{claim, name_value, parse_string_array, split_kv, uint_only, ParseError};
use crate::types::{MaybeStr, PressureSpec, Topology};

/// The `[pressure_service]` section: `task`, `trim_wait_ms` and `terminates` (all required).
pub(super) struct PressureStage<'a> {
    task: MaybeStr<'a>,
    trim_wait_ms: u32,
    terminates: [MaybeStr<'a>; crate::types::PRESSURE_TERMINATES_MAX],
    terminates_len: usize,
    seen: u16,
}

impl<'a> PressureStage<'a> {
    pub(super) fn new() -> Self {
        Self {
            task: MaybeStr::from_bytes(&[]),
            trim_wait_ms: 0,
            terminates: [MaybeStr::from_bytes(&[]); crate::types::PRESSURE_TERMINATES_MAX],
            terminates_len: 0,
            seen: 0,
        }
    }

    pub(super) fn kv(&mut self, line: &'a [u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"task" => 1,
            b"trim_wait_ms" => 2,
            b"terminates" => 4,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => self.task = name_value(after)?,
            2 => self.trim_wait_ms = uint_only(after, u32::MAX as u64)? as u32,
            _ => {
                self.terminates_len =
                    parse_string_array(after, crate::types::MAX_TASK_NAME_LEN, &mut self.terminates, ParseError::BadValue)?;
            }
        }
        Ok(())
    }

    pub(super) fn commit(self, topology: &mut Topology<'a>) -> Result<(), ParseError> {
        if self.seen != 7 {
            return Err(ParseError::MissingField);
        }
        let spec = PressureSpec::new(self.task, self.trim_wait_ms, &self.terminates[..self.terminates_len])
            .ok_or(ParseError::BadValue)?;
        topology.set_pressure_service(spec).map_err(ParseError::Admission)
    }
}
