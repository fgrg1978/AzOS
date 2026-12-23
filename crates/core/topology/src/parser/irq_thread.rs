// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[irq_thread.CLASS]` section of CAPS.TOML.

use super::{claim, split_kv, uint_only, ParseError};
use crate::types::{IrqThreadSpec, MaybeStr, Topology};

/// `cpu`, `priority`, `runtime_us` and `period_us`, all required.
pub(super) struct IrqThreadStage {
    /// `None` for a class the kernel does not know.
    spec: Option<IrqThreadSpec>,
    seen: u16,
}

impl IrqThreadStage {
    pub(super) fn new(class: MaybeStr<'_>) -> Self {
        Self { spec: IrqThreadSpec::new(class), seen: 0 }
    }

    pub(super) fn kv(&mut self, line: &[u8]) -> Result<(), ParseError> {
        let spec = self.spec.as_mut().ok_or(ParseError::UnknownSection)?;
        let (key, after) = split_kv(line)?;
        let bit = match key {
            b"cpu" => 1,
            b"priority" => 2,
            b"runtime_us" => 4,
            b"period_us" => 8,
            _ => return Err(ParseError::UnknownField),
        };
        claim(&mut self.seen, bit)?;
        match bit {
            1 => spec.cpu = uint_only(after, 63)? as u8,
            2 => spec.priority = uint_only(after, u8::MAX as u64)? as u8,
            4 => spec.runtime_us = uint_only(after, u32::MAX as u64)? as u32,
            _ => spec.period_us = uint_only(after, u32::MAX as u64)? as u32,
        }
        Ok(())
    }

    pub(super) fn commit(self, topology: &mut Topology<'_>) -> Result<(), ParseError> {
        let spec = self.spec.ok_or(ParseError::UnknownSection)?;
        if self.seen != 15 {
            return Err(ParseError::MissingField);
        }
        topology.push_irq_thread(spec).map_err(ParseError::Admission)
    }
}
