// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! First word of a `Rule::ReceiptCaveat` record: which receipt a use of a receipt-conditioned warrant lacked.
//! Bits 0..8 caveat kind, 8..24 device (`effect kind << 8 | subject`), 24..32 receipt kind, 32..40 cause, else 0. Next: age in ms of the newest receipt of that kind (0 if none), then the limit in ms.
use core::fmt;

/// Receipt-caveat kind. Same value as `azos_caps::cap::caveat::RECEIPT`.
pub const CAVEAT: u8 = 5;
/// An effect toward the safe state (a stop).
pub const KIND_SAFE: u8 = 0;
/// A reversible effect (a drive).
pub const KIND_REVERSIBLE: u8 = 1;

/// The device has left no receipt of this kind.
pub const MISSING: u8 = 1;
/// The newest receipt of this kind is older than the caveat allows.
pub const OLD: u8 = 2;
/// A later receipt of the contrary kind contradicts it.
pub const CONTRADICTED: u8 = 3;

pub const fn word(device: u16, kind: u8, cause: u8) -> u64 {
    CAVEAT as u64 | (device as u64) << 8 | (kind as u64) << 24 | (cause as u64) << 32
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    pub device: u16,
    pub kind: u8,
    pub cause: u8,
}

impl Refusal {
    pub const fn decode(w: u64) -> Option<Refusal> {
        let cause = (w >> 32) as u8;
        if w as u8 != CAVEAT || w >> 40 != 0 || cause < MISSING || cause > CONTRADICTED {
            return None;
        }
        Some(Refusal { device: (w >> 8) as u16, kind: (w >> 24) as u8, cause })
    }

    pub const fn cause_name(&self) -> &'static str {
        match self.cause {
            MISSING => "missing",
            OLD => "old",
            _ => "contradicted",
        }
    }

    pub const fn kind_name(&self) -> &'static str {
        match self.kind {
            KIND_SAFE => "safe-state",
            KIND_REVERSIBLE => "reversible",
            _ => "?",
        }
    }

    pub fn write_numbers(&self, age_ms: u64, limit_ms: u64, w: &mut impl fmt::Write) -> fmt::Result {
        write!(
            w,
            " device={}:{} receipt={}({}) cause={}",
            self.device >> 8,
            self.device & 0xff,
            self.kind,
            self.kind_name(),
            self.cause_name()
        )?;
        if self.cause != MISSING {
            write!(w, " age_ms={}", age_ms)?;
        }
        write!(w, " limit_ms={}", limit_ms)
    }
}
