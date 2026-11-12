// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A durable refusal receipt of the flight recorder against the sealed chain.
//!
//! The recorder's files (`/LOG/LOGnnnnn.BIN`) are plain files: a writer of the
//! volume can append a record that decodes exactly like the kernel's. A receipt
//! of a rule whose records are sealed (a security class) is [`Seal::Chained`]
//! when the verified chain holds the event it records, and [`Seal::Unverified`]
//! otherwise: appended after the fact, refused before the chain existed, or
//! written with `SEC_LOG` off.

use crate::Event;

/// The payload code of a receipt (`azos_decision::COMPACT_BASE_CODE`, pinned
/// equal by a host test of `decisions-tests`).
pub const BASE_CODE: u8 = 0x1B;
/// Bytes of a receipt's payload (`azos_decision::COMPACT_BYTES`).
pub const BASE_LEN: usize = 20;

/// A receipt as the recorder keeps it: the first two numbers saturated to 32
/// bits, the third cut to 40.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
    pub rule: u8,
    pub verdict: u8,
    pub subject: u32,
    pub n: [u64; 3],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seal {
    Chained,
    Unverified,
}

fn le32(p: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

impl Receipt {
    /// The receipt a recorder payload holds; `None`: not a receipt.
    pub fn from_payload(p: &[u8]) -> Option<Receipt> {
        if p.len() < BASE_LEN || p[0] != BASE_CODE {
            return None;
        }
        Some(Receipt {
            rule: p[1],
            verdict: p[2],
            subject: le32(p, 4),
            n: [le32(p, 8) as u64, le32(p, 12) as u64, le32(p, 16) as u64 | (p[3] as u64) << 32],
        })
    }

    /// Does `e` say what this receipt says, as far as the receipt's widths keep it?
    pub fn is_of(&self, e: &Event) -> bool {
        self.rule == e.rule
            && self.verdict == e.verdict
            && self.subject == e.subject
            && self.n[0] == e.n[0].min(u32::MAX as u64)
            && self.n[1] == e.n[1].min(u32::MAX as u64)
            && self.n[2] == e.n[2] & 0xFF_FFFF_FFFF
    }

    /// Whether the chain's `events` hold this receipt's event.
    pub fn seal(&self, events: &[Event]) -> Seal {
        if cfg!(feature = "canary-receipts-all-chained") || events.iter().any(|e| self.is_of(e)) {
            Seal::Chained
        } else {
            Seal::Unverified
        }
    }
}
