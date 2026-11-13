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
//!
//! A receipt is the compact form of `azos_decision::ProvenanceRecord`: a head
//! and three parts, a fourth when the subject has an image hash, each of
//! [`BASE_LEN`] bytes, every number whole. The constants are pinned equal to
//! the writer's by a host test of `decisions-tests`.

use crate::Event;

/// The code of a receipt's head (`azos_decision::COMPACT_BASE_CODE`).
pub const BASE_CODE: u8 = 0x1B;
/// The code of a receipt's other parts (`azos_decision::COMPACT_EXT_CODE`).
pub const EXT_CODE: u8 = 0x1C;
/// The layout version, the high nibble of every part's byte 3
/// (`azos_decision::COMPACT_VERSION`).
pub const VERSION: u8 = 2;
/// Bytes of one part (`azos_decision::COMPACT_BYTES`).
pub const BASE_LEN: usize = 20;

const PART_N1: u8 = 1;
const PART_N2: u8 = 2;
const PART_CLOCK: u8 = 3;
const PART_IMAGE: u8 = 4;
/// The head and the parts 1..=3; the image part is optional.
const REQUIRED_PARTS: u8 = 0b1111;

/// A receipt as the recorder keeps it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
    /// The decision's id (`Event::id`).
    pub id: u64,
    pub rule: u8,
    pub verdict: u8,
    pub subject: u32,
    pub n: [u64; 3],
    pub image_hash_prefix: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seal {
    Chained,
    Unverified,
}

/// What every part of one receipt carries alike: the rule, the verdict and the
/// low half of the id.
pub type Key = (u8, u8, u32);

fn le32(p: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn le64(p: &[u8], at: usize) -> u64 {
    le32(p, at) as u64 | (le32(p, at + 4) as u64) << 32
}

/// The receipt a recorder payload is a part of, and the part's number (0: the
/// head); `None`: not a part of a receipt of this layout.
pub fn part_of(p: &[u8]) -> Option<(Key, u8)> {
    if p.len() < BASE_LEN || p[3] >> 4 != VERSION {
        return None;
    }
    let part = p[3] & 0xF;
    let ok = match p[0] {
        BASE_CODE => part == 0,
        EXT_CODE => (PART_N1..=PART_IMAGE).contains(&part),
        _ => false,
    };
    ok.then(|| ((p[1], p[2], le32(p, 4)), part))
}

impl Receipt {
    /// The receipt the payloads of ONE receipt make, in any order; `None` when
    /// one is not a part of it, a part comes twice, or the head or a part
    /// 1..=3 is missing (a receipt a reset cut).
    pub fn from_parts(parts: &[&[u8]]) -> Option<Receipt> {
        let head = parts.iter().find(|p| part_of(p).is_some_and(|(_, n)| n == 0))?;
        let (key, _) = part_of(head)?;
        let mut r = Receipt { id: key.2 as u64, rule: key.0, verdict: key.1, subject: le32(head, 8), n: [le64(head, 12), 0, 0], image_hash_prefix: 0 };
        let mut seen = 0u8;
        for p in parts {
            let (k, n) = part_of(p)?;
            if k != key || seen & 1 << n != 0 {
                return None;
            }
            seen |= 1 << n;
            match n {
                PART_N1 => r.n[1] = le64(p, 8),
                PART_N2 => r.n[2] = le64(p, 8),
                PART_CLOCK => r.id |= (le32(p, 16) as u64) << 32,
                PART_IMAGE => r.image_hash_prefix = le64(p, 8),
                _ => {}
            }
        }
        (seen & REQUIRED_PARTS == REQUIRED_PARTS).then_some(r)
    }

    /// Does `e` say what this receipt says? The topology row is not compared:
    /// a placement's receipt names the placed row, its event the caller's.
    pub fn is_of(&self, e: &Event) -> bool {
        self.id == e.id
            && self.rule == e.rule
            && self.verdict == e.verdict
            && self.subject == e.subject
            && self.n == e.n
            && self.image_hash_prefix == e.image_hash_prefix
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
