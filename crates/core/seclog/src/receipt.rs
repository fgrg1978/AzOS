// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A refusal receipt checked against the sealed chain.
//! Recorder files are plain bytes, so a volume writer can append a record that decodes like one the kernel wrote. The receipt is [`Seal::Chained`] when the verified chain holds the event, and [`Seal::Unverified`] otherwise.
//! Compact layout of `azos_decision::ProvenanceRecord`: a head, parts 1..=3, and optional image and launch parts. Each part is [`BASE_LEN`] bytes.

use crate::Event;

/// Head code. Same value as `azos_decision::COMPACT_BASE_CODE`.
pub const BASE_CODE: u8 = 0x1B;
/// Code of the other parts. Same value as `azos_decision::COMPACT_EXT_CODE`.
pub const EXT_CODE: u8 = 0x1C;
/// High nibble of byte 3 in every part. Same value as `azos_decision::COMPACT_VERSION`.
pub const VERSION: u8 = 1 << 2 | 1;
/// The major in it: another one is not read, another minor is.
const MAJOR: u8 = 3;
/// Length of one part. Same value as `azos_decision::COMPACT_BYTES`.
pub const BASE_LEN: usize = 20;

const PART_N1: u8 = 1;
const PART_N2: u8 = 2;
const PART_CLOCK: u8 = 3;
const PART_IMAGE: u8 = 4;
/// From here on a part not known here makes the receipt unreadable. Same value as `azos_decision::PART_CRITICAL`.
const PART_CRITICAL: u8 = 8;
/// Head and parts 1..=3. The image part is optional.
const REQUIRED_PARTS: u8 = 0b1111;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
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
    Recorded,
    Unverified,
}

/// Rule, verdict, and the low half of the id. Every part of one receipt carries the same key.
pub type Key = (u8, u8, u32);

fn le32(p: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn le64(p: &[u8], at: usize) -> u64 {
    le32(p, at) as u64 | (le32(p, at + 4) as u64) << 32
}

/// Receipt a payload belongs to, and its part number (`0` is the head). `None` when the bytes are not part of this layout.
pub fn part_of(p: &[u8]) -> Option<(Key, u8)> {
    if p.len() < BASE_LEN || p[3] >> 4 & MAJOR != VERSION & MAJOR {
        return None;
    }
    let part = p[3] & 0xF;
    let ok = match p[0] {
        BASE_CODE => part == 0,
        EXT_CODE => (PART_N1..PART_CRITICAL).contains(&part),
        _ => false,
    };
    ok.then(|| ((p[1], p[2], le32(p, 4)), part))
}

impl Receipt {
    /// Receipt these payloads make, in any order. `None` when one is not a part, a part repeats, or the head or a part 1..=3 is missing, as a reset leaves it.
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

    /// The topology row is not compared: a placement's receipt names the placed row, its event the caller's. Nor is the launch, which the
    /// event does not have: a chained receipt vouches for its numbers, not for its launch.
    pub fn is_of(&self, e: &Event) -> bool {
        self.id == e.id
            && self.rule == e.rule
            && self.verdict == e.verdict
            && self.subject == e.subject
            && self.n == e.n
            && self.image_hash_prefix == e.image_hash_prefix
    }

    pub fn seal(&self, events: &[Event]) -> Seal {
        if cfg!(feature = "canary-receipts-all-chained") || events.iter().any(|e| self.is_of(e)) {
            Seal::Chained
        } else {
            Seal::Unverified
        }
    }
}
