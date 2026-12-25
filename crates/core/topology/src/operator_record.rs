// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which operator's key this device obeys, beside the topology counter floor: the flight recorder holds the same, and a device that loses
//! one still has the other.
//!
//! ```text
//!   24   4   magic "KOP1"
//!   28   4   sequence of the change that brought the key, u32 little-endian (0: the first key)
//!   32  16   the key's fingerprint
//! ```
//!
//! The sector is kept twice and tagged ([`crate::paired`]).

use azos_crypto::key_handover::{FP_BYTES, SEQUENCE_MAX};

/// First byte of the record in its sector.
pub const RECORD_AT: usize = 24;
/// First byte after the record.
pub const RECORD_END: usize = RECORD_AT + 8 + FP_BYTES;
const MAGIC: [u8; 4] = *b"KOP1";
const _: () = assert!(crate::device_record::TOPO_FLOOR_LEN <= RECORD_AT && RECORD_END <= crate::accounts::RECORD_AT);

/// What a sector holds in the record's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    /// Nothing was ever written there.
    Absent,
    /// Something that is no record.
    Damaged,
    /// The key's fingerprint and its sequence.
    Whole([u8; FP_BYTES], u32),
}

/// Read the record out of its sector.
pub fn decode(sector: &[u8; 512]) -> Record {
    let rec = &sector[RECORD_AT..RECORD_END];
    if rec.iter().all(|&b| b == 0) {
        return Record::Absent;
    }
    let sequence = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
    if rec[..4] != MAGIC || sequence > SEQUENCE_MAX {
        return Record::Damaged;
    }
    let mut fp = [0u8; FP_BYTES];
    fp.copy_from_slice(&rec[8..]);
    Record::Whole(fp, sequence)
}

/// Write the record into `sector` and touch nothing else of it.
pub fn encode(sector: &mut [u8; 512], fp: &[u8; FP_BYTES], sequence: u32) {
    sector[RECORD_AT..RECORD_AT + 4].copy_from_slice(&MAGIC);
    sector[RECORD_AT + 4..RECORD_AT + 8].copy_from_slice(&sequence.to_le_bytes());
    sector[RECORD_AT + 8..RECORD_END].copy_from_slice(fp);
}
