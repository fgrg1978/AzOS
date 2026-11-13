// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decision record's byte forms written by a later format, read by this
//! one: a later minor is read for what this format knows of it, a critical
//! part it does not know refuses the receipt, another major is refused by
//! name.

use crate::bin::BinSource;
use azos_decision::{
    compact_key, ProvError, ProvenanceRecord, Rule, Verdict, COMPACT_BYTES, COMPACT_EXT_CODE, PART_CRITICAL, PROVENANCE_OFF_VERSION,
    PROVENANCE_SIZE, PROVENANCE_WORDS,
};

fn rec() -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(Rule::CapDenial as u8, Verdict::Deny as u8, 9, [1, 2, 3]);
    p.seq = 0x2_0000_0007;
    p.clock_ns = 5_000;
    p.topology_row_id = 4;
    p.session_id = 3;
    p
}

/// The compact payloads of `p` as a later compact minor writes them, with
/// one more part of number `extra`.
fn later_compact(p: &ProvenanceRecord, minor: u8, extra: u8) -> Vec<[u8; COMPACT_BYTES]> {
    let mut parts: Vec<[u8; COMPACT_BYTES]> = p.to_compact().as_slice().to_vec();
    let mut more = parts[1];
    more[0] = COMPACT_EXT_CODE;
    more[3] = more[3] & 0xF0 | extra;
    more[8..].fill(0x5A);
    parts.push(more);
    for b in &mut parts {
        let part = b[3] & 0xF;
        b[3] = (minor << 2 | (b[3] >> 4 & 3)) << 4 | part;
    }
    parts
}

fn slices(v: &[[u8; COMPACT_BYTES]]) -> Vec<&[u8]> {
    v.iter().map(|b| &b[..]).collect()
}

/// A later minor of both forms decodes to what this format knows: the full
/// form's minor nibble and reserved byte are not read, a receipt's part of a
/// number this reader does not know is left out, and the word form's reserved
/// bits (where a later interface level carries a field) are not read either.
/// **Canary** `canary-decision-exact-version`: the later minor is refused,
/// red.
#[test]
fn compat_a_later_minor_of_either_form_decodes_what_it_knows() {
    let p = rec();
    let mut b = p.to_bytes();
    assert_eq!(b[PROVENANCE_OFF_VERSION], 0, "the full form is 0.0, as its byte 2 always was");
    b[PROVENANCE_OFF_VERSION] = 1 << 4;
    b[3] = 0x55;
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p));
    let later = later_compact(&p, 1, 5);
    let q = ProvenanceRecord::from_compact(&slices(&later)).expect("a later minor's receipt");
    assert_eq!((q.rule, q.verdict, q.subject, q.seq, q.n, q.clock_ns, q.topology_row_id), (p.rule, p.verdict, 9, p.seq, p.n, 5_000, 4));
    assert_eq!(compact_key(&later[4]), Some(((p.rule, p.verdict, p.seq as u32), 5)));
    let mut w = p.to_words();
    assert_eq!(PROVENANCE_WORDS, w.len());
    w[0] |= 0xBEEF << 16;
    assert_eq!(ProvenanceRecord::from_words(&w), p);
}

/// The bytes past the full form's [`PROVENANCE_SIZE`] (a later minor's field
/// at the end) are skipped. **Canary** `canary-decision-exact-length`: a
/// longer record is refused, red.
#[test]
fn compat_the_bytes_past_the_full_form_are_skipped() {
    let p = rec();
    let mut b = p.to_bytes().to_vec();
    b.extend_from_slice(&[0x77; 8]);
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p));
}

/// A receipt part a later minor marks critical ([`PART_CRITICAL`]), one this
/// reader does not know, refuses the whole receipt: it would change what the
/// receipt says. **Canary** `canary-decision-critical-skipped`: the part is
/// left out and the receipt reads, red.
#[test]
fn compat_an_unknown_critical_part_refuses_the_receipt() {
    let later = later_compact(&rec(), 1, PART_CRITICAL | 1);
    assert_eq!(ProvenanceRecord::from_compact(&slices(&later)), Err(ProvError::Critical(PART_CRITICAL | 1)));
}

/// Another major of either form is refused before anything in it is read,
/// by name and with both versions; the server's decoder drops such a record
/// and keeps the rest. **Canary** `canary-decision-any-major`: it is read as
/// this one, red.
#[test]
fn compat_a_later_major_is_refused_by_name() {
    let p = rec();
    let mut b = p.to_bytes();
    b[PROVENANCE_OFF_VERSION] = 1;
    assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Version { form: "decision/full", reader: (0, 0), record: (1, 0) }));
    let mut parts: Vec<[u8; COMPACT_BYTES]> = p.to_compact().as_slice().to_vec();
    for x in &mut parts {
        x[3] = 3 << 4 | (x[3] & 0xF);
    }
    assert_eq!(
        ProvenanceRecord::from_compact(&slices(&parts)),
        Err(ProvError::Version { form: "decision/compact", reader: (2, 0), record: (3, 0) })
    );
    assert_eq!(compact_key(&parts[0]), None);
    let mut both = p.to_bytes().to_vec();
    both.extend_from_slice(&b);
    assert_eq!(BinSource::new().load(&both), 1);
    assert_eq!(both.len(), 2 * PROVENANCE_SIZE);
}
