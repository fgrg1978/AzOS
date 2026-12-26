// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A later minor is read for what this format knows. An unknown critical part refuses the receipt. Another major is refused by name.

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

/// Compact payloads of `p` as a later minor writes them, plus one part numbered `extra`.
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

/// A later minor of both forms decodes to what this format knows. The full form's minor nibble is not read, an origin or tier outside its closed list reads as unset in the full and the word form, and an unknown receipt part is left out.
/// **Canary** `canary-decision-exact-version`: the later minor is refused, red.
#[test]
fn compat_a_later_minor_of_either_form_decodes_what_it_knows() {
    let p = rec();
    let mut b = p.to_bytes();
    assert_eq!(b[PROVENANCE_OFF_VERSION], 1 << 4 | 1, "the full form is 1.1");
    b[PROVENANCE_OFF_VERSION] = 2 << 4 | 1;
    b[102] = 0x55;
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p));
    let later = later_compact(&p, 2, 6);
    let q = ProvenanceRecord::from_compact(&slices(&later)).expect("a later minor's receipt");
    assert_eq!((q.rule, q.verdict, q.subject, q.seq, q.n, q.clock_ns, q.topology_row_id), (p.rule, p.verdict, 9, p.seq, p.n, 5_000, 4));
    assert_eq!(compact_key(&later[4]), Some(((p.rule, p.verdict, p.seq as u32), 6)));
    let mut w = p.to_words();
    assert_eq!(PROVENANCE_WORDS, w.len());
    w[12] |= 0xBEEF << 48;
    assert_eq!(ProvenanceRecord::from_words(&w), p);
}

/// Bytes past [`PROVENANCE_SIZE`] (a later minor's field at the end) are skipped. **Canary** `canary-decision-exact-length`: a longer record is refused, red.
#[test]
fn compat_the_bytes_past_the_full_form_are_skipped() {
    let p = rec();
    let mut b = p.to_bytes().to_vec();
    b.extend_from_slice(&[0x77; 8]);
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p));
}

/// The seal's reader takes a later minor's receipt that carries the launch part and a part it does not know, and still finds the
/// sealed event it was written for; an unknown part marked [`PART_CRITICAL`] makes it unreadable there too.
/// Mutants `seclog-receipt-exact-version`, `seclog-receipt-critical-skipped`.
#[test]
fn compat_the_seal_reader_skips_a_later_minor() {
    use azos_seclog::receipt::{Receipt, Seal};
    use azos_seclog::{Class, Event};
    let mut p = rec();
    (p.launch, p.present) = (0x00AB_CD01_0003_0007, p.present | azos_decision::PRESENT_LAUNCH);
    let e = Event::of(p.seq, p.subject, p.rule, p.verdict, Class::Safety, p.n);
    let later = later_compact(&p, 2, 6);
    assert!(later.iter().any(|b| b[0] == COMPACT_EXT_CODE && b[3] & 0xF == 5), "the launch part is written");
    let r = Receipt::from_parts(&slices(&later)).expect("a later minor's receipt");
    assert_eq!((r.id, r.n), (p.seq, p.n));
    assert_eq!(r.seal(&[e]), Seal::Chained);
    assert_eq!(r.seal(&[Event { subject: p.subject + 1, ..e }]), Seal::Unverified);
    assert_eq!(Receipt::from_parts(&slices(&later_compact(&p, 2, PART_CRITICAL | 1))), None);
}

/// An unknown part marked [`PART_CRITICAL`] refuses the receipt. It would change what the receipt says. **Canary** `canary-decision-critical-skipped`: the part is left out and the receipt reads, red.
#[test]
fn compat_an_unknown_critical_part_refuses_the_receipt() {
    let later = later_compact(&rec(), 2, PART_CRITICAL | 1);
    assert_eq!(ProvenanceRecord::from_compact(&slices(&later)), Err(ProvError::Critical(PART_CRITICAL | 1)));
}

/// Another major of either form is refused before anything in it is read, by name and with both versions. The server's decoder drops that record and keeps the rest. **Canary** `canary-decision-any-major`: it is read as this one, red.
#[test]
fn compat_a_later_major_is_refused_by_name() {
    let p = rec();
    let mut b = p.to_bytes();
    b[PROVENANCE_OFF_VERSION] = 3;
    assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Version { form: "decision/full", reader: (1, 1), record: (3, 0) }));
    let mut parts: Vec<[u8; COMPACT_BYTES]> = p.to_compact().as_slice().to_vec();
    for x in &mut parts {
        x[3] = 3 << 4 | (x[3] & 0xF);
    }
    assert_eq!(
        ProvenanceRecord::from_compact(&slices(&parts)),
        Err(ProvError::Version { form: "decision/compact", reader: (1, 1), record: (3, 0) })
    );
    assert_eq!(compact_key(&parts[0]), None);
    let mut both = p.to_bytes().to_vec();
    both.extend_from_slice(&b);
    assert_eq!(BinSource::<crate::Ring>::new().load(&both), 1);
    assert_eq!(both.len(), 2 * PROVENANCE_SIZE);
}

/// A record of minor 0 is 152 bytes and has no launch, whatever bytes follow it; its receipt has no launch part.
///
/// Mutant: `record-minor-0-refused`.
#[test]
fn minor_0_has_no_launch() {
    use azos_decision::{PRESENT_LAUNCH, PROVENANCE_OFF_LAUNCH, PROVENANCE_SIZE_MINOR_0};
    assert_eq!((PROVENANCE_SIZE_MINOR_0, PROVENANCE_OFF_LAUNCH, PROVENANCE_SIZE), (152, 152, 160));
    let p = rec();
    let mut b = p.to_bytes();
    b[PROVENANCE_OFF_VERSION] = 1;
    b[PROVENANCE_OFF_LAUNCH..].fill(0x77);
    for n in [PROVENANCE_SIZE_MINOR_0, PROVENANCE_SIZE] {
        assert_eq!(ProvenanceRecord::from_bytes(&b[..n]), Ok(p), "{n} bytes");
    }
    assert_eq!(ProvenanceRecord::from_bytes(&b[..PROVENANCE_SIZE_MINOR_0 - 1]), Err(ProvError::Short));
    let earlier = later_compact(&p, 0, 6);
    let q = ProvenanceRecord::from_compact(&slices(&earlier[..4])).expect("a receipt of minor 0");
    assert_eq!((q.launch, q.present & PRESENT_LAUNCH), (0, 0));
}
