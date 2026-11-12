// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The universal receipt's full form (version 2, 152 bytes): the layout the
// design table fixes, the decoder's refusals, and what a record with no group
// captured looks like. The offsets are written out here, apart from the
// crate's own constants, so a change to either side goes red.

use azos_decision::{Cite, ProvError, PRESENT_ROW, ProvenanceRecord, PROVENANCE_SIZE, PROVENANCE_VERSION, PROVENANCE_WORDS};
use azos_decision::{PRESENT_AUTHORITY, PRESENT_CLOCK, PRESENT_IMAGE, PRESENT_SITE, PRESENT_SLACK};
use core::mem::offset_of;

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

/// Every field set to a value nothing else shares.
fn sentinel() -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(0x11, 0x22, 0x3344_5566, [0xA1A1, 0xA2A2, 0xA3A3]);
    p.seq = 0x0102_0304_0506_0708;
    p.clock_ns = 0x1112_1314_1516_1718;
    p.slack_unit = 0x33;
    p.slack = 0x2122_2324_2526_2728;
    p.warrant = 0x3132_3334_3536_3738;
    p.parent = 0x4142_4344_4546_4748;
    p.image_hash_prefix = 0x5152_5354_5556_5758;
    p.session_id = 0x6162_6364_6566_6768;
    p.topology_row_id = 0x7172_7374;
    p.node_id = 0x8182_8384;
    p.signer = 0x9192;
    p.present = 0x01FF;
    p.cite_count = 0xB1;
    p.site = 0xB2;
    p.cites[0] = Cite { stream: 0xC1C2, pad0: 0, generation: 0xC3C4_C5C6, seq: 0xC7C8_C9CA, pad1: 0, ts_ns: 0xCBCC_CDCE_CFD0_D1D2 };
    p.cites[1] = Cite { stream: 0xE1E2, pad0: 0, generation: 0xE3E4_E5E6, seq: 0xE7E8_E9EA, pad1: 0, ts_ns: 0xEBEC_EDEE_EFF0_F1F2 };
    p
}

/// The table of the design, section 2.2: the sizes, and each field at its offset.
/// **Canary.** Swap two offsets in the encoder: the field the assertion names
/// goes red.
#[test]
fn receipt_full_form_matches_the_design_table() {
    assert_eq!((PROVENANCE_SIZE, PROVENANCE_WORDS, PROVENANCE_VERSION), (152, 19, 2));
    assert_eq!(core::mem::size_of::<ProvenanceRecord>(), 152);
    let b = sentinel().to_bytes();
    assert_eq!((b[0], b[1], b[2], b[3]), (0x11, 0x22, PROVENANCE_VERSION, 0x33));
    assert_eq!(le32(&b, 4), 0x3344_5566);
    assert_eq!(le64(&b, 8), 0x0102_0304_0506_0708);
    assert_eq!(le64(&b, 16), 0x1112_1314_1516_1718);
    assert_eq!((le64(&b, 24), le64(&b, 32), le64(&b, 40)), (0xA1A1, 0xA2A2, 0xA3A3));
    assert_eq!(le64(&b, 48), 0x2122_2324_2526_2728);
    assert_eq!(le64(&b, 56), 0x3132_3334_3536_3738);
    assert_eq!(le64(&b, 64), 0x4142_4344_4546_4748);
    assert_eq!(le64(&b, 72), 0x5152_5354_5556_5758);
    assert_eq!(le64(&b, 80), 0x6162_6364_6566_6768);
    assert_eq!((le32(&b, 88), le32(&b, 92)), (0x7172_7374, 0x8182_8384));
    assert_eq!((le16(&b, 96), le16(&b, 98)), (0x9192, 0x01FF));
    assert_eq!((b[100], b[101], le16(&b, 102)), (0xB1, 0xB2, 0));
    assert_eq!((le16(&b, 104), le16(&b, 106), le32(&b, 108), le32(&b, 112), le32(&b, 116)), (0xC1C2, 0, 0xC3C4_C5C6, 0xC7C8_C9CA, 0));
    assert_eq!(le64(&b, 120), 0xCBCC_CDCE_CFD0_D1D2);
    assert_eq!((le16(&b, 128), le32(&b, 132), le32(&b, 136)), (0xE1E2, 0xE3E4_E5E6, 0xE7E8_E9EA));
    assert_eq!(le64(&b, 144), 0xEBEC_EDEE_EFF0_F1F2);
    // The struct is the wire: no field moves without the table.
    assert_eq!(offset_of!(ProvenanceRecord, subject), 4);
    assert_eq!(offset_of!(ProvenanceRecord, seq), 8);
    assert_eq!(offset_of!(ProvenanceRecord, clock_ns), 16);
    assert_eq!(offset_of!(ProvenanceRecord, n), 24);
    assert_eq!(offset_of!(ProvenanceRecord, slack), 48);
    assert_eq!(offset_of!(ProvenanceRecord, warrant), 56);
    assert_eq!(offset_of!(ProvenanceRecord, parent), 64);
    assert_eq!(offset_of!(ProvenanceRecord, image_hash_prefix), 72);
    assert_eq!(offset_of!(ProvenanceRecord, session_id), 80);
    assert_eq!(offset_of!(ProvenanceRecord, topology_row_id), 88);
    assert_eq!(offset_of!(ProvenanceRecord, signer), 96);
    assert_eq!(offset_of!(ProvenanceRecord, present), 98);
    assert_eq!(offset_of!(ProvenanceRecord, cites), 104);
}

/// Bytes, words and the record are one thing. **Canary.** Order two words of
/// `to_words` differently from the bytes: the word loop goes red.
#[test]
fn receipt_round_trips_through_bytes_and_words() {
    let p = sentinel();
    let b = p.to_bytes();
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p));
    let w = p.to_words();
    assert_eq!(ProvenanceRecord::from_words(&w), p);
    for (k, v) in w.iter().enumerate() {
        assert_eq!(*v, le64(&b, 8 * k), "word {k}");
    }
}

/// A reader refuses a layout it does not know, and a non-zero reserved field.
/// **Canary** (`provenance-version-skip-canary`: the decoder accepts any
/// version): the first loop goes red.
#[test]
fn receipt_decoder_refuses_another_version_and_reserved_bytes() {
    let good = sentinel().to_bytes();
    for v in [0u8, 1, 3, 255] {
        let mut b = good;
        b[2] = v;
        assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Version(v)), "version {v}");
    }
    for at in [102usize, 103] {
        let mut b = good;
        b[at] = 1;
        assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Reserved), "reserved byte {at}");
    }
    assert_eq!(ProvenanceRecord::from_bytes(&good[..151]), Err(ProvError::Short));
}

/// A record nothing was captured on: no group bit, every group field zero.
/// **Canary.** Let `new` set a bit or a default: the assertions go red.
#[test]
fn receipt_without_a_group_is_zero_outside_the_core() {
    let mut p = ProvenanceRecord::new(1, 1, 7, [5, 6, 7]);
    p.seq = 9;
    let b = p.to_bytes();
    assert_eq!(le16(&b, 98), 0, "no present bit");
    let core = [0usize..3, 4..8, 8..16, 24..48];
    for (i, v) in b.iter().enumerate() {
        if !core.iter().any(|r| r.contains(&i)) {
            assert_eq!(*v, 0, "byte {i} is outside the core and not captured");
        }
    }
}

/// Each setter marks its own group, and a clock of 0 (none installed) is not a
/// captured clock. **Canary.** Drop the `present |=` of `set_authority`: red.
#[test]
fn receipt_setters_mark_their_group() {
    let mut p = ProvenanceRecord::new(1, 1, 7, [0; 3]);
    p.set_clock(0);
    assert_eq!(p.present, 0);
    p.set_clock(5);
    p.set_slack(1, 2);
    p.set_authority(3, 4);
    p.set_row(5, 6);
    p.set_image(7);
    p.set_site(9);
    let want = PRESENT_CLOCK | PRESENT_SLACK | PRESENT_AUTHORITY | PRESENT_ROW | PRESENT_IMAGE | PRESENT_SITE;
    assert_eq!(p.present, want);
    assert_eq!((p.warrant, p.parent, p.topology_row_id, p.signer, p.site), (3, 4, 5, 6, 9));
}

// ── the builder ─────────────────────────────────────────────────────────────

use azos_decision::{Receipt, Rule, Verdict};
use std::sync::Mutex;

/// The decision crate's statics are the process's: one writer at a time.
static GUARD: Mutex<()> = Mutex::new(());
fn guard() -> std::sync::MutexGuard<'static, ()> {
    GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

fn held(id: u64) -> ProvenanceRecord {
    assert_ne!(id, 0, "a refusal is a receipt");
    azos_decision::lookup(id).expect("the refusal is in the journal")
}

/// What two writes of one decision must share: everything but the id and the
/// clock.
fn same_decision(mut p: ProvenanceRecord) -> ProvenanceRecord {
    p.seq = 0;
    p.set_clock(0);
    p.clock_ns = 0;
    p.present &= !PRESENT_CLOCK;
    p
}

/// `record`, `record_receipt` and `record_keyed` are the builder: the record
/// each leaves is the one `Receipt::new(..).write()` leaves. **Canary**
/// (`receipt-wrapper-diverges-canary`): `record_keyed` names an image.
#[test]
fn receipt_wrappers_write_what_the_builder_writes() {
    let _g = guard();
    let (rule, verdict, subject, n) = (Rule::DeadlineAdmission, Verdict::Refuse, 6100, [1, 2, 3]);
    let via_builder = same_decision(held(Receipt::new(rule, verdict, subject, n).write()));
    azos_decision::record(rule, verdict, subject, n);
    let via_record = same_decision(held(azos_decision::total()));
    let via_receipt = same_decision(held(azos_decision::record_receipt(rule, verdict, subject, n)));
    let via_keyed = same_decision(held(azos_decision::record_keyed(rule, verdict, subject, subject, n)));
    assert_eq!(via_record, via_builder);
    assert_eq!(via_receipt, via_builder);
    assert_eq!(via_keyed, via_builder);
}

/// The image prefix and the row a caller names reach the journal with their
/// bits; a placement names its own row. **Canary**
/// (`receipt-builder-drops-origin-canary`): the setters store nothing.
#[test]
fn receipt_builder_keeps_the_image_and_the_row() {
    let _g = guard();
    let p = held(Receipt::new(Rule::PackageInstall, Verdict::Refuse, 0, [0, 2, 3]).row(12, 0).image(0x1122_3344_5566_7788).write());
    assert_eq!((p.topology_row_id, p.image_hash_prefix), (12, 0x1122_3344_5566_7788));
    assert_eq!(p.present & (PRESENT_ROW | PRESENT_IMAGE), PRESENT_ROW | PRESENT_IMAGE);
    let bare = held(Receipt::new(Rule::PackageInstall, Verdict::Refuse, 0, [0, 2, 3]).write());
    assert_eq!(bare.present & (PRESENT_ROW | PRESENT_IMAGE), 0, "a group the caller did not name is not captured");
}

/// RECEIPT_PROVENANCE on: the authority, the signer and the site a caller
/// names are captured, with their bits. **Canary**
/// (`receipt-authority-skip-canary`): the authority setter stores nothing.
#[cfg(feature = "receipt-provenance")]
#[test]
fn receipt_provenance_on_captures_authority_signer_and_site() {
    let _g = guard();
    let id = Receipt::new(Rule::EffectDeadline, Verdict::Refuse, 7, [1, 2, 3]).authority(0xAA, 0xBB).row(4, 2).site(3).write();
    let p = held(id);
    assert_eq!((p.warrant, p.parent, p.topology_row_id, p.signer, p.site), (0xAA, 0xBB, 4, 2, 3));
    assert_eq!(p.present & (PRESENT_AUTHORITY | PRESENT_ROW | PRESENT_SITE), PRESENT_AUTHORITY | PRESENT_ROW | PRESENT_SITE);
}

/// RECEIPT_PROVENANCE off: the same calls leave the authority, the signer and
/// the site at 0 with their bits clear (the row, which is not behind the
/// symbol, stays). **Canary** (`receipt-provenance-leak-canary`): the setters
/// store anyway.
#[cfg(not(feature = "receipt-provenance"))]
#[test]
fn receipt_provenance_off_leaves_authority_signer_and_site_clear() {
    let _g = guard();
    let id = Receipt::new(Rule::EffectDeadline, Verdict::Refuse, 7, [1, 2, 3]).authority(0xAA, 0xBB).row(4, 2).site(3).write();
    let p = held(id);
    assert_eq!((p.warrant, p.parent, p.signer, p.site), (0, 0, 0, 0));
    assert_eq!(p.present & (PRESENT_AUTHORITY | PRESENT_SITE), 0);
    assert_eq!((p.topology_row_id, p.present & PRESENT_ROW), (4, PRESENT_ROW));
}
