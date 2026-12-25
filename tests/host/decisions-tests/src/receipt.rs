// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Offsets are written out here, apart from the crate's constants, so a change on either side goes red.

use azos_decision::{origin, tier, Cite, ProvError, PRESENT_ROW, ProvenanceRecord, PROVENANCE_SIZE, PROVENANCE_VERSION, PROVENANCE_WORDS};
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
    p.launch = 0xF1F2_F3F4_F5F6_F7F8;
    p.cite_count = 0xB1;
    p.site = 0xB2;
    p.cites[0] = Cite { stream: 0xC1C2, pad0: 0, generation: 0xC3C4_C5C6, seq: 0xC7C8_C9CA, pad1: 0, ts_ns: 0xCBCC_CDCE_CFD0_D1D2 };
    p.cites[1] = Cite { stream: 0xE1E2, pad0: 0, generation: 0xE3E4_E5E6, seq: 0xE7E8_E9EA, pad1: 0, ts_ns: 0xEBEC_EDEE_EFF0_F1F2 };
    p
}

/// The design table, section 2.2: sizes and each field's offset.
/// **Canary.** Swap two encoder offsets: the field the assertion names goes red.
#[test]
fn receipt_full_form_matches_the_design_table() {
    assert_eq!((PROVENANCE_SIZE, PROVENANCE_WORDS, PROVENANCE_VERSION), (160, 20, 0x11));
    assert_eq!(core::mem::size_of::<ProvenanceRecord>(), 160);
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
    assert_eq!((b[100], b[101], b[102], b[103]), (0xB1, 0xB2, 0, 0));
    assert_eq!((le16(&b, 104), le16(&b, 106), le32(&b, 108), le32(&b, 112), le32(&b, 116)), (0xC1C2, 0, 0xC3C4_C5C6, 0xC7C8_C9CA, 0));
    assert_eq!(le64(&b, 120), 0xCBCC_CDCE_CFD0_D1D2);
    assert_eq!((le16(&b, 128), le32(&b, 132), le32(&b, 136)), (0xE1E2, 0xE3E4_E5E6, 0xE7E8_E9EA));
    assert_eq!((le64(&b, 144), le64(&b, 152)), (0xEBEC_EDEE_EFF0_F1F2, 0xF1F2_F3F4_F5F6_F7F8));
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
    assert_eq!((offset_of!(ProvenanceRecord, cites), offset_of!(ProvenanceRecord, launch)), (104, 152));
}

/// **Canary.** Order two words of `to_words` differently from the bytes: the word loop goes red.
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

/// **Canary** (`provenance-version-skip-canary`: the decoder accepts any version): the first loop goes red.
#[test]
fn receipt_decoder_refuses_another_version_and_reserved_bytes() {
    let good = sentinel().to_bytes();
    for v in [0u8, 2, 3, 255] {
        let mut b = good;
        b[2] = v;
        assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Version { form: "decision/full", reader: (1, 1), record: (v & 0xF, v >> 4) }), "version {v}");
    }
    let mut b = good;
    b[102] = origin::LAST + 1;
    assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Origin(origin::LAST + 1)));
    let mut b = good;
    b[103] = tier::LAST + 1;
    assert_eq!(ProvenanceRecord::from_bytes(&b), Err(ProvError::Tier(tier::LAST + 1)));
    assert_eq!(ProvenanceRecord::from_bytes(&good[..151]), Err(ProvError::Short));
}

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

/// A clock of 0 is not a captured clock. **Canary.** Drop the `present |=` of `set_authority`: red.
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

use azos_decision::{Receipt, Rule, Verdict};
use crate::tests::guard;

fn held(id: u64) -> ProvenanceRecord {
    assert_ne!(id, 0, "a refusal is a receipt");
    azos_decision::lookup(id).expect("the refusal is in the journal")
}

/// Two writes of one decision share everything but the id and the clock.
fn same_decision(mut p: ProvenanceRecord) -> ProvenanceRecord {
    p.seq = 0;
    p.set_clock(0);
    p.clock_ns = 0;
    p.present &= !PRESENT_CLOCK;
    p
}

/// **Canary**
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

/// The image and the row reach the journal with their bits. **Canary**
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

/// RECEIPT_PROVENANCE on captures authority, signer and site. Off leaves them 0. The row is not behind the symbol.
/// **Canaries** (`receipt-authority-skip-canary`, with the symbol on: the
/// authority setter stores nothing; `receipt-provenance-leak-canary`, with it
/// off: the setters store anyway).
#[test]
fn receipt_provenance_follows_the_symbol() {
    let _g = guard();
    let id = Receipt::new(Rule::EffectDeadline, Verdict::Refuse, 7, [1, 2, 3]).authority(0xAA, 0xBB).row(4, 2).site(3).write();
    let p = held(id);
    let bits = PRESENT_AUTHORITY | PRESENT_SITE;
    if azos_decision::PROVENANCE {
        assert_eq!((p.warrant, p.parent, p.topology_row_id, p.signer, p.site), (0xAA, 0xBB, 4, 2, 3));
        assert_eq!(p.present & (bits | PRESENT_ROW), bits | PRESENT_ROW);
    } else {
        assert_eq!((p.warrant, p.parent, p.signer, p.site), (0, 0, 0, 0));
        assert_eq!(p.present & bits, 0);
        assert_eq!((p.topology_row_id, p.present & PRESENT_ROW), (4, PRESENT_ROW));
    }
}

#[test]
fn prov_origin_tier_are_fields() {
    let mut p = sentinel();
    (p.origin, p.tier) = (origin::AGENT_COMPOSED, tier::PERSONAL);
    let b = p.to_bytes();
    assert_eq!((b[102], b[103]), (5, 2));
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p));
    assert_eq!(ProvenanceRecord::from_words(&p.to_words()), p);
    assert_eq!(offset_of!(ProvenanceRecord, origin), 102);
    assert_eq!(offset_of!(ProvenanceRecord, tier), 103);
    assert_eq!(le64(&b, 96) >> 48, 5 | 2 << 8, "origin and tier are the top bytes of word 12");
}

#[test]
fn new_rule_id_is_additive() {
    let mut p = ProvenanceRecord::new(0xEE, 1, 7, [1, 2, 3]);
    p.present = 0xFF00;
    let b = p.to_bytes();
    assert_eq!(ProvenanceRecord::from_bytes(&b), Ok(p), "an unknown rule id and unknown present bits decode at the same minor");
    assert!(azos_decision::rule_info(0xEE).is_none());
}
