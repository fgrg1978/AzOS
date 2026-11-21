// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The record's word form, the tick scale and the record handed to the view.

use azos_decision::{Cite, ProvenanceRecord, PROVENANCE_SIZE, PROVENANCE_WORDS};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn random_record(g: &mut Rng) -> ProvenanceRecord {
    let mut p = ProvenanceRecord::new(g.next() as u8, g.next() as u8, g.next() as u32, [g.next(), g.next(), g.next()]);
    p.slack_unit = g.next() as u8;
    p.seq = g.next();
    p.clock_ns = g.next();
    p.slack = g.next();
    p.warrant = g.next();
    p.parent = g.next();
    p.image_hash_prefix = g.next();
    p.session_id = g.next();
    p.topology_row_id = g.next() as u32;
    p.node_id = g.next() as u32;
    p.signer = g.next() as u16;
    p.present = g.next() as u16;
    p.cite_count = g.next() as u8;
    p.site = g.next() as u8;
    p.reserved = g.next() as u16;
    for c in p.cites.iter_mut() {
        *c = Cite { stream: g.next() as u16, pad0: g.next() as u16, generation: g.next() as u32, seq: g.next() as u32, pad1: g.next() as u32, ts_ns: g.next() };
    }
    p
}

/// **The word form is the byte form read as little-endian words**, for a
/// record with every field set to something different, and for the common
/// record with most fields clear.
/// **Canary** `prov-words-swap-canary`: the word form swaps the topology row
/// and the node id.
#[test]
fn the_word_form_is_the_byte_form_read_as_words() {
    let mut g = Rng(0x9E37_79B9_7F4A_7C15);
    let mut check = |p: &ProvenanceRecord| {
        let b = p.to_bytes();
        let want: Vec<u64> = (0..PROVENANCE_WORDS).map(|k| u64::from_le_bytes(b[8 * k..8 * k + 8].try_into().unwrap())).collect();
        assert_eq!(p.to_words().to_vec(), want, "{p:?}");
    };
    for _ in 0..2000 {
        check(&random_record(&mut g));
    }
    check(&ProvenanceRecord::default());
    let mut p = ProvenanceRecord::new(1, 2, 3, [4, 5, 6]);
    p.seq = 7;
    p.set_clock(8);
    check(&p);
    assert_eq!(PROVENANCE_SIZE, PROVENANCE_WORDS * 8);
}

/// **A timebase tick scales to the same nanoseconds as the 128-bit division**,
/// down to the clamp, for the timebases of the three ISAs' boards and QEMU, a
/// timebase that does not divide a second, and one past the 64-bit split.
/// **Canary** `ticks-ns-truncate-canary`: the remainder of a tick count past
/// whole seconds is dropped.
#[test]
fn ticks_scale_as_the_exact_division() {
    let _g = crate::tests::guard();
    let mut g = Rng(0xD1B5_4A32_D192_ED03);
    let hzs = [1u64, 1_000, 10_000_000, 24_000_000, 62_500_000, 1_000_000_000, 2_400_000_017, 3_579_545, 18_446_744_073, 18_446_744_074, 40_000_000_000];
    for hz in hzs {
        azos_decision::set_clock(|| 1, hz);
        let mut ts = vec![0u64, 1, hz - 1, hz, hz + 1, u64::MAX / 1_000_000_000, u64::MAX / 1_000_000_000 + 1, u64::MAX - 1, u64::MAX];
        for _ in 0..500 {
            ts.push(g.next());
            ts.push(g.next() >> 20);
        }
        for t in ts {
            let want = ((t as u128 * 1_000_000_000) / hz as u128).min(u64::MAX as u128) as u64;
            assert_eq!(azos_decision::ticks_to_ns(t), want, "t={t} hz={hz}");
        }
    }
    azos_decision::set_clock(|| 1, 1);
}

/// **The view is handed what `lookup` answers.** A record only the ring holds
/// reaches the view hook as its word form, with its clock, so the hook never
/// reads the ring back.
/// **Canary** `view-record-no-clock-canary`: the hook is handed the record
/// without its clock.
#[cfg(feature = "ring")]
#[test]
fn a_ring_record_reaches_the_view_as_the_words_lookup_answers() {
    use azos_decision::{Rule, Verdict};
    use std::sync::Mutex;
    static SEEN: Mutex<Option<(u64, bool, Option<[u64; PROVENANCE_WORDS]>)>> = Mutex::new(None);
    let _g = crate::tests::guard();
    azos_decision::set_clock(|| 7_000, 1_000);
    azos_decision::set_view_sink(|seq, durable, words| {
        *SEEN.lock().unwrap() = Some((seq, durable, words.copied()));
    });
    let id = azos_decision::record_receipt(Rule::DeadlineAdmission, Verdict::Admit, 77, [1, 2, 3]);
    assert_ne!(id, 0);
    let (seq, durable, words) = SEEN.lock().unwrap().take().expect("the view hook was called");
    assert_eq!((seq, durable), (id, false));
    let looked = azos_decision::lookup(id).expect("the ring holds it");
    assert_eq!(words.expect("a ring record carries its words"), looked.to_words());
    assert_ne!(looked.clock_ns, 0, "the clock was stamped");
    azos_decision::set_view_sink(|_, _, _| {});
}
