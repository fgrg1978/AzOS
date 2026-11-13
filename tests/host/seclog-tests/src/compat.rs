// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An export written by a later format, read by this verifier: a later minor
//! is read for what this format knows of it, a trust claim it does not know
//! is refused, another major is not read at all.

use super::{line, tpm_boot, verify, Boot};
use azos_seclog::text::{self, Parsed};
use azos_seclog::verify::Finding;
use azos_seclog::{kind, Class, Event, EventClass, FormatError, Seal, Version, VERSION_OF};

/// Every line of `b`, tagged as a later minor writes it.
fn later_minor(b: &Boot) -> Vec<Vec<u8>> {
    b.lines()
        .into_iter()
        .map(|l| {
            let rest = l.strip_prefix(b"v5 ").expect("a v5 line");
            [b"v5.1 ".as_slice(), rest].concat()
        })
        .collect()
}

fn event(class: EventClass) -> Event {
    Event { id: 9, subject: 7, rule: 4, verdict: 3, class, n: [1, 2, 3], image_hash_prefix: 0, topology_row_id: 0 }
}

/// What a later minor adds (an event of a class this reader does not know,
/// an event with bytes past the 52 it knows, a record of a kind it does not
/// know) folds into the chain: the seal after it verifies, nothing is
/// evidence, and the unknown kind is named. **Canary**
/// `canary-unknown-refused`: the later minor's lines, its class or its kind
/// are refused, red.
#[test]
fn compat_a_later_minor_folds_what_it_adds_and_its_seal_verifies() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Microphone, 1);
    b.publish(kind::EVENT, &event(EventClass::Other(40)).encode());
    let mut longer = event(Class::Camera.into()).encode().to_vec();
    longer.extend_from_slice(&[0x77; 8]);
    b.publish(kind::EVENT, &longer);
    let later_kind = b.publish(7, b"a later kind");
    b.seal();
    for lines in [b.lines(), later_minor(&b)] {
        let (found, s) = verify(&lines);
        assert_eq!(found, vec![Finding::Unknown { boot: 1, seq: later_kind, kind: 7, refused: false }]);
        assert_eq!((s.evidence, s.seals, s.seals_verified), (0, 2, 2));
    }
    let e = Event::decode(&b.recs[later_kind as usize - 2].payload).unwrap();
    assert_eq!((e.class, e.class.name(), e.class.high_value()), (EventClass::Other(40), "other", true));
    assert_eq!(Event::decode(&longer).unwrap().class, EventClass::Known(Class::Camera));
}

/// A trust claim this verifier does not know is refused, not skipped: a seal
/// with a flag a later minor adds (one that might say the TPM is emulated)
/// and a record of a critical kind are named as refused and are evidence,
/// and the refused seal vouches for nothing. **Canary**
/// `canary-trust-claim-skipped`: the flag is ignored and the seal verifies,
/// red.
#[test]
fn compat_a_trust_claim_this_verifier_does_not_know_is_refused() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Microphone, 1);
    b.seal();
    let at = b.recs.len() - 1;
    b.recs[at].payload[1] |= 0x08;
    assert_eq!(Seal::decode(&b.recs[at].payload), None);
    let critical = b.publish(kind::CRITICAL | 7, b"a later trust claim");
    let lines: Vec<Vec<u8>> = b.recs.iter().map(line).collect();
    let (found, s) = verify(&lines);
    let refused = |seq: u64, k: u16| Finding::Unknown { boot: 1, seq, kind: k, refused: true };
    assert!(found.contains(&refused(at as u64, kind::SEAL)), "{found:?}");
    assert!(found.contains(&refused(critical, kind::CRITICAL | 7)), "{found:?}");
    assert!(s.evidence >= 2 && s.seals_verified == 1, "{found:?} {s:?}");
    assert!(found.iter().any(|f| matches!(f, Finding::Unsealed { .. })), "the records the refused seal covers are unsealed: {found:?}");
}

/// A line of a later major is not read: the refusal names the surface and
/// both versions. **Canary** `canary-any-major`: it is read as this one,
/// red.
#[test]
fn compat_a_line_of_a_later_major_is_refused_by_name() {
    let refused = |major, minor| Some(Parsed::Unsupported(FormatError { surface: "seclog", reader: VERSION_OF, record: Version::new(major, minor) }));
    assert_eq!(text::parse(b"v6 1 2 0 1 0 0 00"), refused(6, 0));
    assert_eq!(text::parse(b"v6.2 seam"), refused(6, 2));
    assert_eq!(text::parse(b"v5.3 seam"), Some(Parsed::Seam));
    let Some(Parsed::Unsupported(e)) = text::parse(b"v6 1 2 0 1 0 0 00") else { unreachable!() };
    assert!(e.newer());
    assert_eq!(e.to_string(), "seclog format 6.0 is newer than this reader's 5.0");
}
