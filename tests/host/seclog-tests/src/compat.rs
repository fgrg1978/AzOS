// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An export written by a later format, read by this verifier: a later minor
//! is read for what this format knows of it, a trust claim it does not know
//! is refused, another major is not read at all.

use super::{line, tpm_boot, verify, Boot};
use azos_seclog::text::{self, Parsed};
use azos_seclog::verify::Finding;
use azos_seclog::{kind, Class, Event, EventClass, FormatError, Held, Loss, Seal, Version, CLASSES, EVENT_HIGH_VALUE, VERSION_OF};

/// Every line of `b`, tagged as a later minor writes it.
fn later_minor(b: &Boot) -> Vec<Vec<u8>> {
    b.lines()
        .into_iter()
        .map(|l| {
            let rest = l.strip_prefix(b"v6 ").expect("a v6 line");
            [b"v6.1 ".as_slice(), rest].concat()
        })
        .collect()
}

fn event(class: EventClass) -> Event {
    Event { class, flags: EVENT_HIGH_VALUE, ..Event::of(9, 7, 4, 3, Class::Microphone, [1, 2, 3]) }
}

/// What a later minor adds (an event of a class this reader does not know,
/// kept with every other field, an event with bytes past the 60 it knows, a
/// record of a kind it does not know) folds into the chain: the seal after
/// it verifies, nothing is evidence, and the unknown kind is named. The
/// unknown class says for itself whether it is high value. **Canary**
/// `canary-unknown-refused`: the later minor's lines, its class or its kind
/// are refused, red.
#[test]
fn compat_a_later_minor_folds_what_it_adds_and_its_seal_verifies() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Microphone, 1);
    b.publish(kind::EVENT, &event(EventClass::Other(30)).encode());
    b.publish(kind::EVENT, &Event { flags: 0, ..event(EventClass::Other(29)) }.encode());
    let mut longer = event(Class::Camera.into()).encode().to_vec();
    longer.extend_from_slice(&[0x77; 8]);
    b.publish(kind::EVENT, &longer);
    let later_kind = b.publish(0x40, b"a later kind");
    b.seal();
    for lines in [b.lines(), later_minor(&b)] {
        let (found, s) = verify(&lines);
        assert_eq!(found, vec![Finding::Unknown { boot: 1, seq: later_kind, kind: 0x40, refused: false }]);
        assert_eq!((s.evidence, s.seals, s.seals_verified), (0, 2, 2));
    }
    let e = Event::decode(&b.recs[later_kind as usize - 3].payload).unwrap();
    assert_eq!(e, event(EventClass::Other(30)));
    assert_eq!((e.class.name(), e.high_value()), ("other", true));
    let quiet = Event::decode(&b.recs[later_kind as usize - 2].payload).unwrap();
    assert_eq!((quiet.class, quiet.high_value(), quiet.class.high_value()), (EventClass::Other(29), false, true));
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
    let critical = b.publish(kind::CRITICAL | 0x40, b"a later trust claim");
    let lines: Vec<Vec<u8>> = b.recs.iter().map(line).collect();
    let (found, s) = verify(&lines);
    let refused = |seq: u64, k: u16| Finding::Unknown { boot: 1, seq, kind: k, refused: true };
    assert!(found.contains(&refused(at as u64, kind::SEAL)), "{found:?}");
    assert!(found.contains(&refused(critical, kind::CRITICAL | 0x40)), "{found:?}");
    assert!(s.evidence >= 2 && s.seals_verified == 1, "{found:?} {s:?}");
    assert!(found.iter().any(|f| matches!(f, Finding::Unsealed { .. })), "the records the refused seal covers are unsealed: {found:?}");
}

/// A line of another major is not read, a later one or an earlier one: the
/// refusal names the surface and both versions. **Canary**
/// `canary-any-major`: it is read as this one, red.
#[test]
fn compat_a_line_of_a_later_major_is_refused_by_name() {
    let refused = |major, minor| Some(Parsed::Unsupported(FormatError { surface: "seclog", reader: VERSION_OF, record: Version::new(major, minor) }));
    assert_eq!(VERSION_OF, Version::new(6, 0));
    assert_eq!(text::parse(b"v7 1 2 0 1 0 0 00"), refused(7, 0));
    assert_eq!(text::parse(b"v7.2 seam"), refused(7, 2));
    assert_eq!(text::parse(b"v5 1 2 0 1 0 0 00"), refused(5, 0));
    assert_eq!(text::parse(b"v6.3 seam"), Some(Parsed::Seam));
    let Some(Parsed::Unsupported(e)) = text::parse(b"v7 1 2 0 1 0 0 00") else { unreachable!() };
    assert!(e.newer());
    assert_eq!(e.to_string(), "seclog format 7.0 is newer than this reader's 6.0");
    let Some(Parsed::Unsupported(e)) = text::parse(b"v5 1 2 0 1 0 0 00") else { unreachable!() };
    assert_eq!((e.newer(), e.to_string()), (false, "seclog format 5.0 is older than this reader's 6.0".to_string()));
}

/// The last class slot, 31, is a class like any other: an event of it is
/// kept, a loss and a held count of it are read back whole, the verifier
/// names its loss and takes it as high value, and the seal still verifies.
/// **Canary** `canary-classes-known-only`: the counts are kept for the
/// classes this build knows only, red.
#[test]
fn compat_class_31_round_trips() {
    let mut b = tpm_boot([0; 32], 1);
    let at = b.publish(kind::EVENT, &event(EventClass::Other(31)).encode());
    let mut by_class = [0u32; CLASSES];
    by_class[31] = 5;
    let loss = Loss { first: 1, count: 5, by_class, sink_alive: false };
    let held = Held { by_class, subjects: [(9, 5), (0, 0), (0, 0), (0, 0)] };
    assert_eq!((Loss::LEN, Held::LEN), (145, 160));
    assert_eq!((Loss::decode(&loss.encode()), Held::decode(&held.encode())), (Some(loss), Some(held)));
    b.publish(kind::HELD, &held.encode());
    b.seal();
    let (found, s) = verify(&b.lines());
    assert!(found.contains(&Finding::Held { boot: 1, class: 31, count: 5 }), "{found:?}");
    assert_eq!((s.evidence, s.seals_verified), (0, 2), "{found:?}");
    let lost = Finding::ClassLost { boot: 1, class: 31, count: 5, sink: false, claimed: false };
    assert!(lost.high_value_loss());
    let ev = b.recs.iter().find(|r| r.env.seq == at).expect("the event");
    assert_eq!(Event::decode(&ev.payload).map(|e| e.class), Some(EventClass::Other(31)));
}
