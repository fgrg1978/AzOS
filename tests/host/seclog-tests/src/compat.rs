// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A later minor is read for what this format knows; an unknown trust claim is refused; another major is not read.

use super::{line, tpm_boot, verify, Boot};
use azos_seclog::text::{self, Parsed};
use azos_seclog::verify::Finding;
use azos_seclog::{kind, Class, Event, EventClass, FormatError, Held, Loss, Seal, Version, CLASSES, EVENT_HIGH_VALUE, VERSION_OF};

/// The same lines with the minor bumped to 1.1.
fn later_minor(b: &Boot) -> Vec<Vec<u8>> {
    b.lines()
        .into_iter()
        .map(|l| {
            let rest = l.strip_prefix(b"v1 ").expect("a v1 line");
            [b"v1.1 ".as_slice(), rest].concat()
        })
        .collect()
}

fn event(class: EventClass) -> Event {
    Event { class, flags: EVENT_HIGH_VALUE, ..Event::of(9, 7, 4, 3, Class::Microphone, [1, 2, 3]) }
}

/// Unknown class, extra bytes, and an unknown kind still seal; the class carries its own high-value bit.
/// **Canary** `canary-unknown-refused`: the later minor's lines, its class, or its kind are refused, red.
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

/// An unknown seal flag or critical kind is refused evidence; that seal vouches for nothing.
/// **Canary** `canary-trust-claim-skipped`: the flag is ignored and the seal verifies, red.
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

/// Another major, newer or older, is refused by surface and both versions.
/// **Canary** `canary-any-major`: it is read as this one, red.
#[test]
fn compat_a_line_of_a_later_major_is_refused_by_name() {
    let refused = |major, minor| Some(Parsed::Unsupported(FormatError { surface: "seclog", reader: VERSION_OF, record: Version::new(major, minor) }));
    assert_eq!(VERSION_OF, Version::new(1, 0));
    assert_eq!(text::parse(b"v2 1 2 0 1 0 0 00"), refused(2, 0));
    assert_eq!(text::parse(b"v2.2 seam"), refused(2, 2));
    assert_eq!(text::parse(b"v0 1 2 0 1 0 0 00"), refused(0, 0));
    assert_eq!(text::parse(b"v1.3 seam"), Some(Parsed::Seam));
    let Some(Parsed::Unsupported(e)) = text::parse(b"v2 1 2 0 1 0 0 00") else { unreachable!() };
    assert!(e.newer());
    assert_eq!(e.to_string(), "seclog format 2.0 is newer than this reader's 1.0");
    let Some(Parsed::Unsupported(e)) = text::parse(b"v0 1 2 0 1 0 0 00") else { unreachable!() };
    assert_eq!((e.newer(), e.to_string()), (false, "seclog format 0.0 is older than this reader's 1.0".to_string()));
}

/// Class 31's loss and held counts round-trip. The verifier treats its loss as high value.
/// **Canary** `canary-classes-known-only`: counts kept only for classes this build knows, red.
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

/// Classes 14..=21 stay opaque: an event and its counts round-trip, and none is a refusal.
/// **Canary** `canary-classes-known-only`: their counts are dropped, red.
#[test]
fn compat_reserved_classes_are_opaque() {
    use azos_seclog::reserved_class::{ACCEL, FIRST, LAST};
    assert_eq!((FIRST, LAST, ACCEL), (14, 21, 21));
    let mut by_class = [0u32; CLASSES];
    for c in FIRST..=LAST {
        assert_eq!(Class::from_u8(c), None);
        let e = event(EventClass::Other(c));
        assert_eq!(Event::decode(&e.encode()).map(|d| d.class), Some(EventClass::Other(c)));
        by_class[c as usize] = c as u32;
    }
    let loss = Loss { first: 1, count: 5, by_class, sink_alive: false };
    assert_eq!(Loss::decode(&loss.encode()), Some(loss));
}

/// Backend 3 is named `monitor`, so an anchor of it is kept; backend 4 is refused.
/// **Canary** `canary-backend-3-unnamed`: 3 is refused, red.
#[test]
fn compat_backend_3_is_named() {
    use azos_seclog::{refused, Backend};
    assert_eq!(Backend::from_u8(3).map(Backend::name), Some("monitor"));
    assert_eq!(Backend::from_u8(4), None);
    let anchor = |b: u8| [b, 0, 0];
    assert!(!refused(kind::ANCHOR, &anchor(3)));
    assert!(refused(kind::ANCHOR, &anchor(4)));
}
