// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::emit::{emit_caps, first_difference};
use azos_topology::{parse_caps, AdmissionError, Binding, CapSpec, MaybeStr, ParseError, Topology};

const KEY_A: &str = "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100";
const KEY_B: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn parse(text: &str) -> (Box<Topology<'_>>, Result<(), ParseError>) {
    let mut t = Box::new(Topology::empty());
    let r = parse_caps(text.as_bytes(), &mut t);
    (t, r)
}

fn signer(name: &str, extra: &str) -> String {
    format!("format = 1\n[signer.{name}]\nkey_id = \"{KEY_A}\"\nmem_pages_max = 64\n{extra}")
}

fn grant(kind: CapKind, target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind, perms: CapPerms::RW, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

#[test]
fn a_signer_section_is_read_with_its_ceiling() {
    let text = signer("acme", "rt = true\nwarrants = [\"endpoint:endpoint.acme\", \"memobj:\"]\n");
    let (t, r) = parse(&text);
    assert_eq!(r, Ok(()));
    let s = &t.signers()[0];
    assert_eq!(s.name.as_bytes(), b"acme");
    assert_eq!(s.key_id[0], 0x0f);
    assert!(s.rt);
    assert_eq!(s.mem_pages_max, 64);
    assert_eq!(t.warrants_of(s).len(), 2);
    assert!(t.find_signer(&s.key_id).is_some());
    assert!(t.find_signer(&[0; 32]).is_none());
}

/// The ceiling is a kind and a target prefix.
///
/// **Canary.** Make `signer_covers` return true: the refusals go red.
#[test]
fn a_warrant_ceiling_covers_its_kind_and_prefix_only() {
    let text = signer("acme", "warrants = [\"endpoint:endpoint.acme\", \"memobj:stream.\"]\n");
    let (t, _) = parse(&text);
    let s = &t.signers()[0];
    assert!(t.signer_covers(s, &grant(CapKind::Endpoint, b"endpoint.acme")));
    assert!(t.signer_covers(s, &grant(CapKind::Endpoint, b"endpoint.acme.sub")));
    assert!(t.signer_covers(s, &grant(CapKind::MemObj, b"stream.cam")));
    assert!(!t.signer_covers(s, &grant(CapKind::Endpoint, b"endpoint.other")));
    assert!(!t.signer_covers(s, &grant(CapKind::Endpoint, b"motor.0")));
    assert!(!t.signer_covers(s, &grant(CapKind::Node, b"/fat")));
    assert!(!t.signer_covers(s, &grant(CapKind::MemObj, b"endpoint.acme")));
}

/// An import is the right to ask for an endpoint by name: only an
/// `endpoint:` entry covers it.
#[test]
fn an_import_is_covered_by_an_endpoint_warrant_only() {
    let text = signer("acme", "warrants = [\"endpoint:te\", \"memobj:log\", \"node:names\"]\n");
    let (t, _) = parse(&text);
    let s = &t.signers()[0];
    assert!(t.signer_covers_import(s, &MaybeStr::from_bytes(b"term")));
    assert!(!t.signer_covers_import(s, &MaybeStr::from_bytes(b"log")));
    assert!(!t.signer_covers_import(s, &MaybeStr::from_bytes(b"names")));
    assert!(!t.signer_covers_import(s, &MaybeStr::from_bytes(b"t")));
}

#[test]
fn a_malformed_signer_is_refused() {
    // No key id.
    let (_, r) = parse("format = 1\n[signer.acme]\nmem_pages_max = 4\n");
    assert_eq!(r, Err(ParseError::MissingField));
    // No frame ceiling.
    let (_, r) = parse(&format!("format = 1\n[signer.acme]\nkey_id = \"{KEY_A}\"\n"));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::BadSigner)));
    // Key id of the wrong length, an unknown key, a repeated key.
    for bad in ["key_id = \"abcd\"\nmem_pages_max = 4\n", "colour = 1\n"] {
        let (_, r) = parse(&format!("format = 1\n[signer.acme]\n{bad}"));
        assert!(r.is_err(), "{bad:?}");
    }
    let (_, r) = parse(&signer("acme", &format!("key_id = \"{KEY_B}\"\n")));
    assert_eq!(r, Err(ParseError::BadValue));
    // A ceiling that is not kind:prefix, or of a kind no grant has.
    for bad in ["warrants = [\"endpoint\"]\n", "warrants = [\"queue:x\"]\n", "warrants = [\"x\", ]\n",
                "warrants = \"endpoint:\"\n"] {
        let (_, r) = parse(&signer("acme", bad));
        assert!(r.is_err(), "{bad:?}");
    }
}

#[test]
fn a_signer_is_declared_once_by_name_and_by_key() {
    let two = format!(
        "{}[signer.acme]\nkey_id = \"{KEY_B}\"\nmem_pages_max = 8\n", signer("acme", ""));
    assert_eq!(parse(&two).1, Err(ParseError::Admission(AdmissionError::BadSigner)), "same name");
    let two = format!(
        "{}[signer.other]\nkey_id = \"{KEY_A}\"\nmem_pages_max = 8\n", signer("acme", ""));
    assert_eq!(parse(&two).1, Err(ParseError::Admission(AdmissionError::BadSigner)), "same key");
    // Keys whose ids agree on the first 28 bits share a slot for their indexes: the
    // last nibble of the fourth byte is the only one that may differ.
    for tail in ["f", "0"] {
        let prefix = format!("{}{tail}{}", &KEY_A[..7], "f".repeat(56));
        assert_ne!(prefix, KEY_A);
        let two = format!("{}[signer.other]\nkey_id = \"{prefix}\"\nmem_pages_max = 8\n", signer("acme", ""));
        assert_eq!(parse(&two).1, Err(ParseError::Admission(AdmissionError::BadSigner)), "same 28 bits, last nibble {tail}");
    }
    let apart = format!("{}{}", &KEY_A[..6], "f".repeat(58));
    let two = format!("{}[signer.other]\nkey_id = \"{apart}\"\nmem_pages_max = 8\n", signer("acme", ""));
    assert!(parse(&two).1.is_ok(), "a different third byte is a different slot");
    let many: String = (0..azos_topology::MAX_SIGNERS + 1)
        .map(|i| format!("[signer.s{i}]\nkey_id = \"{:08x}{:056x}\"\nmem_pages_max = 1\n", (i + 1) << 4, 1))
        .collect();
    assert_eq!(
        parse(&format!("format = 1\n{many}")).1,
        Err(ParseError::Admission(AdmissionError::TooManySigners))
    );
}

/// A signer section between two rows closes the row before it and leaves
/// the one after it intact.
#[test]
fn signers_and_rows_interleave() {
    let text = format!(
        "format = 1\n[task.A.ELF]\ncaps = []\n[signer.acme]\nkey_id = \"{KEY_A}\"\nmem_pages_max = 4\n[task.B.ELF]\ncaps = []\n");
    let (t, r) = parse(&text);
    assert_eq!(r, Ok(()));
    assert_eq!((t.tasks().len(), t.signers().len()), (2, 1));
}

/// The emitter writes the policy and the round trip keeps it.
///
/// **Canary.** Drop the signer loop of `emit_caps`: the comparison names
/// "signer count".
#[test]
fn the_emitter_round_trips_signers() {
    let text = signer("acme", "rt = true\nwarrants = [\"endpoint:endpoint.acme\", \"memobj:\"]\n");
    let (a, r) = parse(&text);
    assert_eq!(r, Ok(()));
    let mut out = String::new();
    emit_caps(&a, &Binding::default(), &mut out).unwrap();
    let (b, r) = parse(&out);
    assert_eq!(r, Ok(()), "{out}");
    assert_eq!(first_difference(&a, &b), None);
    let (empty, _) = parse("format = 1\n");
    assert_eq!(first_difference(&a, &empty), Some("signer count"));
}

/// `[signer.acme]` with `classes = LIST`, in a file of `minor`.
fn with_classes(minor: u16, list: &str) -> String {
    signer("acme", &format!("classes = {list}\n")).replacen("format = 1\n", &format!("format = \"1.{minor}\"\n"), 1)
}

#[test]
fn signer_classes_are_read_and_emitted() {
    use azos_topology::parser::SIGNER_CLASSES_MINOR as NOW;
    let best = MaybeStr::from_bytes(b"best_effort");
    let session = MaybeStr::from_bytes(b"session");
    let text = signer("acme", "");
    let (none, _) = parse(&text);
    let s = none.signers()[0];
    assert!(none.classes_of(&s).is_empty() && none.signer_covers_class(&s, &best) && !none.signer_covers_class(&s, &session));

    let text = with_classes(NOW, "[\"session\", \"idle\"]") + "warrants = [\"endpoint:a\"]\n";
    let (a, r) = parse(&text);
    assert_eq!(r, Ok(()));
    let s = a.signers()[0];
    assert_eq!((a.classes_of(&s).len(), a.warrants_of(&s).len()), (2, 1), "each list keeps its own entries");
    assert!(a.signer_covers_class(&s, &session) && !a.signer_covers_class(&s, &best));
    let mut out = String::new();
    emit_caps(&a, &Binding::default(), &mut out).unwrap();
    let (b, r) = parse(&out);
    assert_eq!(r, Ok(()), "{out}");
    assert_eq!(first_difference(&a, &b), None);
    let shorter = with_classes(NOW, "[\"session\"]") + "warrants = [\"endpoint:a\"]\n";
    assert_eq!(first_difference(&a, &parse(&shorter).0), Some("signer classes"));

    assert_eq!(parse(&with_classes(NOW - 1, "[\"session\"]")).1, Err(ParseError::UnknownField), "an older file");
    for bad in ["[]", "\"session\"", "[\"session\"", "[\"\"]"] {
        assert!(parse(&with_classes(NOW, bad)).1.is_err(), "{bad}");
    }
}

/// The class table is the topology's: a misspelt class is refused by admission, not found at the first install.
#[test]
fn unknown_signer_class_is_refused() {
    let class = |name: &'static [u8]| azos_topology::ClassSpec { name: MaybeStr::from_bytes(name), ..azos_topology::ClassSpec::empty() };
    for (list, want) in [("[\"session\"]", Ok(())), ("[\"sesion\"]", Err(AdmissionError::BadSigner))] {
        let text = with_classes(azos_topology::parser::SIGNER_CLASSES_MINOR, list);
        let (mut t, r) = parse(&text);
        assert_eq!(r, Ok(()));
        t.push_class(class(b"session")).unwrap();
        assert_eq!(t.admission_check(), want, "{list}");
    }
}
