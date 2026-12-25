// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[operator]` keys that declare a change of the key which releases the stop. Who may change it is judged at boot
//! (`tests/host/behavior-tests` `operator_rotation_tests`).

use super::topo_rows::round_trip;
use azos_crypto::key_handover::{Proof, Rotation};
use azos_topology::parser::OPERATOR_ROTATION_MINOR;
use azos_topology::{parse_caps, ParseError, Topology};

const NEW: &str = "11";
const OLD: &str = "22";

fn section(minor: u16, lines: &str) -> &'static str {
    let new = NEW.repeat(32);
    Box::leak(format!("format = \"1.{minor}\"\n[operator]\npubkey = \"{new}\"\n{lines}").into_boxed_str())
}

fn previous() -> String {
    format!("previous = \"{}\"\n", OLD.repeat(32))
}

fn handover() -> String {
    format!("handover = \"{}\"\n", "ab".repeat(64))
}

fn accepted() -> String {
    format!("accepted = \"{}\"\n", "cd".repeat(64))
}

fn parse(caps: &'static str) -> Result<Box<Topology<'static>>, ParseError> {
    let mut t = Box::new(Topology::empty());
    parse_caps(caps.as_bytes(), &mut t).map(|()| t)
}

#[test]
fn key_change_round_trips() {
    for (proof, line) in [(Proof::Handover([0xAB; 64]), handover()), (Proof::Lost, "lost = true\n".into())] {
        let t = parse(section(OPERATOR_ROTATION_MINOR, &format!("{}sequence = 3\n{}{line}", previous(), accepted()))).expect("a whole change");
        assert_eq!(t.operator_pubkey(), [0x11; 32]);
        assert_eq!(t.operator_rotation(), Some(&Rotation { previous: [0x22; 32], sequence: 3, proof, accepted: [0xCD; 64] }));
        assert_eq!(round_trip(&t), None);
    }
    let plain = parse(section(OPERATOR_ROTATION_MINOR, "")).expect("a key alone");
    assert_eq!(plain.operator_rotation(), None);
}

/// Half a change is refused, never read as none.
#[test]
fn partial_key_change_is_refused() {
    let (p, h, s, l) = (previous(), handover(), format!("{}sequence = 1\n", accepted()), "lost = true\n");
    let a = accepted();
    let same = format!("previous = \"{}\"\n", NEW.repeat(32));
    let zero = format!("previous = \"{}\"\n", "00".repeat(32));
    for (lines, want) in [
        (p.clone(), ParseError::MissingField),
        (s.clone(), ParseError::MissingField),
        (a.clone(), ParseError::MissingField),
        (format!("{p}sequence = 1\n{l}"), ParseError::MissingField),
        (format!("{p}{s}{a}{l}"), ParseError::BadValue),
        (h.clone(), ParseError::MissingField),
        (l.to_string(), ParseError::MissingField),
        (format!("{p}{s}"), ParseError::MissingField),
        (format!("{p}{l}"), ParseError::MissingField),
        (format!("{s}{h}"), ParseError::MissingField),
        (format!("{p}{s}{h}{l}"), ParseError::BadValue),
        (format!("{p}{s}lost = false\n"), ParseError::BadValue),
        (format!("{same}{s}{l}"), ParseError::BadValue),
        (format!("{zero}{s}{l}"), ParseError::BadValue),
        (format!("{p}{a}sequence = 0\n{l}"), ParseError::BadValue),
        (format!("{p}{a}sequence = 16777216\n{l}"), ParseError::BadValue),
        (format!("{p}{p}{s}{l}"), ParseError::BadValue),
        (format!("{p}{s}{s}{l}"), ParseError::BadValue),
        (format!("{p}{s}{l}{l}"), ParseError::BadValue),
        (format!("pubkey = \"{}\"\n", OLD.repeat(32)), ParseError::BadValue),
    ] {
        assert_eq!(parse(section(OPERATOR_ROTATION_MINOR, &lines)).err(), Some(want), "{lines}");
    }
    let keyless = Box::leak(format!("format = \"1.{OPERATOR_ROTATION_MINOR}\"\n[operator]\n{p}{s}{l}").into_boxed_str());
    assert_eq!(parse(keyless).err(), Some(ParseError::MissingField));
}

#[test]
fn older_minor_has_no_change() {
    let lines = format!("{}{}sequence = 1\nlost = true\n", previous(), accepted());
    assert_eq!(parse(section(OPERATOR_ROTATION_MINOR - 1, &lines)).err(), Some(ParseError::UnknownField));
}
