// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::install::within_slot;
use azos_topology::minors::Minor;
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR};
use azos_topology::{parse_caps, ParseError, Topology};

const ROW: &str = "class = \"best_effort\"\npriority = 20\n";

fn parse(minor: u16, body: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let src: &'static str = Box::leak(format!("format = \"{CAPS_FORMAT_MAX}.{minor}\"\n{body}").into_boxed_str());
    let mut t = Box::new(Topology::empty());
    let r = parse_caps(src.as_bytes(), &mut t);
    (t, r)
}

fn row(name: &str, keys: &str) -> String {
    format!("[task.{name}]\n{ROW}{keys}caps = []\n")
}

#[test]
fn nodump_row_opt_in() {
    let (t, r) = parse(CAPS_FORMAT_MINOR, &row("APP.ELF", ""));
    assert_eq!(r, Ok(()));
    assert!(!t.tasks()[0].nodump, "absent is a dump");
    let (t, r) = parse(CAPS_FORMAT_MINOR, &row("APP.ELF", "nodump = true\n"));
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].nodump);
    let (t, r) = parse(CAPS_FORMAT_MINOR, &row("APP.ELF", "nodump = false\n"));
    assert_eq!(r, Ok(()));
    assert!(!t.tasks()[0].nodump);
}

#[test]
fn nodump_survives_the_emitter() {
    let (t, r) = parse(CAPS_FORMAT_MINOR, &row("APP.ELF", "nodump = true\n"));
    assert_eq!(r, Ok(()));
    let mut text = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::parser::Binding::default(), &mut text).unwrap();
    assert!(text.contains("nodump = true"), "{text}");
    let mut back = Box::new(Topology::empty());
    let src: &'static str = Box::leak(text.into_boxed_str());
    assert_eq!(parse_caps(src.as_bytes(), &mut back), Ok(()));
    assert!(back.tasks()[0].nodump, "the emitted file reads back the same");
}

#[test]
fn nodump_requires_minor_and_bool() {
    let below = Minor::TaskNodump.number() - 1;
    assert_eq!(parse(below, &row("APP.ELF", "nodump = true\n")).1, Err(ParseError::UnknownField), "a file older than the key");
    assert_eq!(parse(Minor::TaskNodump.number(), &row("APP.ELF", "nodump = true\n")).1, Ok(()));
    assert_eq!(parse(CAPS_FORMAT_MINOR, &row("APP.ELF", "nodump = true\nnodump = false\n")).1, Err(ParseError::BadValue));
    assert!(parse(CAPS_FORMAT_MINOR, &row("APP.ELF", "nodump = 1\n")).1.is_err());
}

#[test]
fn an_install_cannot_drop_nodump() {
    let body = format!("{}{}", row("SLOT.ELF", "nodump = true\n"), row("FILL.ELF", ""));
    let (t, r) = parse(CAPS_FORMAT_MINOR, &body);
    assert_eq!(r, Ok(()));
    let (slot, fill) = (&t.tasks()[0], &t.tasks()[1]);
    assert!(!within_slot(&t, slot, fill), "a fill without nodump does not fit a nodump slot");
    assert!(within_slot(&t, slot, slot), "the same row fits");
}
