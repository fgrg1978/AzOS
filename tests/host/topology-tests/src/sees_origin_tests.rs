// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, parse_caps, ParseError, Topology};

fn parse(minor: u16, key: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let text = format!("format = \"1.{minor}\"\n[task.APP.ELF]\n{key}caps = []\n[task.OTHER.ELF]\ncaps = []\n");
    let mut t = Box::new(Topology::empty());
    let r = parse_caps(text.leak().as_bytes(), &mut t);
    (t, r)
}

/// **Only a row that says so is told whose work a message is**, no built-in row does, and the key survives the emitter. A file of an
/// earlier minor that carries it is refused, never read without it.
///
/// Mutants: `sees-origin-dropped`, `sees-origin-old-minor`.
#[test]
fn sees_origin_is_per_row() {
    const MINOR: u16 = azos_topology::parser::FOLDER_CLASSES_MINOR;
    let (t, r) = parse(MINOR, "sees_origin = true\n");
    assert_eq!(r, Ok(()));
    assert_eq!((t.tasks()[0].sees_origin, t.tasks()[1].sees_origin), (true, false));
    let mut text = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::parser::Binding::default(), &mut text).unwrap();
    assert!(text.contains("sees_origin = true"), "{text}");
    assert!(!parse(MINOR, "").0.tasks()[0].sees_origin && !parse(MINOR, "sees_origin = false\n").0.tasks()[0].sees_origin);
    assert!(parse(MINOR, "sees_origin = 1\n").1.is_err());
    assert!(parse(MINOR - 1, "sees_origin = true\n").1.is_err(), "an older kernel would not know it");
    assert!(!default_minimal().tasks().iter().any(|row| row.sees_origin));
}
