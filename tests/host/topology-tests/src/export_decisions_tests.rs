// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, parse_caps, ParseError, Topology};

fn parse(text: &'static [u8]) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let mut t = Box::new(Topology::empty());
    let r = parse_caps(text, &mut t);
    (t, r)
}

#[test]
fn export_opt_in_per_row() {
    let (t, r) = parse(b"format = 1\n[task.APP.ELF]\nclass = \"best_effort\"\npriority = 20\ncaps = []\n");
    assert_eq!(r, Ok(()));
    assert!(!t.tasks()[0].export_decisions, "absent is no export");
    let (t, r) = parse(b"format = 1\n[task.APP.ELF]\nclass = \"best_effort\"\npriority = 20\nexport_decisions = true\ncaps = []\n");
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].export_decisions);
    let mut text = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::parser::Binding::default(), &mut text).unwrap();
    assert!(text.contains("export_decisions = true"), "{text}");
    let twice = b"format = 1\n[task.APP.ELF]\nclass = \"best_effort\"\npriority = 20\nexport_decisions = true\nexport_decisions = false\ncaps = []\n";
    assert_eq!(parse(twice).1, Err(ParseError::BadValue));
    let not_bool = b"format = 1\n[task.APP.ELF]\nclass = \"best_effort\"\npriority = 20\nexport_decisions = 1\ncaps = []\n";
    assert!(parse(not_bool).1.is_err());
    for row in default_minimal().tasks() {
        let gateway = [&b"ZENOHD.ELF"[..], b"MCPD.ELF"].contains(&row.name.as_bytes());
        assert_eq!(row.export_decisions, gateway, "{:?}", core::str::from_utf8(row.name.as_bytes()));
    }
}
