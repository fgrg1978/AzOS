// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A package's rows are CAPS.TOML text and carry its version. Rows of a later
//! major are refused by name; rows of a later minor are admitted with their
//! unknown `opt_` keys skipped, and refused for any other unknown key. The
//! canaries are the topology parser's (`topology-tests` `format_version`).

use super::*;
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, SURFACE};
use azos_topology::ParseError;

fn dev() -> Device0 {
    Device0::with_signers(&signer_text("acme", &author(), CEILING))
}

fn with_rows(head: &str, extra: &str) -> Vec<u8> {
    let mut s = Spec::acme();
    s.rows = format!("{head}{}{extra}", s.rows);
    build(&s, &author())
}

#[test]
fn rows_of_a_newer_major_are_refused_by_name() {
    let r = install(&with_rows(&format!("format = {}\n", CAPS_FORMAT_MAX + 1), ""), &dev());
    match r {
        Err(Refusal::Rows(ParseError::FormatTooNew(e))) => {
            assert_eq!((e.surface, e.record.major), (SURFACE, CAPS_FORMAT_MAX as u16 + 1));
        }
        r => panic!("{r:?}"),
    }
}

#[test]
fn rows_of_a_newer_minor_skip_only_opt_keys() {
    let head = format!("format = {CAPS_FORMAT_MAX}\nformat_minor = {}\n", CAPS_FORMAT_MINOR + 1);
    let a = install(&with_rows(&head, "opt_label = \"vision\"\n"), &dev()).expect("an unknown opt_ key is skipped");
    assert_eq!(a.rows, 1);
    for (extra, want) in [
        ("label = \"vision\"\n", ParseError::UnknownField),
        ("launch = true\n", ParseError::UnknownField),
        ("opt_extra = [ { kind = \"endpoint\", target = \"term\", perm = \"rw\" } ]\n", ParseError::OptNotScalar),
    ] {
        assert_eq!(install(&with_rows(&head, extra), &dev()).err(), Some(Refusal::Rows(want)), "{extra}");
    }
    // The package's own version is read exactly.
    let own = format!("format = {CAPS_FORMAT_MAX}\nformat_minor = {CAPS_FORMAT_MINOR}\n");
    assert_eq!(install(&with_rows(&own, "opt_label = \"vision\"\n"), &dev()).err(), Some(Refusal::Rows(ParseError::UnknownField)));
}
