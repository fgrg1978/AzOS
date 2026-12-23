// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The section name `[[issuer]]` is reserved: any use is refused as `Reserved`, before the file has an effect.

use azos_topology::parser::CAPS_FORMAT_MINOR;
use azos_topology::ParseError;

use crate::topo_rows::{parse_with, round_trip, SCHED};

fn caps(body: &str) -> Result<(), ParseError> {
    let src: &'static str = Box::leak(format!("format = \"1.{CAPS_FORMAT_MINOR}\"\n{body}").into_boxed_str());
    parse_with(SCHED, src).1
}

#[test]
fn issuer_section_refused() {
    for body in [
        "[[issuer]]\nkey = \"ab\"\n[task.A.ELF]\ncaps = []\n",
        "[task.A.ELF]\ncaps = []\n[[issuer]]\nthreshold = 2\nkeys = [\"a\", \"b\"]\n",
        "[task.A.ELF]\ncaps = []\n  [[issuer]]  # later\n",
    ] {
        assert_eq!(caps(body), Err(ParseError::Reserved), "{body}");
    }
}

#[test]
fn issuer_empty_section_refused() {
    assert_eq!(caps("[[issuer]]\n[task.A.ELF]\ncaps = []\n"), Err(ParseError::Reserved));
    assert_eq!(caps("[task.A.ELF]\ncaps = []\n[[issuer]]"), Err(ParseError::Reserved));
}

#[test]
fn other_double_brackets_stay_unsupported() {
    assert_eq!(caps("[[issuers]]\n[task.A.ELF]\ncaps = []\n"), Err(ParseError::Unsupported));
}

#[test]
fn without_issuer_nothing_changes() {
    let src: &'static str = Box::leak(
        format!("format = \"1.{CAPS_FORMAT_MINOR}\"\n[task.A.ELF]\ncaps = []\n").into_boxed_str(),
    );
    let (t, r) = parse_with(SCHED, src);
    assert_eq!(r, Ok(()));
    assert_eq!(round_trip(&t), None);
}
