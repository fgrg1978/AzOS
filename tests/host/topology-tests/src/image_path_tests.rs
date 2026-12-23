// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The task key `image`: where a row's image file is read. A row without it
//! keeps `/fat/<name>`; the bytes still choose the row.

use azos_topology::emit::emit_caps;
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, IMAGE_ROW_MINOR};
use azos_topology::types::{image_path_ok, MAX_IMAGE_PATH_LEN};
use azos_topology::{AdmissionError, Binding, ParseError, RowKind, Topology};

use crate::topo_rows::{parse_with, round_trip, SCHED};

fn parse(caps: String) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let caps: &'static str = Box::leak(caps.into_boxed_str());
    parse_with(SCHED, caps)
}

fn row(minor: u16, image_line: &str) -> String {
    format!("format = \"{CAPS_FORMAT_MAX}.{minor}\"\n[task.SESSBRK.ELF]\nstart = true\n{image_line}caps = []\n")
}

fn with(path: &str) -> String {
    row(CAPS_FORMAT_MINOR, &format!("image = \"{path}\"\n"))
}

fn bad_row(r: &Result<(), ParseError>) -> bool {
    matches!(r, Err(ParseError::Admission(AdmissionError::BadRow(RowKind::Task))))
}

#[test]
fn image_path_is_read() {
    let (t, r) = parse(with("/sys/bin/session-broker"));
    assert_eq!(r, Ok(()));
    let task = &t.tasks()[0];
    assert!(task.start);
    assert_eq!(task.image.as_bytes(), b"/sys/bin/session-broker");
}

#[test]
fn image_default_is_fat() {
    let (t, r) = parse(row(CAPS_FORMAT_MINOR, ""));
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].image.is_empty());
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(!caps.contains("image ="), "{caps}");
}

#[test]
fn image_dotdot_refused() {
    for path in ["/sys/../fat/CAPS.TOM", "/..", "/sys/bin/..", "/sys/./bin/x"] {
        let (_, r) = parse(with(path));
        assert!(bad_row(&r), "{path}: {r:?}");
        assert!(!image_path_ok(path.as_bytes()), "{path}");
    }
}

#[test]
fn image_shape_refused() {
    for path in ["sys/bin/x", "", "/", "/sys//x", "/sys/bin/", "/sys/b n/x"] {
        let (_, r) = parse(with(path));
        assert!(bad_row(&r), "{path:?}: {r:?}");
    }
}

#[test]
fn image_too_long_refused() {
    let longest = format!("/{}", "a".repeat(MAX_IMAGE_PATH_LEN - 1));
    let (t, r) = parse(with(&longest));
    assert_eq!(r, Ok(()));
    assert_eq!(t.tasks()[0].image.len(), MAX_IMAGE_PATH_LEN);
    let (_, r) = parse(with(&format!("{longest}a")));
    assert_eq!(r, Err(ParseError::NameTooLong));
}

#[test]
fn image_once_per_row() {
    let (_, r) = parse(row(CAPS_FORMAT_MINOR, "image = \"/sys/a\"\nimage = \"/sys/b\"\n"));
    assert_eq!(r, Err(ParseError::BadValue));
}

#[test]
fn image_key_needs_minor_five() {
    assert_eq!(IMAGE_ROW_MINOR, 7);
    assert!(CAPS_FORMAT_MINOR >= IMAGE_ROW_MINOR);
    for minor in 0..IMAGE_ROW_MINOR {
        let (_, r) = parse(row(minor, "image = \"/sys/bin/x\"\n"));
        assert_eq!(r, Err(ParseError::UnknownField), "minor {minor}");
    }
    let (_, r) = parse(row(IMAGE_ROW_MINOR + 1, "image = \"/sys/bin/x\"\n"));
    assert_eq!(r, Ok(()));
}

#[test]
fn image_round_trips() {
    let (t, r) = parse(with("/sys/bin/session-broker"));
    assert_eq!(r, Ok(()));
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(caps.contains("image = \"/sys/bin/session-broker\""), "{caps}");
    assert_eq!(round_trip(&t), None);
}
