// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The version of the CAPS.TOML surface: `format` is the major
//! (`CAPS_FORMAT_MAX`), `format_minor` the minor (`CAPS_FORMAT_MINOR`). A
//! later major is refused by name; a later minor is read with its unknown
//! keys skipped, unless they may carry authority; the reader's own version is
//! read exactly. The versions are computed from the constants, so a bump
//! keeps every case.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::emit::{emit_caps, emit_sched};
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, SURFACE, VERSION_OF};
use azos_topology::signed::{SignedFile, SignedRefusal};
use azos_topology::{parse_binding, Binding, ParseError, Topology};

fn exact(body: &str) -> String {
    format!("format = {CAPS_FORMAT_MAX}\nformat_minor = {CAPS_FORMAT_MINOR}\n{body}")
}

fn newer_minor(body: &str) -> String {
    format!("format = {CAPS_FORMAT_MAX}\nformat_minor = {}\n{body}", CAPS_FORMAT_MINOR + 1)
}

fn parsed(caps: &str) -> Result<Vec<String>, ParseError> {
    let caps: &'static str = Box::leak(caps.to_string().into_boxed_str());
    let (t, r) = parse_with(SCHED, caps);
    r.map(|()| t.tasks().iter().map(|t| String::from_utf8_lossy(t.name.as_bytes()).into_owned()).collect())
}

/// **Canary** `topo-major-newer-canary`: the later major is read as if it
/// were the reader's, and every assertion here goes red.
#[test]
fn a_newer_major_is_refused_by_name() {
    let next = CAPS_FORMAT_MAX as u16 + 1;
    for (line, major) in [(format!("format = {next}\n"), next), ("format = 70000\n".to_string(), u16::MAX)] {
        let caps = format!("{line}[task.A.ELF]\ncaps = []\n");
        let e = match parsed(&caps) {
            Err(ParseError::FormatTooNew(e)) => e,
            r => panic!("{caps}: {r:?}"),
        };
        assert_eq!((e.surface, e.reader, e.record.major), (SURFACE, VERSION_OF, major), "{caps}");
        assert!(e.newer());
        assert!(format!("{e}").starts_with("topology format "), "{e}");
        // The loader reads the binding first: the same refusal, before any row.
        assert_eq!(parse_binding(caps.as_bytes()), Err(ParseError::FormatTooNew(e)));
        // The flight-recorder word: step 4 (parse), file 1 (CAPS), the file's major.
        let r = SignedRefusal::Parse(SignedFile::Caps, ParseError::FormatTooNew(e));
        assert_eq!(r.code(), 4 << 28 | 1 << 24 | major as u32);
    }
    // Every major up to the reader's is read.
    for f in 1..=CAPS_FORMAT_MAX {
        assert_eq!(parsed(&format!("format = {f}\n[task.A.ELF]\ncaps = []\n")), Ok(vec!["A.ELF".into()]), "format {f}");
    }
}

/// **Canary** `topo-minor-exact-canary`: a later minor is read as the
/// reader's own, and the unknown keys are refused.
#[test]
fn a_newer_minor_skips_an_unknown_key_that_carries_no_authority() {
    let body = "colour = \"blue\"\n\
                [task.A.ELF]\nlabel = \"the first\"\ncaps = []\nweight = 3\n\
                [display.panel]\ndev = \"dsi0\"\nwidth = 1280\nheight = 720\nbezel_colour = \"black\"\n\
                [task.B.ELF]\ncaps = []\n";
    assert_eq!(parsed(&newer_minor(body)), Ok(vec!["A.ELF".into(), "B.ELF".into()]));
    // The rows read are the ones without the keys.
    let plain = "[task.A.ELF]\ncaps = []\n[display.panel]\ndev = \"dsi0\"\nwidth = 1280\nheight = 720\n[task.B.ELF]\ncaps = []\n";
    let with: &'static str = Box::leak(newer_minor(body).into_boxed_str());
    let without: &'static str = Box::leak(exact(plain).into_boxed_str());
    let (a, ra) = parse_with(SCHED, with);
    let (b, rb) = parse_with(SCHED, without);
    assert_eq!((ra, rb), (Ok(()), Ok(())));
    assert_eq!(azos_topology::emit::first_difference(&a, &b), None);
    assert_eq!(parse_binding(with.as_bytes()).map(|b| (b.format, b.minor)), Ok((CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR + 1)));
}

/// **Canary** `topo-minor-grant-canary`: an unknown key that may carry
/// authority is skipped like any other, and the scalar cases go red.
#[test]
fn a_newer_minor_refuses_an_unknown_key_that_may_carry_authority() {
    let task = |line: &str| format!("[task.A.ELF]\ncaps = []\n{line}\n");
    let cases = [
        task("mmio_window = \"0x1000\""),
        task("irq_line = 5"),
        task("ioport_base = 96"),
        task("launch = true"),
        task("place_hint = \"kernel\""),
        task("extra_caps = 1"),
        task("max_rate_hz = 50"),
        task("trust_pk = \"00\""),
        // An array or an inline table may hold a grant whatever the key's name.
        task("grants = [ { kind = \"endpoint\", target = \"term\", perm = \"r\" } ]"),
        task("notes = [\n    \"a\",\n]"),
        task("label = { text = \"x\" }"),
        task("ratio = 1.5"),
        "colour_caps = 1\n".to_string(),
        "[device.m]\nmatch = \"virtio:2\"\ndma_window = 4096\n".to_string(),
        // A section whose every key is authority, trust or a physical effect.
        "[device.m]\nmatch = \"virtio:2\"\nvendor_note = true\n".to_string(),
        "[guest.g]\ncpus = 1\nmem_mib = 1\nenvelope = \"full\"\nnote = 1\n".to_string(),
        "[usb.rest]\nauthorize = \"allow\"\nnote = 1\n".to_string(),
        "[operator]\nnote = 1\n".to_string(),
        "[signer.acme]\nnote = 1\n".to_string(),
        "[peer.cell]\nnote = 1\n".to_string(),
    ];
    for body in cases {
        assert_eq!(parsed(&newer_minor(&body)), Err(ParseError::UnknownAuthority), "{body}");
    }
    // A known key with an unknown item in its value: the grant is not read.
    let caps = task("caps = [ { kind = \"endpoint\", target = \"term\", perm = \"r\", scope = \"all\" } ]");
    assert_eq!(parsed(&newer_minor(&caps)), Err(ParseError::UnknownAuthority), "{caps}");
    // Everything else a minor cannot add is refused as at the reader's version.
    for body in [
        "[gadget.x]\nsize = 1\n".to_string(),
        task("place = \"elsewhere\""),
        "[task.A.ELF]\ncaps = [ { kind = \"teleport\", target = \"x\", perm = \"r\" } ]\n".to_string(),
        task("start = maybe"),
    ] {
        let at_reader = parsed(&exact(&body)).expect_err(&body);
        assert_ne!(at_reader, ParseError::UnknownField, "{body}");
        assert_eq!(parsed(&newer_minor(&body)), Err(at_reader), "{body}");
    }
}

/// A key this build leaves out by Kconfig stays refused under any minor.
#[cfg(not(feature = "effect-freshness"))]
#[test]
fn a_key_this_build_leaves_out_is_refused_under_a_newer_minor() {
    for line in ["max_age_us = 50000", "cite = \"required\""] {
        let body = format!("[device.m]\nmatch = \"virtio:2\"\n{line}\n");
        assert_eq!(parsed(&newer_minor(&body)), Err(ParseError::UnknownField), "{line}");
    }
}

/// **Canary** `topo-same-lax-canary`: the reader's own version skips an
/// unknown key, and the refusals go red.
#[test]
fn the_same_version_is_read_exactly() {
    let current = [exact(""), format!("format = {CAPS_FORMAT_MAX}\n")];
    for head in current {
        for body in ["[task.A.ELF]\ncaps = []\nlabel = \"x\"\n", "colour = \"blue\"\n[task.A.ELF]\ncaps = []\n",
                     "[display.panel]\ndev = \"dsi0\"\nwidth = 1280\nheight = 720\nbezel_colour = \"black\"\n"] {
            assert_eq!(parsed(&format!("{head}{body}")), Err(ParseError::UnknownField), "{head}{body}");
        }
    }
    // Nothing comes before the version line of the reader's major.
    assert_eq!(parsed(&format!("colour = 1\nformat = {CAPS_FORMAT_MAX}\n")), Err(ParseError::UnknownField));
    // An older major is served as it was: its top-level keys are ignored.
    let older = CAPS_FORMAT_MAX - 1;
    assert_eq!(parsed(&format!("colour = 1\nformat = {older}\n[task.A.ELF]\ncaps = []\n")), Ok(vec!["A.ELF".into()]));
    assert_eq!(parsed("[task.A.ELF]\nlabel = \"x\"\n"), Err(ParseError::UnknownField));
}

/// `format_minor` is one line after `format`, an unsigned number, and only
/// the reader's major has minors.
#[test]
fn the_minor_follows_the_major() {
    let max = CAPS_FORMAT_MAX;
    for (caps, want) in [
        (format!("format_minor = 0\nformat = {max}\n"), ParseError::UnsupportedFormat),
        (format!("format = {max}\nformat_minor = 0\nformat_minor = 0\n"), ParseError::UnsupportedFormat),
        (format!("format = {}\nformat_minor = 1\n", max - 1), ParseError::UnsupportedFormat),
        ("format_minor = 1\n".to_string(), ParseError::UnsupportedFormat),
        (format!("format = {max}\nformat_minor = one\n"), ParseError::BadValue),
        (format!("format = {max}\nformat_minor = 70000\n"), ParseError::BadValue),
        (format!("format = {max}\nformat_minor = 1 2\n"), ParseError::BadValue),
    ] {
        assert_eq!(parsed(&caps), Err(want), "{caps}");
        assert_eq!(parse_binding(caps.as_bytes()), Err(want), "{caps}");
    }
    let caps = format!("format = {}\nformat_minor = 0\n[task.A.ELF]\ncaps = []\n", max - 1);
    assert_eq!(parsed(&caps), Ok(vec!["A.ELF".into()]));
    assert_eq!(parse_binding(b"").map(|b| (b.format, b.minor)), Ok((1, 0)));
}

/// The emitter writes both lines, and the file reads back at the reader's
/// version.
#[test]
fn the_emitter_writes_the_reader_version() {
    let mut t = Box::new(Topology::empty());
    azos_topology::parse_sched(SCHED.as_bytes(), &mut t).unwrap();
    azos_topology::parse_caps(b"[task.A.ELF]\ncaps = []\n", &mut t).unwrap();
    let mut sched = String::new();
    emit_sched(&t, &mut sched).unwrap();
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(caps.contains(&exact("")), "{caps}");
    assert_eq!(parse_binding(caps.as_bytes()).map(|b| (b.format, b.minor)), Ok((CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR)));
}
