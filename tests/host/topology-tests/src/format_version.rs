// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `format = "major.minor"` carries the major (`CAPS_FORMAT_MAX`) and the minor (`CAPS_FORMAT_MINOR`). A later major is refused by name.
//! A later minor skips one plain `opt_` scalar and refuses every other unknown key. The reader's own version is read exactly, from the constants.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::emit::{emit_caps, emit_sched};
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, LEGACY_PEER_MEASUREMENT_BELOW, SURFACE, VERSION_OF};
use azos_topology::signed::{SignedFile, SignedRefusal};
use azos_topology::{parse_binding, Binding, ParseError, Topology};

fn exact(body: &str) -> String {
    format!("format = \"{CAPS_FORMAT_MAX}.{CAPS_FORMAT_MINOR}\"\n{body}")
}

fn newer_minor(body: &str) -> String {
    format!("format = \"{CAPS_FORMAT_MAX}.{}\"\n{body}", CAPS_FORMAT_MINOR + 1)
}

fn parsed(caps: &str) -> Result<Vec<String>, ParseError> {
    let caps: &'static str = Box::leak(caps.to_string().into_boxed_str());
    let (t, r) = parse_with(SCHED, caps);
    r.map(|()| t.tasks().iter().map(|t| String::from_utf8_lossy(t.name.as_bytes()).into_owned()).collect())
}

/// Canary `topo-major-newer-canary`: the later major is read as if it were the reader's, and every assertion here goes red.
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
        assert_eq!(parse_binding(caps.as_bytes()), Err(ParseError::FormatTooNew(e)));
        // The flight-recorder word: step 4 (parse), file 1 (CAPS), the file's major.
        let r = SignedRefusal::Parse(SignedFile::Caps, ParseError::FormatTooNew(e));
        assert_eq!(r.code(), 4 << 28 | 1 << 24 | major as u32);
    }
    assert_eq!(parsed(&format!("format = {CAPS_FORMAT_MAX}\n[task.A.ELF]\ncaps = []\n")), Ok(vec!["A.ELF".into()]));
}

/// Canary `topo-minor-exact-canary`: a later minor is read as the reader's own, and the `opt_` keys are refused.
#[test]
fn a_newer_minor_skips_an_unknown_opt_key() {
    let body = "opt_colour = \"blue\"\n\
                [task.A.ELF]\nopt_label = \"the first\"\ncaps = []\nopt_weight = 3\n\
                [device.m]\nmatch = \"virtio:2\"\nopt_vendor_note = true\n\
                [operator]\nopt_note = \"x\"\n\
                [task.B.ELF]\ncaps = []\n";
    assert_eq!(parsed(&newer_minor(body)), Ok(vec!["A.ELF".into(), "B.ELF".into()]));
    let plain = "[task.A.ELF]\ncaps = []\n[device.m]\nmatch = \"virtio:2\"\n[operator]\n[task.B.ELF]\ncaps = []\n";
    let with: &'static str = Box::leak(newer_minor(body).into_boxed_str());
    let without: &'static str = Box::leak(exact(plain).into_boxed_str());
    let (a, ra) = parse_with(SCHED, with);
    let (b, rb) = parse_with(SCHED, without);
    assert_eq!((ra, rb), (Ok(()), Ok(())));
    assert_eq!(azos_topology::emit::first_difference(&a, &b), None);
    assert_eq!(parse_binding(with.as_bytes()).map(|b| (b.format, b.minor)), Ok((CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR + 1)));
}

/// Canary `topo-minor-unmarked-canary`: an unknown key without the mark is skipped under a later minor, and the scalar cases go red.
#[test]
fn a_newer_minor_refuses_an_unmarked_unknown_key() {
    let task = |line: &str| format!("[task.A.ELF]\ncaps = []\n{line}\n");
    for body in [
        task("label = \"x\""),
        task("irq_line = 5"),
        task("launch = true"),
        task("priority_hint = 3"),
        task("option_x = 1"),
        "colour = \"blue\"\n".to_string(),
        "[device.m]\nmatch = \"virtio:2\"\nsafe_state_v2 = \"brake\"\n".to_string(),
        "[signer.acme]\nnote = 1\n".to_string(),
    ] {
        assert_eq!(parsed(&newer_minor(&body)), Err(ParseError::UnknownField), "{body}");
    }
    let caps = task("caps = [ { kind = \"endpoint\", target = \"term\", perm = \"r\", scope = \"all\" } ]");
    assert_eq!(parsed(&newer_minor(&caps)), Err(ParseError::UnknownField), "{caps}");
    // A section needs a new major.
    for body in [
        "[gadget.x]\nopt_size = 1\n".to_string(),
        task("place = \"elsewhere\""),
        "[task.A.ELF]\ncaps = [ { kind = \"teleport\", target = \"x\", perm = \"r\" } ]\n".to_string(),
        task("start = maybe"),
    ] {
        let at_reader = parsed(&exact(&body)).expect_err(&body);
        assert_ne!(at_reader, ParseError::UnknownField, "{body}");
        assert_eq!(parsed(&newer_minor(&body)), Err(at_reader), "{body}");
    }
}

/// Canary `topo-opt-nonscalar-canary`: an `opt_` key is skipped whatever its value.
#[test]
fn a_newer_minor_refuses_an_opt_key_that_is_not_one_scalar() {
    for line in [
        "opt_grants = [ { kind = \"endpoint\", target = \"term\", perm = \"r\" } ]",
        "opt_tags = [\"a\", \"b\"]",
        "opt_label = { text = \"x\" }",
        "opt_ratio = 1.5",
        "opt_word = bare",
        "opt_label = \"x\" extra",
    ] {
        let body = format!("[task.A.ELF]\ncaps = []\n{line}\n");
        assert_eq!(parsed(&newer_minor(&body)), Err(ParseError::OptNotScalar), "{line}");
    }
}

#[cfg(not(feature = "effect-freshness"))]
#[test]
fn a_key_this_build_leaves_out_is_refused_under_a_newer_minor() {
    for line in ["max_age_us = 50000", "cite = \"required\""] {
        let body = format!("[device.m]\nmatch = \"virtio:2\"\n{line}\n");
        assert_eq!(parsed(&newer_minor(&body)), Err(ParseError::UnknownField), "{line}");
    }
}

/// Canary `topo-same-lax-canary`: the reader's own version skips an `opt_` key, and the refusals go red.
#[test]
fn the_same_version_is_read_exactly() {
    let current = [exact(""), format!("format = {CAPS_FORMAT_MAX}\n")];
    for head in current {
        for body in ["[task.A.ELF]\ncaps = []\nopt_label = \"x\"\n", "opt_colour = \"blue\"\n[task.A.ELF]\ncaps = []\n",
                     "[device.m]\nmatch = \"virtio:2\"\nopt_vendor_note = true\n"] {
            assert_eq!(parsed(&format!("{head}{body}")), Err(ParseError::UnknownField), "{head}{body}");
        }
    }
    assert_eq!(parsed(&format!("colour = 1\nformat = {CAPS_FORMAT_MAX}\n")), Err(ParseError::UnknownField));
    assert_eq!(parsed("colour = 1\n[task.A.ELF]\ncaps = []\n"), Err(ParseError::UnknownField));
    assert_eq!(parsed("[task.A.ELF]\nlabel = \"x\"\n"), Err(ParseError::UnknownField));
}

#[test]
fn an_older_format_is_refused() {
    for caps in ["format = 0\n[task.A.ELF]\ncaps = []\n", "format = \"0.1\"\n", "format = 0\ncolour = 1\n"] {
        assert_eq!(parsed(caps), Err(ParseError::UnsupportedFormat), "{caps}");
        assert_eq!(parse_binding(caps.as_bytes()), Err(ParseError::UnsupportedFormat), "{caps}");
    }
}

#[test]
fn the_header_is_one_line() {
    let max = CAPS_FORMAT_MAX;
    for (caps, want) in [
        (format!("format = {max}\nformat = {max}\n"), ParseError::UnsupportedFormat),
        (format!("format = \"{max}.0\"\nformat = \"{max}.0\"\n"), ParseError::UnsupportedFormat),
        (format!("format = {max}\nformat_minor = 0\n"), ParseError::UnknownField),
        ("format_minor = 1\n".to_string(), ParseError::UnknownField),
        (format!("format = \"{max}.0\"\nformat = {max}\n"), ParseError::UnsupportedFormat),
    ] {
        assert_eq!(parsed(&caps), Err(want), "{caps}");
        assert_eq!(parse_binding(caps.as_bytes()), Err(want), "{caps}");
    }
    assert_eq!(parse_binding(b"").map(|b| (b.format, b.minor)), Ok((1, 0)));
}

#[test]
fn the_emitter_writes_the_reader_version() {
    let mut t = Box::new(Topology::empty());
    azos_topology::parse_sched(SCHED.as_bytes(), &mut t).unwrap();
    azos_topology::parse_caps(b"[task.A.ELF]\ncaps = []\n", &mut t).unwrap();
    let mut sched = String::new();
    emit_sched(&t, &mut sched).unwrap();
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(caps.contains(&format!("format = \"{CAPS_FORMAT_MAX}.{CAPS_FORMAT_MINOR}\"\n")), "{caps}");
    assert_eq!(parse_binding(caps.as_bytes()).map(|b| (b.format, b.minor)), Ok((CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR)));
}

/// A version written as a number is a float to a TOML reader (1.10 reads as 1.1): refused, with the error that names the fix.
/// **Mutation:** accept the dotted number again and every case here is `Ok`.
#[test]
fn float_format_is_refused() {
    for text in ["format = 1.6\n", "format = 1.10\n", "format = 1.0\n", "format=2.0\n", "format = 1.\n"] {
        assert_eq!(parse_binding(text.as_bytes()), Err(ParseError::FormatWriteAsString), "{text}");
    }
    assert_eq!(ParseError::FormatWriteAsString.code() >> 16, 28);
}

#[test]
fn string_format_reads_both_numbers() {
    let read = |t: &str| parse_binding(t.as_bytes()).map(|b| (b.format, b.minor));
    assert_eq!(read("format = \"1.6\"\n"), Ok((1, 6)));
    assert_eq!(read("format = \"1.10\"\n"), Ok((1, 10)));
    assert_eq!(read("format = \"1.0\"  \n"), Ok((1, 0)));
    assert_eq!(read("format = 1\n"), Ok((1, 0)));
}

#[test]
fn malformed_format_string_refused() {
    for text in ["format = \"1\"\n", "format = \"1.\"\n", "format = \".6\"\n", "format = \"1.x\"\n", "format = \"1.6.1\"\n", "format = \"\"\n", "format = \"1.6\" 2\n", "format = \"1.70000\"\n"] {
        assert!(matches!(parse_binding(text.as_bytes()), Err(ParseError::BadValue | ParseError::UnterminatedString)), "{text}: {:?}", parse_binding(text.as_bytes()));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const PK: &str = "0101010101010101010101010101010101010101010101010101010101010101";

fn signed_peer_file(minor: u16, extra: &str) -> Result<Option<u64>, SignedRefusal> {
    use crate::topo_rows::{dsig, key, DEV};
    use azos_topology::signed::{load_signed, DeviceContext, SignedFiles};
    use ed25519_dalek::Signer;
    let caps = format!(
        "format = \"{CAPS_FORMAT_MAX}.{minor}\"\ndevice = \"{}\"\ncounter = 1\nsched_sha256 = \"{}\"\n[peer.fleet]\nnodes = [2]\nnoise_pk = [\"{PK}\"]\n{extra}",
        hex(&DEV),
        hex(&azos_crypto::sha256::sha256(SCHED.as_bytes())),
    );
    let sig = dsig(key().sign(caps.as_bytes()).to_bytes());
    let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: SCHED.as_bytes() };
    let ctx = DeviceContext::bound(Some(DEV), 0);
    let mut loaded = Box::new(Topology::empty());
    let r = load_signed(&mut loaded, &files, key().verifying_key().as_bytes(), &ctx);
    if r.is_ok() {
        assert_eq!(loaded.find_peer(b"fleet").map(|p| p.noise_pks().len()), Some(1));
    }
    r
}

/// A signed file of an older minor that still carries `measurement` loads and the key is dropped; the same key in
/// the reader's own minor is refused by name.
#[test]
fn older_minor_file_still_loads() {
    let m = format!("measurement = \"{PK}\"\n");
    for older in 0..LEGACY_PEER_MEASUREMENT_BELOW {
        assert_eq!(signed_peer_file(older, &m), Ok(Some(1)), "minor {older}");
    }
    let unknown = Err(SignedRefusal::Parse(SignedFile::Caps, ParseError::UnknownField));
    for minor in LEGACY_PEER_MEASUREMENT_BELOW..=CAPS_FORMAT_MINOR {
        assert_eq!(signed_peer_file(minor, &m), unknown, "minor {minor}");
    }
    assert_eq!(signed_peer_file(CAPS_FORMAT_MINOR + 1, &m), unknown, "a newer minor skips only opt_ keys");
    let bad = Err(SignedRefusal::Parse(SignedFile::Caps, ParseError::BadValue));
    assert_eq!(signed_peer_file(1, &format!("{m}{m}")), bad);
    assert_eq!(signed_peer_file(1, "measurement = \"xyz\"\n"), bad);
}

#[test]
fn peer_grammar_has_own_minor() {
    assert!(CAPS_FORMAT_MINOR >= azos_topology::parser::LEGACY_PEER_MEASUREMENT_BELOW);
    assert_eq!(azos_topology::parser::LEGACY_PEER_MEASUREMENT_BELOW, 2);
}
