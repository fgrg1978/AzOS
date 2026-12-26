// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every number of the topology files is read by one rule, and a refusal names its row and its key.

use azos_topology::signed::{fill_signed_at, DeviceContext, SignedFile, SignedFiles, SignedRefusal};
use azos_topology::{parse_caps_at, parse_sched_at, ParseError, Place, Topology};
use ed25519_dalek::Signer;

use crate::topo_rows::{dsig, key, SCHED};

/// What is no decimal number of any key: another base, a separator, text after it, over 64 bits, a leading zero, a
/// sign, a fraction, a string, nothing.
const FORMS: [&str; 12] =
    ["0x4000", "0x10", "2_000", "5 junk", "5,", "99999999999999999999", "010", "+5", "-1", "5.0", "\"5\"", ""];

const CAPS_KEYS: &[(&str, &[&str])] = &[
    (
        "[task.A.ELF]",
        &[
            "priority", "mem_pages", "mem_huge_mib", "instances", "sqpoll_idle_ms", "call_budget_us", "period_us", "runtime_us",
            "deadline_us", "cpu_mask", "core_class", "kmem_kib", "mem_pages_max", "partition_id", "trust_class", "stale_after_us",
        ],
    ),
    ("[pipeline.cam]", &["dma_kb"]),
    ("[signer.acme]", &["mem_pages_max"]),
    ("[device.motor]", &["commit_ns", "irq.vectors"]),
    ("[guest.vm]", &["cpus", "mem_mib", "pcpus", "mem_base"]),
    ("[clock]", &["ptp_domain"]),
    ("[irq_thread.net]", &["cpu", "priority", "runtime_us", "period_us"]),
];

const SCHED_KEYS: &[(&str, &[&str])] = &[
    ("[class.a]", &["cpu_budget_min_pct", "cpu_budget_max_pct", "time_slice_ms"]),
    ("[sched]", &["partition_window_us", "isolcpus"]),
    ("[energy.domain.little]", &["cpus", "wcet_ref_khz"]),
];

fn caps(text: &str) -> (Result<(), ParseError>, String, String) {
    let (mut t, mut place) = (Box::new(Topology::empty()), Place::default());
    let r = parse_caps_at(text.as_bytes(), &mut t, &mut place);
    (r, place.row().into(), place.key().into())
}

fn sched(text: &str) -> (Result<(), ParseError>, String, String) {
    let (mut t, mut place) = (Box::new(Topology::empty()), Place::default());
    let r = parse_sched_at(text.as_bytes(), &mut t, &mut place);
    (r, place.row().into(), place.key().into())
}

fn at(row: &str, key: &str) -> (Result<(), ParseError>, String, String) {
    (Err(ParseError::BadValue), row.into(), key.into())
}

#[test]
fn every_number_reads_one_way() {
    let minor = azos_topology::parser::CAPS_FORMAT_MINOR;
    for (row, keys) in CAPS_KEYS {
        for (key, form) in keys.iter().flat_map(|k| FORMS.iter().map(move |f| (k, f))) {
            let text = format!("format = \"1.{minor}\"\n{row}\n{key} = {form}\n");
            assert_eq!(caps(&text), at(row, key), "{key} = {form}");
        }
    }
    for (row, keys) in SCHED_KEYS {
        for (key, form) in keys.iter().flat_map(|k| FORMS.iter().map(move |f| (k, f))) {
            assert_eq!(sched(&format!("{row}\n{key} = {form}\n")), at(row, key), "{key} = {form}");
        }
    }
    for form in FORMS {
        assert_eq!(caps(&format!("counter = {form}\n")), at("", "counter"), "counter = {form}");
    }
}

#[test]
fn plain_numbers_still_load() {
    let text = "[task.A.ELF]\npriority = 7   # a comment\nmem_pages = 16384\ncpu_mask = 18446744073709551615\ncaps = [\n]  # none\n\
                [task.B.ELF]\npriority = 0\nmem_pages = 0\n";
    let mut t = Box::new(Topology::empty());
    assert_eq!(parse_caps_at(text.as_bytes(), &mut t, &mut Place::default()), Ok(()));
    let rows: Vec<_> = t.tasks().iter().map(|r| (r.priority, r.mem_pages, r.profile.cpu_mask)).collect();
    assert_eq!(rows, [(7, 16384, u64::MAX), (0, 0, 0)]);
}

/// The other values of the old keys follow the same rule: nothing after the string, the word, the range, the array.
#[test]
fn nothing_follows_a_value() {
    for (key, value) in [
        ("class", "\"a\" b"), ("mem", "\"locked\" ish"), ("caps", "[] x"), ("caps", "[\n] x"), ("caps", "[\n{ kind = \"log\" } ] x"),
    ] {
        assert_eq!(caps(&format!("[task.A.ELF]\n{key} = {value}\n")), at("[task.A.ELF]", key), "{key} = {value}");
    }
    for (key, value) in [
        ("policy", "\"fair\" x"), ("preemption", "\"never\" x"), ("admission_control", "trueish"), ("priority_range", "[1, 2] 3"),
        ("priority_range", "[0x1, 2]"), ("priority_range", "[01, 2]"),
    ] {
        assert_eq!(sched(&format!("[class.a]\n{key} = {value}\n")), at("[class.a]", key), "{key} = {value}");
    }
}

/// A row refused when it ends is named without a key, and it is that row, not the one after it.
#[test]
fn refused_row_is_named() {
    let (r, row, key) = caps("[signer.acme]\nrt = true\n[task.B.ELF]\npriority = 1\n");
    assert_eq!((r, &row[..], &key[..]), (Err(ParseError::MissingField), "[signer.acme]", ""));
    let (r, row, key) = caps("[task.A.ELF]\npriority = 1\n[nonsense]\n");
    assert_eq!((r, &row[..], &key[..]), (Err(ParseError::UnknownSection), "[nonsense]", ""));
    let mut place = Place::default();
    assert_eq!(place.to_string(), "the file as a whole");
    let mut t = Box::new(Topology::empty());
    parse_caps_at(b"[task.A.ELF]\nmem_pages = 0x4000\n", &mut t, &mut place).unwrap_err();
    assert_eq!(place.to_string(), "row [task.A.ELF], key mem_pages");
}

/// The loader hands out the place of either signed file, the binding keys included.
#[test]
fn signed_refusal_names_the_key() {
    let load = |sched: &str, body: &str| {
        let hash: String = azos_crypto::sha256::sha256(sched.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        let caps = format!("sched_sha256 = \"{hash}\"\n{body}");
        let sig = dsig(key().sign(caps.as_bytes()).to_bytes());
        let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: sched.as_bytes() };
        let ctx = DeviceContext { device_id: None, floor: 0, bind_device: false, enforce_floor: false };
        let (mut t, mut place) = (Box::new(Topology::empty()), Place::default());
        let r = fill_signed_at(&mut t, &files, key().verifying_key().as_bytes(), &ctx, &mut place);
        (r, place.to_string())
    };
    let bad = |file| Err(SignedRefusal::Parse(file, ParseError::BadValue));
    assert_eq!(load(SCHED, "[task.A.ELF]\npriority = 3\n").0, Ok(None));
    assert_eq!(load(SCHED, "[task.A.ELF]\npriority = 0x3\n"), (bad(SignedFile::Caps), "row [task.A.ELF], key priority".into()));
    assert_eq!(load(SCHED, "counter = 0x3\n"), (bad(SignedFile::Caps), "key counter, before the first row".into()));
    let slow = "[class.a]\ntime_slice_ms = 1_0\n";
    assert_eq!(load(slow, ""), (bad(SignedFile::Sched), "row [class.a], key time_slice_ms".into()));
}
