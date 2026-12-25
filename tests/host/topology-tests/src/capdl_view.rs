// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The capDL-shaped view of the admitted topology (`emit::emit_capdl`), the
//! generation of a signed CAPS.TOM (`signed::generation`) and the grant schema
//! the view names (`emit::emit_grant_schema`).

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::emit::{emit_capdl, emit_grant_schema, CapdlError};
use azos_topology::parser::{cap_kind_word, dir_letters, grant_keys, grant_reserved_keys, perm_letters};
use azos_topology::signed::{generation, Generation, SignedFile, SignedFiles, SignedRefusal};
use azos_topology::{parse_caps, parse_sched, AdmissionError, CapSpec, MaybeStr, ParseError, Topology};
use ed25519_dalek::Signer;

use crate::signed_topology_tests::{builtin, emitted_bound, key};
use crate::topo_rows::{dsig, parse_with, SCHED};

fn view(t: &Topology<'_>) -> String {
    let mut s = String::new();
    emit_capdl(t, None, &mut s).expect("an admitted topology has a view");
    s
}

fn schema() -> String {
    let mut s = String::new();
    emit_grant_schema(&mut s).expect("the grant schema");
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Each row's name and grant lines under `caps`, in order.
fn row_blocks(view: &str) -> Vec<(String, Vec<String>)> {
    let caps = view.split_once("\ncaps {\n").expect("a caps section").1;
    let mut rows: Vec<(String, Vec<String>)> = Vec::new();
    for line in caps.lines() {
        if let Some(grant) = line.strip_prefix("    ") {
            rows.last_mut().expect("a grant under a row").1.push(grant.to_string());
        } else if let Some(head) = line.strip_prefix("  ") {
            if let Some(name) = head.strip_suffix(" {}").or_else(|| head.strip_suffix(" {")) {
                rows.push((name.to_string(), Vec::new()));
            }
        }
    }
    rows
}

/// Every grant of every row is written once, at its position, with its
/// rights, and every object it names is listed once.
///
/// **Canary** `capdl-skip-row-canary`: the view leaves out the last row.
#[test]
fn capdl_view_lists_every_cap() {
    let t = builtin();
    let v = view(&t);
    let rows = row_blocks(&v);
    assert_eq!(rows.len(), t.tasks_len(), "one block per row");
    let objects = v.split_once("objects {\n").unwrap().1.split_once("\n}\n").unwrap().0;
    let mut grants_seen = 0;
    for (row, (name, lines)) in t.tasks().iter().zip(&rows) {
        assert_eq!(name.as_str(), row.name.as_str());
        let caps = t.caps_of(row);
        assert_eq!(lines.len(), caps.len(), "{name}");
        for (i, c) in caps.iter().enumerate() {
            let object = format!("{} \"{}\"", cap_kind_word(c.kind).unwrap(), c.target.as_str());
            let perm: String = match c.dir_rights() {
                Some(rights) => dir_letters().iter().filter(|(_, r)| rights.meets(*r)).map(|(l, _)| *l as char).collect(),
                None => perm_letters().iter().filter(|(_, r)| c.perms.contains(*r)).map(|(l, _)| *l as char).collect(),
            };
            let mut want = format!("{i}: {object} ({})", if perm.is_empty() { "-" } else { perm.as_str() });
            if c.transfer && !c.is_folder() {
                want += " transfer";
            }
            if c.ops != 0 && !c.is_folder() {
                want += &format!(" ops {:#x}", c.ops);
            }
            assert_eq!(lines.iter().filter(|l| **l == want).count(), 1, "{name}: {want}");
            assert_eq!(objects.lines().filter(|l| l.trim() == object).count(), 1, "{object}");
            grants_seen += 1;
        }
    }
    assert_eq!(grants_seen, t.caps_pool_len());
    assert!(grants_seen > 0, "the built-in topology grants nothing");
}

/// Two writes of one topology, two builds of it, and the topology read back
/// from its own CAPS.TOM give the same view.
#[test]
fn capdl_view_is_stable() {
    let a = builtin();
    let b = builtin();
    let first = view(&a);
    assert_eq!(first, view(&a), "two writes");
    assert_eq!(first, view(&b), "two builds");
    let (caps, sched) = emitted_bound(&a, None, Some(1));
    let mut parsed = Box::new(Topology::empty());
    parse_sched(sched.as_bytes(), &mut parsed).unwrap();
    parse_caps(caps.as_bytes(), &mut parsed).unwrap();
    assert_eq!(first, view(&parsed), "the topology read back");
}

/// A row a `neverallow` rule forbids: the topology has no view, and nothing
/// of it is written.
#[test]
fn refused_topology_has_no_view() {
    let mut t = builtin();
    let pwm = CapSpec { kind: CapKind::Endpoint, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"pwm.6"), transfer: false, actuator: false, ops: 0 };
    t.push_task(MaybeStr::from_bytes(b"STRANGER.ELF"), MaybeStr::from_bytes(b"best_effort"), 0, &[pwm]).unwrap();
    let mut s = String::new();
    let refused = emit_capdl(&t, None, &mut s);
    assert!(matches!(refused, Err(CapdlError::NotAdmitted(AdmissionError::Neverallow(_)))), "{refused:?}");
    assert!(s.is_empty(), "a refused topology wrote {s}");
}

/// The view names no login key.
#[test]
fn capdl_view_carries_no_keys() {
    let mut t = builtin();
    if t.logins().is_empty() {
        t.push_login(MaybeStr::from_bytes(b"bob"), 1, &[[0xa5; 32]]).unwrap();
    }
    let v = view(&t);
    let keys: Vec<String> = t.logins().iter().flat_map(|l| l.keys().iter().map(|k| hex(k))).collect();
    assert!(!keys.is_empty());
    for k in &keys {
        assert!(!v.contains(k.as_str()), "the view holds a login key");
    }
}

/// The generation is the same for one file read twice, carries the file's
/// counter, and changes with the counter and with any other signed byte.
#[test]
fn generation_follows_the_counter() {
    let t = builtin();
    let (three, _) = emitted_bound(&t, None, Some(3));
    let (four, _) = emitted_bound(&t, None, Some(4));
    let (unbound, _) = emitted_bound(&t, None, None);
    let g3 = Generation::of(three.as_bytes()).unwrap();
    let g4 = Generation::of(four.as_bytes()).unwrap();
    assert_eq!(g3, Generation::of(three.as_bytes()).unwrap(), "two reads");
    assert_eq!((g3.counter, g4.counter), (3, 4));
    assert_ne!(g3.digest, g4.digest);
    assert_eq!(Generation::of(unbound.as_bytes()).unwrap().counter, 0);
    let other = three.replacen("priority = ", "priority = 1", 1);
    assert_ne!(other, three);
    let g = Generation::of(other.as_bytes()).unwrap();
    assert_eq!(g.counter, 3);
    assert_ne!(g.digest, g3.digest, "a changed signed byte");
}

/// `generation` names only bytes the key signed.
#[test]
fn tampered_file_has_no_generation() {
    let t = builtin();
    let (caps, sched) = emitted_bound(&t, None, Some(2));
    let sig = dsig(key().sign(caps.as_bytes()).to_bytes());
    let pk = key().verifying_key();
    let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: sched.as_bytes() };
    assert_eq!(generation(&files, pk.as_bytes()), Ok(Generation::of(caps.as_bytes()).unwrap()));
    let tampered = caps.replacen("priority = ", "priority = 1", 1);
    let files = SignedFiles { caps: tampered.as_bytes(), ..files };
    let refused = generation(&files, pk.as_bytes());
    assert!(matches!(refused, Err(SignedRefusal::Signature(SignedFile::Caps, _))), "{refused:?}");
}

/// Every kind the parser reads has one `[kind.WORD]` in the schema, under its
/// code, and the schema names no other.
#[test]
fn grant_schema_names_every_kind() {
    let s = schema();
    let mut kinds = 0;
    for raw in 0u8..64 {
        let Some(kind) = CapKind::from_raw(raw) else { continue };
        let Some(word) = cap_kind_word(kind) else { continue };
        let (target, perm) = match kind { CapKind::Node => ("T.ELF", "x"), CapKind::Net => ("connect", "rw"), _ => ("t", "r") };
        let minor = azos_topology::parser::CAPS_FORMAT_MINOR;
        let text = format!("format = \"1.{minor}\"\n[task.x]\ncaps = [\n    {{ kind = \"{word}\", target = \"{target}\", perm = \"{perm}\" }},\n]\n");
        assert_eq!(parse_with(SCHED, &text).1, Ok(()), "{word}");
        let section = format!("[kind.{word}]\ncode = {}\n", kind as u8);
        assert_eq!(s.matches(section.as_str()).count(), 1, "{word}");
        kinds += 1;
    }
    assert!(kinds >= 7, "only {kinds} kinds have a word");
    assert_eq!(s.matches("\n[kind.").count(), kinds, "a kind the parser does not read");
}

/// Every key the schema lists, accepted or reserved, is one the parser
/// knows, and the lists are the ones the schema writes.
#[test]
fn grant_schema_keys_parse() {
    let s = schema();
    let list = |keys: &[&str]| keys.iter().map(|k| format!("\"{k}\"")).collect::<Vec<_>>().join(", ");
    assert!(s.contains(&format!("\nkeys = [{}]\n", list(grant_keys()))));
    assert!(s.contains(&format!("\nreserved = [{}]\n", list(grant_reserved_keys()))));
    for key in grant_keys().iter().chain(grant_reserved_keys()) {
        let grant = match *key {
            "kind" | "target" | "perm" => "kind = \"endpoint\", target = \"blk\", perm = \"r\"".to_string(),
            "transfer" => "kind = \"endpoint\", target = \"blk\", transfer = true".to_string(),
            "ops" => "kind = \"endpoint\", target = \"blk\", ops = 6".to_string(),
            "thaws" => "kind = \"device\", target = \"irq.3\", thaws = \"x\"".to_string(),
            "tripwire" => "kind = \"node\", target = \"/fat\", tripwire = true".to_string(),
            "ttl" => "kind = \"node\", target = \"/fat\", ttl = 30".to_string(),
            other => format!("kind = \"node\", target = \"/fat\", {other} = \"irreversible\""),
        };
        let minor = azos_topology::parser::CAPS_FORMAT_MINOR;
        let text = format!("format = \"1.{minor}\"\n[task.x]\ncaps = [ {{ {grant} }} ]\n");
        assert_ne!(parse_with(SCHED, &text).1, Err(ParseError::UnknownField), "{key}");
    }
}
