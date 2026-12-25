// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `ops = ["PM", "PCI_CFG"]` on a device row: the op classes the capability names, by name. A per-kind class
//! (10..=15) is held only by a row that lists it. Canary `topo-ops-names-dropped-canary`: the list is read and
//! then forgotten.

use azos_abi::cap::{CapKind, CapPerms};
use azos_abi::invoke::{op, CLASS_CTL, CLASS_DRIVER};
use azos_abi::cap::registry::op_class::queue;
use azos_topology::parser::{CAPS_FORMAT_MINOR, OPS_CLASS_MINOR};
use azos_topology::ParseError;

use crate::cap::{targets, Cap, CapError};
use crate::cap_seed::{seed_one_cap_ops, SeedOutcome};
use crate::cap_seed_bridge_tests::fresh_tid;
use crate::topo_rows::{parse_with, round_trip, SCHED};

const PM: u64 = 1 << 10;
const RESET: u64 = 1 << 11;
const PCI_CFG: u64 = 1 << 13;
const FILTER_STEER: u64 = 1 << 10;

fn caps(grant: &str, minor: u16) -> &'static str {
    Box::leak(format!("format = \"1.{minor}\"\n[task.DRV.ELF]\ncaps = [\n  {grant},\n]\n").into_boxed_str())
}

fn parse(grant: &str) -> Result<u64, ParseError> {
    let (t, r) = parse_with(SCHED, caps(grant, CAPS_FORMAT_MINOR));
    r?;
    let task = t.find_task(&azos_topology::MaybeStr::from_bytes(b"DRV.ELF")).expect("the row parsed");
    Ok(t.caps_of(task).first().expect("one grant").ops)
}

/// **A device row grants named classes**, global and per-kind, as a mask of their numbers.
///
/// **Canary.** `topo-ops-names-dropped-canary`: the list is read and the grant carries no mask.
#[test]
fn device_row_grants_named_class() {
    let row = |ops: &str, target: &str| format!(r#"{{ kind = "device", target = "{target}", perm = "rw", ops = [{ops}] }}"#);
    assert_eq!(parse(&row(r#""PM", "PCI_CFG""#, "mmio.eth0")), Ok(PM | PCI_CFG));
    assert_eq!(parse(&row(r#""READ", "WRITE", "RESET""#, "irq.40")), Ok(0b11 | RESET));
    assert_eq!(parse(&row(r#""FILTER_STEER""#, "nicq.eth0.1")), Ok(FILTER_STEER));
    assert_eq!(parse(&row(r#" "PM" "#, "ioport.0x60.8")), Ok(PM), "spaces inside the list are free");
}

/// **A class of another kind is refused**: a queue class on a device and the other way, an escape, a repeat, an
/// empty list, a bare word and an integer mask on a device row, and names on a grant that is no device.
#[test]
fn class_of_another_kind_is_refused() {
    let dev = |ops: &str| format!(r#"{{ kind = "device", target = "irq.40", perm = "rw", ops = {ops} }}"#);
    let nic = |ops: &str| format!(r#"{{ kind = "device", target = "nicq.eth0.0", perm = "rw", ops = {ops} }}"#);
    assert_eq!(parse(&dev(r#"["FILTER_STEER"]"#)), Err(ParseError::UnknownEnumValue));
    assert_eq!(parse(&nic(r#"["PM"]"#)), Err(ParseError::UnknownEnumValue));
    assert_eq!(parse(&dev(r#"["PM", "PM"]"#)), Err(ParseError::BadValue));
    assert_eq!(parse(&dev(r#"["ESCAPE"]"#)), Err(ParseError::BadValue));
    assert_eq!(parse(&nic(r#"["PROMISC"]"#)), Err(ParseError::BadValue), "a reserved class");
    assert_eq!(parse(&nic(r#"["ESCAPE"]"#)), Err(ParseError::BadValue));
    assert_eq!(parse(&dev(r#"["pm"]"#)), Err(ParseError::UnknownEnumValue));
    assert_eq!(parse(&dev("[]")), Err(ParseError::TypeMismatch));
    assert_eq!(parse(&dev("[PM]")), Err(ParseError::TypeMismatch));
    assert_eq!(parse(&dev("1024")), Err(ParseError::BadValue));
    let ep = r#"{ kind = "endpoint", target = "block.0", perm = "r", ops = ["READ"] }"#;
    assert_eq!(parse(ep), Err(ParseError::BadValue));
    assert_eq!(parse(r#"{ kind = "endpoint", target = "block.0", perm = "r", ops = 2 }"#), Ok(2), "a hosted interface keeps its integer mask");
}

/// **A row without `ops` carries no mask**: nothing in the topology reaches a per-kind class by omission.
#[test]
fn row_without_ops_has_no_mask() {
    assert_eq!(parse(r#"{ kind = "device", target = "irq.40", perm = "rw" }"#), Ok(0));
}

/// **The emitter writes the names back**, and a file of an older minor that carries the list is refused.
#[test]
fn ops_names_round_trip_and_need_minor() {
    let grant = r#"{ kind = "device", target = "mmio.eth0", perm = "rw", ops = ["PM", "PCI_CFG"] }"#;
    let (t, r) = parse_with(SCHED, caps(grant, CAPS_FORMAT_MINOR));
    assert_eq!(r, Ok(()));
    assert_eq!(round_trip(&t), None, "the emitter writes the class names back");
    let (_, r) = parse_with(SCHED, caps(grant, OPS_CLASS_MINOR - 1));
    assert_eq!(r, Err(ParseError::UnknownField), "an older file that carries the list is refused, never dropped");
    assert_eq!(azos_topology::parser::grant_class_kind(CapKind::Device, b"nicq.eth0.0"), Some(CapKind::Queue as u8));
    assert_eq!(azos_topology::parser::grant_class_kind(CapKind::Endpoint, b"block.0"), None);
}

fn mint(tid: u32, ops: u64) -> Cap<targets::NicQueue> {
    match seed_one_cap_ops(tid, CapKind::Device, CapPerms::RW, "nicq.eth1.0", ops) {
        SeedOutcome::Minted(h) => Cap::from_raw(h),
        _ => panic!("the queue row mints"),
    }
}

fn reach(tid: u32, cap: Cap<targets::NicQueue>, class: u8) -> Result<u32, CapError> {
    let op = op(CapKind::Queue, class, 0);
    crate::cap_store::with_table(tid, |t| t.get_op(cap, CapPerms::RW, op)).expect("a live table")
}

/// **The seed mints the classes the row names**, exactly: the named per-kind class is reached, a global class the
/// row does not list is not.
///
/// **Canary.** `seed-class-mask-dropped-canary`: the seed drops the mask and the per-kind class is refused.
#[test]
fn seed_mints_the_named_classes() {
    let tid = fresh_tid();
    let cap = mint(tid, 1 << queue::FILTER_STEER | 1 << CLASS_CTL);
    assert!(reach(tid, cap, queue::FILTER_STEER).is_ok());
    assert!(reach(tid, cap, CLASS_CTL).is_ok());
    assert_eq!(reach(tid, cap, CLASS_DRIVER), Err(CapError::MissingPerms), "a class the row does not list");
    assert_eq!(reach(tid, cap, queue::PROMISC), Err(CapError::MissingPerms), "a per-kind class the row does not list");
}

/// **A row without `ops` reaches no per-kind class**, and keeps the global ones it always had.
#[test]
fn row_without_ops_reaches_no_class() {
    let tid = fresh_tid();
    let cap = mint(tid, 0);
    assert_eq!(reach(tid, cap, queue::FILTER_STEER), Err(CapError::MissingPerms));
    assert!(reach(tid, cap, CLASS_DRIVER).is_ok());
}

/// **Only a device row takes class names**: any other kind with a mask is refused by the seed, as before.
#[test]
fn seed_refuses_masks_elsewhere() {
    let tid = fresh_tid();
    for kind in [CapKind::Port, CapKind::Node, CapKind::Queue] {
        assert!(matches!(seed_one_cap_ops(tid, kind, CapPerms::RW, "x", 1 << 10), SeedOutcome::Refused), "{kind:?}");
    }
}
