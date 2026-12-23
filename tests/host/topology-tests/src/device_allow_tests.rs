// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The signed `[device_allow.NAME]` rows: the PCI functions a build that refuses unconfined DMA lets through, and
//! how they are named.

use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::parser::{CAPS_FORMAT_MINOR, DEVICE_ALLOW_MINOR};
use azos_topology::{AdmissionError, ParseError, RowKind, Topology};

use crate::topo_rows::{parse_with, round_trip, SCHED};

const ROW: &str = "[device_allow.virtio]\nmatch = \"pci-id:1af4:1041@03.0\"\nreason = \"the board's virtio NIC has no ACS\"\nmode = \"passthrough\"\n";

fn parse(minor: u16, body: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let text: &'static str = Box::leak(format!("format = \"1.{minor}\"\n{body}").into_boxed_str());
    parse_with(SCHED, text)
}

fn bad_row() -> Result<(), ParseError> {
    Err(ParseError::Admission(AdmissionError::BadRow(RowKind::DeviceAllow)))
}

/// A row is read, written back, and matches the function by its ids and its route together.
///
/// **Canary.** `device-allow-ignored-canary`: the table finds nothing and the first assertion goes red.
#[test]
fn a_signed_allowance_is_read() {
    let (t, r) = parse(DEVICE_ALLOW_MINOR, &format!("{ROW}[device_allow.nvme]\nmatch = \"pci-id:144d:a808@1c.0/00.0\"\nreason = \"the boot disk\"\nmode = \"passthrough\"\n"));
    assert_eq!(r, Ok(()));
    assert_eq!(t.device_allows().len(), 2);
    assert!(t.device_allowed(0x1af4, 0x1041, &[(3, 0)]).is_some(), "the named function");
    assert!(t.device_allowed(0x144d, 0xa808, &[(0x1c, 0), (0, 0)]).is_some(), "a route of two hops");
    assert!(t.device_allowed(0x1af4, 0x1041, &[(4, 0)]).is_none(), "the same model on another route");
    assert!(t.device_allowed(0x1af4, 0x1042, &[(3, 0)]).is_none(), "another model on the same route");
    assert!(t.device_allowed(0x1af4, 0x1041, &[(0x1c, 0), (3, 0)]).is_none(), "a longer route does not match its prefix");
    assert_eq!(round_trip(&t), None, "the emitter writes the rows back");
}

/// An allowance without a reason is refused, in the row and when the table is built by hand.
///
/// **Canary.** `device-allow-no-reason-canary`: an empty reason is accepted and the first assertion goes red.
#[test]
fn an_allowance_needs_a_reason() {
    let (_, r) = parse(DEVICE_ALLOW_MINOR, &ROW.replace("the board's virtio NIC has no ACS", ""));
    assert_eq!(r, bad_row());
    let (_, r) = parse(DEVICE_ALLOW_MINOR, &ROW.replace("the board's virtio NIC has no ACS", "   "));
    assert_eq!(r, bad_row(), "blanks are no reason");
    let (_, r) = parse(DEVICE_ALLOW_MINOR, "[device_allow.virtio]\nmatch = \"pci-id:1af4:1041@03.0\"\nmode = \"passthrough\"\n");
    assert_eq!(r, Err(ParseError::MissingField));
    let (_, r) = parse(DEVICE_ALLOW_MINOR, &ROW.replace("mode = \"passthrough\"", "mode = \"bypass\""));
    assert_eq!(r, Err(ParseError::UnknownEnumValue));
}

/// A function is named by ids and route: a bus address alone, ids alone, or a hop that cannot exist is refused.
///
/// **Canary.** Accept a `match` with no route (drop the `@` test of `device_allow_match`): the first assertion goes red.
#[test]
fn bdf_only_allowance_refused() {
    let with = |m: &str| parse(DEVICE_ALLOW_MINOR, &ROW.replace("pci-id:1af4:1041@03.0", m)).1;
    assert_eq!(with("pci-bdf:00:03.0"), Err(ParseError::BadValue), "the bus address alone");
    assert_eq!(with("pci-id:1af4:1041"), Err(ParseError::BadValue), "ids alone");
    assert_eq!(with("pci-id:1af4:1041@"), Err(ParseError::BadValue), "an empty route");
    assert_eq!(with("pci-id:1af4:1041@03.0/04.0/05.0/06.0/07.0"), Err(ParseError::BadValue), "five hops");
    assert_eq!(with("pci-id:1af4:1041@3.0"), Err(ParseError::BadValue), "a device number of one digit");
    assert_eq!(with("pci-id:1af:1041@03.0"), Err(ParseError::BadValue), "a vendor of three digits");
    assert_eq!(with("pci-id:1af4:1041@20.0"), bad_row(), "a device number past 31");
    assert_eq!(with("pci-id:1af4:1041@03.8"), bad_row(), "a function number past 7");
    assert_eq!(with("pci-id:ffff:1041@03.0"), bad_row(), "no vendor answers with all ones");
    assert_eq!(with("pci-id:1af4:1041@03.0/04.1/05.2/06.3"), Ok(()), "four hops");
}

/// The same function twice, or the same name twice, is refused; the table is bounded.
#[test]
fn an_allowance_is_listed_once() {
    let again = ROW.replace("[device_allow.virtio]", "[device_allow.other]");
    let (_, r) = parse(DEVICE_ALLOW_MINOR, &format!("{ROW}{again}"));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::DuplicateRow(RowKind::DeviceAllow))));
    let (_, r) = parse(DEVICE_ALLOW_MINOR, &format!("{ROW}{ROW}"));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::DuplicateRow(RowKind::DeviceAllow))));
    let many: String = (0..azos_topology::MAX_DEVICE_ALLOW + 1)
        .map(|i| ROW.replace("[device_allow.virtio]", &format!("[device_allow.n{i}]")).replace("@03.0", &format!("@{:02x}.0", i + 1)))
        .collect();
    let (_, r) = parse(DEVICE_ALLOW_MINOR, &many);
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::DuplicateRow(RowKind::DeviceAllow))));
}

/// A reader of an older minor refuses the section: a file that carries it was written for a reader that enforces it.
///
/// **Canary.** Drop the minor test in the section arm of the parser: the second assertion goes red.
#[test]
fn the_section_needs_its_minor() {
    let (_, r) = parse(DEVICE_ALLOW_MINOR - 1, ROW);
    assert_eq!(r, Err(ParseError::UnknownSection));
    let (_, r) = parse(0, ROW);
    assert_eq!(r, Err(ParseError::UnknownSection));
    assert!(CAPS_FORMAT_MINOR >= DEVICE_ALLOW_MINOR);
}

/// The rule's environment of this build is its option.
#[test]
fn allowance_follows_the_option() {
    assert_eq!(Env::BUILD.certifiable, !azos_limits::TOPOLOGY_DEVICE_ALLOW);
}

/// No row of this table in a certifiable build or the static separation posture.
///
/// **Canary.** `neverallow-canary` (the rules find nothing): the first assertion goes red.
#[test]
fn no_allowance_on_certifiable() {
    let (t, r) = parse(DEVICE_ALLOW_MINOR, ROW);
    assert_eq!(r, Ok(()));
    let refusal = neverallow::check(&t, &Env { desktop: false, certifiable: true }).err().expect("refused");
    assert_eq!(RULES[refusal.rule as usize].id, "device-allow-not-on-certifiable");
    assert_eq!(neverallow::check(&t, &Env { desktop: false, certifiable: false }), Ok(()));
    assert!(neverallow::check_always(&t, &Env { desktop: false, certifiable: true }).is_err(), "a signed topology is held to it at boot");
    let (empty, _) = parse(DEVICE_ALLOW_MINOR, "");
    assert_eq!(neverallow::check(&empty, &Env { desktop: false, certifiable: true }), Ok(()), "no row, no refusal");
}
