// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[pressure_service]` row: the task that asks a Domain to shrink and then ends it, the rows it
//! may end, the reserve its own row holds, and the policy it applies (`userspace/services/pressd`).

use azos_topology::neverallow::RULES;
use azos_topology::parser::{CAPS_FORMAT_MINOR, PRESSURE_SECTION_MINOR};
use azos_topology::{AdmissionError, MaybeStr, ParseError, RowKind, Topology, PRESSURE_TERMINATES_MAX};

use crate::topo_rows::{leak, parse_with, round_trip};

const SCHED: &str = "[class.svc]\ncpu_budget_min_pct = 10\ncpu_budget_max_pct = 100\npolicy = \"edf\"\n\
priority_range = [4, 7]\nadmission_control = true\n\
[class.interactive]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\npriority_range = [8, 15]\n\
[class.bulk]\ncpu_budget_min_pct = 1\npolicy = \"fair\"\npriority_range = [24, 30]\n\
[class.hard_rt]\ncpu_budget_min_pct = 10\ncpu_budget_max_pct = 100\npolicy = \"edf\"\n\
priority_range = [0, 3]\nadmission_control = true\n";

const SERVICE: &str = "[task.PRESSD.ELF]\nclass = \"svc\"\npriority = 4\nperiod_us = 100000\nruntime_us = 2000\n\
mem = \"locked\"\nmem_pages = 32\ncaps = []\n";
const ROW: &str = "[pressure_service]\ntask = \"PRESSD.ELF\"\ntrim_wait_ms = 500\n\
terminates = [\"BATCH.ELF\", \"UI.ELF\"]\n";

fn victim(name: &str, class: &str) -> String {
    format!("[task.{name}]\nclass = \"{class}\"\ncaps = []\n")
}

fn rows(service: &str, victims: &str, row: &str) -> String {
    format!("format = \"1.{PRESSURE_SECTION_MINOR}\"\n{service}{victims}{row}")
}

fn parse(body: String) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    parse_with(SCHED, leak(body))
}

fn good() -> Box<Topology<'static>> {
    let (t, r) = parse(rows(SERVICE, &format!("{}{}", victim("BATCH.ELF", "bulk"), victim("UI.ELF", "interactive")), ROW));
    assert_eq!(r, Ok(()));
    t
}

fn neverallow_rule(t: &Topology<'_>) -> Option<&'static str> {
    match t.admission_check() {
        Err(AdmissionError::Neverallow(r)) => Some(r.rule().id),
        _ => None,
    }
}

/// **The row parses, is admitted, and survives the round trip.**
///
/// **Mutation.** `emit` leaves out `terminates` or `trim_wait_ms`, or `first_difference` ignores the
/// row: the round trip goes red.
#[test]
fn pressure_row_round_trips() {
    let t = good();
    let p = t.pressure_service().expect("the row");
    assert_eq!((p.task.as_bytes(), p.trim_wait_ms), (&b"PRESSD.ELF"[..], 500));
    let names: Vec<&[u8]> = p.terminates().iter().map(|n| n.as_bytes()).collect();
    assert_eq!(names, [&b"BATCH.ELF"[..], &b"UI.ELF"[..]]);
    assert_eq!(round_trip(&t), None);
    assert_eq!(t.admission_check(), Ok(()));
}

/// **A malformed row is refused where it is read.**
///
/// **Mutation.** Drop the wait, the empty list, the repeat, the self check or the leading-dot refusal
/// of `dev_name_ok` in `set_pressure_service`: the matching case is admitted.
#[test]
fn pressure_row_refusals() {
    let vs = format!("{}{}", victim("BATCH.ELF", "bulk"), victim("UI.ELF", "interactive"));
    let bad = ParseError::Admission(AdmissionError::BadRow(RowKind::PressureService));
    let cases = [
        (ROW.replace("500", "0"), bad),
        (ROW.replace("[\"BATCH.ELF\", \"UI.ELF\"]", "[]"), bad),
        (ROW.replace("\"UI.ELF\"", "\"BATCH.ELF\""), bad),
        (ROW.replace("\"UI.ELF\"", "\"PRESSD.ELF\""), bad),
        (ROW.replace("\"UI.ELF\"", "\"..\""), bad),
        (ROW.replace("\"UI.ELF\"", "\".UI.ELF\""), bad),
        (ROW.replace("500", "4294967296"), ParseError::BadValue),
        (ROW.replace("trim_wait_ms = 500\n", ""), ParseError::MissingField),
        (ROW.replace("terminates", "kills"), ParseError::UnknownField),
        (format!("{ROW}{ROW}"), ParseError::Admission(AdmissionError::DuplicateRow(RowKind::PressureService))),
        (
            ROW.replace("[\"BATCH.ELF\", \"UI.ELF\"]", &format!("[{}]", vec!["\"A.ELF\""; PRESSURE_TERMINATES_MAX + 1].join(", "))),
            ParseError::BadValue,
        ),
    ];
    for (row, want) in cases {
        let (_, r) = parse(rows(SERVICE, &vs, &row));
        assert_eq!(r, Err(want), "{row}");
    }
}

/// **The rows it names exist and may be ended: ring 3, not real time, not the service, not the
/// component manager.**
///
/// **Mutation.** Drop the existence, the class, the profile or the component manager check in
/// `may_be_ended`: the matching case is admitted.
#[test]
fn pressure_ends_only_endable_rows() {
    let bad = Err(AdmissionError::BadRow(RowKind::PressureService));
    let admit = |victims: String, row: &str| {
        let (t, r) = parse(rows(SERVICE, &victims, row));
        assert_eq!(r, Ok(()));
        t.admission_check()
    };
    let one = |name: &str| ROW.replace("[\"BATCH.ELF\", \"UI.ELF\"]", &format!("[\"{name}\"]"));
    assert_eq!(admit(victim("BATCH.ELF", "bulk"), &one("GONE.ELF")), bad);
    assert_eq!(admit(victim("RT.ELF", "hard_rt") + "period_us = 100000\nruntime_us = 1000\nmem = \"locked\"\nmem_pages = 8\n", &one("RT.ELF")), bad);
    assert_eq!(admit(victim("COMPMGR.ELF", "bulk"), &one("COMPMGR.ELF")), bad);
    assert_eq!(admit(victim("KTHREAD", "bulk"), &one("KTHREAD")), bad);
    let profiled = "[task.PROF.ELF]\nclass = \"svc\"\npriority = 4\nperiod_us = 100000\nruntime_us = 1000\n\
mem = \"locked\"\nmem_pages = 8\ncaps = []\n";
    assert_eq!(admit(profiled.to_string(), &one("PROF.ELF")), bad);
    assert_eq!(admit(victim("BATCH.ELF", "bulk"), &one("BATCH.ELF")), Ok(()));
    let (t, r) = parse(rows("", &victim("BATCH.ELF", "bulk"), &one("BATCH.ELF")));
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), bad);
}

/// **The service's own row holds the reserve.** Locked frames and a CPU profile; with either missing
/// the neverallow rule refuses the topology and names that row.
///
/// **Mutation.** `pressure_service_without_reserve` ignores `mem_locked` or the profile, or
/// `row_breaks` is dropped: the matching case is admitted. Canary `pressure-reserve-skipped-canary`
/// (gate row) makes the rule find nothing.
#[test]
fn pressure_needs_its_own_reserve() {
    let vs = format!("{}{}", victim("BATCH.ELF", "bulk"), victim("UI.ELF", "interactive"));
    let id = RULES.iter().find(|r| r.id == "pressure-service-needs-reserve").expect("the rule").id;
    let cases = [
        SERVICE.replace("mem = \"locked\"\n", ""),
        SERVICE.replace("period_us = 100000\nruntime_us = 2000\n", ""),
        victim("PRESSD.ELF", "bulk"),
    ];
    for service in cases {
        let (t, r) = parse(rows(&service, &vs, ROW));
        assert_eq!(r, Ok(()), "{service}");
        assert_eq!(neverallow_rule(&t), Some(id), "{service}");
    }
    assert_eq!(neverallow_rule(&good()), None);
}

/// **A victim is picked by the class the topology gives its row.** The less urgent priority band
/// first, rows of one band in the order the row lists them; the order does not depend on the order
/// the rows are declared in.
///
/// **Mutation.** Order by listing only, or by the more urgent band first: the order flips.
#[test]
fn pressure_victims_by_class() {
    let names = |t: &Topology<'_>| {
        let mut out = [MaybeStr::from_bytes(&[]); PRESSURE_TERMINATES_MAX];
        let n = t.pressure_victims(&mut out);
        out[..n].iter().map(|v| v.as_bytes().to_vec()).collect::<Vec<_>>()
    };
    assert_eq!(names(&good()), [b"BATCH.ELF".to_vec(), b"UI.ELF".to_vec()]);
    let flipped = ROW.replace("[\"BATCH.ELF\", \"UI.ELF\"]", "[\"UI.ELF\", \"BATCH.ELF\"]");
    let (t, _) = parse(rows(SERVICE, &format!("{}{}", victim("UI.ELF", "interactive"), victim("BATCH.ELF", "bulk")), &flipped));
    assert_eq!(names(&t), [b"BATCH.ELF".to_vec(), b"UI.ELF".to_vec()]);
    let same = "[task.A.ELF]\nclass = \"bulk\"\ncaps = []\n[task.B.ELF]\nclass = \"bulk\"\ncaps = []\n";
    let ab = ROW.replace("[\"BATCH.ELF\", \"UI.ELF\"]", "[\"B.ELF\", \"A.ELF\"]");
    let (t, _) = parse(rows(SERVICE, same, &ab));
    assert_eq!(names(&t), [b"B.ELF".to_vec(), b"A.ELF".to_vec()]);
    assert!(Topology::empty().pressure_service().is_none());
}

fn service_with(caps: &str) -> String {
    SERVICE.replace("caps = []", &format!("caps = [ {caps} ]"))
}

fn grant(target: &str, perm: &str, extra: &str) -> String {
    format!("{{ kind = \"domain\", target = \"{target}\", perm = \"{perm}\"{extra} }}")
}

/// **Only the service holds a Domain grant, one for each row it ends, read-write and not to be handed on.**
/// A grant for a row off the list, rights short of or past `READ|WRITE`, a grant to hand on, the task view
/// beside them, or any other row holding a `victim.` grant is refused and names the rule.
///
/// **Mutation.** Drop the list test, the rights test, the transfer test or the holder test in
/// `pressure_service_grant_off_list`: the matching case is admitted. Canary
/// `pressure-grant-any-domain-canary` (gate row) makes the rule find nothing.
#[test]
fn pressure_grants_only_its_list() {
    let vs = format!("{}{}", victim("BATCH.ELF", "bulk"), victim("UI.ELF", "interactive"));
    let id = RULES.iter().find(|r| r.id == "pressure-service-holds-only-its-list").expect("the rule").id;
    let both = format!("{}, {}", grant("victim.BATCH.ELF", "rw", ""), grant("victim.UI.ELF", "rw", ""));
    let (t, r) = parse(rows(&service_with(&both), &vs, ROW));
    assert_eq!(r, Ok(()));
    assert_eq!(neverallow_rule(&t), None, "its list");
    assert_eq!(t.admission_check(), Ok(()));
    let off_list = [
        service_with(&grant("victim.OTHER.ELF", "rw", "")),
        service_with(&grant("victim.PRESSD.ELF", "rw", "")),
        service_with(&grant("victim.BATCH.ELF", "r", "")),
        service_with(&grant("victim.BATCH.ELF", "w", "")),
        service_with(&grant("victim.BATCH.ELF", "rw", ", transfer = true")),
        service_with(&grant("tasks", "r", "")),
        service_with(&format!("{}, {}", grant("victim.BATCH.ELF", "rw", ""), grant("tasks", "r", ""))),
    ];
    for service in off_list {
        let (t, r) = parse(rows(&service, &vs, ROW));
        assert_eq!(r, Ok(()), "{service}");
        assert_eq!(neverallow_rule(&t), Some(id), "{service}");
    }
    let other = format!("{}[task.OTHER.ELF]\nclass = \"bulk\"\ncaps = [ {} ]\n", vs, grant("victim.BATCH.ELF", "rw", ""));
    let (t, r) = parse(rows(SERVICE, &other, ROW));
    assert_eq!(r, Ok(()));
    assert_eq!(neverallow_rule(&t), Some(id), "a row that is not the service");
    assert_eq!(azos_topology::VICTIM_PREFIX, crate::cap_seed::VICTIM_PREFIX);
}

/// **The section is minor 9.** A file that declares an older minor and carries `[pressure_service]` is
/// refused as an unknown section; the minor the parser writes is at least the one that added it.
///
/// **Mutation.** The gate in `parse` is dropped, or `PRESSURE_SECTION_MINOR` is lowered: the old-minor
/// files parse.
#[test]
fn pressure_section_needs_minor_nine() {
    assert_eq!(PRESSURE_SECTION_MINOR, 9);
    assert!(CAPS_FORMAT_MINOR >= PRESSURE_SECTION_MINOR);
    let body = |minor: u16| format!("format = \"1.{minor}\"\n{SERVICE}{}{}{ROW}", victim("BATCH.ELF", "bulk"), victim("UI.ELF", "interactive"));
    for minor in 0..PRESSURE_SECTION_MINOR {
        let (_, r) = parse(body(minor));
        assert_eq!(r, Err(ParseError::UnknownSection), "minor {minor}");
    }
    let (_, r) = parse(body(PRESSURE_SECTION_MINOR));
    assert_eq!(r, Ok(()));
}

/// **The service finds its victims by place in the ranked list and only with the grant for each.**
/// Index 0 is the most expendable row, the next the following; past the list is `Invalid`; a row that is
/// not the service, a missing grant, rights short of read-write and a grant to hand on are `NotFound`.
///
/// **Mutation.** Drop the service test, the rights test, the transfer test or the grant test in
/// `pressure_victim`: the matching case answers a name. Canary `victim-grant-unchecked-canary` (gate row).
#[test]
fn pressure_victim_by_grant() {
    use azos_abi::error::Status;
    let vs = format!("{}{}", victim("BATCH.ELF", "bulk"), victim("UI.ELF", "interactive"));
    let both = format!("{}, {}", grant("victim.BATCH.ELF", "rw", ""), grant("victim.UI.ELF", "rw", ""));
    let (t, r) = parse(rows(&service_with(&both), &vs, ROW));
    assert_eq!(r, Ok(()));
    let row = |t: &Topology<'_>, name: &[u8]| t.tasks().iter().position(|r| r.name.as_bytes() == name);
    let svc = row(&t, b"PRESSD.ELF");
    assert_eq!(t.pressure_victim(svc, 0).map(|n| n.as_bytes().to_vec()), Ok(b"BATCH.ELF".to_vec()));
    assert_eq!(t.pressure_victim(svc, 1).map(|n| n.as_bytes().to_vec()), Ok(b"UI.ELF".to_vec()));
    assert_eq!(t.pressure_victim(svc, 2), Err(Status::Invalid));
    assert_eq!(t.pressure_victim(row(&t, b"BATCH.ELF"), 0), Err(Status::NotFound), "not the service");
    assert_eq!(t.pressure_victim(None, 0), Err(Status::NotFound), "no row");
    assert_eq!(t.pressure_wait_ms(svc), Ok(500));
    assert_eq!(t.pressure_wait_ms(row(&t, b"UI.ELF")), Err(Status::NotFound), "only the service reads the wait");
    for caps in [
        grant("victim.UI.ELF", "rw", ""),
        format!("{}, {}", grant("victim.BATCH.ELF", "r", ""), grant("victim.UI.ELF", "rw", "")),
        format!("{}, {}", grant("victim.BATCH.ELF", "rw", ", transfer = true"), grant("victim.UI.ELF", "rw", "")),
    ] {
        let (t, r) = parse(rows(&service_with(&caps), &vs, ROW));
        assert_eq!(r, Ok(()), "{caps}");
        assert_eq!(t.pressure_victim(row(&t, b"PRESSD.ELF"), 0), Err(Status::NotFound), "{caps}");
        assert!(t.pressure_victim(row(&t, b"PRESSD.ELF"), 1).is_ok(), "{caps}");
    }
}
