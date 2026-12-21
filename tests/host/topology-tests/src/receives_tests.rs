// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{parse_caps, parse_sched, AdmissionError, ParseError, Topology};

const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";

/// A terminal server (serves `endpoint.term`), a name server that may
/// lend `term`, and a program row with `extra` lines.
fn file(extra: &str) -> &'static str {
    Box::leak(format!(
        "format = 1\n\
[task.TERMD.ELF]\ncaps = [\n\
  {{ kind = \"endpoint\", target = \"endpoint.term\", perm = \"rw\", transfer = true }},\n\
]\n\
[task.NAMESD.ELF]\ncaps = [\n\
  {{ kind = \"endpoint\", target = \"endpoint.names\", perm = \"r\" }},\n\
  {{ kind = \"endpoint\", target = \"endpoint.term\", perm = \"w\", transfer = true }},\n\
]\n\
[task.KIBI.ELF]\n{extra}caps = []\n"
    ).into_boxed_str())
}

fn parse(text: &str) -> (Topology<'_>, Result<(), ParseError>) {
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).unwrap();
    let r = parse_caps(text.as_bytes(), &mut t);
    (t, r)
}

/// **`receives`** lists the endpoint names a row may
/// be handed a call capability on by its spawner. It grants nothing:
/// the row holds no capability for it and imports nothing.
///
/// **Canaries.** Make `TaskExt::commit` skip `set_last_task_receives`:
/// the list is empty and the first assertion goes red.
#[test]
fn receives_parse_per_row_and_grant_nothing() {
    let (t, r) = parse(file("receives = [\"term\"]\n"));
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Ok(()));
    let kibi = &t.tasks()[2];
    let names: Vec<&[u8]> = t.receives_of(kibi).iter().map(|n| n.as_bytes()).collect();
    assert_eq!(names, [&b"term"[..]]);
    assert!(t.caps_of(kibi).is_empty(), "receiving is not a grant");
    assert!(t.imports_of(kibi).is_empty(), "nor an import");
    assert!(t.receives_of(&t.tasks()[0]).is_empty(), "the server's row receives nothing");

    let text = format!("{}[task.NEXT.ELF]\ncaps = []\n", file("receives = [\"term\"]\n")).leak();
    let (t, r) = parse(text);
    assert_eq!(r, Ok(()));
    assert!(t.receives_of(&t.tasks()[3]).is_empty(), "the next row does not inherit the list");

    let (_, r) = parse(file("receives = [\"term\"]\nreceives = [\"term\"]\n"));
    assert_eq!(r, Err(ParseError::BadValue), "a second list would silently win");
}

/// **`receives_dir`** says the row may be lent a
/// directory by its spawner (`Role::Dir`). It is per row (the next does not
/// inherit it) and grants nothing.
///
/// **Canary.** `receives-dir-skipped-canary`: `TaskExt::commit` skips
/// `set_last_task_receives_dir`, so the flag never reaches the row.
#[test]
fn receives_dir_is_per_row() {
    let (t, r) = parse(file("receives_dir = true\n"));
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[2].receives_dir);
    assert!(t.caps_of(&t.tasks()[2]).is_empty(), "receiving a directory is not a grant");
    assert!(!t.tasks()[0].receives_dir && !t.tasks()[1].receives_dir);
    let text = format!("{}[task.NEXT.ELF]\ncaps = []\n", file("receives_dir = true\n")).leak();
    let (t, _) = parse(text);
    assert!(!t.tasks()[3].receives_dir, "the next row does not inherit it");
    let (t, r) = parse(file("receives_dir = false\n"));
    assert_eq!((r, t.tasks()[2].receives_dir), (Ok(()), false));
}

/// **A received name is an endpoint some row serves, and a row never both
/// receives and imports one, or holds a grant on it**: the import or the
/// grant would reach the same server without the spawner's badge. A malformed name
/// is refused when the row is committed, as an import's is.
///
/// **Canaries.** Skip the receives loop in `admission_check`: the
/// `UnknownReceive` assertions go red. Drop the `granted` test: the
/// "received and granted" one does.
#[test]
fn a_received_name_no_row_serves_or_also_imported_is_refused() {
    for bad in ["typo", "names2"] {
        let (t, r) = parse(file(&format!("receives = [\"{bad}\"]\n")));
        assert_eq!(r, Ok(()), "{bad} parses; admission decides");
        assert_eq!(t.admission_check(), Err(AdmissionError::UnknownReceive), "{bad}");
    }
    let (t, r) = parse(file("receives = [\"term\"]\nimports = [\"term\"]\n"));
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Err(AdmissionError::UnknownReceive), "received and imported");
    let granted = "receives = [\"term\"]\ncaps = [\n  { kind = \"endpoint\", target = \"endpoint.term\", perm = \"w\" },\n]\n[task.TAIL.ELF]\n";
    let (t, r) = parse(file(granted));
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Err(AdmissionError::UnknownReceive), "received and granted");
    for bad in ["a.b", "", "endpoint.term"] {
        let (_, r) = parse(file(&format!("receives = [\"{bad}\"]\n")));
        assert_eq!(r, Err(ParseError::Admission(AdmissionError::BadImport)), "{bad:?}");
    }
}

/// The emitter writes the list and the round trip keeps it.
///
/// **Canary.** Drop the `receives` line from `emit_caps`: the text check
/// and the round trip go red.
#[test]
fn the_emitter_round_trips_receives() {
    use azos_topology::emit::{emit_caps, first_difference};
    use azos_topology::Binding;
    let (t, r) = parse(file("receives = [\"term\"]\n"));
    assert_eq!(r, Ok(()));
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(caps.contains("receives = [\"term\"]"), "{caps}");
    let mut back = Topology::empty();
    parse_sched(SCHED, &mut back).unwrap();
    parse_caps(caps.as_bytes(), &mut back).unwrap();
    assert_eq!(first_difference(&t, &back), None);
    let (u, _) = parse(file(""));
    assert_eq!(first_difference(&t, &u), Some("task receives"));
}
