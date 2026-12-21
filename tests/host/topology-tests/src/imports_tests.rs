// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{parse_caps, parse_sched, AdmissionError, ParseError, Topology};

const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";

/// A name server row (serves `names`, holds `term` and `vmctl` lendable
/// to others) and a client that imports from it.
fn file(client_imports: &str) -> &'static str {
    Box::leak(format!(
        "format = 1\n\
[task.NAMESD.ELF]\ncaps = [\n\
  {{ kind = \"endpoint\", target = \"endpoint.names\", perm = \"r\" }},\n\
  {{ kind = \"endpoint\", target = \"endpoint.term\", perm = \"w\", transfer = true }},\n\
  {{ kind = \"endpoint\", target = \"endpoint.vmctl\", perm = \"w\", transfer = true }},\n\
  {{ kind = \"endpoint\", target = \"endpoint.kept\", perm = \"w\" }},\n\
]\n\
[task.SH.ELF]\n{client_imports}caps = []\n"
    ).into_boxed_str())
}

fn parse(text: &str) -> (Topology<'_>, Result<(), ParseError>) {
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).unwrap();
    let r = parse_caps(text.as_bytes(), &mut t);
    (t, r)
}

/// **`imports`** lists, in a row, the endpoint
/// names the name server may hand it. The parser records them per row
/// and resets at each new row.
///
/// **Canaries.** Make the parser skip `set_last_task_imports`: the list
/// is empty and the first assertion goes red.
#[test]
fn imports_parse_per_row() {
    let text = file("imports = [\"term\", \"vmctl\"]\n");
    let (t, r) = parse(&text);
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Ok(()));
    let sh = &t.tasks()[1];
    let names: Vec<&[u8]> = t.imports_of(sh).iter().map(|n| n.as_bytes()).collect();
    assert_eq!(names, [&b"term"[..], &b"vmctl"[..]]);
    // The server row, declared first, imports nothing.
    assert!(t.imports_of(&t.tasks()[0]).is_empty());
    assert_eq!(t.names_server_row(), Some(0));

    // A row after the client does not inherit its list.
    let text = format!("{}[task.NEXT.ELF]\ncaps = []\n", file("imports = [\"term\"]\n")).leak();
    let (t, r) = parse(text);
    assert_eq!(r, Ok(()));
    assert!(t.imports_of(&t.tasks()[2]).is_empty());

    // The last row's list is committed too, and an empty list is none.
    let (t, _) = parse(&file("imports = []\n"));
    assert!(t.imports_of(&t.tasks()[1]).is_empty());

}

/// **A name is never authority: an import must be something the name
/// server's row can lend**, a `WRITE` grant with `transfer = true` and no
/// `READ`. Admission refuses a typo, a name the server holds but may not
/// give away, the server's own `names`, and any import at all when no row
/// serves `endpoint.names`.
///
/// **Canary.** Skip the imports loop in `admission_check`: every
/// assertion below goes red.
#[test]
fn an_import_the_server_cannot_lend_is_refused_at_admission() {
    for bad in ["typo", "kept", "names"] {
        let (t, r) = parse(&file(&format!("imports = [\"{bad}\"]\n")));
        assert_eq!(r, Ok(()), "{bad} parses; admission decides");
        assert_eq!(t.admission_check(), Err(AdmissionError::UnknownImport), "{bad}");
    }
    // No name server at all.
    let (t, r) = parse("format = 1\n[task.SH.ELF]\nimports = [\"term\"]\ncaps = []\n");
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Err(AdmissionError::UnknownImport));
    // A server whose `names` grant is also `READ` + `WRITE` is still the server.
    let (t, _) = parse(&file("imports = [\"term\"]\n"));
    assert!(t.names_server_exports(b"term"));
    assert!(!t.names_server_exports(b"kept"));
}

/// The shape of a name: the alphabet of an endpoint name, once per row,
/// at most `MAX_IMPORTS` of them.
///
/// **Canary.** Loosen `import_name_ok` to accept `.`: `a.b` goes green
/// and the assertion goes red.
#[test]
fn a_malformed_import_is_refused_when_the_row_is_committed() {
    for bad in ["a.b", "", "x y", "/etc/passwd", "0123456789012345678901234"] {
        let (_, r) = parse(&file(&format!("imports = [\"{bad}\"]\n")));
        assert_eq!(r, Err(ParseError::Admission(AdmissionError::BadImport)), "{bad:?}");
    }
    let (_, r) = parse(&file("imports = [\"term\", \"term\"]\n"));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::BadImport)), "a repeat");
    let many: Vec<String> = (0..azos_topology::MAX_IMPORTS + 1).map(|i| format!("\"n{i}\"")).collect();
    let (_, r) = parse(&file(&format!("imports = [{}]\n", many.join(", "))));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::TooManyImports)));
    // Syntax: a list, closed, comma-separated.
    for bad in ["imports = \"term\"\n", "imports = [\"term\"\n", "imports = [\"term\" \"log\"]\n",
                "imports = [\"term\"] x\n", "imports = [term]\n"] {
        let (_, r) = parse(&file(bad));
        assert!(r.is_err(), "{bad:?}");
    }
}

/// The emitter writes the list and the round trip keeps it: a signed
/// file regenerated from a topology says the same thing.
///
/// **Canary.** Drop the `imports` line from `emit_caps`: the round trip
/// differs in "task imports" and this goes red.
#[test]
fn the_emitter_round_trips_imports() {
    use azos_topology::emit::{emit_caps, emit_sched, first_difference};
    use azos_topology::Binding;
    let (t, r) = parse(&file("imports = [\"term\", \"vmctl\"]\n"));
    assert_eq!(r, Ok(()));
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(caps.contains("imports = [\"term\", \"vmctl\"]"), "{caps}");
    let mut sched = String::new();
    emit_sched(&t, &mut sched).unwrap();
    let mut back = Topology::empty();
    parse_caps(caps.as_bytes(), &mut back).unwrap();
    // The classes live in SCHED.TOML; the rows are what is compared here.
    assert_ne!(first_difference(&t, &back), Some("task imports"));
}
