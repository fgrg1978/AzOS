// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `start = "lazy"` (Kconfig `LAZY_START`): which rows may be lazy, and that
//! the option decides whether the word is read at all. The suite runs
//! with the option off (the generic host config) and on; each test below
//! asserts the branch of the build it runs in and nothing in the other.

use azos_topology::emit::{emit_caps, first_difference};
use azos_topology::types::{LazyGate, LazyRefusal};
use azos_topology::{parse_caps, parse_sched, AdmissionError, Binding, ParseError, RowKind, Topology};

const SCHED: &[u8] = b"\
[class.safety_critical]
cpu_budget_min_pct = 15
cpu_budget_max_pct = 100
policy = \"fifo\"
priority_range = [0, 7]
preemption = \"always\"

[class.best_effort]
cpu_budget_min_pct = 5
cpu_budget_max_pct = 100
policy = \"fair\"
priority_range = [16, 30]
";

const SERVES: &str = "caps = [ { kind = \"endpoint\", target = \"endpoint.lazydemo\", perm = \"r\" } ]\n";

fn parse(rows: &str) -> (Topology<'static>, Result<(), ParseError>) {
    let text: &'static str = Box::leak(format!("format = 1\n{rows}").into_boxed_str());
    let mut topo = Topology::empty();
    parse_sched(SCHED, &mut topo).unwrap();
    let r = parse_caps(text.as_bytes(), &mut topo);
    (topo, r)
}

fn lazy(body: &str) -> (Topology<'static>, Result<(), ParseError>) {
    parse(&format!("[task.LAZY.ELF]\nstart = \"lazy\"\n{body}"))
}

const REFUSED: Result<(), ParseError> = Err(ParseError::Admission(AdmissionError::BadRow(RowKind::Task)));

/// Without the option the word is refused, not read as `true`: a topology
/// that asks for a lazy start must not boot eagerly on a build that cannot
/// honour it. The word `start = true` is unaffected.
///
/// **Canary.** `lazy-unchecked-canary` (the commit does not check the row)
/// makes the refusal vanish.
#[test]
fn lazy_refused_when_off() {
    if azos_limits::LAZY_START {
        return;
    }
    let (_, r) = lazy(SERVES);
    assert_eq!(r, REFUSED);
    let (t, r) = parse(&format!("[task.EAGER.ELF]\nstart = true\n{SERVES}"));
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].start && !t.tasks()[0].lazy);
}

/// With the option on a best-effort row that serves an endpoint is lazy and
/// still a started row (the manager's plan carries it); the next row does not
/// inherit it, a later `start = true` takes it back, and the emitter writes
/// the word back.
///
/// **Canaries.** Drop the reset of `lazy` in `parse_task_key`'s `true`/`false`
/// arm: the take-back assertion goes red. Drop `lazy` from the emitter: the
/// round trip differs in "task start".
#[test]
fn lazy_row_accepted_when_on() {
    if !azos_limits::LAZY_START {
        return;
    }
    let (t, r) = parse(&format!("[task.LAZY.ELF]\nstart = \"lazy\"\n{SERVES}[task.NEXT.ELF]\nstart = true\n{SERVES}"));
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].start && t.tasks()[0].lazy);
    assert!(t.tasks()[1].start && !t.tasks()[1].lazy, "the next row inherited lazy");
    let (t, r) = parse(&format!("[task.LAZY.ELF]\nstart = \"lazy\"\nstart = true\n{SERVES}"));
    assert_eq!((r, t.tasks()[0].lazy), (Ok(()), false));
    let (t, _) = lazy(SERVES);
    let mut text = String::new();
    emit_caps(&t, &Binding::default(), &mut text).unwrap();
    assert_eq!(text.matches("start = \"lazy\"").count(), 1, "{text}");
    let mut back = Topology::empty();
    parse_sched(SCHED, &mut back).unwrap();
    parse_caps(text.as_bytes(), &mut back).unwrap();
    assert_eq!(first_difference(&t, &back), None);
    assert!(back.tasks()[0].lazy);
}

/// Every refusal alone: a row with a deadline profile, a reservation, a
/// real-time class, an interface with a `#[once_only]` op, no endpoint, the
/// manager or a kernel host is not lazy, whatever order its keys
/// come in. Any other word than `"lazy"` is a bad value in every build.
///
/// **Canaries.** `lazy-unchecked-canary` makes every refusal vanish;
/// `lazy-once-only-canary` empties the once-only table, so the `packages` row
/// is accepted.
#[test]
fn lazy_refusals_when_on() {
    if !azos_limits::LAZY_START {
        return;
    }
    let profile = "period_us = 10000\nruntime_us = 1000\ndeadline_us = 10000\n";
    let cases: [(&str, String); 8] = [
        ("deadline profile", format!("[task.LAZY.ELF]\nstart = \"lazy\"\n{profile}{SERVES}")),
        ("profile before start", format!("[task.LAZY.ELF]\n{profile}{SERVES}start = \"lazy\"\n")),
        ("real-time class", format!("[task.LAZY.ELF]\nclass = \"safety_critical\"\nstart = \"lazy\"\n{SERVES}")),
        ("once-only interface", "[task.LAZY.ELF]\nstart = \"lazy\"\ncaps = [ { kind = \"endpoint\", target = \"endpoint.packages\", perm = \"r\" } ]\n".into()),
        ("no endpoint", "[task.LAZY.ELF]\nstart = \"lazy\"\ncaps = []\n".into()),
        ("only a caller", "[task.LAZY.ELF]\nstart = \"lazy\"\ncaps = [ { kind = \"endpoint\", target = \"endpoint.lazydemo\", perm = \"w\" } ]\n".into()),
        ("the manager", format!("[task.COMPMGR.ELF]\nstart = \"lazy\"\n{SERVES}")),
        ("kernel host", format!("[task.LAZY.ELF]\nstart = \"lazy\"\nplace = \"kernel\"\n{SERVES}")),
    ];
    for (what, rows) in cases {
        let (_, r) = parse(&rows);
        assert_eq!(r, REFUSED, "{what}");
    }
    for bad in ["\"later\"", "\"Lazy\"", "\"\"", "\"lazy\" x"] {
        let (_, r) = parse(&format!("[task.LAZY.ELF]\nstart = {bad}\n{SERVES}"));
        assert_eq!(r, Err(ParseError::BadValue), "{bad}");
    }
}

/// The refusal says why, for each rule (the pure check the commit uses).
#[test]
fn lazy_refusal_names_its_rule() {
    if !azos_limits::LAZY_START {
        return;
    }
    let (mut t, _) = parse(&format!("[task.PLAIN.ELF]\nstart = true\n{SERVES}[task.IDLE.ELF]\nstart = true\ncaps = []\n[task.OFF.ELF]\n{SERVES}[task.AZPKG.ELF]\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.packages\", perm = \"r\" }} ]\n"));
    let why = |t: &Topology<'_>, i: usize| t.lazy_refusal(&t.tasks()[i]);
    assert_eq!(why(&t, 0), None);
    assert_eq!(why(&t, 1), Some(LazyRefusal::NoEndpoint));
    assert_eq!(why(&t, 2), Some(LazyRefusal::NotStarted));
    assert_eq!(why(&t, 3), Some(LazyRefusal::OnceOnly));
    #[cfg(feature = "foreign-drivers-lx")]
    {
        let mut linux = t.tasks()[0];
        linux.lx_class = azos_topology::MaybeStr::from_bytes(b"net");
        assert_eq!(t.lazy_refusal(&linux), Some(LazyRefusal::NotStartable), "a Linux class row");
    }
    assert!(t.set_last_task_lazy().is_err());
    t = Topology::empty();
    assert_eq!(t.set_last_task_lazy(), Ok(false));
}

/// With the option off no row is lazy, whatever it declares.
#[test]
fn lazy_refusal_off_is_disabled() {
    if azos_limits::LAZY_START {
        return;
    }
    let (t, _) = parse(&format!("[task.PLAIN.ELF]\nstart = true\n{SERVES}"));
    assert_eq!(t.lazy_refusal(&t.tasks()[0]), Some(LazyRefusal::Disabled));
}

/// The topology's list of once-only endpoints is the IDL's: an endpoint the
/// manager knows an interface for is on the list exactly when one of the
/// interface's ops is `#[once_only]`, and the list names only such endpoints.
///
/// **Canary.** `lazy-once-only-canary` empties the list.
#[test]
fn lazy_once_only_table() {
    for (ep, ops) in crate::contracts::SERVED {
        let listed = azos_topology::types::ONCE_ONLY_ENDPOINTS.contains(ep);
        assert_eq!(listed, ops.iter().any(|o| o.once_only()), "{}", core::str::from_utf8(ep).unwrap());
    }
    for ep in azos_topology::types::ONCE_ONLY_ENDPOINTS {
        assert!(crate::contracts::SERVED.iter().any(|(e, _)| e == ep), "{}", core::str::from_utf8(ep).unwrap());
    }
}

/// A call to the unserved endpoint of a lazy row wakes the row only with a
/// deadline; without one it is refused and nothing wakes. Any other endpoint,
/// and every endpoint of a build without the option, is refused as before.
///
/// **Canary.** `lazy-nodeadline-canary`: a call with no deadline wakes the row.
#[test]
fn lazy_call_needs_a_deadline() {
    let (t, _) = parse(&format!(
        "[task.EAGER.ELF]\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.eager\", perm = \"r\" }} ]\n\
         [task.LAZY.ELF]\nstart = \"lazy\"\n{SERVES}"
    ));
    if !azos_limits::LAZY_START {
        for (name, dl) in [(&b"lazydemo"[..], 5), (b"lazydemo", 0), (b"eager", 5)] {
            assert_eq!(t.lazy_call_gate(name, dl), LazyGate::NotLazy);
        }
        return;
    }
    assert_eq!(t.lazy_call_gate(b"lazydemo", 5_000_000), LazyGate::Wake(1));
    assert_eq!(t.lazy_call_gate(b"lazydemo", 0), LazyGate::NoDeadline);
    assert_eq!(t.lazy_call_gate(b"eager", 5_000_000), LazyGate::NotLazy, "an eager row's endpoint is never woken");
    assert_eq!(t.lazy_call_gate(b"nobody", 5_000_000), LazyGate::NotLazy);
}

/// A row in a real-time class is refused whichever file was read first: with
/// the caps before the scheduler classes the commit cannot see the class, and
/// admission asks again.
///
/// **Canary.** `lazy-unchecked-canary` skips the check in both places.
#[test]
fn lazy_class_checked_in_admission() {
    if !azos_limits::LAZY_START {
        return;
    }
    let text = format!("format = 1\n[task.LAZY.ELF]\nclass = \"safety_critical\"\nstart = \"lazy\"\n{SERVES}");
    let text: &'static str = Box::leak(text.into_boxed_str());
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(text.as_bytes(), &mut topo), Ok(()), "the class is not known yet");
    parse_sched(SCHED, &mut topo).unwrap();
    assert_eq!(topo.admission_check(), Err(AdmissionError::BadRow(RowKind::Task)));
}

/// The lazy row that serves an endpoint is found by the name, and only a lazy
/// row: what the name server's lend and a call both ask.
#[test]
fn lazy_row_serving_finds_it() {
    let (t, _) = parse(&format!(
        "[task.EAGER.ELF]\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.eager\", perm = \"r\" }} ]\n\
         [task.LAZY.ELF]\nstart = \"lazy\"\n{SERVES}"
    ));
    let want = azos_limits::LAZY_START.then_some(1);
    assert_eq!(t.lazy_row_serving(b"lazydemo"), want);
    assert_eq!(t.lazy_row_serving(b"eager"), None);
}
