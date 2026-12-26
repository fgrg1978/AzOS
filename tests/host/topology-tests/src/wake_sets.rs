// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Without the freezer each wake key is `Unsupported`. With it, a declared closure that misses a server is `WakeSetOpen`.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::{AdmissionError, ParseError, RowKind, Topology, WakeKind, MAX_TASK_NAME_LEN, WAKE_SET_WORDS};

const ON: bool = azos_limits::SUSPEND_FREEZER;

fn parsed(body: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let src: &'static str = Box::leak(format!("format = 1\n{body}").into_boxed_str());
    parse_with(SCHED, src)
}

fn caps(body: &str) -> Result<(), ParseError> {
    parsed(body).1
}

fn grant(fields: &str) -> Result<(), ParseError> {
    caps(&format!("[task.A.ELF]\ncaps = [ {{ {fields} }} ]\n"))
}

fn activity(keys: &str) -> Result<(), ParseError> {
    caps(&format!("[task.A.ELF]\n[activity.tick]\ntask = \"A.ELF\"\n{keys}"))
}

const IRQ: &str = "kind = \"device\", target = \"irq.33\", perm = \"r\"";

/// A watch: the button driver's interrupt thaws the UI, which calls the
/// compositor, which calls the display driver; a logger the UI does not call
/// stays out.
const WATCH: &str = "[task.BUTTOND.ELF]\ncaps = [ { kind = \"device\", target = \"irq.33\", perm = \"r\", thaws = \"UI.ELF\" } ]\n\
[task.UI.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.comp\", perm = \"w\" } ]\n\
[task.COMP.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.comp\", perm = \"r\" }, { kind = \"endpoint\", target = \"endpoint.disp\", perm = \"w\" } ]\n\
[task.DISP.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.disp\", perm = \"r\" } ]\n\
[task.LOG.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.comp\", perm = \"w\" } ]\n";

fn rows(set: &[u64; WAKE_SET_WORDS], t: &Topology<'_>) -> Vec<String> {
    t.tasks()
        .iter()
        .enumerate()
        .filter(|(i, _)| set[(i + 1) / 64] & (1 << ((i + 1) % 64)) != 0)
        .map(|(_, task)| task.name.as_str().to_string())
        .collect()
}

/// Where a wake key may stand: `thaws` on an interrupt or the input
/// stream, `wakes` on a timer activity; `wakes = false` says nothing.
#[test]
fn wake_keys_are_validated() {
    assert_eq!(grant(IRQ), Ok(()));
    assert_eq!(grant(&format!("{IRQ}, thaws = \"\"")), Err(ParseError::BadValue));
    assert_eq!(grant(&format!("{IRQ}, thaws = 1")), Err(ParseError::TypeMismatch));
    assert_eq!(grant(&format!("{IRQ}, thaws = \"{}\"", "A".repeat(MAX_TASK_NAME_LEN + 1))), Err(ParseError::BadValue));
    assert_eq!(grant("kind = \"device\", target = \"mmio.0\", thaws = \"A.ELF\""), Err(ParseError::BadValue));
    assert_eq!(grant("kind = \"memobj\", target = \"klog.ring\", thaws = \"A.ELF\""), Err(ParseError::BadValue));
    assert_eq!(grant("kind = \"endpoint\", target = \"entropy\", thaws = \"A.ELF\""), Err(ParseError::BadValue));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 60000\nwakes = false\n"), Ok(()));
    assert_eq!(activity("trigger = \"idle\"\nwakes = true\n"), Err(ParseError::BadValue));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 1\nwakes = 1\n"), Err(ParseError::BadValue));
}

/// Without the freezer a file never asks for a wake it would not get.
#[test]
fn wake_keys_follow_the_freezer() {
    let want = |ok: Result<(), ParseError>| if ON { ok } else { Err(ParseError::Unsupported) };
    assert_eq!(grant(&format!("{IRQ}, thaws = \"A.ELF\"")), want(Ok(())));
    assert_eq!(grant("kind = \"device\", target = \"msi.0\", thaws = \"A.ELF\""), want(Ok(())));
    assert_eq!(grant("kind = \"memobj\", target = \"input.events\", thaws = \"A.ELF\""), want(Ok(())));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 60000\nwakes = true\n"), want(Ok(())));
    assert_eq!(caps("[task.A.ELF]\nwake_closure = [\"A.ELF\"]\n"), want(Ok(())));
}

/// The sources are kept with their holder, root, grant and period.
#[test]
fn wake_sources_are_kept() {
    host_needs!(ON, "CONFIG_SUSPEND_FREEZER=y");
    let (t, r) = parsed(&format!("{WATCH}[activity.tick]\ntask = \"LOG.ELF\"\ntrigger = \"timer\"\nperiod_ms = 60000\nwakes = true\n"));
    assert_eq!(r, Ok(()));
    let w = t.wakes();
    assert_eq!(w.len(), 2);
    assert_eq!((w[0].kind, w[0].holder.as_str(), w[0].root.as_str(), w[0].target.as_str()), (WakeKind::Irq, "BUTTOND.ELF", "UI.ELF", "irq.33"));
    assert_eq!((w[1].kind, w[1].holder.as_str(), w[1].root.as_str(), w[1].period_ms), (WakeKind::Timer, "LOG.ELF", "LOG.ELF", 60000));
    assert_eq!(t.admission_check(), Ok(()));
}

/// The set of the button: the UI, the servers it reaches, and the button
/// driver; the logger is not in it.
///
/// **Canary** `wake-closure-canary`: the display driver is left out, red.
#[test]
fn wake_closure_follows_the_calls() {
    host_needs!(ON, "CONFIG_SUSPEND_FREEZER=y");
    let (t, r) = parsed(WATCH);
    assert_eq!(r, Ok(()));
    let set = t.wake_set(&t.wakes()[0]).expect("the rows exist");
    assert_eq!(rows(&set, &t), ["BUTTOND.ELF", "UI.ELF", "COMP.ELF", "DISP.ELF"]);
}

/// A declared closure is what the kernel thaws, and it must be closed.
///
/// **Canary** `wake-open-canary`: the open closure is admitted, red.
#[test]
fn open_wake_set_is_refused() {
    host_needs!(ON, "CONFIG_SUSPEND_FREEZER=y");
    let closed = WATCH.replace("[task.UI.ELF]\n", "[task.UI.ELF]\nwake_closure = [\"UI.ELF\", \"COMP.ELF\", \"DISP.ELF\"]\n");
    let (t, r) = parsed(&closed);
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Ok(()));
    let open = WATCH.replace("[task.UI.ELF]\n", "[task.UI.ELF]\nwake_closure = [\"UI.ELF\", \"COMP.ELF\"]\n");
    let (t, r) = parsed(&open);
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Err(AdmissionError::WakeSetOpen));
}

/// A source or closure that names no row, or a closure without its root.
#[test]
fn a_wake_needs_its_rows() {
    host_needs!(ON, "CONFIG_SUSPEND_FREEZER=y");
    let bad = Err(AdmissionError::BadRow(RowKind::Wake));
    let (t, _) = parsed(&format!("[task.A.ELF]\ncaps = [ {{ {IRQ}, thaws = \"NOPE.ELF\" }} ]\n"));
    assert_eq!(t.admission_check(), bad);
    let (t, _) = parsed("[task.A.ELF]\nwake_closure = [\"B.ELF\"]\n[task.B.ELF]\n");
    assert_eq!(t.admission_check(), bad);
    assert_eq!(caps("[task.A.ELF]\nwake_closure = []\n"), Err(ParseError::BadValue));
}

/// The signing tool writes the computed closure on the root, the `thaws`
/// on its grant and `wakes` on the activity, and the file reads back to the
/// same sources and sets.
#[test]
fn wake_sets_round_trip() {
    host_needs!(ON, "CONFIG_SUSPEND_FREEZER=y");
    let (t, r) = parsed(&format!("{WATCH}[activity.tick]\ntask = \"LOG.ELF\"\ntrigger = \"timer\"\nperiod_ms = 60000\nwakes = true\n"));
    assert_eq!(r, Ok(()));
    let mut caps = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::Binding::default(), &mut caps).expect("emit");
    assert!(caps.contains("wake_closure = [\"UI.ELF\", \"COMP.ELF\", \"DISP.ELF\"]"), "{caps}");
    assert!(caps.contains("thaws = \"UI.ELF\""), "{caps}");
    assert!(caps.contains("wakes = true"), "{caps}");
    assert_eq!(crate::topo_rows::round_trip(&t), None);
}

/// A package's rows that were parsed in and then refused leave no wake source and no wake closure behind.
/// **Canary** `rollback-wakes-canary`: the checkpoint does not hold the two tables.
#[test]
fn rollback_undoes_wake_sources() {
    let (mut t, r) = parsed("[task.UI.ELF]\ncaps = []\n");
    assert_eq!(r, Ok(()));
    let mark = t.checkpoint();
    let more = "format = 1\n[task.BUTTOND.ELF]\n\
        caps = [ { kind = \"device\", target = \"irq.33\", perm = \"r\", thaws = \"UI.ELF\" } ]\n\
        wake_closure = [\"UI.ELF\"]\n";
    let r = azos_topology::parse_caps(Box::leak(more.to_string().into_boxed_str()).as_bytes(), &mut t);
    if !ON {
        assert_eq!(r, Err(ParseError::Unsupported));
        return;
    }
    assert_eq!((t.wakes().len(), t.closure_of(b"BUTTOND.ELF").is_some()), (1, true));
    t.rollback(mark);
    assert_eq!((t.wakes().len(), t.closure_of(b"BUTTOND.ELF").is_some(), t.tasks_len()), (0, false, 1));
}
