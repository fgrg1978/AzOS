// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a boot confirmation waits for: the component manager and the rows that say `required = true`, and no other.

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::{default_minimal, missing_boot_start, up_seconds, BootRow, RowFacts, TASK_COMPMGR_IMAGE};
use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, REQUIRED_ROW_MINOR};
use azos_topology::{CapSpec, MaybeStr, ParseError, RestartPolicy, Topology};

use crate::topo_rows::{parse_with, round_trip, SCHED};

const MANAGER: usize = 0;

const STEADY_S: u64 = 60;
const RUNNING: RowFacts = RowFacts { startable: true, started: true, up_s: Some(STEADY_S), done: false };
const NEVER: RowFacts = RowFacts { startable: true, started: false, up_s: None, done: false };
const DIED: RowFacts = RowFacts { up_s: None, ..RUNNING };
const FINISHED: RowFacts = RowFacts { up_s: None, done: true, ..RUNNING };
const NO_IMAGE: RowFacts = RowFacts { startable: false, ..NEVER };
const EVERY: [RowFacts; 5] = [RUNNING, NEVER, DIED, FINISHED, NO_IMAGE];

/// The manager (row 0) and `APP.ELF` (row 1), started at boot.
fn plan(required: bool, restart: RestartPolicy, caps: &[CapSpec<'static>]) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    let class = MaybeStr::from_bytes(b"best_effort");
    t.push_task(MaybeStr::from_bytes(TASK_COMPMGR_IMAGE), class, 0, &[]).unwrap();
    assert!(t.set_last_task_start(true));
    t.push_task(MaybeStr::from_bytes(b"APP.ELF"), class, 0, caps).unwrap();
    assert!(t.set_last_task_start(true));
    t.set_last_task_restart(restart);
    assert!(t.set_last_task_required(required));
    t
}

fn gap(t: &Topology<'static>, manager: RowFacts, app: RowFacts) -> Option<(&'static str, BootRow)> {
    missing_boot_start(t, |n| n == "COMPMGR.ELF", STEADY_S, |i| if i == MANAGER { manager } else { app }).map(|g| (g.name, g.row))
}

const SERVES: CapSpec<'static> = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"endpoint.app"),
    transfer: false,
    actuator: false,
    ops: 0,
};

#[test]
fn ordinary_row_never_holds() {
    for restart in [RestartPolicy::OnFailure, RestartPolicy::Always, RestartPolicy::No] {
        let t = plan(false, restart, &[SERVES]);
        for app in EVERY {
            assert_eq!(gap(&t, RUNNING, app), None, "{restart:?} {app:?}");
        }
    }
}

#[test]
fn required_row_holds_until_up() {
    let t = plan(true, RestartPolicy::OnFailure, &[]);
    assert_eq!(gap(&t, RUNNING, RUNNING), None);
    for (app, want) in [(NEVER, BootRow::NotStarted), (DIED, BootRow::Exited), (NO_IMAGE, BootRow::Unstartable)] {
        assert_eq!(gap(&t, RUNNING, app), Some(("APP.ELF", want)), "{app:?}");
    }
}

/// Mutant `boot-row-claimed-counts`: a row claimed and not yet running reads as up since the counter began.
#[test]
fn claimed_row_has_not_run() {
    const HZ: u64 = 1000;
    assert_eq!(up_seconds(None, 90 * HZ, HZ), None);
    assert_eq!(up_seconds(Some(0), 90 * HZ, HZ), Some(0), "claimed, not yet running");
    assert_eq!(up_seconds(Some(31 * HZ), 90 * HZ, HZ), Some(59));
    assert_eq!(up_seconds(Some(91 * HZ), 90 * HZ, HZ), Some(0), "started on a CPU a little ahead");
    let t = plan(true, RestartPolicy::OnFailure, &[]);
    let claimed = RowFacts { up_s: up_seconds(Some(0), 1 << 40, HZ), ..RUNNING };
    assert!(gap(&t, RUNNING, claimed).is_some(), "confirmed before the row ran");
}

/// The kernel asks for each row by its own number, then the console, packages and registered health checks.
///
/// Mutants `boot-hold-row-shifted`, `boot-hold-console-lost`, `boot-hold-package-lost`, `boot-hold-extension-lost`.
#[test]
fn the_kernel_asks_every_hold() {
    let src = include_str!("../../../../kernel/src/boot/ota.rs");
    let body = &src[src.find("fn boot_hold()").expect("boot_hold")..src.find("fn ask_boot_good()").expect("ask_boot_good")];
    let code: String = body.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    for want in [
        "returnSome(azos_ota::BootHold{component:\"topology\",why:\"isnotinstalled\"});",
        "azos_ota::OTA_BOOT_GOOD_STEADY_S,",
        "letrow=iasu16+1;",
        "startable:super::row_startable(i),started:row_started(row),up_s:azos_topology::builder::up_seconds(row_since(row),azos_time::now(),azos_time::TIMER_FREQ),done:row_done(row),",
        ".or_else(crate::console_mode::boot_hold)",
        "missing.or_else(super::pkg_boot::boot_hold)",
        "missing.or_else(||azos_actuation::providers::unhealthy().map(|(component,why)|azos_ota::BootHold{component,why}))",
    ] {
        assert!(code.contains(want), "boot_hold lost `{want}`");
    }
}

#[test]
fn finished_one_shot_counts() {
    for restart in [RestartPolicy::OnFailure, RestartPolicy::No] {
        let t = plan(true, restart, &[]);
        assert_eq!(gap(&t, RUNNING, FINISHED), None, "{restart:?}");
        assert_eq!(gap(&t, RUNNING, DIED), Some(("APP.ELF", BootRow::Exited)), "{restart:?}");
    }
}

#[test]
fn service_may_not_finish() {
    let gone = Some(("APP.ELF", BootRow::Exited));
    assert_eq!(gap(&plan(true, RestartPolicy::OnFailure, &[SERVES]), RUNNING, FINISHED), gone, "it serves an endpoint");
    assert_eq!(gap(&plan(true, RestartPolicy::Always, &[]), RUNNING, FINISHED), gone, "it is always started again");
}

#[test]
fn manager_must_run() {
    let t = plan(false, RestartPolicy::No, &[]);
    assert_eq!(gap(&t, RUNNING, RUNNING), None);
    for (manager, want) in [
        (NEVER, BootRow::NotStarted),
        (DIED, BootRow::Exited),
        (FINISHED, BootRow::Exited),
        (NO_IMAGE, BootRow::Unstartable),
    ] {
        assert_eq!(gap(&t, manager, RUNNING), Some(("COMPMGR.ELF", want)), "{manager:?}");
    }
    let both = plan(true, RestartPolicy::No, &[]);
    assert_eq!(gap(&both, DIED, DIED), Some(("COMPMGR.ELF", BootRow::Exited)), "the manager is named first");
}

#[test]
fn crash_loop_never_counts() {
    let t = plan(true, RestartPolicy::OnFailure, &[SERVES]);
    let up = |s| RowFacts { up_s: Some(s), ..RUNNING };
    for s in [0, 1, STEADY_S - 1] {
        assert_eq!(gap(&t, RUNNING, up(s)), Some(("APP.ELF", BootRow::Settling)), "{s} s");
        assert_eq!(gap(&t, up(s), RUNNING), Some(("COMPMGR.ELF", BootRow::Settling)), "{s} s");
    }
    assert_eq!(gap(&t, up(STEADY_S), up(STEADY_S + 1)), None);
}

#[test]
fn steady_time_spares_the_rest() {
    let fresh = RowFacts { up_s: Some(0), ..RUNNING };
    assert_eq!(gap(&plan(false, RestartPolicy::OnFailure, &[SERVES]), RUNNING, fresh), None, "an ordinary row");
    let again = RowFacts { up_s: Some(0), done: true, ..RUNNING };
    assert_eq!(gap(&plan(true, RestartPolicy::OnFailure, &[]), RUNNING, again), None, "a one-shot already done");
}

#[test]
fn shipped_manager_needs_row() {
    let mut t = Box::new(Topology::empty());
    let ask = |t: &Topology<'static>, shipped: bool| {
        missing_boot_start(t, |_| shipped, STEADY_S, |_| RUNNING).map(|g| (g.name, g.row))
    };
    assert_eq!(ask(&t, true), Some(("COMPMGR.ELF", BootRow::NotStarted)));
    assert_eq!(ask(&t, false), None, "a build without the manager does not wait for it");
    t.push_task(MaybeStr::from_bytes(b"APP.ELF"), MaybeStr::from_bytes(b"best_effort"), 0, &[]).unwrap();
    t.set_last_task_required(true);
    let held = missing_boot_start(&t, |_| false, STEADY_S, |_| NEVER).map(|g| (g.name, g.row));
    assert_eq!(held, Some(("APP.ELF", BootRow::NotStarted)), "a required row holds with or without a manager");
}

fn row(minor: u16, body: &str) -> String {
    format!("format = \"{CAPS_FORMAT_MAX}.{minor}\"\n[task.APP.ELF]\n{body}caps = []\n")
}

fn parse(caps: String) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    parse_with(SCHED, Box::leak(caps.into_boxed_str()))
}

#[test]
fn required_key_reads_back() {
    let (t, r) = parse(row(CAPS_FORMAT_MINOR, "start = true\nrequired = true\n"));
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].required);
    assert_eq!(round_trip(&t), None);
    for line in ["", "required = false\n"] {
        let (t, r) = parse(row(CAPS_FORMAT_MINOR, line));
        assert_eq!(r, Ok(()));
        assert!(!t.tasks()[0].required, "{line:?}");
    }
}

#[test]
fn required_key_needs_minor_five() {
    assert_eq!(REQUIRED_ROW_MINOR, 5);
    for minor in 0..REQUIRED_ROW_MINOR {
        let (_, r) = parse(row(minor, "start = true\nrequired = true\n"));
        assert_eq!(r, Err(ParseError::UnknownField), "minor {minor}");
    }
}

fn refused(body: &str) -> bool {
    let (t, r) = parse(row(CAPS_FORMAT_MINOR, body));
    assert_eq!(r, Ok(()), "{body}");
    let id = RULES.iter().position(|r| r.id == "required-row-system").expect("the rule") as u8;
    neverallow::check_always(&t, &Env { desktop: false, certifiable: false }).err().is_some_and(|e| e.rule == id)
}

#[test]
fn only_system_rows_required() {
    assert!(!refused("start = true\nrequired = true\n"));
    assert!(!refused("start = true\nprincipal = \"service\"\n"), "a row that is not required is not judged");
    for body in [
        "required = true\n",
        "start = true\nplace = \"kernel\"\nrequired = true\n",
        "start = true\nabi = \"linux\"\nrequired = true\n",
        "start = true\nprincipal = \"service\"\nrequired = true\n",
        "start = true\nprincipal = \"user\"\nrequired = true\n",
    ] {
        assert!(refused(body), "{body}");
    }
    let deferred = "start = true\ninstall = \"deferred\"\nfilled_by = { image_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\" }\nrequired = true\n";
    assert_eq!(parse(row(CAPS_FORMAT_MINOR, deferred)).1,
               Err(ParseError::Admission(azos_topology::AdmissionError::BadRow(azos_topology::RowKind::Task))));
    // The neverallow also judges a topology assembled in memory, after admission.
    let (mut t, parsed) = parse(row(CAPS_FORMAT_MINOR, &deferred.replace("required = true", "")));
    assert_eq!(parsed, Ok(()));
    assert!(t.set_last_task_required(true));
    let rule = RULES.iter().position(|r| r.id == "required-row-system").unwrap() as u8;
    assert_eq!(neverallow::check_always(&t, &Env { desktop: false, certifiable: false }).unwrap_err().rule, rule);
}

#[test]
fn built_in_required_rows_start() {
    let t = default_minimal();
    for r in t.tasks().iter().filter(|r| r.required) {
        assert!(azos_topology::builder::manager_starts(r) && !r.lazy, "{}", r.name.as_str());
        assert!(azos_topology::builder::COMPMGR_ROW, "nothing would start {}", r.name.as_str());
    }
    let session = azos_limits::USERSPACE_NAMESD
        && azos_topology::builder::COMPMGR_ROW
        && t.find_task(&MaybeStr::from_bytes(b"NAMESD.ELF")).is_some_and(|r| r.start);
    let named = t.tasks().iter().any(|r| r.required && r.name.as_bytes() == b"NAMESD.ELF");
    assert_eq!(named, session);
}

/// `wide_va` is one row's, needs its minor and reaches the loader.
#[test]
fn wide_va_needs_minor() {
    let minor = azos_topology::minors::Minor::TaskWideVa.number();
    assert_eq!(minor, 27);
    let (_, r) = parse(row(minor - 1, "wide_va = true\n"));
    assert_eq!(r, Err(ParseError::UnknownField));
    for (body, want) in [("wide_va = true\n", true), ("wide_va = false\n", false), ("", false)] {
        let (t, r) = parse(row(CAPS_FORMAT_MINOR, body));
        assert_eq!(r, Ok(()));
        let name = t.tasks()[0].name;
        assert_eq!(t.row_mem(name.as_bytes(), None, 1).unwrap().wide_va, want, "{body:?}");
        assert_eq!(round_trip(&t), None);
    }
}
