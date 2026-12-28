// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No row relies on the clamp. Every server strictly outranks every client, and `SH.ELF` sits below the servers it depends on.
//! Canaries. `INPUTD.ELF` at `TOOL_PRIORITY` turns `the_session_s_servers_outrank_it` and `every_server_outranks_its_clients` red. `GPIODRV.ELF` at `0` turns `no_row_relies_on_the_clamp` red. `SH.ELF` at 25 turns those two red. `INADRV.ELF` via `push_task` turns `the_ina219_driver_holds_an_admitted_reservation` red.

use azos_topology::builder::{default_minimal, proxy_server_deadline_us, SH_PRIORITY, TASK_SH_IMAGE};
use azos_topology::deadline::LevelOrder;
use azos_topology::{ring3_priority, MaybeStr, RowSched, ServiceEdge, Topology};

/// The ring-3 floor and ceiling `topo_sched` applies
/// (`RT_PRIORITY_THRESHOLD`, `IDLE_PRIORITY - 1`).
const FLOOR: u32 = 12;
const CEIL: u32 = 30;

fn prio(t: &Topology<'_>, name: &[u8]) -> u8 {
    match t.row_sched(name) {
        RowSched::Apply { priority, .. } => priority,
        other => panic!("{:?}: no applied row ({other:?})", core::str::from_utf8(name)),
    }
}

fn name<'a>(t: &Topology<'a>, i: usize) -> &'a str {
    t.tasks()[i].name.as_str()
}

#[test]
fn no_row_relies_on_the_clamp() {
    let t = default_minimal();
    for r in t.tasks() {
        let RowSched::Apply { declared, priority, .. } = t.row_sched(r.name.as_bytes()) else {
            panic!("{}: no class", r.name.as_str());
        };
        assert_eq!(declared, priority, "{}: the class range clamps its priority", r.name.as_str());
        // A ring-3 image without a reservation runs at the number it states.
        if r.name.as_bytes().ends_with(b".ELF") && !r.profile.is_declared() {
            assert_eq!(
                ring3_priority(priority as u32, FLOOR, CEIL),
                (priority as u32, false),
                "{}: raised to the ring-3 floor",
                r.name.as_str()
            );
        }
    }
}

#[test]
fn every_server_outranks_its_clients() {
    let t = default_minimal();
    if let Some(e) = t.server_not_above_client() {
        panic!(
            "{} ({}) serves {} ({}) on `{}` without outranking it",
            name(&t, e.server),
            prio(&t, name(&t, e.server).as_bytes()),
            name(&t, e.client),
            prio(&t, name(&t, e.client).as_bytes()),
            core::str::from_utf8(e.endpoint).unwrap()
        );
    }
}

/// No server only equals a client (none by
/// design), listed in full so a failure names every pair at once.
#[test]
fn no_server_only_equals_its_client() {
    let t = default_minimal();
    let mut equal = Vec::new();
    t.for_each_service_edge(|e: ServiceEdge<'_>| {
        if prio(&t, name(&t, e.server).as_bytes()) == prio(&t, name(&t, e.client).as_bytes()) {
            equal.push((name(&t, e.server), name(&t, e.client)));
        }
    });
    assert!(equal.is_empty(), "servers that only equal their clients: {equal:?}");
}

/// In every configuration, not only where the autorun row holds `endpoint.infer`.
#[test]
fn mlsrv_outranks_the_autorun_row() {
    let t = default_minimal();
    if azos_limits::USERSPACE_MLSRV {
        assert!(prio(&t, b"MLSRV.ELF") < prio(&t, b"autorun"));
    }
}

#[test]
fn the_session_s_servers_outrank_it() {
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, TASK_SH_IMAGE, azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let sh = prio(&t, TASK_SH_IMAGE);
    assert_eq!(sh, SH_PRIORITY);
    // What the shell calls (its `term` import) and what delivers its input.
    let mut servers = vec!["TERMD.ELF", "NAMESD.ELF"];
    if azos_topology::builder::INPUTD_ROW {
        servers.push("INPUTD.ELF");
    }
    for s in servers {
        assert!(prio(&t, s.as_bytes()) < sh, "{s} does not outrank the shell");
    }
    // A ring-3 driver never competes equal with the session.
    for d in ["GPIODRV.ELF", "BUZZDRV.ELF", "INADRV.ELF"] {
        if t.find_task(&MaybeStr::from_bytes(d.as_bytes())).is_some() {
            assert_ne!(prio(&t, d.as_bytes()), sh, "{d} runs equal with the shell");
        }
    }
}

/// The rule itself, on a two-row topology: a server below or equal to its
/// client is found, one above it is not, and an `imports` or `receives`
/// entry is a call like a grant.
#[test]
fn the_ceiling_rule_reads_grants_imports_and_receives() {
    use azos_abi::cap::{CapKind, CapPerms};
    use azos_topology::CapSpec;
    const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 5\npriority_range = [24, 30]\n";
    let serve = CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ,
        target: MaybeStr::from_bytes(b"endpoint.demo"), transfer: false, actuator: false, ops: 0,
    };
    let call = CapSpec { perms: CapPerms::WRITE, ..serve };
    let build = |server: u8, client: u8| {
        let mut t = Box::new(Topology::empty());
        azos_topology::parse_sched(SCHED, &mut t).expect("parse");
        t.push_task(MaybeStr::from_bytes(b"srv"), MaybeStr::from_bytes(b"best_effort"), server, &[serve]).unwrap();
        t.push_task(MaybeStr::from_bytes(b"cli"), MaybeStr::from_bytes(b"best_effort"), client, &[call]).unwrap();
        t
    };
    let below = build(26, 24);
    let e = below.server_not_above_client().expect("a server below its client is found");
    assert_eq!((e.server, e.client, e.endpoint), (0, 1, &b"demo"[..]));
    assert!(build(24, 24).server_not_above_client().is_some(), "a server equal to its client is found");
    assert_eq!(build(24, 26).server_not_above_client(), None);
    // A client that reaches the server by an import instead of a grant.
    let mut t = Box::new(Topology::empty());
    azos_topology::parse_sched(SCHED, &mut t).expect("parse");
    t.push_task(MaybeStr::from_bytes(b"srv"), MaybeStr::from_bytes(b"best_effort"), 26, &[serve]).unwrap();
    t.push_task(MaybeStr::from_bytes(b"cli"), MaybeStr::from_bytes(b"best_effort"), 24, &[]).unwrap();
    t.set_last_task_imports(&[MaybeStr::from_bytes(b"demo")]).unwrap();
    assert_eq!(t.server_not_above_client().map(|e| (e.server, e.client)), Some((0, 1)));
    // And one that is handed a call right by its spawner (`receives`).
    //
    // Canary: drop `receives` from `for_each_service_edge`: no edge, `None`.
    let mut t = Box::new(Topology::empty());
    azos_topology::parse_sched(SCHED, &mut t).expect("parse");
    t.push_task(MaybeStr::from_bytes(b"srv"), MaybeStr::from_bytes(b"best_effort"), 26, &[serve]).unwrap();
    t.push_task(MaybeStr::from_bytes(b"cli"), MaybeStr::from_bytes(b"best_effort"), 24, &[]).unwrap();
    t.set_last_task_receives(&[MaybeStr::from_bytes(b"demo")]).unwrap();
    assert_eq!(t.server_not_above_client().map(|e| (e.server, e.client)), Some((0, 1)), "a receiving row is a client");
}

/// What `topo_sched::row_reservation` reads for `INADRV.ELF`, row by row: a
/// declared profile, a class with `admission_control`, no band entry (so no
/// locked memory is needed), a CPU from boot admission whatever the hart
/// count, and the priority `resolve` applies to a reserved row (floor 0).
#[test]
fn the_ina219_driver_holds_an_admitted_reservation() {
    use azos_topology::builder::{INADRV_PRIORITY, INADRV_ROW, INADRV_RT, TASK_INADRV_IMAGE};
    use azos_topology::BandEntry;
    // The period is the chip's sample period; the deadline is shorter than the kernel's power-read wait.
    let wait_ms = azos_limits::PROXY_REPLY_TIMEOUT_MS;
    assert_eq!(INADRV_RT.period_us as u64, 1_000_000 / azos_ina219::INA219_POLL_HZ as u64);
    assert_eq!(INADRV_RT.deadline_us, proxy_server_deadline_us(INADRV_RT.period_us, wait_ms));
    assert!((INADRV_RT.deadline_us as u64) * 1_000 < wait_ms * 1_000_000);
    assert!(INADRV_RT.runtime_us <= INADRV_RT.deadline_us);
    // Placed in the kernel (DRVPLACE) the driver has no ring-3 row.
    host_needs!(INADRV_ROW, "CONFIG_USERSPACE_INADRV=y");
    let t = default_minimal();
    let ti = t.tasks().iter().position(|r| r.name.as_bytes() == TASK_INADRV_IMAGE).expect("INADRV.ELF row");
    let row = &t.tasks()[ti];
    assert!(row.profile.is_declared(), "INADRV.ELF declares no reservation");
    assert_eq!(row.profile, INADRV_RT);
    let class = t.find_class(&row.class_name).expect("class");
    assert_eq!(class.name.as_bytes(), b"hard_rt");
    assert!(class.admission_control, "a profile outside admission control is never reserved");
    assert_ne!(t.row_band_entry(ti), BandEntry::NotLocked);
    assert!((INADRV_PRIORITY as u32) >= FLOOR, "a band row would need mem = \"locked\"");
    assert_eq!(prio(&t, TASK_INADRV_IMAGE), INADRV_PRIORITY);
    assert_eq!(ring3_priority(INADRV_PRIORITY as u32, 0, CEIL), (INADRV_PRIORITY as u32, false));
    for cpus in [1, 2, 4] {
        let r = t.deadline_admission(cpus, LevelOrder::Edf).unwrap_or_else(|e| panic!("{cpus} CPU(s): {e:?}"));
        assert!(r.cpu_of(ti as u16).is_some(), "{cpus} CPU(s): INADRV.ELF not placed");
    }
}

#[test]
fn proxy_deadline_halves_the_wait() {
    assert_eq!(proxy_server_deadline_us(100_000, 100), 50_000);
    assert_eq!(proxy_server_deadline_us(100_000, 1_000), 100_000);
    assert_eq!(proxy_server_deadline_us(100_000, u64::MAX), 100_000);
    assert_eq!(proxy_server_deadline_us(100_000, 0), 0);
}

/// Each built-in class's `policy` is the dispatch class its range and
/// admission control lead to (`crates/core/sched/src/classes.rs`, "The
/// mapping"): a range inside the band is `fifo`, a range of fair levels is
/// `fair`, a class whose rows hold admitted reservations is `edf` (its
/// unreserved rows fall to the band or fair by number), the idle level is
/// `idle`. **Canary**: declare `best_effort` as `PolicyKind::Fifo`.
#[test]
fn the_class_table_names_the_dispatch_each_class_gets() {
    use azos_topology::PolicyKind;
    let t = default_minimal();
    for c in t.classes() {
        let (lo, hi) = c.priority_range;
        let want = if c.admission_control {
            PolicyKind::Edf
        } else if lo == 31 && hi == 31 {
            PolicyKind::Idle
        } else if (hi as u32) < FLOOR {
            PolicyKind::Fifo
        } else {
            assert!((lo as u32) >= FLOOR && (hi as u32) <= CEIL, "{}: a range across dispatch classes", c.name.as_str());
            PolicyKind::Fair
        };
        assert_eq!(c.policy, want, "{}", c.name.as_str());
    }
}
