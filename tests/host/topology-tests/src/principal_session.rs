// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `apply_principal` gives a task the principal its row's CLASS declares. The interactive shell is the one shipped class whose principal is `user`, and that class's only row. Its priority stays inside the class range, and the class survives emit then parse.

#[expect(dead_code, reason = "The session tests use class decoding without the scheduler's full policy")]
#[path = "../../../../crates/core/sched/src/class.rs"]
mod class;

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::test_rows::TEST_ROWS;
use azos_topology::builder::{default_minimal, TASK_SH_IMAGE, TASK_TERMD_IMAGE};
use azos_topology::emit::emit_sched;
use azos_topology::{parse_sched, MaybeStr, PrincipalKind, RowSched, Topology};

/// The class of an interactive shell session.
const SESSION: &[u8] = b"session";

fn class_of(t: &Topology<'_>, row: &[u8]) -> Vec<u8> {
    t.tasks().iter().find(|r| r.name.as_bytes() == row).expect("the row exists").class_name.as_bytes().to_vec()
}

#[test]
fn the_shell_row_is_in_the_class_that_declares_the_user_principal() {
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, TASK_SH_IMAGE, azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    assert_eq!(class_of(&t, TASK_SH_IMAGE), SESSION);
    let class = t.find_class(&MaybeStr::from_bytes(SESSION)).expect("the shipped topology declares `session`");
    assert_eq!(class.principal, PrincipalKind::User);
    assert!(t.admission_check().is_ok(), "the topology with the new class is still admitted");
}

/// What an exec into a row compares with the process: the class speaks for a row that does not, and `system` as a class's default is no word.
#[test]
fn rows_name_their_principal() {
    let mut t = Topology::empty();
    parse_sched(b"[class.plain]\ncpu_budget_min_pct = 1\npolicy = \"fair\"\n[class.bots]\ncpu_budget_min_pct = 1\npolicy = \"fair\"\nprincipal = \"agent\"\n", &mut t).unwrap();
    for (name, class, own) in [
        (&b"A"[..], &b"plain"[..], None),
        (b"B", b"bots", None),
        (b"C", b"bots", Some(PrincipalKind::User)),
        (b"D", b"plain", Some(PrincipalKind::System)),
    ] {
        t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(class), 20, &[]).unwrap();
        t.set_last_task_principal(own);
    }
    let named = [&b"A"[..], b"B", b"C", b"D", b"nobody"].map(|n| t.named_principal(n));
    assert_eq!(named, [None, Some(PrincipalKind::Agent), Some(PrincipalKind::User), Some(PrincipalKind::System), None]);
}

#[test]
fn only_the_session_class_is_a_user_and_only_the_shell_is_in_it() {
    let t = default_minimal();
    let non_system: Vec<&[u8]> =
        t.classes().iter().filter(|c| c.principal != PrincipalKind::System).map(|c| c.name.as_bytes()).collect();
    assert_eq!(non_system, [SESSION], "a shipped class other than `session` declares a principal");
    let rows: Vec<&[u8]> =
        t.tasks().iter().filter(|r| r.class_name.as_bytes() == SESSION).map(|r| r.name.as_bytes()).collect();
    let shell: &[&[u8]] = if azos_limits::USERSPACE_SH { &[TASK_SH_IMAGE] } else { &[] };
    assert_eq!(rows, shell, "a row other than the shell would act as the human");
}

/// The console server answers every program, and the shell calls it for each line: what one program had read must not stay with
/// the server and hold the person's shell. Mutant `termd-row-not-apart`.
#[test]
fn console_server_keeps_requests_apart() {
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, TASK_TERMD_IMAGE, azos_limits::USERSPACE_TERMD).is_some(), "CONFIG_USERSPACE_TERMD=y");
    assert!(t.row_requests_apart(TASK_TERMD_IMAGE));
    assert!(!t.row_requests_apart(TASK_SH_IMAGE), "the shell keeps what it read");
}

/// The label of what a service reads stays with it when it reads sockets, or takes answers from another ring-3 server. Each such row
/// is weighed here, and `Documentation/effects.md` says why. Mutants `namesd-row-threads-apart` and `decisd-calls-unweighed`.
#[test]
fn services_weighed_for_apart() {
    const REQUESTS_APART: &[&str] = &["TERMD.ELF"];
    const UNION: &[&str] = &[
        "SSHD.ELF", "RPCSRV.ELF", "RPCQUIC.ELF", "MCPD.ELF", "ZENOHD.ELF", "PTPD.ELF", "NTPD.ELF", "PKGD.ELF", "COMPSRV.ELF", "NAMESD.ELF",
    ];
    let t = default_minimal();
    for row in t.tasks() {
        let name = row.name.as_str();
        assert_eq!(row.requests_apart, REQUESTS_APART.contains(&name), "{name}: requests_apart");
        assert!(!row.threads_apart, "{name}: threads_apart");
        // `autorun` hosts whatever image is given, and the test rows serve the tests alone.
        if name == "autorun" || TEST_ROWS.iter().any(|r| r.image == row.name.as_bytes()) {
            continue;
        }
        let caps = t.caps_of(row);
        let own = |target: &[u8]| caps.iter().any(|c| c.perms.contains(CapPerms::READ) && c.target.as_bytes() == target);
        let calls_another = caps.iter().any(|c| {
            let target = c.target.as_bytes();
            c.kind == CapKind::Endpoint && c.perms.contains(CapPerms::WRITE) && target.starts_with(b"endpoint.") && !own(target)
        });
        if caps.iter().any(|c| c.kind == CapKind::Net) || (t.serves_endpoint(row) && calls_another) {
            assert!(REQUESTS_APART.contains(&name) || UNION.contains(&name), "{name} keeps labels: does it keep its requests apart?");
        }
    }
}

#[test]
fn the_shell_keeps_its_priority_inside_the_session_class() {
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, TASK_SH_IMAGE, azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    match t.row_sched(TASK_SH_IMAGE) {
        RowSched::Apply { class_name, declared, priority } => {
            assert_eq!(class_name.as_bytes(), SESSION);
            assert_eq!(priority, declared, "the class range clamped the shell's priority");
        }
        _ => panic!("the shell row does not resolve to a class"),
    }
    // The budgets still sum to the whole machine: `session` reserves nothing.
    let total: u32 = t.classes().iter().map(|c| c.cpu_budget_min_pct as u32).sum();
    assert_eq!(total, 100);
}

#[test]
fn the_session_class_survives_the_signed_file() {
    let t = default_minimal();
    let mut sched = String::new();
    emit_sched(&t, &mut sched).expect("emit SCHED.TOM");
    assert!(sched.contains("[class.session]"), "{sched}");
    assert!(sched.contains("principal = \"user\""), "{sched}");
    let mut back = Box::new(Topology::empty());
    parse_sched(sched.as_bytes(), &mut back).expect("the emitted SCHED.TOM parses");
    let c = back.find_class(&MaybeStr::from_bytes(SESSION)).expect("class read back");
    assert_eq!(c.principal, PrincipalKind::User);
    assert_eq!(back.classes().len(), t.classes().len());
    for (a, b) in t.classes().iter().zip(back.classes()) {
        assert_eq!(a.principal, b.principal, "{:?}", a.name.as_bytes());
    }
}

/// The shell's shipped row is scheduled and reported as the interactive class
/// at the latency QoS tier, not `best_effort`. This
/// reads the class the kernel resolves the row to (`SchedClass::from_name` on
/// the row's class, as `topo_sched::resolve` does). **Canary**: map `session`
/// to `BestEffort` in `class.rs`.
#[test]
fn the_shell_row_resolves_to_the_interactive_class() {
    use class::SchedClass;
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, TASK_SH_IMAGE, azos_limits::USERSPACE_SH).is_some(), "CONFIG_USERSPACE_SH=y");
    let RowSched::Apply { class_name, .. } = t.row_sched(TASK_SH_IMAGE) else { panic!("no shell row") };
    let c = SchedClass::from_name(class_name.as_bytes()).expect("the kernel schedules the shell's class");
    assert_eq!(c, SchedClass::Interactive);
    assert_eq!(c.name(), "interactive");
    assert_eq!(c.qos_hint(), azos_abi::syscall_nr::QOS_LATENCY);
    // And it is the only shipped row that does: every other row is still
    // scheduled as the class it declares.
    for r in t.tasks().iter().filter(|r| r.name.as_bytes() != TASK_SH_IMAGE) {
        let RowSched::Apply { class_name, .. } = t.row_sched(r.name.as_bytes()) else { continue };
        assert_ne!(SchedClass::from_name(class_name.as_bytes()), Some(SchedClass::Interactive),
            "{:?}", r.name.as_str());
    }
}
