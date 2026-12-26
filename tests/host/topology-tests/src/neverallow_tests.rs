// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::neverallow::{self, Env, NeverallowRefusal, RULES};
use azos_topology::{default_minimal, AdmissionError, CapSpec, MaybeStr, Topology};

const SERVER: Env = Env { desktop: false, certifiable: false };
const DESKTOP: Env = Env { desktop: true, certifiable: false };

fn cap(kind: CapKind, perms: CapPerms, target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind, perms, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

/// A topology of exactly one row.
fn one_row(name: &'static [u8], caps: &[CapSpec<'static>]) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(b"best_effort"), 0, caps).unwrap();
    t
}

/// An agent row passes `agent-row-needs-egress-limit` with this row beside it.
const EGRESS_LIMIT: &str = "[envelope.e]\nkind = \"egress\"\nclass = \"best_effort\"\nlevel = \"contained\"\n";

fn rule(id: &str) -> u8 {
    RULES.iter().position(|r| r.id == id).unwrap_or_else(|| panic!("no rule {id}")) as u8
}

fn refusal(t: &Topology<'_>, env: &Env) -> Option<NeverallowRefusal> {
    neverallow::check(t, env).err()
}

/// A `keys` grant carries an op mask, and the ops that start a session as a
/// user are the SSH server's (`login_drop` also the login service's).
///
/// **Canary.** `neverallow-canary`: the rules find nothing.
#[test]
fn a_keys_grant_is_masked_and_the_session_ops_are_the_ssh_servers() {
    use azos_devif::keys::{op, LOGIN_OPS, SIGNER_OPS, SSH_OPS};
    let keys = |ops: u64| CapSpec { ops, ..cap(CapKind::Endpoint, CapPerms::RW, b"keys") };
    let rule_id = rule("keys-grant-masked");
    let refused = |row: &'static [u8], ops: u64| refusal(&one_row(row, &[keys(ops)]), &SERVER).map(|r| r.rule);
    assert_eq!(refused(b"OTHER.ELF", 0), Some(rule_id), "every op");
    assert_eq!(refused(b"OTHER.ELF", SIGNER_OPS), None);
    assert_eq!(refused(b"OTHER.ELF", 1 << op::LOGIN_REPORT), Some(rule_id));
    assert_eq!(refused(b"OTHER.ELF", 1 << op::LOGIN_GRANT), Some(rule_id));
    assert_eq!(refused(b"OTHER.ELF", 1 << op::LOGIN_DROP), Some(rule_id));
    assert_eq!(refused(b"OTHER.ELF", 1 << op::LOGIN_CONFIRM), Some(rule_id));
    assert_eq!(refused(b"LOGIND.ELF", 1 << op::LOGIN_CONFIRM), Some(rule_id));
    assert_eq!(refused(b"SSHD.ELF", SSH_OPS), None);
    assert_eq!(refused(b"LOGIND.ELF", LOGIN_OPS), None);
    assert_eq!(refused(b"LOGIND.ELF", 1 << op::LOGIN_GRANT), Some(rule_id));
    assert_eq!(refused(b"SSHD.ELF", 1 << op::LOGIN), Some(rule_id), "a credential is typed at the console");
    assert_eq!(refused(b"SSHD.ELF", SSH_OPS | 1 << op::LOGIN), Some(rule_id));
    assert_eq!(refused(b"OTHER.ELF", 1 << op::LOGIN), Some(rule_id));
    assert_eq!(refused(b"SSHD.ELF", 1 << op::FIRST_USER), Some(rule_id), "the first user is made at the console");
    assert_eq!(refused(b"OTHER.ELF", 1 << op::FIRST_USER), Some(rule_id));
    assert_eq!(refused(b"SSHD.ELF", 1 << op::SSH_KEY), Some(rule_id), "the SSH server gives nobody a key");
    assert_eq!(refused(b"OTHER.ELF", 1 << op::SSH_KEY), Some(rule_id));
    let answers = azos_limits::SSHD_USB_APPROVE;
    assert_eq!(refused(b"SSHD.ELF", 1 << op::DEVICE_ANSWER), (!answers).then_some(rule_id));
    assert_eq!(refused(b"OTHER.ELF", 1 << op::DEVICE_ANSWER), Some(rule_id));
    assert_eq!(refused(b"SSHD.ELF", 0), Some(rule_id), "the server's grant is masked too");
    assert_ne!(neverallow::check(&default_minimal(), &Env::BUILD).err().map(|r| r.rule), Some(rule_id));
}

/// The SSH server holds the answer about a USB device only in a build that takes it over SSH, and then nothing else of the
/// console's; no other row but the login service's ever does.
///
/// Mutants `device-answer-ssh-always`, `device-answer-brings-login`.
#[test]
fn ssh_server_answers_about_a_device_only_with_the_option() {
    use azos_devif::keys::{op, LOGIN_OPS, SSH_OPS};
    let fit = neverallow::keys_ops_fit;
    let answer = 1 << op::DEVICE_ANSWER;
    assert!(fit(b"SSHD.ELF", SSH_OPS | answer, true) && !fit(b"SSHD.ELF", SSH_OPS | answer, false));
    for console in [op::LOGIN, op::FIRST_USER, op::SSH_KEY] {
        assert!(!fit(b"SSHD.ELF", SSH_OPS | answer | 1 << console, true), "op {console}");
    }
    assert!(!fit(b"SSHD.ELF", 0, true) && !fit(b"OTHER.ELF", answer, true));
    assert!([true, false].iter().all(|&on| fit(b"LOGIND.ELF", LOGIN_OPS, on) && fit(b"SSHD.ELF", SSH_OPS, on)));
}

/// A signed topology starts the SSH server's row only with a login row:
/// without one the refusal is at admission (an always-on rule), with one
/// the row is admitted, and a row that does not start is
/// not a door. Where an administrator adds a key at the console, the server
/// waits for it with its port closed and its row is admitted.
/// The built-in topology enrols nobody and is not refused.
///
/// **Canary.** `sshd-open-canary`: the rule finds nothing.
#[test]
fn ssh_starts_only_with_login() {
    use azos_topology::{parse_caps, parser::CAPS_FORMAT_MINOR};
    let rule_id = rule("ssh-row-needs-login");
    let row = |start: bool, login: bool| -> Option<u8> {
        let text = format!(
            "format = \"1.{CAPS_FORMAT_MINOR}\"\n[task.SSHD.ELF]\n{}caps = [ {{ kind = \"node\", target = \"/fat\", perm = \"r\" }} ]\n{}",
            if start { "start = true\n" } else { "" },
            if login { "\n[login.alice]\nid = 1\nssh_key = [\"1111111111111111111111111111111111111111111111111111111111111111\"]\n" } else { "" },
        );
        let mut t = Box::new(Topology::empty());
        parse_caps(text.as_bytes(), &mut t).unwrap();
        assert!(t.parsed());
        neverallow::check_always(&t, &SERVER).err().map(|r| r.rule)
    };
    assert_eq!(row(true, false), (!azos_limits::CONSOLE_FIRST_USER).then_some(rule_id), "started, nobody enrolled");
    assert_eq!(row(true, true), None, "started, one user enrolled");
    assert_eq!(row(false, false), None, "present, not started");
    assert!(!default_minimal().parsed());
    assert_eq!(neverallow::check(&default_minimal(), &Env::BUILD).err().map(|r| r.rule).filter(|r| *r == rule_id), None);
}

/// A row of Linux class acts as no agent, with grants or without (an
/// always-on rule); a native agent row and a Linux row of
/// another principal are admitted.
///
/// **Canary.** `linux-innovation-neverallow-canary`: the rule finds nothing.
#[test]
fn a_linux_class_row_is_native_only() {
    use azos_topology::{parse_caps, parser::CAPS_FORMAT_MINOR};
    let id = rule("linux-row-native-only");
    let found = |abi: &str, principal: &str, caps: &str| {
        let text = format!("format = \"1.{CAPS_FORMAT_MINOR}\"\n[task.L.ELF]\nabi = \"{abi}\"\nclass = \"best_effort\"\n{principal}{caps}{EGRESS_LIMIT}");
        let mut t = Box::new(Topology::empty());
        parse_caps(text.as_bytes(), &mut t).unwrap();
        neverallow::check_always(&t, &SERVER).err().map(|r| (r.rule, r.row))
    };
    let node = "caps = [ { kind = \"node\", target = \"/fat\", perm = \"r\" } ]\n";
    assert_eq!(found("linux", "principal = \"agent\"\n", node), Some((id, 0)));
    assert_eq!(found("linux", "principal = \"agent\"\n", ""), Some((id, 0)), "a row with no grant is a row");
    assert_eq!(found("linux", "principal = \"user\"\n", node), None);
    assert_eq!(found("linux", "", node), None);
    assert_eq!(found("native", "principal = \"agent\"\n", node), None);
    assert_eq!(found("native", "principal = \"agent\"\n", ""), None);
}

/// No row holds a projection endpoint: the name is reserved.
///
/// **Canary.** `neverallow-canary`: the rules find nothing.
#[test]
fn a_projection_endpoint_is_held_by_no_row() {
    let id = rule("projection-endpoint-reserved");
    let proj = cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.proj-term");
    assert_eq!(refusal(&one_row(b"N.ELF", &[proj]), &SERVER).map(|r| r.rule), Some(id));
    let other = cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.rpc-term");
    assert_ne!(refusal(&one_row(b"N.ELF", &[other]), &SERVER).map(|r| r.rule), Some(id));
}

/// The table is well formed: ids are unique, every rule has a statement,
/// every exception names a row and says why, and a rule's exceptions do
/// not repeat.
#[test]
fn the_table_is_well_formed() {
    for (i, r) in RULES.iter().enumerate() {
        assert!(!r.id.is_empty() && !r.text.is_empty(), "rule {i} is unnamed");
        assert_eq!(rule(r.id) as usize, i, "{} is found at its own index", r.id);
        assert!(RULES[..i].iter().all(|o| o.id != r.id), "{} is listed twice", r.id);
        for (j, e) in r.exceptions.iter().enumerate() {
            let who = e.holder.name();
            assert!(!who.is_empty(), "{}: an exception names no row", r.id);
            assert!(e.reason.len() >= 20, "{}: the exception for {} gives no reason", r.id, who);
            assert!(!e.permits.is_empty(), "{}: the exception for {} permits no grant", r.id, who);
            for (k, p) in e.permits.iter().enumerate() {
                assert!(!p.target.is_empty(), "{}: {} permits a {:?} with no target", r.id, who, p.kind);
                assert!(
                    e.permits[..k].iter().all(|o| !(o.kind == p.kind && o.target == p.target)),
                    "{}: {} permits {:?} {} twice", r.id, who, p.kind, p.target,
                );
            }
            assert!(r.exceptions[..j].iter().all(|o| o.holder != e.holder), "{}: {} listed twice", r.id, who);
        }
    }
}

/// The built-in topology of this feature set breaks no rule, as a server
/// and as a desktop (a desktop only if the build declares no drivetrain,
/// which is what Kconfig `TOPOLOGY_DRIVETRAIN` is for).
#[test]
fn the_built_in_topology_breaks_no_rule() {
    let t = default_minimal();
    assert_eq!(neverallow::check(&t, &SERVER), Ok(()));
    let in_desktop = neverallow::check(&t, &DESKTOP);
    if azos_topology::builder::DRIVETRAIN {
        let r = in_desktop.unwrap_err();
        assert_eq!(r.rule, rule("desktop-grants-no-motor"));
        assert_eq!(r.kind, CapKind::Endpoint.denial_code());
    } else {
        assert_eq!(in_desktop, Ok(()));
    }
    // The environment the build says it is: `topo_neverallow` and the
    // kernel both read it.
    assert_eq!(neverallow::check(&t, &Env::BUILD), Ok(()));
}

/// Rule 0: a ring-3 row holds an actuator only if it is listed.
#[test]
fn each_rule_refuses_its_grant() {
    // actuation-outside-actuation-row: a motor, a PWM or GPIO write, the buzzer.
    for (kind, perms, target) in [
        (CapKind::Endpoint, CapPerms::RW, &b"motor.2"[..]),
        (CapKind::Endpoint, CapPerms::WRITE, b"pwm.6"),
        (CapKind::Endpoint, CapPerms::RW, b"gpio.21"),
        (CapKind::Endpoint, CapPerms::WRITE, b"pwm.5"),
    ] {
        let t = one_row(b"STRANGER.ELF", &[cap(CapKind::Endpoint, CapPerms::READ, b"sensor.0"), cap(kind, perms, target)]);
        assert_eq!(
            refusal(&t, &SERVER),
            Some(NeverallowRefusal { rule: 0, row: 0, kind: kind.denial_code(), grant: 1 }),
            "{kind:?}",
        );
    }
    // Reading a pin or a channel moves nothing.
    let t = one_row(b"STRANGER.ELF", &[cap(CapKind::Endpoint, CapPerms::READ, b"pwm.6"), cap(CapKind::Endpoint, CapPerms::READ, b"gpio.21")]);
    assert_eq!(refusal(&t, &SERVER), None);
    // A kernel task is not a ring-3 row.
    let t = one_row(b"kernel_task", &[cap(CapKind::Endpoint, CapPerms::RW, b"motor.2")]);
    assert_eq!(refusal(&t, &SERVER), None);

    // names-import-and-service-export.
    for (kind, perms, target, refused) in [
        (CapKind::Endpoint, CapPerms::READ, &b"endpoint.svc"[..], true),
        (CapKind::Endpoint, CapPerms::WRITE, b"endpoint.svc", false),
        // READ on a kernel-hosted interface is a client's grant: the
        // kernel serves `net` and `clock`, the row only calls them.
        (CapKind::Endpoint, CapPerms::READ, b"net", false),
        (CapKind::Endpoint, CapPerms::READ, b"clock", false),
    ] {
        let mut t = one_row(b"CLIENT.ELF", &[cap(kind, perms, target)]);
        t.set_last_task_imports(&[MaybeStr::from_bytes(b"term")]).unwrap();
        let want = refused.then_some(NeverallowRefusal {
            rule: rule("names-import-and-service-export"), row: 0, kind: kind.denial_code(), grant: 0,
        });
        assert_eq!(refusal(&t, &SERVER), want, "{kind:?} {perms:?}");
        // The same grant without the import is fine.
        let t = one_row(b"CLIENT.ELF", &[cap(kind, perms, target)]);
        assert_eq!(refusal(&t, &SERVER), None, "{kind:?} without an import");
    }

    // actuation-grant-not-transferable (a kernel row, so rule 0 stays out of it).
    let mut moto = cap(CapKind::Endpoint, CapPerms::RW, b"motor.2");
    moto.transfer = true;
    let t = one_row(b"kernel_task", &[moto]);
    assert_eq!(refusal(&t, &SERVER).map(|r| r.rule), Some(rule("actuation-grant-not-transferable")));
    let mut sensor = cap(CapKind::Endpoint, CapPerms::READ, b"sensor.0");
    sensor.transfer = true;
    assert_eq!(refusal(&one_row(b"kernel_task", &[sensor]), &SERVER), None);
    // Either half of `transfer = true` alone is refused: `d` mints badged copies.
    for (perms, refused) in [
        (CapPerms::RW.union(CapPerms::DUP), true),
        (CapPerms::RW.union(CapPerms::TRANSFER), true),
        (CapPerms::RW.union(CapPerms::MAP), false),
        (CapPerms::RW, false),
    ] {
        let t = one_row(b"kernel_task", &[cap(CapKind::Endpoint, perms, b"motor.2")]);
        assert_eq!(
            refusal(&t, &SERVER).map(|r| r.rule),
            refused.then(|| rule("actuation-grant-not-transferable")),
            "{perms:?}"
        );
    }
}

/// `endpoint-grant-transfer-server-only`: a row that does not serve a
/// task-hosted endpoint may not hold `DUP` or `TRANSFER` on it (a `DUP` holder
/// of an unbadged endpoint capability mints any badge); the serving row, a
/// grant that cannot be handed on, and a kernel-hosted interface are not it.
///
/// **Canary** `endpoint-transfer-canary`: the rule finds nothing and the first
/// assertion fails. Requiring both halves again in `hands_on`
/// (`contains(CapPerms::DELEGATE)`): the `alone` assertion fails.
#[test]
fn only_the_server_of_an_endpoint_holds_it_with_delegate() {
    let r = rule("endpoint-grant-transfer-server-only");
    let mut lent = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.svc");
    lent.transfer = true;
    assert_eq!(
        refusal(&one_row(b"CLIENT.ELF", &[lent]), &SERVER),
        Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::Endpoint.denial_code(), grant: 0 }),
    );
    let mut served = cap(CapKind::Endpoint, CapPerms::READ, b"endpoint.svc");
    served.transfer = true;
    assert_eq!(refusal(&one_row(b"SVC.ELF", &[served]), &SERVER), None, "the server");
    let mut also_calls = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.svc");
    also_calls.transfer = true;
    assert_eq!(refusal(&one_row(b"SVC.ELF", &[served, also_calls]), &SERVER), None, "a server's own calling right");
    for half in [CapPerms::DUP, CapPerms::TRANSFER] {
        let letter = cap(CapKind::Endpoint, CapPerms::WRITE.union(half), b"endpoint.svc");
        assert_eq!(refusal(&one_row(b"CLIENT.ELF", &[letter]), &SERVER).map(|x| x.rule), Some(r), "{half:?} alone");
    }
    let plain = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.svc");
    assert_eq!(refusal(&one_row(b"CLIENT.ELF", &[plain]), &SERVER), None, "not handed on");
    assert_eq!(refusal(&one_row(b"kernel_task", &[lent]), &SERVER), None, "a kernel task derives nothing through the syscall");
    let mut hosted = cap(CapKind::Endpoint, CapPerms::WRITE, b"net");
    hosted.transfer = true;
    assert_eq!(refusal(&one_row(b"CLIENT.ELF", &[hosted]), &SERVER), None, "the kernel serves it");
}

/// Rule 1 depends on the environment, and on nothing but the motor.
#[test]
fn a_desktop_image_grants_no_motor() {
    let t = one_row(b"kernel_task", &[cap(CapKind::Endpoint, CapPerms::READ, b"motor.2")]);
    assert_eq!(refusal(&t, &SERVER), None, "a server may hold one");
    assert_eq!(
        refusal(&t, &DESKTOP),
        Some(NeverallowRefusal { rule: rule("desktop-grants-no-motor"), row: 0, kind: CapKind::Endpoint.denial_code(), grant: 0 }),
    );
    // Even an actuation row: the exception of rule 0 is not one of rule 1.
    let t = one_row(b"autorun", &[cap(CapKind::Endpoint, CapPerms::RW, b"motor.0")]);
    assert_eq!(refusal(&t, &SERVER), None);
    assert_eq!(refusal(&t, &DESKTOP).map(|r| r.rule), Some(rule("desktop-grants-no-motor")));
    let t = one_row(b"autorun", &[cap(CapKind::Endpoint, CapPerms::RW, b"pwm.6")]);
    assert_eq!(refusal(&t, &DESKTOP), None, "a PWM channel is not a motor");
}

/// An exception lifts its own rule for its own row and for the grants it
/// lists, nothing wider: each permitted grant passes on that row, a row
/// that merely shares a prefix is refused, the permitted grant does not
/// escape rule 3, and the same row holding any other kind of actuator, or
/// the same kind on another target, is refused.
#[test]
fn an_exception_covers_its_rule_its_row_and_its_grants_only() {
    let r0 = &RULES[rule("actuation-outside-actuation-row") as usize];
    assert!(!r0.exceptions.is_empty());
    let leak = |s: &str| -> &'static [u8] { Box::leak(s.as_bytes().to_vec().into_boxed_slice()) };
    // Every actuator of every kind that is not among a row's permits.
    let actuators: [(CapKind, &'static [u8]); 9] = [
        (CapKind::Endpoint, b"motor.0"), (CapKind::Endpoint, b"motor.1"), (CapKind::Endpoint, b"motor.2"),
        (CapKind::Endpoint, b"pwm.4"), (CapKind::Endpoint, b"pwm.5"), (CapKind::Endpoint, b"pwm.6"),
        (CapKind::Endpoint, b"gpio.20"), (CapKind::Endpoint, b"gpio.21"), (CapKind::Endpoint, b"gpio.22"),
    ];
    for e in r0.exceptions {
        let neverallow::Holder::Row(row) = e.holder else { panic!("rule 0's exceptions are rows") };
        let name = leak(row);
        let other = if row.ends_with(".ELF") { format!("X{}", row) } else { "OTHER.ELF".to_string() };
        let other = leak(&other);
        for p in e.permits {
            let target = leak(p.target);
            let t = one_row(name, &[cap(p.kind, CapPerms::RW, target)]);
            assert_eq!(refusal(&t, &SERVER), None, "{} may hold {:?} {}", row, p.kind, p.target);
            let mut moved = cap(p.kind, CapPerms::RW, target);
            moved.transfer = true;
            assert_eq!(
                refusal(&one_row(name, &[moved]), &SERVER).map(|r| r.rule),
                Some(rule("actuation-grant-not-transferable")),
                "{}: the exception is rule 0's alone", row,
            );
            // Another ring-3 row, the nearest one the name allows.
            let t = one_row(other, &[cap(p.kind, CapPerms::RW, target)]);
            assert_eq!(refusal(&t, &SERVER).map(|r| r.rule), Some(0), "a row beside {}", row);
        }
        // Every actuator the row is not permitted is refused, and the
        // refusal names the grant (after a permitted one).
        for (kind, target) in actuators {
            let permitted = e.permits.iter().any(|p| p.kind == kind && p.target.as_bytes() == target);
            let first = e.permits[0];
            let t = one_row(name, &[cap(first.kind, CapPerms::RW, leak(first.target)), cap(kind, CapPerms::RW, target)]);
            let want = (!permitted).then_some(NeverallowRefusal { rule: 0, row: 0, kind: kind.denial_code(), grant: 1 });
            assert_eq!(refusal(&t, &SERVER), want, "{} holding {:?} {}", row, kind, String::from_utf8_lossy(target));
        }
    }
}

/// The three names the table lists are each narrow, spelled out: a motor
/// on the buzzer driver, the buzzer on the flight tool, a second motor on
/// the flight tool and the buzzer's channel on autorun are all refused.
#[test]
fn the_listed_rows_hold_only_their_own_actuators() {
    for (row, kind, target, refused) in [
        (&b"BUZZDRV.ELF"[..], CapKind::Endpoint, &b"pwm.5"[..], false),
        (b"BUZZDRV.ELF", CapKind::Endpoint, b"motor.0", true),
        (b"BUZZDRV.ELF", CapKind::Endpoint, b"pwm.4", true),
        (b"BUZZDRV.ELF", CapKind::Endpoint, b"gpio.20", true),
        (b"FLIGHT.ELF", CapKind::Endpoint, b"motor.1", false),
        (b"FLIGHT.ELF", CapKind::Endpoint, b"motor.2", true),
        (b"FLIGHT.ELF", CapKind::Endpoint, b"pwm.5", true),
        (b"autorun", CapKind::Endpoint, b"gpio.22", false),
        (b"autorun", CapKind::Endpoint, b"gpio.20", true),
        (b"autorun", CapKind::Endpoint, b"pwm.4", true),
        (b"autorun", CapKind::Endpoint, b"pwm.5", true),
        (b"autorun", CapKind::Endpoint, b"motor.2", true),
    ] {
        let t = one_row(row, &[cap(kind, CapPerms::RW, target)]);
        let want = refused.then_some(NeverallowRefusal { rule: 0, row: 0, kind: kind.denial_code(), grant: 0 });
        assert_eq!(
            refusal(&t, &SERVER), want,
            "{} holding {:?} {}", String::from_utf8_lossy(row), kind, String::from_utf8_lossy(target),
        );
    }
}

/// **The kernel's record objects go to their designated rows only:** the
/// record region and its page to the log sink, the security ring alone to
/// the decision server. A package row, or a designated row asking for the
/// other's object, is refused, by admission too and by the always-on rules
/// alone; another memory object is no business of the rule.
///
/// **Canary** `record-objects-any-row-canary`: the rule finds nothing, and
/// a package row holding `klog.ring` is accepted.
#[test]
fn the_record_objects_go_to_their_designated_rows_only() {
    let r = rule("record-objects-designated-rows");
    let view = CapPerms::READ.union(CapPerms::MAP);
    let rwm = view.union(CapPerms::WRITE);
    let refused = |name: &'static [u8], caps: &[CapSpec<'static>]| refusal(&one_row(name, caps), &SERVER);
    let want = |grant: u16| Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::MemObj.denial_code(), grant });
    for (perms, target) in [(view, &b"klog.ring"[..]), (rwm, b"klog.ack"), (view, b"klog.sec")] {
        assert_eq!(refused(b"APP.PKG", &[cap(CapKind::MemObj, perms, target)]), want(0), "a package row: {target:?}");
    }
    assert_eq!(refused(b"LOGD.ELF", &[cap(CapKind::MemObj, view, b"klog.ring"), cap(CapKind::MemObj, rwm, b"klog.ack")]), None);
    assert_eq!(refused(b"LOGD.ELF", &[cap(CapKind::MemObj, view, b"klog.ring"), cap(CapKind::MemObj, view, b"klog.sec")]), want(1));
    assert_eq!(refused(b"DECISD.ELF", &[cap(CapKind::MemObj, view, b"klog.sec")]), None);
    assert_eq!(refused(b"DECISD.ELF", &[cap(CapKind::MemObj, view, b"klog.sec"), cap(CapKind::MemObj, view, b"klog.ring")]), want(1));
    assert_eq!(refused(b"APP.PKG", &[cap(CapKind::MemObj, view, b"inspect.public")]), None, "another object");
    assert_eq!(refused(b"APP.PKG", &[cap(CapKind::Endpoint, view, b"klog.ring")]), None, "another kind");

    let mut t = default_minimal();
    let row = t.tasks_len() as u16;
    t.push_task(MaybeStr::from_bytes(b"APP.PKG"), MaybeStr::from_bytes(b"best_effort"), 0, &[cap(CapKind::MemObj, view, b"klog.ring")]).unwrap();
    let err = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: r, row, kind: CapKind::MemObj.denial_code(), grant: 0 }));
    assert_eq!(t.admission_check(), err);
    assert_eq!(t.neverallow_admission(&SERVER, false), err, "an always-on rule");
}

/// **The input regions go to their designated rows only:** the console's ring
/// to the terminal server, the focus page (the focus word and the stream the
/// input server takes for the drivers') to the input server. The terminal server
/// asking for the focus page, a package row asking for either, and the input
/// server asking for the console's ring are refused, by admission too and by the
/// always-on rules alone; another object or kind is no business of the rule.
///
/// **Canary** `input-regions-any-row-canary`: the rule finds nothing, and the
/// terminal server holding `input.focus` is accepted.
#[test]
fn stream_page_is_inputds_alone() {
    let r = rule("input-regions-designated-rows");
    let rwm = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP);
    let (focus, events) = (cap(CapKind::MemObj, rwm, b"input.focus"), cap(CapKind::MemObj, rwm, b"input.events"));
    let refused = |name: &'static [u8], caps: &[CapSpec<'static>]| refusal(&one_row(name, caps), &SERVER);
    let want = |grant: u16| Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::MemObj.denial_code(), grant });
    assert_eq!(refused(b"TERMD.ELF", &[focus]), want(0), "the console forges the stream");
    assert_eq!(refused(b"APP.PKG", &[focus]), want(0), "a package row");
    assert_eq!(refused(b"APP.PKG", &[events]), want(0), "a package row");
    assert_eq!(refused(b"INPUTD.ELF", &[events]), want(0), "the input server maps no ring of the console's");
    assert_eq!(refused(b"INPUTD.ELF", &[focus]), None);
    assert_eq!(refused(b"TERMD.ELF", &[events]), None);
    assert_eq!(refused(b"TERMD.ELF", &[events, focus]), want(1), "the second grant is the one refused");
    assert_eq!(refused(b"APP.PKG", &[cap(CapKind::MemObj, rwm, b"console.screen")]), None, "another object");
    assert_eq!(refused(b"APP.PKG", &[cap(CapKind::Endpoint, rwm, b"input.focus")]), None, "another kind");

    assert_eq!(default_minimal().admission_check(), Ok(()));
    let mut t = default_minimal();
    let row = t.tasks_len() as u16;
    t.push_task(MaybeStr::from_bytes(b"APP.PKG"), MaybeStr::from_bytes(b"best_effort"), 0, &[focus]).unwrap();
    let err = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: r, row, kind: CapKind::MemObj.denial_code(), grant: 0 }));
    assert_eq!(t.admission_check(), err);
    assert_eq!(t.neverallow_admission(&SERVER, false), err, "an always-on rule");
}

/// **A row that acts as an agent needs an egress limit:** an `[envelope.NAME]`
/// row of kind `egress` for its class at a level below `full`, since a class
/// with no row, or one at `full`, lets the effect gate pass the agent's first
/// packet off the node. The principal is the row's own or, when it names none,
/// its class's. Another kind of envelope, another class's row and a row that
/// acts as a user need nothing.
///
/// **Canary** `agent-envelope-canary`: the rule finds nothing, and an agent row
/// with no envelope is accepted.
#[test]
fn agent_row_needs_envelope() {
    use crate::topo_rows::parse_with;
    let id = rule("agent-row-needs-egress-limit");
    let sched = "[class.agents]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\nprincipal = \"agent\"\n[class.plain]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";
    let found = |row: &str, envelope: &str| {
        let caps = format!("format = 1\n[task.A.ELF]\n{row}caps = []\n{envelope}");
        let (t, r) = parse_with(sched, &caps);
        assert_eq!(r, Ok(()), "{caps}");
        neverallow::check_always(&t, &SERVER).err().map(|r| (r.rule, r.row))
    };
    let env = |kind: &str, class: &str, level: &str| format!("[envelope.e]\nkind = \"{kind}\"\nclass = \"{class}\"\nlevel = \"{level}\"\n");
    let own = "class = \"plain\"\nprincipal = \"agent\"\n";
    assert_eq!(found(own, ""), Some((id, 0)), "no envelope row");
    assert_eq!(found(own, &env("egress", "plain", "full")), Some((id, 0)), "a row at full limits nothing");
    assert_eq!(found(own, &env("ota", "plain", "contained")), Some((id, 0)), "another kind");
    assert_eq!(found(own, &env("egress", "agents", "contained")), Some((id, 0)), "another class's row");
    for level in ["cautious", "slow", "contained"] {
        assert_eq!(found(own, &env("egress", "plain", level)), None, "{level}");
    }
    assert_eq!(found("class = \"agents\"\n", ""), Some((id, 0)), "the class's principal");
    assert_eq!(found("class = \"agents\"\n", &env("egress", "agents", "slow")), None);
    assert_eq!(found("class = \"agents\"\nprincipal = \"user\"\n", ""), None, "the row's word wins");
    assert_eq!(found("class = \"plain\"\nprincipal = \"user\"\n", ""), None);
    assert_eq!(found("class = \"plain\"\n", ""), None);

    let caps = format!("format = 1\n[task.A.ELF]\n{own}caps = []\n");
    let (t, _) = parse_with(sched, &caps);
    assert_eq!(
        t.neverallow_admission(&SERVER, false),
        Err(AdmissionError::Neverallow(NeverallowRefusal { rule: id, row: 0, kind: CapKind::Null.denial_code(), grant: 0 })),
        "an always-on rule"
    );
    assert_eq!(default_minimal().admission_check(), Ok(()));
}

/// **Only the decision server, the named readers and the auditor role
/// hold a right on the decision server's endpoint or its proxy:** a
/// package row calling it is refused, by admission too and by the
/// always-on rules alone; a named reader asking for another's grant is refused; the
/// built-in topology passes. An auditor row is excused only with AUDIT.
///
/// **Canary** `decision-readers-any-row-canary`: the rule finds nothing,
/// and the package row is accepted.
#[test]
fn only_readers_call_the_decisions() {
    let r = rule("decision-records-readers");
    let call = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.decisions");
    let proxy = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.rpc-decisions");
    let want = |grant: u16| Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::Endpoint.denial_code(), grant });
    let refused = |name: &'static [u8], caps: &[CapSpec<'static>]| refusal(&one_row(name, caps), &SERVER);
    assert_eq!(refused(b"APP.PKG", &[call]), want(0), "a package row");
    assert_eq!(refused(b"APP.PKG", &[proxy]), want(0), "the proxy reads the peer's");
    for name in [&b"WHY.ELF"[..], b"COMPSRV.ELF", b"MCPD.ELF", b"ZENOHD.ELF", b"RPCSRV.ELF"] {
        assert_eq!(refused(name, &[call]), None, "{:?}", core::str::from_utf8(name));
    }
    assert_eq!(refused(b"COMPSRV.ELF", &[call, proxy]), want(1), "the panel reads this node's only");
    assert_eq!(refused(b"APP.PKG", &[cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.names")]), None, "another endpoint");
    let mut a = one_row(b"VENDOR.ELF", &[call]);
    a.set_last_task_auditor(true);
    assert_eq!(refusal(&a, &SERVER), if azos_limits::AUDIT { None } else { want(0) }, "an auditor");

    assert_eq!(default_minimal().admission_check(), Ok(()));
    let mut t = default_minimal();
    let row = t.tasks_len() as u16;
    t.push_task(MaybeStr::from_bytes(b"APP.PKG"), MaybeStr::from_bytes(b"best_effort"), 0, &[call]).unwrap();
    let err = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: r, row, kind: CapKind::Endpoint.denial_code(), grant: 0 }));
    assert_eq!(t.admission_check(), err);
    assert_eq!(t.neverallow_admission(&SERVER, false), err, "an always-on rule");
}

/// **Only the tracing tool reads a trace past its own Domain's:** the machine's, or another row's, by any right, is refused to
/// every other row, by admission and by the always-on rules alone. A row's own name is refused too: another user's Domain can run
/// the same row. The built-in topology passes.
///
/// Mutant `trace-any-row`.
#[test]
fn trace_grants_are_named() {
    let r = rule("trace-readers");
    let log = |perms, target: &'static [u8]| cap(CapKind::Log, perms, target);
    let want = Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::Log.denial_code(), grant: 0 });
    let refused = |name: &'static [u8], c| refusal(&one_row(name, &[c]), &SERVER);
    for perms in [CapPerms::READ, CapPerms::WRITE, CapPerms::RW] {
        for target in [&b"trace"[..], b"trace.LOGD.ELF", b"trace.APP.PKG"] {
            assert_eq!(refused(b"APP.PKG", log(perms, target)), want, "{perms:?} {:?}", core::str::from_utf8(target));
        }
        assert_eq!(refused(b"APP.PKG", log(perms, b"trace.self")), None);
        assert_eq!(refused(b"TRACECTL.ELF", log(perms, b"trace")), None);
    }
    assert_eq!(refused(b"TRACECTL.ELF", log(CapPerms::READ, b"trace.LOGD.ELF")), want, "the exception is one grant");

    let mut t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks_len() as u16;
    t.push_task(MaybeStr::from_bytes(b"APP.PKG"), MaybeStr::from_bytes(b"best_effort"), 0, &[log(CapPerms::READ, b"trace")]).unwrap();
    let err = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: r, row, kind: CapKind::Log.denial_code(), grant: 0 }));
    assert_eq!(t.admission_check(), err);
    assert_eq!(t.neverallow_admission(&SERVER, false), err, "an always-on rule");
}

/// **Only the rows the table names hold the root directory:** another row that asks for it is refused, by admission and by the
/// always-on rules alone, however many slashes spell it. A folder below it is no matter of this rule.
///
/// Mutants `root-rule-not-always`, `root-rule-one-spelling`.
#[test]
fn only_named_rows_hold_root() {
    let want = Some(NeverallowRefusal { rule: rule("root-directory-named-rows"), row: 0, kind: CapKind::Node.denial_code(), grant: 1 });
    let held = |row: &'static [u8], perms, target: &'static [u8]| {
        let t = one_row(row, &[cap(CapKind::Node, CapPerms::READ, b"/fat"), cap(CapKind::Node, perms, target)]);
        (refusal(&t, &SERVER), neverallow::check_always(&t, &SERVER).err())
    };
    for row in [&b"APP.PKG"[..], b"AZPKG.ELF", b"COMPCLI.ELF", b"SSHD.ELF", b"CAT.ELF", b"UUTILS.ELF"] {
        for perms in [CapPerms::READ, CapPerms::RW] {
            for target in [&b"/"[..], b"//"] {
                assert_eq!(held(row, perms, target), (want, want), "{perms:?}");
            }
        }
        assert_eq!(held(row, CapPerms::READ, b"/usb"), (None, None));
    }
    assert_eq!(held(b"SH.ELF", CapPerms::READ, b"/"), (None, None));
    assert_eq!(held(b"SH.ELF", CapPerms::READ, b"//"), (want, want), "the exception is one grant");
}

/// **Only the rows that ask an administrator about a USB device hold the view that names them:** another row that asks for it is
/// refused, by admission and by the always-on rules alone. The public tree, which names none, is no matter of this rule.
///
/// **Canary** `usb-names-any-row-canary`: the rule finds nothing.
#[test]
fn usb_names_go_to_named_rows() {
    let r = rule("usb-names-named-rows");
    let view = CapPerms::READ.union(CapPerms::MAP);
    let held = |row: &'static [u8], kind, target: &'static [u8]| {
        let t = one_row(row, &[cap(kind, view, target)]);
        (refusal(&t, &SERVER), neverallow::check_always(&t, &SERVER).err())
    };
    let want = Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::MemObj.denial_code(), grant: 0 });
    for row in [&b"APP.PKG"[..], b"TOOLBOX.ELF", b"SH.ELF", b"WHY.ELF", b"autorun"] {
        assert_eq!(held(row, CapKind::MemObj, b"inspect.usb"), (want, want), "{}", String::from_utf8_lossy(row));
    }
    for row in [&b"TERMD.ELF"[..], b"LOGIND.ELF", b"SSHD.ELF"] {
        assert_eq!(held(row, CapKind::MemObj, b"inspect.usb"), (None, None), "{}", String::from_utf8_lossy(row));
    }
    assert_eq!(held(b"APP.PKG", CapKind::MemObj, b"inspect.public"), (None, None), "another object");

    let mut t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks_len() as u16;
    t.push_task(MaybeStr::from_bytes(b"APP.PKG"), MaybeStr::from_bytes(b"best_effort"), 0, &[cap(CapKind::MemObj, view, b"inspect.usb")]).unwrap();
    let err = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: r, row, kind: CapKind::MemObj.denial_code(), grant: 0 }));
    assert_eq!(t.admission_check(), err);
    assert_eq!(t.neverallow_admission(&SERVER, false), err, "an always-on rule");
}

/// The table excuses the rows of the built-in topology that hold the root directory, and no row that no longer does.
///
/// Mutants `azpkg-row-reads-everything`, `root-exception-misplaced`.
#[test]
fn excused_rows_hold_the_root() {
    let named: Vec<&str> = RULES[rule("root-directory-named-rows") as usize].exceptions.iter().map(|e| e.holder.name()).collect();
    let topo = default_minimal();
    for row in topo.tasks() {
        let holds = topo.caps_of(row).iter().any(|c| c.kind == CapKind::Node && c.target.as_bytes() == b"/");
        assert_eq!(holds, named.contains(&row.name.as_str()), "{}", row.name.as_str());
    }
}

/// **The SSH server starts neither the shell nor the login service:** a signed topology that grants its row either is refused at
/// admission, also by the always-on rules alone. Another row may hold them, and the server's row what else it is given.
///
/// Mutants `ssh-row-starts-a-shell`, `ssh-row-starts-the-login-service`.
#[test]
fn ssh_row_starts_no_shell() {
    use azos_topology::{parse_caps, parser::CAPS_FORMAT_MINOR};
    let r = rule("ssh-row-starts-no-shell");
    let signed = |row: &str, image: &str| {
        let text = format!(
            "format = \"1.{CAPS_FORMAT_MINOR}\"\n[task.{row}]\ncaps = [ {{ kind = \"node\", target = \"TOOLBOX.ELF\", perm = \"x\" }}, {{ kind = \"node\", target = \"{image}\", perm = \"x\" }} ]\n"
        );
        let mut t = Box::new(Topology::empty());
        parse_caps(text.as_bytes(), &mut t).unwrap();
        assert!(t.parsed() && t.tasks_len() == 1 && t.caps_of(&t.tasks()[0]).len() == 2);
        (refusal(&t, &SERVER), neverallow::check_always(&t, &SERVER).err())
    };
    let want = Some(NeverallowRefusal { rule: r, row: 0, kind: CapKind::Node.denial_code(), grant: 1 });
    for image in ["SH.ELF", "LOGIND.ELF"] {
        assert_eq!(signed("SSHD.ELF", image), (want, want), "{image}");
        assert_eq!(signed("OTHER.ELF", image), (None, None), "{image} in another row");
    }
    for image in ["CAT.ELF", "POWER.ELF"] {
        assert_eq!(signed("SSHD.ELF", image), (None, None), "{image}");
    }

    let mut t = Box::new(Topology::empty());
    t.push_task(MaybeStr::from_bytes(b"SSHD.ELF"), MaybeStr::from_bytes(b"best_effort"), 0, &[cap(CapKind::Node, CapPerms::EXEC, b"SH.ELF")]).unwrap();
    let err = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: r, row: 0, kind: CapKind::Node.denial_code(), grant: 0 }));
    assert_eq!((t.neverallow_admission(&SERVER, true), t.neverallow_admission(&SERVER, false)), (err, err));
}

/// `admission_check` is where a topology is refused, with the refusal the
/// kernel records, and it applies every rule, not only the always-on ones.
///
/// **Canary.** `admission-flag-canary`: admission applies the always-on rules only.
#[test]
fn admission_check_refuses_a_row_a_rule_forbids() {
    let mut t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks_len() as u16;
    t.push_task(
        MaybeStr::from_bytes(b"STRANGER.ELF"),
        MaybeStr::from_bytes(b"best_effort"),
        0,
        &[cap(CapKind::Endpoint, CapPerms::RW, b"pwm.6")],
    )
    .unwrap();
    assert!(!RULES[0].always, "the rule this test breaks is not an always-on one");
    let want = Err(AdmissionError::Neverallow(NeverallowRefusal { rule: 0, row, kind: CapKind::Endpoint.denial_code(), grant: 0 }));
    assert_eq!(t.admission_check(), want);
    assert_eq!(refusal(&t, &SERVER).map(|r| (r.rule, r.row)), Some((0, row)));
}

/// The right to ask for a whole disk is the installer's: any other row that holds it, a package's too, is refused, also by the always-on rules alone.
///
/// **Canary** `install-target-any-row-canary`: the rule finds nothing.
#[test]
fn install_target_is_the_installers() {
    let ask = cap(CapKind::Endpoint, CapPerms::RW, b"block.install_target");
    let want = Some(NeverallowRefusal { rule: rule("install-target-installer-only"), row: 0, kind: CapKind::Endpoint.denial_code(), grant: 0 });
    assert_eq!(refusal(&one_row(b"APP.PKG", &[ask]), &SERVER), want);
    assert_eq!(refusal(&one_row(b"INSTALL.ELF", &[ask]), &SERVER), None);
    assert_eq!(refusal(&one_row(b"autorun", &[ask]), &SERVER).is_none(), cfg!(feature = "disk-install-row"));
    let part = cap(CapKind::Endpoint, CapPerms::RW, b"block.gpt.c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    assert_eq!(refusal(&one_row(b"APP.PKG", &[part]), &SERVER), None, "a partition by its GUID");
}
