// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Who may start the administrator's tools over SSH (`administrator_check` in crates/core/syscall/src/exec_grant.rs).

use super::first_user::{give, key_of, with_alice};
use super::login_proof::ssh_key as public;
use super::*;
use azos_decision::numbers::{exec_site, ExecBasis, ExecSite, LoginMethod, LoginWhy};
use azos_abi::ushell::{SPAWN_F_DIE_WITH_PARENT, SPAWN_F_USER};
use azos_sched::domain::LoginGrant;
use crate::exec_grant::{Asked, OverSsh};
use azos_abi::ssh_orders::Options;
use azos_sched::domain::LoginOrigin;
use azos_sched::seed_row::{shim_bind_row, shim_unbind_row};

type Rows<'a> = &'a [azos_topology::types::LoginSpec<'a>];

const TOOLS: [&str; 3] = ["POWER.ELF", "OTA.ELF", "AZPKG.ELF"];
const DIGEST: [u8; 32] = [0x5D; 32];

/// The shell's row is row 0, the one a task nobody bound counts as seeded from.
fn topology() -> Box<azos_topology::Topology<'static>> {
    let mut topo = Box::new(azos_topology::Topology::empty());
    azos_topology::parse_caps(b"format = 1\n[task.SH.ELF]\ncaps = []\n[task.SSHD.ELF]\ncaps = []\n", &mut topo).expect("CAPS");
    topo
}

/// A task of the SSH server.
fn server(topo: &azos_topology::Topology<'_>, slot: usize) -> Holder {
    let h = Holder::new(0, IMAGE_X, slot, CapPerms::READ.union(CapPerms::WRITE), wire::SSH_OPS);
    shim_bind_row(h.tid, topo.tasks().iter().position(|t| t.name.as_bytes() == b"SSHD.ELF").expect("the row"));
    h
}

/// Alice is a user and bob an administrator.
fn users() -> [azos_topology::types::LoginSpec<'static>; 2] {
    let mut rows = table();
    rows[1].admin = true;
    rows
}

fn arm(rows: Rows<'_>, tid: u32, who: &[u8]) -> Out<u64> {
    azos_sched::set_current_task_tid(tid);
    crate::keys::grant_in(Some(rows), tid, &name(who))
}

const FLAGS: u32 = SPAWN_F_USER | SPAWN_F_DIE_WITH_PARENT;

/// The command line as a request carries it, and how many words it has.
fn argv(line: &str) -> (Vec<u8>, u32) {
    let words = line.split(' ').filter(|w| !w.is_empty());
    (words.clone().flat_map(|w| w.bytes().chain([0])).collect(), words.count() as u32)
}

const KEY_ALONE: Options = Options { passphrase: false, remove: false, admit: false };

fn on(tools: bool) -> OverSsh {
    OverSsh { tools, orders: KEY_ALONE }
}

/// An order each tool takes.
fn order_of(image: &str) -> &'static str {
    match image {
        "POWER.ELF" => "power shutdown",
        "OTA.ELF" => "ota status",
        "AZPKG.ELF" => "azpkg list",
        _ => "ls",
    }
}

fn spawn(tools: bool, topo: &azos_topology::Topology<'_>, rows: Rows<'_>, tid: u32, session: Option<LoginGrant>, image: &str) -> Result<(), ExecBasis> {
    let (argv, argc) = argv(order_of(image));
    crate::exec_grant::administrator_check(on(tools), Some(topo), Some(rows), tid, session, &Asked { image, digest: &DIGEST, argv: &argv, argc, flags: FLAGS }).map(|_| ()).map_err(|r| r.basis)
}

const REFUSED: Result<(), ExecBasis> = Err(ExecBasis::NotAdministrator);

/// Mutants `ssh-admin-any-user`, `ssh-admin-package-tool-free`.
#[test]
fn only_administrator_starts_ssh_tools() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    for (sid, who, may) in [(1u8, &b"alice"[..], REFUSED), (2, &b"bob"[..], Ok(()))] {
        assert_eq!(admit_by_key(&rows, ssh.tid, who, sid), Out::ok(()));
        for image in TOOLS {
            assert!(arm(&rows, ssh.tid, who).is_ok());
            let mark = azos_decision::total();
            let session = crate::exec_grant::take_session(ssh.tid).ok();
            assert_eq!(spawn(true, &topo, &rows, ssh.tid, session, image), may, "{image}");
            let mut said = Vec::new();
            azos_decision::for_each(|r| if r.rule == Rule::ExecGrant as u8 && r.seq > mark { said.push((r.verdict, r.subject, r.n)) });
            let refusal = (REFUSE, ssh.tid, [0x5D5D_5D5D_5D5D_5D5D, ExecBasis::NotAdministrator.code(), exec_site(ExecSite::SpawnEx, Some(sid.into()))]);
            assert_eq!(said, if may.is_ok() { vec![] } else { vec![refusal] }, "{image}");
        }
        assert_eq!(spawn(true, &topo, &rows, ssh.tid, None, "TOOLBOX.ELF"), Ok(()), "the other tools ask no more than their grant");
    }
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// Mutant `ssh-admin-grant-not-asked`.
#[test]
fn a_grant_starts_one_tool() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    let session = crate::exec_grant::take_session(ssh.tid).ok();
    assert_eq!(spawn(true, &topo, &rows, ssh.tid, session, "POWER.ELF"), Ok(()));
    assert_eq!(crate::exec_grant::take_session(ssh.tid).map_err(|r| r.basis), Err(ExecBasis::NoGrant), "it is spent");
    assert_eq!(spawn(true, &topo, &rows, ssh.tid, None, "POWER.ELF"), REFUSED, "nor does a start that names no session go on");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// The server's code is somebody else's: it holds every launch grant and calls what its row lets it, in any order.
#[test]
fn stolen_server_starts_no_tool() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    let nothing_starts = |why: &str| {
        let session = crate::exec_grant::take_session(ssh.tid).ok();
        for image in TOOLS {
            assert_eq!(spawn(true, &topo, &rows, ssh.tid, session, image), REFUSED, "{why}: {image}");
        }
    };
    assert_eq!(arm(&rows, ssh.tid, b"bob"), Out::err(outcome::DENIED), "nobody came in");
    nothing_starts("nobody came in");
    let report = |who: &[u8]| crate::keys::report_in(Some(&rows), ssh.tid, wire::report_kind::KEY, true, 0, 0, &name(who));
    assert_eq!(report(b"bob"), Out::err(outcome::DENIED), "its word is no signature");
    assert_eq!(arm(&rows, ssh.tid, b"bob"), Out::err(outcome::DENIED));
    nothing_starts("a login it made up");
    assert_eq!(admit_by_key(&rows, ssh.tid, b"alice", 1), Out::ok(()));
    assert_eq!(arm(&rows, ssh.tid, b"bob"), Out::err(outcome::DENIED), "alice's session is not bob's");
    assert!(arm(&rows, ssh.tid, b"alice").is_ok());
    nothing_starts("a plain user's session");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// Mutant `ssh-admin-option-ignored`.
#[test]
fn tools_need_option_and_administrator() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    let session = crate::exec_grant::take_session(ssh.tid).ok();
    assert!(session.is_some());
    for image in TOOLS {
        assert_eq!(spawn(false, &topo, &rows, ssh.tid, session, image), REFUSED, "a row that holds the launch grant is not the option");
        assert_eq!(spawn(true, &topo, &table(), ssh.tid, session, image), REFUSED, "bob is an administrator no more");
        assert_eq!(spawn(true, &topo, &rows, ssh.tid, session, image), Ok(()));
    }
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// The server serves each connection in a thread, which has no row of its own. Mutants `ssh-admin-thread-free`, `ssh-admin-no-row-free`.
#[test]
fn server_threads_asked_console_not() {
    let _g = serial();
    reset();
    let (topo, rows) = (topology(), users());
    let (ssh, thread) = (server(&topo, 44), Holder::new(0, IMAGE_X, 45, CapPerms::READ, wire::SSH_OPS));
    for image in TOOLS {
        assert_eq!(spawn(false, &topo, &rows, thread.tid, None, image), Ok(()), "a program of the shell's row");
    }
    azos_sched::group::shim_set_member(45, ssh.tid);
    azos_sched::group::shim_set_member_tid(thread.tid);
    for image in TOOLS {
        assert_eq!(spawn(true, &topo, &rows, thread.tid, None, image), REFUSED);
    }
    azos_sched::group::shim_reset();
    let asked = Asked { image: "POWER.ELF", digest: &DIGEST, argv: b"power\0shutdown\0", argc: 2, flags: FLAGS };
    let unknown = crate::exec_grant::administrator_check(on(true), None, Some(&rows), thread.tid, None, &asked);
    assert_eq!(unknown.map(|_| ()).map_err(|r| r.basis), REFUSED, "a task of no known row");
    shim_unbind_row(ssh.tid);
    drop((ssh, thread));
    tidy();
}

/// The first user came in over SSH, with the key set at the console.
fn first_user_came_in() -> Holder {
    let h = with_alice();
    shim_bind_row(h.tid, 1);
    assert_eq!(give(&h, &public(b"alice")), Out::ok(()));
    assert_eq!(admit_by_key(&[], h.tid, b"alice", 1), Out::ok(()));
    assert_eq!(arm(&[], h.tid, b"alice"), Out::ok(1));
    h
}

/// The user the device made is its administrator while no row lists anybody.
#[test]
fn first_user_runs_the_tools() {
    let _g = serial();
    let h = first_user_came_in();
    let topo = topology();
    let session = crate::exec_grant::take_session(h.tid).ok();
    assert!(session.is_some_and(|s| s.origin == azos_sched::domain::LoginOrigin::Ssh));
    assert_eq!(spawn(true, &topo, &[], h.tid, session, "OTA.ELF"), Ok(()));
    assert_eq!(spawn(true, &topo, &users()[1..], h.tid, session, "OTA.ELF"), REFUSED, "signed rows say who administers");
    shim_unbind_row(h.tid);
    at_second(0);
    tidy();
}

/// **A key that is replaced or taken away after the grant was armed starts nothing.** The console changes it from another task.
///
/// Mutant `ssh-admin-key-gone`.
#[test]
fn changed_key_starts_no_tool() {
    let _g = serial();
    let topo = topology();
    for after in [key_of(2), [0; 32]] {
        let h = first_user_came_in();
        let console = Holder::new(0, IMAGE_X, 45, CapPerms::EXEC, 0);
        assert_eq!(give(&console, &after), Out::ok(()));
        let session = crate::exec_grant::take_session(h.tid).ok();
        assert!(session.is_some(), "the grant is still there");
        for image in TOOLS {
            assert_eq!(spawn(true, &topo, &[], h.tid, session, image), REFUSED, "{image}");
        }
        shim_unbind_row(h.tid);
        at_second(0);
        tidy();
    }
}

/// **An administrator gives the orders the kernel lists, and no other: the server's own check of them is not what holds.**
///
/// Mutants `ssh-order-not-asked`, `ssh-order-none-given`, `ssh-order-more-words`, `ssh-order-suspend`, `ssh-order-remove`,
/// `ssh-order-outlives-the-connection`.
#[test]
fn administrator_gives_only_listed_orders() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    let session = crate::exec_grant::take_session(ssh.tid).ok();
    let ask = |image: &str, line: &str, flags: u32| {
        let (argv, argc) = argv(line);
        let asked = Asked { image, digest: &DIGEST, argv: &argv, argc, flags };
        crate::exec_grant::administrator_check(on(true), Some(&topo), Some(&rows), ssh.tid, session, &asked).map(|_| ()).map_err(|r| r.basis)
    };
    let taken: [(&str, &[&str]); 3] = [
        ("POWER.ELF", &["power shutdown", "power reboot"]),
        ("OTA.ELF", &["ota status", "ota rollback", "ota switch"]),
        ("AZPKG.ELF", &["azpkg install A.AZP", "azpkg update B.AZU", "azpkg fetch", "azpkg fetch-update", "azpkg upgrade", "azpkg upgrade --all",
            "azpkg list", "azpkg outdated"]),
    ];
    let refused: [(&str, &[&str]); 3] = [
        ("POWER.ELF", &["", "power", "power suspend", "power serve", "power apply", "power cpu 1 offline", "power sched_hz 10", "power shutdown now",
            "shutdown", "power shutdown now and then"]),
        ("OTA.ELF", &["", "ota", "ota status now", "ota stage"]),
        ("AZPKG.ELF", &["", "azpkg", "azpkg remove A.AZP", "azpkg remove", "azpkg install", "azpkg install A.AZP B.AZP", "azpkg list all", "azpkg admit A.AZP"]),
    ];
    for (image, line) in taken.iter().flat_map(|(image, lines)| lines.iter().map(move |l| (*image, *l))) {
        assert_eq!(ask(image, line, FLAGS), Ok(()), "{line}");
        assert_eq!(ask(image, line, SPAWN_F_USER), Err(ExecBasis::OrderRefused), "{line}, to outlive the connection");
    }
    for (image, line) in refused.iter().flat_map(|(image, lines)| lines.iter().map(move |l| (*image, *l))) {
        assert_eq!(ask(image, line, FLAGS), Err(ExecBasis::OrderRefused), "{image}: {line}");
    }
    assert_eq!(ask("TOOLBOX.ELF", "", 0), Ok(()), "the other tools take what they are given");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// **The record of a start says which `[login.NAME]` row asked, admitted or refused, and that it is one: 0 is the first user, not nobody.**
///
/// Mutants `ssh-admin-row-not-said`, `ssh-admin-refused-row-not-said`, `ssh-admin-row-not-marked`.
#[test]
fn the_record_says_which_administrator() {
    let _g = serial();
    let topo = topology();
    let grant = azos_ipc::launch_cap::launch_resource(b"POWER.ELF").unwrap();
    let said = |tid: u32, rows: Rows<'_>, session: Option<LoginGrant>, line: &str| {
        let ((argv, argc), mark) = (argv(line), azos_decision::total());
        let asked = Asked { image: "POWER.ELF", digest: &DIGEST, argv: &argv, argc, flags: FLAGS };
        let _ = crate::exec_grant::admit_in(on(true), Some(&topo), Some(rows), tid, grant, session, &asked);
        let mut said = Vec::new();
        azos_decision::for_each(|r| if r.rule == Rule::ExecGrant as u8 && r.subject == tid && r.seq > mark { said.push((r.verdict, r.n[1], r.n[2])) });
        said
    };
    let (image, order, nobody) = (ExecBasis::Image.code(), ExecBasis::OrderRefused.code(), ExecBasis::NotAdministrator.code());
    let by = |row: u32| (1 + u64::from(row)) << 32 | ExecSite::SpawnEx.code();

    let h = first_user_came_in();
    let session = crate::exec_grant::take_session(h.tid).ok();
    assert_eq!(said(h.tid, &[], session, "power reboot"), [(ADMIT, image, by(0))], "the first user");
    assert_eq!(said(h.tid, &[], session, "power suspend"), [(REFUSE, order, by(0))]);
    assert_eq!(said(h.tid, &[], None, "power reboot"), [(REFUSE, nobody, ExecSite::SpawnEx.code())], "nobody is named");
    shim_unbind_row(h.tid);
    drop(h);

    reset();
    at_second(100);
    let rows = users();
    let ssh = server(&topo, 44);
    for (sid, who, records) in [
        (1, &b"alice"[..], [(REFUSE, nobody, by(1)), (REFUSE, nobody, by(1))]),
        (2, &b"bob"[..], [(ADMIT, image, by(2)), (REFUSE, order, by(2))]),
    ] {
        assert_eq!(admit_by_key(&rows, ssh.tid, who, sid), Out::ok(()));
        assert!(arm(&rows, ssh.tid, who).is_ok());
        let session = crate::exec_grant::take_session(ssh.tid).ok();
        for (line, record) in ["power reboot", "power suspend"].into_iter().zip(records) {
            assert_eq!(said(ssh.tid, &rows, session, line), [record], "{line}");
        }
    }
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// The image of `line`.
fn image_of(line: &str) -> String {
    line.split(' ').next().unwrap().to_uppercase() + ".ELF"
}

/// What names the order `line`.
fn mark_of(line: &str) -> [u64; 2] {
    let words: Vec<&[u8]> = line.split(' ').skip(1).map(str::as_bytes).collect();
    azos_crypto::keystore::order_mark(image_of(line).as_bytes(), &words)
}

/// The basis of `line`, asked with `session`, in a build with `orders`.
fn judged(orders: Options, topo: &azos_topology::Topology<'_>, rows: Rows<'_>, tid: u32, session: Option<LoginGrant>, line: &str) -> Result<(), ExecBasis> {
    let (argv, argc) = argv(line);
    let image = image_of(line);
    let asked = Asked { image: &image, digest: &DIGEST, argv: &argv, argc, flags: FLAGS };
    crate::exec_grant::administrator_check(OverSsh { tools: true, orders }, Some(topo), Some(rows), tid, session, &asked).map(|_| ()).map_err(|r| r.basis)
}

/// An order that needs the passphrase.
const ORDER: &str = "ota switch";

/// Bob's grant, after the kernel was given the passphrase of `cred` for the order `line`.
fn confirmed(rows: Rows<'_>, tid: u32, cred: u8, line: &str) -> (Out<()>, Option<LoginGrant>) {
    assert!(arm(rows, tid, b"bob").is_ok());
    let answer = crate::keys::confirm_in(true, Some(rows), tid, mark_of(line), &credential(cred));
    (answer, crate::keys::take_grant(tid))
}

/// **With the option, an order that changes what the machine runs needs the passphrase besides the key. The other orders do not, and
/// without the option none does.**
///
/// Mutants `ssh-passphrase-not-needed`, `ssh-passphrase-option-ignored`, `ssh-passphrase-always`, `ssh-passphrase-install-free`,
/// `ssh-passphrase-fetch-free`, `ssh-passphrase-switch-free`.
#[test]
fn changing_orders_need_the_passphrase() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    let by_key = crate::exec_grant::take_session(ssh.tid).ok();
    let changes = ["ota rollback", "ota switch", "azpkg install A.AZP", "azpkg update B.AZU", "azpkg upgrade", "azpkg upgrade --all", "azpkg fetch",
        "azpkg fetch-update"];
    let others = ["power shutdown", "power reboot", "ota status", "azpkg list", "azpkg outdated"];
    let ask = |passphrase, session, line: &str| judged(Options { passphrase, ..KEY_ALONE }, &topo, &rows, ssh.tid, session, line);
    for line in changes {
        let (answer, with_passphrase) = confirmed(&rows, ssh.tid, 0xB2, line);
        assert_eq!((answer, with_passphrase.map(|g| (g.root, g.origin))), (Out::ok(()), Some((2, LoginOrigin::SshConfirmed(mark_of(line))))));
        assert_eq!(ask(true, by_key, line), Err(ExecBasis::NoPassphrase), "{line}");
        assert_eq!(ask(true, with_passphrase, line), Ok(()), "{line}");
        assert_eq!(ask(false, by_key, line), Ok(()), "{line}, without the option");
    }
    for line in others {
        assert_eq!(ask(true, by_key, line), Ok(()), "{line}");
    }
    assert_eq!(ask(true, confirmed(&rows, ssh.tid, 0xB2, "power suspend").1, "power suspend"), Err(ExecBasis::OrderRefused), "it brings no other order");
    assert_eq!(ask(true, None, "ota switch"), REFUSED, "nor does the option stand for a login");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// **The passphrase given for one order starts that one: not another that needs it, not the same with another word, and not a second time.**
/// An order the key is enough for starts all the same.
///
/// Mutants `ssh-confirm-any-order`, `ssh-confirm-words-not-marked`.
#[test]
fn confirmation_starts_its_order_alone() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    let with_passphrase = confirmed(&rows, ssh.tid, 0xB2, "azpkg install A.AZP").1;
    let ask = |line: &str| judged(Options { passphrase: true, ..KEY_ALONE }, &topo, &rows, ssh.tid, with_passphrase, line);
    assert_eq!(ask("azpkg install A.AZP"), Ok(()));
    for line in ["azpkg install B.AZP", "azpkg update A.AZP", "azpkg upgrade", "ota switch", "ota rollback"] {
        assert_eq!(ask(line), Err(ExecBasis::NoPassphrase), "{line}");
    }
    assert_eq!(ask("ota status"), Ok(()));
    assert_eq!(crate::exec_grant::take_session(ssh.tid).map_err(|r| r.basis), Err(ExecBasis::NoGrant), "it is spent");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// **A right passphrase arms nothing once the session it was given in is over: the key was changed or taken away meanwhile.**
///
/// Mutant `ssh-confirm-session-gone`.
#[test]
fn confirmation_needs_the_session() {
    let _g = serial();
    for after in [key_of(2), [0; 32]] {
        let h = first_user_came_in();
        let console = Holder::new(0, IMAGE_X, 45, CapPerms::EXEC, 0);
        assert_eq!(give(&console, &after), Out::ok(()));
        let answer = crate::keys::confirm_in(true, Some(&[]), h.tid, mark_of(ORDER), &credential(0xA1));
        assert_eq!(answer, Out::err(outcome::DENIED));
        assert_eq!(crate::keys::take_grant(h.tid), None);
        shim_unbind_row(h.tid);
        at_second(0);
        tidy();
    }
}

/// The `login` records after `mark` of a passphrase asked again: the verdict and the reason.
fn passphrases_said(mark: u64) -> Vec<(u8, u64)> {
    login_records(mark).into_iter().filter(|r| r.2[0] == LoginMethod::PassphraseAgain.code()).map(|r| (r.0, r.2[2])).collect()
}

/// **Only an administrator's own passphrase confirms, once, for a login by key. A wrong one leaves no grant, a right one its record
/// even when no order follows, and the option off tells nobody whether it was right.**
///
/// Mutants `ssh-confirm-wrong-taken`, `ssh-confirm-option-ignored`, `ssh-confirm-unrecorded`, `ssh-confirm-anyone`,
/// `ssh-confirm-console-grant`.
#[test]
fn administrator_confirms_with_passphrase() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    let confirm = |on, cred| crate::keys::confirm_in(on, Some(&rows), ssh.tid, mark_of(ORDER), &credential(cred));
    let spent = |why: &str| assert_eq!(crate::keys::take_grant(ssh.tid), None, "{why}");
    let (wrong, right) = ((REFUSE, LoginWhy::WrongSecret.code()), (ADMIT, LoginWhy::Admitted.code()));

    assert_eq!(confirm(true, 0xB2), Out::err(outcome::DENIED), "nobody came in");
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    let mark = azos_decision::total();
    for cred in [0, 0xA1] {
        assert_eq!(confirmed(&rows, ssh.tid, cred, ORDER), (Out::err(outcome::REFUSED), None));
    }
    assert_eq!(passphrases_said(mark), [wrong, wrong]);
    assert_eq!(confirmed(&rows, ssh.tid, 0xB2, ORDER).0, Out::ok(()));
    assert_eq!(passphrases_said(mark), [wrong, wrong, right], "with no order after it");
    assert_eq!(confirm(true, 0xB2), Out::err(outcome::DENIED), "one grant, one order");

    let mark = azos_decision::total();
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    assert_eq!(confirm(false, 0xB2), Out::err(outcome::UNSUPPORTED));
    spent("a build without the option");
    assert_eq!(login(&rows, ssh.tid, b"bob", &credential(0xB2)), Out::ok(2));
    assert_eq!(confirm(true, 0xB2), Out::err(outcome::DENIED));
    spent("a console login is no login by key");
    assert_eq!(admit_by_key(&rows, ssh.tid, b"alice", 2), Out::ok(()));
    assert!(arm(&rows, ssh.tid, b"alice").is_ok());
    assert_eq!(confirm(true, 0xA1), Out::err(outcome::DENIED), "alice is a user");
    spent("a user");
    assert_eq!(passphrases_said(mark), vec![]);
    let mut said = Vec::new();
    azos_decision::for_each(|r| if r.rule == Rule::ExecGrant as u8 && r.seq > mark { said.push((r.verdict, r.subject, r.n)) });
    assert_eq!(said, [(REFUSE, ssh.tid, [0, ExecBasis::NotAdministrator.code(), exec_site(ExecSite::SpawnEx, Some(1))])]);
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// The wrong ones are counted with those of the answers about a USB device, and lock no console login.
#[test]
fn wrong_confirmations_lock_ssh_alone() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    for _ in 0..MAX_FAILS {
        assert_eq!(confirmed(&rows, ssh.tid, 1, ORDER).0, Out::err(outcome::REFUSED));
    }
    assert_eq!(confirmed(&rows, ssh.tid, 0xB2, ORDER).0, Out::err(outcome::REFUSED), "locked");
    assert!(!crate::keys::proves_owner(Some(&rows), 2, &credential(0xB2)), "for a device's answer too");
    assert_eq!(login(&rows, ssh.tid, b"bob", &credential(0xB2)), Out::ok(2), "the console still opens");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// Mutant `ssh-confirm-right-not-asked`.
#[test]
fn login_confirm_needs_its_right() {
    let _g = serial();
    reset();
    let ro = Holder::new(0, IMAGE_X, 44, CapPerms::READ, wire::SSH_OPS);
    let mark = azos_decision::total();
    assert_eq!(ro.client().login_confirm([0; 2], wire::Credential::none()).unwrap(), Out::err(outcome::DENIED), "READ is not WRITE");
    assert!(azos_decision::total() > mark, "and the refusal is recorded");
    drop(ro);
    let console = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), wire::LOGIN_OPS);
    assert!(console.client().login_confirm([0; 2], wire::Credential::none()).is_err(), "the login service's mask has no such bit");
    drop(console);
    tidy();
}

/// **`azpkg remove` is taken with its option alone, and asks for the passphrase where an install does.**
///
/// Mutants `ssh-remove-always`, `ssh-remove-never`, `ssh-remove-key-alone`.
#[test]
fn package_removal_needs_its_option() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    let by_key = crate::exec_grant::take_session(ssh.tid).ok();
    let ask = |remove, passphrase, session, line: &str| judged(Options { passphrase, remove, ..KEY_ALONE }, &topo, &rows, ssh.tid, session, line);
    for line in ["azpkg remove A.AZP", "azpkg remove 0123"] {
        let with_passphrase = confirmed(&rows, ssh.tid, 0xB2, line).1;
        assert_eq!(ask(false, false, by_key, line), Err(ExecBasis::OrderRefused), "{line}");
        assert_eq!(ask(false, true, with_passphrase, line), Err(ExecBasis::OrderRefused), "{line}");
        assert_eq!(ask(true, false, by_key, line), Ok(()), "{line}");
        assert_eq!(ask(true, true, by_key, line), Err(ExecBasis::NoPassphrase), "{line}");
        assert_eq!(ask(true, true, with_passphrase, line), Ok(()), "{line}");
    }
    assert_eq!(ask(true, false, by_key, "azpkg remove A.AZP B.AZP"), Err(ExecBasis::OrderRefused), "one at a time");
    assert_eq!(ask(true, false, None, "azpkg remove A.AZP"), REFUSED, "a plain start");
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// **`azpkg admit` is taken with its option alone, asks for the passphrase like an install, and its record names who asked.**
///
/// Mutants `ssh-admit-always`, `ssh-admit-never`, `ssh-admit-key-alone`.
#[test]
fn package_admission_needs_its_option() {
    let _g = serial();
    reset();
    at_second(100);
    let (topo, rows) = (topology(), users());
    let ssh = server(&topo, 44);
    assert_eq!(admit_by_key(&rows, ssh.tid, b"bob", 1), Out::ok(()));
    let with_passphrase = confirmed(&rows, ssh.tid, 0xB2, "azpkg admit A.AZP").1;
    assert!(arm(&rows, ssh.tid, b"bob").is_ok());
    let by_key = crate::exec_grant::take_session(ssh.tid).ok();
    let ask = |admit, passphrase, session| {
        let options = Options { passphrase, admit, ..KEY_ALONE };
        judged(options, &topo, &rows, ssh.tid, session, "azpkg admit A.AZP")
    };
    assert_eq!(ask(false, true, with_passphrase), Err(ExecBasis::OrderRefused));
    assert_eq!(ask(true, false, by_key), Ok(()), "a build where the key is enough");
    assert_eq!(ask(true, false, None), REFUSED);
    let mark = azos_decision::total();
    assert_eq!(ask(true, true, by_key), Err(ExecBasis::NoPassphrase));
    let mut said = Vec::new();
    azos_decision::for_each(|r| if r.rule == Rule::ExecGrant as u8 && r.seq > mark { said.push((r.verdict, r.n[1], r.n[2])) });
    assert_eq!(said, [(REFUSE, ExecBasis::NoPassphrase.code(), exec_site(ExecSite::SpawnEx, Some(2)))]);
    assert_eq!(ask(true, true, with_passphrase), Ok(()));
    shim_unbind_row(ssh.tid);
    at_second(0);
    tidy();
}

/// The kernel judges by this build's options, and the server asks by the same.
/// Mutants `ssh-passphrase-kernel-unwired`, `ssh-passphrase-server-unwired`, `ssh-remove-kernel-unwired`, `ssh-remove-server-unwired`,
/// `ssh-admit-kernel-unwired`, `ssh-admit-server-unwired`, `ssh-confirm-without-tools`, `ssh-confirm-server-unmarked`.
/// Mutants `ssh-tools-kernel-unwired`, `ssh-usb-kernel-unwired`.
// covers: CONFIG_SSHD_ADMIN_PASSPHRASE test
// covers: CONFIG_SSHD_ADMIN_PKG_REMOVE test
// covers: CONFIG_SSHD_ADMIN_PKG_ADMIT test
// covers: CONFIG_SSHD_ADMIN_TOOLS test
// covers: CONFIG_SSHD_USB_APPROVE test
#[test]
fn ssh_order_options_are_wired() {
    let kernel = include_str!("../../../../crates/core/syscall/src/exec_grant.rs");
    let server = include_str!("../../../../userspace/services/sshd/src/main.rs");
    for (option, symbol) in [("passphrase", "SSHD_ADMIN_PASSPHRASE"), ("remove", "SSHD_ADMIN_PKG_REMOVE"), ("admit", "SSHD_ADMIN_PKG_ADMIT")] {
        let wired = format!("{option}: azos_limits::{symbol}");
        assert_eq!([kernel, server].map(|text| text.matches(&wired).count()), [1, 1], "{wired}");
    }
    assert!(kernel.contains("ASKS_PASSPHRASE: bool = OVER_SSH.tools && OVER_SSH.orders.passphrase;"));
    let keys = include_str!("../../../../crates/core/syscall/src/keys.rs");
    assert!(keys.contains("confirm_in(crate::exec_grant::ASKS_PASSPHRASE, "));
    assert!(kernel.contains("    tools: azos_limits::SSHD_ADMIN_TOOLS,\n"));
    assert!(keys.contains("answer_in(azos_limits::SSHD_USB_APPROVE, "));
    assert!(server.contains("as_order(argv, order_mark)"));
}
