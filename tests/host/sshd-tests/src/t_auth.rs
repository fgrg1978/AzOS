// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Authentication: the logins of the topology view, the signature, and what the
//! server does with a login it will not take.

use crate::auth::*;
use crate::harness::*;
use crate::server::{Report, Rule, Verdict};
use crate::wire::*;

/// The view's entries are the signed topology's: a user name and its key,
/// one entry per key.
#[test]
fn the_logins_are_read_from_the_topology_view() {
    let mut p = Parsed::default();
    p.add(b"alice", &pubkey(&user_seed()));
    p.add(b"alice", &pubkey(&[9u8; 32]));
    p.add(b"bob", &pubkey(&other_seed()));
    assert_eq!(p.skipped, 0);
    let got: Vec<(&[u8], [u8; 32])> = p.keys.iter().map(|k| (&k.user[..], k.key)).collect();
    assert_eq!(
        got,
        vec![(&b"alice"[..], pubkey(&user_seed())), (&b"alice"[..], pubkey(&[9u8; 32])), (&b"bob"[..], pubkey(&other_seed()))]
    );
    // Nothing declared: nobody can log in.
    assert_eq!(Parsed::default().keys.len(), 0);
}

/// **Canary.** Accept an entry the view cannot have written and a key the
/// topology never listed would be read in.
#[test]
fn an_entry_that_is_not_a_login_is_skipped() {
    let mut p = Parsed::default();
    let k = pubkey(&user_seed());
    p.add(b"alice", &k);
    p.add(b"alice", &k[..31]);
    p.add(b"alice", &[k.as_slice(), &[0]].concat());
    p.add(b"", &k);
    p.add(b"alice", &[0; 32]);
    assert_eq!(p.keys.len(), 1, "{:?}", p.keys);
    assert_eq!(p.keys[0].user, b"alice");
    assert_eq!(p.skipped, 4);
}

/// A key logs in as the user it is listed under and as no other: with the
/// right key and another name the server answers as for an unknown key.
#[test]
fn a_key_logs_in_only_as_its_own_user() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey(b"admin", &user_seed(), false);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    cl.auth_publickey(b"admin", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
    let r = refused(&env);
    assert_eq!(r.len(), 2);
    assert_eq!((r[0].why, &r[0].subject[..]), ("key is not authorized", &b"admin"[..]));
    // The same key under its own name is let in.
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_SUCCESS);
    assert!(srv.is_authenticated());
}

#[test]
fn key_blob_must_be_exactly_a_key() {
    let pk = pubkey(&user_seed());
    let mut ok = Writer::default();
    ok.string(b"ssh-ed25519").string(&pk);
    assert_eq!(key_of_blob(&ok.buf), Some(pk));
    let mut trailing = ok.buf.clone();
    trailing.push(0);
    assert_eq!(key_of_blob(&trailing), None);
    let mut short = Writer::default();
    short.string(b"ssh-ed25519").string(&pk[..31]);
    assert_eq!(key_of_blob(&short.buf), None);
    let mut other = Writer::default();
    other.string(b"ssh-rsa").string(&pk);
    assert_eq!(key_of_blob(&other.buf), None);
}

// ── On a connection ─────────────────────────────────────────────────────────

fn refused(env: &TestEnv) -> Vec<&crate::server::Decision> {
    env.decisions.iter().filter(|d| d.rule == Rule::Login && d.verdict == Verdict::Refuse).collect()
}

fn at_service<'c>(cfg: &'c crate::server::Config, env: &mut TestEnv) -> (crate::server::Server<'c>, Client) {
    let (mut srv, mut cl) = connected(cfg, env, true);
    cl.service_request();
    exchange(&mut cl, &mut srv, env);
    cl.take_type(MSG_SERVICE_ACCEPT);
    (srv, cl)
}

fn failure_methods(p: &[u8]) -> (Vec<u8>, bool) {
    let mut r = Reader::new(p);
    r.u8();
    let l = r.string().unwrap().to_vec();
    (l, r.boolean().unwrap())
}

#[test]
fn the_none_probe_says_public_keys_and_leaves_no_record() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_none(b"root");
    exchange(&mut cl, &mut srv, &mut env);
    let p = cl.take_type(MSG_USERAUTH_FAILURE);
    assert_eq!(failure_methods(&p), (b"publickey".to_vec(), false));
    assert!(env.decisions.is_empty());
}

#[test]
fn a_listed_key_is_offered_then_signed_for() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey(b"root", &user_seed(), false);
    exchange(&mut cl, &mut srv, &mut env);
    let p = cl.take_type(MSG_USERAUTH_PK_OK);
    let mut r = Reader::new(&p);
    r.u8();
    assert_eq!(r.string(), Some(&b"ssh-ed25519"[..]));
    assert!(!srv.is_authenticated(), "a query is no login");
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_SUCCESS);
    assert!(srv.is_authenticated());
    let d = env.decisions.last().unwrap();
    assert_eq!((d.rule, d.verdict), (Rule::Login, Verdict::Admit));
    assert_eq!(d.subject, b"root");
    assert_eq!(d.key, Some(pubkey(&user_seed())));
}

#[test]
fn an_unknown_key_is_refused_and_recorded_with_its_fingerprint() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey(b"mallory", &other_seed(), false);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    cl.auth_publickey(b"mallory", &other_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
    let r = refused(&env);
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].why, "key is not authorized");
    assert_eq!(r[0].subject, b"mallory");
    assert_eq!(r[0].key, Some(pubkey(&other_seed())));
    // The unsigned query is no record of the kernel's (any client repeats it
    // for nothing); the signed attempt is, a wrong secret.
    assert_eq!(
        (r[0].report.clone(), r[1].report.clone()),
        (None, Some(Report { reason: 1, attempt: 0, user: b"mallory".to_vec() }))
    );
    let line = String::from_utf8(r[0].line()).unwrap();
    assert!(line.contains("login refuse user=mallory key=SHA256:"), "{line}");
    assert!(line.contains("rejected=log in:"), "a record names the alternative it rejected: {line}");
}

#[test]
fn a_listed_key_with_someone_elses_signature_is_refused() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    // The request names the authorized key but is signed by another secret:
    // build it by hand.
    let pk = pubkey(&user_seed());
    let mut blob = Writer::default();
    blob.string(b"ssh-ed25519").string(&pk);
    let sid = cl.session_id.unwrap();
    let mut m = Writer::default();
    m.string(&sid).u8(MSG_USERAUTH_REQUEST).string(b"root").string(b"ssh-connection").string(b"publickey").boolean(true);
    m.string(b"ssh-ed25519").string(&blob.buf);
    let sig = azos_crypto::ed25519::sign_message(&other_seed(), &m.buf);
    let mut sb = Writer::default();
    sb.string(b"ssh-ed25519").string(&sig);
    let mut w = Writer::new(MSG_USERAUTH_REQUEST);
    w.string(b"root").string(b"ssh-connection").string(b"publickey").boolean(true).string(b"ssh-ed25519").string(&blob.buf).string(&sb.buf);
    cl.send(&w.buf);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
    assert_eq!(refused(&env)[0].why, "signature does not verify");
    assert_eq!(refused(&env)[0].report, Some(Report { reason: 1, attempt: 0, user: b"root".to_vec() }));
}

#[test]
fn the_signature_covers_the_session_the_user_and_the_service() {
    let cfg = config();
    let mut env = TestEnv::default();
    // Signed over another session id: a signature lifted from another
    // connection does not log in here.
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey_for(b"root", b"ssh-connection", &user_seed(), true, &[0u8; 32]);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
    // Signed for another user name than the request says.
    let sid = cl.session_id.unwrap();
    let pk = pubkey(&user_seed());
    let mut blob = Writer::default();
    blob.string(b"ssh-ed25519").string(&pk);
    let mut m = Writer::default();
    m.string(&sid).u8(MSG_USERAUTH_REQUEST).string(b"alice").string(b"ssh-connection").string(b"publickey").boolean(true);
    m.string(b"ssh-ed25519").string(&blob.buf);
    let sig = azos_crypto::ed25519::sign_message(&user_seed(), &m.buf);
    let mut sb = Writer::default();
    sb.string(b"ssh-ed25519").string(&sig);
    let mut w = Writer::new(MSG_USERAUTH_REQUEST);
    w.string(b"root").string(b"ssh-connection").string(b"publickey").boolean(true).string(b"ssh-ed25519").string(&blob.buf).string(&sb.buf);
    cl.send(&w.buf);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
    // And with the right everything, it logs in.
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_SUCCESS);
}

#[test]
fn passwords_are_not_a_method_and_the_attempt_is_recorded() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_password(b"root");
    exchange(&mut cl, &mut srv, &mut env);
    let p = cl.take_type(MSG_USERAUTH_FAILURE);
    assert_eq!(failure_methods(&p).0, b"publickey");
    assert!(!srv.is_authenticated());
    assert_eq!(refused(&env)[0].why, "method not offered (public keys only)");
}

fn password_request(user: &[u8], len: usize, change: bool) -> Vec<u8> {
    let mut w = Writer::new(MSG_USERAUTH_REQUEST);
    w.string(user).string(b"ssh-connection").string(b"password").boolean(change).string(&vec![b'a'; len]);
    if change {
        w.string(&vec![b'b'; len]);
    }
    w.buf
}

/// The length of a password changes nothing: a `password` request, for the one configured user and for an
/// unknown one, with or without the change-password form, is refused as an unoffered method, never logs in,
/// and is not a `publickey` request (so no signature is verified for it).
/// **Canary.** Make `Method::Other` mark the connection authenticated and every length here goes red.
#[test]
fn a_password_request_is_refused_whatever_its_length() {
    for len in [0usize, 1, 256, 257, 1024, 16 * 1024] {
        for (user, change) in [(&b"root"[..], false), (&b"root"[..], true), (&b"nobody"[..], false)] {
            let cfg = config();
            let mut env = TestEnv::default();
            let (mut srv, mut cl) = at_service(&cfg, &mut env);
            cl.send(&password_request(user, len, change));
            exchange(&mut cl, &mut srv, &mut env);
            let p = cl.take_type(MSG_USERAUTH_FAILURE);
            assert_eq!(failure_methods(&p), (b"publickey".to_vec(), false), "len {len}");
            assert!(!srv.is_authenticated(), "len {len}");
            let r = refused(&env);
            assert_eq!(r.len(), 1, "len {len}");
            assert_eq!(r[0].why, "method not offered (public keys only)", "len {len}");
            assert!(r[0].key.is_none(), "len {len}");
        }
    }
}

/// Past the packet limit the password never reaches the method parser: the transport cannot frame it, and the
/// parser, handed it anyway, calls it a method that is not offered.
#[test]
fn an_oversized_password_is_not_framed_and_parses_as_no_method() {
    let big = password_request(b"root", 64 * 1024, false);
    assert!(big.len() > crate::packet::MAX_PAYLOAD);
    assert!(crate::packet::seal(&crate::packet::Key::new(&[7u8; 64]), 0, &big, &mut Vec::new()).is_none());
    for len in [1usize, 256, 257, 1024, 64 * 1024] {
        let req = password_request(b"root", len, false);
        let (user, _, m) = parse_request(&req).unwrap();
        assert_eq!(user, b"root");
        assert!(matches!(m, Method::Other), "len {len}");
    }
}

#[test]
fn another_service_than_ssh_connection_is_refused() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey_for(b"root", b"ssh-telnet", &user_seed(), true, &cl.session_id.unwrap());
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
}

#[test]
fn an_rsa_key_is_not_accepted() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    let mut w = Writer::new(MSG_USERAUTH_REQUEST);
    w.string(b"root").string(b"ssh-connection").string(b"publickey").boolean(false).string(b"rsa-sha2-512").string(b"\0\0\0\x07ssh-rsa");
    cl.send(&w.buf);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert_eq!(refused(&env)[0].why, "key type not accepted (ssh-ed25519 only)");
}

#[test]
fn six_failed_signatures_end_the_connection() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    for i in 0..crate::server::MAX_FAILURES {
        assert!(!srv.is_closed(), "closed after {i} failures");
        cl.auth_publickey(b"root", &other_seed(), true);
        exchange(&mut cl, &mut srv, &mut env);
    }
    assert!(srv.is_closed());
    assert_eq!(cl.disconnected, Some(DISCONNECT_NO_MORE_AUTH_METHODS));
    assert!(!srv.is_authenticated());
}

#[test]
fn unsigned_queries_for_keys_that_are_not_listed_are_bounded_too() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    for _ in 0..200 {
        if srv.is_closed() {
            break;
        }
        cl.auth_publickey(b"root", &other_seed(), false);
        exchange(&mut cl, &mut srv, &mut env);
    }
    assert!(srv.is_closed(), "a client cannot ask for ever");
    assert!(env.decisions.len() as u32 <= crate::server::MAX_REQUESTS + 1);
}

#[test]
fn connection_messages_before_login_end_the_connection() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.open_session(1, 1000, 1000);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(srv.is_closed());
    assert_eq!(cl.disconnected, Some(DISCONNECT_PROTOCOL_ERROR));
}

#[test]
fn auth_before_the_service_request_ends_the_connection() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = connected(&cfg, &mut env, true);
    cl.auth_none(b"root");
    exchange(&mut cl, &mut srv, &mut env);
    assert!(srv.is_closed());
}

#[test]
fn another_service_than_userauth_is_not_available() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = connected(&cfg, &mut env, true);
    let mut w = Writer::new(MSG_SERVICE_REQUEST);
    w.string(b"ssh-connection");
    cl.send(&w.buf);
    exchange(&mut cl, &mut srv, &mut env);
    assert_eq!(cl.disconnected, Some(DISCONNECT_SERVICE_NOT_AVAILABLE));
}

#[test]
fn a_server_with_no_authorized_key_lets_nobody_in() {
    let cfg = crate::server::Config::new(pubkey(&host_seed()), vec![]);
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert!(!srv.is_authenticated());
    assert_eq!(refused(&env)[0].why, "key is not authorized");
}

/// With `Config::aggregate_probes` an unsigned query for a key that is not
/// authorized is counted by the host (`Env::probe_refused`) and is no decision
/// of its own: a client repeating it cannot write a record each time. The
/// server still answers each one, and a signed attempt is still a decision.
///
/// **Canary.** `sshd-probe-canary`: every query is a decision again.
#[test]
fn unsigned_key_queries_are_counted_not_recorded_one_by_one() {
    let mut cfg = config();
    cfg.aggregate_probes = true;
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    for _ in 0..10 {
        cl.auth_publickey(b"mallory", &other_seed(), false);
        exchange(&mut cl, &mut srv, &mut env);
        cl.take_type(MSG_USERAUTH_FAILURE);
    }
    assert_eq!(env.probes.len(), 10);
    assert_eq!(env.probes[0], (b"mallory".to_vec(), pubkey(&other_seed())));
    assert!(refused(&env).is_empty(), "a query was recorded on its own: {:?}", refused(&env).len());
    cl.auth_publickey(b"mallory", &other_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_USERAUTH_FAILURE);
    assert_eq!(refused(&env).len(), 1, "a signed attempt is a failed login and a decision");
    assert_eq!(env.probes.len(), 10);
}

#[test]
fn unsigned_key_queries_are_one_decision_each_when_they_are_not_aggregated() {
    let cfg = config();
    assert!(!cfg.aggregate_probes);
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    for _ in 0..3 {
        cl.auth_publickey(b"mallory", &other_seed(), false);
        exchange(&mut cl, &mut srv, &mut env);
        cl.take_type(MSG_USERAUTH_FAILURE);
    }
    assert_eq!(refused(&env).len(), 3);
    assert!(env.probes.is_empty());
}

/// A login the kernel refuses to record is not let in: no success message, no
/// session event, the connection ends.
///
/// **Canary.** `sshd-admit-canary`: the server lets the client in anyway.
#[test]
fn a_login_the_kernel_refused_to_record_is_not_let_in() {
    let cfg = config();
    let mut env = TestEnv { refuse_admit: true, ..TestEnv::default() };
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(!srv.is_authenticated());
    assert!(srv.is_closed(), "the connection ends");
    assert_eq!(srv.pop_event(), None, "no session");
    assert!(cl.got.iter().all(|p| p[0] != MSG_USERAUTH_SUCCESS), "no success was sent");
    assert!(cl.disconnected.is_some(), "the client was told");
}
