// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The cookie a node under load answers a Hello with (`azos_rpc::cookie`,
//! Kconfig `RPC_COOKIE`) and the mac1 every Hello carries (`RPC_HELLO_MAC1`),
//! each with its option on and off. The cookie's tests load B with forged
//! Hellos, which only reach a key agreement when B checks no mac1.
//!
//! B's key agreements are counted by the entropy it draws (`ents`): one per
//! agreement, and the cookie draws none.

use crate::world::*;
use azos_crypto::noise::StaticSecret;
use azos_rpc::cookie::{mac2, pair_key, reply_tag, COOKIE_BYTES, REPLY_BYTES};
use azos_rpc::wire::{get_header, put_header, Header, Kind, ACK_MAC_BYTES, HEADER_BYTES, HELLO_MAX, MAC1_BYTES, MAC2_BYTES};
use azos_rpc::State;

/// A host on the link that is not node 1.
const ELSEWHERE: [u8; 8] = [2, 0, 0x1E, 0x14, 10, 0, 2, 66];

fn to_b_from(w: &mut World, src: &[u8], frame: &[u8]) {
    w.b.rpc.on_frame(&mut w.b.asm, src, frame);
}

/// A world without mac1 (`RPC_HELLO_MAC1` off on both nodes, which must agree):
/// forged Hellos reach B's key agreement, which is what puts a node under load
/// without it. `tweak` adjusts B's settings.
fn no_mac1(tweak: impl Fn(&mut azos_rpc::Config)) -> World {
    World::with_cfgs(&policy_a(), &policy_b(), |c| c.mac1 = false, |c| {
        c.mac1 = false;
        tweak(c);
    })
}

fn ents(w: &World) -> u64 {
    w.b.st.borrow().ents
}

/// A Hello naming node 1 of the right size that is no handshake.
fn junk(nonce: u64) -> Vec<u8> {
    let mut f = vec![0x5Au8; HEADER_BYTES + azos_rpc::chan::HELLO_MIN + 8 + MAC1_BYTES + MAC2_BYTES];
    put_header(&Header::new(Kind::Hello, 0, nonce, A, 9), &mut f);
    f
}

/// Four forged Hellos from `src`: B's failed agreements for this window are spent.
fn load_b(w: &mut World, src: &[u8], first: u64) {
    for n in 0..4 {
        to_b_from(w, src, &junk(first + n));
    }
    w.net.borrow_mut().q[0].clear();
}

/// Node 1's real Hello for B with nonce `nonce`, with its mac1, its mac2 made with `cookie`
/// under the pair key `key` (zeros without a cookie).
fn hello(nonce: u64, cookie: Option<&[u8]>, key: &[u8; 32]) -> Vec<u8> {
    let pro = azos_rpc::chan::prologue(A, B, 9, nonce);
    let mut eph = [0xE5u8; 32];
    eph[..8].copy_from_slice(&nonce.to_le_bytes());
    let mut msg = [0u8; HELLO_MAX];
    let (_, n) = azos_rpc::chan::dial(StaticSecret::new(&sk(A)), &pk(B), &pro, &eph, &[0u8], &mut msg).unwrap();
    let mut f = vec![0u8; HEADER_BYTES + n + MAC1_BYTES + MAC2_BYTES];
    put_header(&Header::new(Kind::Hello, 0, nonce, A, 9), &mut f);
    f[HEADER_BYTES..HEADER_BYTES + n].copy_from_slice(&msg[..n]);
    put_mac1(&mut f, &sk(A));
    if let Some(c) = cookie {
        sign(&mut f, c, key);
    }
    f
}

/// Make the mac2 of the Hello `f` with `cookie` under `key`.
fn sign(f: &mut [u8], cookie: &[u8], key: &[u8; 32]) {
    let n = f.len() - MAC2_BYTES;
    let m = mac2(key, cookie, &f[..HEADER_BYTES], &f[HEADER_BYTES..n]);
    f[n..].copy_from_slice(&m);
}

fn a_key() -> [u8; 32] {
    pair_key(&StaticSecret::new(&sk(A)), &pk(B)).unwrap()
}

/// The frames B sent node 1 since the last look, by kind.
fn from_b(w: &mut World) -> Vec<(Header, Vec<u8>)> {
    w.net.borrow_mut().q[0].drain(..).map(|f| {
        let (h, body) = get_header(&f).unwrap();
        (h, body.to_vec())
    }).collect()
}

/// The cookie in the one frame B sent node 1, which must be a cookie reply
/// whose tag holds under node 1's pair key.
fn cookie_of(w: &mut World) -> Vec<u8> {
    let mut got = from_b(w);
    assert_eq!(got.len(), 1, "one answer");
    let (h, body) = got.remove(0);
    assert_eq!(h.kind, Kind::CookieReply, "a cookie, not a key agreement");
    assert_eq!(body.len(), REPLY_BYTES);
    let mut head = [0u8; HEADER_BYTES];
    put_header(&h, &mut head);
    assert_eq!(reply_tag(&a_key(), &head, &body[..COOKIE_BYTES])[..], body[COOKIE_BYTES..], "B's tag");
    body[..COOKIE_BYTES].to_vec()
}

fn kinds(got: &[(Header, Vec<u8>)]) -> Vec<Kind> {
    got.iter().map(|(h, _)| h.kind).collect()
}

fn both_up(w: &World) -> bool {
    w.a.rpc.session_with(B).is_some_and(|s| s.state == State::Up) && w.b.rpc.session_with(A).is_some_and(|s| s.state == State::Up)
}

/// **A flood of forged Hellos does not starve a genuine peer.** Fifty forged
/// Hellos naming node 1, from node 1's own address (a host that spoofs it): B
/// runs four key agreements, answers the rest with cookies, and node 1's engine,
/// dialing inside the same `rto` window, takes the cookie, proves it and gets its
/// session. The flood goes on for three more windows and costs no key agreement.
///
/// **Canary** (`rpc-cookie-starve-canary`): a Hello is answered with a cookie
/// under load whatever its mac2; node 1 gets no session. (`rpc-cookie-hysteresis-canary`):
/// the node leaves the load when the window ends; the flood costs four key
/// agreements more in each window.
#[test]
fn a_flood_of_forged_hellos_does_not_starve_a_genuine_peer() {
    let mut w = no_mac1(|_| {});
    for n in 0..50 {
        to_b_from(&mut w, &addr(A), &junk(1000 + n));
    }
    assert_eq!(ents(&w), 4, "four key agreements for fifty Hellos");
    assert_eq!(w.sent(B, Kind::CookieReply), 46, "the rest cost a cookie each");
    w.net.borrow_mut().q[0].clear();
    w.tick();
    w.pump();
    assert!(both_up(&w), "node 1 is answered inside the window the flood spent");
    assert_eq!(ents(&w), 5, "one key agreement, node 1's");
    for n in 0..30 {
        w.advance(10 * MS);
        to_b_from(&mut w, &addr(A), &junk(5000 + n));
    }
    assert_eq!(ents(&w), 5, "a steady flood keeps B under load and costs nothing more");
}

/// **Without the cookie** (`RPC_COOKIE` off) the same flood keeps node 1 out for
/// the rest of the window: its Hello is dropped, nothing answers it with a
/// cookie, and it is answered at its first resend after the window.
///
/// **Canary** (`rpc-hello-rate-canary`): no budget; node 1 is answered at once.
#[test]
fn without_the_cookie_a_flood_delays_every_peer_by_a_window() {
    let off = |c: &mut azos_rpc::Config| {
        c.cookie = false;
        c.mac1 = false;
    };
    let mut w = World::with_cfgs(&policy_a(), &policy_b(), off, off);
    for n in 0..50 {
        to_b_from(&mut w, &addr(A), &junk(1000 + n));
    }
    w.net.borrow_mut().q[0].clear();
    w.tick();
    w.pump();
    assert!(!both_up(&w), "dropped past the budget");
    assert_eq!(w.sent(B, Kind::CookieReply), 0);
    w.advance(110 * MS);
    w.tick();
    w.pump();
    assert!(both_up(&w), "answered once the window passed");
}

/// **A cookie from another address is refused.** Under load, node 1's Hello from
/// its address gets a cookie; the same Hello with that cookie's mac2 sent from
/// another address is answered with another cookie and no key agreement, and
/// from node 1's address it is answered.
///
/// **Canary** (`rpc-cookie-addr-canary`): the cookie leaves the address out and
/// the Hello from elsewhere runs the key agreement.
#[test]
fn a_cookie_from_another_address_is_refused() {
    let mut w = no_mac1(|_| {});
    load_b(&mut w, &ELSEWHERE, 10);
    to_b_from(&mut w, &addr(A), &hello(100, None, &a_key()));
    let c = cookie_of(&mut w);
    let n = ents(&w);
    to_b_from(&mut w, &ELSEWHERE, &hello(100, Some(&c), &a_key()));
    assert_eq!(kinds(&from_b(&mut w)), [Kind::CookieReply], "another address, another cookie");
    assert_eq!(ents(&w), n, "and no key agreement");
    to_b_from(&mut w, &addr(A), &hello(100, Some(&c), &a_key()));
    assert_eq!(kinds(&from_b(&mut w)), [Kind::HelloAck], "the address the cookie went to");
    assert_eq!(ents(&w), n + 1);
}

/// **A stale cookie after rotation is refused.** With a one-second period, node
/// 1's cookie is used after the period ended (B under load again): it is answered
/// with a new cookie, and the new one is answered.
///
/// **Canary** (`rpc-cookie-rotate-canary`): one secret for every period; the old
/// cookie is answered.
#[test]
fn a_stale_cookie_after_rotation_is_refused() {
    let mut w = no_mac1(|c| c.cookie_rotate_ns = 1_000 * MS);
    load_b(&mut w, &ELSEWHERE, 10);
    to_b_from(&mut w, &addr(A), &hello(100, None, &a_key()));
    let old = cookie_of(&mut w);
    w.advance(1_100 * MS);
    load_b(&mut w, &ELSEWHERE, 20);
    let n = ents(&w);
    to_b_from(&mut w, &addr(A), &hello(100, Some(&old), &a_key()));
    let new = cookie_of(&mut w);
    assert_ne!(new, old, "the period's secret is another");
    assert_eq!(ents(&w), n, "a stale cookie costs no key agreement");
    to_b_from(&mut w, &addr(A), &hello(100, Some(&new), &a_key()));
    assert_eq!(kinds(&from_b(&mut w)), [Kind::HelloAck]);
}

/// **Nothing changes when not under load**: the session comes up from node 1's
/// first Hello, no cookie is sent, and the counts are those of a node without
/// the option.
///
/// **Canary** (`rpc-cookie-always-canary`): always under load; every handshake
/// takes a cookie round trip.
#[test]
fn nothing_changes_when_not_under_load() {
    let counts = |cookie: bool| {
        let mut w = World::with_cfgs(&policy_a(), &policy_b(), |c| c.cookie = cookie, |c| c.cookie = cookie);
        w.tick();
        w.pump();
        assert!(both_up(&w), "up at the first try");
        (w.sent(A, Kind::Hello), w.sent(B, Kind::CookieReply), w.sent(B, Kind::HelloAck), ents(&w))
    };
    assert_eq!(counts(true), (1, 0, 1, 1));
    assert_eq!(counts(true), counts(false));
}

/// **A cookie read off the link is of no use without the peer's key.** Under
/// load, a host at node 1's address reads the cookie B sent node 1 and sends a
/// forged Hello with a mac2 of that cookie under a key of its own: B answers it
/// with a cookie and runs no key agreement.
///
/// **Canary** (`rpc-cookie-key-canary`): mac2 is keyed by the cookie alone; the
/// forged Hello reaches the key agreement.
#[test]
fn a_cookie_read_off_the_link_is_of_no_use_without_the_peers_key() {
    let mut w = no_mac1(|_| {});
    load_b(&mut w, &ELSEWHERE, 10);
    to_b_from(&mut w, &addr(A), &hello(100, None, &a_key()));
    let c = cookie_of(&mut w);
    let mine = pair_key(&StaticSecret::new(&sk(C)), &pk(B)).unwrap();
    let mut forged = junk(200);
    sign(&mut forged, &c, &mine);
    let before = ents(&w);
    to_b_from(&mut w, &addr(A), &forged);
    assert_eq!(kinds(&from_b(&mut w)), [Kind::CookieReply]);
    assert_eq!(ents(&w), before, "no key agreement for a forged mac2");
}

/// **A key agreement that fails behind a valid mac2 is charged to the peer it
/// names**, since only that peer can make one: under load, node 1's Hello with a
/// proven cookie and a broken Noise message runs one key agreement and fails;
/// node 1's next Hello waits for the `rto` of that window, and is answered after.
///
/// **Canary** (`rpc-cookie-charge-canary`): the failure is not charged; the next
/// Hello is answered at once.
#[test]
fn a_failure_behind_a_valid_mac2_is_charged_to_its_peer() {
    let mut w = no_mac1(|_| {});
    load_b(&mut w, &ELSEWHERE, 10);
    to_b_from(&mut w, &addr(A), &hello(100, None, &a_key()));
    let c = cookie_of(&mut w);
    let mut broken = hello(101, None, &a_key());
    broken[HEADER_BYTES + 40] ^= 1;
    sign(&mut broken, &c, &a_key());
    let n = ents(&w);
    to_b_from(&mut w, &addr(A), &broken);
    assert_eq!(ents(&w), n + 1, "a proven Hello reaches the key agreement");
    assert!(from_b(&mut w).is_empty(), "and fails it");
    to_b_from(&mut w, &addr(A), &hello(102, Some(&c), &a_key()));
    assert!(from_b(&mut w).is_empty(), "node 1 waits for the window");
    w.advance(110 * MS);
    to_b_from(&mut w, &addr(A), &hello(102, Some(&c), &a_key()));
    assert_eq!(kinds(&from_b(&mut w)), [Kind::HelloAck]);
}

/// The nonce of node 1's last Hello and the mac2 it ended in.
fn last_hello_of_a(w: &World) -> (u64, Vec<u8>) {
    let net = w.net.borrow();
    let (_, f) = net.raw.iter().rev().find(|(from, f)| *from == A && get_header(f).unwrap().0.kind == Kind::Hello).unwrap();
    (get_header(f).unwrap().0.seq, f[f.len() - MAC2_BYTES..].to_vec())
}

/// A cookie reply to node 1's Hello `nonce` carrying `cookie`, tagged under `key`.
fn reply(nonce: u64, cookie: &[u8; COOKIE_BYTES], key: &[u8; 32]) -> Vec<u8> {
    let mut f = vec![0u8; HEADER_BYTES + REPLY_BYTES];
    put_header(&Header::new(Kind::CookieReply, 0, nonce, B, 1), &mut f);
    let tag = reply_tag(key, &f[..HEADER_BYTES], cookie);
    f[HEADER_BYTES..HEADER_BYTES + COOKIE_BYTES].copy_from_slice(cookie);
    f[HEADER_BYTES + COOKIE_BYTES..].copy_from_slice(&tag);
    f
}

/// **The dialer takes a cookie only from the node it dials.** Node 1 is dialing;
/// a cookie reply whose tag is not under the pair key changes nothing; one that
/// is makes it send its Hello again at once, with a mac2.
///
/// **Canary** (`rpc-cookie-tag-canary`): the tag is not checked; the forged reply
/// makes node 1 resend.
#[test]
fn a_dialer_takes_a_cookie_only_from_the_node_it_dials() {
    let mut w = World::new();
    w.tick();
    w.net.borrow_mut().q[1].clear();
    let (nonce, zeros) = last_hello_of_a(&w);
    assert_eq!(zeros, [0u8; MAC2_BYTES], "no cookie yet");
    let b_key = pair_key(&StaticSecret::new(&sk(B)), &pk(A)).unwrap();
    let forged = reply(nonce, &[7; COOKIE_BYTES], &pair_key(&StaticSecret::new(&sk(C)), &pk(A)).unwrap());
    w.a.rpc.on_frame(&mut w.a.asm, &addr(B), &forged);
    assert_eq!(w.sent(A, Kind::Hello), 1, "a forged reply is not taken");
    w.a.rpc.on_frame(&mut w.a.asm, &addr(B), &reply(nonce, &[7; COOKIE_BYTES], &b_key));
    assert_eq!(w.sent(A, Kind::Hello), 2, "B's reply makes node 1 send again");
    let (again, m) = last_hello_of_a(&w);
    assert_eq!(again, nonce, "the same Hello");
    assert_ne!(m, zeros, "with a mac2");
}

/// **Without the cookie** a node under load sends none, and a dialer takes none.
///
/// **Canary** (`rpc-cookie-off-canary`): the option is not read; B sends cookies
/// and node 1 takes one.
#[test]
fn without_the_cookie_none_is_sent_or_taken() {
    let off = |c: &mut azos_rpc::Config| {
        c.cookie = false;
        c.mac1 = false;
    };
    let mut w = World::with_cfgs(&policy_a(), &policy_b(), off, off);
    load_b(&mut w, &ELSEWHERE, 10);
    for n in 0..8 {
        to_b_from(&mut w, &addr(A), &junk(100 + n));
    }
    assert_eq!(w.sent(B, Kind::CookieReply), 0);
    w.tick();
    w.net.borrow_mut().q[1].clear();
    let (nonce, _) = last_hello_of_a(&w);
    w.a.rpc.on_frame(&mut w.a.asm, &addr(B), &reply(nonce, &[7; COOKIE_BYTES], &pair_key(&StaticSecret::new(&sk(B)), &pk(A)).unwrap()));
    assert_eq!(w.sent(A, Kind::Hello), 1, "the reply is not taken");
}

// ── mac1 ────────────────────────────────────────────────────────────────

/// Node 1's real Hello with its mac1 altered.
fn bad_mac1(nonce: u64) -> Vec<u8> {
    let mut f = hello(nonce, None, &a_key());
    let n = f.len() - MAC2_BYTES - 1;
    f[n] ^= 1;
    f
}

/// **A Hello with a bad mac1 costs no key agreement, under load or not.** B is
/// idle: a forged Hello and node 1's own Hello with its mac1 altered are refused
/// without a key agreement or an answer; the Hello as node 1 made it is answered.
///
/// **Canary** (`rpc-hello-mac1-canary`): mac1 is not checked; the forged Hello
/// runs a key agreement.
#[test]
fn a_hello_with_a_bad_mac1_costs_no_key_agreement() {
    let mut w = World::new();
    to_b_from(&mut w, &addr(A), &junk(10));
    to_b_from(&mut w, &addr(A), &bad_mac1(11));
    assert_eq!(ents(&w), 0, "one MAC each, no key agreement");
    assert!(from_b(&mut w).is_empty());
    to_b_from(&mut w, &addr(A), &hello(12, None, &a_key()));
    assert_eq!(kinds(&from_b(&mut w)), [Kind::HelloAck]);
    assert_eq!(ents(&w), 1);
}

/// **mac1 binds the header.** Node 1's own Hello with its nonce or its epoch
/// edited on the way, mac1 left as it was, is refused for one MAC.
///
/// **Canary** (`rpc-hello-mac1-head-canary`): mac1 leaves the header out; each
/// edited Hello runs a key agreement.
#[test]
fn a_hello_whose_header_was_edited_costs_no_key_agreement() {
    let mut w = World::new();
    for at in [8, 28] {
        let mut f = hello(20, None, &a_key());
        f[at] ^= 1;
        to_b_from(&mut w, &addr(A), &f);
    }
    assert_eq!(ents(&w), 0, "one MAC each, no key agreement");
    assert!(from_b(&mut w).is_empty());
}

/// **A node built without mac1 is told from a forger in the log.** Node 1 makes
/// no mac1, B checks it: B's line says node 1 makes none. B makes no ack mac,
/// node 1 checks it: node 1's line says B makes none. No session either way.
#[test]
fn a_peer_without_mac1_is_told_from_a_forgery_in_the_log() {
    let mut w = World::with_cfgs(&policy_a(), &policy_b(), |c| c.mac1 = false, |_| {});
    w.tick();
    w.pump();
    assert!(!both_up(&w));
    assert!(w.b.st.borrow().log.contains("no mac1, that node makes none"));
    let mut w = World::with_cfgs(&policy_a(), &policy_b(), |_| {}, |c| c.mac1 = false);
    w.tick();
    w.pump();
    assert!(!both_up(&w));
    assert!(w.a.st.borrow().log.contains("no ack mac, that node makes none"));
}

/// **A pinned key that gives no pair key costs one key agreement, once.** B's
/// topology pins a low-order point for node 1: the refusal is kept when the
/// topology is read, and the Hellos naming node 1 cost B nothing more (no pair
/// key, so no mac1 holds).
///
/// **Canary** (`rpc-pair-refusal-canary`): the refusal is not kept; every Hello
/// naming node 1 costs B a key agreement.
#[test]
fn a_pinned_key_without_a_shared_secret_costs_one_key_agreement() {
    let low = policy_b().replace(&pk_hex(A), &format!("01{}", "00".repeat(31)));
    let mut w = World::with(&policy_a(), &low);
    let reads = w.b.st.borrow().key_reads;
    for n in 0..10 {
        to_b_from(&mut w, &addr(A), &hello(30 + n, None, &a_key()));
    }
    assert_eq!(w.b.st.borrow().key_reads, reads, "no key agreement per Hello");
    assert!(from_b(&mut w).is_empty());
}

/// **A cookie'd Hello replayed within the period is bounded by the peer's
/// floor.** B is under load from its first Hello; node 1 takes its cookie and
/// B answers its Hello of nonce 100. An older Hello of node 1 with the same
/// cookie, from node 1's address, replayed an `rto` later, costs no key
/// agreement: the floor covers its nonce.
///
/// **Canary** (`rpc-hello-floor-canary`): the floor is not looked at; the
/// replay's valid mac2 buys it a key agreement.
#[test]
fn a_cookied_hello_replayed_in_the_period_is_bounded_by_the_floor() {
    let mut w = World::with_cfg(&policy_a(), &policy_b(), |c| c.cookie_load = 0);
    to_b_from(&mut w, &addr(A), &hello(50, None, &a_key()));
    let c = cookie_of(&mut w);
    let old = hello(50, Some(&c), &a_key());
    to_b_from(&mut w, &addr(A), &hello(100, Some(&c), &a_key()));
    assert_eq!(kinds(&from_b(&mut w)), [Kind::HelloAck]);
    assert_eq!(ents(&w), 1);
    for _ in 0..5 {
        w.advance(cfg(B, 1).rto_ns + MS);
        to_b_from(&mut w, &addr(A), &old);
    }
    assert_eq!(ents(&w), 1, "no key agreement for the replays");
    assert!(from_b(&mut w).is_empty());
}

/// **With mac1 a flood never puts B under load.** A hundred forged Hellos naming
/// node 1 cost no key agreement and no cookie, and node 1's engine is answered at
/// its first Hello, with no cookie round trip.
///
/// **Canary** (`rpc-hello-mac1-load-canary`): a refused mac1 counts as load, and
/// node 1 is sent a cookie.
#[test]
fn with_mac1_a_flood_never_enters_the_cookie_path() {
    let mut w = World::new();
    for n in 0..50 {
        to_b_from(&mut w, &addr(A), &junk(1000 + n));
        to_b_from(&mut w, &addr(A), &bad_mac1(2000 + n));
    }
    assert_eq!(ents(&w), 0);
    assert_eq!(w.sent(B, Kind::CookieReply), 0);
    w.tick();
    w.pump();
    assert!(both_up(&w));
    assert_eq!((w.sent(A, Kind::Hello), w.sent(B, Kind::CookieReply), ents(&w)), (1, 0, 1), "one Hello, no cookie, one key agreement");
}

/// **Without mac1** (`RPC_HELLO_MAC1` off) B judges a Hello as before: a forged
/// one reaches the key agreement and fails it, and a Hello whose mac1 is zeros is
/// answered.
///
/// **Canary** (`rpc-hello-mac1-off-canary`): mac1 is checked with the option off;
/// the Hello without one is refused.
#[test]
fn without_mac1_a_hello_is_judged_as_before() {
    let mut w = no_mac1(|_| {});
    to_b_from(&mut w, &addr(A), &junk(10));
    assert_eq!(ents(&w), 1, "the forged Hello costs its key agreement");
    let mut plain = hello(11, None, &a_key());
    let n = plain.len() - MAC2_BYTES - MAC1_BYTES;
    plain[n..].fill(0);
    to_b_from(&mut w, &addr(A), &plain);
    assert_eq!(kinds(&from_b(&mut w)), [Kind::HelloAck], "no mac1 needed");
}

/// **A dialer under load gets through with mac1 on**: B is under load from its
/// first Hello (a threshold of no key agreement), node 1 is sent a cookie, and
/// its Hello again, with mac1 and the cookie's mac2 over it, is answered.
///
/// **Canary** (`rpc-cookie-starve-canary`): a valid mac2 still gets a cookie.
#[test]
fn with_mac1_a_dialer_under_load_gets_through_with_its_cookie() {
    let mut w = World::with_cfg(&policy_a(), &policy_b(), |c| c.cookie_load = 0);
    w.tick();
    w.pump();
    assert!(both_up(&w));
    assert_eq!((w.sent(A, Kind::Hello), w.sent(B, Kind::CookieReply), ents(&w)), (2, 1, 1));
}

// ── the ack mac ─────────────────────────────────────────────────────────

/// Node 1's key agreements, counted by its reads of the static key (one each;
/// its pair key with B was made when the topology was read).
fn a_key_reads(w: &World) -> u64 {
    w.a.st.borrow().key_reads
}

fn to_a(w: &mut World, frame: &[u8]) {
    w.a.rpc.on_frame(&mut w.a.asm, &addr(B), frame);
}

/// Node 1 dials and B answers, its answer held back: the nonce, B's HelloAck.
fn dial_and_hold_ack(w: &mut World) -> (u64, Vec<u8>) {
    w.a.rpc.tick();
    let nonce = w.a.rpc.session_with(B).unwrap().nonce;
    let hello = w.net.borrow_mut().q[1].pop_front().expect("node 1's Hello");
    to_b_from(w, &addr(A), &hello);
    let ack = w.net.borrow_mut().q[0].pop_front().expect("B's answer");
    (nonce, ack)
}

/// A HelloAck for node 1's dial of nonce `nonce` that B did not make.
fn forged_ack(nonce: u64) -> Vec<u8> {
    let mut f = vec![0x33u8; HEADER_BYTES + 81 + ACK_MAC_BYTES];
    put_header(&Header::new(Kind::HelloAck, 5, nonce, B, 1), &mut f);
    f
}

/// **A forged HelloAck costs the dialer no key agreement.** The nonce travels
/// in clear in node 1's Hello, so whoever sees it can answer: fifty forged
/// answers are refused for one MAC each, node 1 keeps dialing, and B's own
/// answer brings the session up.
///
/// **Canary** (`rpc-ack-mac-canary`): the ack mac is not checked; every forged
/// answer costs node 1 its key agreements. (`rpc-ack-mac-unsent-canary`): B
/// makes no ack mac; its answer is refused and no session comes up.
#[test]
fn a_forged_hello_ack_costs_the_dialer_no_key_agreement() {
    let mut w = World::new();
    let (nonce, ack) = dial_and_hold_ack(&mut w);
    let reads = a_key_reads(&w);
    for _ in 0..50 {
        to_a(&mut w, &forged_ack(nonce));
    }
    assert_eq!(a_key_reads(&w), reads, "one MAC each, no key agreement");
    assert_eq!(w.a.rpc.session_with(B).unwrap().state, State::Dialing);
    to_a(&mut w, &ack);
    w.pump();
    assert!(both_up(&w), "the answer B made is taken");
}

/// **The ack mac binds the header.** B's answer with its session id edited on
/// the way is refused for one MAC; the answer as B sent it is taken.
///
/// **Canary** (`rpc-ack-mac-head-canary`): the ack mac leaves the header out;
/// the edited answer costs node 1 its key agreements.
#[test]
fn an_answer_edited_on_the_way_costs_the_dialer_no_key_agreement() {
    let mut w = World::new();
    let (_, ack) = dial_and_hold_ack(&mut w);
    let mut edited = ack.clone();
    edited[4] ^= 1;
    let reads = a_key_reads(&w);
    to_a(&mut w, &edited);
    assert_eq!(a_key_reads(&w), reads, "no key agreement for an edited header");
    to_a(&mut w, &ack);
    w.pump();
    assert!(both_up(&w));
}

/// **Without mac1** (`RPC_HELLO_MAC1` off on both nodes) the dialer judges an
/// answer as before: B's ends in zeros where the ack mac goes, a forged one
/// costs node 1 a key agreement before it fails, and B's brings the session up.
///
/// **Canary** (`rpc-ack-mac-off-canary`): the ack mac is checked with the
/// option off; B's answer is refused.
#[test]
fn without_mac1_a_hello_ack_is_judged_as_before() {
    let mut w = World::with_cfgs(&policy_a(), &policy_b(), |c| c.mac1 = false, |c| c.mac1 = false);
    let (nonce, ack) = dial_and_hold_ack(&mut w);
    assert!(ack[ack.len() - ACK_MAC_BYTES..].iter().all(|&b| b == 0), "no ack mac without the option");
    let reads = a_key_reads(&w);
    to_a(&mut w, &forged_ack(nonce));
    assert_eq!(a_key_reads(&w), reads + 1, "the forged answer costs its key agreement");
    assert_eq!(w.a.rpc.session_with(B).unwrap().state, State::Dialing);
    to_a(&mut w, &ack);
    w.pump();
    assert!(both_up(&w));
}
