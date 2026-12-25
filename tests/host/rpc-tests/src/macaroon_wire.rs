// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_rpc::chan::{self, Channel};
use azos_crypto::noise::StaticSecret;
use azos_rpc::session::{Refusal, Remint, Session, State};
use azos_rpc::wire::{cav, get_token, put_token, Caveat, Token, TokenError, CAVEATS_MAX, TOKEN_MAX};
use azos_rpc::NodeId;

const A: NodeId = 1;
const B: NodeId = 2;
const IFACE: u32 = 0x7001;
const SESSION: u32 = 41;
const NOW: u64 = 5_000_000_000;
const TTL: u64 = 60_000_000_000;

#[test]
fn known_kinds_match_kernel_but_windows() {
    use azos_abi::cap::caveat;
    for kind in u8::MIN..=u8::MAX {
        assert_eq!(caveat::known(kind) != cav::known(kind), kind == caveat::WINDOW, "kind {kind}");
    }
    assert!(caveat::known(caveat::WINDOW));
}

fn sk(n: NodeId, salt: u8) -> [u8; 32] {
    [0x40 + n as u8 + salt; 32]
}

fn handshake(salt: u8, nonce: u64) -> (Channel, Channel) {
    let (ska, skb) = (sk(A, salt), sk(B, salt));
    let (pka, pkb) = (chan::static_public_key(&ska), chan::static_public_key(&skb));
    let pro = chan::prologue(A, B, 1, nonce);
    let mut eph_a = [0xA0u8; 32];
    eph_a[..8].copy_from_slice(&nonce.to_le_bytes());
    let mut eph_b = [0xB0u8; 32];
    eph_b[..8].copy_from_slice(&nonce.to_le_bytes());
    let mut hello = [0u8; 160];
    let (hs, n) = chan::dial(StaticSecret::new(&ska), &pkb, &pro, &eph_a, &[0u8], &mut hello).unwrap();
    let mut ack = [0u8; 160];
    let mut payload = [0u8; 64];
    let (chan_b, ack_len, _) = chan::answer(StaticSecret::new(&skb), &pka, &pro, &hello[..n], &eph_b, &[0u8], &mut ack, &mut payload).unwrap();
    let (chan_a, _) = chan::finish_dial(hs, &pkb, &ack[..ack_len], &mut payload).unwrap();
    (chan_a, chan_b)
}

fn up(chan: Channel, peer: NodeId, id: u32) -> Box<Session> {
    let mut s = Box::new(Session::free());
    s.state = State::Up;
    s.peer = peer;
    s.id = id;
    s.chan = chan;
    s.offered[0] = IFACE;
    s.n_offered = 1;
    s.granted[0] = IFACE;
    s.n_granted = 1;
    s
}

fn pair() -> (Box<Session>, Box<Session>) {
    let (ca, cb) = handshake(0, 7);
    (up(ca, B, SESSION), up(cb, A, SESSION))
}

fn token(a: &Session, caveats: &[Caveat]) -> Token {
    let mut t = a.issue(A, IFACE).expect("a session that is up, whose peer serves the interface");
    for c in caveats {
        t.attenuate(*c).unwrap();
    }
    t
}

fn wire(t: &Token) -> Vec<u8> {
    let mut buf = vec![0u8; TOKEN_MAX];
    let mut at = 0;
    put_token(t, &mut buf, &mut at).unwrap();
    buf.truncate(at);
    buf
}

fn unwire(b: &[u8]) -> Option<Token> {
    let mut at = 0;
    get_token(b, &mut at)
}

fn uses(r: &Remint) -> Vec<u64> {
    r.budget_list().iter().map(|b| b.uses).collect()
}

fn at_b(b: &Session, bytes: &[u8]) -> Result<Remint, Refusal> {
    b.remint(&unwire(bytes).ok_or(Refusal::BadChain)?, B, NOW, TTL)
}

const EXPIRY_3S: Caveat = Caveat::new(cav::EXPIRY, 3_000_000_000);
const QUOTA_4: Caveat = Caveat::new(cav::QUOTA, 4);
const OPS_0110: Caveat = Caveat::new(cav::OP_MASK, 0b0110);

#[test]
fn both_ends_derive_the_same_session_key_and_no_other_session_shares_it() {
    let (ca, cb) = handshake(0, 7);
    assert_eq!(ca.mac_key(), cb.mac_key());
    assert!(ca.mac_key().is_some());
    let (cc, _) = handshake(0, 8);
    assert_ne!(ca.mac_key(), cc.mac_key(), "another nonce, another session");
    let (cd, _) = handshake(1, 7);
    assert_ne!(ca.mac_key(), cd.mac_key(), "other static keys");
    assert_eq!(Channel::idle().mac_key(), None);
}

#[test]
fn a_valid_chain_is_accepted_and_re_minted_as_narrow_as_it_says() {
    let (a, b) = pair();
    let t = token(&a, &[EXPIRY_3S, QUOTA_4, OPS_0110]);
    let bytes = wire(&t);
    assert_eq!(unwire(&bytes), Some(t), "the wire form round-trips");
    let r = at_b(&b, &bytes).expect("a chain under the session key");
    assert_eq!(r.iface, IFACE);
    assert_eq!(r.expiry_ns, NOW + 3_000_000_000, "the token's 3 s, not the 60 s TTL");
    assert_eq!(uses(&r), [4]);
    assert_eq!(r.caveat_list(), &[Caveat::new(cav::OP_MASK, 0b0110)]);
    let r = at_b(&b, &wire(&token(&a, &[]))).unwrap();
    assert_eq!((r.expiry_ns, uses(&r), r.caveat_list().len()), (NOW + TTL, vec![], 0));
}

#[test]
fn caveat_kinds_are_one_table() {
    use azos_abi::cap::caveat as table;
    assert_eq!(
        [cav::EXPIRY, cav::QUOTA, cav::NODE, cav::OP_MASK, cav::RECEIPT, cav::DECLASSIFY,
         cav::CONFIRM, cav::RANGE, cav::CEILING, cav::PLAN, cav::WINDOW, cav::NET, cav::METHOD_MASK],
        [table::EXPIRY, table::QUOTA, table::NODE, table::OP_MASK, table::RECEIPT, table::DECLASSIFY,
         table::CONFIRM, table::RANGE, table::CEILING, table::PLAN, table::WINDOW, table::NET, table::METHOD_MASK]
    );
    assert_eq!(CAVEATS_MAX, table::CAVEATS_MAX);
}

#[test]
fn confirm_is_carried_unevaluated() {
    let (a, b) = pair();
    let r = at_b(&b, &wire(&token(&a, &[Caveat::new(cav::CONFIRM, 1)]))).expect("a known kind");
    assert_eq!(r.caveat_list(), &[Caveat::new(cav::CONFIRM, 1)]);
    assert_eq!((azos_rpc::wire::VERSION, azos_rpc::wire::VERSION_MINOR), (2, 3));
}

    /// Canary: the unchanged bytes are accepted just above, so a
    /// refusal here is the bit and not the fixture.
#[test]
fn a_tampered_caveat_is_refused_whatever_bit_changes() {
    let (a, b) = pair();
    let good = wire(&token(&a, &[EXPIRY_3S, QUOTA_4, OPS_0110]));
    assert!(at_b(&b, &good).is_ok());
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[i] ^= 1 << bit;
            assert!(at_b(&b, &bad).is_err(), "byte {i} bit {bit} changed and the token was accepted");
        }
    }
}

#[test]
fn a_widened_caveat_is_refused() {
    let (a, b) = pair();
    for (narrow, wide) in [
        (EXPIRY_3S, Caveat::new(cav::EXPIRY, 3_000_000_000_000)),
        (QUOTA_4, Caveat::new(cav::QUOTA, 4_000)),
        (OPS_0110, Caveat::new(cav::OP_MASK, u64::MAX)),
    ] {
        let mut t = token(&a, &[narrow]);
        let mut forged = wire(&t);
        forged[11..19].copy_from_slice(&wide.arg.to_le_bytes());
        assert_eq!(at_b(&b, &forged), Err(Refusal::BadChain));
        t.attenuate(Caveat::new(cav::QUOTA, 1)).unwrap();
        assert!(at_b(&b, &wire(&t)).is_ok());
    }
}

#[test]
fn a_stripped_caveat_is_refused() {
    let (a, b) = pair();
    let t = token(&a, &[EXPIRY_3S, QUOTA_4, OPS_0110]);
    let good = wire(&t);
    assert!(at_b(&b, &good).is_ok());
    let sig = &good[good.len() - 32..];
    let header = &good[..8];
    let cavs: Vec<&[u8]> = good[10..good.len() - 32].chunks(9).collect();
    assert_eq!(cavs.len(), 3);
    let rebuild = |keep: &[usize]| -> Vec<u8> {
        let mut v = header.to_vec();
        v.push(keep.len() as u8);
        v.push(0);
        for &k in keep {
            v.extend_from_slice(cavs[k]);
        }
        v.extend_from_slice(sig);
        v
    };
    assert_eq!(at_b(&b, &rebuild(&[0, 1, 2])), Ok(at_b(&b, &good).unwrap()), "the rebuild helper alone changes nothing");
    for keep in [&[0usize, 1][..], &[1, 2], &[0, 2], &[2], &[0], &[]] {
        assert_eq!(at_b(&b, &rebuild(keep)), Err(Refusal::BadChain), "kept {keep:?}");
    }
    assert_eq!(at_b(&b, &rebuild(&[2, 1, 0])), Err(Refusal::BadChain), "reordered");
    let bare = token(&a, &[]);
    assert_ne!(wire(&bare)[wire(&bare).len() - 32..], *sig);
}

#[test]
fn an_appended_caveat_is_accepted_and_only_narrows() {
    let (a, b) = pair();
    let t = token(&a, &[EXPIRY_3S, OPS_0110]);
    let before = at_b(&b, &wire(&t)).unwrap();
    let mut relayed = unwire(&wire(&t)).unwrap();
    relayed.attenuate(Caveat::new(cav::EXPIRY, 1_000_000_000)).unwrap();
    relayed.attenuate(Caveat::new(cav::OP_MASK, 0b0011)).unwrap();
    let after = at_b(&b, &wire(&relayed)).expect("the appended chain verifies");
    assert_eq!(after.expiry_ns, NOW + 1_000_000_000);
    assert!(after.expiry_ns < before.expiry_ns);
    assert_eq!(after.caveat_list(), &[Caveat::new(cav::OP_MASK, 0b0010)], "0110 & 0011");
    assert_eq!(at_b(&b, &wire(&t)), Ok(before));
    let mut q = token(&a, &[QUOTA_4]);
    let first = at_b(&b, &wire(&q)).unwrap().budget_list()[0].lineage;
    q.attenuate(Caveat::new(cav::QUOTA, 9)).unwrap();
    let r = at_b(&b, &wire(&q)).unwrap();
    assert_eq!(uses(&r), [4, 9]);
    assert_eq!(r.budget_list()[0].lineage, first, "attenuation keeps the lineage of the caveat it follows");
    assert_ne!(r.budget_list()[1].lineage, first);
    q.attenuate(Caveat::new(cav::QUOTA, 2)).unwrap();
    assert_eq!(uses(&at_b(&b, &wire(&q)).unwrap()), [4, 9, 2]);
}

#[test]
fn a_chain_under_the_wrong_session_key_is_refused() {
    let (a, b) = pair();
    let (a2, b2) = {
        let (ca, cb) = handshake(0, 99);
        (up(ca, B, SESSION), up(cb, A, SESSION))
    };
    let foreign = wire(&token(&a2, &[EXPIRY_3S]));
    assert_eq!(at_b(&b, &foreign), Err(Refusal::BadChain), "same session number, another handshake");
    assert!(at_b(&b2, &foreign).is_ok());

    let ours = wire(&token(&a, &[EXPIRY_3S]));
    let (_, b_other_id) = {
        let (ca, cb) = handshake(0, 7);
        (up(ca, B, SESSION + 1), up(cb, A, SESSION + 1))
    };
    assert_eq!(at_b(&b_other_id, &ours), Err(Refusal::BadChain), "another session id");
    let reflected = b.issue(B, IFACE).unwrap();
    assert_eq!(b.remint(&reflected, B, NOW, TTL), Err(Refusal::WrongIssuer));
    assert!(a.remint(&reflected, A, NOW, TTL).is_ok());
    let mut other = unwire(&ours).unwrap();
    other.iface = IFACE + 1;
    let mut b3 = pair().1;
    b3.granted[1] = IFACE + 1;
    b3.n_granted = 2;
    assert_eq!(b3.remint(&other, B, NOW, TTL), Err(Refusal::BadChain));
}

#[test]
fn the_re_minted_warrant_is_held_to_this_node() {
    let (a, b) = pair();
    let tok = |c: &[Caveat]| wire(&token(&a, c));
    assert_eq!(at_b(&b, &tok(&[Caveat::new(cav::EXPIRY, TTL * 10)])).unwrap().expiry_ns, NOW + TTL);
    let t = unwire(&tok(&[])).unwrap();
    assert_eq!(b.remint(&t, B, NOW, 0).unwrap().expiry_ns, 0);
    let t = unwire(&tok(&[EXPIRY_3S])).unwrap();
    assert_eq!(b.remint(&t, B, NOW, 0).unwrap().expiry_ns, NOW + 3_000_000_000);
    let r = at_b(&b, &tok(&[Caveat::new(cav::NODE, B as u64)])).unwrap();
    assert_eq!(r.caveat_list().len(), 0, "the kernel would refuse every use of a NODE caveat");
    assert_eq!(at_b(&b, &tok(&[Caveat::new(cav::NODE, 9)])), Err(Refusal::WrongNode));
    assert_eq!(at_b(&b, &tok(&[Caveat::new(cav::EXPIRY, 0)])), Err(Refusal::Lapsed));
    assert_eq!(at_b(&b, &tok(&[Caveat::new(cav::QUOTA, 0)])), Err(Refusal::Spent));
    assert_eq!(at_b(&b, &tok(&[Caveat::new(cav::OP_MASK, 0b01), Caveat::new(cav::OP_MASK, 0b10)])), Err(Refusal::NoOps));
    assert_eq!(uses(&at_b(&b, &tok(&[Caveat::new(cav::QUOTA, u64::MAX)])).unwrap()), [u64::MAX]);
    let recv = Caveat::new(cav::RECEIPT, 77);
    let r = at_b(&b, &tok(&[recv, OPS_0110, EXPIRY_3S])).unwrap();
    assert_eq!(r.caveat_list(), &[Caveat::new(cav::OP_MASK, 0b0110), recv]);
    let r = at_b(&b, &tok(&[recv, recv, recv, recv])).unwrap();
    assert_eq!(r.caveat_list(), &[recv, recv, recv, recv], "four reserved kinds, no mask to make room for");
    let decl = Caveat::new(cav::DECLASSIFY, 5);
    assert_eq!(at_b(&b, &tok(&[decl])), Err(Refusal::Declassify));
    assert_eq!(at_b(&b, &tok(&[recv, OPS_0110, decl])), Err(Refusal::Declassify));
}

#[test]
fn a_session_that_is_not_up_or_does_not_serve_the_interface_refuses() {
    let (a, mut b) = pair();
    let t = token(&a, &[]);
    b.granted[0] = IFACE + 5;
    assert_eq!(b.remint(&t, B, NOW, TTL), Err(Refusal::NotGranted), "B does not serve it to A");
    b.granted[0] = IFACE;
    b.state = State::Dialing;
    assert_eq!(b.remint(&t, B, NOW, TTL), Err(Refusal::NotUp));
    b.state = State::Up;
    assert!(b.remint(&t, B, NOW, TTL).is_ok());
    b.clear();
    b.state = State::Up;
    assert_eq!(b.remint(&t, B, NOW, TTL), Err(Refusal::NoKey), "a cleared channel keeps no key");
    let mut a = a;
    assert_eq!(a.issue(A, IFACE + 5), None);
    a.state = State::Dialing;
    assert_eq!(a.issue(A, IFACE), None);
}

#[test]
fn bounded_list_rejects_unknown_kind() {
    let (a, b) = pair();
    let mut t = token(&a, &[]);
    for _ in 0..CAVEATS_MAX {
        t.attenuate(Caveat::new(cav::QUOTA, 8)).unwrap();
    }
    assert_eq!(t.attenuate(Caveat::new(cav::QUOTA, 8)), Err(TokenError::Full));
    assert_eq!(t.caveats().len(), CAVEATS_MAX, "a refused caveat is not half added");
    assert!(at_b(&b, &wire(&t)).is_ok(), "the refused append preserved the chain");
    let mut t = token(&a, &[]);
    assert_eq!(t.attenuate(Caveat::new(0, 1)), Err(TokenError::UnknownKind));
    assert_eq!(t.attenuate(Caveat::new(14, 1)), Err(TokenError::UnknownKind));
    let mut one = wire(&token(&a, &[QUOTA_4]));
    for (at, v) in [(8, 9u8), (10, 0), (10, 14), (9, 1)] {
        let old = one[at];
        one[at] = v;
        assert_eq!(unwire(&one), None, "byte {at} = {v}");
        one[at] = old;
    }
    assert!(unwire(&one).is_some());
    assert_eq!(unwire(&one[..one.len() - 1]), None);
    let mut at = 0;
    let mut long = one.clone();
    long.extend_from_slice(&[0xEE; 5]);
    assert!(get_token(&long, &mut at).is_some());
    assert_eq!(at, one.len());
}

#[test]
fn rpc_token_roundtrips_eight_caveats() {
    let (a, b) = pair();
    let list: [Caveat; 8] = core::array::from_fn(|i| Caveat::new(cav::QUOTA, i as u64 + 1));
    let t = token(&a, &list);
    let bytes = wire(&t);
    assert_eq!(bytes.len(), TOKEN_MAX);
    let parsed = unwire(&bytes).unwrap();
    assert_eq!(parsed, t);
    assert_eq!(parsed.caveats(), list);
    let r = b.remint(&parsed, B, NOW, TTL).unwrap();
    assert_eq!(uses(&r), [1, 2, 3, 4, 5, 6, 7, 8]);

    let mut over = bytes;
    over[8] = 9;
    over.extend_from_slice(&[0; 9]);
    assert_eq!(unwire(&over), None);
}

#[test]
fn window_stays_local() {
    assert!(azos_abi::cap::caveat::known(cav::WINDOW));
    assert!(!cav::known(cav::WINDOW));
    let (a, _) = pair();
    let mut t = token(&a, &[QUOTA_4]);
    let original = t;
    assert_eq!(t.attenuate(Caveat::new(cav::WINDOW, 1)), Err(TokenError::LocalOnly));
    assert_eq!(t, original);
    let mut bytes = wire(&t);
    bytes[10] = cav::WINDOW;
    let mut at = 0;
    assert_eq!(get_token(&bytes, &mut at), None);
    assert_eq!(at, 0);
}

#[test]
fn remint_refuses_reserved_kinds() {
    let (a, b) = pair();
    for kind in [cav::RANGE, cav::CEILING, cav::PLAN, cav::NET, cav::METHOD_MASK] {
        let t = token(&a, &[Caveat::new(kind, 1)]);
        assert_eq!(at_b(&b, &wire(&t)), Err(Refusal::ReservedKind));
    }
}

#[test]
fn remint_bounds_local_derive() {
    let (a, b) = pair();
    let receipt = Caveat::new(cav::RECEIPT, 77);
    let mut t = token(&a, &[receipt; 4]);
    assert_eq!(at_b(&b, &wire(&t)).unwrap().caveat_list(), &[receipt; 4]);
    t.attenuate(OPS_0110).unwrap();
    assert_eq!(at_b(&b, &wire(&t)), Err(Refusal::TooManyLocalCaveats));
}
