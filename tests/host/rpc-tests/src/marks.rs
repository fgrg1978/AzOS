// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a message says of its data crosses with it or the call is refused, a body holds nothing past its end, and no number
//! a peer sends overflows a sum. Each test names its mutants (`tools/test/mutants.tsv`).

use crate::world::*;
use azos_abi::ipc_msg::{CapDesc, MsgDesc, LABEL_AGENT, LABEL_KNOWN, LABEL_REMOTE, LABEL_SERVICE, MSG_BADGED, MSG_KEEP, MSG_LATE, MSG_MORE};
use azos_abi::ipc_msg::MSG_FOR;
use azos_abi::reserved::{LABEL_WIDE_STAYS, MSG_OUTCOME_MASK};
use azos_idl::IdlError;
use azos_rpc::wire::{cav, get_desc, mark, put_desc, put_token, Caveat, Header, Kind, FRAME_MAX};
use azos_rpc::Started;

fn read(label: u32) -> MsgDesc {
    MsgDesc { label, ..raw_req(ProbeIdl::ID, ProbeIdl::OP_READ, &[7]) }
}

/// Mutants: `rpc-origin-dropped`, `rpc-wide-label-dropped`, `rpc-flags-dropped`.
#[test]
fn unmarkable_request_is_not_sent() {
    let w = up();
    let plain = read(LABEL_SERVICE);
    for (what, mut m) in [
        ("origin", MsgDesc { origin: 1, ..plain }),
        ("request", MsgDesc { request: 1, ..plain }),
        ("data that stays", MsgDesc { label_wide: LABEL_WIDE_STAYS, ..plain }),
        ("another wide label", MsgDesc { label_wide: 1, ..plain }),
        ("a message for another", MsgDesc { flags: MSG_FOR, ..plain }),
        ("an outcome", MsgDesc { flags: MSG_OUTCOME_MASK, ..plain }),
    ] {
        w.borrow_mut().call_a(&mut m);
        assert_eq!(m.words[0], IdlError::Refused.status(), "{what}");
        assert_eq!(w.borrow().sent(A, Kind::Req), 0, "{what} left the node");
    }
    let mut local = MsgDesc { flags: MSG_KEEP | MSG_BADGED | MSG_MORE | MSG_LATE, ..plain };
    w.borrow_mut().call_a(&mut local);
    assert_eq!(local.words[0], 0, "a flag of the local delivery stops nothing");
}

/// The far service works under the agent's label, which is what its kernel holds an effect to, and so does who reads the answer.
///
/// Mutants: `rpc-label-not-written`, `rpc-far-label-dropped`, `rpc-answer-label-dropped`.
#[test]
fn agent_label_holds_far_side() {
    let w = up();
    let mut m = read(LABEL_AGENT);
    w.borrow_mut().call_a(&mut m);
    assert_eq!(m.words[0], 0);
    assert_eq!(w.borrow().b.st.borrow().calls[0].label, LABEL_AGENT | LABEL_REMOTE);
    assert_eq!(m.label, LABEL_AGENT | LABEL_REMOTE);
}

/// Mutant: `rpc-agent-on-unlabelled-node`.
#[test]
fn node_without_labels_refuses_agent() {
    let mut w = World::with_cfg(&policy_a(), &policy_b(), |c| c.labels = false);
    w.establish();
    let mut m = read(LABEL_AGENT);
    w.call_a(&mut m);
    assert_eq!(m.words[0], IdlError::Refused.status());
    assert_eq!(w.b.svc.borrow().reads, 0, "nothing ran");
    let mut m = read(LABEL_SERVICE);
    w.call_a(&mut m);
    assert_eq!(m.words[0], 0, "the control");
}

/// Mutant: `rpc-unserved-mark-read`.
#[test]
fn an_unserved_mark_is_refused() {
    let mut body = [0u8; 64];
    let mut at = 0;
    put_desc(&read(LABEL_AGENT), &mut body, &mut at).unwrap();
    assert_eq!(body[2..8], [1, 0, LABEL_AGENT as u8, 0, 0, 0], "the marks, then the label");
    assert_eq!(get_desc(&body[..at], &mut 0).map(|d| d.label), Some(LABEL_AGENT));
    let kept = [mark::LABEL, mark::LABEL_WIDE, mark::OUTCOME, mark::ORIGIN, mark::REQUEST];
    assert_eq!(kept.iter().fold(0u16, |a, m| a | m).count_ones(), 5, "one bit each");
    for bit in (0..16).map(|b| 1u16 << b).filter(|b| b & mark::SERVED == 0) {
        let mut b = body;
        b[2..4].copy_from_slice(&(mark::SERVED | bit).to_le_bytes());
        assert!(get_desc(&b[..at], &mut 0).is_none(), "mark {bit:#x}");
    }
    for label in [0, LABEL_KNOWN + 1] {
        let mut b = body;
        b[4..8].copy_from_slice(&label.to_le_bytes());
        assert!(get_desc(&b[..at], &mut 0).is_none(), "label {label}");
    }
}

/// Mutants: `rpc-leftover-request`, `rpc-leftover-ping`.
#[test]
fn bytes_past_request_refused() {
    let mut w = World::new();
    let mut f = Forger::dial(&mut w, A);
    let mut body = vec![0u8; 512];
    let mut at = 0;
    put_desc(&read(0), &mut body, &mut at).unwrap();
    put_token(&f.token(ProbeIdl::ID), &mut body, &mut at).unwrap();
    let long = f.seal(Kind::Req, 1, &body[..at + 1]);
    assert_eq!(f.status(&mut w, &long), IdlError::Malformed.status());
    assert_eq!(w.b.svc.borrow().reads, 0, "nothing ran");
    let whole = f.seal(Kind::Req, 2, &body[..at]);
    assert_eq!(f.status(&mut w, &whole), 0, "the control");
    let ping = f.seal(Kind::Ping, 3, b"x");
    f.send(&mut w, &ping);
    assert!(f.answer(&mut w).is_none(), "a Ping has no body");
    let ping = f.seal(Kind::Ping, 4, b"");
    f.send(&mut w, &ping);
    assert_eq!(f.answer(&mut w).map(|(h, _)| h.kind), Some(Kind::Pong));
}

/// B calls a service this forger says it has, and gets an answer with one byte too many.
///
/// Mutant: `rpc-leftover-reply`.
#[test]
fn bytes_past_reply_refused() {
    let mut w = World::new();
    let mut ids = vec![1u8];
    ids.extend(ProbeIdl::ID.to_le_bytes());
    let mut f = Forger::try_dial_serving(&mut w, A, sk(A), 9, 0x1000_0001, &ids).expect("B answers");
    let mut body = vec![0u8; 64];
    let mut at = 0;
    put_desc(&MsgDesc { n_words: 1, ..read(0) }, &mut body, &mut at).unwrap();
    body[4..12].copy_from_slice(&0u64.to_le_bytes());
    for (extra, want) in [(1, IdlError::Malformed.status()), (0, 0)] {
        let Started::Pending(mut call) = w.b.rpc.begin(&read(0), 0x77) else { panic!("B has a session that serves it") };
        let (h, _) = f.answer(&mut w).expect("the request");
        assert_eq!(h.kind, Kind::Req);
        let rep = f.seal(Kind::Rep, h.seq, &body[..at + extra]);
        f.send(&mut w, &rep);
        assert_eq!(w.b.rpc.poll(&mut call).expect("an answer").words[0], want, "{extra} bytes too many");
    }
}

/// The durations, the count and the number of a request, each at its ends: the largest one asks for no more than this node gives.
///
/// Mutant: `rpc-peer-expiry-overflow`.
#[test]
fn peer_largest_numbers_only_shorten() {
    let mut w = World::new();
    let mut f = Forger::dial(&mut w, A);
    let c = cfg(B, 1);
    let patience = c.rto_ns * (u64::from(c.retries) + 1);
    for n in [1, MS, u64::MAX - 1, u64::MAX] {
        let mut d = raw_req(ProbeIdl::ID, ProbeIdl::OP_STORE, &[]);
        d.n_caps = 1;
        d.caps[0] = CapDesc { expiry_ns: n, ..dup_cap(0) };
        let mut token = f.token(ProbeIdl::ID);
        token.attenuate(Caveat::new(cav::EXPIRY, n)).unwrap();
        token.attenuate(Caveat::new(cav::QUOTA, n)).unwrap();
        let mut body = vec![0u8; 512];
        let mut at = 0;
        put_desc(&d, &mut body, &mut at).unwrap();
        put_token(&token, &mut body, &mut at).unwrap();
        body[at..at + 4].copy_from_slice(&16u32.to_le_bytes());
        at += 4 + 16;
        let mut h = Header { remaining_ns: n, ..Header::new(Kind::Req, f.session, n, f.node, f.epoch) };
        let mut frame = vec![0u8; FRAME_MAX];
        let len = f.chan.seal(&mut h, &body[..at], &mut frame).unwrap();
        frame.truncate(len);
        let now = w.b.st.borrow().now();
        assert_eq!(f.status(&mut w, &[frame]), 0, "{n}");
        let st = w.b.st.borrow();
        let seen = st.calls.last().unwrap();
        assert_eq!(seen.cap_expiry, [now + n.min(c.warrant_ttl_ns)], "{n}");
        assert_eq!(seen.deadline, now + n.min(patience), "{n}");
    }
}
