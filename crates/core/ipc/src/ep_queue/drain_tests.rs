// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `ep_queue::tests`: a drain that is overtaken by the endpoint's new server, and the queue's calls with the turn
// `endpoint.rs` would name.

fn turn_of(ep: usize) -> u32 {
    QUEUES[ep].lock_irqsave().turn
}

fn open(ep: usize, gen: u32, owner: u32) {
    super::open(ep, gen, owner, turn_of(ep).wrapping_add(1));
}

fn set_owner(ep: usize, gen: u32, owner: u32) {
    super::set_owner(ep, gen, owner, turn_of(ep).wrapping_add(u32::from(owner != UNCLAIMED)));
}

/// The drain of the server that serves `ep`, or left it, now.
fn drain(ep: usize, code: i32, server: u32, done: impl FnMut(Completed)) -> usize {
    super::drain(ep, turn_of(ep), code, server, done)
}

const HEIR: u32 = 23;
const HEIR_IDX: usize = 11;

/// The new server ends what is left, takes the endpoint and gets two calls: one it accepts, one still queued.
fn taken_over() -> [u64; 2] {
    drain(EP, PEER_DIED, SERVER, |_| {});
    set_owner(EP, GEN, HEIR);
    let calls = [2, 3].map(|i| {
        let (idx, tid) = client(i);
        call(idx, tid, EP, GEN, HEIR, HEIR_IDX, REQ, 0, NO_DONEE).expect("the new server's call")
    });
    assert_eq!(accept(HEIR_IDX, HEIR).map(|a| a.0), Some(calls[0]));
    calls
}

fn spared(calls: [u64; 2]) {
    assert!(matches!(reply(calls[0], HEIR, false, RSP), Reply::Woke { .. }), "the call in service is answered");
    assert_eq!(accept(HEIR_IDX, HEIR).map(|a| a.0), Some(calls[1]), "the queued one is still queued");
}

/// The old server's drain is overtaken between two queued calls.
#[test]
fn late_drain_spares_new_queue() {
    let _e = env();
    let old = [0, 1].map(|i| call_from(i).unwrap());
    set_owner(EP, GEN, UNCLAIMED);
    let mut calls = None;
    drain(EP, PEER_DIED, SERVER, |_| {
        calls.get_or_insert_with(taken_over);
    });
    for (i, h) in old.into_iter().enumerate() {
        assert_eq!(collect(h, client(i).1), Collected::Done(PEER_DIED, NO_DONEE), "the old server's calls all end");
    }
    spared(calls.expect("overtaken"));
}

/// The old server's drain is overtaken after its queue, between two calls in service.
#[test]
fn late_drain_spares_new_service() {
    let _e = env();
    let old = [0, 1].map(|i| call_from(i).unwrap());
    for h in old {
        assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h));
    }
    set_owner(EP, GEN, UNCLAIMED);
    let mut calls = None;
    drain(EP, PEER_DIED, SERVER, |_| {
        calls.get_or_insert_with(taken_over);
    });
    for (i, h) in old.into_iter().enumerate() {
        assert_eq!(collect(h, client(i).1), Collected::Done(PEER_DIED, NO_DONEE));
    }
    spared(calls.expect("overtaken"));
}

/// The old server's drain is overtaken by a server that leaves in its turn, alive, before its own drain: the calls made to it, one with
/// a capability in its table, are its drain's to end.
#[test]
fn late_drain_spares_left_server() {
    let _e = env();
    let old = [0, 1].map(|i| call_from(i).unwrap());
    set_owner(EP, GEN, UNCLAIMED);
    let mut calls = None;
    drain(EP, PEER_DIED, SERVER, |c| {
        assert_eq!(c.server, SERVER);
        calls.get_or_insert_with(|| {
            let accepted = taken_over()[0];
            let (idx, tid) = client(4);
            let moving = call(idx, tid, EP, GEN, HEIR, HEIR_IDX, REQ, 0x5_0001, NO_DONEE).expect("a call that moves a capability");
            set_owner(EP, GEN, UNCLAIMED);
            [accepted, moving]
        });
    });
    for (i, h) in old.into_iter().enumerate() {
        assert_eq!(collect(h, client(i).1), Collected::Done(PEER_DIED, NO_DONEE));
    }
    let mut ended = Vec::new();
    assert_eq!(drain(EP, PEER_DIED, HEIR, |c| ended.push((c.handle, c.server, c.moved_cap))), 3, "all three were left to it");
    let [accepted, moving] = calls.expect("overtaken");
    assert!(ended.contains(&(accepted, HEIR, 0)), "the call in service");
    assert!(ended.contains(&(moving, HEIR, 0x5_0001)), "the capability is looked for in the table it is in");
}

/// An endpoint has a call while one is queued, and while another task than its server holds the reply. Not once it is answered, though the
/// caller has not collected. Mutants `ipc-called-queued-unseen`, `ipc-called-held-unseen`.
#[test]
fn called_sees_any_holder() {
    let _e = env();
    assert!(!called(EP));
    let h = call_from(0).unwrap();
    assert!(called(EP) && !called(EP + 1), "queued");
    assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h));
    assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
    assert_eq!((in_service(EP, SERVER), called(EP)), (0, true), "delegated");
    assert!(matches!(reply_warrant(h, WORKER, RSP), Reply::Woke { .. }));
    assert!(!called(EP), "answered");
    assert_eq!(collect(h, client(0).1), Collected::Reply(RSP, NO_DONEE));
}
