// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `ep_queue::tests`: a withdrawn call leaves its server the ceiling it worked under.

fn withdraw_kept(h: u64, i: usize) {
    assert!(matches!(abandon_unanswered(h, client(i).1), Settled::Abandoned(_)), "the call was answered");
}

fn withdraw_deadline(i: usize, ceiling: u64) -> u64 {
    let h = deadline_call(i, ceiling);
    withdraw_kept(h, i);
    h
}

/// A call withdrawn while served leaves its server the ceiling and only the ceiling: the record is free and the live hold gone.
/// Canary `ipc-withdraw-drops-ceiling-canary`: the first assertion goes red.
#[test]
fn withdrawn_call_keeps_ceiling() {
    let _e = env();
    let h = withdraw_deadline(0, D1);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1, "the ceiling died with the call");
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER + 1), 0, "another task of the slot");
    assert_eq!(retained::ceiling(WORKER_IDX, SERVER), 0, "another slot");
    assert_eq!(held(SERVER_IDX, SERVER), Held::None, "no warrant is held for a call that is gone");
    assert_eq!(ceiling_of(h), None, "the record keeps nothing of it");
    assert_eq!(reply(h, SERVER, false, RSP), Reply::Refused, "a late reply is still dropped");
}

/// A call not yet accepted, one with no deadline and one answered keep nothing.
#[test]
fn only_served_deadlines_kept() {
    let _e = env();
    let (idx, tid) = client(0);
    let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
    withdraw_kept(h, 0);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "queued, never accepted");
    let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
    accept_v2(SERVER_IDX, SERVER).unwrap();
    withdraw_kept(h, 0);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "a call without a deadline");
    let h = deadline_call(0, D1);
    assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
    assert_eq!(abandon_unanswered(h, tid), Settled::Answered);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "an answered call is the caller's");
}

/// The lowest ceiling stays; a later call does not raise it.
#[test]
fn kept_ceiling_never_rises() {
    let _e = env();
    let a = deadline_call(0, D2);
    let b = deadline_call(1, D1);
    let c = deadline_call(2, D2);
    withdraw_kept(a, 0);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D2);
    withdraw_kept(b, 1);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1, "the lower one");
    withdraw_kept(c, 2);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1, "a later call does not raise it");
}

/// Only the server answering the withdrawn call ends it.
#[test]
fn answer_ends_kept_ceiling() {
    let _e = env();
    let h = withdraw_deadline(0, D1);
    retained::answered(SERVER_IDX, SERVER, h + 1);
    retained::answered(SERVER_IDX, SERVER + 1, h);
    retained::answered(WORKER_IDX, SERVER, h);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1, "an answer to something else ends nothing");
    retained::answered(SERVER_IDX, SERVER, h);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the answer to the withdrawn call");
}

/// The server's next call, queued or taken on a reply, starts without the ceiling.
#[test]
fn next_call_starts_clean() {
    for via_reply in [false, true] {
        let _e = env();
        let x = call_from(2).unwrap();
        accept_v2(SERVER_IDX, SERVER).unwrap();
        withdraw_deadline(0, D1);
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1);
        let next = call_from(1).unwrap();
        let got = if via_reply {
            reply_then_accept(x, SERVER, false, RSP, SERVER_IDX).1
        } else {
            accept_v2(SERVER_IDX, SERVER)
        };
        assert_eq!(got.map(|a| a.0), Some(next));
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "reply path: {via_reply}");
    }
}

/// A call delegated to a worker leaves its ceiling to the worker.
#[test]
fn delegated_call_keeps_for_worker() {
    let _e = env();
    let b = deadline_call(0, D1);
    assert_eq!(delegate(b, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
    withdraw_kept(b, 0);
    assert_eq!(retained::ceiling(WORKER_IDX, WORKER), D1);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the old holder gave it away");
}

/// A slot taken by another task never shows the old task's ceiling.
#[test]
fn slot_reuse_shows_nothing() {
    let _e = env();
    withdraw_deadline(0, D1);
    retained::keep(SERVER_IDX, retained::Retained { server: SERVER + 1, call: 1, ceiling: D2 });
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the new task of the slot replaced it");
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER + 1), D2);
    retained::end(SERVER_IDX);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER + 1), 0, "the server is gone");
}

/// A caller that exits while its call is served leaves the ceiling as one that withdraws does.
#[test]
fn caller_exit_keeps_ceiling() {
    let _e = env();
    let _h = deadline_call(0, D1);
    let (idx, tid) = client(0);
    assert!(release_caller(idx, tid).is_some());
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1);
}

static GAP_CALL: AtomicU64 = AtomicU64::new(0);

fn server_answers() {
    retained::answered(SERVER_IDX, SERVER, GAP_CALL.load(Ordering::Relaxed));
}

/// The server answers the withdrawn handle the moment the lock is gone: the ceiling is already kept, so the answer ends it.
///
/// **Canary** (by hand): keep after the lock is dropped and the entry outlives the answer.
#[test]
fn answer_after_withdraw_ends_it() {
    let _e = env();
    let h = deadline_call(0, D1);
    GAP_CALL.store(h, Ordering::Relaxed);
    LEFT.set(Some(server_answers));
    withdraw_kept(h, 0);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the answer in the gap found nothing to end");
}

/// Two withdrawn calls leave their server both ceilings: answering the urgent one leaves the other.
/// Canary `ipc-retain-single-canary`: the later, higher ceiling is dropped, and the answer leaves none.
#[test]
fn two_withdrawn_calls_both_kept() {
    let _e = env();
    let (a, b) = (deadline_call(0, D1), deadline_call(1, D2));
    withdraw_kept(a, 0);
    withdraw_kept(b, 1);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D1);
    retained::answered(SERVER_IDX, SERVER, a);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D2, "the other withdrawn call is still being worked");
    retained::answered(SERVER_IDX, SERVER, b);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0);
}

/// Past `KEPT` calls the least urgent is forgotten, and the lowest ceiling never is.
#[test]
fn full_slot_forgets_least_urgent() {
    let _e = env();
    let put = |call: u64, ceiling: u64| retained::keep(SERVER_IDX, retained::Retained { server: SERVER, call, ceiling });
    for i in 0..retained::KEPT as u64 {
        put(i + 1, 1000 + i);
    }
    put(99, 2000);
    retained::answered(SERVER_IDX, SERVER, 99);
    put(50, 500);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 500, "the more urgent call came in");
    retained::answered(SERVER_IDX, SERVER, 50);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 1000);
    for (call, next) in [(1, 1001), (2, 1002), (3, 0)] {
        retained::answered(SERVER_IDX, SERVER, call);
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), next, "the least urgent call was the one forgotten");
    }
}

/// A reply the server makes to a withdrawn call is refused, and ends that call's ceiling, whichever door it used.
/// Canary `ipc-refused-reply-keeps-canary`: the ceiling stays.
#[test]
fn refused_reply_ends_ceiling() {
    for door in 0..3 {
        let _e = env();
        let (a, b) = (deadline_call(0, D1), deadline_call(1, D2));
        withdraw_kept(a, 0);
        withdraw_kept(b, 1);
        let r = match door {
            0 => reply(a, SERVER, false, RSP),
            1 => reply_warrant(a, SERVER, RSP),
            _ => reply_then_accept(a, SERVER, false, RSP, SERVER_IDX).0,
        };
        assert_eq!(r, Reply::Refused, "door {door}");
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D2, "door {door}: the refused call's ceiling is gone, the other's stays");
    }
}

/// A server that exited keeps nothing for a call withdrawn after, and a task that takes its slot later keeps its own.
/// Canary `ipc-retain-after-exit-canary`: the ceiling is kept.
#[test]
fn exited_server_keeps_nothing() {
    let _e = env();
    let h = deadline_call(0, D1);
    retained::closed(SERVER_IDX, SERVER);
    withdraw_kept(h, 0);
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the entry came back after the exit");
    retained::keep(SERVER_IDX, retained::Retained { server: SERVER + 1, call: 7, ceiling: D2 });
    assert_eq!(retained::ceiling(SERVER_IDX, SERVER + 1), D2, "the next task of the slot");
}
