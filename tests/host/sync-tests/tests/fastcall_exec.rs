// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A server replaces its image, in the slot it had. The new image serves what was queued and runs at its callers' priority; it
//! knows no call the old one had accepted. The real `fastcall.rs`, over the real queues and the real wait graph.

use azos_sync_tests::watchdog;
use std::sync::{Mutex, MutexGuard, Once};
use sync_test_ipc::endpoint::Dest;
use sync_test_ipc::ep_queue::{self, Claim, PEER_DIED, REVOKED, TAKES_ANY};
use sync_test_ipc::fastcall::{self, call_server_of, Collected, FastIpcReply};
use sync_test_sched::{self as sched, PI};

const EP: usize = 1;
const GEN: u32 = 9;
const TURN: u32 = 1;
const WORDS: [u64; 4] = [1, 2, 3, 4];

const SERVER: (usize, u32) = (2, 1002);
/// What a live update puts in its place.
const NEW: (usize, u32) = (3, 1003);
/// Callers. The first two lend, the last is less urgent than any server.
const URGENT: (usize, u32) = (6, 1006);
const MIDDLE: (usize, u32) = (7, 1007);
const PATIENT: (usize, u32) = (8, 1008);

const OWN: u8 = 50;
/// Every task and its real-time priority (the smaller the more urgent).
const TASKS: [((usize, u32), u8); 5] = [(SERVER, OWN), (NEW, OWN), (URGENT, 10), (MIDDLE, 20), (PATIENT, 60)];

/// The endpoint is open and served by `SERVER`; no call is in flight.
fn setup() -> (MutexGuard<'static, ()>, watchdog::Armed) {
    static SERIAL: Mutex<()> = Mutex::new(());
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let armed = watchdog::arm();
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        sync_test_ipc::boot();
        for ((slot, tid), prio) in TASKS {
            sched::set_task(slot, tid, tid);
            PI.set_rt(slot, prio);
        }
    });
    ep_queue::close(EP);
    fastcall::drain_endpoint(EP, TURN, REVOKED, 0);
    for (_, tid) in [URGENT, MIDDLE, PATIENT] {
        fastcall::release_all(tid);
    }
    fastcall::declare_takes(SERVER.0, TAKES_ANY);
    ep_queue::open(EP, GEN, SERVER.1, TURN);
    let _ = sched::wait::take_client_wakes();
    (g, armed)
}

fn call((slot, tid): (usize, u32)) -> u64 {
    fastcall::call(slot, tid, Dest::new(EP, GEN, SERVER.1), WORDS, 0, true).expect("the call is queued")
}

/// The scheduler's answer to the fast path: the server was parked in its accept, or not.
struct Parked(bool);

impl Claim for Parked {
    fn claim(&mut self, _slot: usize) -> bool {
        self.0
    }
}

/// The fast path takes only a call that lends nothing.
fn fast_call(parked: bool) -> Option<u64> {
    fastcall::fast_call(PATIENT.0, PATIENT.1, Dest::new(EP, GEN, SERVER.1), SERVER.0, WORDS, Parked(parked))
}

fn accepted((slot, tid): (usize, u32)) -> Option<u64> {
    fastcall::accept_v2(slot, tid).map(|a| a.0)
}

fn answered(handle: u64, by: (usize, u32)) -> bool {
    matches!(fastcall::reply(handle, by.1, false, WORDS), FastIpcReply::Woke { .. })
}

fn is_reply(handle: u64, (_, tid): (usize, u32)) -> bool {
    fastcall::collect(handle, tid) == Collected::Reply(WORDS)
}

fn is_peer_died(handle: u64, (_, tid): (usize, u32)) -> bool {
    fastcall::collect(handle, tid) == Collected::Done(i64::from(PEER_DIED))
}

/// Mutants `fastcall-exec-caller-asleep`, `fastcall-exec-ended-edge-kept`.
#[test]
fn exec_ends_accepted_calls() {
    let _s = setup();
    let taken = call(URGENT);
    assert_eq!(accepted(SERVER), Some(taken));
    let queued = call(MIDDLE);
    assert_eq!(PI.runs_at(SERVER.0), 10, "the server does not run at its caller's priority");
    fastcall::image_replaced(SERVER.1);

    assert_eq!(sched::wait::take_client_wakes(), [(URGENT.1, taken)], "exactly the accepted call's caller is woken");
    assert_eq!(call_server_of(URGENT.0), None, "an ended call keeps its edge");
    assert_eq!((call_server_of(MIDDLE.0), PI.runs_at(SERVER.0)), (Some(SERVER.0), 20), "the queued call's caller still lends");
    assert!(!answered(taken, SERVER), "a late reply reaches a caller that was told");
    assert!(is_peer_died(taken, URGENT));
    assert_eq!(accepted(SERVER), Some(queued), "the new image serves what was queued");
    assert!(answered(queued, SERVER) && is_reply(queued, MIDDLE));
    assert_eq!(PI.runs_at(SERVER.0), OWN);
}

/// The caller claims the parked server and leaves its call for it; the server is stopped before it takes it. The call was
/// accepted for the old image: it ends, and nobody finds it later. Canary `exec-accepted-kept-canary`: the caller waits for
/// ever.
#[test]
fn exec_ends_deposited_call() {
    let _s = setup();
    let h = fast_call(true).expect("the server is parked");
    assert_eq!(call_server_of(PATIENT.0), Some(SERVER.0));
    fastcall::image_replaced(SERVER.1);
    assert_eq!(sched::wait::take_client_wakes(), [(PATIENT.1, h)], "the caller waits for an answer nobody owes");
    assert_eq!(call_server_of(PATIENT.0), None);
    assert!(is_peer_died(h, PATIENT));
    assert_eq!(ep_queue::take_deposit(SERVER.0, SERVER.1), None, "the new image is given a call that ended");
}

/// Mutant `fastcall-miss-keeps-edge`.
#[test]
fn missed_claim_leaves_no_edge() {
    let _s = setup();
    assert_eq!(fast_call(false), None);
    assert_eq!(call_server_of(PATIENT.0), None, "a call that was not made keeps its edge");
    let h = call(PATIENT);
    assert_eq!((call_server_of(PATIENT.0), accepted(SERVER)), (Some(SERVER.0), Some(h)));
    assert!(answered(h, SERVER) && is_reply(h, PATIENT));
}

/// Mutant `fastcall-exec-takes-kept`.
#[test]
fn exec_forgets_declared_caps() {
    let _s = setup();
    fastcall::declare_takes(SERVER.0, 0);
    assert_eq!(fastcall::server_takes(SERVER.1), 0);
    fastcall::image_replaced(SERVER.1);
    assert_eq!(fastcall::server_takes(SERVER.1), TAKES_ANY, "a call with capabilities is refused for what the old image said");
}

/// A live update moves the queued calls, and what their callers lend, to the successor. Mutant `fastcall-rebind-old-edge-kept`.
#[test]
fn rebind_takes_lent_priority() {
    let _s = setup();
    let h = call(URGENT);
    let quiet = call(PATIENT);
    ep_queue::begin_handover(EP, GEN, SERVER.1, NEW.1).expect("the handover opens");
    ep_queue::rebind(EP, GEN, NEW.1, SERVER.0, NEW.0, |caller, _| fastcall::retarget_donation(caller, NEW.1, NEW.0))
        .expect("the successor takes over");
    assert_eq!((PI.runs_at(SERVER.0), PI.runs_at(NEW.0)), (OWN, 10));
    assert_eq!((call_server_of(URGENT.0), call_server_of(PATIENT.0)), (Some(NEW.0), Some(NEW.0)));
    assert_eq!((accepted(NEW), accepted(NEW)), (Some(h), Some(quiet)));
    assert!(answered(h, NEW) && answered(quiet, NEW) && is_reply(h, URGENT) && is_reply(quiet, PATIENT));
    assert_eq!(PI.runs_at(NEW.0), OWN);
}
