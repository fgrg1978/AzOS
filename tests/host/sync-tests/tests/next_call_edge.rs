// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A caller awake for another reason (its timer, a spurious wake) collects as soon as its answer shows, and calls again,
//! while the hart that ended the call may stand anywhere in its own steps. The real `fastcall.rs`, over the real queues and
//! the real wait graph; the caller gets its turn between two steps of the other hart.

use azos_sync_tests::{watchdog, waitgraph};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, Once};
use sync_test_ipc::endpoint::Dest;
use sync_test_ipc::ep_queue::{self, REVOKED};
use sync_test_ipc::fastcall::{self, call_server_of, Collected, Delegated, FastIpcReply};
use sync_test_sched::{self as sched, At, PI};

const GEN: u32 = 9;
const TURN: u32 = 1;
const WORDS: [u64; 4] = [1, 2, 3, 4];

const CALLER: usize = 3;
const OTHER_CALLER: usize = 4;
const GONE: u32 = 99;
const FIRST: usize = 1;
const SECOND: usize = 2;

/// Real-time priorities, the smaller the more urgent.
const CALLERS: u8 = 50;
const ABOVE: u8 = 10;
const BELOW: u8 = 90;

const fn tid(slot: usize) -> u32 {
    1000 + slot as u32
}

/// Endpoint and server of the first call.
const HERE: (usize, usize) = (1, FIRST);
/// Where the next call goes: another server, or the same one on another endpoint.
const NEXT: [(usize, usize); 2] = [(2, SECOND), (3, FIRST)];

static HANDLE: AtomicU64 = AtomicU64::new(0);
static NEXT_CALL: AtomicUsize = AtomicUsize::new(0);
static CALLED_AGAIN: AtomicBool = AtomicBool::new(false);

fn call_from(slot: usize, (ep, server): (usize, usize), donate: bool) -> u64 {
    fastcall::call(slot, tid(slot), Dest::new(ep, GEN, tid(server)), WORDS, 0, donate).expect("the call is queued")
}

/// Collect the first answer and make the next call. Nothing while there is no answer.
fn caller_turn() {
    if CALLED_AGAIN.load(SeqCst) || fastcall::collect(HANDLE.load(SeqCst), tid(CALLER)) == Collected::Nothing {
        return;
    }
    HANDLE.store(call_from(CALLER, NEXT[NEXT_CALL.load(SeqCst)], true), SeqCst);
    CALLED_AGAIN.store(true, SeqCst);
}

fn setup() -> (MutexGuard<'static, ()>, watchdog::Armed) {
    static SERIAL: Mutex<()> = Mutex::new(());
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let armed = watchdog::arm();
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        sync_test_ipc::boot();
        for slot in [FIRST, SECOND, CALLER, OTHER_CALLER] {
            sched::set_task(slot, tid(slot), tid(slot));
        }
        for slot in [CALLER, OTHER_CALLER] {
            PI.set_rt(slot, CALLERS);
        }
    });
    (g, armed)
}

fn accept_first() -> u64 {
    fastcall::accept_v2(FIRST, tid(FIRST)).expect("the first call").0
}

fn answered(r: FastIpcReply) {
    assert!(matches!(r, FastIpcReply::Woke { .. }), "the reply is refused");
}

type End = (&'static str, fn());

/// Every end, every place the other hart can stand in, every next call.
fn next_call_survives(ends: &[End]) {
    for &(name, end) in ends {
        for at in [At::CallEnds, At::WaitClears(CALLER)] {
            // Behind a less urgent server the next call is queued and boosts. The first is always lazy.
            for (next, boosts) in [(0, false), (0, true), (1, false)] {
                let case = format!("{name}, {at:?}, next {next}, boosts {boosts}");
                for (ep, server) in [HERE, NEXT[0], NEXT[1]] {
                    ep_queue::open(ep, GEN, tid(server), TURN);
                }
                PI.set_rt(FIRST, ABOVE);
                let own = if boosts { BELOW } else { ABOVE };
                PI.set_rt(SECOND, own);
                NEXT_CALL.store(next, SeqCst);
                CALLED_AGAIN.store(false, SeqCst);
                HANDLE.store(call_from(CALLER, HERE, true), SeqCst);
                assert_eq!(call_server_of(CALLER), Some(FIRST), "{case}: the first call has no edge");
                assert!(waitgraph::edge_is_quiet(&PI, CALLER as waitgraph::TaskId), "{case}: the first edge is not lazy");

                sched::step_at(at, caller_turn);
                end();
                assert!(!sched::step_pending(), "{case}: the caller never ran in between");
                if !CALLED_AGAIN.load(SeqCst) {
                    assert_eq!(call_server_of(CALLER), None, "{case}: an ended call keeps its edge");
                }
                caller_turn();
                assert!(CALLED_AGAIN.load(SeqCst), "{case}: no answer");

                let server = NEXT[next].1;
                assert_eq!(call_server_of(CALLER), Some(server), "{case}: the next call lost its edge");
                assert_eq!(PI.runs_at(server), if boosts { CALLERS } else { ABOVE }, "{case}: the next server's priority");
                fastcall::abandon(HANDLE.load(SeqCst), tid(CALLER));
                assert_eq!(call_server_of(CALLER), None, "{case}: a withdrawn call keeps its edge");
                assert_eq!((PI.runs_at(FIRST), PI.runs_at(SECOND)), (ABOVE, own), "{case}: a waiter left behind");
                for (ep, _) in [HERE, NEXT[0], NEXT[1]] {
                    ep_queue::close(ep);
                    fastcall::drain_endpoint(ep, TURN, REVOKED, 0);
                }
            }
        }
    }
}

/// **Canary.** `ipc-late-retire-canary`: the edge is dropped after the answer is published, and the next call's goes with it.
#[test]
fn answer_spares_next_calls_edge() {
    let _s = setup();
    next_call_survives(&[
        ("reply", || answered(fastcall::reply(accept_first(), tid(FIRST), false, WORDS))),
        ("warrant", || answered(fastcall::reply_warrant(accept_first(), tid(FIRST), WORDS))),
        ("reply and accept", || {
            let h = accept_first();
            let other = call_from(OTHER_CALLER, HERE, false);
            let (r, taken) = fastcall::reply_then_accept(h, tid(FIRST), false, WORDS, FIRST);
            answered(r);
            assert_eq!(taken.map(|a| a.0), Some(other));
            answered(fastcall::reply(other, tid(FIRST), false, WORDS));
            assert!(fastcall::collect(other, tid(OTHER_CALLER)) == Collected::Reply(WORDS));
        }),
    ]);
}

/// The same for a call that ends with a code. **Canary.** `ipc-late-retire-canary`.
#[test]
fn completion_spares_next_calls_edge() {
    let _s = setup();
    let _ = sched::wait::take_client_wakes();
    fn told_once() {
        let told: Vec<u32> = sched::wait::take_client_wakes().into_iter().map(|(who, _)| who).collect();
        assert_eq!(told, [tid(CALLER)], "the caller is woken once");
    }
    next_call_survives(&[
        ("endpoint gone", || {
            ep_queue::close(HERE.0);
            fastcall::drain_endpoint(HERE.0, TURN, REVOKED, tid(FIRST));
            told_once();
        }),
        ("holder gone", || {
            assert_eq!(fastcall::delegate(accept_first(), tid(FIRST), GONE), Delegated::Gone);
            told_once();
        }),
        ("refused by a v1 accept", || {
            ep_queue::stamp_badge(CALLER, 0);
            assert!(fastcall::accept(FIRST, tid(FIRST)).is_none());
            told_once();
        }),
        ("server exec'd", || {
            accept_first();
            fastcall::image_replaced(tid(FIRST));
            told_once();
        }),
    ]);
}
