// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An answer ends the boost its caller lent, and the replier keeps the CPU from there until that caller is woken. The real
//! `fastcall.rs`, over the real queues, the real wait graph and the real preemption counter.

use azos_sync_tests::{preempt, watchdog};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, Once};
use sync_test_ipc::endpoint::Dest;
use sync_test_ipc::ep_queue::{self, REVOKED};
use sync_test_ipc::fastcall::{self, Collected, FastIpcReply};
use sync_test_sched::{self as sched, At, PI};

const GEN: u32 = 11;
const TURN: u32 = 1;
const WORDS: [u64; 4] = [5, 6, 7, 8];
const EP: usize = 1;
const SERVER: usize = 1;
const CALLER: usize = 3;
const NEXT_CALLER: usize = 4;

const fn tid(slot: usize) -> u32 {
    1000 + slot as u32
}

static OFF_AT_END: AtomicBool = AtomicBool::new(false);

fn edge_ends() {
    OFF_AT_END.store(preempt::disabled(), SeqCst);
}

fn setup() -> (MutexGuard<'static, ()>, watchdog::Armed) {
    static SERIAL: Mutex<()> = Mutex::new(());
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let armed = watchdog::arm();
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        sync_test_ipc::boot();
        for slot in [SERVER, CALLER, NEXT_CALLER] {
            sched::set_task(slot, tid(slot), tid(slot));
        }
        PI.set_rt(CALLER, 50);
        PI.set_rt(SERVER, 90);
    });
    (g, armed)
}

fn call(slot: usize) -> u64 {
    fastcall::call(slot, tid(slot), Dest::new(EP, GEN, tid(SERVER)), WORDS, 0, true).expect("the call is queued")
}

/// Open the endpoint, make a call and take it: the handle.
fn served() -> u64 {
    ep_queue::open(EP, GEN, tid(SERVER), TURN);
    let _ = sched::wait::take_client_wakes();
    let _ = sched::wait::take_preemptible_wakes();
    let h = call(CALLER);
    assert_eq!(fastcall::accept_v2(SERVER, tid(SERVER)).map(|a| a.0), Some(h), "the call is taken");
    OFF_AT_END.store(false, SeqCst);
    sched::step_at(At::CallEnds, edge_ends);
    h
}

fn closed() {
    ep_queue::close(EP);
    fastcall::drain_endpoint(EP, TURN, REVOKED, 0);
    let _ = sched::wait::take_client_wakes();
}

/// The boost ended and the caller was woken inside one section with preemption off.
fn whole(case: &str, woken: &[(u32, u64)]) {
    assert!(!sched::step_pending(), "{case}: the caller's edge never ended");
    assert!(OFF_AT_END.load(SeqCst), "{case}: the boost ended with preemption on");
    assert_eq!(sched::wait::take_client_wakes(), woken, "{case}: the answered caller is woken once");
    assert_eq!(sched::wait::take_preemptible_wakes(), 0, "{case}: the replier could lose the CPU before the wake");
    assert!(!preempt::disabled(), "{case}: preemption stays off after the reply");
}

/// **Canary.** `ipc-reply-late-wake-canary`: preemption comes back before the wake, and the wake is counted preemptible.
/// Mutant `ipc-reply-wake-preemptible`: the section is not taken at all.
#[test]
fn reply_keeps_cpu_until_wake() {
    let _s = setup();
    let answers: [(&str, fn(u64) -> FastIpcReply); 2] = [
        ("reply", |h| fastcall::reply_waking(h, tid(SERVER), false, WORDS, |_| {})),
        ("warrant", |h| fastcall::reply_warrant_waking(h, tid(SERVER), WORDS, |_| {})),
    ];
    for (case, answer) in answers {
        let h = served();
        assert!(matches!(answer(h), FastIpcReply::Woke { .. }), "{case}: the reply is refused");
        whole(case, &[(tid(CALLER), h)]);
        assert!(fastcall::collect(h, tid(CALLER)) == Collected::Reply(WORDS), "{case}: no answer");
        closed();
    }
}

/// A reply that takes the next call gives the donation back and wakes its caller in the same section. Without a next call the
/// donation stays in the answered record and the wake is the caller's hand-off: nothing is woken here.
/// Mutant `ipc-reply-accept-wake-preemptible`: the section is not taken.
#[test]
fn reply_accept_wakes_in_section() {
    let _s = setup();
    let h = served();
    let other = call(NEXT_CALLER);
    let (r, next) = fastcall::reply_then_accept(h, tid(SERVER), false, WORDS, SERVER);
    assert!(matches!(r, FastIpcReply::Woke { .. }), "the reply is refused");
    assert_eq!(next.map(|a| a.0), Some(other), "the next call is taken");
    whole("next call", &[(tid(CALLER), h)]);
    assert!(fastcall::collect(h, tid(CALLER)) == Collected::Reply(WORDS));
    assert!(matches!(fastcall::reply_waking(other, tid(SERVER), false, WORDS, |_| {}), FastIpcReply::Woke { .. }));
    assert!(fastcall::collect(other, tid(NEXT_CALLER)) == Collected::Reply(WORDS));
    closed();

    let h = served();
    sched::step_at(At::CallEnds, || {});
    let (r, next) = fastcall::reply_then_accept(h, tid(SERVER), false, WORDS, SERVER);
    assert!(matches!(r, FastIpcReply::Woke { .. }) && next.is_none());
    assert_eq!(sched::wait::take_client_wakes(), [], "the wake is owed to the hand-off");
    assert!(fastcall::collect(h, tid(CALLER)) == Collected::Reply(WORDS));
    closed();
}
