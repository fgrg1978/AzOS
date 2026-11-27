// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel call task's slot (`azos_devif::call_slot`): one call in flight,
//! who joins it, what an abandoned call leaves behind, and how long an idle
//! task may sleep through a wake that came too early.

use azos_devif::call_slot::{call_wait_for, carried_deadline_ns, composes, CallWait, park_reason, timed_wait_step, CallSlot, Poll, TimedWait, BUSY};
use azos_idl::{IdlError, MsgDesc};

fn req(word: u64) -> MsgDesc {
    let mut m = MsgDesc::default();
    m.n_words = 1;
    m.words[0] = word;
    m
}

#[test]
fn a_second_call_is_busy_while_one_is_in_flight() {
    let mut s = CallSlot::<2, false, false>::new();
    s.post(1, 100, None, &req(1)).unwrap();
    assert_eq!(s.post(2, 100, None, &req(2)).err(), Some(BUSY));
    assert_eq!(s.post(2, 100, None, &req(1)).err(), Some(BUSY), "an equal request does not join a slot that does not share");
}

#[test]
fn a_shared_slot_gives_an_equal_request_the_same_answer_and_refuses_another() {
    let mut s = CallSlot::<3, true, false>::new();
    let a = s.post(1, 100, None, &req(7)).unwrap();
    let b = s.post(2, 100, None, &req(7)).unwrap();
    assert_eq!(s.post(3, 100, None, &req(8)).err(), Some(BUSY));
    assert_eq!(s.post(3, 100, Some(5), &req(7)).err(), Some(BUSY), "another node is another request");
    let t = s.take().unwrap();
    let mut ans = req(7);
    ans.words[1] = 42;
    let woken = s.finish(t.seq, &ans, Ok(()));
    assert!(!woken.orphan);
    assert_eq!(woken.waiters[..2], [(1, 100), (2, 100)]);
    for w in [a.waiter, b.waiter] {
        match s.poll(w, 0).0 {
            Poll::Answer(m, Ok(())) => assert_eq!(m.words[1], 42),
            _ => panic!("no answer"),
        }
    }
    assert!(s.post(1, 100, None, &req(9)).is_ok(), "the slot is free again");
}

#[test]
fn no_place_to_wait_is_busy() {
    let mut s = CallSlot::<1, true, false>::new();
    s.post(1, 100, None, &req(1)).unwrap();
    assert_eq!(s.post(2, 100, None, &req(1)).err(), Some(BUSY));
}

#[test]
fn every_park_is_on_the_one_reason_a_wake_names() {
    assert_eq!(park_reason(10), park_reason(20_000));
}

#[test]
fn a_client_that_joins_a_posted_call_wakes_the_task() {
    let mut s = CallSlot::<2, true, false>::new();
    assert!(s.post(1, 100, None, &req(1)).unwrap().wake);
    assert!(s.post(2, 100, None, &req(1)).unwrap().wake, "the first wake may have been lost");
    s.take().unwrap();
    assert!(!s.post(3, 100, None, &req(1)).is_ok_and(|p| p.wake), "a call under way needs no wake");
}

#[test]
fn a_call_nobody_took_is_withdrawn_when_its_client_gives_up() {
    let mut s = CallSlot::<1, false, false>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    assert!(matches!(s.poll(p.waiter, 49).0, Poll::Pending));
    assert!(matches!(s.poll(p.waiter, 50).0, Poll::Expired));
    assert!(s.take().is_none());
    assert!(s.post(2, 100, None, &req(2)).is_ok());
}

#[test]
fn a_call_under_way_keeps_the_slot_busy_and_its_answer_has_no_taker() {
    let mut s = CallSlot::<1, false, false>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert!(matches!(s.poll(p.waiter, 60).0, Poll::Expired));
    assert_eq!(s.post(2, 100, None, &req(2)).err(), Some(BUSY));
    assert!(s.finish(t.seq, &req(1), Ok(())).orphan);
    assert!(s.post(2, 100, None, &req(2)).is_ok());
}

#[test]
fn the_deadline_expiry_is_not_an_answer_to_a_later_call() {
    let mut s = CallSlot::<1, false, false>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert!(s.leave(p.waiter).as_slice().is_empty());
    s.finish(t.seq, &req(1), Err(IdlError::DeadlineExpired));
    let q = s.post(2, 100, None, &req(2)).unwrap();
    assert!(matches!(s.poll(q.waiter, 0).0, Poll::Pending));
}

/// **A joiner waits to its own deadline, not to the first client's:** the
/// call ended at the deadline the slot carried is made again for the client
/// that remains, so the server keeps being lent its deadline.
///
/// **Canary.** `call-slot-joiner-cut-canary`: the joiner is answered at the
/// first client's deadline.
#[test]
fn a_joiner_waits_to_its_own_deadline() {
    let mut s = CallSlot::<2, true, false>::new();
    let a = s.post(1, 100, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    let b = s.post(2, 150, None, &req(1)).unwrap();
    let woken = s.finish(t.seq, &answer_with_caps(&[61]), Err(IdlError::DeadlineExpired));
    assert!(woken.waiters.iter().all(|w| w.0 == 0), "nobody is answered");
    assert_eq!(woken.close.as_slice(), &[61]);
    assert!(matches!(s.poll(a.waiter, 100).0, Poll::Expired));
    assert!(matches!(s.poll(b.waiter, 100).0, Poll::Pending));
    let again = s.take().expect("the call is made again for the joiner");
    assert!(again.seq == t.seq && again.msg == t.msg && again.until == 150);
    let woken = s.finish(again.seq, &req(1), Err(IdlError::DeadlineExpired));
    assert_eq!(woken.waiters[0], (2, 150));
    assert!(matches!(s.poll(b.waiter, 150).0, Poll::Answer(_, Err(IdlError::DeadlineExpired))));
    assert!(s.take().is_none());
}

#[test]
fn only_an_expired_call_bounded_by_the_shared_slot_is_made_again() {
    let mut own = req(1);
    own.deadline = 7;
    let cases = [(own, Err(IdlError::DeadlineExpired)), (req(1), Err(IdlError::Transport(-1))), (req(1), Ok(()))];
    for (msg, res) in cases {
        let mut s = CallSlot::<2, true, false>::new();
        s.post(1, 100, None, &msg).unwrap();
        let t = s.take().unwrap();
        let b = s.post(2, 150, None, &msg).unwrap();
        s.finish(t.seq, &msg, res);
        assert!(s.take().is_none());
        assert!(matches!(s.poll(b.waiter, 0).0, Poll::Answer(_, r) if r == res));
    }
    let mut s = CallSlot::<2, false, false>::new();
    s.post(1, 100, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    s.finish(t.seq, &req(1), Err(IdlError::DeadlineExpired));
    assert!(s.take().is_none(), "a slot that does not share has no joiner to call again for");
}

/// **A call through the call task reaches the server with a deadline:** the
/// call edge lends the client's priority to the server only for a call that
/// carries one, and the task's own call would otherwise carry none.
///
/// **Canary.** `call-deadline-canary`: the call carries no deadline.
#[test]
fn a_call_through_the_task_carries_the_clients_deadline_to_the_server() {
    const FREQ: u64 = 10_000_000;
    let mut s = CallSlot::<2, false, false>::new();
    let until = 5 * FREQ;
    s.post(1, until, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert_eq!(t.until, until);
    assert_eq!(carried_deadline_ns(t.msg.deadline, t.until, FREQ), 5_000_000_000);
    assert_eq!(carried_deadline_ns(7, t.until, FREQ), 7, "a deadline the client set is kept");
    assert_ne!(carried_deadline_ns(0, 0, FREQ), 0, "never 0: that means none");
}

fn answer_with_caps(handles: &[u32]) -> MsgDesc {
    let mut m = req(1);
    m.n_caps = handles.len() as u8;
    for (c, h) in m.caps.iter_mut().zip(handles) {
        c.handle = *h;
    }
    m
}

/// **A slot that shares its answer cannot lend capabilities:** each joiner
/// would close the one grant, a double close. `CallSlot::new` asserts it when
/// the slot is built (a build error for `CallSlot::<_, true, true>`).
///
/// **Canary.** `call-slot-share-lends-canary`: the pair is allowed.
#[test]
fn a_slot_that_shares_cannot_lend_capabilities() {
    assert!(!composes(true, true));
    assert!(composes(true, false) && composes(false, true) && composes(false, false));
}

/// **A slot that lends nothing hands no capability to any waiter:** the
/// answer's are closed once, by the task, however many joiners there are.
///
/// **Canary.** `call-slot-share-caps-canary`: every joiner gets the caps.
#[test]
fn a_sharing_slot_hands_no_capability_to_any_joiner() {
    let mut s = CallSlot::<2, true, false>::new();
    let a = s.post(1, 100, None, &req(1)).unwrap();
    let b = s.post(2, 100, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    let woken = s.finish(t.seq, &answer_with_caps(&[31, 32]), Ok(()));
    assert!(!woken.orphan);
    assert_eq!(woken.close.as_slice(), &[31, 32], "closed once, by the task");
    for w in [a.waiter, b.waiter] {
        match s.poll(w, 0).0 {
            Poll::Answer(m, Ok(())) => assert_eq!(m.n_caps, 0, "a joiner holds no grant to close"),
            _ => panic!("no answer"),
        }
    }
}

#[test]
fn a_lending_slot_gives_its_client_the_capability_and_closes_nothing() {
    let mut s = CallSlot::<1, false, true>::new();
    let p = s.post(1, 100, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    let woken = s.finish(t.seq, &answer_with_caps(&[41]), Ok(()));
    assert!(woken.close.as_slice().is_empty());
    match s.poll(p.waiter, 0).0 {
        Poll::Answer(m, Ok(())) => assert_eq!((m.n_caps, m.caps[0].handle), (1, 41)),
        _ => panic!("no answer"),
    }
}

#[test]
fn an_answer_nobody_waits_for_is_closed_by_the_task_in_either_kind_of_slot() {
    let mut s = CallSlot::<1, false, true>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert!(matches!(s.poll(p.waiter, 60).0, Poll::Expired));
    let woken = s.finish(t.seq, &answer_with_caps(&[51]), Ok(()));
    assert!(woken.orphan);
    assert_eq!(woken.close.as_slice(), &[51]);
}

/// **A server stuck past the deadline cannot hold a close back:** its client
/// gets `Expired` (`DeadlineExpired` through the call task), the slot stays
/// busy, and what an earlier answer left in the call task's table comes back to
/// whoever is leaving, at once. There is no queue for the task to drain between
/// calls, so none can fill: any number of unread answers come back whole.
///
/// **Canary.** `call-close-held-canary`: the capabilities are not given back.
#[test]
fn a_call_task_stuck_past_the_deadline_still_lets_closes_go() {
    let mut s = CallSlot::<1, false, true>::new();
    let a = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    s.finish(t.seq, &answer_with_caps(&[21, 22]), Ok(()));
    assert_eq!(s.leave(a.waiter).as_slice(), &[21, 22]);

    let b = s.post(2, 100, None, &req(2)).unwrap();
    s.take().unwrap();
    let (polled, unread) = s.poll(b.waiter, 100);
    assert!(matches!(polled, Poll::Expired), "the client does not wait past its deadline");
    assert!(unread.as_slice().is_empty());
    assert_eq!(s.post(3, 200, None, &req(3)).err(), Some(BUSY), "the server holds the slot");

    for round in 0..64u32 {
        let mut full = CallSlot::<1, false, true>::new();
        let p = full.post(1, 50, None, &req(1)).unwrap();
        let t = full.take().unwrap();
        let h: [u32; 8] = core::array::from_fn(|i| round * 8 + i as u32 + 1);
        full.finish(t.seq, &answer_with_caps(&h), Ok(()));
        assert_eq!(full.leave(p.waiter).as_slice(), &h, "none lost, none left to a queue");
    }
}

/// The tick the call task's wait for a server ends at: the first tick whose
/// step is `Settle`, within `limit`.
fn settles_at(until: u64, limit: u64) -> Option<u64> {
    (0..limit).find(|&now| timed_wait_step(now, until) == TimedWait::Settle)
}

/// **The wait ends at the deadline the call carries.**
///
/// **Canary.** `call-wait-untimed-canary`: it never does.
#[test]
fn a_wait_ends_at_deadline() {
    assert_eq!(timed_wait_step(99, 100), TimedWait::Sleep);
    assert_eq!(timed_wait_step(100, 100), TimedWait::Settle);
    assert_eq!(timed_wait_step(101, 100), TimedWait::Settle);
}

/// **A server that is alive and never answers frees the slot at the deadline,
/// and the next call is served:** the call task leaves the call when its wait
/// ends, so the slot's job is finished then, not when the server answers.
///
/// **Canary.** `call-wait-untimed-canary`.
#[test]
fn a_hung_server_frees_slot() {
    let mut s = CallSlot::<2, false, false>::new();
    let first = s.post(1, 100, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    let freed_at = settles_at(t.until, 1_000).expect("the wait never ends: the slot stays busy and every later call is Busy");
    assert_eq!(freed_at, 100);
    assert!(matches!(s.poll(first.waiter, freed_at).0, Poll::Expired));
    let woken = s.finish(t.seq, &req(1), Err(IdlError::DeadlineExpired));
    assert!(woken.orphan && woken.close.as_slice().is_empty());
    s.post(2, 300, None, &req(2)).expect("the slot is free for the next call");
    let next = s.take().unwrap();
    assert_eq!(next.msg.words[0], 2, "the next call is the one served");
}

const TIMER_HZ: u64 = 10_000_000;

/// **A call with a deadline waits on the timer, to that deadline** (a user call
/// as a kernel one: one rule), on the tick the deadline falls on, rounded up so
/// it is never reached early.
///
/// **Canary.** `call-deadline-handoff-canary`: it takes the direct hand-off, and
/// a server that never answers keeps the caller.
#[test]
fn a_deadline_waits_on_timer() {
    assert_eq!(call_wait_for(2_000_000_000, 0, TIMER_HZ), CallWait::Timer(20_000_000));
    assert_eq!(call_wait_for(150, 0, TIMER_HZ), CallWait::Timer(2), "rounded up: 1.5 ticks end at the second");
}

/// **A call without a deadline takes the direct hand-off, as before:** no timer
/// is armed for a wait that only the answer ends. A deadline on a clock the
/// timer does not read is not waited on either.
///
/// **Canary.** `call-wait-always-timed-canary`: the call sleeps on a timer of its own.
#[test]
fn no_deadline_takes_handoff() {
    assert_eq!(call_wait_for(0, 0, TIMER_HZ), CallWait::Handoff);
    assert_eq!(call_wait_for(2_000_000_000, 1, TIMER_HZ), CallWait::Handoff);
}
