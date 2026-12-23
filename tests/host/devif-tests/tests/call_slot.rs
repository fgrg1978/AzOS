// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel call task's slot: one call in flight, who joins it, and what an abandoned call leaves.

use azos_abi::cap::HandleWord;
use azos_devif::call_slot::{call_wait_for, carried_deadline_ns, composes, CallWait, park_reason, timed_wait_step, CallSlot, Poll, TimedWait, BUSY};
use azos_idl::{IdlError, MsgDesc};

fn req(word: u64) -> MsgDesc {
    let mut m = MsgDesc::default();
    m.n_words = 1;
    m.words[0] = word;
    m
}

#[test]
fn second_call_busy_in_flight() {
    let mut s = CallSlot::<2, false, false>::new();
    s.post(1, 100, None, &req(1)).unwrap();
    assert_eq!(s.post(2, 100, None, &req(2)).err(), Some(BUSY));
    assert_eq!(s.post(2, 100, None, &req(1)).err(), Some(BUSY), "an equal request does not join a slot that does not share");
}

#[test]
fn shared_slot_equal_request_answer() {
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
fn no_place_to_wait_busy() {
    let mut s = CallSlot::<1, true, false>::new();
    s.post(1, 100, None, &req(1)).unwrap();
    assert_eq!(s.post(2, 100, None, &req(1)).err(), Some(BUSY));
}

#[test]
fn every_park_names_one_reason() {
    assert_eq!(park_reason(10), park_reason(20_000));
}

#[test]
fn joining_posted_call_wakes_task() {
    let mut s = CallSlot::<2, true, false>::new();
    assert!(s.post(1, 100, None, &req(1)).unwrap().wake);
    assert!(s.post(2, 100, None, &req(1)).unwrap().wake, "the first wake may have been lost");
    s.take().unwrap();
    assert!(!s.post(3, 100, None, &req(1)).is_ok_and(|p| p.wake), "a call under way needs no wake");
}

#[test]
fn untaken_call_withdrawn_on_giveup() {
    let mut s = CallSlot::<1, false, false>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    assert!(matches!(s.poll(p.waiter, 49).0, Poll::Pending));
    assert!(matches!(s.poll(p.waiter, 50).0, Poll::Expired));
    assert!(s.take().is_none());
    assert!(s.post(2, 100, None, &req(2)).is_ok());
}

#[test]
fn inflight_call_busy_no_taker() {
    let mut s = CallSlot::<1, false, false>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert!(matches!(s.poll(p.waiter, 60).0, Poll::Expired));
    assert_eq!(s.post(2, 100, None, &req(2)).err(), Some(BUSY));
    assert!(s.finish(t.seq, &req(1), Ok(())).orphan);
    assert!(s.post(2, 100, None, &req(2)).is_ok());
}

#[test]
fn deadline_expiry_not_later_answer() {
    let mut s = CallSlot::<1, false, false>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert!(s.leave(p.waiter).as_slice().is_empty());
    s.finish(t.seq, &req(1), Err(IdlError::DeadlineExpired));
    let q = s.post(2, 100, None, &req(2)).unwrap();
    assert!(matches!(s.poll(q.waiter, 0).0, Poll::Pending));
}

/// A call that ends at the carried deadline is made again for the client that remains, so the server keeps that client's deadline.
/// **Canary.** `call-slot-joiner-cut-canary`: the joiner is answered at the first client's deadline.
#[test]
fn joiner_waits_own_deadline() {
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
fn only_expired_shared_call_remade() {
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

/// The call edge lends the client's priority only for a call that carries a deadline. The task's own call would otherwise carry none.
/// **Canary.** `call-deadline-canary`: the call carries no deadline.
#[test]
fn task_call_carries_client_deadline() {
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

fn answer_with_caps(handles: &[HandleWord]) -> MsgDesc {
    let mut m = req(1);
    m.n_caps = handles.len() as u8;
    for (c, h) in m.caps.iter_mut().zip(handles) {
        c.handle = *h as u64;
    }
    m
}

/// Each joiner would close the one grant, a double close. `CallSlot::new` asserts it (a build error for `CallSlot::<_, true, true>`).
/// **Canary.** `call-slot-share-lends-canary`: the pair is allowed.
#[test]
fn sharing_slot_cannot_lend_caps() {
    assert!(!composes(true, true));
    assert!(composes(true, false) && composes(false, true) && composes(false, false));
}

/// The answer's capabilities are closed once, by the task, however many joiners there are.
/// **Canary.** `call-slot-share-caps-canary`: every joiner gets the caps.
#[test]
fn sharing_slot_hands_joiner_nothing() {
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
fn lending_slot_lends_closes_nothing() {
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
fn unwaited_answer_closed_by_task() {
    let mut s = CallSlot::<1, false, true>::new();
    let p = s.post(1, 50, None, &req(1)).unwrap();
    let t = s.take().unwrap();
    assert!(matches!(s.poll(p.waiter, 60).0, Poll::Expired));
    let woken = s.finish(t.seq, &answer_with_caps(&[51]), Ok(()));
    assert!(woken.orphan);
    assert_eq!(woken.close.as_slice(), &[51]);
}

/// The client gets `Expired` (`DeadlineExpired` through the call task), the slot stays busy, and an earlier answer's capabilities come back at once.
/// No queue sits between calls, so any number of unread answers come back whole.
/// **Canary.** `call-close-held-canary`: the capabilities are not given back.
#[test]
fn stuck_task_still_lets_closes() {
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
        let h: [HandleWord; 8] = core::array::from_fn(|i| round as usize * 8 + i + 1);
        full.finish(t.seq, &answer_with_caps(&h), Ok(()));
        assert_eq!(full.leave(p.waiter).as_slice(), &h, "none lost, none left to a queue");
    }
}

fn settles_at(until: u64, limit: u64) -> Option<u64> {
    (0..limit).find(|&now| timed_wait_step(now, until) == TimedWait::Settle)
}

/// **Canary.** `call-wait-untimed-canary`: it never does.
#[test]
fn a_wait_ends_at_deadline() {
    assert_eq!(timed_wait_step(99, 100), TimedWait::Sleep);
    assert_eq!(timed_wait_step(100, 100), TimedWait::Settle);
    assert_eq!(timed_wait_step(101, 100), TimedWait::Settle);
}

/// The call task leaves the call when its wait ends, so the slot is finished then, not when the server answers.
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

/// One rule for a user call and a kernel call: the timer tick is the deadline, rounded up so it is never reached early.
/// **Canary.** `call-deadline-handoff-canary`: it takes the direct hand-off, and a server that never answers keeps the caller.
#[test]
fn a_deadline_waits_on_timer() {
    assert_eq!(call_wait_for(2_000_000_000, 0, TIMER_HZ), CallWait::Timer(20_000_000));
    assert_eq!(call_wait_for(150, 0, TIMER_HZ), CallWait::Timer(2), "rounded up: 1.5 ticks end at the second");
}

/// No timer is armed for a wait that only the answer ends. A deadline on a clock the timer does not read is not waited on either.
/// **Canary.** `call-wait-always-timed-canary`: the call sleeps on a timer of its own.
#[test]
fn no_deadline_takes_handoff() {
    assert_eq!(call_wait_for(0, 0, TIMER_HZ), CallWait::Handoff);
    assert_eq!(call_wait_for(2_000_000_000, 1, TIMER_HZ), CallWait::Handoff);
}
