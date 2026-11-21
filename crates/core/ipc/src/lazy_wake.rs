// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel half of lazy start (Kconfig `LAZY_START`).
//!
//! The component manager binds one port source (`PORT_SRC_LAZY`). The first
//! call, or lend of a capability, that finds the endpoint of a dormant lazy
//! row unserved ([`request`]) posts one `PORT_EVENT_LAZY` to that port, naming
//! the row, and no more until the endpoint is claimed ([`claimed`]). A call
//! waits for the claim registered as a waiter ([`register`]) and is woken by
//! it: there is no loop that looks again. A request made before the manager
//! has bound is kept and posted when it does.

use crate::endpoint::MAX_ENDPOINTS;
use crate::port::{PortEvent, PORT_EVENT_LAZY};
use azos_sync::SpinLock;

const NONE: u32 = u32::MAX;
/// Callers that may wait at once (Kconfig `LAZY_START_WAITERS`).
const WAITERS: usize = azos_limits::LAZY_START_WAITERS;

#[derive(Clone, Copy)]
struct Bind {
    port: u32,
    epoch: u32,
    key: u64,
}

struct State {
    bind: Option<Bind>,
    /// Per endpoint: the row a request named, `NONE` for none.
    want: [u32; MAX_ENDPOINTS],
    /// Per endpoint: the event for `want` was posted.
    posted: [bool; MAX_ENDPOINTS],
    /// `(endpoint, tid)` of each waiting call; tid 0 is a free seat.
    waiters: [(u32, u32); WAITERS],
}

static STATE: SpinLock<State> = SpinLock::new(State {
    bind: None,
    want: [NONE; MAX_ENDPOINTS],
    posted: [false; MAX_ENDPOINTS],
    waiters: [(0, 0); WAITERS],
});

fn post(b: Bind, row: u32) -> bool {
    let ev = PortEvent { key: b.key, source_type: PORT_EVENT_LAZY, source_id: row, ..PortEvent::default() };
    crate::port::port_queue_event_bound(b.port, b.epoch, ev)
}

/// The manager binds `port` (live at `epoch`) with `key`; what was asked
/// before is posted now. A second bind replaces the first.
pub fn bind(port: u32, epoch: u32, key: u64) {
    let b = Bind { port, epoch, key };
    STATE.lock_irqsave().bind = Some(b);
    loop {
        let next = {
            let mut s = STATE.lock_irqsave();
            let Some(i) = (0..MAX_ENDPOINTS).find(|&i| s.want[i] != NONE && !s.posted[i]) else { return };
            s.posted[i] = true;
            (i, s.want[i])
        };
        if !post(b, next.1) {
            let mut s = STATE.lock_irqsave();
            s.posted[next.0] = false;
            s.bind = None;
            return;
        }
    }
}

/// Remove the binding `port`, `key` made. `false` when there was none.
pub fn unbind(port: u32, key: u64) -> bool {
    let mut s = STATE.lock_irqsave();
    if s.bind.is_some_and(|b| b.port == port && b.key == key) {
        s.bind = None;
        true
    } else {
        false
    }
}

/// A call or a lend reached endpoint `ep` of the dormant lazy row `row`:
/// post the event unless this dormant period already did. `true` when it
/// posted one.
pub fn request(ep: usize, row: usize) -> bool {
    if !azos_limits::LAZY_START || ep >= MAX_ENDPOINTS {
        return false;
    }
    let b = {
        let mut s = STATE.lock_irqsave();
        s.want[ep] = row as u32;
        if s.posted[ep] {
            return false;
        }
        let Some(b) = s.bind else { return false };
        s.posted[ep] = true;
        b
    };
    if post(b, row as u32) {
        return true;
    }
    let mut s = STATE.lock_irqsave();
    s.posted[ep] = false;
    s.bind = None;
    false
}

/// A server claimed endpoint `ep`: the next dormant period posts again, and
/// the calls waiting for it are woken. How many were woken.
// The canary feature is the host suite's (`tests/host/ipc-tests`).
#[allow(unexpected_cfgs)]
pub fn claimed(ep: usize) -> usize {
    if !azos_limits::LAZY_START || ep >= MAX_ENDPOINTS {
        return 0;
    }
    let mut tids = [0u32; WAITERS];
    let mut n = 0;
    {
        let mut s = STATE.lock_irqsave();
        // Gate canary: a claim leaves the period open, so the next dormant one posts nothing.
        if !cfg!(feature = "lazy-claim-keeps-posted-canary") {
            s.want[ep] = NONE;
            s.posted[ep] = false;
        }
        for &(e, t) in s.waiters.iter() {
            if e as usize == ep && t != 0 {
                tids[n] = t;
                n += 1;
            }
        }
    }
    for &t in &tids[..n] {
        azos_sched::wait::wake_port_timed_waiter(t);
    }
    n
}

/// Seat the calling task `tid` as a waiter for endpoint `ep`; `false` when
/// every seat is taken.
pub fn register(ep: usize, tid: u32) -> bool {
    let mut s = STATE.lock_irqsave();
    match s.waiters.iter_mut().find(|w| w.1 == 0) {
        Some(w) => {
            *w = (ep as u32, tid);
            true
        }
        None => false,
    }
}

/// Give up the seat of `tid`.
pub fn unregister(tid: u32) {
    for w in STATE.lock_irqsave().waiters.iter_mut().filter(|w| w.1 == tid) {
        *w = (0, 0);
    }
}

/// What a waiting call does next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// The server claimed the endpoint: make the call.
    Go,
    /// The call's deadline passed with no server: `Deadline`.
    Expired,
    /// A stop request ended the wait.
    Interrupted,
    /// Sleep until woken or the deadline.
    Sleep,
}

/// The decision after each wake, in the order the answers matter: a server
/// wins over a deadline that passed in the same instant, and a stop over
/// sleeping on.
pub const fn step(served: bool, now: u64, deadline: u64, stop: bool) -> Step {
    if served {
        Step::Go
    } else if stop {
        Step::Interrupted
    } else if now >= deadline {
        Step::Expired
    } else {
        Step::Sleep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::{port_create_ref, port_destroy_ref, port_live_epoch, port_poll_ref, PortCapError};

    fn setup() -> (std::sync::MutexGuard<'static, ()>, u32, u32) {
        let g = crate::harness::serial();
        crate::port::__port_reset_for_tests();
        azos_sched::shim_reset_port_wakes();
        *STATE.lock_irqsave() = State { bind: None, want: [NONE; MAX_ENDPOINTS], posted: [false; MAX_ENDPOINTS], waiters: [(0, 0); WAITERS] };
        let r = port_create_ref(1).expect("port");
        let epoch = port_live_epoch(r).expect("epoch");
        (g, r, epoch)
    }

    /// **The first call that reaches a dormant row's endpoint posts exactly one
    /// wake event**, naming the row, however many more come before a server
    /// claims it; the claim opens the next dormant period.
    ///
    /// **Canary** `lazy-claim-keeps-posted-canary`: a claim leaves the period
    /// open, so the next period's first call posts nothing.
    #[test]
    fn first_call_posts_one_wake() {
        if !azos_limits::LAZY_START {
            return;
        }
        let (_g, r, epoch) = setup();
        bind(r, epoch, 0x1A);
        assert!(request(3, 7));
        assert!(!request(3, 7) && !request(3, 7), "a second call posts nothing");
        let e = port_poll_ref(r).unwrap();
        assert_eq!((e.source_type, e.key, e.source_id), (PORT_EVENT_LAZY, 0x1A, 7));
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "one event, not three");
        claimed(3);
        assert!(request(3, 7), "a dormant row again posts again");
        assert_eq!(port_poll_ref(r).map(|e| e.source_id), Ok(7));
        assert!(request(4, 9), "another endpoint has its own period");
        let _ = port_destroy_ref(r);
    }

    /// A request made before the manager bound is posted at the bind, once;
    /// a lazy row with no bound port wakes nothing and the caller waits for its
    /// deadline.
    #[test]
    fn request_before_bind_is_kept() {
        if !azos_limits::LAZY_START {
            return;
        }
        let (_g, r, epoch) = setup();
        assert!(!request(5, 2), "nobody to tell");
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
        bind(r, epoch, 1);
        assert_eq!(port_poll_ref(r).map(|e| e.source_id), Ok(2));
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
        let _ = port_destroy_ref(r);
    }

    /// A claim wakes the calls waiting for that endpoint and no others.
    #[test]
    fn claim_wakes_its_waiters() {
        if !azos_limits::LAZY_START {
            return;
        }
        let (_g, r, _) = setup();
        assert!(register(6, 100) && register(6, 101) && register(7, 102));
        assert_eq!(claimed(6), 2);
        assert_eq!(azos_sched::shim_port_timed_wakes(), [100, 101]);
        unregister(100);
        assert_eq!(claimed(6), 1);
        let _ = port_destroy_ref(r);
    }

    /// The wait's decisions: a server wins over a deadline reached in the same
    /// instant, a stop beats sleeping on, and with the deadline passed and no
    /// server the call expires (`Deadline`, `DeadlineExpired` to a typed client).
    #[test]
    fn wait_steps() {
        assert_eq!(step(true, 10, 10, false), Step::Go);
        assert_eq!(step(false, 9, 10, false), Step::Sleep);
        assert_eq!(step(false, 10, 10, false), Step::Expired);
        assert_eq!(step(false, 11, 10, true), Step::Interrupted);
    }
}
