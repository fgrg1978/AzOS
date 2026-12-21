// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lazy start (`LAZY_START`). The first call to an unserved endpoint posts one `PORT_EVENT_LAZY` until [`claimed`]. A request made before [`bind`] is posted then.

use crate::endpoint::MAX_ENDPOINTS;
use crate::port::{PortEvent, PORT_EVENT_LAZY};
use azos_sync::SpinLock;

const NONE: u32 = u32::MAX;
/// Callers that may wait at once (Kconfig `LAZY_START_WAITERS`).
const WAITERS: usize = azos_limits::LAZY_START_WAITERS;

#[derive(Clone, Copy)]
struct Bind {
    generation: u64,
    port: u32,
    epoch: u32,
    key: u64,
}

struct State {
    serial: u64,
    bind: Option<Bind>,
    /// Per endpoint: the row a request named, `NONE` for none.
    want: [u32; MAX_ENDPOINTS],
    /// ID of the reserved or posted event for each endpoint, zero when unsent.
    posted: [u64; MAX_ENDPOINTS],
    /// `(endpoint, tid)` of each waiting call; tid 0 is a free seat.
    waiters: [(u32, u32); WAITERS],
}

static STATE: SpinLock<State> = SpinLock::new(State {
    serial: 0,
    bind: None,
    want: [NONE; MAX_ENDPOINTS],
    posted: [0; MAX_ENDPOINTS],
    waiters: [(0, 0); WAITERS],
});

impl State {
    fn next_id(&mut self) -> u64 {
        self.serial = self.serial.wrapping_add(1).max(1);
        self.serial
    }

    fn reserve(&mut self, ep: usize) -> Option<Post> {
        let binding = self.bind?;
        if self.want[ep] == NONE || self.posted[ep] != 0 {
            return None;
        }
        let id = self.next_id();
        self.posted[ep] = id;
        Some(Post { binding, ep, row: self.want[ep], id })
    }
}

struct Post {
    binding: Bind,
    ep: usize,
    row: u32,
    id: u64,
}

impl Post {
    fn deliver(self) -> bool {
        let b = self.binding;
        let ev = PortEvent { key: b.key, source_type: PORT_EVENT_LAZY, source_id: self.row, ..PortEvent::default() };
        if crate::port::port_queue_event_bound(b.port, b.epoch, ev) {
            return true;
        }
        let mut s = STATE.lock_irqsave();
        if s.bind.is_some_and(|current| current.generation == b.generation) && s.posted[self.ep] == self.id {
            s.bind = None;
            s.posted[self.ep] = 0;
        }
        false
    }
}

/// Bind the supervisor port and replay outstanding requests to it.
pub fn bind(port: u32, epoch: u32, key: u64) {
    let generation = {
        let mut s = STATE.lock_irqsave();
        let generation = s.next_id();
        s.bind = Some(Bind { port, epoch, key, generation });
        s.posted.fill(0);
        generation
    };
    let mut endpoints = 0..MAX_ENDPOINTS;
    loop {
        let post = {
            let mut s = STATE.lock_irqsave();
            if s.bind.map(|b| b.generation) != Some(generation) {
                return;
            }
            endpoints.find_map(|ep| s.reserve(ep))
        };
        let Some(post) = post else { return };
        post.deliver();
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

/// Endpoint `ep` of dormant row `row` was reached. Posts once per dormant period. `true` when this call posted.
pub fn request(ep: usize, row: usize) -> bool {
    if !azos_limits::LAZY_START || ep >= MAX_ENDPOINTS {
        return false;
    }
    let post = {
        let mut s = STATE.lock_irqsave();
        s.want[ep] = row as u32;
        s.reserve(ep)
    };
    post.is_some_and(Post::deliver)
}

/// Endpoint `ep` was claimed. The next dormant period posts again. Returns how many waiters were woken.
#[allow(unexpected_cfgs, reason = "the canary feature is the host suite's")]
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
            s.posted[ep] = 0;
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

/// Seat `tid` as a waiter for `ep`. `false` when every seat is taken.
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

/// A server beats a deadline that passed in the same instant, and a stop beats sleeping on.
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
        *STATE.lock_irqsave() = State { serial: 0, bind: None, want: [NONE; MAX_ENDPOINTS], posted: [0; MAX_ENDPOINTS], waiters: [(0, 0); WAITERS] };
        let r = port_create_ref(1).expect("port");
        let epoch = port_live_epoch(r).expect("epoch");
        (g, r, epoch)
    }

    /// `lazy-claim-keeps-posted-canary`: a claim leaves the period open, so the next period's first call posts nothing.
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

    #[test]
    fn rebind_replays_outstanding_rows() {
        if !azos_limits::LAZY_START { return; }
        let (_g, a, epoch) = setup();
        bind(a, epoch, 1);
        assert!(request(3, 7));
        let in_flight = {
            let mut s = STATE.lock_irqsave();
            s.want[4] = 9;
            s.reserve(4).unwrap()
        };
        port_destroy_ref(a).unwrap();
        let b = port_create_ref(1).unwrap();
        bind(b, port_live_epoch(b).unwrap(), 2);
        assert!(!in_flight.deliver());
        for row in [7, 9] {
            assert_eq!(port_poll_ref(b).map(|e| (e.key, e.source_id)), Ok((2, row)));
        }
        assert!(!request(3, 7));
        assert_eq!(port_poll_ref(b), Err(PortCapError::Empty));
        assert!(request(5, 11));
        assert_eq!(port_poll_ref(b).map(|e| e.source_id), Ok(11));
    }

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

    #[test]
    fn wait_steps() {
        assert_eq!(step(true, 10, 10, false), Step::Go);
        assert_eq!(step(false, 9, 10, false), Step::Sleep);
        assert_eq!(step(false, 10, 10, false), Step::Expired);
        assert_eq!(step(false, 11, 10, true), Step::Interrupted);
    }
}
