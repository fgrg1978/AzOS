// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lazy start (`LAZY_START`). The first call to an unserved endpoint posts one `PORT_EVENT_LAZY` until [`claimed`]. A request made before [`bind`] is posted then.

use crate::endpoint::MAX_ENDPOINTS;
use crate::port::{PortPost, PortSourceKind};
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
    /// The task that bound: the owner of the port entry reserved for it.
    binder: u32,
}

struct State {
    serial: u64,
    bind: Option<Bind>,
    /// Per endpoint: the row a request named, `NONE` for none.
    want: [u32; MAX_ENDPOINTS],
    /// ID of the reserved or posted event for each endpoint, zero when unsent.
    posted: [u64; MAX_ENDPOINTS],
    /// Per endpoint: the request is posted to the port and no event for it was taken yet.
    queued: [bool; MAX_ENDPOINTS],
    /// `(endpoint, tid)` of each waiting call; tid 0 is a free seat.
    waiters: [(u32, u32); WAITERS],
}

static STATE: SpinLock<State> = SpinLock::new(State {
    serial: 0,
    bind: None,
    want: [NONE; MAX_ENDPOINTS],
    posted: [0; MAX_ENDPOINTS],
    queued: [false; MAX_ENDPOINTS],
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
        Some(Post { binding, ep, id })
    }
}

struct Post {
    binding: Bind,
    ep: usize,
    id: u64,
}

impl Post {
    fn deliver(self) -> bool {
        let b = self.binding;
        {
            let mut s = STATE.lock_irqsave();
            if s.bind.is_none_or(|current| current.generation != b.generation) || s.posted[self.ep] != self.id {
                return false;
            }
            s.queued[self.ep] = true;
        }
        if crate::port::port_post_bound_lending(b.port, b.epoch, PortSourceKind::Lazy, b.binder, 0, 0) != PortPost::Gone {
            return true;
        }
        let mut s = STATE.lock_irqsave();
        if s.bind.is_some_and(|current| current.generation == b.generation) && s.posted[self.ep] == self.id {
            s.bind = None;
            s.posted[self.ep] = 0;
            s.queued.fill(false);
        }
        false
    }
}

/// Bind the supervisor port, reserving `binder`'s entry in it (`Full`: the bind fails, no request is lost later), and replay outstanding requests to it.
pub fn bind(port: u32, epoch: u32, key: u64, binder: u32) -> Result<(), crate::port::PortCapError> {
    crate::port::port_reserve(port, epoch, PortSourceKind::Lazy, key, binder)?;
    let (generation, replaced) = {
        let mut s = STATE.lock_irqsave();
        let generation = s.next_id();
        let replaced = s.bind.replace(Bind { port, epoch, key, binder, generation });
        s.posted.fill(0);
        s.queued.fill(false);
        (generation, replaced)
    };
    if let Some(old) = replaced.filter(|o| (o.port, o.epoch, o.binder) != (port, epoch, binder)) {
        crate::port::port_release_bound(old.port, old.epoch, PortSourceKind::Lazy, old.binder);
    }
    let mut endpoints = 0..MAX_ENDPOINTS;
    loop {
        let post = {
            let mut s = STATE.lock_irqsave();
            if s.bind.map(|b| b.generation) != Some(generation) {
                return Ok(());
            }
            endpoints.find_map(|ep| s.reserve(ep))
        };
        let Some(post) = post else { return Ok(()) };
        post.deliver();
    }
}

/// Remove the binding `port`, `key` made. `false` when there was none.
pub fn unbind(port: u32, key: u64) -> bool {
    let removed = {
        let mut s = STATE.lock_irqsave();
        if s.bind.is_some_and(|b| b.port == port && b.key == key) {
            s.queued.fill(false);
            s.bind.take()
        } else {
            None
        }
    };
    let Some(b) = removed else { return false };
    crate::port::port_release_bound(b.port, b.epoch, PortSourceKind::Lazy, b.binder);
    true
}

/// The row of the lowest endpoint with a request posted and not yet taken, and whether others remain. The port takes it under its own lock, one event per row.
pub(crate) fn take_queued() -> Option<(u32, bool)> {
    let mut s = STATE.lock_irqsave();
    let ep = s.queued.iter().position(|&q| q)?;
    s.queued[ep] = false;
    Some((s.want[ep], s.queued.iter().any(|&q| q)))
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
            s.queued[ep] = false;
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
    use crate::port::{port_create_ref, port_destroy_ref, port_live_epoch, port_poll_ref, PortCapError, PortEvent, PORT_EVENT_LAZY};

    fn setup() -> (std::sync::MutexGuard<'static, ()>, u32, u32) {
        let g = crate::harness::serial();
        crate::port::__port_reset_for_tests();
        azos_sched::shim_reset_port_wakes();
        *STATE.lock_irqsave() = State { serial: 0, bind: None, want: [NONE; MAX_ENDPOINTS], posted: [0; MAX_ENDPOINTS], queued: [false; MAX_ENDPOINTS], waiters: [(0, 0); WAITERS] };
        let r = port_create_ref(1).expect("port");
        let epoch = port_live_epoch(r).expect("epoch");
        (g, r, epoch)
    }

    /// `lazy-claim-keeps-posted-canary`: a claim leaves the period open, so the next period's first call posts nothing.
    #[test]
    fn first_call_posts_one_wake() {
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, r, epoch) = setup();
        bind(r, epoch, 0x1A, 1).unwrap();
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
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, a, epoch) = setup();
        bind(a, epoch, 1, 1).unwrap();
        assert!(request(3, 7));
        let in_flight = {
            let mut s = STATE.lock_irqsave();
            s.want[4] = 9;
            s.reserve(4).unwrap()
        };
        port_destroy_ref(a).unwrap();
        let b = port_create_ref(1).unwrap();
        bind(b, port_live_epoch(b).unwrap(), 2, 1).unwrap();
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
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, r, epoch) = setup();
        assert!(!request(5, 2), "nobody to tell");
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
        bind(r, epoch, 1, 1).unwrap();
        assert_eq!(port_poll_ref(r).map(|e| e.source_id), Ok(2));
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
        let _ = port_destroy_ref(r);
    }

    #[test]
    fn claim_wakes_its_waiters() {
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, r, _) = setup();
        assert!(register(6, 100) && register(6, 101) && register(7, 102));
        assert_eq!(claimed(6), 2);
        assert_eq!(azos_sched::shim_port_timed_wakes(), [100, 101]);
        unregister(100);
        assert_eq!(claimed(6), 1);
        let _ = port_destroy_ref(r);
    }

    /// The requests of a dormant period are entries of the binding, not queue
    /// events: a queue full of other notices loses none and each row arrives.
    ///
    /// **Canary** `port-bound-post-fifo-canary`: the posts take the full queue.
    #[test]
    fn lazy_rows_survive_full_queue() {
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, r, epoch) = setup();
        bind(r, epoch, 0x1A, 1).unwrap();
        for k in 0..crate::port::PORT_MAX_SOURCES as u64 {
            crate::port::port_queue_event_ref(r, PortEvent { key: 100 + k, ..PortEvent::default() }).unwrap();
        }
        let drops = crate::port::port_queue_drops();
        assert!(request(3, 7) && request(4, 9) && request(5, 11));
        assert_eq!(crate::port::port_queue_drops(), drops, "nothing was refused");
        let mut rows = Vec::new();
        while let Ok(e) = port_poll_ref(r) {
            if e.source_type == PORT_EVENT_LAZY {
                rows.push(e.source_id);
            }
        }
        assert_eq!(rows, vec![7, 9, 11]);
        let _ = port_destroy_ref(r);
    }

    /// A lazy-start request posted by a real-time task lends the supervisor that takes it
    /// that task's urgency; a fair requester lends nothing.
    ///
    /// **Canary.** Post the request with `port_post_bound` (no urgency): nothing is lent.
    #[test]
    fn lazy_request_lends_urgency() {
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, r, epoch) = setup();
        crate::lend::fake::install();
        bind(r, epoch, 0x1A, 1).unwrap();
        crate::lend::fake::publish_as(0);
        assert!(request(3, 7));
        let _ = port_poll_ref(r).unwrap();
        assert_eq!(crate::lend::fake::live(), 0, "a fair requester lends nothing");
        crate::lend::fake::publish_as(51);
        assert!(request(4, 9));
        match crate::port::port_wait_begin(r, 40).unwrap() {
            crate::port::PortWaitStart::Event(e) => assert_eq!(e.source_id, 9),
            other => panic!("{other:?}"),
        }
        assert_eq!(crate::lend::fake::held_for(crate::cap::objref::PORT.idx(r) as usize), vec![(40, 51, crate::lend::BOUND_NS)]);
        let _ = port_destroy_ref(r);
    }

    /// A claimed endpoint's request is withdrawn with the claim, and a bind
    /// that finds no room fails to its binder, with nothing bound.
    ///
    /// **Canary.** Keep `queued` in `claimed`: the claimed row still arrives.
    #[test]
    fn claim_withdraws_row() {
        host_needs!(azos_limits::LAZY_START, "CONFIG_LAZY_START=y");
        let (_g, r, epoch) = setup();
        bind(r, epoch, 1, 1).unwrap();
        assert!(request(3, 7));
        claimed(3);
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "the claimed row is not started");
        let full = port_create_ref(1).unwrap();
        let full_epoch = port_live_epoch(full).unwrap();
        for i in 0..crate::port::__table_room_for_tests() as u32 {
            assert!(crate::port::port_bind(crate::cap::objref::PORT.idx(full), crate::port::PortSourceKind::Irq(i), 0));
        }
        assert_eq!(bind(full, full_epoch, 2, 1), Err(PortCapError::Full));
        assert!(request(4, 9), "the earlier binding stays");
        assert_eq!(port_poll_ref(r).map(|e| e.source_id), Ok(9));
        let _ = port_destroy_ref(r);
        let _ = port_destroy_ref(full);
    }

    #[test]
    fn wait_steps() {
        assert_eq!(step(true, 10, 10, false), Step::Go);
        assert_eq!(step(false, 9, 10, false), Step::Sleep);
        assert_eq!(step(false, 10, 10, false), Step::Expired);
        assert_eq!(step(false, 11, 10, true), Step::Interrupted);
    }
}
