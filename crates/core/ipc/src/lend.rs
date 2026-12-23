// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The urgency an asynchronous publisher lends the task that serves a port. A call carries its caller's class through the wait graph; an event posted to a port has no blocked caller, so a lazy-start request or a notice would wake its server at the server's own class.
//! The source keeps the most urgent urgency published and not yet taken. The server holds it from the post (if it waits) or from the take until it waits on the port again, or until a time bound passes. Only priority is lent: never a deadline or a bandwidth, and never above what the scheduler holds back for the server.
//! The scheduler is reached through hooks set at boot, so this crate names no scheduler class.
//! The publisher is never read from the poster's arguments: a task-context poster is its own publisher, a ring's is its owner, and a post from where no hook may run hands its urgency over for the take.

/// An urgency: 0 for none (a fair publisher lends nothing), else `1 + priority number`, a lower number being more urgent. A stop or deadline publisher is priority 0.
pub type Urge = u16;
pub const NONE: Urge = 0;

/// The urgency of the calling task: its class and priority now. 0 for a fair one.
pub type PublisherHook = fn() -> Urge;
/// The urgency of the task in scheduler slot `slot` by its own class and priority, never one a lend holds it at. 0 for a fair, idle or gone task.
pub type UrgeOfHook = fn(slot: usize) -> Urge;
/// Lend `server` the urgency `urge` on behalf of `source` until [`UnlendHook`] or `bound_ns` (0: one fair slice) passes.
pub type LendHook = fn(server: u32, source: usize, urge: Urge, bound_ns: u64);
/// `server` is back on `source`: the lend ends.
pub type UnlendHook = fn(server: u32, source: usize);

azos_common::ro_hook! {
    static PUBLISHER_HOOK: PublisherHook;
}
azos_common::ro_hook! {
    static URGE_OF_HOOK: UrgeOfHook;
}
azos_common::ro_hook! {
    static LEND_HOOK: LendHook;
}
azos_common::ro_hook! {
    static UNLEND_HOOK: UnlendHook;
}

/// Boot, once, before the first user task. Unset, nothing is lent.
pub fn set_hooks(publisher: PublisherHook, urge_of: UrgeOfHook, lend: LendHook, unlend: UnlendHook) {
    PUBLISHER_HOOK.set(publisher);
    URGE_OF_HOOK.set(urge_of);
    LEND_HOOK.set(lend);
    UNLEND_HOOK.set(unlend);
}

/// How long a lend lasts without the server waiting again: one fair slice.
pub const BOUND_NS: u64 = 0;

/// Marks the source words a port makes, apart from those of a ring or a request.
const SOURCE_PORT: usize = 1 << 30;

/// The word a port's lends are made under: nonzero, one per port.
pub fn source_of(port_idx: usize) -> usize {
    SOURCE_PORT | (port_idx + 1)
}

/// Marks the source words a ring makes: the io_ring worker is lent one urgency per ring it serves.
const SOURCE_RING: usize = 1 << 29;

/// The word a ring's lends are made under: nonzero, one per slot of the ring table.
pub fn ring_source(ring: usize) -> usize {
    SOURCE_RING | (ring + 1)
}

/// The more urgent of two urgencies; 0 is none, so it never wins.
pub fn more_urgent(a: Urge, b: Urge) -> Urge {
    match (a, b) {
        (NONE, x) | (x, NONE) => x,
        (a, b) => a.min(b),
    }
}

/// The calling task's urgency. Task context only: in an interrupt the task it names is whatever was interrupted.
pub fn publisher() -> Urge {
    PUBLISHER_HOOK.get().map_or(NONE, |f| f())
}

/// The urgency of the task in slot `slot`: what a ring's owner or the holder of a reservation publishes. 0 where no hook is set.
pub fn urge_of(slot: usize) -> Urge {
    URGE_OF_HOOK.get().map_or(NONE, |f| f(slot))
}

/// What a post hands the task that serves the port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hand {
    /// The urgency is held from the wake of each waiter and by the task that takes the event: the poster runs in task context.
    Now(Urge),
    /// The urgency waits in the source for the take: the poster runs where no hook may run (a pick, a tick, an interrupt).
    Later(Urge),
}

impl Hand {
    /// Nothing is handed over.
    pub const NOTHING: Hand = Hand::Later(NONE);

    pub const fn urge(self) -> Urge {
        match self {
            Hand::Now(u) | Hand::Later(u) => u,
        }
    }

    pub const fn now(self) -> bool {
        matches!(self, Hand::Now(_))
    }
}

/// Lend `server` `urge` for port `port_idx`.
pub fn lend(server: u32, port_idx: usize, urge: Urge) {
    lend_from(server, source_of(port_idx), urge);
}

/// Lend `server`, the io_ring worker, `urge` for ring slot `ring`: its owner's urgency.
pub fn lend_ring(server: u32, ring: usize, urge: Urge) {
    lend_from(server, ring_source(ring), urge);
}

fn lend_from(server: u32, source: usize, urge: Urge) {
    if urge == NONE || server == 0 {
        return;
    }
    if let Some(f) = LEND_HOOK.get() {
        f(server, source, urge, if cfg!(feature = "port-lend-unbounded-canary") { u64::MAX } else { BOUND_NS });
    }
}

/// `server` is done with ring slot `ring`.
pub fn unlend_ring(server: u32, ring: usize) {
    if let Some(f) = UNLEND_HOOK.get() {
        f(server, ring_source(ring));
    }
}

/// `server` waits on port `port_idx` again: what it was lent for the port ends.
pub fn unlend(server: u32, port_idx: usize) {
    if cfg!(feature = "port-lend-forever-canary") {
        return;
    }
    if let Some(f) = UNLEND_HOOK.get() {
        f(server, source_of(port_idx));
    }
}

/// A stand-in scheduler for the host suites: the publisher's urgency is set by the test, a source has one lend (the most urgent urgency published to it, the first bound), and time moves by [`fake::expire`].
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Mutex;

    /// What a lend with bound 0 lasts: one fair slice.
    pub const SLICE_NS: u64 = 4_000_000;

    static PUBLISHER: AtomicU16 = AtomicU16::new(NONE);
    /// `(slot, urgency)` of each task the test made urgent.
    static SLOTS: Mutex<Vec<(usize, Urge)>> = Mutex::new(Vec::new());
    /// `(server, source, urgency, bound_ns, age_ns)`.
    static LENDS: Mutex<Vec<(u32, usize, Urge, u64, u64)>> = Mutex::new(Vec::new());

    fn lends() -> std::sync::MutexGuard<'static, Vec<(u32, usize, Urge, u64, u64)>> {
        LENDS.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publisher_now() -> Urge {
        PUBLISHER.load(Ordering::Relaxed)
    }

    fn urge_of_now(slot: usize) -> Urge {
        SLOTS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|e| e.0 == slot).map_or(NONE, |e| e.1)
    }

    fn lend_now(server: u32, source: usize, urge: Urge, bound_ns: u64) {
        let mut l = lends();
        match l.iter_mut().find(|e| e.1 == source) {
            Some(e) if e.0 == server => e.2 = more_urgent(e.2, urge),
            Some(e) => *e = (server, source, urge, bound_ns, 0),
            None => l.push((server, source, urge, bound_ns, 0)),
        }
    }

    fn unlend_now(server: u32, source: usize) {
        lends().retain(|e| !(e.0 == server && e.1 == source));
    }

    /// Install the stand-in with nothing lent and a fair publisher.
    pub fn install() {
        set_hooks(publisher_now, urge_of_now, lend_now, unlend_now);
        lends().clear();
        SLOTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        PUBLISHER.store(NONE, Ordering::Relaxed);
    }

    /// The calling task's urgency from now on.
    pub fn publish_as(urge: Urge) {
        PUBLISHER.store(urge, Ordering::Relaxed);
    }

    /// The task in slot `slot` has urgency `urge` by its own class (`urge_of`).
    pub fn set_slot_urge(slot: usize, urge: Urge) {
        let mut s = SLOTS.lock().unwrap_or_else(|e| e.into_inner());
        s.retain(|e| e.0 != slot);
        s.push((slot, urge));
    }

    /// `(server, urgency)` of each lend alive, for whatever port.
    pub fn held() -> Vec<(u32, Urge)> {
        lends().iter().map(|e| (e.0, e.2)).collect()
    }

    /// Lends alive.
    pub fn live() -> usize {
        lends().len()
    }

    /// The urgency `server` is lent for ring slot `ring`.
    pub fn held_for_ring(server: u32, ring: usize) -> Option<Urge> {
        lends().iter().find(|e| e.0 == server && e.1 == ring_source(ring)).map(|e| e.2)
    }

    /// `(server, urgency, bound_ns)` of each lend alive for port `port_idx`.
    pub fn held_for(port_idx: usize) -> Vec<(u32, Urge, u64)> {
        lends().iter().filter(|e| e.1 == source_of(port_idx)).map(|e| (e.0, e.2, e.3)).collect()
    }

    /// Let `ns` pass: the lends whose bound has run out end.
    pub fn expire(ns: u64) {
        let mut l = lends();
        for e in l.iter_mut() {
            e.4 = e.4.saturating_add(ns);
        }
        l.retain(|e| e.4 < if e.3 == 0 { SLICE_NS } else { e.3 });
    }
}
