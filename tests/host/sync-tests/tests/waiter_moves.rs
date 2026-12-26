// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A scan of the lazy waiters of one object looks twice at each: whom it waits for, and again when it joins the list. A waiter that goes
//! to another object between the two is joined there, and lends to that owner.

use azos_sync_tests::waitgraph::*;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const WAITER: TaskId = 0;
/// Owners of the object it leaves, before and after the scan, both more urgent than it is.
const FIRST: TaskId = 1;
const SECOND: TaskId = 2;
/// Owner of the object it goes to, less urgent.
const OTHER: TaskId = 3;
const N: usize = 4;

const CALLER: PiAttr = PiAttr::Rt { prio: 20 };
const FAIR: PiAttr = PiAttr::Fair { prio: 20 };

/// The scan read what the waiter waits for.
const LOOKED: usize = 1;
/// The waiter waits lazily for the other object.
const MOVED: usize = 2;
/// The scan is over.
const SCANNED: usize = 3;
static STEP: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Of the thread that scans, not of the one that waits.
    static SCANS: Cell<bool> = const { Cell::new(false) };
}

fn wait_for(step: usize) {
    while STEP.load(Ordering::SeqCst) < step {
        std::thread::yield_now();
    }
}

struct Rec {
    cur: Mutex<[PiAttr; N]>,
    on: [AtomicUsize; N],
}

impl SchedPi for Rec {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        match t {
            WAITER => CALLER,
            OTHER => FAIR,
            _ => PiAttr::Rt { prio: 10 },
        }
    }
    /// The waiter asks once its lazy edge is there to be seen.
    fn quiet_key(&self, t: TaskId) -> u32 {
        if t == WAITER && STEP.load(Ordering::SeqCst) == LOOKED {
            STEP.store(MOVED, Ordering::SeqCst);
            wait_for(SCANNED);
        }
        self.base_attr(t).quiet_key()
    }
    fn boost(&self, t: TaskId, to: PiAttr) {
        self.cur.lock().unwrap()[t as usize] = to;
    }
    fn unboost(&self, t: TaskId, to: PiAttr) {
        self.cur.lock().unwrap()[t as usize] = to;
    }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::SeqCst);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        let on = WaitObj::from_addr(self.on[t as usize].load(Ordering::SeqCst));
        if t == WAITER && SCANS.get() && STEP.load(Ordering::SeqCst) == 0 {
            STEP.store(LOOKED, Ordering::SeqCst);
            wait_for(MOVED);
        }
        on
    }
    fn on_cpu(&self, _: TaskId) -> bool {
        false
    }
}

static S: Rec = Rec { cur: Mutex::new([FAIR; N]), on: [const { AtomicUsize::new(0) }; N] };
static G: Graph<N> = Graph::new();
static LEFT: PiWaiters = PiWaiters::new(EdgeKind::IpcCall);
static TAKEN: PiWaiters = PiWaiters::new(EdgeKind::IpcCall);

/// **A caller that moves under a scan boosts the server it now calls.**
///
/// **Canary (mutant `waitgraph-moved-waiter-unwalked`).** The call stands, the caller is in the server's list, and the server runs at its
/// own priority until something else changes.
#[test]
fn moved_waiter_boosts_its_new_owner() {
    let _armed = azos_sync_tests::watchdog::arm();
    G.register_sched(&S);
    G.set_owner(&LEFT, Some(FIRST));
    G.set_owner(&TAKEN, Some(OTHER));
    let lazy = G.stats().lazy_edges;
    G.block_on_lazy(&S, WAITER, &LEFT).unwrap();
    assert_eq!(G.stats().lazy_edges, lazy + 1, "a call of a more urgent server records only its edge");

    let waiter = std::thread::spawn(|| {
        wait_for(LOOKED);
        G.unblock_lazy(&S, WAITER, &LEFT, UnblockReason::Acquired);
        G.block_on_lazy(&S, WAITER, &TAKEN)
    });
    SCANS.set(true);
    G.set_owner(&LEFT, Some(SECOND));
    SCANS.set(false);
    assert!(TAKEN.has_waiters() && !LEFT.has_waiters(), "the scan joined it where it went: the order this test is about");
    STEP.store(SCANNED, Ordering::SeqCst);

    assert_eq!(waiter.join().unwrap(), Ok(()));
    assert_eq!(S.blocked_on(WAITER), Some(WaitObj::of(&TAKEN)));
    assert_eq!((G.effective(OTHER), S.cur.lock().unwrap()[OTHER as usize]), (Some(CALLER), CALLER), "the server it calls has its urgency");
    G.unblock_lazy(&S, WAITER, &TAKEN, UnblockReason::Acquired);
    assert_eq!(S.cur.lock().unwrap()[OTHER as usize], FAIR, "and only while it waits");
}
