// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// An asynchronous publisher lends its server a priority: held at the port's ceiling and outside the real-time band, ended by the
// source or by its bound. The order against a fair hog is the EEVDF weight of the lent level, so the test reads the level.
// Canaries `async-lend-unbounded`, `async-lend-above-ceiling`, `async-lend-into-rt-band`.

use azos_sync::waitgraph::PiAttr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const SOURCE: usize = 0x5ced;
const SCENES: usize = 50;
static STOP: AtomicBool = AtomicBool::new(false);
static TID: AtomicU32 = AtomicU32::new(0);

fn server(_: usize) {
    TID.store(azos_sync::waitqueue::caller_tid(), Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        azos_sched::wq_block_current();
    }
}

fn level(tid: u32) -> Option<u32> {
    azos_sched::task_priority(tid)
}

/// The scene, or `None` when a lend ran out before the test had read it: the reading then says nothing.
fn scene(tid: u32, base: u32) -> Option<Result<(), &'static str>> {
    let floor = azos_sched::classes::async_floor();
    let rt = PiAttr::Rt { prio: 1 };
    let held = base - 2;
    for (ceiling, want, wrong) in [
        (0, floor.max(1), "a server outside the band was not lent the first level outside it"),
        (held, held, "the lend passed the port's ceiling"),
    ] {
        if azos_sched::async_lend(tid, SOURCE, rt, ceiling, 0).is_err() {
            return Some(Err("the lend was refused"));
        }
        let lent = level(tid);
        if !azos_sched::async_unlend(tid, SOURCE) {
            return None;
        }
        if lent != Some(want) {
            return Some(Err(wrong));
        }
        if level(tid) != Some(base) {
            return Some(Err("the server kept the lend after its source ended it"));
        }
    }
    Some(bounds(tid, base))
}

fn bounds(tid: u32, base: u32) -> Result<(), &'static str> {
    let fair = PiAttr::Fair { prio: 1 };
    if azos_sched::async_lend(tid, SOURCE, fair, 0, 0).is_err() || level(tid) != Some(base) {
        return Err("a fair publisher lent a priority");
    }
    if azos_sched::async_lend(tid, SOURCE, PiAttr::Rt { prio: 1 }, 0, 1_000_000).is_err() {
        return Err("the bounded lend was refused");
    }
    if !crate::ktest::until_for(200, || level(tid) == Some(base)) {
        azos_sched::async_unlend(tid, SOURCE);
        return Err("the lend outlived its bound");
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn async_lend_holds_its_rules() {
        let base = azos_sched::DEFAULT_PRIORITY;
        if base < azos_sched::classes::async_floor().max(1) + 3 {
            return azos_ktest::skip!("the default priority leaves no room under the first level outside the band");
        }
        let tid = start(base)?;
        let r = (0..SCENES).find_map(|_| scene(tid, base)).unwrap_or(Err("every lend ran out before the test read it"));
        STOP.store(true, Ordering::Release);
        azos_sched::wq_wake_by_tid(tid);
        r
    }
}

fn start(base: u32) -> Result<u32, &'static str> {
    azos_sched::task_create_affinity("async-srv", server, 0, base, -1);
    crate::ktest::wait("the server never started", || TID.load(Ordering::Acquire) != 0)?;
    Ok(TID.load(Ordering::Acquire))
}
