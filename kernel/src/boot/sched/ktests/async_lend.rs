// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// An asynchronous publisher lends its server a priority: held at the port's ceiling and outside the real-time band, ended by the
// source or by its bound. The order against a fair hog is the EEVDF weight of the lent level, so the test reads the level.
// Canaries `async-lend-unbounded`, `async-lend-above-ceiling`, `async-lend-into-rt-band`.

use azos_sync::waitgraph::PiAttr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const SOURCE: usize = 0x5ced;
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

fn scene(tid: u32, base: u32) -> Result<(), &'static str> {
    let floor = azos_sched::classes::async_floor();
    let rt = PiAttr::Rt { prio: 1 };
    let held = base - 2;
    if azos_sched::async_lend(tid, SOURCE, rt, 0, 0).is_err() {
        return Err("the lend was refused");
    }
    if level(tid) != Some(floor.max(1)) {
        return Err("a server outside the band was not lent the first level outside it");
    }
    azos_sched::async_unlend(tid, SOURCE);
    if level(tid) != Some(base) {
        return Err("the server kept the lend after its source ended it");
    }
    if azos_sched::async_lend(tid, SOURCE, rt, held, 0).is_err() || level(tid) != Some(held) {
        return Err("the lend passed the port's ceiling");
    }
    azos_sched::async_unlend(tid, SOURCE);
    let fair = PiAttr::Fair { prio: 1 };
    if azos_sched::async_lend(tid, SOURCE, fair, 0, 0).is_err() || level(tid) != Some(base) {
        return Err("a fair publisher lent a priority");
    }
    if azos_sched::async_lend(tid, SOURCE, rt, 0, 1_000_000).is_err() {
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
        let r = scene(tid, base);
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
