// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// the wait graph, stage 1. Early, on a private graph driven by a
// recording scheduler (the kernel's graph moves real tasks): the transitive chain A <- B <- C boosts A to
// C and each release gives back what it no longer earns; a cycle is EDEADLK
// with both tasks unchanged; a DL donor's absolute deadline is inherited;
// `attr_changed` of a waiter re-boosts its owner; a chain one link past
// PI_MAX_DEPTH is counted and not boosted at its root. Late: the
// registered class hooks read the running task. Canary
// `canary=pi-depth-1` (one owner per walk): `waitgraph_transitive_chain`,
// `waitgraph_dl_donor_and_attr_changed` (attr_changed never reaches the
// owner) and `waitgraph_depth_cap` (only the last link is boosted) are
// `not ok`; `waitgraph_cycle_edeadlk` stays `ok`.

use azos_sync::spinlock::SpinLock;
use azos_sync::waitgraph::{
    EdgeKind, Graph, PiAttr, PiWaiters, SchedPi, TaskId, UnblockReason, WaitError, WaitObj,
    PI_MAX_DEPTH,
};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const N: usize = 64;

struct Rec {
    base: SpinLock<[PiAttr; N]>,
    cur: SpinLock<[PiAttr; N]>,
    on: [AtomicUsize; N],
}

impl Rec {
    fn set_base(&self, t: TaskId, a: PiAttr) {
        self.base.lock_irqsave()[t as usize] = a;
        self.cur.lock_irqsave()[t as usize] = a;
    }
    fn cur(&self, t: TaskId) -> PiAttr {
        self.cur.lock_irqsave()[t as usize]
    }
}

impl SchedPi for Rec {
    fn base_attr(&self, t: TaskId) -> PiAttr { self.base.lock_irqsave()[t as usize] }
    fn boost(&self, t: TaskId, to: PiAttr) { self.cur.lock_irqsave()[t as usize] = to; }
    fn unboost(&self, t: TaskId, to: PiAttr) { self.cur.lock_irqsave()[t as usize] = to; }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

static S: Rec = Rec {
    base: SpinLock::new([PiAttr::Fair { prio: 20 }; N]),
    cur: SpinLock::new([PiAttr::Fair { prio: 20 }; N]),
    on: [const { AtomicUsize::new(0) }; N],
};
static G: Graph<N> = Graph::new();
static REG: AtomicBool = AtomicBool::new(false);
static O: [PiWaiters; 48] = [const { PiWaiters::new(EdgeKind::Mutex) }; 48];

fn g() -> &'static Graph<N> {
    if !REG.swap(true, Ordering::Relaxed) {
        G.register_sched(&S);
    }
    &G
}

const fn rt(p: u8) -> PiAttr {
    PiAttr::Rt { prio: p }
}

azos_ktest::ktest! {
    fn waitgraph_transitive_chain() {
        let g = g();
        S.set_base(1, PiAttr::Fair { prio: 20 });
        S.set_base(2, rt(20));
        S.set_base(3, rt(5));
        g.set_owner(&O[0], Some(1));
        g.set_owner(&O[1], Some(2));
        g.block_on(2, &O[0]).map_err(|_| "B could not block on A's object")?;
        g.block_on(3, &O[1]).map_err(|_| "C could not block on B's object")?;
        if S.cur(2) != rt(5) {
            return Err("B was not boosted to C");
        }
        if S.cur(1) != rt(5) {
            return Err("A was not boosted to C through B (transitive inversion)");
        }
        if g.release(1, &O[0]) != Some(2) || S.cur(1) != (PiAttr::Fair { prio: 20 }) {
            return Err("A's release did not unboost it or name B");
        }
        g.set_owner(&O[0], Some(2));
        g.unblock(2, &O[0], UnblockReason::Acquired);
        if g.release(2, &O[1]) != Some(3) || S.cur(2) != rt(20) {
            return Err("B's release of O1 left C's boost");
        }
        g.unblock(3, &O[1], UnblockReason::Acquired);
        let _ = g.release(2, &O[0]);
        Ok(())
    }
}

azos_ktest::ktest! {
    fn waitgraph_cycle_edeadlk() {
        let g = g();
        S.set_base(6, rt(30));
        S.set_base(7, rt(10));
        g.set_owner(&O[3], Some(6));
        g.set_owner(&O[4], Some(7));
        g.block_on(6, &O[4]).map_err(|_| "D could not block on E's object")?;
        let before = (S.cur(6), S.cur(7), g.stats().deadlocks);
        if g.block_on(7, &O[3]) != Err(WaitError::Deadlock)
            || WaitError::Deadlock.status() != azos_abi::error::Status::Deadlock
        {
            return Err("the cycle D -> E -> D was not refused with Deadlock");
        }
        if S.blocked_on(7).is_some() || O[3].has_waiters() {
            return Err("the refused block stayed enqueued");
        }
        if (S.cur(6), S.cur(7), g.stats().deadlocks) != (before.0, before.1, before.2 + 1) {
            return Err("a refused block moved a priority or was not counted");
        }
        g.unblock(6, &O[4], UnblockReason::Interrupted);
        Ok(())
    }
}

azos_ktest::ktest! {
    fn waitgraph_dl_donor_and_attr_changed() {
        let g = g();
        S.set_base(8, rt(30));
        S.set_base(9, PiAttr::Dl { deadline_ns: 1_000 });
        g.set_owner(&O[6], Some(8));
        g.block_on(9, &O[6]).map_err(|_| "the DL donor could not block")?;
        if S.cur(8) != (PiAttr::Dl { deadline_ns: 1_000 }) {
            return Err("the owner did not inherit the DL donor's deadline");
        }
        S.set_base(11, PiAttr::Fair { prio: 20 });
        S.set_base(12, rt(40));
        g.set_owner(&O[7], Some(11));
        g.block_on(12, &O[7]).map_err(|_| "the RT waiter could not block")?;
        S.set_base(12, rt(3));
        g.attr_changed(12);
        if S.cur(11) != rt(3) {
            return Err("attr_changed of a waiter did not re-boost its owner");
        }
        g.unblock(9, &O[6], UnblockReason::Timeout);
        g.unblock(12, &O[7], UnblockReason::Timeout);
        if S.cur(8) != rt(30) || S.cur(11) != (PiAttr::Fair { prio: 20 }) {
            return Err("leaving waiters left their owners boosted");
        }
        Ok(())
    }
}

azos_ktest::ktest! {
    fn waitgraph_depth_cap() {
        let g = g();
        // A chain of PI_MAX_DEPTH + 1 owners, built from its root.
        let links = PI_MAX_DEPTH + 1;
        let (first, obj0) = (13u32, 8usize);
        if first as usize + links + 1 > N || obj0 + links > O.len() {
            return Err("the ktest's graph is too small for PI_MAX_DEPTH");
        }
        for k in 0..=links as u32 {
            S.set_base(first + k, PiAttr::Fair { prio: 20 });
        }
        for k in 0..links {
            g.set_owner(&O[obj0 + k], Some(first + k as u32));
        }
        for k in 1..links {
            g.block_on(first + k as u32, &O[obj0 + k - 1]).map_err(|_| "a chain link could not block")?;
        }
        let capped = g.stats().depth_capped;
        S.set_base(first + links as u32, rt(1));
        g.block_on(first + links as u32, &O[obj0 + links - 1]).map_err(|_| "the chain's head could not block")?;
        if g.stats().depth_capped != capped + 1 {
            return Err("a walk past PI_MAX_DEPTH was not counted");
        }
        if S.cur(first) != (PiAttr::Fair { prio: 20 }) || S.cur(first + 1) != rt(1) {
            return Err("the walk did not stop boosting exactly at PI_MAX_DEPTH");
        }
        // A PI futex wait behind as many owners is refused, nothing boosted.
        static F: [PiWaiters; PI_MAX_DEPTH + 1] = [const { PiWaiters::new(EdgeKind::FutexPi) }; PI_MAX_DEPTH + 1];
        let first = first + links as u32 + 1;
        if first as usize + links + 1 > N {
            return Err("the ktest's graph is too small for PI_MAX_DEPTH");
        }
        for k in 0..=links as u32 {
            S.set_base(first + k, PiAttr::Fair { prio: 20 });
        }
        for (k, f) in F.iter().enumerate() {
            g.set_owner(f, Some(first + k as u32));
            if k > 0 {
                g.block_on(first + k as u32, &F[k - 1]).map_err(|_| "a PI futex link could not block")?;
            }
        }
        let head = first + links as u32;
        S.set_base(head, rt(1));
        if g.block_on(head, &F[links - 1]) != Err(WaitError::Deadlock) {
            return Err("a PI futex wait past PI_MAX_DEPTH was not refused");
        }
        if S.cur(first + links as u32 - 1) != (PiAttr::Fair { prio: 20 }) {
            return Err("a refused PI futex wait boosted its owner");
        }
        Ok(())
    }
}

// Late: the registered hooks read the running task (a created task).
azos_ktest::ktest_late! {
    fn waitgraph_live_hooks() {
        let Some(cur) = azos_sched::classes::current() else {
            return Err("the late runner is not a task");
        };
        let pi = &azos_sched::classes::PI;
        let t = cur as TaskId;
        if pi.blocked_on(t).is_some() || !pi.on_cpu(t) {
            return Err("the running task looks blocked or off-CPU to the graph");
        }
        let base = azos_sched::scheduler::current_task_base_priority();
        let want = match azos_sched::classes::class_of(cur) {
            Some(azos_sched::sc::Class::Rt) => PiAttr::Rt { prio: base as u8 },
            Some(azos_sched::sc::Class::Fair) => PiAttr::Fair { prio: base as u8 },
            _ => return Ok(()),
        };
        if pi.base_attr(t) != want {
            return Err("ClassPi::base_attr disagrees with the task's class and base");
        }
        Ok(())
    }
}

// D4: a DL waiter's boost gives the owner its donor's deadline in the DL
// step (`classes::dl_boost`, read by `rt::step_dl` and the tick), and the
// unboost takes it away. On the running kernel task (no ring-3 floor),
// for the instant between the two calls. `canary=pi-dl-top-level`: the
// boost is the band's top level only, not ok.
azos_ktest::ktest_late! {
    fn waitgraph_dl_boost_competes_by_deadline() {
        let Some(cur) = azos_sched::classes::current() else {
            return Err("the late runner is not a task");
        };
        let pi = &azos_sched::classes::PI;
        let t = cur as TaskId;
        let base = pi.base_attr(t);
        pi.boost(t, PiAttr::Dl { deadline_ns: 7_000_000 });
        let boosted = azos_sched::classes::dl_boost(cur);
        pi.unboost(t, base);
        let after = azos_sched::classes::dl_boost(cur);
        if boosted != Some(7_000) {
            return Err("a DL boost does not give the owner its donor's deadline");
        }
        if after.is_some() {
            return Err("the unboost left the donor's deadline behind");
        }
        Ok(())
    }
}

// Chain E cut 6: the quiet key each live task carries is its base
// attribute's (`ClassPi::base_attr`, out of line, from the SC's class
// and `base_priority`), for every task the boot created, autorun
// re-classed and admission reserved. A key a writer missed stays at its
// initial `Fair` (or a previous occupant's), so a missed store on an RT,
// idle or DL task is a mismatch. A writer racing this read (a spawn
// installing its base) is re-read after a yield before it fails.
azos_ktest::ktest_late! {
    fn waitgraph_quiet_keys_match_base() {
        let pi = &azos_sched::classes::PI;
        let ok = |idx: usize| {
            azos_sched::scheduler::tid_for_idx(idx).is_none()
                || azos_sched::classes::quiet_key(idx) == pi.base_attr(idx as TaskId).quiet_key()
        };
        let mut live = 0;
        for idx in 0..azos_limits::MAX_TASKS {
            if azos_sched::scheduler::tid_for_idx(idx).is_some() {
                live += 1;
            }
            let mut tries = 0;
            while !ok(idx) {
                tries += 1;
                if tries > 3 {
                    azos_records::kprintln!(
                        "[KTEST] quiet key of slot {} is {:#x}, its base attribute's is {:#x}",
                        idx, azos_sched::classes::quiet_key(idx),
                        pi.base_attr(idx as TaskId).quiet_key());
                    return Err("a live task's quiet key is not its base attribute's");
                }
                azos_sched::task_yield();
            }
        }
        if live < 2 {
            return Err("fewer than two live tasks: nothing was compared");
        }
        Ok(())
    }
}
