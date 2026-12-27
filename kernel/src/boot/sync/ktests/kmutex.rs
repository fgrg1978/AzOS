// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// the kernel mutex in a task (late: `lock` names its caller by TID).
// Rule F1: `unlocked_for_io` frees the mutex for the device wait, so another
// task could take it there; lockdep notes a Mutex held across
// `might_wait_device`. Canary `canary=kmutex-io-held` (the mutex stays held
// across the wait): `kmutex_unlocked_for_io` is `not ok`. N8b: Canary `canary=kmutex-steal-any` (a release frees the word
// with a waiter queued): `kmutex_steal_rule_holds_for_top_waiter` not ok.

use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use azos_sched::{current_task_tid, task_create_affinity, task_exit, task_priority, wq_wake_by_tid};

const CPU0: i8 = 0;
/// The runner outranks everything it waits for and blocks, never spins.
const RUNNER_PRIO: u32 = 1;
/// Above the standing RT tasks (priority 8).
const RT_WAITER_PRIO: u32 = 4;
/// A fair owner: at or past RT_PRIORITY_THRESHOLD (12).
const FAIR_OWNER_PRIO: u32 = azos_sched::task::RT_PRIORITY_THRESHOLD + 4;
/// A boosted owner runs above the wheel loop (HARD_RT_PRIORITY, CPU 0): its hold is bounded in time, far under ESTOP_STALL_GROUND_MS, however slow the host makes each instruction.
const HOLD_MS: u64 = 20;

/// Spins with the Mutex held for [`HOLD_MS`], keeping in `best` the best priority it read of itself.
fn hold_sampling(best: &AtomicU32) {
    let me = current_task_tid();
    let end = azos_time::now() + azos_time::freq() * HOLD_MS / 1_000;
    let mut i = 0u32;
    loop {
        if i % 4_096 == 0 {
            if let Some(now) = task_priority(me) {
                best.fetch_min(now, Ordering::SeqCst);
            }
            if azos_time::now() >= end {
                break;
            }
        }
        i = core::hint::black_box(i.wrapping_add(1));
    }
}

/// The stall word changed while `body` ran: a safety loop stood still under this test.
fn stalled_during(body: impl FnOnce() -> Result<(), &'static str>) -> Result<bool, &'static str> {
    let before = azos_actuation::estop::last_stall();
    body()?;
    Ok(azos_actuation::estop::last_stall() != before)
}

static PM: Mutex<u32> = Mutex::new(0);
static PI_RUNNER: AtomicU32 = AtomicU32::new(0);
static PI_CONTENDING: AtomicBool = AtomicBool::new(false);
static PI_ACQUIRED: AtomicBool = AtomicBool::new(false);
static PI_HELD: AtomicU32 = AtomicU32::new(u32::MAX);
static PI_AFTER: AtomicU32 = AtomicU32::new(u32::MAX);
static PI_OUT: AtomicBool = AtomicBool::new(false);

fn pi_owner(_: usize) {
    let g = PM.lock();
    let _ = task_create_affinity("kmx-rt-waiter", pi_waiter, 0, RT_WAITER_PRIO, CPU0);
    // The flag precedes the waiter's `lock`: only its queueing is the contention.
    let _ = crate::ktest::until_for(10_000, || PI_CONTENDING.load(Ordering::SeqCst)
        && PM.wait_node().has_waiters());
    // No yield: only the boost lets this fair task run past the RT waiter's band.
    hold_sampling(&PI_HELD);
    drop(g);
    PI_AFTER.store(task_priority(current_task_tid()).unwrap_or(u32::MAX), Ordering::SeqCst);
    PI_OUT.store(true, Ordering::SeqCst);
    task_exit();
}

fn pi_waiter(_: usize) {
    PI_CONTENDING.store(true, Ordering::SeqCst);
    let g = PM.lock();
    PI_ACQUIRED.store(true, Ordering::SeqCst);
    drop(g);
    wq_wake_by_tid(PI_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn pi_run(_: usize) {
    PI_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-fair-owner", pi_owner, 0, FAIR_OWNER_PRIO, CPU0);
    // The waiter takes the CPU inside the owner's unlock: the owner reads its priority only once it has the CPU back.
    let _ = crate::ktest::until_for(10_000, || PI_ACQUIRED.load(Ordering::SeqCst) && PI_OUT.load(Ordering::SeqCst));
}

// An RT waiter boosts a fair owner of a kernel Mutex through the wait
// graph, and the owner is back at its base priority after the unlock.
azos_ktest::ktest_late! {
    fn kmutex_pi_rt_waiter_boosts_fair_owner() {
        let stalled = stalled_during(|| crate::ktest::probe("kmx-pi", pi_run, 0, RUNNER_PRIO, CPU0))?;
        let (held, after) = (PI_HELD.load(Ordering::SeqCst), PI_AFTER.load(Ordering::SeqCst));
        azos_records::kprintln!("# kmutex_pi_rt_waiter_boosts_fair_owner: priority {} holding, {} after, own {}", held, after, FAIR_OWNER_PRIO);
        if stalled {
            Err("a safety loop stood still while the boosted owner held CPU 0 (the [SAFETY] line above)")
        } else if !PI_ACQUIRED.load(Ordering::SeqCst) {
            Err("the RT waiter never acquired the Mutex")
        } else if held > RT_WAITER_PRIO {
            Err("no boost: the fair owner ran below the RT waiter's priority while it held the Mutex")
        } else if !PI_OUT.load(Ordering::SeqCst) {
            Err("the owner never ran again after its unlock")
        } else if after != FAIR_OWNER_PRIO {
            Err("not restored: the owner kept a boost after the unlock")
        } else {
            Ok(())
        }
    }
}

// The graph's boost keeps the ring-3 floor. A
// kernel RT waiter (4) on a Mutex held by a task flagged ring-3 lifts it
// to RT_PRIORITY_THRESHOLD (12), not to 4. Canary
// `canary=pi-ring3-unclamped`: not ok (the owner reaches 4).
static RM: Mutex<u32> = Mutex::new(0);
static R_RUNNER: AtomicU32 = AtomicU32::new(0);
static R_CONTENDING: AtomicBool = AtomicBool::new(false);
static R_ACQUIRED: AtomicBool = AtomicBool::new(false);
static R_HELD: AtomicU32 = AtomicU32::new(u32::MAX);

fn r_owner(_: usize) {
    azos_sched::scheduler::ktest_flag_ring3(azos_sched::classes::current());
    let g = RM.lock();
    let _ = task_create_affinity("kmx-r3-waiter", r_waiter, 0, RT_WAITER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || R_CONTENDING.load(Ordering::SeqCst)
        && RM.wait_node().has_waiters());
    hold_sampling(&R_HELD);
    drop(g);
    azos_sched::scheduler::ktest_flag_ring3(None);
    task_exit();
}

fn r_waiter(_: usize) {
    R_CONTENDING.store(true, Ordering::SeqCst);
    let g = RM.lock();
    R_ACQUIRED.store(true, Ordering::SeqCst);
    drop(g);
    wq_wake_by_tid(R_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn r_run(_: usize) {
    R_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-r3-owner", r_owner, 0, FAIR_OWNER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || R_ACQUIRED.load(Ordering::SeqCst));
    azos_sched::scheduler::ktest_flag_ring3(None);
}

azos_ktest::ktest_late! {
    fn waitgraph_ring3_owner_floored() {
        crate::ktest::probe("kmx-r3", r_run, 0, RUNNER_PRIO, CPU0)?;
        let held = R_HELD.load(Ordering::SeqCst);
        if !R_ACQUIRED.load(Ordering::SeqCst) {
            Err("the RT waiter never acquired the Mutex")
        } else if held >= FAIR_OWNER_PRIO {
            Err("no boost at all: the test proves nothing")
        } else if held < azos_sched::task::RT_PRIORITY_THRESHOLD {
            Err("a ring-3 owner was boosted past RT_PRIORITY_THRESHOLD by the wait graph")
        } else {
            Ok(())
        }
    }
}

static CM: Mutex<u32> = Mutex::new(0);
static C_RUNNER: AtomicU32 = AtomicU32::new(0);
static C_QUEUED: AtomicU32 = AtomicU32::new(0);
static C_DONE: AtomicU32 = AtomicU32::new(0);
/// Acquisition order: each waiter appends its priority (4 bits each).
static C_ORDER: AtomicU32 = AtomicU32::new(0);
static C_TRY_WHILE_QUEUED: AtomicBool = AtomicBool::new(false);
static C_STOLE: AtomicBool = AtomicBool::new(false);
/// The owner (RT 6), a more urgent waiter (RT 3), a less urgent one
/// (RT 7) and a late one created after the release (RT 10), on CPU 0.
const C_OWNER_PRIO: u32 = 6;
const C_HI: u32 = 3;
const C_LO: u32 = 7;
const C_LATE: u32 = 10;

fn c_waiter(prio: usize) {
    C_QUEUED.fetch_add(1, Ordering::SeqCst);
    {
        let mut g = CM.lock();
        let n = *g;
        // Exclusion: a second holder would interleave here.
        azos_sched::task_yield();
        *g = n + 1;
        let _ = C_ORDER.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |o| Some(o << 4 | prio as u32));
    }
    C_DONE.fetch_add(1, Ordering::SeqCst);
    wq_wake_by_tid(C_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn c_owner(_: usize) {
    let g = CM.lock();
    // Both outrank this owner: each runs at creation and blocks on CM.
    let _ = task_create_affinity("kmx-hi", c_waiter, C_HI as usize, C_HI, CPU0);
    let _ = task_create_affinity("kmx-lo", c_waiter, C_LO as usize, C_LO, CPU0);
    let _ = crate::ktest::until_for(10_000, || C_QUEUED.load(Ordering::SeqCst) == 2);
    drop(g);
    // C_HI preempted at the wake and C_LO (less urgent than this owner)
    // still waits. Its wake left the word ownerless with C_LO queued.
    let _ = task_create_affinity("kmx-late", c_waiter, C_LATE as usize, C_LATE, CPU0);
    task_exit();
}

fn c_run(_: usize) {
    C_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-owner", c_owner, 0, C_OWNER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || C_DONE.load(Ordering::SeqCst) == 3);
}

// Contended: an owner and three RT waiters on one CPU. Every waiter
// acquires once, the count is exact (exclusion across a yield inside
// the section), and the waiters acquire most urgent first.
azos_ktest::ktest_late! {
    fn kmutex_contended_most_urgent_first() {
        crate::ktest::probe("kmx-cont", c_run, 0, RUNNER_PRIO, CPU0)?;
        let want = (C_HI << 8) | (C_LO << 4) | C_LATE;
        if C_DONE.load(Ordering::SeqCst) != 3 {
            Err("a waiter never acquired the contended Mutex")
        } else if *CM.lock() != 3 {
            Err("exclusion broken: the count is not one per holder")
        } else if C_ORDER.load(Ordering::SeqCst) != want {
            Err("the waiters did not acquire most urgent first")
        } else {
            Ok(())
        }
    }
}

static S_M: Mutex<u32> = Mutex::new(0);
static S_QUEUED: AtomicBool = AtomicBool::new(false);
static S_DONE: AtomicBool = AtomicBool::new(false);
static S_RUNNER: AtomicU32 = AtomicU32::new(0);
/// A queued waiter less urgent than the releasing owner.
const S_WAITER_PRIO: u32 = 10;
const S_OWNER_PRIO: u32 = 5;

fn s_waiter(_: usize) {
    S_QUEUED.store(true, Ordering::SeqCst);
    drop(S_M.lock());
    S_DONE.store(true, Ordering::SeqCst);
    wq_wake_by_tid(S_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn s_owner(_: usize) {
    let g = S_M.lock();
    let _ = task_create_affinity("kmx-steal-w", s_waiter, 0, S_WAITER_PRIO, CPU0);
    // The waiter is less urgent: sleep until it is queued in the graph.
    let _ = crate::ktest::until_for(10_000, || S_QUEUED.load(Ordering::SeqCst)
        && S_M.wait_node().has_waiters());
    drop(g);
    // Woken, the waiter cannot preempt this more urgent owner. The rule:
    // the word stays ownerless (try_lock's one CAS fails), and this
    // strictly more urgent task may still take it through lock().
    C_TRY_WHILE_QUEUED.store(S_M.try_lock().is_some(), Ordering::SeqCst);
    let g = S_M.lock();
    C_STOLE.store(true, Ordering::SeqCst);
    drop(g);
    task_exit();
}

fn s_run(_: usize) {
    S_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-steal-o", s_owner, 0, S_OWNER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || S_DONE.load(Ordering::SeqCst));
}

// Steal rule (KMUTEX_STEAL_RULE): after a release with a waiter queued
// the fast path cannot take the Mutex, a strictly more urgent task can,
// and the queued waiter still gets it afterwards.
azos_ktest::ktest_late! {
    fn kmutex_steal_rule_holds_for_top_waiter() {
        if !azos_sync::kmutex::STEAL_RULE {
            return Ok(());
        }
        crate::ktest::probe("kmx-steal", s_run, 0, RUNNER_PRIO, CPU0)?;
        if C_TRY_WHILE_QUEUED.load(Ordering::SeqCst) {
            Err("the one-CAS path took a released Mutex ahead of its queued waiter")
        } else if !C_STOLE.load(Ordering::SeqCst) {
            Err("a more urgent task could not take the Mutex ahead of a less urgent waiter")
        } else if !S_DONE.load(Ordering::SeqCst) {
            Err("the queued waiter never acquired after the steal")
        } else {
            Ok(())
        }
    }
}

// a task that waited behind a Mutex owner leaves the wait graph on
// its exit path, not at its slot's reuse. The owner, contended by an RT
// waiter (so the graph computed its effective attribute), releases and
// exits; the runner waits for its graph state to go while the slot is
// still a Zombie. Canary `canary=exit-keeps-graph`: not ok (the state
// survives until the slot is reused).
static X_M: Mutex<u32> = Mutex::new(0);
static X_CONTENDING: AtomicBool = AtomicBool::new(false);
static X_DONE: AtomicBool = AtomicBool::new(false);
static X_RUNNER: AtomicU32 = AtomicU32::new(0);
static X_SLOT: AtomicU32 = AtomicU32::new(u32::MAX);
static X_IN_GRAPH: AtomicBool = AtomicBool::new(false);

fn x_waiter(_: usize) {
    X_CONTENDING.store(true, Ordering::SeqCst);
    drop(X_M.lock());
    X_DONE.store(true, Ordering::SeqCst);
    wq_wake_by_tid(X_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn x_owner(_: usize) {
    let g = X_M.lock();
    let _ = task_create_affinity("kmx-exit-w", x_waiter, 0, RT_WAITER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || X_CONTENDING.load(Ordering::SeqCst)
        && X_M.wait_node().has_waiters());
    drop(g);
    let me = azos_sched::classes::current().map_or(u32::MAX, |i| i as u32);
    X_IN_GRAPH.store(azos_sync::waitgraph::effective(me).is_some(), Ordering::SeqCst);
    X_SLOT.store(me, Ordering::SeqCst);
    task_exit();
}

fn x_run(_: usize) {
    X_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-exit-o", x_owner, 0, FAIR_OWNER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || X_DONE.load(Ordering::SeqCst)
        && X_SLOT.load(Ordering::SeqCst) != u32::MAX);
    // The owner runs its exit path after the waiter: poll until its
    // graph state is gone (bounded; the canary keeps it).
    let slot = X_SLOT.load(Ordering::SeqCst);
    let _ = crate::ktest::until_for(2_000, || azos_sync::waitgraph::effective(slot).is_none());
}

azos_ktest::ktest_late! {
    fn waitgraph_exit_clears_state() {
        crate::ktest::probe("kmx-exit", x_run, 0, RUNNER_PRIO, CPU0)?;
        let slot = X_SLOT.load(Ordering::SeqCst);
        if !X_DONE.load(Ordering::SeqCst) || slot == u32::MAX {
            Err("the contended owner or its waiter never finished")
        } else if !X_IN_GRAPH.load(Ordering::SeqCst) {
            Err("the contended owner was never in the wait graph (the test proves nothing)")
        } else if azos_sync::waitgraph::effective(slot).is_some() {
            Err("an exited task kept its wait-graph state")
        } else {
            Ok(())
        }
    }
}

// a Mutex owner that exits still holding it,
// with an RT waiter queued in the wait graph, does not strand the
// waiter: the graph's OwnerDiedHook frees the word and wakes the bucket,
// and the waiter takes the Mutex within the bound; its guard reports
// `owner_died()`, and the lock after its unlock does not. Canary
// `canary=owner-died-silent`: not ok (the waiter sleeps on; the bound is
// wall clock, so the run is not held up).
static OD_M: Mutex<u32> = Mutex::new(0);
static OD_QUEUED: AtomicBool = AtomicBool::new(false);
static OD_GOT: AtomicBool = AtomicBool::new(false);
static OD_RUNNER: AtomicU32 = AtomicU32::new(0);
// the waiter's guard reported owner-died; the next lock did not.
static OD_FLAG: AtomicBool = AtomicBool::new(false);
static OD_CLEARED: AtomicBool = AtomicBool::new(false);

fn od_waiter(_: usize) {
    let g = OD_M.lock();
    OD_FLAG.store(g.owner_died(), Ordering::SeqCst);
    drop(g);
    OD_CLEARED.store(!OD_M.lock().owner_died(), Ordering::SeqCst);
    OD_GOT.store(true, Ordering::SeqCst);
    wq_wake_by_tid(OD_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn od_owner(_: usize) {
    let g = OD_M.lock();
    let _ = task_create_affinity("kmx-died-w", od_waiter, 0, RT_WAITER_PRIO, CPU0);
    let _ = crate::ktest::until_for(10_000, || OD_M.wait_node().has_waiters());
    OD_QUEUED.store(OD_M.wait_node().has_waiters(), Ordering::SeqCst);
    // Exit holding the Mutex (the kernel bug this rule survives). Its
    // lockdep entry is dropped first, so the exit is not a lockdep
    // violation charged to this ktest: the property here is the wake.
    azos_sync::lockdep::release(&OD_M as *const Mutex<u32> as usize, azos_sync::lockdep::Kind::Mutex);
    core::mem::forget(g);
    task_exit();
}

fn od_run(_: usize) {
    OD_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-died-o", od_owner, 0, FAIR_OWNER_PRIO, CPU0);
    let _ = crate::ktest::until_for(30_000, || OD_GOT.load(Ordering::SeqCst));
}

azos_ktest::ktest_late! {
    fn kmutex_owner_died_wakes_waiter() {
        let before = azos_sync::kmutex::owner_died_count();
        crate::ktest::probe("kmx-died", od_run, 0, RUNNER_PRIO, CPU0)?;
        if !OD_QUEUED.load(Ordering::SeqCst) {
            Err("the waiter never queued in the wait graph (the test proves nothing)")
        } else if !OD_GOT.load(Ordering::SeqCst) {
            Err("EOWNERDEAD: the waiter of a dead Mutex owner was never woken")
        } else if azos_sync::kmutex::owner_died_count() == before {
            Err("the waiter took the Mutex without the owner-died hook")
        } else if !OD_FLAG.load(Ordering::SeqCst) {
            Err("EOWNERDEAD: the next owner's guard did not report owner_died()")
        } else if !OD_CLEARED.load(Ordering::SeqCst) {
            Err("owner_died() survived the next owner's unlock")
        } else {
            Ok(())
        }
    }
}

// a task that exits holding a Mutex is no longer counted in
// `held`'s table once its exit ran, so
// the panic policy's `mutex-held` check never sees a dead holder.
// Canary `canary=held-keeps-dead`: not ok.
static HD_L: Mutex<u32> = Mutex::new(0);
static HD_TID: AtomicU32 = AtomicU32::new(0);
static HD_COUNTED: AtomicU32 = AtomicU32::new(0);

fn hd_holder(_: usize) {
    let me = current_task_tid();
    HD_L.lock().leak();
    HD_COUNTED.store(azos_sync::held::held_by(me), Ordering::SeqCst);
    HD_TID.store(me, Ordering::SeqCst);
    task_exit();
}

fn hd_run(_: usize) {
    let _ = task_create_affinity("pil-dead-h", hd_holder, 0, FAIR_OWNER_PRIO, CPU0);
    // The exit path drops the count before the slot turns Zombie, so a
    // reaped holder has run it; the canary stops waiting there too.
    let _ = crate::ktest::until_for(30_000, || {
        let t = HD_TID.load(Ordering::SeqCst);
        t != 0 && (azos_sync::held::held_by(t) == 0 || azos_sched::scheduler::idx_for_tid(t).is_none())
    });
}

azos_ktest::ktest_late! {
    fn kmutex_dead_holder_leaves_the_held_table() {
        crate::ktest::probe("pil-dead", hd_run, 0, RUNNER_PRIO, CPU0)?;
        let t = HD_TID.load(Ordering::SeqCst);
        if t == 0 || HD_COUNTED.load(Ordering::SeqCst) == 0 {
            Err("the holder was never counted in the held table (the test proves nothing)")
        } else if azos_sync::held::held_by(t) != 0 {
            if azos_sched::scheduler::idx_for_tid(t).is_some() {
                return Err("the holder did not finish exiting within the bound (the test proves nothing)");
            }
            Err("a dead Mutex holder is still counted in the held table")
        } else {
            Ok(())
        }
    }
}

// Rule F1: a task that exits owning claims
// (`azos_sync::claim`, the table `claim::held_by` the panic path reads) is
// no longer counted once its exit ran. Canary `canary=claim-held-keeps-dead`:
// not ok.
static CD_A: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);
static CD_B: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);
static CD_TID: AtomicU32 = AtomicU32::new(0);
static CD_COUNTED: AtomicU32 = AtomicU32::new(0);

fn cd_owner(_: usize) {
    let me = current_task_tid();
    // Exit owning both (the kernel bug this table survives).
    core::mem::forget(CD_A.acquire());
    core::mem::forget(CD_B.acquire());
    CD_COUNTED.store(azos_sync::claim::held_by(me), Ordering::SeqCst);
    CD_TID.store(me, Ordering::SeqCst);
    task_exit();
}

fn cd_run(_: usize) {
    let _ = task_create_affinity("claim-dead-o", cd_owner, 0, FAIR_OWNER_PRIO, CPU0);
    let _ = crate::ktest::until_for(30_000, || {
        let t = CD_TID.load(Ordering::SeqCst);
        t != 0 && (azos_sync::claim::held_by(t) == 0 || azos_sched::scheduler::idx_for_tid(t).is_none())
    });
}

azos_ktest::ktest_late! {
    fn claim_dead_owner_leaves_the_held_table() {
        crate::ktest::probe("claim-dead", cd_run, 0, RUNNER_PRIO, CPU0)?;
        let t = CD_TID.load(Ordering::SeqCst);
        if t == 0 || CD_COUNTED.load(Ordering::SeqCst) != 2 {
            Err("the owner was never counted in the claim table (the test proves nothing)")
        } else if azos_sync::claim::held_by(t) != 0 {
            if azos_sched::scheduler::idx_for_tid(t).is_some() {
                return Err("the owner did not finish exiting within the bound (the test proves nothing)");
            }
            Err("a dead claim owner is still counted in the held table")
        } else {
            Ok(())
        }
    }
}

// Rule F1 on the claim: its owner holds no Mutex, so a device wait made
// while it owns the claim is not "a Mutex held across a device wait"
// (lockdep's note count does not move) and the held-Mutex count is 0.
// The held-Mutex check needs no lockdep. Canary `canary=claim-mutex-held`:
// the owner keeps the exchange mutex of this test's claim, not ok.
static CM_C: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);

azos_ktest::ktest_late! {
    fn claim_holds_no_mutex_across_a_device_wait() {
        if canary!("claim-mutex-held") {
            azos_sync::claim::canary_mutex_held(&CM_C as *const _ as usize);
        }
        let me = current_task_tid();
        let g = CM_C.acquire();
        let notes = azos_sync::lockdep::stats().device_wait_notes;
        let held = azos_sync::held::held_by(me);
        azos_sync::lockdep::might_wait_device("ktest device wait under a claim");
        let noted = azos_sync::lockdep::stats().device_wait_notes != notes;
        drop(g);
        if held != 0 {
            Err("F1: the claim's owner holds a Mutex")
        } else if noted {
            Err("F1: lockdep noted a Mutex held across a device wait under a claim")
        } else if azos_sync::held::held_by(me) != 0 {
            Err("the claim's release left a Mutex held")
        } else {
            Ok(())
        }
    }
}

// The claim excludes across the owner's wait (it sleeps, as on a device)
// and gives the resource to a contender that slept on it: the contender
// does not enter while the claim is owned, and enters after the release.
static CE_C: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);
static CE_TRYING: AtomicBool = AtomicBool::new(false);
static CE_OWNED: AtomicBool = AtomicBool::new(false);
static CE_EARLY: AtomicBool = AtomicBool::new(false);
static CE_GOT: AtomicBool = AtomicBool::new(false);

fn ce_contender(_: usize) {
    CE_TRYING.store(true, Ordering::SeqCst);
    let mut g = CE_C.acquire();
    CE_EARLY.store(CE_OWNED.load(Ordering::SeqCst), Ordering::SeqCst);
    *g += 1;
    CE_GOT.store(true, Ordering::SeqCst);
    drop(g);
    task_exit();
}

fn ce_run(_: usize) {
    if canary!("claim-no-exclude") {
        azos_sync::claim::canary_no_exclude(&CE_C as *const _ as usize);
    }
    if canary!("claim-release-silent") {
        azos_sync::claim::canary_release_silent(&CE_C as *const _ as usize);
    }
    let mut g = CE_C.acquire();
    CE_OWNED.store(true, Ordering::SeqCst);
    *g += 1;
    // The runner outranks the contender (priority 1): the contender runs
    // once this task sleeps for its "device wait" and sleeps on the claim.
    let _ = task_create_affinity("claim-excl-c", ce_contender, 0, FAIR_OWNER_PRIO, CPU0);
    // The "device wait": the claim is owned and this task sleeps until
    // the contender sleeps on it, or a release would wake nobody.
    // `canary=claim-no-exclude`: it never does, it has entered.
    crate::ktest::until(|| CE_C.waiters() != 0 || CE_GOT.load(Ordering::SeqCst));
    CE_OWNED.store(false, Ordering::SeqCst);
    drop(g);
    let _ = crate::ktest::until_for(30_000, || CE_GOT.load(Ordering::SeqCst));
}

azos_ktest::ktest_late! {
    fn claim_excludes_across_a_wait_and_wakes_a_contender() {
        let site = azos_sync::waitstat::Site::Claim;
        let lost0 = azos_sync::waitstat::stats(site).1;
        crate::ktest::probe("claim-excl", ce_run, 0, RUNNER_PRIO, CPU0)?;
        if !CE_TRYING.load(Ordering::SeqCst) {
            Err("the contender never ran (the test proves nothing)")
        } else if CE_EARLY.load(Ordering::SeqCst) {
            Err("the contender entered while the claim was owned across the wait")
        } else if !CE_GOT.load(Ordering::SeqCst) {
            Err("the contender was never woken by the claim's release")
        } else if azos_sync::waitstat::stats(site).1 != lost0 {
            Err("the claim's release left its waiter to its time slice (a lost wake)")
        } else if *CE_C.acquire() != 2 {
            Err("an owner's update was lost")
        } else {
            Ok(())
        }
    }
}

// Rule F1 on the raw block path: `block_io` (the io_ring's `OP_BLOCK_READ`)
// takes a bounce buffer of its own, so two readers on two harts never see each other's sectors
// (they shared one buffer behind a sleeping lock held across the device
// wait). Two tasks read two different sectors over and over through
// the call; each must always get its own. Ok at once without a disk. No
// runtime canary: the race needs the shared buffer put back unlocked
// (the host guard `no_syscall_handler_keeps_an_unsynchronised_static_mut_buffer`
// reads the source for it).
static DB_REF: azos_sync::SpinLock<[[u8; 512]; 2]> = azos_sync::SpinLock::new([[0; 512]; 2]);
static DB_SECTOR_B: AtomicU32 = AtomicU32::new(0);
static DB_BADGE: AtomicU32 = AtomicU32::new(0);
static DB_BAD: AtomicU32 = AtomicU32::new(0);
static DB_READS: AtomicU32 = AtomicU32::new(0);
static DB_DONE: AtomicU32 = AtomicU32::new(0);
const DB_ROUNDS: u32 = 48;

fn db_reader(which: usize) {
    let sector = if which == 0 { 0 } else { DB_SECTOR_B.load(Ordering::SeqCst) as u64 };
    let badge = DB_BADGE.load(Ordering::SeqCst);
    let mut buf = [0u8; 512];
    for _ in 0..DB_ROUNDS {
        if azos_syscall::block_host::block_io(badge, false, sector, buf.as_mut_slice().into()).is_err() {
            DB_BAD.fetch_add(1, Ordering::SeqCst);
            break;
        }
        DB_READS.fetch_add(1, Ordering::SeqCst);
        if buf != DB_REF.lock()[which] {
            DB_BAD.fetch_add(1, Ordering::SeqCst);
        }
    }
    DB_DONE.fetch_add(1, Ordering::SeqCst);
    task_exit();
}

fn db_run(_: usize) {
    let _ = task_create_affinity("disk-bounce-a", db_reader, 0, FAIR_OWNER_PRIO, 0);
    let _ = task_create_affinity("disk-bounce-b", db_reader, 1, FAIR_OWNER_PRIO, -1);
    let _ = crate::ktest::until(|| DB_DONE.load(Ordering::SeqCst) == 2);
}

azos_ktest::ktest_late! {
    fn block_read_has_a_bounce_buffer_per_call() {
        if !azos_fs::fat32_mounted() {
            return Ok(());
        }
        // Two sectors with different bytes, as the device holds them.
        // The first partition of a GPT, sectors named relative to it.
        let (Some((start, plen)), Some(guid)) = (azos_drv_block::partition::partition(0), azos_drv_block::partition::guid(0)) else {
            return Ok(());
        };
        DB_BADGE.store(azos_devif::block::badge_of_guid(&guid), Ordering::SeqCst);
        let mut a = [0u8; 512];
        if azos_drv_block::blkdev::read_raw(azos_drv_block::registry::Disk::Boot, start, 1, &mut a).is_err() {
            return Err("the partition's first sector could not be read");
        }
        let mut b = [0u8; 512];
        let mut found = 0u32;
        for sec in 1u64..256.min(plen) {
            if azos_drv_block::blkdev::read_raw(azos_drv_block::registry::Disk::Boot, start + sec, 1, &mut b).is_err() {
                return Err("a sector could not be read");
            }
            if b != a {
                found = sec as u32;
                break;
            }
        }
        if found == 0 {
            return Ok(());
        }
        *DB_REF.lock() = [a, b];
        DB_SECTOR_B.store(found, Ordering::SeqCst);
        crate::ktest::probe("disk-bounce", db_run, 0, RUNNER_PRIO, CPU0)?;
        if DB_DONE.load(Ordering::SeqCst) != 2 {
            Err("a reader never finished")
        } else if DB_READS.load(Ordering::SeqCst) == 0 {
            Err("no block read succeeded (the test proves nothing)")
        } else if DB_BAD.load(Ordering::SeqCst) != 0 {
            Err("a block read returned another call's sector")
        } else {
            Ok(())
        }
    }
}

// a newcomer the steal rule holds back joins
// the wait graph before it sleeps, so the task that takes the Mutex next
// inherits from it. The owner and its queued waiter share one priority:
// the woken waiter does not preempt the releasing owner, which then
// calls `lock` on the ownerless word as an equally urgent newcomer (not
// strictly more urgent: held back). The waiter, now holding the Mutex,
// samples: it is the graph owner and the newcomer is its top waiter,
// blocked on this Mutex. A tick in that window can run the waiter first:
// it takes the Mutex with nobody queued, so no owner is linked until the
// newcomer blocks behind it, as any contender does. Nobody was held back
// and the round proves nothing, so another one runs.
static D_M: Mutex<u32> = Mutex::new(0);
static D_NOT_HELD_BACK: AtomicBool = AtomicBool::new(false);
/// Rounds a tick may spoil before the test gives up on a held-back newcomer.
const D_ROUNDS: u32 = 16;
static D_QUEUED: AtomicBool = AtomicBool::new(false);
static D_WINDOW: AtomicBool = AtomicBool::new(false);
static D_SEEN: AtomicU32 = AtomicU32::new(0);
static D_DONE: AtomicU32 = AtomicU32::new(0);
static D_RUNNER: AtomicU32 = AtomicU32::new(0);
static D_NEWCOMER: AtomicU32 = AtomicU32::new(u32::MAX);
const D_PRIO: u32 = 10;
/// D_SEEN bits, set by the waiter while it holds the Mutex.
const D_OWNER_OK: u32 = 1;
const D_TOP_OK: u32 = 2;
const D_BLOCKED_OK: u32 = 4;

fn d_waiter(_: usize) {
    D_QUEUED.store(true, Ordering::SeqCst);
    let g = D_M.lock();
    use azos_sync::waitgraph::{SchedPi, WaitObj};
    let me = azos_sched::classes::current().map_or(u32::MAX, |i| i as u32);
    let nc = D_NEWCOMER.load(Ordering::SeqCst);
    let node = D_M.wait_node();
    D_NOT_HELD_BACK.store(node.owner().is_none() && !node.has_waiters(), Ordering::SeqCst);
    let mut seen = 0;
    if node.owner() == Some(me) {
        seen |= D_OWNER_OK;
    }
    if azos_sync::waitgraph::top_waiter(node).is_some_and(|(t, _)| t == nc) {
        seen |= D_TOP_OK;
    }
    if azos_sched::classes::PI.blocked_on(nc) == Some(WaitObj::of(node)) {
        seen |= D_BLOCKED_OK;
    }
    D_SEEN.store(seen, Ordering::SeqCst);
    drop(g);
    D_DONE.fetch_add(1, Ordering::SeqCst);
    wq_wake_by_tid(D_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn d_owner(_: usize) {
    let g = D_M.lock();
    D_NEWCOMER.store(azos_sched::classes::current().map_or(u32::MAX, |i| i as u32), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-defer-w", d_waiter, 0, D_PRIO, CPU0);
    let _ = crate::ktest::until(|| D_QUEUED.load(Ordering::SeqCst) && D_M.wait_node().has_waiters());
    drop(g);
    // The ownerless window: released, the waiter still queued.
    D_WINDOW.store(!D_M.is_locked() && D_M.wait_node().has_waiters(), Ordering::SeqCst);
    drop(D_M.lock());
    D_DONE.fetch_add(1, Ordering::SeqCst);
    wq_wake_by_tid(D_RUNNER.load(Ordering::SeqCst));
    task_exit();
}

fn d_run(_: usize) {
    D_RUNNER.store(current_task_tid(), Ordering::SeqCst);
    let _ = task_create_affinity("kmx-defer-o", d_owner, 0, D_PRIO, CPU0);
    let _ = crate::ktest::until(|| D_DONE.load(Ordering::SeqCst) == 2);
}

azos_ktest::ktest_late! {
    fn kmutex_held_back_newcomer_is_in_the_graph() {
        if !azos_sync::kmutex::STEAL_RULE {
            return Ok(());
        }
        for _ in 0..D_ROUNDS {
            for a in [&D_QUEUED, &D_WINDOW, &D_NOT_HELD_BACK] {
                a.store(false, Ordering::SeqCst);
            }
            D_SEEN.store(0, Ordering::SeqCst);
            D_DONE.store(0, Ordering::SeqCst);
            crate::ktest::probe("kmx-defer", d_run, 0, RUNNER_PRIO, CPU0)?;
            if D_DONE.load(Ordering::SeqCst) != 2 {
                return Err("the owner or the waiter never finished");
            }
            if D_NOT_HELD_BACK.load(Ordering::SeqCst) {
                continue;
            }
            let seen = D_SEEN.load(Ordering::SeqCst);
            return if !D_WINDOW.load(Ordering::SeqCst) {
                Err("no ownerless window: the newcomer was never held back (the test proves nothing)")
            } else if seen & D_OWNER_OK == 0 {
                Err("the waiter that took the Mutex is not its graph owner")
            } else if seen & (D_TOP_OK | D_BLOCKED_OK) != D_TOP_OK | D_BLOCKED_OK {
                Err("the held-back newcomer slept outside the wait graph: it boosts nobody")
            } else {
                Ok(())
            };
        }
        Err("no newcomer was held back in any round, or it slept outside the wait graph")
    }
}

static M: Mutex<u32> = Mutex::new(0);

azos_ktest::ktest_late! {
    fn kmutex_unlocked_for_io() {
        let mut g = M.lock();
        if M.try_lock().is_some() {
            return Err("try_lock took a held Mutex");
        }
        *g += 1;
        let free = g.unlocked_for_io("ktest blk wait", || M.try_lock().map(|mut h| *h += 1).is_some());
        if !free {
            return Err("F1: the Mutex stayed held across the device wait");
        }
        if !M.is_locked() || *g != 2 {
            return Err("the Mutex was not re-acquired after the wait");
        }
        drop(g);
        if M.is_locked() {
            return Err("the Mutex is still held after the guard dropped");
        }
        Ok(())
    }
}

// N8c, rule F1 on the disk path: `BLK_LOCK` is a kmutex and a FAT32
// write's device waits (`virtio-blk wait`, `might_wait_device`) run with
// no Mutex held: lockdep's held-across-device-wait note count does not
// move. Ok at once without lockdep or with no FAT32 volume mounted. No canary reaches this path yet: the driver drops
// the lock before the wait itself (not through `unlocked_for_io`), and
// `blk-lock-wait-canary` takes it after `might_wait_device` has run.
azos_ktest::ktest_late! {
    fn fat_write_device_wait_holds_no_mutex() {
        if !azos_sync::lockdep::ON || !azos_fs::fat32_mounted() {
            return Ok(());
        }
        use azos_fs::{FileSystem as _, FAT32_FS};
        let data = [0x5au8; 1536];
        let Some(key) = FAT32_FS.key_for(b"KTN8C.TMP") else {
            return Err("the scratch name is not a FAT32 name");
        };
        let before = azos_sync::lockdep::stats().device_wait_notes;
        if FAT32_FS.write_all(&key, &data).is_err() || FAT32_FS.fsync(&key).is_err() {
            return Err("the FAT32 write failed");
        }
        if azos_sync::lockdep::stats().device_wait_notes != before {
            return Err("F1: a Mutex was held across a FAT32 write's device wait");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn kmutex_held_across_device_wait_is_noted() {
        if !azos_sync::lockdep::ON {
            return Ok(());
        }
        static H: Mutex<()> = Mutex::new(());
        let before = azos_sync::lockdep::stats().device_wait_notes;
        {
            let _g = H.lock();
            azos_sync::lockdep::might_wait_device("ktest device wait under a Mutex");
        }
        if azos_sync::lockdep::stats().device_wait_notes <= before {
            return Err("lockdep did not note a Mutex held across a device wait");
        }
        Ok(())
    }
}
