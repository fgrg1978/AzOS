// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A hart that only holds an admitted reservation stays in fair balancing: it is no band hart, and tasks are moved onto it.
// Canary `resv-out-of-balance`: any admission keeps its hart out, so the band answer holds and no task ever arrives.

use azos_ktest::skip;
use azos_sched::rt::{self, Reservation};
use azos_sched::scheduler::fairq;
use azos_sched::WaitReason;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const FAIR_PRIO: u32 = 18;
const PARK: WaitReason = WaitReason::Port(0xFFFF_FF0F);
/// Fair tasks started per hart, and the most started in all.
const PER_HART: usize = 2;
const MOST: usize = 16;
const BOOKED: u32 = 1;
const REFUSED: u32 = 2;

static HOLDER_TID: AtomicU32 = AtomicU32::new(0);
static HOLDER_STATE: AtomicU32 = AtomicU32::new(0);
static HOLDER_DONE: AtomicBool = AtomicBool::new(false);
static HOLDER_STOP: AtomicBool = AtomicBool::new(false);
static SPIN_STOP: AtomicBool = AtomicBool::new(false);
static SPIN_RUNNING: AtomicU32 = AtomicU32::new(0);

fn budget(hart: usize) -> Reservation {
    Reservation { runtime_us: 100, period_us: 10_000, deadline_us: 0, cpu_mask: 1 << hart, band: false, level: FAIR_PRIO }
}

/// Books a reservation on its own hart and sleeps with it until stopped: admitted, never charged.
fn holder(hart: usize) {
    let tid = azos_sched::current_task_tid();
    HOLDER_TID.store(tid, Ordering::Release);
    let booked = azos_sched::idx_for_tid(tid).is_some_and(|me| rt::reserve(me, budget(hart)).is_ok());
    HOLDER_STATE.store(if booked { BOOKED } else { REFUSED }, Ordering::Release);
    while booked && !HOLDER_STOP.load(Ordering::Acquire) {
        azos_sched::task_block(PARK);
    }
    HOLDER_DONE.store(true, Ordering::Release);
    azos_sched::task_exit();
}

/// Starts on one hart, then free to be moved.
fn spinner(_: usize) {
    azos_sched::scheduler::ktest_set_pin(azos_sched::current_task_tid(), -1);
    SPIN_RUNNING.fetch_add(1, Ordering::AcqRel);
    while !SPIN_STOP.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    SPIN_RUNNING.fetch_sub(1, Ordering::AcqRel);
    azos_sched::task_exit();
}

fn stop_holder() -> Result<(), &'static str> {
    HOLDER_STOP.store(true, Ordering::Release);
    crate::ktest::wait("the holder never ended", || {
        let tid = HOLDER_TID.load(Ordering::Acquire);
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, WaitReason::Port(0xFFFF_FF0F)));
        HOLDER_DONE.load(Ordering::Acquire)
    })
}

fn stop_spinners() -> Result<(), &'static str> {
    SPIN_STOP.store(true, Ordering::Release);
    crate::ktest::wait("the spinners never ended", || SPIN_RUNNING.load(Ordering::Acquire) == 0)
}

fn body(n: usize, hart: usize) -> Result<(), &'static str> {
    azos_sched::task_create_affinity("resv-holder", holder, hart, FAIR_PRIO, hart as i8);
    crate::ktest::wait("the holder never answered", || HOLDER_STATE.load(Ordering::Acquire) != 0)?;
    if HOLDER_STATE.load(Ordering::Acquire) != BOOKED {
        return Err("the reservation was refused");
    }
    if !crate::ktest::until_for(500, || !fairq::ktest_band_here(hart)) {
        return Err("an admission alone put the hart in the band");
    }
    let from = usize::from(hart == 0);
    let count = (n * PER_HART).min(MOST);
    for _ in 0..count {
        azos_sched::task_create_affinity("resv-spin", spinner, 0, FAIR_PRIO, from as i8);
    }
    crate::ktest::wait("the spinners never ran", || SPIN_RUNNING.load(Ordering::Acquire) as usize == count)?;
    let before = fairq::balance_cpu_moves(hart).0;
    crate::ktest::wait("no task was moved onto the hart that holds the reservation", || {
        fairq::balance_cpu_moves(hart).0 > before
    })
}

azos_ktest::ktest_late! {
    fn reservation_keeps_hart_in_balance() {
        let n = azos_percpu::nr_cpu_ids();
        if n < 2 || !azos_limits::SCHED_BALANCE || !azos_limits::SCHED_CLASS_DL {
            return skip!("needs two harts, balancing and reservations");
        }
        HOLDER_TID.store(0, Ordering::Release);
        HOLDER_STATE.store(0, Ordering::Release);
        HOLDER_DONE.store(false, Ordering::Release);
        HOLDER_STOP.store(false, Ordering::Release);
        SPIN_STOP.store(false, Ordering::Release);
        let verdict = body(n, n - 1);
        let spinners = stop_spinners();
        let holder = if HOLDER_TID.load(Ordering::Acquire) != 0 { stop_holder() } else { Ok(()) };
        verdict.and(spinners).and(holder)
    }
}
