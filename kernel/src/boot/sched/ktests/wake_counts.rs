// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::Interrupts;
use azos_sched::{scheduler, WaitReason};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const ROUNDS: u32 = 8;
static TID: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
static PARK: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
static WAKES: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
static DONE: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];

fn park(side: usize, round: u32) {
    PARK[side].store(round, Ordering::Release);
    azos_sched::task_block(WaitReason::Timer(azos_time::now() + 2 * azos_time::freq()));
}

fn wake(side: usize, round: u32) -> bool {
    let peer = side ^ 1;
    if !crate::ktest::until_for(1000, || {
        PARK[peer].load(Ordering::Acquire) == round
            && scheduler::ktest_parked(TID[peer].load(Ordering::Acquire))
    }) {
        return false;
    }
    let deferred = azos_limits::SCHED_REMOTE_WAKE_DEFER && round % 2 == 0;
    // Pinning and masking exclude unrelated writes to this sender's counters
    // between the two samples, even if the peer runs immediately.
    let irq = azos_arch::ARCH.disable_all();
    let before = scheduler::ktest_wake_counts_on(side);
    let woke = scheduler::ktest_wake_placed_on(TID[peer].load(Ordering::Acquire), peer, deferred);
    let after = scheduler::ktest_wake_counts_on(side);
    azos_arch::ARCH.restore(irq);
    let direct = after.remote_direct.wrapping_sub(before.remote_direct);
    let listed = after.remote_deferred.wrapping_sub(before.remote_deferred);
    woke && direct + listed == 1 && (!deferred || listed == 1)
}

fn pingpong(side: usize) {
    TID[side].store(azos_sched::current_task_tid(), Ordering::Release);
    for round in 1..=ROUNDS {
        if side == 1 {
            park(side, round);
        }
        if !wake(side, round) {
            return;
        }
        WAKES[side].fetch_add(1, Ordering::Release);
        if side == 0 {
            park(side, round);
        }
    }
    DONE[side].store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn remote_wakes_count_pingpong() {
        if azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire) < 2 {
            return azos_ktest::skip!("needs two CPUs");
        }
        let before = scheduler::wake_counts();
        for side in 0..2 {
            TID[side].store(0, Ordering::Relaxed);
            PARK[side].store(0, Ordering::Relaxed);
            WAKES[side].store(0, Ordering::Relaxed);
            DONE[side].store(false, Ordering::Relaxed);
            azos_sched::task_create_affinity("wake-count", pingpong, side, 20, side as i8);
        }
        crate::ktest::wait("pingpong wake accounting failed", || {
            DONE.iter().all(|done| done.load(Ordering::Acquire))
                && WAKES.iter().all(|n| n.load(Ordering::Acquire) == ROUNDS)
        })?;
        let after = scheduler::wake_counts();
        let remote = after.remote_direct.wrapping_sub(before.remote_direct)
            + after.remote_deferred.wrapping_sub(before.remote_deferred);
        azos_records::kprintln!("# wake pingpong: remote={} explicit={}", remote, 2 * ROUNDS);
        if remote < 2 * u64::from(ROUNDS) {
            return Err("CPU sum lost pingpong wakes");
        }
        Ok(())
    }
}
