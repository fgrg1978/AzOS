// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Two fair hogs of one priority on one CPU, one of them with the latency hint: each still gets half of it.
// Canary `qos-hint-weighs`: the hint also quadruples the weight, so the hinted one gets four fifths.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const WINDOW_MS: u64 = 400;

static STOP: AtomicBool = AtomicBool::new(false);
static TIDS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
/// Timer counts each hog saw pass while it ran.
static RAN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn hog(k: usize) {
    if k == 1 {
        let idx = azos_sched::scheduler::idx_for_tid(azos_sched::current_task_tid());
        if let Some(sc) = idx.and_then(azos_sched::scheduler::classes::sc_of) {
            sc.set_qos(azos_abi::syscall_nr::QOS_LATENCY);
        }
    }
    TIDS[k].store(azos_sched::current_task_tid(), Ordering::Release);
    let mut last = azos_time::now();
    // A gap longer than this is time another task ran.
    let gap = azos_time::freq() / 5_000;
    while !STOP.load(Ordering::Acquire) {
        let t = azos_time::now();
        let d = t.wrapping_sub(last);
        if d < gap {
            RAN[k].fetch_add(d, Ordering::Relaxed);
        }
        last = t;
    }
}

azos_ktest::ktest_late! {
    fn latency_hint_keeps_the_share() {
        STOP.store(false, Ordering::Release);
        for k in 0..2 {
            TIDS[k].store(0, Ordering::Release);
            RAN[k].store(0, Ordering::Release);
        }
        let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
        azos_sched::task_create_affinity("qs-plain", hog, 0, azos_sched::DEFAULT_PRIORITY, cpu);
        azos_sched::task_create_affinity("qs-hint", hog, 1, azos_sched::DEFAULT_PRIORITY, cpu);
        let r = crate::ktest::wait("the hogs never started", || TIDS.iter().all(|t| t.load(Ordering::Acquire) != 0)).map(|()| {
            let from = [RAN[0].load(Ordering::Acquire), RAN[1].load(Ordering::Acquire)];
            let _ = crate::ktest::until_for(WINDOW_MS, || false);
            [RAN[0].load(Ordering::Acquire) - from[0], RAN[1].load(Ordering::Acquire) - from[1]]
        });
        STOP.store(true, Ordering::Release);
        let [plain, hinted] = r?;
        azos_records::kprintln!("# latency_hint_keeps_the_share: plain {} hinted {} counts", plain, hinted);
        if plain == 0 || hinted == 0 {
            return Err("a hog never ran in the window");
        }
        // Half each, within what a tick's worth of rounding moves.
        if hinted > plain * 2 || plain > hinted * 2 {
            return Err("the hint changed the share of the CPU");
        }
        Ok(())
    }
}
