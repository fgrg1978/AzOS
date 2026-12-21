// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use azos_sched as sched;

/// `task_yield` round-trip. Hardware pays for the switch. QEMU TCG also pays cross-hart time. With no other ready task, `do_schedule` does not switch and the cost is the `cpu_dequeue` scan.
pub fn bench_task_yield(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        sched::task_yield();
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn run(iters: u64) -> u32 {
    let mut n = 0u32;
    report("sched.task_yield", &best_of(|| bench_task_yield(iters))); n += 1;
    n
}
