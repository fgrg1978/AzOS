// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tight-loop cycle counts for kernel subsystems (`bench <subsystem>` or `bench all`).
//! Cheap results sit near one `rdcycle` (`mm.read_cycles` reports ~210). Under about 1.2x is not evidence. The gate checks `emitted`, not the values.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "net", feature = "fs", feature = "crypto", feature = "ota"),
    expect(non_snake_case, reason = "benchmark names preserve their payload size suffixes")
)]

use core::sync::atomic::{AtomicU64, Ordering};

/// About a millisecond on a host, about 10× under QEMU TCG.
pub const DEFAULT_ITERS: u64 = 1000;

/// Repeats [`best_of`] keeps the lowest `total_cycles` of. K=5 is the smallest K at which the 16.3x `net.ip_checksum_20B` outlier stopped reproducing (never exceeded 1.31x). K=9 bought nothing further for that outlier.
/// A stalled boot stalls every repeat, so compare runs only while the host is otherwise idle.
pub const BENCH_REPEATS: u32 = 5;

/// Cycle counts from `azos_wcet::read_cycles()`.
#[derive(Copy, Clone)]
pub struct BenchResult {
    pub iters: u64,
    /// `total_cycles / iters` of the winning repeat, not a per-iteration minimum.
    /// Meaningful when `tail_measured` is true. When it is false this equals `avg_cycles`, because two `rdcycle` reads bracket the loop. One `rdcycle` is ~210 cycles (`mm.read_cycles`), so per-iteration timing would dominate a 220-cycle result.
    pub min_cycles: u64,
    /// Largest single-iter cycle delta when `tail_measured`. Otherwise the same value as `min_cycles`.
    pub max_cycles: u64,
    pub avg_cycles: u64,
    pub total_cycles: u64,
    /// Whole-loop brackets taken before keeping the lowest `total_cycles`. `1` means that bracket was kept as run.
    /// [`best_of`] sets [`BENCH_REPEATS`]. Best of whole-loop totals, not a per-iteration minimum (`min_cycles` versus `tail_measured`).
    pub repeats: u32,
    /// True only when min and max were timed per iteration. False on every bench here: each uses [`BenchResult::from_total`].
    /// No constructor sets this true. `report` then does not print a min and max nobody measured.
    pub tail_measured: bool,
}

impl BenchResult {
    /// One whole-loop bracket. min, max and avg are total/iters, and repeats is 1.
    pub fn from_total(start: u64, end: u64, iters: u64) -> Self {
        let total = end.wrapping_sub(start);
        let avg = if iters > 0 { total / iters } else { 0 };
        BenchResult {
            iters,
            min_cycles: avg,
            max_cycles: avg,
            avg_cycles: avg,
            total_cycles: total,
            repeats: 1,
            tail_measured: false,
        }
    }
}

/// Lowest `total_cycles` of [`BENCH_REPEATS`] full `bench_*` calls, setup included.
/// The 16.3x case was `net.ip_checksum_20B` at 210/150/2450/150: the 2450 was a preemption inside the bracket (~15k total to ~245k). `tail_measured` stays false.
pub fn best_of<F: FnMut() -> BenchResult>(mut f: F) -> BenchResult {
    let mut best = f();
    for _ in 1..BENCH_REPEATS {
        let r = f();
        if r.total_cycles < best.total_cycles {
            best = r;
        }
    }
    best.repeats = BENCH_REPEATS;
    best
}

/// One `[BENCH-RES]` line. `name` is `<subsystem>.<bench_name>`. The dot is the collector's nesting separator.
pub fn report(name: &str, r: &BenchResult) {
    if r.tail_measured {
        azos_records::kconsoleln!(
            "[BENCH-RES] {} iters={} min_cycles={} max_cycles={} avg_cycles={} total_cycles={} repeats={}",
            name, r.iters, r.min_cycles, r.max_cycles, r.avg_cycles, r.total_cycles, r.repeats,
        );
    } else {
        // `min == max == avg` would read as zero spread, which nothing here measured. `tail=unmeasured` says so. The collector counts the line and does not parse the fields.
        // `repeats` is the whole-loop brackets this was the best of, not a per-iteration sample.
        azos_records::kconsoleln!(
            "[BENCH-RES] {} iters={} avg_cycles={} total_cycles={} repeats={} tail=unmeasured",
            name, r.iters, r.avg_cycles, r.total_cycles, r.repeats,
        );
    }
}

#[inline]
pub fn cycles_to_ns(cycles: u64) -> u64 {
    let freq = azos_time::TIMER_FREQ;
    if freq == 0 { return 0; }
    cycles.saturating_mul(1_000_000_000) / freq
}

#[cfg(feature = "ipc")]
pub mod ipc;

#[cfg(feature = "mm")]
pub mod mm;

#[cfg(feature = "sched")]
pub mod sched;

#[cfg(feature = "net")]
pub mod net;

#[cfg(feature = "fs")]
pub mod fs;

#[cfg(feature = "crypto")]
pub mod crypto;


#[cfg(feature = "cap")]
pub mod cap;

#[cfg(feature = "ota")]
pub mod ota;

#[cfg(feature = "asyncrt")]
pub mod asyncrt;

/// Overlapping `bench all` calls skip. Best-effort: the benches are not re-entrant.
static BENCH_IN_PROGRESS: AtomicU64 = AtomicU64::new(0);

pub fn run_all(iters: u64) -> u32 {
    if BENCH_IN_PROGRESS.swap(1, Ordering::AcqRel) != 0 {
        azos_records::kconsoleln!("[BENCH-RES] busy — another bench run in progress, skipping");
        return 0;
    }
    azos_records::kconsoleln!("[BENCH-RES] ── run_all start iters={} ──", iters);
    // Shadowed per suite rather than `mut`: with no suite feature, a `mut` is never written.
    let emitted: u32 = 0;

    #[cfg(feature = "ipc")]
    let emitted = emitted.saturating_add(ipc::run(iters));

    #[cfg(feature = "mm")]
    let emitted = emitted.saturating_add(mm::run(iters));

    #[cfg(feature = "sched")]
    let emitted = emitted.saturating_add(sched::run(iters));

    #[cfg(feature = "net")]
    let emitted = emitted.saturating_add(net::run(iters));

    #[cfg(feature = "fs")]
    let emitted = emitted.saturating_add(fs::run(iters));

    #[cfg(feature = "crypto")]
    let emitted = emitted.saturating_add(crypto::run(iters));

    #[cfg(feature = "cap")]
    let emitted = emitted.saturating_add(cap::run(iters));

    #[cfg(feature = "ota")]
    let emitted = emitted.saturating_add(ota::run(iters));

    #[cfg(feature = "asyncrt")]
    let emitted = emitted.saturating_add(asyncrt::run(iters));

    azos_records::kconsoleln!("[BENCH-RES] ── run_all done emitted={} ──", emitted);
    BENCH_IN_PROGRESS.store(0, Ordering::Release);
    emitted
}

/// Every suite except `sched`, for `CFG_BENCH_BOOT` before `scheduler::start()`. `task_yield` has no scheduler to yield into.
/// One active hart, timer off: the cleanest `rdcycle` under QEMU TCG.
pub fn run_all_quiescent(iters: u64) -> u32 {
    if BENCH_IN_PROGRESS.swap(1, Ordering::AcqRel) != 0 {
        return 0;
    }
    azos_records::kconsoleln!("[BENCH-RES] ── run_all start iters={} (boot/quiescent) ──", iters);
    // Shadowed per suite rather than `mut`: with no suite feature, a `mut` is never written.
    let emitted: u32 = 0;

    #[cfg(feature = "ipc")]
    let emitted = emitted.saturating_add(ipc::run(iters));
    #[cfg(feature = "mm")]
    let emitted = emitted.saturating_add(mm::run(iters));
    // No `sched`: no live scheduler this early in boot.
    #[cfg(feature = "net")]
    let emitted = emitted.saturating_add(net::run(iters));
    #[cfg(feature = "fs")]
    let emitted = emitted.saturating_add(fs::run(iters));
    #[cfg(feature = "crypto")]
    let emitted = emitted.saturating_add(crypto::run(iters));
    #[cfg(feature = "cap")]
    let emitted = emitted.saturating_add(cap::run(iters));
    #[cfg(feature = "ota")]
    let emitted = emitted.saturating_add(ota::run(iters));

    #[cfg(feature = "asyncrt")]
    let emitted = emitted.saturating_add(asyncrt::run(iters));

    azos_records::kconsoleln!("[BENCH-RES] ── run_all done emitted={} ──", emitted);
    BENCH_IN_PROGRESS.store(0, Ordering::Release);
    emitted
}
