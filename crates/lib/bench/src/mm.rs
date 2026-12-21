// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory-management microbenchmarks: the timing floor and the heap counters.

use crate::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use azos_mm::kheap;

/// `azos_time::now()`, the timing-resolution floor under the other benches.
pub fn bench_get_time(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        // Fence and `black_box`, so the CSR read is not deleted.
        let t = azos_time::now();
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let _ = core::hint::black_box(t);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// The `rdcycle` floor. Subtract it from other benches for the operation alone.
pub fn bench_read_cycles(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        let c = read_cycles();
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let _ = core::hint::black_box(c);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// Heap lock plus the used-bytes counter, the cost of an allocator-accounting query.
pub fn bench_kheap_used(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(kheap::used());
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// Same lock as `used`, reading the free-bytes counter.
pub fn bench_kheap_free(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(kheap::free());
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// Same lock as `used` and `free`, so the three separate lock cost from the field.
pub fn bench_kheap_size(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(kheap::size());
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn run(iters: u64) -> u32 {
    let mut n = 0u32;
    report("mm.get_time",     &best_of(|| bench_get_time(iters)));     n += 1;
    report("mm.read_cycles",  &best_of(|| bench_read_cycles(iters)));  n += 1;
    report("mm.kheap_used",   &best_of(|| bench_kheap_used(iters)));   n += 1;
    report("mm.kheap_free",   &best_of(|| bench_kheap_free(iters)));   n += 1;
    report("mm.kheap_size",   &best_of(|| bench_kheap_size(iters)));   n += 1;
    n
}
