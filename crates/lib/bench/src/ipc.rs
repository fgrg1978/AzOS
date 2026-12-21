// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each bench builds its own state and tears it down. One `read_cycles` pair wraps the loop: a TCG read per iteration would dominate.

use crate::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use azos_ipc::{kpipe, port};

pub fn bench_pipe_write_read(iters: u64) -> BenchResult {
    let tid = azos_sched::current_proc_tid();
    let Ok(cap) = kpipe::create(tid) else { return BenchResult::from_total(0, 0, 0) };
    let Ok(r) = azos_caps::cap_store::get(tid, cap, azos_caps::cap::CapPerms::READ) else {
        return BenchResult::from_total(0, 0, 0);
    };
    let Ok(pipe) = kpipe::KPipe::open(r) else { return BenchResult::from_total(0, 0, 0) };
    let byte_out = [0xC3u8];
    let mut byte_in = [0u8];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = pipe.write(&byte_out, true);
        let _ = pipe.read(&mut byte_in, true);
    }
    let end = read_cycles();

    drop(pipe);
    let _ = azos_caps::cap_store::with_table(tid, |t| azos_ipc::memobj::memobj_release_cap(tid, t, cap));
    BenchResult::from_total(start, end, iters)
}

/// Region allocation cost of `kpipe::create` plus release.
pub fn bench_pipe_create_destroy(iters: u64) -> BenchResult {
    let tid = azos_sched::current_proc_tid();
    let start = read_cycles();
    for _ in 0..iters {
        if let Ok(cap) = kpipe::create(tid) {
            let _ = azos_caps::cap_store::with_table(tid, |t| azos_ipc::memobj::memobj_release_cap(tid, t, cap));
        }
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_port_create_destroy(iters: u64) -> BenchResult {
    let start = read_cycles();
    for _ in 0..iters {
        // Owner tid 0 is the current task. Fine in this kernel-side bench.
        if let Some(pid) = port::port_create(0) {
            port::port_destroy(pid);
        }
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// `port_poll` on an empty port: the empty-queue fast path.
pub fn bench_port_poll_empty(iters: u64) -> BenchResult {
    let pid = match port::port_create(0) {
        Some(p) => p,
        None    => return BenchResult::from_total(0, 0, 0),
    };

    let start = read_cycles();
    for _ in 0..iters {
        let _ = port::port_poll(pid);
    }
    let end = read_cycles();

    port::port_destroy(pid);
    BenchResult::from_total(start, end, iters)
}

/// Runs every bench here. Returns how many `[BENCH-RES]` lines were emitted.
pub fn run(iters: u64) -> u32 {
    let mut n = 0u32;
    report("ipc.pipe_write_read",       &best_of(|| bench_pipe_write_read(iters)));       n += 1;
    report("ipc.pipe_create_destroy",   &best_of(|| bench_pipe_create_destroy(iters)));   n += 1;
    report("ipc.port_create_destroy",   &best_of(|| bench_port_create_destroy(iters)));   n += 1;
    report("ipc.port_poll_empty",       &best_of(|| bench_port_poll_empty(iters)));       n += 1;
    n
}
