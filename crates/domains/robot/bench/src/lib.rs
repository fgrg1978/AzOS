// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! The robot extension's benchmarks, reported like `azos_bench`'s.

mod protocol;

/// Kernel benches plus the companion protocol's.
pub fn run_all(iters: u64) -> u32 {
    finish(azos_bench::run_all(iters), iters)
}

/// Quiescent kernel benches plus the companion protocol's.
pub fn run_all_quiescent(iters: u64) -> u32 {
    finish(azos_bench::run_all_quiescent(iters), iters)
}

fn finish(base: u32, iters: u64) -> u32 {
    let n = base.saturating_add(protocol::run(iters));
    azos_records::kconsoleln!("[BENCH-RES] ── robot run_all done emitted={} ──", n);
    n
}

/// `bench [subsystem|all] [iters]` on the recovery console.
pub static RECOVERY_BENCH: azos_ext_api::RecoveryCommand =
    azos_ext_api::RecoveryCommand { name: "bench", run: cmd_bench };

fn cmd_bench(args: &[&[u8]]) {
    let subsystem: &[u8] = if args.len() >= 2 { args[1] } else { b"all" };
    let iters: u64 = if args.len() >= 3 {
        let mut n = 0u64;
        for &b in args[2] {
            if !b.is_ascii_digit() { n = 0; break; }
            n = n.saturating_mul(10).saturating_add((b - b'0') as u64);
        }
        if n == 0 { azos_bench::DEFAULT_ITERS } else { n }
    } else {
        azos_bench::DEFAULT_ITERS
    };

    let emitted = match subsystem {
        b"all"    => run_all(iters),
        b"ipc"    => azos_bench::ipc::run(iters),
        b"mm"     => azos_bench::mm::run(iters),
        b"sched"  => azos_bench::sched::run(iters),
        b"net"    => azos_bench::net::run(iters),
        b"fs"     => azos_bench::fs::run(iters),
        b"crypto" => azos_bench::crypto::run(iters),
        _         => {
            azos_records::kconsoleln!(
                "[BENCH] unknown subsystem; valid: all ipc mm sched net fs crypto",
            );
            0
        }
    };
    let _ = emitted;
}
