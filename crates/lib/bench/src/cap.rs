// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Private `CapTable`, wiped each bench. A fleet table is over 8 KiB, past the 8192 B frame limit, and these benches must not touch the live kernel table.

use crate::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use azos_caps::cap::{CapTable, CapPerms};
use azos_caps::cap::targets::Port;

/// The benches' private table; every slot word is atomic, so it is `Sync`.
static BENCH_TABLE: CapTable = CapTable::empty();

fn fresh_table() -> &'static CapTable {
    BENCH_TABLE.clear_all();
    &BENCH_TABLE
}

/// `CapTable::get` on the success path: index, occupancy, generation, kind and perms (`#[wcet(20_us)]`).
pub fn bench_cap_get_verify(iters: u64) -> BenchResult {
    let t = fresh_table();
    let cap = match t.grant::<Port>(CapPerms::RW, 42) {
        Some(c) => c,
        None    => return BenchResult::from_total(0, 0, 0),
    };

    let start = read_cycles();
    for _ in 0..iters {
        let _ = t.get(cap, CapPerms::READ);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// `grant` then `revoke` on the same slot, so the free-slot scan stays out of the measurement.
pub fn bench_cap_grant_revoke(iters: u64) -> BenchResult {
    let t = fresh_table();

    let start = read_cycles();
    for _ in 0..iters {
        if let Some(c) = t.grant::<Port>(CapPerms::RW, 1) {
            t.revoke(c);
        }
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// Full occupancy scan. Cost follows `MAX_CAPS_PER_TASK`, not how many slots are live.
pub fn bench_cap_occupied(iters: u64) -> BenchResult {
    let t = fresh_table();
    let _ = t.grant::<Port>(CapPerms::RW, 1);

    let start = read_cycles();
    for _ in 0..iters {
        let _ = t.occupied();
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn run(iters: u64) -> u32 {
    let mut n = 0u32;
    report("cap.get_verify",   &best_of(|| bench_cap_get_verify(iters)));   n += 1;
    report("cap.grant_revoke", &best_of(|| bench_cap_grant_revoke(iters))); n += 1;
    report("cap.occupied",     &best_of(|| bench_cap_occupied(iters)));     n += 1;
    n
}
