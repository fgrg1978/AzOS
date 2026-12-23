// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_limits::sizing::sublinear` with the TCP defaults.

use azos_limits::sizing::{isqrt, sublinear};
use azos_limits::PAGE_SHIFT;

const OBJ: usize = 38936;
const PER: u32 = 16;
const SHARE: u32 = 64;
const FLOOR: usize = 4;
const MIB: u64 = 1 << 20;
const MAXES: [usize; 5] = [2, 4, 1024, 65536, usize::MAX];

fn n(mib: u64, max: usize) -> usize {
    sublinear((mib * MIB >> PAGE_SHIFT) as usize, PER, SHARE, OBJ, FLOOR, max)
}

fn hard(mib: u64) -> usize {
    (mib * MIB / SHARE as u64 / OBJ as u64) as usize
}

fn sweep() -> Vec<u64> {
    let mut v: Vec<u64> = (1..=4096).collect();
    let mut m = 4096u64;
    while m <= 16 << 20 {
        v.extend([m, m + m / 3, m + m / 2]);
        m *= 2;
    }
    v.sort_unstable();
    v.dedup();
    v
}

fn curve_binds(mib: u64, max: usize) -> bool {
    let x = n(mib, max);
    x > FLOOR && x < hard(mib) && x < max
}

#[test]
fn isqrt_is_the_floor_root() {
    let big = [usize::MAX, usize::MAX - 1, 1 << 62, (1 << 32) - 1, 1 << 32];
    for x in (0..200_000usize).chain(big) {
        let r = isqrt(x) as u128;
        assert!(r * r <= x as u128 && (r + 1) * (r + 1) > x as u128, "isqrt({x}) = {r}");
    }
}

#[test]
fn fixed_values() {
    let table: [(u64, usize, usize); 5] = [
        (64, 26, 26),
        (256, 107, 107),
        (4 << 10, 1024, 1024),
        (64 << 10, 1024, 4096),
        (1 << 20, 1024, 16384),
    ];
    for (mib, at_1024, at_65536) in table {
        assert_eq!(n(mib, 1024), at_1024, "{mib} MiB, max 1024");
        assert_eq!(n(mib, 65536), at_65536, "{mib} MiB, max 65536");
    }
}

#[test]
fn bounded_by_max_floor_share() {
    for max in MAXES {
        let low = FLOOR.min(max);
        for mib in sweep() {
            let x = n(mib, max);
            assert!(x <= max && x >= low, "{mib} MiB max {max}: {x}");
            if x > low {
                assert!(x as u64 * OBJ as u64 <= mib * MIB / SHARE as u64, "{mib} MiB: {x} objects");
            }
        }
    }
}

#[test]
fn monotone_in_ram() {
    for max in MAXES {
        let mut prev = 0;
        for mib in sweep() {
            let x = n(mib, max);
            assert!(x >= prev, "{mib} MiB max {max}: {x} < {prev}");
            prev = x;
        }
    }
}

// isqrt(4m) is 2*isqrt(m) or one more, so a non-square m adds up to PER.
#[test]
fn four_times_ram_doubles() {
    let max = usize::MAX;
    let mut pairs = 0;
    for mib in sweep() {
        if !(curve_binds(mib, max) && curve_binds(4 * mib, max)) {
            continue;
        }
        let (a, b) = (n(mib, max), n(4 * mib, max));
        let slack = if (mib.trailing_zeros() % 2 == 0) && mib.is_power_of_two() { 1 } else { PER as usize };
        assert!(b <= 2 * a + slack, "{mib} MiB: {a} -> {b}");
        pairs += 1;
    }
    assert!(pairs >= 50, "only {pairs} RAM pairs where the curve binds");
}
