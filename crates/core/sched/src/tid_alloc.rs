// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `0` is not a TID. The search gives up after `bound` tries.

#[inline]
pub const fn next_after(tid: u32) -> u32 {
    let n = tid.wrapping_add(1);
    if n == 0 { 1 } else { n }
}

/// First free candidate, or `start` if all `bound` are live. Unreachable when `bound` is `MAX_TASKS + 1`.
pub fn first_free(start: u32, bound: usize, is_live: impl Fn(u32) -> bool) -> u32 {
    let mut candidate = start;
    for _ in 0..bound {
        if !is_live(candidate) {
            return candidate;
        }
        candidate = next_after(candidate);
    }
    start
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_after_skips_zero() {
        assert_eq!(next_after(u32::MAX), 1);
        assert_eq!(next_after(5), 6);
    }

    #[test]
    fn first_free_returns_start_when_it_is_already_free() {
        assert_eq!(first_free(7, 10, |_| false), 7);
    }

    #[test]
    fn first_free_skips_live_candidates() {
        let live = [7u32, 8u32];
        assert_eq!(first_free(7, 10, |t| live.contains(&t)), 9);
    }

    #[test]
    fn first_free_wraps_past_zero_during_the_search() {
        let live = [u32::MAX, 1u32];
        assert_eq!(first_free(u32::MAX, 5, |t| live.contains(&t)), 2);
    }

    #[test]
    fn first_free_gives_up_at_the_bound_without_looping_forever() {
        assert_eq!(first_free(1, 3, |_| true), 1);
    }

    #[test]
    fn a_burst_of_wrap_allocations_never_collides_with_a_still_live_tid() {
        let live_ancient = [100u32, 101, 105];
        let mut issued: Vec<u32> = Vec::new();
        let mut next = 99u32;
        for _ in 0..10 {
            let is_live = |t: u32| live_ancient.contains(&t) || issued.contains(&t);
            let tid = first_free(next, 200, is_live);
            assert!(
                !live_ancient.contains(&tid),
                "issued a TID still held by a live task: {tid}"
            );
            assert!(!issued.contains(&tid), "issued the same TID twice: {tid}");
            issued.push(tid);
            next = next_after(tid);
        }
    }
}
