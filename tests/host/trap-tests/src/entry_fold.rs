// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task counts its entries on its own line; the Domain reads them folded.
use crate::domain;
use crate::fakes::domains;
use azos_abi::syscall_nr::{CASE_AUTHORITY, CASE_BLOCK_WAKE};

fn count(slot: usize, key: u32, case: u8, n: u32) {
    for _ in 0..n {
        domain::count_entry(slot, key, case);
    }
}

#[test]
fn tasks_of_a_domain_sum() {
    let _d = domains();
    let k = domain::create().unwrap();
    domain::count_entry(1, k, CASE_AUTHORITY);
    domain::count_entry(2, k, CASE_BLOCK_WAKE);
    domain::count_entry(1, k, CASE_BLOCK_WAKE);
    domain::count_entry(2, k, 0);
    assert_eq!(domain::entries(k), [1, 1, 2]);
    domain::fold_exit(1);
    domain::fold_exit(2);
    assert_eq!(domain::entries(k), [1, 1, 2], "folded, still the same");
    domain::leave(k);
}

#[test]
fn exit_keeps_the_entries() {
    let _d = domains();
    let k = domain::create().unwrap();
    let other = domain::create().unwrap();
    count(1, k, CASE_AUTHORITY, 1);
    count(2, k, CASE_BLOCK_WAKE, 2);
    domain::fold_exit(1);
    assert_eq!(domain::entries(k), [0, 1, 2], "the Domain keeps what the task counted");
    count(1, other, 0, 1);
    assert_eq!(domain::entries(k), [0, 1, 2], "the slot's next task is not the Domain's");
    assert_eq!(domain::entries(other), [1, 0, 0]);
    domain::fold_exit(2);
    domain::fold_exit(1);
    assert_eq!(domain::entries(k), [0, 1, 2]);
    domain::leave(k);
    domain::leave(other);
}

#[test]
fn a_domain_change_folds() {
    let _d = domains();
    let (a, b) = (domain::create().unwrap(), domain::create().unwrap());
    count(1, a, CASE_AUTHORITY, 3);
    count(1, b, CASE_AUTHORITY, 2);
    assert_eq!(domain::entries(a), [0, 3, 0], "what it counted before the change stays");
    assert_eq!(domain::entries(b), [0, 2, 0]);
    domain::fold_exit(1);
    domain::leave(a);
    domain::leave(b);
}

#[test]
fn a_fold_makes_reads_retry() {
    let _d = domains();
    let k = domain::create().unwrap();
    count(1, k, CASE_AUTHORITY, 5);
    count(2, k, CASE_BLOCK_WAKE, 2);
    fn exit_of_slot_1() {
        domain::set_mid_read(None);
        domain::fold_exit(1);
    }
    domain::set_mid_read(Some(exit_of_slot_1));
    let seen = domain::entries(k);
    domain::set_mid_read(None);
    assert_eq!(seen, [0, 5, 2], "a task exiting between the two halves of the read is not lost");
    domain::fold_exit(2);
    domain::leave(k);
}

#[test]
fn a_full_count_folds() {
    let _d = domains();
    let k = domain::create().unwrap();
    count(1, k, CASE_AUTHORITY, 1);
    domain::preset_entries(1, CASE_AUTHORITY, u32::MAX);
    domain::count_entry(1, k, CASE_AUTHORITY);
    assert_eq!(domain::entries(k)[1], u64::from(u32::MAX) + 1, "the 2^32nd entry does not wrap to 0");
    domain::fold_exit(1);
    domain::leave(k);
}

#[test]
fn a_live_read_never_regresses() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const N: u64 = 2_000_000;
    let _d = domains();
    let k = domain::create().unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 1..=N {
                domain::count_entry(1, k, CASE_AUTHORITY);
                if i % 1024 == 0 {
                    domain::fold_exit(1);
                }
            }
            done.store(true, Ordering::Release);
        });
        let mut last = 0;
        while !done.load(Ordering::Acquire) {
            let now = domain::entries(k)[1];
            assert!(now >= last && now <= N, "a read went from {last} to {now}");
            last = now;
        }
    });
    assert_eq!(domain::entries(k)[1], N);
    domain::fold_exit(1);
    domain::leave(k);
}

/// **A task's calls are its own: each entry counts once, whatever its case,** read per slot by `domain::calls`. A
/// fold into the Domain (a full count, a Domain change) does not take them; the slot's next task starts at 0.
///
/// **Canary** `calls-kept-canary`: an exit leaves the count to the slot's next task.
#[test]
fn calls_outlive_folds_not_exits() {
    let _d = domains();
    let (k, other) = (domain::create().unwrap(), domain::create().unwrap());
    count(1, k, CASE_AUTHORITY, 2);
    count(1, k, CASE_BLOCK_WAKE, 1);
    count(1, k, 0, 1);
    count(2, k, CASE_AUTHORITY, 1);
    if !azos_limits::DOMAIN_ENTRY_COUNTERS {
        assert_eq!((domain::calls(1), domain::calls(2)), (0, 0), "nothing is counted");
    } else {
        assert_eq!((domain::calls(1), domain::calls(2), domain::calls(3)), (4, 1, 0));
        domain::preset_entries(1, CASE_AUTHORITY, u32::MAX);
        count(1, k, CASE_AUTHORITY, 1);
        assert_eq!(domain::calls(1), 5, "a full count folds the case count, not the calls");
        count(1, other, 0, 1);
        assert_eq!(domain::calls(1), 6, "a Domain change folds the case counts, not the calls");
        domain::fold_exit(1);
        assert_eq!((domain::calls(1), domain::calls(2)), (0, 1), "the slot's next task starts clean");
    }
    domain::fold_exit(1);
    domain::fold_exit(2);
    domain::leave(k);
    domain::leave(other);
}

/// **A Domain's row never carries the counts of the one that took its slot under the read.**
///
/// **Canary (mutant `domain-row-not-confirmed`).**
#[test]
fn reused_domain_slot_unlisted() {
    static KEY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    use std::sync::atomic::Ordering::Relaxed;
    let _d = domains();
    let k = domain::create().unwrap();
    KEY.store(k, Relaxed);
    fn slot_goes_to_the_next() {
        domain::set_mid_read(None);
        let old = KEY.load(Relaxed);
        domain::leave(old);
        let next = domain::create().unwrap();
        assert_eq!(domain::index(next), domain::index(old), "precondition: the slot is taken again");
        KEY.store(next, Relaxed);
    }
    domain::set_mid_read(Some(slot_goes_to_the_next));
    assert_eq!(domain::slot_entries(domain::index(k)), None, "the next Domain's counts under the old one's key");
    let next = KEY.load(Relaxed);
    assert_ne!(next, k);
    assert_eq!(domain::slot_entries(domain::index(next)).map(|r| r.0), Some(next));
    domain::leave(next);
}
