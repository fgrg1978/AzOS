// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Freshness of `azos_channel`: what a watchdog reads before, during and
//! after the publisher's life.

use crate::azos_channel::{Channel, Stamped};
use std::sync::atomic::{AtomicBool, Ordering};

const FREQ: u64 = 10_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
struct Wide([u64; 6]);

#[test]
fn never_written_is_stale() {
    let ch = Channel::new(7u32);
    let snap = ch.read();
    assert_eq!((snap.val, snap.seq, snap.timestamp), (7, 0, 0));
    assert!(!ch.is_valid());
    assert_eq!(ch.seq(), 0);
    for now in [0, 1, u64::MAX] {
        assert_eq!(ch.age(now), u64::MAX, "now {now}");
        assert_eq!(ch.age_us(now, FREQ), u64::MAX, "now {now}");
        assert_eq!(ch.age_us(now, 0), u64::MAX, "now {now}");
    }
}

#[test]
fn publish_at_tick_zero_fresh() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    tx.publish(0, 0);
    assert!(ch.is_valid());
    assert_eq!(ch.seq(), 1);
    assert_eq!(ch.age(0), 0);
    assert_eq!(ch.age_us(0, FREQ), 0);
}

#[test]
fn zero_frequency_is_stale() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    tx.publish(1, 100);
    assert_eq!(ch.age_us(100, 0), u64::MAX);
    assert_eq!(ch.age_us(101, 0), u64::MAX);
}

#[test]
fn age_us_scales_and_saturates() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    tx.publish(1, 0);
    assert_eq!(ch.age_us(FREQ / 1000, FREQ), 1000);
    // ticks * 1e6 overflows: whole seconds are kept.
    let far = i64::MAX as u64;
    assert_eq!(ch.age_us(far, 1_000_000_000), (far / 1_000_000_000) * 1_000_000);
    assert_eq!(ch.age_us(far, 1), u64::MAX);
}

#[test]
fn wrapped_clock_keeps_ageing() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    tx.publish(1, u64::MAX - 5);
    assert_eq!(ch.age(u64::MAX - 5), 0);
    assert_eq!(ch.age(u64::MAX), 5);
    assert_eq!(ch.age(10), 16);
    assert_eq!(ch.age_us(10 + FREQ, FREQ), (16 + FREQ) * 1_000_000 / FREQ);
}

#[test]
fn stamp_ahead_is_fresh() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    tx.publish(1, 1_000);
    assert_eq!(ch.age(999), 0);
    assert_eq!(ch.age(0), 0);
    assert_eq!(ch.age_us(990, FREQ), 0);
}

#[test]
fn stopped_publisher_stale_keeps_value() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    tx.publish(41, 100);
    tx.publish(42, 200);
    let threshold = FREQ / 10;
    let mut last = 0;
    for now in [200, 300, 200 + threshold, 200 + 10 * threshold] {
        let age = ch.age(now);
        assert_eq!(age, now - 200);
        assert!(age >= last);
        last = age;
    }
    assert!(ch.age(200 + threshold + 1) > threshold);
    let snap = ch.read();
    assert_eq!((snap.val, snap.seq, snap.timestamp), (42, 2, 200));
}

#[test]
fn second_publisher_refused() {
    let ch = Channel::new(0u32);
    let mut tx = ch.publisher().unwrap();
    assert!(ch.publisher().is_none());
    tx.publish(1, 10);
    tx.publish(2, 20);
    drop(tx);
    let mut again = ch.publisher().unwrap();
    assert!(ch.publisher().is_none());
    assert_eq!(ch.seq(), 2);
    again.publish(3, 30);
    let snap = ch.read();
    assert_eq!((snap.val, snap.seq, snap.timestamp), (3, 3, 30));
}

#[test]
fn concurrent_reader_sees_whole_samples() {
    const N: u64 = 200_000;
    let ch = Channel::new(Wide([0; 6]));
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                let mut last = 0;
                loop {
                    let finished = done.load(Ordering::Acquire);
                    let snap = ch.read();
                    let Wide(v) = snap.val;
                    assert!(v.iter().all(|&x| x == v[0]), "torn {v:?}");
                    assert_eq!(snap.seq, v[0], "sequence of another sample");
                    assert_eq!(snap.timestamp, v[0], "stamp of another sample");
                    assert!(snap.seq >= last, "went back {} -> {}", last, snap.seq);
                    if snap.seq > 0 {
                        assert_eq!(ch.age(snap.timestamp), 0);
                    }
                    last = snap.seq;
                    if finished {
                        assert_eq!(last, N);
                        break;
                    }
                }
            });
        }
        let mut tx = ch.publisher().unwrap();
        for i in 1..=N {
            tx.publish(Wide([i; 6]), i);
        }
        done.store(true, Ordering::Release);
    });
}

#[test]
fn stamped_carries_value_and_time() {
    let s = Stamped { val: 3u8, timestamp: 9 };
    let t = s;
    assert_eq!((t.val, t.timestamp), (3, 9));
}
