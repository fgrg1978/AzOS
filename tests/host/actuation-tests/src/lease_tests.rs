// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Effect leases (`crates/core/actuation/src/lease.rs`): the table alone, no gate.
//! Canary `lease-never-expires-canary`: a lapsed lease is never fired, so
//! `a_lease_lapses_one_tick_after_its_period` must go red.

use crate::lease::{ArmError, Cause, Fire, Handle, LeaseTable, RenewError};

type T = LeaseTable<4>;

fn arm(t: &T, holder: u32, now: u64, period: u64) -> Handle {
    t.arm(holder, 1, 0, period, 7, 1, Some(now), None).unwrap()
}

fn check(t: &T, now: Option<u64>) -> Vec<Fire> {
    let mut v = Vec::new();
    t.expire_check(now, |f| v.push(f));
    v
}

/// At `armed + period` the lease holds; one tick later it has lapsed, once.
#[test]
fn a_lease_lapses_one_tick_after_its_period() {
    let t = T::new();
    arm(&t, 9, 100, 50);
    assert!(check(&t, Some(150)).is_empty(), "fired at period + 0");
    let f = check(&t, Some(151));
    assert_eq!(f.len(), 1, "no fire at period + 1");
    assert_eq!((f[0].holder, f[0].kind, f[0].fallback, f[0].last_seq), (9, 1, 7, 1));
    assert_eq!((f[0].deadline, f[0].found_at, f[0].cause), (150, Some(151), Cause::Period));
    assert!(check(&t, Some(10_000)).is_empty(), "fired twice");
    assert_eq!(t.live(), 0);
}

#[test]
fn a_renewal_resets_the_period_and_names_the_last_command() {
    let t = T::new();
    let h = arm(&t, 9, 100, 50);
    t.renew(h, Some(140), 2, None).unwrap();
    assert!(check(&t, Some(190)).is_empty());
    t.renew(h, Some(185), 3, None).unwrap();
    assert!(check(&t, Some(235)).is_empty());
    let f = check(&t, Some(236));
    assert_eq!((f.len(), f[0].last_seq), (1, 3));
}

#[test]
fn a_call_deadline_shorter_than_the_period_expires_the_lease_first() {
    let t = T::new();
    let h = t.arm(1, 1, 0, 1000, 2, 1, Some(100), Some(120)).unwrap();
    assert!(check(&t, Some(120)).is_empty());
    let f = check(&t, Some(121));
    assert_eq!((f.len(), f[0].cause, f[0].deadline), (1, Cause::Call, 120));
    // A longer call deadline leaves the period alone, and a renewal can raise it again.
    let h2 = t.arm(1, 1, 0, 10, 2, 1, Some(200), Some(5000)).unwrap();
    assert_ne!(h, h2);
    assert_eq!(check(&t, Some(211))[0].cause, Cause::Period);
}

#[test]
fn a_renewal_with_a_nearer_call_deadline_lowers_the_hint() {
    let t = T::new();
    let h = arm(&t, 1, 100, 1000);
    assert_eq!(t.next_due(), 1100);
    t.renew(h, Some(110), 2, Some(130)).unwrap();
    assert_eq!(t.next_due(), 130);
    assert_eq!(check(&t, Some(131)).len(), 1);
}

#[test]
fn many_leases_expire_each_once_and_in_the_slots_they_held() {
    let t = LeaseTable::<32>::new();
    let mut hs = Vec::new();
    for i in 0..32u32 {
        hs.push(t.arm(i, 1, i as u16, 10 + i as u64, 1, 0, Some(0), None).unwrap());
    }
    assert_eq!(t.arm(99, 1, 0, 1, 1, 0, Some(0), None), Err(ArmError::Full));
    let mut seen = vec![0u32; 32];
    for now in 0..60 {
        t.expire_check(Some(now), |f| {
            assert!(now > 10 + f.holder as u64, "early fire");
            seen[f.holder as usize] += 1;
        });
    }
    assert!(seen.iter().all(|&n| n == 1), "{seen:?}");
    assert_eq!(t.live(), 0);
    // The slots are reusable.
    assert!(t.arm(1, 1, 0, 5, 1, 0, Some(100), None).is_ok());
}

#[test]
fn time_saturates_instead_of_wrapping() {
    let t = T::new();
    arm(&t, 1, u64::MAX - 5, u64::MAX);
    assert_eq!(t.next_due(), u64::MAX);
    assert!(check(&t, Some(u64::MAX)).is_empty(), "a saturated deadline was reached");
    // A period that wraps would lapse at once.
    let t = T::new();
    arm(&t, 1, 10, u64::MAX - 3);
    assert!(check(&t, Some(1_000_000)).is_empty());
    // Sequence numbers wrap harmlessly.
    let t = T::new();
    let h = t.arm(1, 1, 0, 5, 1, u32::MAX, Some(0), None).unwrap();
    t.renew(h, Some(1), 0, None).unwrap();
    assert_eq!(check(&t, Some(7))[0].last_seq, 0);
}

#[test]
fn no_clock_means_no_expiry_by_time_but_a_stamp_at_the_first_clock() {
    let t = T::new();
    t.arm(1, 1, 0, 50, 1, 0, None, None).unwrap();
    assert!(check(&t, None).is_empty());
    // The clock appears: the period starts there.
    assert!(check(&t, Some(1000)).is_empty());
    assert!(check(&t, Some(1050)).is_empty());
    assert_eq!(check(&t, Some(1051)).len(), 1);
}

#[test]
fn a_revocation_fires_the_holders_leases_with_no_clock() {
    let t = T::new();
    t.arm(1, 1, 0, 50, 3, 0, None, None).unwrap();
    t.arm(1, 1, 1, 50, 3, 0, Some(5), None).unwrap();
    t.arm(2, 1, 0, 50, 3, 0, Some(5), None).unwrap();
    let mut v = Vec::new();
    assert_eq!(t.revoke(1, None, |f| v.push(f)), 2);
    assert!(v.iter().all(|f| f.holder == 1 && f.cause == Cause::Revoke));
    assert_eq!(t.live(), 1);
}

#[test]
fn a_released_lease_never_fires() {
    let t = T::new();
    let h = arm(&t, 1, 0, 5);
    assert!(t.release(h));
    assert!(check(&t, Some(10_000)).is_empty());
    assert!(!t.release(h), "released twice");
    assert_eq!(t.renew(h, Some(1), 1, None), Err(RenewError::Stale));
}

#[test]
fn a_stale_generation_is_ignored() {
    let t = LeaseTable::<1>::new();
    let old = t.arm(1, 1, 0, 5, 1, 0, Some(0), None).unwrap();
    assert_eq!(check_one(&t, 6), 1);
    // The slot is the next lease's now.
    let new = t.arm(2, 1, 0, 100, 1, 0, Some(10), None).unwrap();
    assert_ne!(old, new);
    assert_eq!(t.renew(old, Some(11), 9, None), Err(RenewError::Stale));
    assert!(!t.release(old));
    // The new lease is untouched: its period, not the stale renewal's.
    assert_eq!(check_one(&t, 110), 0);
    assert_eq!(check_one(&t, 111), 1);
}

fn check_one(t: &LeaseTable<1>, now: u64) -> u32 {
    t.expire_check(Some(now), |_| {})
}

#[test]
fn touch_arms_once_then_renews() {
    let t = T::new();
    for seq in 0..3 {
        t.touch(1, 1, 0, 10, 2, seq, Some(seq as u64 * 5), None).unwrap();
    }
    assert_eq!(t.live(), 1);
    let f = check(&t, Some(21));
    assert_eq!((f.len(), f[0].last_seq), (1, 2));
    // After the fire the next command arms a fresh one.
    t.touch(1, 1, 0, 10, 2, 3, Some(30), None).unwrap();
    assert_eq!(t.live(), 1);
    assert_eq!(t.arm(1, 1, 0, 0, 2, 0, Some(0), None), Err(ArmError::BadPeriod));
}

#[test]
fn the_tick_is_one_compare_when_nothing_is_due() {
    let t = T::new();
    assert_eq!(t.next_due(), u64::MAX);
    arm(&t, 1, 0, 100);
    assert_eq!(t.next_due(), 100);
    assert_eq!(t.expire_check(Some(50), |_| panic!("early")), 0);
    // A sweep that found nothing due leaves the hint at the earliest deadline.
    assert_eq!(t.expire_check(Some(101), |_| {}), 1);
    assert_eq!(t.next_due(), u64::MAX);
}

#[test]
fn us_to_ticks_saturates_and_never_rounds_a_period_to_zero() {
    use crate::lease::us_to_ticks;
    assert_eq!(us_to_ticks(0, 10_000_000), 0);
    assert_eq!(us_to_ticks(20_000, 10_000_000), 200_000);
    assert_eq!(us_to_ticks(1, 1000), 1);
    assert_eq!(us_to_ticks(u64::MAX, u64::MAX), u64::MAX);
}

#[test]
fn concurrent_renewal_and_expiry_fire_at_most_once_per_lease() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    let t = Arc::new(LeaseTable::<4>::new());
    let fires = Arc::new(AtomicU32::new(0));
    let h = t.arm(1, 1, 0, 3, 1, 0, Some(0), None).unwrap();
    let t2 = t.clone();
    let r = std::thread::spawn(move || {
        let mut ok = 0;
        for i in 1..20_000u64 {
            if t2.renew(h, Some(i), i as u32, None).is_ok() { ok += 1 }
        }
        ok
    });
    let (t3, f3) = (t.clone(), fires.clone());
    let s = std::thread::spawn(move || {
        for i in 1..20_000u64 {
            t3.expire_check(Some(i + 2), |_| { f3.fetch_add(1, Ordering::Relaxed); });
        }
    });
    r.join().unwrap();
    s.join().unwrap();
    assert!(fires.load(Ordering::Relaxed) <= 1);
}
