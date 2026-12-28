// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::budget::{borrow_limit_for, Borrowed, KmemBudget, KmemClass, KmemRefusal, KMEM_CLASSES};

const KIB: u64 = 1024;

#[test]
fn each_class_is_charged_and_discharged_on_its_own() {
    for c in KmemClass::ALL {
        let b = KmemBudget::new();
        assert_eq!(b.charge(c, 300), Ok(()));
        assert_eq!((b.used(), b.used_of(c)), (300, 300), "{c:?}");
        for other in KmemClass::ALL.into_iter().filter(|&o| o != c) {
            assert_eq!(b.used_of(other), 0, "{c:?} must not show in {other:?}");
        }
        assert_eq!(b.discharge(c, 300), 300);
        assert_eq!((b.used(), b.used_of(c)), (0, 0), "{c:?} given back");
    }
}

#[test]
fn class_indices_round_trip() {
    assert_eq!(KmemClass::ALL.len(), KMEM_CLASSES);
    for (i, c) in KmemClass::ALL.into_iter().enumerate() {
        assert_eq!(c as usize, i);
        assert_eq!(KmemClass::from_index(i as u8), Some(c));
    }
    assert_eq!(KmemClass::from_index(KMEM_CLASSES as u8), None);
}

/// The limit is in KiB, counted over all classes. A charge that lands exactly on it is granted.
#[test]
fn a_charge_past_the_limit_is_refused_with_the_record_numbers_and_charges_nothing() {
    let b = KmemBudget::new();
    b.set_limit_kib(4);
    assert_eq!(b.limit(), 4 * KIB);
    assert_eq!(b.charge(KmemClass::CapTable, 3 * KIB), Ok(()));
    let r = b.charge(KmemClass::EpQueue, 2 * KIB).unwrap_err();
    assert_eq!(
        r,
        KmemRefusal { class: KmemClass::EpQueue, bytes: 2 * KIB, used: 3 * KIB, limit: 4 * KIB },
        "bytes asked, bytes held, ceiling: the record's three numbers"
    );
    assert_eq!((b.used(), b.used_of(KmemClass::EpQueue)), (3 * KIB, 0), "a refusal charges nothing");
    assert_eq!(b.charge(KmemClass::EpQueue, KIB), Ok(()), "exactly at the limit is granted");
    assert!(b.charge(KmemClass::MemObjMeta, 1).is_err(), "and one byte more is not");
    assert_eq!(b.used(), 4 * KIB);
}


#[test]
fn a_free_returns_the_charge_and_the_refused_allocation_then_fits() {
    let b = KmemBudget::new();
    b.set_limit_kib(1);
    assert_eq!(b.charge(KmemClass::MemObjMeta, 600), Ok(()));
    assert!(b.charge(KmemClass::MemObjMeta, 600).is_err());
    assert!(b.charge(KmemClass::MemObjMeta, 600).is_err(), "still refused");
    assert_eq!(b.discharge(KmemClass::MemObjMeta, 600), 600);
    assert_eq!(b.used(), 0);
    assert_eq!(b.charge(KmemClass::MemObjMeta, 600), Ok(()), "the freed bytes can be taken again");
}


#[test]
fn the_limit_is_shared_by_the_classes() {
    let b = KmemBudget::new();
    b.set_limit_kib(2);
    assert_eq!(b.charge(KmemClass::PageTable, KIB), Ok(()));
    assert_eq!(b.charge(KmemClass::CapTable, KIB), Ok(()));
    for c in KmemClass::ALL {
        assert!(b.charge(c, 1).is_err(), "{c:?}: the ledger is full");
    }
}


#[test]
fn a_zero_limit_is_unlimited_and_a_zero_charge_is_a_no_op() {
    let b = KmemBudget::new();
    assert_eq!(b.charge(KmemClass::CapTable, u64::MAX / 2), Ok(()));
    assert_eq!(b.charge(KmemClass::CapTable, 0), Ok(()));
    b.set_limit_kib(1);
    assert!(b.charge(KmemClass::CapTable, 0).is_ok(), "zero bytes never trips a limit");
    assert_eq!(b.discharge(KmemClass::CapTable, 0), 0);
}

/// `kmem_kib` is a `u32`. Its largest value, in bytes, does not fit 32 bits.
#[test]
fn the_largest_kmem_kib_does_not_overflow() {
    let b = KmemBudget::new();
    b.set_limit_kib(u32::MAX);
    assert_eq!(b.limit(), u64::from(u32::MAX) * KIB);
    assert_eq!(b.charge(KmemClass::PageTable, 5 << 30), Ok(()), "5 GiB fits under a 4 TiB limit");
}

/// Saturating, not wrapping: `overflow-checks` makes a plain add here a board
/// reset on the target.
#[test]
fn charging_saturates_instead_of_overflowing() {
    let b = KmemBudget::new();
    assert_eq!(b.charge(KmemClass::CapTable, u64::MAX), Ok(()));
    assert_eq!(b.charge(KmemClass::EpQueue, 10), Ok(()), "no limit: granted, saturated");
    assert_eq!(b.used(), u64::MAX);
    b.set_limit_kib(1);
    assert!(b.charge(KmemClass::EpQueue, u64::MAX).is_err());
}


#[test]
fn an_over_discharge_takes_nothing_from_another_class() {
    let b = KmemBudget::new();
    assert_eq!(b.charge(KmemClass::CapTable, 100), Ok(()));
    assert_eq!(b.charge(KmemClass::EpQueue, 50), Ok(()));
    assert_eq!(b.discharge(KmemClass::EpQueue, 80), 50, "only what the class held");
    assert_eq!((b.used(), b.used_of(KmemClass::CapTable), b.used_of(KmemClass::EpQueue)), (100, 100, 0));
    assert_eq!(b.discharge(KmemClass::EpQueue, 1), 0, "an empty class gives nothing back");
    assert_eq!(b.used(), 100);
}


#[test]
fn discharging_a_whole_class_leaves_the_others() {
    let b = KmemBudget::new();
    assert_eq!(b.charge(KmemClass::PageTable, 4096 * 3), Ok(()));
    assert_eq!(b.charge(KmemClass::CapTable, 700), Ok(()));
    assert_eq!(b.discharge_all(KmemClass::PageTable), 4096 * 3);
    assert_eq!((b.used(), b.used_of(KmemClass::PageTable), b.used_of(KmemClass::CapTable)), (700, 0, 700));
    assert_eq!(b.discharge_all(KmemClass::PageTable), 0);
}


#[test]
fn a_reset_forgets_every_charge_and_the_limit() {
    let b = KmemBudget::new();
    b.set_limit_kib(2);
    assert_eq!(b.charge(KmemClass::MemObjMeta, KIB), Ok(()));
    b.reset();
    assert_eq!((b.used(), b.limit()), (0, 0));
    for c in KmemClass::ALL {
        assert_eq!(b.used_of(c), 0);
    }
}

/// canary `budget-racy-charge-canary`: the check-then-store charge fails this row.
#[test]
fn concurrent_charges_never_pass_the_limit_together() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    const LIMIT_KIB: u32 = 64;
    const UNIT: u64 = 64;
    let b = Arc::new(KmemBudget::new());
    b.set_limit_kib(LIMIT_KIB);
    let granted = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..4)
        .map(|t| {
            let (b, granted) = (b.clone(), granted.clone());
            std::thread::spawn(move || {
                let c = KmemClass::ALL[t];
                for _ in 0..4096 {
                    if b.charge(c, UNIT).is_ok() {
                        granted.fetch_add(UNIT, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(granted.load(Ordering::Relaxed), u64::from(LIMIT_KIB) * KIB, "granted up to exactly the limit");
    assert_eq!(b.used(), u64::from(LIMIT_KIB) * KIB);
    assert_eq!(KmemClass::ALL.iter().map(|&c| b.used_of(c)).sum::<u64>(), b.used());
}


#[test]
fn a_charge_is_refused_exactly_when_the_replayed_comparison_says_so() {
    for limit_kib in [0u32, 1, 4] {
        for used in [0u64, 1, 1023, 1024, 4096] {
            for bytes in [0u64, 1, 1023, 1024, 1025, 4096, u64::MAX] {
                let b = KmemBudget::new();
                b.set_limit_kib(limit_kib);
                b.charge_unrefused(KmemClass::CapTable, used);
                let (limit, held) = (b.limit(), b.used());
                let r = b.charge(KmemClass::CapTable, bytes);
                assert_eq!(r.is_err(), azos_decision::rederive::kmem_refuses(held, bytes, limit), "{limit_kib} KiB, {used} + {bytes}");
                if let Err(e) = r {
                    assert_eq!((e.bytes, e.used, e.limit), (bytes, held, limit));
                }
            }
        }
    }
}

/// A loan is on the ledger and outside the limit, and its return takes back exactly itself.
#[test]
fn loan_outside_the_limit() {
    let b = KmemBudget::new();
    b.set_limit_kib(4);
    assert_eq!(b.charge(KmemClass::Port, 3 * KIB), Ok(()));
    b.lend(KmemClass::Bounce, 64 * KIB);
    assert_eq!((b.used(), b.used_of(KmemClass::Bounce)), (67 * KIB, 64 * KIB));
    assert_eq!(b.charge(KmemClass::Port, KIB), Ok(()), "the loan leaves the headroom as it was");
    assert_eq!(
        b.charge(KmemClass::Port, 1),
        Err(KmemRefusal { class: KmemClass::Port, bytes: 1, used: 4 * KIB, limit: 4 * KIB }),
        "the record holds what the limit was compared with",
    );
    b.lend_end(KmemClass::Bounce, 64 * KIB);
    assert_eq!((b.used(), b.used_of(KmemClass::Bounce)), (4 * KIB, 0));
    assert!(b.charge(KmemClass::Port, 1).is_err(), "nothing of the loan is left as headroom");
}

/// Memory of others counts in an account with a ceiling of its own: all or nothing, and what goes back makes room again.
/// Mutant `borrow-ceiling-ignored`.
#[test]
fn borrowed_has_its_own_ceiling() {
    let b = Borrowed::new();
    assert!(b.charge(1000), "no ceiling, no refusal");
    b.discharge(1000);
    b.set_limit(10);
    assert!(b.charge(6) && !b.charge(5) && b.charge(4) && !b.charge(1));
    assert_eq!((b.used(), b.limit()), (10, 10), "a refusal counts nothing");
    b.discharge(6);
    assert!(b.charge(5) && !b.charge(u32::MAX));
    b.reset();
    assert_eq!((b.used(), b.limit()), (0, 0));
}

/// A share of the row's own limit, with a floor in KiB; never 0 for a row that has a limit, which would be no ceiling.
#[test]
fn borrow_ceiling_follows_the_row() {
    let rows = [((0, 100, 512), 0), ((1000, 100, 0), 1000), ((1000, 50, 0), 500), ((16, 100, 512), 128), ((16, 0, 0), 1), ((u32::MAX, 200, 0), u32::MAX)];
    for ((pages, pct, kib), want) in rows {
        assert_eq!(borrow_limit_for(pages, pct, kib), want, "{pages} pages, {pct} %, {kib} KiB");
    }
}

#[test]
fn charge_spans_are_separate() {
    let clock = core::cell::Cell::new(0u64);
    let advance = |delta| clock.set(clock.get() + delta);
    let map = || { advance(11); Ok(0x4000) };
    let touch = |va| { assert_eq!(va, 0x4000); advance(17); };
    let unmap = |va| { assert_eq!(va, 0x4000); advance(23); Ok(()) };
    let t = super::fault_cost::measure::<true>(2, || clock.get(), map, touch, unmap).unwrap();
    assert_eq!((t.map, t.fault, t.unmap), (22, 34, 46));
    let t = super::fault_cost::measure::<false>(2, || clock.get(), map, touch, unmap).unwrap();
    assert_eq!((t.map, t.fault, t.unmap), (0, 34, 0));
    assert!(matches!(super::fault_cost::measure::<true>(2, || clock.get(), map, touch, |_| Err(-1)), Err(-1)));
}
