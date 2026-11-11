// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/core/actuation/src/freshness.rs`: the check that the samples an
//! effect cites are recent and of the device's current generation. It checks
//! freshness, not that the command was computed from them.
//!
//! **Canaries.** `--features freshness-age-canary` (a cited sample is never held
//! to the bound): `a_sample_older_than_the_bound_is_stale_and_one_exactly_at_it_is_not`
//! and `a_non_safe_effect_citing_a_stale_sample_is_refused_with_its_age` go red.
//! `--features freshness-gen-canary` (a generation is ignored):
//! `a_sample_of_an_older_generation_is_refused_however_young` and
//! `a_non_safe_effect_citing_a_reset_sensor_is_refused` go red.

use crate::freshness::{check, judge_one, Bound, Refusal, Stamp, Verdict, CLOCK_UNSET};
use crate::kind::Class;

const GEN: u32 = 7;
const MAX: u64 = 50_000_000;
const NOW: u64 = 1_000_000_000;

fn at(age: u64) -> Stamp {
    Stamp { gen: GEN, seq: 1, ts_ns: NOW.saturating_sub(age).max(1) }
}

fn row() -> Bound {
    Bound::from_row(MAX / 1000, false)
}

#[test]
fn a_sample_older_than_the_bound_is_stale_and_one_exactly_at_it_is_not() {
    assert_eq!(check(&[at(MAX)], NOW, MAX, GEN), Verdict::Fresh { age: MAX });
    assert_eq!(check(&[at(MAX + 1)], NOW, MAX, GEN), Verdict::Stale { age: MAX + 1 });
    assert_eq!(check(&[at(0)], NOW, MAX, GEN), Verdict::Fresh { age: 0 });
}

#[test]
fn a_sample_of_an_older_generation_is_refused_however_young() {
    let young_old_gen = Stamp { gen: GEN - 1, seq: 9, ts_ns: NOW };
    assert_eq!(check(&[young_old_gen], NOW, MAX, GEN), Verdict::GenChanged);
    // Any other generation is a change, not only an older one, and the
    // counter's wrap is one too.
    let newer = Stamp { gen: GEN + 1, ..young_old_gen };
    assert_eq!(check(&[newer], NOW, MAX, GEN), Verdict::GenChanged);
    let wrapped = Stamp { gen: u32::MAX, ..young_old_gen };
    assert_eq!(check(&[wrapped], NOW, MAX, 1), Verdict::GenChanged);
    // A changed generation outranks a stale age: the cause is the reset.
    let both = Stamp { gen: GEN - 1, seq: 9, ts_ns: NOW - MAX - 1 };
    assert_eq!(check(&[both], NOW, MAX, GEN), Verdict::GenChanged);
}

#[test]
fn a_clock_that_was_not_running_ages_nothing_into_fresh() {
    let unstamped = Stamp { gen: GEN, seq: 1, ts_ns: CLOCK_UNSET };
    assert_eq!(judge_one(&unstamped, NOW, MAX, GEN), Verdict::Stale { age: u64::MAX });
    assert_eq!(judge_one(&at(0), CLOCK_UNSET, MAX, GEN), Verdict::Stale { age: u64::MAX });
    // Even a bound nothing can exceed does not make an unmeasured age fresh.
    assert_eq!(judge_one(&unstamped, NOW, u64::MAX, GEN), Verdict::Stale { age: u64::MAX });
}

#[test]
fn a_non_safe_effect_with_the_clock_unset_fails_closed() {
    let unstamped = Stamp { gen: GEN, seq: 1, ts_ns: CLOCK_UNSET };
    assert_eq!(
        row().admit(Class::Reversible, &[unstamped], NOW, GEN),
        Err(Refusal::Stale { age: u64::MAX })
    );
    assert_eq!(
        row().admit(Class::Reversible, &[at(1)], CLOCK_UNSET, GEN),
        Err(Refusal::Stale { age: u64::MAX })
    );
}

#[test]
fn no_citation_is_fresh_and_the_row_says_whether_it_is_accepted() {
    assert_eq!(check(&[], NOW, MAX, GEN), Verdict::Fresh { age: 0 });
    assert_eq!(row().admit(Class::Reversible, &[], NOW, GEN), Ok(0), "optional by default");
    let strict = Bound::from_row(MAX / 1000, true);
    assert_eq!(strict.admit(Class::Reversible, &[], NOW, GEN), Err(Refusal::Uncited));
    assert_eq!(strict.admit(Class::Reversible, &[at(1)], NOW, GEN), Ok(1));
}

#[test]
fn many_citations_are_judged_by_the_oldest_and_a_reset_one_anywhere_refuses() {
    let mut cited: Vec<Stamp> = (0..10_000u64).map(|i| at(i % 1000)).collect();
    assert_eq!(check(&cited, NOW, MAX, GEN), Verdict::Fresh { age: 999 });
    cited[5_000] = at(MAX + 123);
    assert_eq!(check(&cited, NOW, MAX, GEN), Verdict::Stale { age: MAX + 123 });
    cited[9_999] = Stamp { gen: GEN - 1, ..at(0) };
    assert_eq!(check(&cited, NOW, MAX, GEN), Verdict::GenChanged);
}

#[test]
fn the_arithmetic_saturates_and_never_wraps() {
    // A stamp a few ns ahead of `now` (another CPU's clock) is age 0.
    let ahead = Stamp { gen: GEN, seq: 1, ts_ns: NOW + 5 };
    assert_eq!(judge_one(&ahead, NOW, MAX, GEN), Verdict::Fresh { age: 0 });
    // The far end of the clock.
    let first = Stamp { gen: GEN, seq: 1, ts_ns: 1 };
    assert_eq!(judge_one(&first, u64::MAX, u64::MAX, GEN), Verdict::Fresh { age: u64::MAX - 1 });
    assert_eq!(judge_one(&first, u64::MAX, u64::MAX - 2, GEN), Verdict::Stale { age: u64::MAX - 1 });
    // A row's microseconds do not overflow into a short bound.
    assert_eq!(Bound::from_row(u64::MAX, false).max_age_ns, u64::MAX);
    assert_eq!(Bound::from_row(50_000, false).max_age_ns, MAX);
    // The sequence number wrapping is no business of the age.
    let wrapped_seq = Stamp { gen: GEN, seq: 0, ts_ns: NOW - 10 };
    assert_eq!(judge_one(&wrapped_seq, NOW, MAX, GEN), Verdict::Fresh { age: 10 });
}

#[test]
fn a_non_safe_effect_citing_a_stale_sample_is_refused_with_its_age() {
    assert_eq!(row().admit(Class::Reversible, &[at(MAX + 9)], NOW, GEN), Err(Refusal::Stale { age: MAX + 9 }));
    assert_eq!(row().admit(Class::Reversible, &[at(10), at(MAX)], NOW, GEN), Ok(MAX), "the receipt's age is the oldest");
}

#[test]
fn a_non_safe_effect_citing_a_reset_sensor_is_refused() {
    let old = Stamp { gen: GEN - 1, seq: 3, ts_ns: NOW - 1 };
    assert_eq!(row().admit(Class::Reversible, &[old], NOW, GEN), Err(Refusal::GenChanged));
}

#[test]
fn a_safe_effect_is_never_refused_for_staleness() {
    let strict = Bound::from_row(MAX / 1000, true);
    let reset = Stamp { gen: GEN - 1, seq: 3, ts_ns: NOW - 1 };
    let unstamped = Stamp { gen: GEN, seq: 3, ts_ns: CLOCK_UNSET };
    for cited in [&[][..], &[at(NOW - 1)][..], &[reset][..], &[unstamped][..]] {
        assert!(strict.admit(Class::Safe, cited, NOW, GEN).is_ok(), "{cited:?}");
        assert!(strict.admit(Class::Safe, cited, CLOCK_UNSET, GEN).is_ok());
    }
    assert_eq!(strict.admit(Class::Safe, &[at(MAX + 9)], NOW, GEN), Ok(MAX + 9), "the age is still reported");
}

#[test]
fn a_row_with_no_bound_checks_nothing() {
    let none = Bound::from_row(0, false);
    let reset = Stamp { gen: GEN - 1, seq: 3, ts_ns: 1 };
    assert_eq!(none.admit(Class::Reversible, &[reset, at(NOW - 1)], NOW, GEN), Ok(0));
}

#[test]
fn citations_of_two_devices_fold_by_their_own_generations() {
    let a = at(10);
    let b = Stamp { gen: 2, seq: 1, ts_ns: NOW - 20 };
    let v = judge_one(&a, NOW, MAX, GEN).worst(judge_one(&b, NOW, MAX, 2));
    assert_eq!(v, Verdict::Fresh { age: 20 });
    let v = judge_one(&a, NOW, MAX, GEN).worst(judge_one(&b, NOW, MAX, 3));
    assert_eq!(v, Verdict::GenChanged);
}
