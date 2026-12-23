// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ranges a space seals: made once, bounded, answered by overlap.
//! Canary `seal-ignored-canary` (gate row): nothing overlaps, so the second seal and the probes below are accepted.

use super::mapping::{MapError, SealSet, SEALS_PER_SPACE};

const P: usize = 4096;

/// **Mutation.** `overlaps` ignores the set (canary `seal-ignored-canary`): the overlapping seal is accepted and every probe answers false.
#[test]
fn a_seal_covers_every_page() {
    let mut s = SealSet::new();
    assert!(s.is_empty());
    s.add(10 * P, 14 * P).unwrap();
    assert!(s.overlaps(10 * P, 11 * P));
    assert!(s.overlaps(13 * P, 20 * P), "a range reaching in from above");
    assert!(s.overlaps(2 * P, 11 * P), "a range reaching in from below");
    assert!(s.overlaps(12 * P, 13 * P), "a range inside");
    assert!(!s.overlaps(14 * P, 15 * P), "the end is exclusive");
    assert!(!s.overlaps(9 * P, 10 * P));
}

/// **Mutation.** `add` stops asking `overlaps` (or the canary): the second seal over the same pages is taken.
#[test]
fn a_seal_is_made_once() {
    let mut s = SealSet::new();
    s.add(10 * P, 14 * P).unwrap();
    assert_eq!(s.add(12 * P, 16 * P), Err(MapError::Overlap));
    assert_eq!(s.add(10 * P, 14 * P), Err(MapError::Overlap));
    assert_eq!(s.as_slice(), &[(10 * P, 14 * P)], "a refusal changes nothing");
}

/// **Mutation.** `add` takes an empty, inverted or unaligned range, or the bound is dropped.
#[test]
fn seals_are_aligned_and_bounded() {
    let mut s = SealSet::new();
    assert_eq!(s.add(10 * P, 10 * P), Err(MapError::Invalid));
    assert_eq!(s.add(12 * P, 10 * P), Err(MapError::Invalid));
    assert_eq!(s.add(10 * P + 1, 12 * P), Err(MapError::Invalid));
    assert_eq!(s.add(10 * P, 12 * P + 8), Err(MapError::Invalid));
    for i in 0..SEALS_PER_SPACE {
        s.add((2 * i + 100) * P, (2 * i + 101) * P).unwrap();
    }
    assert_eq!(s.add(1000 * P, 1001 * P), Err(MapError::Full));
    assert_eq!(s.as_slice().len(), SEALS_PER_SPACE);
}

/// **Mutation.** `clear` leaves the count: a closed space keeps sealing what it no longer holds.
#[test]
fn clearing_forgets_every_seal() {
    let mut s = SealSet::new();
    s.add(10 * P, 12 * P).unwrap();
    s.clear();
    assert!(s.is_empty());
    assert!(!s.overlaps(10 * P, 12 * P));
    s.add(10 * P, 12 * P).unwrap();
}
