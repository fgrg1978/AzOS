// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where shadow stacks lie and who may make one longer (`cpu/shstk.rs`).

use super::shstk::Stacks;

const S: Stacks = Stacks { base: 0x3000_0000, bytes: 0x4000, page: 0x1000, count: 3 };

#[test]
fn stacks_have_a_guard_below() {
    assert_eq!(S.end(), 0x3000_0000 + 3 * 0x5000);
    for n in 0..S.count {
        let top = S.top(n);
        assert_eq!(top % 0x1000, 0);
        assert_eq!((S.holding(top - 8), S.holding(top - 0x4000)), (Some(n), Some(n)));
        assert_eq!((S.holding(top - 0x4001), S.holding(top - 0x5000)), (None, None), "the guard page of {n}");
    }
    assert_eq!((S.holding(S.base - 1), S.holding(S.end()), S.holding(usize::MAX)), (None, None, None));
}

/// **Mutation.** Drop the comparison of the two stacks: a thread fills another's.
#[test]
fn stack_grows_for_its_thread() {
    let ssp = S.top(1) - 0x1000;
    assert!(S.grows(ssp - 8, ssp), "a call at a page's edge");
    assert!(S.grows(S.top(1) - 8, S.top(1)), "the first call of all");
    assert!(!S.grows(S.top(0) - 8, ssp) && !S.grows(S.top(2) - 8, ssp));
    assert!(!S.grows(S.top(1) - 0x4008, S.top(1) - 0x4000), "past the last page");
    assert!(!S.grows(0x1000, ssp) && !S.grows(ssp - 8, 0) && !S.grows(ssp - 8, 0x7fff_0000));
}

#[test]
fn lowest_free_stack_is_taken() {
    assert_eq!(S.free(|_| false), Some(0));
    assert_eq!(S.free(|n| n != 1), Some(1), "one a thread left");
    assert_eq!(S.free(|_| true), None);
}
