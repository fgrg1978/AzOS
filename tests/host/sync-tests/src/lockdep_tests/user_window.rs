// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

#[test]
fn switch_in_user_window_reported() {
    assert!(switch_check(false, false).is_none());
    let r = switch_check(true, false).expect("the next task would run with user memory open");
    assert_eq!((r.what, r.note), (What::UserWindow, "context switch"));
    assert!(!r.what.is_note(), "it fails the run");
    assert!(switch_check(true, true).is_none(), "a test makes this one to read what the next task gets");
}

#[test]
fn sleep_in_user_window_reported() {
    let here = Held { site: Some(Location::caller()), ..Held::EMPTY };
    let calm = SleepCtx { in_isr: false, window: false, irqs_on: true, device: false };
    assert!(sleep_check(calm, &[], here).is_none());
    let r = sleep_check(SleepCtx { window: true, ..calm }, &[], here).expect("user memory stays open over the sleep");
    assert_eq!(r.what, What::UserWindow);
    assert!(!r.what.is_note(), "it fails the run");
    let line = format!("{}", r);
    assert!(line.starts_with("lockdep: sleep or context switch inside a user-access window; waiting at "), "{line}");
}
