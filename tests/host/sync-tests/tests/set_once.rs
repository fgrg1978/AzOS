// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SetOnce`: a boot-time hook written once, read lock-free after.

use azos_sync_tests::once_obj::SetOnce;

trait Hook: Sync {
    fn id(&self) -> u32;
}
struct Seven;
impl Hook for Seven {
    fn id(&self) -> u32 {
        7
    }
}
static SEVEN: Seven = Seven;
static OTHER: Seven = Seven;

/// **Canary.** Reading before the put answers nothing; after it, the object put. Dropping the `set` publish makes the second assert fail.
#[test]
fn reads_none_until_put() {
    let cell: SetOnce<dyn Hook> = SetOnce::new();
    assert!(cell.get().is_none());
    cell.put(&SEVEN);
    assert_eq!(cell.get().map(|h| h.id()), Some(7));
}

/// **Canary.** Deleting the assert lets a second hook replace the first without a word.
#[test]
#[should_panic(expected = "hook registered twice")]
fn second_put_panics() {
    let cell: SetOnce<dyn Hook> = SetOnce::new();
    cell.put(&SEVEN);
    cell.put(&OTHER);
}
