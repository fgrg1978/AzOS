// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The segments of the object table.

use super::*;

/// A page-cache window: a slot and no frame, charged to nobody.
fn windows(n: usize) -> Vec<u32> {
    let f = file(PAGE);
    (0..n).map(|k| memobj_create_paged(f, FKEY, k as u64, 1, PAGE as u64, MemPerms::ReadOnly).expect("a slot")).collect()
}

/// **Canary** `memobj-table-fixed-canary`: the table stops at its first segment.
#[test]
fn object_table_grows() {
    let _g = setup();
    let made = windows(MAX_MEMOBJS);
    assert_eq!(slots(), MAX_MEMOBJS);
    for (i, &r) in made.iter().enumerate() {
        assert_eq!((LAYOUT.idx(r) as usize, memobj_ref(i as u32)), (i, Some(r)), "each object at its own index");
    }
    let full = memobj_create_paged(file(PAGE), FKEY, 0, 1, PAGE as u64, MemPerms::ReadOnly);
    assert_eq!(full, Err(MemObjError::Full), "past the ceiling");
    assert_eq!(memobj_ref(MAX_MEMOBJS as u32), None);
    memobj_paged_close_ref(made[MAX_MEMOBJS - 1]).expect("close");
    assert_eq!(LAYOUT.idx(windows(1)[0]) as usize, MAX_MEMOBJS - 1, "the freed slot, not a new one");
    made[..MAX_MEMOBJS - 1].iter().for_each(|&r| memobj_paged_close_ref(r).expect("close"));
}

#[test]
fn old_reference_stale_after_growth() {
    let _g = setup();
    let old = windows(1)[0];
    memobj_paged_close_ref(old).expect("close");
    let made = windows(MAX_MEMOBJS);
    assert_eq!(LAYOUT.idx(made[0]), LAYOUT.idx(old), "precondition: the index is in use again");
    assert_eq!(memobj_paged_in_flight_ref(old), Err(STALE), "the old reference names the later object");
    assert!(memobj_paged_in_flight_ref(made[0]).is_ok());
    made.iter().for_each(|&r| memobj_paged_close_ref(r).expect("close"));
}
