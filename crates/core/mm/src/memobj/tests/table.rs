// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The segments of the object table.

use super::*;

/// A page-cache window: a slot and no frame, charged to nobody.
fn windows(n: usize) -> Vec<u32> {
    let f = file(PAGE);
    (0..n).map(|k| memobj_create_paged(f, FKEY, k as u64, 1, PAGE as u64, MemPerms::ReadOnly).expect("a slot")).collect()
}

fn take(tid: u32) -> Result<u32, MemObjError> {
    memobj_create_spec(tid, 1, &MemSpec::anon(MemPerms::ReadWrite))
}

/// `A` and `B` take what they are given, `A` first: how many they got.
fn two_take_all() -> usize {
    [A, B].into_iter().map(|tid| (0..MAX_MEMOBJS).take_while(|_| take(tid).is_ok()).count()).sum()
}

fn end_all() {
    for tid in [A, B, C] {
        memobj_release_all(tid);
    }
}

/// **Canary** `memobj-table-fixed-canary`: the table stops at its first segment.
#[test]
fn object_table_grows() {
    let _g = setup();
    let cache = windows(MAX_MEMOBJS - MEMOBJ_RESERVED);
    let kernels: Vec<u32> = (0..MEMOBJ_RESERVED).map(|_| take(MEMOBJ_KERNEL_OWNER).expect("the kernel's own")).collect();
    assert_eq!(slots(), MAX_MEMOBJS);
    for (i, &r) in cache.iter().chain(&kernels).enumerate() {
        assert_eq!((LAYOUT.idx(r) as usize, memobj_ref(i as u32)), (i, Some(r)), "each object at its own index");
    }
    assert_eq!(take(MEMOBJ_KERNEL_OWNER), Err(MemObjError::Full), "past the ceiling");
    assert_eq!(memobj_ref(MAX_MEMOBJS as u32), None);
    assert_eq!(memobj_release_ref(MEMOBJ_KERNEL_OWNER, kernels[MEMOBJ_RESERVED - 1]), Ok(()));
    let again = take(MEMOBJ_KERNEL_OWNER).expect("the freed slot");
    assert_eq!(LAYOUT.idx(again) as usize, MAX_MEMOBJS - 1, "the freed slot, not a new one");
    for &r in kernels[..MEMOBJ_RESERVED - 1].iter().chain([&again]) {
        assert_eq!(memobj_release_ref(MEMOBJ_KERNEL_OWNER, r), Ok(()));
    }
    cache.iter().for_each(|&r| memobj_paged_close_ref(r).expect("close"));
}

#[test]
fn old_reference_stale_after_growth() {
    let _g = setup();
    let old = windows(1)[0];
    memobj_paged_close_ref(old).expect("close");
    let made = windows(MAX_MEMOBJS - MEMOBJ_RESERVED);
    assert_eq!(LAYOUT.idx(made[0]), LAYOUT.idx(old), "precondition: the index is in use again");
    assert_eq!(memobj_paged_in_flight_ref(old), Err(STALE), "the old reference names the later object");
    assert!(memobj_paged_in_flight_ref(made[0]).is_ok());
    made.iter().for_each(|&r| memobj_paged_close_ref(r).expect("close"));
}

/// **Two Domains that take their halves of the table leave a third its first object**, and it gets no second one.
/// Mutant `memobj-reserve-for-all`.
#[test]
fn third_domain_gets_a_place() {
    let _g = setup();
    assert_eq!(two_take_all(), MAX_MEMOBJS - MEMOBJ_RESERVED);
    assert_eq!((take(A), take(B)), (Err(MemObjError::Quota), Err(MemObjError::Full)));
    assert!(take(C).is_ok(), "two Domains took the whole table");
    assert_eq!(take(C), Err(MemObjError::Full), "one that has an object took another reserved place");
    end_all();
}

/// Mutant `memobj-reserve-for-the-cache`.
#[test]
fn cache_leaves_the_reserve() {
    let _g = setup();
    let made = windows(MAX_MEMOBJS - MEMOBJ_RESERVED);
    let past = memobj_create_paged(file(PAGE), FKEY, 0, 1, PAGE as u64, MemPerms::ReadOnly);
    assert_eq!(past, Err(MemObjError::Full), "the page cache took a reserved place");
    assert!(take(C).is_ok());
    end_all();
    made.iter().for_each(|&r| memobj_paged_close_ref(r).expect("close"));
}

/// **An exec does not make a Domain one that owns nothing.** What it made and another holds stays in the share it left.
/// Mutant `memobj-reserve-per-exec`.
#[test]
fn exec_gets_no_reserved_place() {
    let _g = setup();
    let friend = C + 1;
    let key = |tid| holder_key(tid).unwrap();
    azos_sched::shim_copy_domain(key(C), key(friend));
    let made = take(C).expect("room");
    assert!(memobj_acquire_ref(friend, made).is_ok());
    assert_eq!(two_take_all(), MAX_MEMOBJS - MEMOBJ_RESERVED - 1);
    azos_sched::shim_copy_domain(key(C), 0);
    memobj_share_moved(key(C));
    assert_eq!(take(C), Err(MemObjError::Full), "each exec got one more");
    memobj_release_all(friend);
    end_all();
}

/// **An object of a reserved place is not given to a Domain that has some while the places are needed**: one with a friend would
/// make and give away until none is left.
/// Mutant `memobj-reserve-given-away`.
#[test]
fn reserved_place_not_given_away() {
    let _g = setup();
    let _h = Hooks::install();
    two_take_all();
    let (cap, r) = create(C);
    let given = transfer(C, B, cap, false, None).expect("the MOVE does not ask");
    assert_eq!(acquire(B, given), Err(MemObjError::Quota), "B took a reserved place");
    assert_eq!(memobj_owner(LAYOUT.idx(r)), holder_key(C));
    assert_eq!(take(C), Err(MemObjError::Full), "it is still the one C has");
    let first = (0..MAX_MEMOBJS as u32).find(|&i| memobj_owner(i) == holder_key(A)).and_then(memobj_ref).unwrap();
    assert_eq!(memobj_release_ref(A, first), Ok(()));
    assert!(acquire(B, given).is_ok(), "every place is free again");
    end_all();
}
