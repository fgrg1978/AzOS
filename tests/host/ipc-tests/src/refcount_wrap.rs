// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A sum past 2^32 must not free frames a holder still maps.
//! Canary `memobj-refcount-wrap-canary`: `total_refs` truncates to `u32` again, so `a_sum_past_u32_max_frees_nothing` goes red.

use crate::cap::objref;
use crate::cap_store;
use crate::memobj::*;

const A: u32 = 21;
const B: u32 = 22;
const C: u32 = 23;

fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    __memobj_reset_for_tests();
    for tid in [A, B, C] {
        cap_store::reset(tid);
    }
    g
}

fn create() -> (u32, usize) {
    let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
    let r = cap_store::get(A, cap, crate::cap::CapPerms::READ).expect("resolves");
    let phys = memobj_page_phys_ref(r, 0).unwrap().expect("a frame");
    (r, phys)
}

fn refs(r: u32) -> Option<u32> {
    memobj_info(objref::SHM.idx(r)).map(|(_, n, _)| n)
}

#[test]
fn an_acquire_at_the_bound_is_refused() {
    let _g = setup();
    let (r, phys) = create();
    __memobj_set_refs_for_tests(objref::SHM.idx(r), A, u32::MAX);
    assert_eq!(memobj_acquire_ref(A, r).err(), Some(MemObjError::Closed), "u32::MAX + 1 must be refused");
    assert_eq!(refs(r), Some(u32::MAX));
    assert_eq!(azos_mm::shim_free_count(phys), 0, "the frame is still held");
    assert!(memobj_acquire_ref(B, r).is_ok());
    assert_eq!(refs(r), Some(u32::MAX), "the sum saturates when reported");
    assert_eq!(azos_mm::shim_free_count(phys), 0);
}

#[test]
fn a_sum_past_u32_max_frees_nothing() {
    let _g = setup();
    let (r, phys) = create();
    let id = objref::SHM.idx(r);
    __memobj_set_refs_for_tests(id, A, u32::MAX);
    assert!(memobj_acquire_ref(B, r).is_ok());
    assert!(memobj_acquire_ref(C, r).is_ok());
    assert_eq!(memobj_release_holder_ref(B, r), Ok(()));
    // Sum is 2^32: a wrapped `u32` reads 0 and would free the frame.
    assert_eq!(azos_mm::shim_free_count(phys), 0, "freed while two holders still hold references");
    assert!(memobj_info(id).is_some(), "the region is still live");
    assert_eq!(refs(r), Some(u32::MAX));
    assert_eq!(memobj_release_holder_ref(C, r), Ok(()));
    assert_eq!(azos_mm::shim_free_count(phys), 0);
    assert_eq!(memobj_release_holder_ref(A, r), Ok(()));
    assert_eq!(azos_mm::shim_free_count(phys), 1, "the last reference frees the frame once");
    assert!(memobj_info(id).is_none());
}

#[test]
fn max_frame_ref_preserves_count() {
    let _g = setup();
    let (_, phys) = create();
    azos_mm::cow::shim_set_refcount(phys, u32::MAX);
    assert_eq!(azos_mm::cow::page_addref(phys), Ok(()));
    assert_eq!(azos_mm::cow::page_getref(phys), u32::MAX);
    assert!(!azos_mm::cow::page_decref(phys));
}
