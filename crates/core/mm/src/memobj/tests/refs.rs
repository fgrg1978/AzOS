// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! References, stale capabilities and the charge.

use super::*;

/// **Canary.** Drop `regions[i].generation != g` from `live_index`: both
/// old capabilities acquire the new region.
#[test]
fn a_recreated_index_is_stale_in_every_table_that_named_the_old_region() {
    let _g = setup();
    let (cap_a, old) = create(A);
    let in_b = mint(B, old);
    assert_eq!(acquire(B, in_b), Ok(1), "precondition: B's capability resolves");
    let idx = LAYOUT.idx(old);
    assert_eq!(memobj_release_ref(B, old), Ok(()), "B's reference");
    assert_eq!(memobj_release_ref(A, old), Ok(()), "A's reference: the region is freed");

    let (cap_c, new) = create(C);
    assert_eq!(LAYOUT.idx(new), idx, "precondition: the index was reused");
    assert_ne!(LAYOUT.gen(new), LAYOUT.gen(old), "precondition: another generation");

    assert_eq!(acquire(A, cap_a), Err(STALE), "the creator's table");
    assert_eq!(acquire(B, in_b), Err(STALE), "a second table");
    assert_eq!(refs(idx), Some(1), "the new region gained no reference");
    assert_eq!(release(C, cap_c), Ok(()));
}

/// **Canaries.** Keep the generation across `*region = MemObj::empty()`
/// in `release_locked`: the slot's generation reads non-zero. Resolve by
/// index only (drop the `g == 0`, active and generation tests from
/// `live_index`): B's acquire books a reference on the freed slot.
#[test]
fn a_kernel_release_of_the_last_reference_stales_a_holder() {
    let _g = setup();
    let (_cap_a, r) = create(A);
    let in_b = mint(B, r);
    azos_sched::shim_set_current(0, 0);
    assert_eq!(memobj_release_ref(A, r), Ok(()), "the kernel drops A's only reference");
    assert_eq!(__memobj_generation_for_tests(LAYOUT.idx(r)), 0, "the freed slot is vacant");
    assert_eq!(acquire(B, in_b), Err(STALE));
    assert_eq!(refs(LAYOUT.idx(r)), None, "nothing was booked on the freed slot");
}

/// **Canary.** `break` in `memobj_release_all` right after `memobj_take_mapping`:
/// the region stays live and B's acquire reads `Ok(1)`.
#[test]
fn the_exit_of_the_last_holder_stales_the_other_tables() {
    let _g = setup();
    let (_cap_a, r) = create(A);
    let in_b = mint(B, r);
    memobj_release_all(A);
    assert_eq!(refs(LAYOUT.idx(r)), None, "precondition: A's exit freed the region");
    assert_eq!(acquire(B, in_b), Err(STALE));
}

/// **Canary.** Clear `region.generation` where a holder's `refs` reaches 0
/// in `release_locked`: A's acquires read `Stale`.
#[test]
fn one_holders_release_leaves_the_other_holders_capability_live() {
    let _g = setup();
    let (cap_a, r) = create(A);
    let in_b = mint(B, r);
    let in_c = mint(C, r);
    assert_eq!(acquire(B, in_b), Ok(1));
    assert_eq!(acquire(C, in_c), Ok(1));
    assert_eq!(release(B, in_b), Ok(()), "B's typed release");
    assert_eq!(acquire(A, cap_a), Ok(1), "after B's release");
    memobj_release_all(C);
    assert_eq!(acquire(A, cap_a), Ok(1), "after C's exit");
    assert_eq!(__memobj_generation_for_tests(LAYOUT.idx(r)), LAYOUT.gen(r));
    assert_eq!(refs(LAYOUT.idx(r)), Some(3), "A's create reference and two acquires");
}

/// **Canaries.** Give back one reference in `memobj_release_cap`
/// (`memobj_release_ref`): the count after A's release reads `Some(3)`. Give
/// back the region's whole count in `release_holder_locked`: it reads `None`.
#[test]
fn the_typed_release_gives_back_every_reference_its_holder_booked() {
    let _g = setup();
    let (cap_a, r) = create(A);
    let idx = LAYOUT.idx(r);
    assert_eq!(acquire(A, cap_a), Ok(1));
    assert_eq!(acquire(A, cap_a), Ok(1));
    let in_b = mint(B, r);
    assert_eq!(acquire(B, in_b), Ok(1));
    assert_eq!(refs(idx), Some(4), "precondition");

    assert_eq!(release(A, cap_a), Ok(()), "A's creation reference and two acquires");
    assert_eq!(refs(idx), Some(1), "B's reference only");
    assert_eq!(__memobj_generation_for_tests(idx), LAYOUT.gen(r), "the region is live");
    assert_eq!(acquire(B, in_b), Ok(1), "B's capability still resolves");
    assert_eq!(release(B, in_b), Ok(()), "B's two references");
    assert_eq!(refs(idx), None, "the last holder's release freed the region");
    assert_eq!(__memobj_generation_for_tests(idx), 0);
}

/// **Canary.** Ignore `pinned` in `release_holder_locked`: the count after
/// A's release reads `None`.
#[test]
fn a_pinned_reference_waits_for_the_exit_and_a_recorded_mapping_refuses() {
    let _g = setup();
    let (cap_a, r) = create(A);
    let idx = LAYOUT.idx(r);
    assert_eq!(memobj_acquire_ref(A, r).map(|(n, _)| n), Ok(1), "a map's reference");
    assert_eq!(memobj_pin_ref(A, r), Ok(true), "the map failed part-way");
    assert_eq!(memobj_pin_ref(B, r), Ok(false), "B holds nothing to pin");
    assert_eq!(release(A, cap_a), Ok(()), "the creation reference");
    assert_eq!(refs(idx), Some(1), "the pinned reference stays");
    assert_eq!(memobj_release_holder_ref(A, r), Err(MemObjError::Closed), "only the pinned one is left");
    memobj_release_all(A);
    assert_eq!(refs(idx), None, "the exit gave it back");

    let (cap_c, rc) = create(C);
    assert_eq!(memobj_note_mapping_ref(C, rc, sp(0x1000), 0x6000_0000, 1, MapAccess::RW), Ok(true));
    assert_eq!(release(C, cap_c), Err(MemObjError::Closed), "a recorded mapping");
    assert_eq!(refs(LAYOUT.idx(rc)), Some(1), "nothing was given back");
    memobj_release_all(C);
    assert_eq!(refs(LAYOUT.idx(rc)), None);
}

/// **Canary.** Drop the `regions.next_gen[i] != 0` guard from
/// `create_core`'s free-slot scan: a concurrent create could select slot 1
/// while it is mid-sweep.
#[test]
fn a_slots_own_wrap_sweeps_only_that_index_and_the_slot_still_comes_back() {
    let _g = setup();

    // Created first so it lands on slot 0.
    let (cap_b, r_b) = create(B);
    assert_eq!(LAYOUT.idx(r_b), 0, "precondition: B's region is slot 0");
    let ring: Cap<IoRing> = cap_store::grant(B, CapPerms::RW, objref::IO_RING.pack(1, 5)).unwrap();

    let (cap_a1, r1) = create(A);
    assert_eq!(LAYOUT.idx(r1), 1, "precondition: A's churn lands on slot 1");
    assert_eq!(release(A, cap_a1), Ok(()));
    __memobj_set_next_gen_for_tests(1, LAYOUT.gen_max() - 1);

    let (cap_a2, r1) = create(A);
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max() - 1);
    assert_eq!(release(A, cap_a2), Ok(()));

    let (cap_a3, r1) = create(A);
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max(), "the last generation slot 1 can carry");
    // C's capability is on this incarnation; the release below makes it stale.
    let in_c = mint(C, r1);
    assert_eq!(release(A, cap_a3), Ok(()));

    let (_cap_a4, r_new) = create(A);
    assert_eq!(LAYOUT.idx(r_new), 1, "the slot comes back — no permanent loss");
    assert_eq!(LAYOUT.gen(r_new), 1, "reused from generation 1 after its own wrap");

    assert_eq!(cap_store::get(B, cap_b, CapPerms::READ), Ok(r_b), "B's capability");
    assert_eq!(cap_store::get(B, ring, CapPerms::READ), Ok(objref::IO_RING.pack(1, 5)), "another kind");
    assert_eq!(memobj_ref(0), Some(r_b), "B's region is still live");
    assert_eq!(cap_store::get(C, in_c, CapPerms::READ), Err(CapError::Stale), "C's stale capability, swept");
    assert_eq!(memobj_ref(1), Some(r_new), "slot 1 now answers for the new incarnation");
}

/// **Canary.** Drop `g == 0` and the generation compare from `live_index`:
/// the bare capability acquires A's live region.
#[test]
fn a_bare_index_capability_never_resolves() {
    let _g = setup();
    let (_cap_a, r) = create(A);
    let idx = LAYOUT.idx(r);
    let bare: Cap<Shm> = cap_store::grant(B, CapPerms::RW, idx).unwrap();
    let bare_free: Cap<Shm> = cap_store::grant(B, CapPerms::RW, idx + 1).unwrap();
    assert_eq!(acquire(B, bare), Err(STALE), "a live region");
    assert_eq!(acquire(B, bare_free), Err(STALE), "a free slot");
    assert_eq!(memobj_acquire_ref(B, idx).map(|(n, _)| n), Err(STALE));
    assert_eq!(refs(idx), Some(1), "no reference was booked");
}

/// **Canary.** Resolve `memobj_note_mapping_ref` by `objref::idx` instead of
/// `live_index`: the stale note reads `Ok(false)`.
#[test]
fn the_reference_forms_refuse_an_old_reference() {
    let _g = setup();
    let old = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_has_mapping_ref(A, old), Ok(false));
    assert_eq!(memobj_page_phys_ref(old, 1).map(|p| p.is_some()), Ok(true));
    assert_eq!(memobj_page_phys_ref(old, 2), Ok(None), "past the region");
    assert_eq!(memobj_note_mapping_ref(A, old, sp(0x1000), 0x6000_0000, 2, MapAccess::RW), Ok(true));
    assert_eq!(memobj_has_mapping_ref(A, old), Ok(true));
    assert_eq!(memobj_release_ref(A, old), Err(MemObjError::Closed), "a live mapping refuses");
    assert_eq!(memobj_take_mapping_ref(A, old), Ok(Some((0x6000_0000, 2))));
    assert_eq!(memobj_release_ref(A, old), Ok(()), "the last reference");

    let new = memobj_create_ref(B, 1, MemPerms::ReadOnly).expect("create");
    assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
    let answers = [
        ("has_mapping", memobj_has_mapping_ref(A, old).map(|_| ())),
        ("page_phys", memobj_page_phys_ref(old, 0).map(|_| ())),
        ("note_mapping", memobj_note_mapping_ref(A, old, sp(0x1000), 0x6100_0000, 1, MapAccess::RW).map(|_| ())),
        ("take_mapping", memobj_take_mapping_ref(A, old).map(|_| ())),
        ("acquire", memobj_acquire_ref(A, old).map(|_| ())),
        ("release", memobj_release_ref(A, old)),
    ];
    for (what, got) in answers {
        assert_eq!(got, Err(STALE), "{what}");
    }
    assert!(!memobj_has_mapping(B, LAYOUT.idx(new)));
    assert_eq!(refs(LAYOUT.idx(new)), Some(1));
}

// The host shim zeroes in `alloc_page`. The kernel's zero is `tests/host/mm-tests`.

/// **Canary.** Delete the `write_bytes` in the mm shim's `alloc_page`
/// (the stand-in for `pmm::alloc_page`'s zero): the new region shows the old bytes.
#[test]
fn a_recycled_page_reaches_the_new_region_zeroed() {
    let _g = setup();
    let old = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let p = memobj_page_phys_ref(old, 0).expect("live").expect("page 0");
    unsafe { core::ptr::write_bytes(crate::addr::phys_to_virt(p) as *mut u8, 0xAA, azos_arch::PAGE_SIZE) };
    assert_eq!(memobj_release_ref(A, old), Ok(()), "the last reference");
    assert_eq!(azos_mm::shim_free_count(p), 1, "the region's page went back");

    let new = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    let q = memobj_page_phys_ref(new, 0).expect("live").expect("page 0");
    assert_eq!(q, p, "precondition: the new region got the poisoned page back");
    let bytes = unsafe { core::slice::from_raw_parts(crate::addr::phys_to_virt(q) as *const u8, azos_arch::PAGE_SIZE) };
    assert!(bytes.iter().all(|&b| b == 0), "a new region shows the previous owner's bytes");
}

/// **Canary.** Drop `free_frames(&pages[..i])` from the OOM arm: the
/// shim's whole pool stays checked out.
#[test]
fn a_create_that_runs_out_of_pages_gives_back_every_page_it_took() {
    let _g = setup();
    let more_than_the_pool = azos_mm::SHIM_PAGES + 6;
    assert!(more_than_the_pool <= MAX_MEMOBJ_PAGES, "precondition: a legal size");
    assert_eq!(memobj_create_ref(A, more_than_the_pool, MemPerms::ReadWrite), None);
    assert_eq!(azos_mm::shim_pages_in_use(), 0, "pages leaked on the OOM path");
    assert!(memobj_create_ref(A, 1, MemPerms::ReadWrite).is_some(), "the table slot was not consumed");
}

/// **Canaries.** (1) Delete the `room` pre-check at the top of
/// `create_core`: the refused call allocates and frees four pages, and the
/// free-count assertion fails. (2) Also drop the `free_frames` after
/// `claim_slot` refuses: the in-use assertion fails with 12.
#[test]
fn a_create_over_quota_allocates_nothing_and_leaks_nothing() {
    let _g = setup();
    let mut first = 0usize;
    for k in 0..MAX_MEMOBJS_PER_DOMAIN {
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("under quota");
        if k == 0 {
            first = memobj_page_phys_ref(r, 0).expect("live").expect("page 0");
        }
    }
    let held = azos_mm::shim_pages_in_use();
    assert_eq!(held, MAX_MEMOBJS_PER_DOMAIN);
    assert_eq!(memobj_create_ref(A, 4, MemPerms::ReadWrite), None, "over quota");
    assert_eq!(azos_mm::shim_pages_in_use(), held, "pages leaked on a quota refusal");
    let page = azos_arch::PAGE_SIZE;
    for k in held..held + 4 {
        assert_eq!(azos_mm::shim_free_count(first + k * page), 0,
                   "a refused create allocated page {k} before checking the quota");
    }
}

/// **Canaries** (run by hand): drop the `mm_discharge_tid` in
/// `drop_refs_locked` — "freed by B, discharged to A" fails, 4 != 0; drop
/// the pre-charge in `create_core` — "create charged the creator" fails,
/// 0 != 4.
#[test]
fn frames_are_charged_to_the_creator_until_freed() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let (cap_a, r) = {
        let cap = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
        (cap, cap_store::get(A, cap, CapPerms::READ).expect("resolves"))
    };
    assert_eq!(azos_sched::shim_charged(A), 4, "create charged the creator");
    let in_b = mint(B, r);
    acquire(B, in_b).expect("B holds it");
    release(A, cap_a).expect("A lets go");
    assert_eq!(azos_sched::shim_charged(A), 4, "still allocated: B holds it");
    azos_sched::shim_set_current(B, 0x2000);
    release(B, in_b).expect("B lets go, the frames are freed");
    assert_eq!(azos_sched::shim_charged(A), 0, "freed by B, discharged to A");
    assert_eq!(azos_sched::shim_charged(B), 0, "B was never charged");

    azos_sched::shim_set_current(A, 0x1000);
    azos_sched::shim_set_limit(A, 3);
    let before = azos_mm::shim_pages_in_use();
    assert!(memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).is_err());
    assert_eq!(azos_mm::shim_pages_in_use(), before, "no frame taken");
    assert_eq!(azos_sched::shim_charged(A), 0);

    // A kernel caller creating for A charges A; a kernel-owned object charges nobody.
    azos_sched::shim_set_current(0, 0);
    azos_sched::shim_set_limit(A, 0);
    let cap = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).expect("create for A");
    assert_eq!(azos_sched::shim_charged(A), 4, "charged to the owner's Domain");
    release(A, cap).expect("A lets go");
    assert_eq!(azos_sched::shim_charged(A), 0);
    let (k, _) = memobj_create_kernel(2, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("kernel object");
    assert_eq!(azos_sched::shim_charged_domain(azos_sched::task_domain(0)), 0, "a kernel-owned object charges nobody");
    let _ = k;
}
