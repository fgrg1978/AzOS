// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Mappings in flight and inherited.

use super::*;

/// Canary `memobj-map-unrecorded-canary`: red.
#[test]
fn a_map_in_flight_keeps_a_volatile_object_from_being_purged() {
    let _g = setup();
    let (_cap, r) = create_volatile(A, 1);
    assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
    let mut pages = [0usize; 1];
    assert_eq!(memobj_map_begin_ref(A, r, false, &mut pages), Ok(()));
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "purged under leaves being installed");
    assert_eq!(memobj_map_commit_ref(A, r, sp(0x1000), 0x4000_0000, 1, MapAccess::RO), Ok(true));
    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((0x4000_0000, 1))));
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 1);
    assert_eq!(memobj_map_begin_ref(A, r, false, &mut pages), Err(MemObjError::Purged));
}

/// **Canary (by hand).** Drop the `cow_shared` test in
/// `memobj_map_begin_ref`: the write map starts on the clone's frame.
#[test]
fn a_write_map_refuses_frames_a_clone_shares_at_its_begin() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let first = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
    assert_eq!(memobj_cow_break_all(r), Ok(()));
    assert_eq!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: the break gave frames of its own");
    let second = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
    assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: shared again");

    let mut pages = [0usize; 1];
    assert_eq!(memobj_map_begin_ref(A, r, true, &mut pages), Err(MemObjError::Busy), "a write map over shared frames");
    assert_eq!(pages[0], 0, "a refused begin handed out a frame");
    assert_eq!(memobj_map_begin_ref(A, r, false, &mut pages), Ok(()), "the refusal left the holder marked");
    assert_eq!(memobj_map_commit_ref(A, r, sp(0x1000), 0x4000_0000, 1, MapAccess::RO), Ok(true));
    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((0x4000_0000, 1))));
    assert_eq!(memobj_release_ref(A, first), Ok(()));
    assert_eq!(memobj_release_ref(A, second), Ok(()));
}

/// Canary `memobj-inherit-unmarked-canary`: the clone shares the frame.
/// **Canary (by hand).** Copy before the mark in `memobj_inherit_ref`: the
/// clone shares the frame.
#[test]
fn an_inherited_mapping_counts_from_before_its_copy_and_takes_the_parents_access() {
    let _g = setup();
    let _h = Hooks::install();
    const VA: usize = 0x4000_0000;
    const CHILD_ROOT: usize = 0xB000;
    let page = azos_arch::PAGE_SIZE;
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
    assert!(memobj_acquire_ref(B, r).is_ok());
    let mut leaves = ModelLeaves::of(r, 1);
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA + page, 1, &mut leaves), Err(MemObjError::Closed), "not the parent's mapping");
    assert_eq!(leaves.copied, 0);

    let shared = std::rc::Rc::new(core::cell::Cell::new(None));
    let seen = shared.clone();
    leaves.during_copy = Some(Box::new(move || {
        assert_eq!(memobj_protect_ref(A, r, false), Ok(()));
        let c = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
        seen.set(Some(memobj_describe_ref(r).unwrap().cow_shared));
        assert_eq!(memobj_release_ref(A, c), Ok(()));
    }));
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Ok(MapAccess { write: false, max_write: true }));
    assert_eq!(shared.get(), Some(0), "a clone shared frames under the child's copied leaves");
    assert_eq!(leaves.writable(), Some(false), "the child is booked read-only over a writable leaf");
    assert_eq!(memobj_mapping_of_ref(B, r), Ok(Some((VA, 1))));
    let unbook = |leaves: &mut ModelLeaves| {
        assert_eq!(memobj_unmap_begin_ref(B, r), Ok(Some((VA, 1))));
        leaves.remove();
        memobj_unmap_end_ref(B, r);
    };
    unbook(&mut leaves);

    // A writable record over shared frames, forced: the table keeps it from arising.
    assert_eq!(memobj_protect_ref(A, r, true), Ok(()));
    let set_shared = |bits| {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        regions[i].pages.clear_all(Mark::Cow);
        regions[i].pages.add(Mark::Cow, 0, bits);
    };
    set_shared(1);
    let removed = leaves.removed;
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Err(MemObjError::Busy));
    assert_eq!(leaves.removed, removed + 1, "a refusal left the copied leaves");
    set_shared(0);

    // A leaf that names another frame.
    leaves.frames[0] ^= page;
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Err(MemObjError::Closed), "a leaf not the object's");
    leaves.frames[0] ^= page;

    // A leaf that refuses write: the record says read-only, as the leaf does.
    leaves.refuse_write = true;
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Ok(MapAccess { write: false, max_write: true }));
    assert_eq!(leaves.writable(), Some(false));
    unbook(&mut leaves);
    leaves.refuse_write = false;

    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Ok(MapAccess::RW), "the parent's access now");
    assert_eq!(leaves.writable(), Some(true));
    let removed = leaves.removed;
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Err(MemObjError::Busy), "booked once");
    assert_eq!(leaves.removed, removed, "a refused begin touched the leaves");
    unbook(&mut leaves);
    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 1))));
}

#[test]
fn an_exit_releases_a_holder_with_a_map_in_flight() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let mut pages = [0usize; 1];
    assert_eq!(memobj_map_begin_ref(A, r, true, &mut pages), Ok(()));
    assert_eq!(memobj_map_begin_ref(A, r, true, &mut pages), Err(MemObjError::Busy), "one map at a time");
    memobj_release_all(A);
    assert!(memobj_describe_ref(r).is_err(), "the object outlived its only holder");
}
