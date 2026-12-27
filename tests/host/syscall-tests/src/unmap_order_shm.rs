// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `swap_rows`: the release of a shared object against a sibling thread that maps, against a storm that takes its page, and
// in a loop that must not run out of addresses.

/// **A clone taken while a write mapping is being torn down copies.** The record
/// goes first and the leaves after; until they are gone another thread of the
/// process can still write through them.
#[test]
fn a_clone_inside_an_unmap_does_not_share_the_frames() {
    static OF: AtomicU32 = AtomicU32::new(0);
    static CLONED: AtomicU32 = AtomicU32::new(0);
    fn clone_now() {
        let a = azos_sched::current_proc_tid();
        let r = azos_ipc::memobj::memobj_clone(a, OF.load(Ordering::SeqCst), a, azos_ipc::memobj::MemPerms::ReadWrite).expect("clone");
        CLONED.store(r, Ordering::SeqCst);
    }
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let src = handle(sys_shm_create_typed(1, 1, 0));
    let rs = resource_of::<Shm>(a, src);
    assert!(sys_shm_map_typed(src, 0) > 0);
    let frame = phys_of(rs);

    OF.store(rs, Ordering::SeqCst);
    __set_unmap_begun(Some(clone_now));
    assert_eq!(sys_shm_release_typed(src), 0);
    __set_unmap_begun(None);
    let rc = CLONED.swap(0, Ordering::SeqCst);
    assert_ne!(rc, 0, "the clone ran");
    assert_ne!(phys_of(rc), frame, "the clone shared a frame with writable leaves on it");
}

static WAITER_CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// **A release takes the layout lock before it clears its booking.** While it waits for the lock another Domain's mapping is revoked, so
/// every space looks for records without a booking, and a sibling maps an object: the record of the release still has its
/// booking and its address, and the release leaves the sibling's mapping alone.
/// Mutant `mo-unmap-before-lock`: the sibling's map reaps the record of the release in progress. With a quarantine of
/// returned addresses (MM_VA_QUARANTINE_MIB) the address waits and the sibling's map lands elsewhere; without one it gets
/// the address and the release unmaps what it put there.
#[test]
fn release_spares_a_siblings_map() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let (pt_a, pt_b) = (ring3(a, SLOT_A), ring3(b, SLOT_B));
    become_task(b, pt_b);
    let other = handle(sys_shm_create_typed(1, 1, 0));
    assert!(sys_shm_map_typed(other, 0) > 0);
    let r_other = resource_of::<Shm>(b, other);
    become_task(a, pt_a);
    let (old, new) = (handle(sys_shm_create_typed(1, 1, 0)), handle(sys_shm_create_typed(1, 1, 0)));
    let old_va = sys_shm_map_typed(old, 0);
    assert!(old_va > 0);
    let old_va = old_va as usize;
    let r_new = resource_of::<Shm>(a, new);
    HOOK_TID.store(b, Ordering::SeqCst);
    HOOK_OBJ.store(r_other, Ordering::SeqCst);
    WAITER_CAP.store(new, Ordering::SeqCst);
    azos_sched::shim_at_mm_lock(Box::new(move || {
        revoke_share_now();
        assert!(sys_shm_map_typed(WAITER_CAP.load(Ordering::SeqCst), 0) > 0, "the sibling maps");
        let space = azos_sched::shim_space(pt_a);
        assert!(pg::has_obj(space, old_va, old_va + PAGE_SIZE), "the sibling's map reaped the record of a release in progress");
    }));
    assert_eq!(sys_shm_release_typed(old), 0);
    let (va, _) = mo::memobj_mapping_of_ref(a, r_new).expect("the object").expect("the sibling's booking");
    assert!(translate(pt_a, va).is_some(), "the release took the leaves of a sibling's mapping");
    assert!(pg::has_obj(azos_sched::shim_space(pt_a), va, va + PAGE_SIZE), "and its record");
}

/// **A release shoots down a page the storm has taken and not shot down yet.**
/// Mutants `take-owes-nothing`, `unmap-owed-shot-ignored`.
#[test]
fn release_shoots_taken_page() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    let cap = p.h_a;
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    let shots = super::super::harness::shots_within(
        move || assert_eq!(sys_shm_release_typed(cap), 0),
        || assert!(src.unmap(v), "the page is taken out"),
    );
    assert_ne!(shots, 0, "the address went back with a translation of it alive");
    src.keep(v);
}

/// **A map/release loop of a shared object never runs out of addresses.** The release gives the range to the quarantine
/// (`MM_VA_QUARANTINE_MIB`), so the next map lands beside it, not on it; once the quarantine is full the oldest range
/// serves again, and the loop stays inside the quarantine and a few ranges however long it runs.
/// Mutant `shm-release-keeps-address`: the release gives nothing back and the loop walks down the area until it fails.
#[test]
fn shm_loop_never_runs_out() {
    const PAGES: usize = 64;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let (floor, ceiling) = azos_sched::user_mmap_area();
    azos_sched::update_user_mmap_low(ceiling as u64);
    let len = PAGES * PAGE_SIZE;
    let limit = (azos_limits::MM_VA_QUARANTINE_MIB as usize) << 20;
    let (mut lowest, mut highest) = (usize::MAX, 0);
    for cycle in 0..2 * (ceiling - floor) / len {
        let cap = handle(sys_shm_create_typed(PAGES as u64, 1, 0));
        let va = sys_shm_map_typed(cap, 0);
        assert!(va > 0, "cycle {cycle}: map answered {va}");
        let va = va as usize;
        (lowest, highest) = (lowest.min(va), highest.max(va + len));
        assert_eq!(sys_shm_release_typed(cap), 0, "cycle {cycle}");
    }
    let most = limit + limit / 8 + 3 * len;
    assert!(highest - lowest <= most, "the loop used {lowest:#x} to {highest:#x}, more than {most:#x}");
}
