// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Refusals that keep a frame where it is.

use super::*;

/// **Canaries (by hand).** Without the kernel reference `clone_begin` takes
/// for a copy, "purged under the copy" and "taken under the copy" go red.
#[test]
fn clone_copy_pins_its_source() {
    let _g = setup();
    let _h = Hooks::install();
    let holder = holder_key(A).unwrap();
    let mut pages = PageMap::full(2).unwrap();

    let (_cap, vol) = create_volatile(A, 2);
    assert_eq!(memobj_set_volatile_ref(A, vol, true), Ok(false));
    assert_eq!(memobj_note_mapping_ref(A, vol, sp(ROOT_A), VA, 2, MapAccess::RW), Ok(true));
    assert_eq!(clone_begin(vol, holder, 2, &mut pages), Ok(false), "a writable mapping: the clone copies");
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "purged under the copy");
    clone_end(vol, holder, true, false);
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 2, "the copy ended: reclaim may take it");

    let swappable = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
    let sw = memobj_create_spec(A, 2, &swappable).expect("create");
    let key = memobj_describe_ref(sw).unwrap().charge_key;
    assert_eq!(memobj_note_mapping_ref(A, sw, sp(ROOT_A), VA + 0x10_0000, 2, MapAccess::RW), Ok(true));
    assert_eq!(clone_begin(sw, holder, 2, &mut pages), Ok(false));
    assert_eq!(memobj_swap_take(sw, 0, key), Take::Not, "taken under the copy");
    clone_end(sw, holder, true, false);
    let Take::Frame(f) = memobj_swap_take(sw, 0, key) else { panic!("the copy ended: the storm may take it") };
    assert!(memobj_swap_put_back(sw, 0, f));
}

/// **Canaries (by hand).** Dropping the `pipe_header` test from `clone_begin`: the frames
/// of the pipe are shared. Dropping the `cow_shared` test in `pipe_header`: the
/// count of the shared page changes.
#[test]
fn clone_copies_a_pipe_region() {
    const READERS: usize = 16;
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let cap = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    let p = memobj_page_phys_ref(r, 0).unwrap().unwrap();
    let header = crate::addr::phys_to_virt(p);
    let mut frames = [0usize; 2];
    assert_eq!(memobj_frames_pin(r, &mut frames), Ok(2));
    // SAFETY: the pages of a live region of this test.
    let frames = unsafe { azos_bytepipe::Scatter::new(azos_arch::PAGE_SIZE, &frames) }.expect("two pages");
    azos_bytepipe::BytePipe::init_scattered(frames, azos_bytepipe::PIPE_BUF as u32).expect("a pipe header");
    memobj_frames_unpin(r);

    let copy = memobj_clone_cap(A, cap, MemPerms::ReadWrite, 0).expect("clone");
    let c = cap_store::get(A, copy, CapPerms::READ).unwrap();
    assert_ne!(memobj_page_phys_ref(c, 0).unwrap().unwrap(), p, "a pipe's page is copied, not shared");
    assert_eq!((memobj_describe_ref(r).unwrap().cow_shared, memobj_describe_ref(c).unwrap().cow_shared), (0, 0));

    let set_shared = |bits| {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        regions[i].pages.clear_all(Mark::Cow);
        regions[i].pages.add(Mark::Cow, 0, bits);
    };
    // SAFETY: a word of the header page, read.
    let readers = || unsafe { *((header + READERS) as *const u32) };
    assert_eq!(readers(), 1);
    set_shared(1);
    assert_eq!(memobj_pipe_drop(A, r, PIPE_END_READ), Ok(()));
    assert_eq!(readers(), 1, "a header on a page a clone shares was written");
    set_shared(0);
}

/// **Canaries (by hand).** Dropping the `cow_shared` test in
/// `memobj_frames_pin`: the `Busy` row goes red. Dropping the kind test: the
/// page cache's row. Back to `unwrap_or(0)`: the hole row.
#[test]
fn frames_pin_refuses_unowned_frames() {
    let _g = setup();
    let mut out = [0usize; 4];
    let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
    let clone = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
    assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: shared");
    assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::Busy), "addresses the kernel may write");
    assert_eq!(memobj_release_ref(A, clone), Ok(()));
    assert_eq!(memobj_frames_pin(r, &mut out), Ok(2), "the sharer went");
    memobj_frames_unpin(r);

    let (_, paged, _) = window();
    assert_eq!(memobj_frames_pin(paged, &mut out), Err(MemObjError::BadArg), "a page cache with no page in");
    for idx in 0..3 {
        memobj_paged_frame_ref(paged, idx, false).unwrap();
    }
    assert_eq!(memobj_frames_pin(paged, &mut out), Err(MemObjError::BadArg), "a page cache's frames are the cache's");

    let hole = |r, idx: usize, frame: Option<usize>| {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        let old = regions[i].frame(idx);
        match frame {
            Some(f) => regions[i].set_frame(idx, f),
            None => regions[i].clear_frame(idx),
        }
        old
    };
    let kept = hole(r, 1, None);
    assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::BadArg), "physical page 0 is no buffer");
    assert_eq!(memobj_info(LAYOUT.idx(r)).map(|i| i.1), Some(1), "a refusal took no reference");
    hole(r, 1, kept);
}

#[test]
fn short_downgrade_keeps_record() {
    let _g = setup();
    let _h = Hooks::install();
    let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).unwrap();
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 2, MapAccess::RW), Ok(true));
    __clear_hooks_for_tests();
    assert_eq!(memobj_protect_ref(A, r, false), Err(MemObjError::Busy));
    set_protect_hook(|_, _, pages, _, _| pages - 1);
    assert_eq!(memobj_protect_ref(A, r, false), Err(MemObjError::Busy));
    let writable = || {
        let regions = MEMOBJS.lock();
        regions[live_index(&regions, r).unwrap()].holders.iter().any(|h| h.is_mapped() && h.map_write)
    };
    assert!(writable());
    set_protect_hook(rec_protect);
    assert_eq!(memobj_protect_ref(A, r, false), Ok(()));
    assert!(!writable());
}

#[test]
fn opaque_swap_admission_fails() {
    let _g = setup();
    let spec = MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_NO_KERNEL_MAP | ATTR_SWAPPABLE);
    assert_eq!(memobj_create_spec(A, 1, &spec), Err(MemObjError::BadArg));
}

#[test]
fn opaque_frames_stay_resident() {
    let _g = setup();
    let spec = MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_SWAPPABLE);
    let r = memobj_create_spec(A, 1, &spec).unwrap();
    let key = memobj_describe_ref(r).unwrap().charge_key;
    assert!(memobj_swap_owned(pool_container(r), key));
    // Exercise reclaim independently of the constructor's admission check.
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        regions[i].attrs |= ATTR_NO_KERNEL_MAP;
    }
    assert_eq!(memobj_swap_take(r, 0, key), Take::Not);
    assert!(memobj_age_next(key, 0, &|_, _, _| 0).is_none());
}

#[test]
fn scans_skip_ineligible_objects() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).unwrap();
    let key = memobj_describe_ref(r).unwrap().charge_key;
    let before = SOLE_FRAME_SCANS.load(Ordering::Relaxed);
    assert!(memobj_age_next(key, 0, &|_, _, _| 0).is_none());
    assert_eq!(memobj_purge_volatile(1, nobody_is_locked), 0);
    assert_eq!(SOLE_FRAME_SCANS.load(Ordering::Relaxed), before);
    let (_cap, v) = create_volatile(A, 1);
    assert_eq!(memobj_set_volatile_ref(A, v, true), Ok(false));
    let before = SOLE_FRAME_SCANS.load(Ordering::Relaxed);
    assert_eq!(memobj_purge_volatile(1, |_| true), 0);
    assert_eq!(SOLE_FRAME_SCANS.load(Ordering::Relaxed), before);
}

/// **Canary (by hand).** Dropping the `lock_settled` of
/// `memobj_swap_take` and the `Settle` of `memobj_purge_volatile`: the sections after the clone's release go red.
#[test]
fn freed_clone_unpins_source() {
    let _g = setup();
    let _h = Hooks::install();
    let swappable = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
    let cap = memobj_create_cap(A, 1, &swappable).expect("create");
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    let key = memobj_describe_ref(r).unwrap().charge_key;
    let copy = memobj_clone_cap(A, cap, MemPerms::ReadWrite, 0).expect("clone");
    assert_eq!(memobj_swap_take(r, 0, key), Take::Not, "a clone shares the frame");
    release(A, copy).expect("the clone goes");
    assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "the mark outlives the clone");
    let Take::Frame(f) = memobj_swap_take(r, 0, key) else { panic!("the frame is the source's alone again") };
    assert_eq!(memobj_describe_ref(r).unwrap().cow_shared, 0);
    assert!(memobj_swap_put_back(r, 0, f));

    let (vcap, v) = create_volatile(A, 1);
    assert_eq!(memobj_set_volatile_ref(A, v, true), Ok(false));
    let vcopy = memobj_clone_cap(A, vcap, MemPerms::ReadWrite, 0).expect("clone");
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "a clone shares the frame");
    release(A, vcopy).expect("the clone goes");
    assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 1);
}

/// **Canaries (by hand).** The view freeing its frames: the first count goes
/// red. Dropping the view's reference on its parent: the last one.
#[test]
fn kernel_view_owns_no_frames() {
    let _g = setup();
    let (kr, _) = memobj_create_kernel(2, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("kernel object");
    let in_use = azos_mm::shim_pages_in_use();
    let v = memobj_create_kernel_view(kr, 0, 1, MemPerms::ReadOnly).expect("a view");
    memobj_frames_unpin(v);
    assert_eq!(azos_mm::shim_pages_in_use(), in_use, "the view's last reference freed the parent's frame");
    assert_eq!(memobj_info(LAYOUT.idx(v)), None);
    assert_eq!(memobj_info(LAYOUT.idx(kr)).map(|i| i.1), Some(1), "the view's hold on the parent is gone with it");

    let v = memobj_create_kernel_view(kr, 1, 1, MemPerms::ReadOnly).expect("a view");
    memobj_frames_unpin(kr);
    assert_eq!(azos_mm::shim_pages_in_use(), in_use, "the parent was freed under a live view");
    assert!(memobj_page_phys_ref(v, 0).unwrap().is_some());
    memobj_frames_unpin(v);
    assert_eq!(azos_mm::shim_pages_in_use(), in_use - 2, "the last of the two frees both frames");
}

/// **Canary.** `memobj-rekey-skipped-canary`, and by hand: leaving `meta_key`
/// out of the rekey: the joined Domain keeps a record's bytes after the object ends.
#[test]
#[cfg(feature = "driver-swap")]
fn rekey_gives_back_meta_charge() {
    use crate::cap_store::{kmem_fake, KMEM_MEMOBJ_META};
    let _g = setup();
    let _h = Hooks::install();
    kmem_fake::install();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    kmem_fake::forget(from);
    kmem_fake::forget(to);
    azos_sched::shim_set_current(B, 0x1000);
    let r = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(kmem_fake::used(from, KMEM_MEMOBJ_META), meta_bytes(1));
    let held = memobj_rekey_reserve(from, to).expect("no limit");
    assert!(memobj_rekey(from, to, held, || true));
    assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), meta_bytes(1), "the record is the joined Domain's");
    assert_eq!(kmem_fake::used(from, KMEM_MEMOBJ_META), 0, "the Domain left behind no longer pays for it");
    azos_sched::shim_set_shared(A, Some(false));
    memobj_release_all(A);
    assert_eq!(memobj_info(LAYOUT.idx(r)), None);
    assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), 0, "given back to the Domain that was charged");
    kmem_fake::forget(from);
    kmem_fake::forget(to);
}

/// Mutant `memobj-rekey-reserve-ignores-refusal`: a refused bill appears admitted.
#[test]
#[cfg(feature = "driver-swap")]
fn rekey_reserve_refuses_cleanly() {
    use crate::cap_store::{kmem_fake, KMEM_MEMOBJ_META};
    let _g = setup();
    let _h = Hooks::install();
    kmem_fake::install();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    kmem_fake::forget(from);
    kmem_fake::forget(to);
    let r = memobj_create_ref(B, 2, MemPerms::ReadWrite).expect("create");
    let pages_to = azos_sched::shim_charged_domain(to);
    kmem_fake::set_limit(to, meta_bytes(2) - 1);
    assert_eq!(memobj_rekey_reserve(from, to), None);
    assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), 0);
    assert_eq!(azos_sched::shim_charged_domain(to), pages_to);
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(from));
    assert_eq!(kmem_fake::used(from, KMEM_MEMOBJ_META), meta_bytes(2));
    assert_eq!(azos_sched::shim_charged_domain(from), 2);
    kmem_fake::set_limit(to, 0);
    let held = memobj_rekey_reserve(from, to).expect("room now");
    assert_eq!(held, RekeyBill { meta: meta_bytes(2), borrowed: 0 });
    assert_eq!(azos_sched::shim_charged_domain(to), pages_to, "adoption will charge the pages");
    memobj_rekey_release(to, held);
    assert_eq!((kmem_fake::used(to, KMEM_MEMOBJ_META), azos_sched::shim_charged_domain(to)), (0, pages_to));
    memobj_release_all(B);
    kmem_fake::forget(from);
    kmem_fake::forget(to);
}

/// What the successor borrows goes with it to the joined Domain, and no more than fits there.
/// Mutant `memobj-rekey-loan-forgotten`.
#[test]
#[cfg(feature = "driver-swap")]
fn rekey_carries_the_loans() {
    let _g = setup();
    let _h = Hooks::install();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(C, 2, MemPerms::ReadWrite).expect("a client's");
    memobj_acquire_ref(B, r).expect("the successor maps it");
    azos_sched::shim_set_borrow_limit(A, payer::cost(2) - 1);
    assert_eq!(memobj_rekey_reserve(from, to), None);
    assert_eq!((azos_sched::shim_borrowed(A), azos_sched::shim_borrowed(B)), (0, payer::cost(2)));
    azos_sched::shim_set_borrow_limit(A, 0);
    let held = memobj_rekey_reserve(from, to).expect("room now");
    assert!(memobj_rekey(from, to, held, || true));
    assert_eq!((azos_sched::shim_borrowed(A), azos_sched::shim_borrowed(B)), (payer::cost(2), 0));
    azos_sched::shim_set_shared(A, Some(false));
    memobj_release_all(A);
    assert_eq!(azos_sched::shim_borrowed(A), 0);
    memobj_release_all(C);
}

/// A ring names the Domain a buffer counts for by its key, so the key does not change while one is registered.
/// Mutant `memobj-rekey-strands-buffer`.
#[test]
#[cfg(feature = "driver-swap")]
fn rekey_refused_with_a_buffer() {
    let _g = setup();
    let _h = Hooks::install();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(B, 2, MemPerms::ReadWrite).expect("the successor's");
    let key = memobj_buffer_pin(B, r, 0, &mut [0; 1]).expect("registered");
    let held = memobj_rekey_reserve(from, to).expect("room");
    assert!(!memobj_rekey(from, to, held, || panic!("adopted with a buffer registered")));
    memobj_buffer_unpin(r, key);
    let held = memobj_rekey_reserve(from, to).expect("room");
    assert!(memobj_rekey(from, to, held, || true));
    azos_sched::shim_set_shared(A, Some(false));
    memobj_release_all(A);
}

/// The kernel's Up host, real Domain table and real scheduler adoption.
#[cfg(feature = "driver-swap")]
struct SwapDomains {
    _domains: azos_sched::swap::Domains,
}

#[cfg(feature = "driver-swap")]
impl SwapDomains {
    fn charge(key: u32, class: u8, bytes: u64) -> bool {
        use azos_sched::real_domain as domain;
        domain::KmemClass::from_index(class).is_some_and(|c| domain::kmem_charge(key, c, bytes))
    }

    fn discharge(key: u32, class: u8, bytes: u64) {
        use azos_sched::real_domain as domain;
        if let Some(c) = domain::KmemClass::from_index(class) {
            domain::kmem_discharge(key, c, bytes);
        }
    }

    fn new() -> Self {
        let domains = azos_sched::swap::Domains::new(&[A, B]);
        cap_store::set_kmem_hooks(Self::charge, Self::discharge);
        Self { _domains: domains }
    }
}

#[cfg(feature = "driver-swap")]
impl Drop for SwapDomains {
    fn drop(&mut self) {
        cap_store::kmem_fake::install();
    }
}

#[test]
#[cfg(feature = "driver-swap")]
fn swap_pages_billed_once() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let own = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("old server's object");
    let r = memobj_create_ref(B, 2, MemPerms::ReadWrite).expect("successor's object");
    assert!(domain::charge(from, 3).is_some(), "other resident pages");
    let before = domain::used_limit(to).0;
    let used = domain::used_limit(from).0;
    assert_eq!((before, used), (1, 5));
    domain::set_limit(to, before + used);
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    assert_eq!(domain::used_limit(to).0, before);
    assert!(memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(domain::used_limit(to).0, before + used);
    assert_eq!(domain::live(from), 0);
    assert_eq!(holder_key(B), Some(to));
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(to));
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, meta_bytes(1) + meta_bytes(2));
    memobj_release_ref(B, r).expect("successor releases its object");
    assert_eq!(domain::used_limit(to).0, before + used - 2);
    memobj_release_ref(A, own).expect("old server releases its object");
    assert_eq!(domain::used_limit(to).0, 3);
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, 0);
    domain::discharge(to, 3);
    assert_eq!(domain::used_limit(to).0, 0);
}

#[test]
#[cfg(feature = "driver-swap")]
fn rekey_settles_meta() {
    use crate::cap_store::{kmem_fake, KMEM_MEMOBJ_META};
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = azos_sched::swap::Domains::new(&[A, B]);
    kmem_fake::install();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    kmem_fake::forget(from);
    kmem_fake::forget(to);
    let first = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    let late = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("made after the reserve");
    assert!(memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), meta_bytes(1) * 2);
    assert_eq!(kmem_fake::used(from, KMEM_MEMOBJ_META), 0);
    assert_eq!(domain::used_limit(to).0, 2);
    assert_eq!(domain::live(from), 0);
    assert_eq!(memobj_owner(LAYOUT.idx(late)), Some(to));
    assert_eq!(memobj_owner(LAYOUT.idx(first)), Some(to));
    memobj_release_ref(B, first).expect("first object");
    memobj_release_ref(B, late).expect("late object");
    assert_eq!(memobj_info(LAYOUT.idx(late)), None);
    assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), 0);
    assert_eq!(domain::used_limit(to).0, 0);
    kmem_fake::forget(from);
    kmem_fake::forget(to);
}

#[test]
#[cfg(feature = "driver-swap")]
fn rekey_returns_unused_meta() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    let kept = memobj_create_ref(B, 2, MemPerms::ReadWrite).expect("create");
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    memobj_release_ref(B, r).expect("ended before adoption");
    assert!(memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, meta_bytes(2));
    assert_eq!(domain::used_limit(to).0, 2);
    memobj_release_ref(B, kept).expect("remaining object");
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, 0);
    assert_eq!(domain::used_limit(to).0, 0);
}

#[test]
#[cfg(feature = "driver-swap")]
fn late_rekey_refusal_preserves_objects() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let first = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    let late = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("made after the reserve");
    let kib = (held.meta.div_ceil(1024)) as u32;
    domain::set_kmem_limit_kib(to, kib);
    let fill = u64::from(kib) * 1024 - held.meta;
    assert!(domain::kmem_charge(to, domain::KmemClass::Bounce, fill));
    assert!(!memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(holder_key(B), Some(from));
    assert_eq!((domain::live(from), domain::live(to)), (1, 1));
    assert_eq!((domain::used_limit(from).0, domain::used_limit(to).0), (2, 0));
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).0, fill);
    assert_eq!(domain::kmem_used_limit(from, domain::KmemClass::MemObjMeta).2, 2 * meta_bytes(1));
    for r in [first, late] {
        assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(from));
        memobj_release_ref(B, r).expect("the successor still holds it");
    }
    assert_eq!(domain::used_limit(from).0, 0);
    assert_eq!(domain::kmem_used_limit(from, domain::KmemClass::MemObjMeta).2, 0);
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).0, fill);
    domain::kmem_discharge(to, domain::KmemClass::Bounce, fill);
}

#[test]
#[cfg(feature = "driver-swap")]
fn rekey_topups_are_bounded() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    static TOPUPS: AtomicUsize = AtomicUsize::new(0);
    fn growing(key: u32, class: u8, bytes: u64) -> bool {
        if key == holder_key(A).unwrap() && class == cap_store::KMEM_MEMOBJ_META {
            let n = TOPUPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if n < 2 {
                memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("made during top-up");
            }
        }
        SwapDomains::charge(key, class, bytes)
    }
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    let first = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("made after reserve");
    TOPUPS.store(0, core::sync::atomic::Ordering::Relaxed);
    cap_store::set_kmem_hooks(growing, SwapDomains::discharge);
    assert!(!memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(TOPUPS.load(core::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(holder_key(B), Some(from));
    assert_eq!(memobj_owner(LAYOUT.idx(first)), Some(from));
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, 0);
    assert_eq!(domain::used_limit(from).0, 3);
    memobj_release_all(B);
    assert_eq!(domain::used_limit(from).0, 0);
}

#[test]
#[cfg(feature = "driver-swap")]
fn late_shared_object_refuses_swap() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
    assert!(!memobj_domains_share(from, to));
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    memobj_acquire_ref(A, r).expect("both Domains now hold it");
    assert!(!memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(holder_key(B), Some(from));
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(from));
    assert_eq!(domain::used_limit(to).0, 0);
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, 0);
    memobj_release_ref(A, r).expect("the joined Domain keeps its own reference");
    memobj_release_ref(B, r).expect("the successor keeps its own reference");
    assert_eq!(domain::used_limit(from).0, 0);
}

#[test]
#[cfg(feature = "driver-swap")]
fn adoption_refusal_releases_meta() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(B, 2, MemPerms::ReadWrite).expect("create");
    domain::set_limit(to, 1);
    let held = memobj_rekey_reserve(from, to).expect("metadata fits");
    assert!(!memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(holder_key(B), Some(from));
    assert_eq!(domain::live(to), 1);
    assert_eq!(domain::used_limit(to).0, 0);
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, 0);
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(from));
    assert_eq!(domain::used_limit(from).0, 2);
    memobj_release_ref(B, r).expect("successor still holds the object");
}

#[test]
#[cfg(feature = "driver-swap")]
fn shared_source_adoption_refused() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let r = memobj_create_ref(B, 2, MemPerms::ReadWrite).expect("create");
    assert!(domain::join(from));
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    assert!(!memobj_rekey(from, to, held, || task_adopt_domain(B, A).is_some()));
    assert_eq!(domain::live(from), 2);
    assert_eq!(domain::used_limit(to).0, 0);
    assert_eq!(domain::kmem_used_limit(to, domain::KmemClass::MemObjMeta).2, 0);
    assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(from));
    domain::leave(from);
    memobj_release_ref(B, r).expect("successor still holds the object");
}

/// **The Domain a successor leaves by its join ends as an exit ends it.** Its bindings and its path reserve hear of it, once, after
/// the MemObj rows moved; the code is kept for a late binder, and a bind from then on is refused.
/// Mutant `adoption-ends-untold`: nobody is told.
#[test]
#[cfg(feature = "driver-swap")]
fn adoption_tells_left_domain() {
    use azos_sched::{real_domain as domain, swap::task_adopt_domain};
    use std::sync::{Mutex, Once};
    static TOLD: Mutex<Vec<(u32, i32)>> = Mutex::new(Vec::new());
    static HOOK: Once = Once::new();
    fn tell(key: u32, code: i32) {
        TOLD.lock().unwrap_or_else(|e| e.into_inner()).push((key, code));
    }
    let told = || std::mem::take(&mut *TOLD.lock().unwrap_or_else(|e| e.into_inner()));
    HOOK.call_once(|| domain::set_death_hook(tell));
    let _g = setup();
    let _h = Hooks::install();
    let _domains = SwapDomains::new();
    let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
    let _ = told();
    let held = memobj_rekey_reserve(from, to).expect("reserve");
    let mut adopted = None;
    assert!(memobj_rekey(from, to, held, || {
        adopted = task_adopt_domain(B, A);
        adopted.is_some()
    }));
    assert_eq!(told(), vec![], "nothing is told under the MemObj lock");
    assert_eq!(domain::exit_code(from), Some(domain::ADOPTED_CODE), "the end is kept for a late binder");
    assert!(!domain::held(from), "a bind from now on is refused");
    adopted.expect("the join was made").tell();
    assert_eq!(told(), vec![(from, domain::ADOPTED_CODE)], "the left Domain's end is told once");
    assert_eq!(domain::live(to), 2);
}

/// **Canary (by hand).** Dropping the revoke in `memobj_paged_set_size_ref`:
/// no unmap before the first write-back.
#[test]
fn resize_revokes_dropped_maps() {
    use std::sync::Mutex as M;
    static AT_WRITE: M<Vec<usize>> = M::new(Vec::new());
    fn inside(_r: u32) {
        AT_WRITE.lock().unwrap().push(UNMAPS.lock().unwrap().len());
    }
    let _g = setup();
    let _h = Hooks::install();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, _) = window();
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
    for idx in 0..3 {
        memobj_paged_frame_ref(r, idx, false).unwrap();
    }
    grow_file(f, 200);
    for (new_size, gone) in [(7 * page as u64 + 300, 1), (6 * page as u64 + 50, 3)] {
        UNMAPS.lock().unwrap().clear();
        AT_WRITE.lock().unwrap().clear();
        for idx in 0..3 {
            memobj_paged_frame_ref(r, idx, false).unwrap();
        }
        *f.in_write.lock().unwrap() = Some(inside);
        assert_eq!(memobj_paged_set_size_ref(r, new_size), Ok(()));
        *f.in_write.lock().unwrap() = None;
        let seen = AT_WRITE.lock().unwrap().clone();
        assert_eq!(seen.first(), Some(&gone), "the pages that go were not revoked before the first write-back");
    }
    memobj_release_all(A);
    UNMAPS.lock().unwrap().clear();
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary (by hand).** Back to `o.frame(k)` and offset 0 in `inherit_commit`: `Closed`.
#[test]
fn an_inherited_window_keeps_offset() {
    let _g = setup();
    const VA: usize = 0x4000_0000;
    const CHILD_ROOT: usize = 0xB000;
    let r = memobj_create_ref(A, 3, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_at_ref(A, r, sp(0x1000), VA, 1, 2, MapAccess::RW), Ok(true));
    assert!(memobj_acquire_ref(B, r).is_ok());
    let mut leaves = ModelLeaves::of(r, 3);
    leaves.frames.remove(0);
    leaves.leaves.truncate(2);
    assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 2, &mut leaves), Ok(MapAccess::RW));
    let off = |tid| {
        let regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        regions[i].holders.iter().find(|h| h.refs > 0 && h.key == holder_key(tid).unwrap()).map(|h| h.map_off)
    };
    assert_eq!((off(A), off(B)), (Some(1), Some(1)), "the child maps what the parent maps");
}

#[test]
fn a_misaligned_record_is_refused() {
    let _g = setup();
    let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
    let page = azos_arch::PAGE_SIZE;
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA + 8, 2, MapAccess::RW), Ok(false), "an unaligned address");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(false), "past the object");
    assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA, 2, 1, MapAccess::RW), Ok(false), "a window past the end");
    assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA, usize::MAX, 2, MapAccess::RW), Ok(false), "an offset that wraps");
    assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA + page, 1, 1, MapAccess::RW), Ok(true));
}

#[test]
fn far_page_index_is_refused() {
    let _g = setup();
    let swappable = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
    let r = memobj_create_spec(A, 1, &swappable).expect("create");
    let key = memobj_describe_ref(r).unwrap().charge_key;
    assert_eq!(memobj_swap_take(r, 64, key), Take::Not);
    assert_eq!(memobj_swap_publish(r, 70, 0), Published::Gone);
    assert!(!memobj_swap_put_back(r, 64, 0x1000));
    assert!(!memobj_restore_install(r, 100, 0x1000));
    assert_eq!(all_pages(64), u64::MAX);
    assert_eq!((all_pages(0), all_pages(1), all_pages(5)), (0, 1, 31));
}
