// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each kind, clones, moves and shares.

use super::*;

#[test]
fn a_memobj_lives_from_create_to_release_whatever_its_kind() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();

    let spec = MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_SWAPPABLE);
    let cap = memobj_create_cap(A, 3, &spec).expect("create");
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    let d = memobj_describe_ref(r).unwrap();
    assert_eq!((d.kind, d.page_count, d.attrs, d.owner_key), (MemKind::Anon, 3, ATTR_SWAPPABLE, holder_key(A).unwrap()));
    assert_ne!(d.charge_key, 0, "an owned object is charged to a Domain");
    assert_eq!(azos_sched::shim_charged(A), 3);
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
    assert_eq!(memobj_protect_ref(A, r, false), Ok(()), "RW to RO");
    assert_eq!(PROTECTS.lock().unwrap().as_slice(), &[(ROOT_A, VA, 3, false)]);
    assert_eq!(memobj_protect_ref(A, r, true), Ok(()), "back, within what the map was allowed");
    assert_eq!(memobj_protect_ref(B, r, true), Err(MemObjError::Closed), "a task with no mapping of it");
    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 3))));
    release(A, cap).expect("release");
    assert_eq!(azos_mm::shim_pages_in_use(), before, "every frame went back");
    assert_eq!(azos_sched::shim_charged(A), 0, "and the charge");
    assert_eq!(crate::pmm::shim_last_books(), crate::pmm::Books::Domain(d.owner_key), "a frame of A's was A's to give back");

    let (kr, base) = memobj_create_kernel(4, &MemSpec::contig(MemPerms::ReadWrite, true)).expect("contig");
    let kd = memobj_describe_ref(kr).unwrap();
    assert_eq!((kd.kind, kd.charge_key, kd.owner_key), (MemKind::Contig, 0, MEMOBJ_KERNEL_OWNER));
    assert!(kd.device_visible);
    let page = azos_arch::PAGE_SIZE;
    for i in 0..4 {
        assert_eq!(memobj_page_phys_ref(kr, i), Ok(Some(base + i * page)), "page {i} follows page {}", i.max(1) - 1);
    }
    assert_eq!(memobj_release_ref(MEMOBJ_KERNEL_OWNER, kr), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), before, "a contiguous run goes back page by page");
    assert_eq!(crate::pmm::shim_last_books(), crate::pmm::Books::Kernel, "the kernel's object ends no program");

    let paged = MemSpec { kind: MemKind::Paged, ..MemSpec::anon(MemPerms::ReadOnly) };
    assert_eq!(memobj_create_spec(A, 1, &paged), Err(MemObjError::BadArg), "Paged is reserved");
    let vol_contig = MemSpec::contig(MemPerms::ReadOnly, false).with_attrs(ATTR_VOLATILE);
    assert_eq!(memobj_create_spec(A, 1, &vol_contig), Err(MemObjError::BadArg), "only Anon memory is purgeable");
    assert_eq!(memobj_create_spec(A, 1, &MemSpec::anon(MemPerms::ReadOnly).with_attrs(0x80)), Err(MemObjError::BadArg));
    assert_eq!(azos_mm::shim_pages_in_use(), before, "a refusal takes no frame");
}

/// **Canary** `memobj-kernel-view-any-owner-canary`: a task's object gets
/// a view, which its owner's release would free under the view.
#[test]
fn a_kernel_view_is_some_of_a_kernel_objects_frames() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let (kr, base) = memobj_create_kernel(4, &MemSpec::contig(MemPerms::ReadOnly, false)).expect("kernel object");
    let before = azos_mm::shim_pages_in_use();
    let v = memobj_create_kernel_view(kr, 2, 2, MemPerms::ReadOnly).expect("a view of the last two pages");
    assert_eq!(azos_mm::shim_pages_in_use(), before, "the view takes no frame");
    let d = memobj_describe_ref(v).unwrap();
    assert_eq!((d.kind, d.perms, d.page_count, d.owner_key, d.charge_key, d.cow_shared), (MemKind::Contig, MemPerms::ReadOnly, 2, MEMOBJ_KERNEL_OWNER, 0, 0));
    let page = azos_arch::PAGE_SIZE;
    for i in 0..2 {
        assert_eq!(memobj_page_phys_ref(v, i), Ok(Some(base + (2 + i) * page)), "page {i} is the object's page {}", 2 + i);
    }
    assert_ne!(v, kr, "an object of its own");
    assert!(memobj_create_kernel_view(kr, 3, 2, MemPerms::ReadOnly).is_none(), "past the object");
    assert!(memobj_create_kernel_view(kr, 1, 0, MemPerms::ReadOnly).is_none(), "no page");
    assert!(memobj_create_kernel_view(kr, usize::MAX, 2, MemPerms::ReadOnly).is_none(), "a range that wraps");
    let task_cap = memobj_create_cap(A, 1, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("a task's contiguous object");
    let task_obj = cap_store::get(A, task_cap, CapPerms::READ).unwrap();
    assert!(memobj_create_kernel_view(task_obj, 0, 1, MemPerms::ReadOnly).is_none(), "a task's object");
    assert!(memobj_create_kernel_view(LAYOUT.pack(LAYOUT.idx(kr), LAYOUT.gen(kr) + 1), 0, 1, MemPerms::ReadOnly).is_none(), "a stale reference");
}

/// **Canary** `memobj-no-kernel-map-canary`: the attribute is not consulted;
/// the word is read, and "the kernel read a NO_KERNEL_MAP object" fails.
#[test]
fn no_kernel_map_hides_the_object_from_the_kernels_own_reads() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let hidden = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_NO_KERNEL_MAP)).unwrap();
    let open = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let rh = cap_store::get(A, hidden, CapPerms::READ).unwrap();
    let ro = cap_store::get(A, open, CapPerms::READ).unwrap();
    assert!(matches!(memobj_with_word_ref(ro, 0, |w| w.load(Ordering::Acquire)), Ok(Some(_))), "the open object is readable");
    assert_eq!(memobj_kernel_page_phys_ref(ro, 0).map(|p| p.is_some()), Ok(true));
    assert_eq!(
        memobj_with_word_ref(rh, 0, |w| w.load(Ordering::Acquire)),
        Ok(None),
        "the kernel read a NO_KERNEL_MAP object"
    );
    assert_eq!(memobj_kernel_page_phys_ref(rh, 0), Ok(None));
    assert!(memobj_page_phys_ref(rh, 0).unwrap().is_some(), "a user mapping still reaches its frames");
    assert_eq!(memobj_note_mapping_ref(A, rh, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
    assert_eq!(memobj_resolve_mapped(A, VA), None, "notify cannot key a word the kernel may not read");
    assert!(memobj_resolve_mapped(A, VA).is_none());
}

/// **Canary** `memobj-cow-no-break-canary`: the break clears its bit and keeps
/// the frame; "the clone's write reached the source" fails.
#[test]
fn a_clone_shares_frames_until_it_is_written() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let src_cap = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let src = cap_store::get(A, src_cap, CapPerms::READ).unwrap();
    let page = azos_arch::PAGE_SIZE;
    let p0 = memobj_page_phys_ref(src, 0).unwrap().unwrap();
    let p1 = memobj_page_phys_ref(src, 1).unwrap().unwrap();
    unsafe {
        core::ptr::write_bytes(crate::addr::phys_to_virt(p0) as *mut u8, 0x11, page);
        core::ptr::write_bytes(crate::addr::phys_to_virt(p1) as *mut u8, 0x22, page);
    }

    let clone_cap = memobj_clone_cap(A, src_cap, MemPerms::ReadWrite, 0).expect("clone");
    let clone = cap_store::get(A, clone_cap, CapPerms::READ).unwrap();
    assert_ne!(clone, src);
    assert_eq!(memobj_page_phys_ref(clone, 0), Ok(Some(p0)), "the clone shares the source's frame");
    assert_eq!(azos_mm::cow::page_getref(p0), 2, "and the frame counts both");
    assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 2);
    assert_eq!(memobj_describe_ref(src).unwrap().cow_shared, 2);
    assert_eq!(azos_sched::shim_charged(A), 4, "the clone is charged its own pages, shared or not");

    // A write mapping of a shared object is refused while another holder maps it.
    assert_eq!(memobj_note_mapping_ref(A, src, sp(ROOT_A), VA, 2, MapAccess::RO), Ok(true));
    assert_eq!(memobj_cow_break(clone, 0), Ok(()), "the clone's mappers are none: it may break");
    assert_eq!(memobj_cow_break(src, 0), Err(MemObjError::Busy), "a mapping names the old frame: no break under it");
    assert_eq!(memobj_protect_ref(A, src, true), Err(MemObjError::Cap(CapError::MissingPerms)), "RO map, max RO");
    memobj_take_mapping_ref(A, src).unwrap();

    let c0 = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
    assert_ne!(c0, p0, "the break gave the clone a frame");
    assert_eq!(unsafe { *(crate::addr::phys_to_virt(c0) as *const u8) }, 0x11, "with the same bytes");
    assert!(azos_mm::cow::page_is_sole(p0), "the source is the frame's only holder again");
    unsafe { core::ptr::write_bytes(crate::addr::phys_to_virt(c0) as *mut u8, 0x99, page) };
    assert_eq!(unsafe { *(crate::addr::phys_to_virt(p0) as *const u8) }, 0x11, "the clone's write reached the source");
    assert_eq!(memobj_page_phys_ref(clone, 1), Ok(Some(p1)), "page 1 is still shared");

    assert_eq!(memobj_cow_break_all(clone), Ok(()));
    assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 0);
    release(A, src_cap).expect("source released");
    assert_eq!(unsafe { *(crate::addr::phys_to_virt(memobj_page_phys_ref(clone, 1).unwrap().unwrap()) as *const u8) }, 0x22);
    release(A, clone_cap).expect("clone released");
    assert_eq!(azos_mm::shim_pages_in_use(), 0, "every frame went back exactly once");
    assert_eq!(azos_sched::shim_charged(A), 0);
}

static LATE: std::sync::Mutex<Option<(Cap<Shm>, Cap<Shm>)>> = std::sync::Mutex::new(None);

/// The source goes, another thread breaks the clone, writes it and clones it again.
fn source_goes_clone_written_and_cloned() {
    let (src_cap, clone_cap) = LATE.lock().unwrap().take().expect("the two objects");
    release(A, src_cap).expect("the source goes");
    let clone = cap_store::get(A, clone_cap, CapPerms::READ).unwrap();
    assert_eq!(memobj_cow_break_all(clone), Ok(()));
    let p = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
    // SAFETY: a frame of the object, whole.
    unsafe { core::ptr::write_bytes(crate::addr::phys_to_virt(p) as *mut u8, 0x77, azos_arch::PAGE_SIZE) };
    memobj_clone_cap(A, clone_cap, MemPerms::ReadWrite, 0).expect("cloned again");
}

/// A break that copied before the object was written, and swaps after, does not bring the old bytes back.
/// Mutant `memobj-copy-unheld`: the write goes to the frame in place, the page looks as it did, and the swap undoes the write.
#[test]
fn late_break_keeps_write() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let src_cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let clone_cap = memobj_clone_cap(A, src_cap, MemPerms::ReadWrite, 0).unwrap();
    let clone = cap_store::get(A, clone_cap, CapPerms::READ).unwrap();
    *LATE.lock().unwrap() = Some((src_cap, clone_cap));
    *super::super::share::COPIED.lock() = Some(source_goes_clone_written_and_cloned);
    let late = memobj_cow_break(clone, 0);
    let p = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { *(crate::addr::phys_to_virt(p) as *const u8) }, 0x77, "the write was undone");
    assert_eq!(late, Err(MemObjError::Busy), "the page is shared again");
}

/// A source a program maps for write is copied at once: the clone has its bytes in frames of its own.
/// Mutant `memobj-eager-clone-blank`: the clone's frames keep the zeros they came with.
#[test]
fn mapped_source_is_copied() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let src = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
    let byte = |r, page| crate::addr::phys_to_virt(memobj_page_phys_ref(r, page).unwrap().unwrap()) as *mut u8;
    for (page, fill) in [(0, 0x11), (1, 0x22)] {
        // SAFETY: a frame of the object, which only this test reaches.
        unsafe { core::ptr::write_bytes(byte(src, page), fill, azos_arch::PAGE_SIZE) };
    }
    assert_eq!(memobj_note_mapping_ref(A, src, sp(ROOT_A), VA, 2, MapAccess::RW), Ok(true));
    let clone = memobj_clone(A, src, A, MemPerms::ReadOnly).expect("clone");
    assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 0, "the frames are shared with a source that is written");
    for (page, fill) in [(0, 0x11), (1, 0x22)] {
        assert_ne!(byte(src, page), byte(clone, page));
        // SAFETY: the last byte of a frame of the clone.
        assert_eq!(unsafe { *byte(clone, page).add(azos_arch::PAGE_SIZE - 1) }, fill, "page {page}");
    }
}

/// A break that another thread's overtook answers success: the page is the object's alone, in the frame the other gave it.
/// Mutant `memobj-lost-break-busy`: a writer is told to try again for a page it may write.
#[test]
fn lost_break_finds_page_private() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let src = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    // SAFETY: a frame of the object, which nobody maps.
    unsafe { core::ptr::write_bytes(first_byte(src), 0x11, azos_arch::PAGE_SIZE) };
    let clone = memobj_clone(A, src, A, MemPerms::ReadOnly).expect("clone");
    let held = azos_mm::shim_pages_in_use();
    SOURCE.store(src, Ordering::Relaxed);
    *super::super::share::COPIED.lock() = Some(|| assert_eq!(memobj_cow_break(SOURCE.load(Ordering::Relaxed), 0), Ok(())));
    assert_eq!(memobj_cow_break(src, 0), Ok(()), "the page is private already");
    assert_eq!(azos_mm::shim_pages_in_use(), held + 1, "one new frame, and the late copy went back");
    assert_eq!(memobj_describe_ref(src).unwrap().cow_shared, 0);
    assert_ne!(first_byte(src), first_byte(clone));
    // SAFETY: a byte of a frame of each object.
    assert_eq!(unsafe { (*first_byte(src), *first_byte(clone)) }, (0x11, 0x11));
    for r in [src, clone] {
        assert_eq!(memobj_release_ref(A, r), Ok(()));
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// Mutant `decref-kept-unchecked`: the frame leaks without a word.
#[test]
#[should_panic(expected = "its last reference went")]
fn kept_reference_was_not_last() {
    let _g = setup();
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    azos_mm::cow::page_decref_kept(memobj_page_phys_ref(r, 0).unwrap().unwrap());
}

/// The object the stepped tests below break, and the thread that clones it meanwhile.
static SOURCE: AtomicU32 = AtomicU32::new(0);
static CLONER: std::sync::Mutex<Option<std::thread::JoinHandle<u32>>> = std::sync::Mutex::new(None);

fn first_byte(r: u32) -> *mut u8 {
    crate::addr::phys_to_virt(memobj_page_phys_ref(r, 0).unwrap().unwrap()) as *mut u8
}

/// Another thread clones the source. With the table free it is done before the break goes on; with the table locked it waits for the break.
fn clone_from_another_thread() {
    let free = MEMOBJS.try_lock().is_some();
    let cloner = std::thread::spawn(|| memobj_clone(A, SOURCE.load(Ordering::Relaxed), A, MemPerms::ReadOnly).expect("cloned"));
    while free && !cloner.is_finished() {
        std::thread::yield_now();
    }
    *CLONER.lock().unwrap() = Some(cloner);
}

/// The last sharer takes its frame back, a second thread clones the object between the count and the mark if it can, and a third
/// stores through a writable map of the source. The clone keeps its bytes.
/// Mutant `memobj-sole-mark-unlocked`: the clone gets in, the mark goes, and the store lands in the frame both have.
#[test]
fn sole_break_against_a_clone() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let src = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    // SAFETY: a frame of the object, which nobody maps.
    unsafe { core::ptr::write_bytes(first_byte(src), 0x11, azos_arch::PAGE_SIZE) };
    let gone = memobj_clone(A, src, A, MemPerms::ReadOnly).expect("clone");
    assert_eq!(memobj_release_ref(A, gone), Ok(()));
    assert_eq!(memobj_describe_ref(src).unwrap().cow_shared, 1, "the mark outlives the other sharer");

    SOURCE.store(src, Ordering::Relaxed);
    *super::super::share::COUNTED.lock() = Some(clone_from_another_thread);
    assert_eq!(memobj_cow_break(src, 0), Ok(()));
    let clone = CLONER.lock().unwrap().take().expect("the step ran").join().unwrap();

    let writer = std::thread::spawn(move || {
        let mut pages = [0usize; 1];
        if memobj_map_begin_ref(A, src, true, &mut pages) == Err(MemObjError::Busy) {
            assert_eq!(memobj_cow_break_all(src), Ok(()));
            assert_eq!(memobj_map_begin_ref(A, src, true, &mut pages), Ok(()));
        }
        // SAFETY: the frame the map would name, whole.
        unsafe { core::ptr::write_bytes(crate::addr::phys_to_virt(pages[0]) as *mut u8, 0x77, azos_arch::PAGE_SIZE) };
        assert_eq!(memobj_map_commit_ref(A, src, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        assert_eq!(memobj_take_mapping_ref(A, src), Ok(Some((VA, 1))));
    });
    writer.join().unwrap();
    // SAFETY: a byte of a frame of each object.
    assert_eq!(unsafe { (*first_byte(src), *first_byte(clone)) }, (0x77, 0x11), "the source's store reached the clone");
    for r in [src, clone] {
        assert_eq!(memobj_release_ref(A, r), Ok(()));
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// The source breaks its page and the Domain's share of objects is spent, both after a clone counted the frames.
fn source_breaks_and_share_is_spent() {
    assert_eq!(memobj_cow_break(SOURCE.load(Ordering::Relaxed), 0), Ok(()));
    while memobj_window_charge(memobj_share_of(holder_key(A).unwrap())) {}
}

/// A clone refused after the source has a frame of its own is the old frame's last holder.
/// Mutant `memobj-refused-clone-leaks`.
#[test]
fn refused_clone_frees_last_frame() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let src = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let old = memobj_page_phys_ref(src, 0).unwrap().unwrap();
    let held = azos_mm::shim_pages_in_use();
    SOURCE.store(src, Ordering::Relaxed);
    *super::super::share::SHARED.lock() = Some(source_breaks_and_share_is_spent);
    assert_eq!(memobj_clone(A, src, A, MemPerms::ReadOnly), Err(MemObjError::Quota));
    assert_ne!(memobj_page_phys_ref(src, 0), Ok(Some(old)), "the source broke its page");
    assert_eq!((azos_mm::shim_free_count(old), azos_mm::shim_pages_in_use()), (1, held), "the frame is nobody's");
    let share = memobj_share_of(holder_key(A).unwrap());
    while windows_in(&MEMOBJS.lock(), share) != 0 {
        memobj_window_uncharge(share);
    }
    assert_eq!(memobj_release_ref(A, src), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

#[test]
fn the_last_sharer_of_a_frame_breaks_without_a_copy() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let src_cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let clone_cap = memobj_clone_cap(A, src_cap, MemPerms::ReadWrite, 0).unwrap();
    let clone = cap_store::get(A, clone_cap, CapPerms::READ).unwrap();
    let p = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
    release(A, src_cap).expect("the source goes");
    assert_eq!(azos_mm::cow::page_getref(p), 1, "the clone is the frame's only holder");
    let before = azos_mm::shim_pages_in_use();
    assert_eq!(memobj_cow_break_all(clone), Ok(()));
    assert_eq!(memobj_page_phys_ref(clone, 0), Ok(Some(p)), "no new frame");
    assert_eq!(azos_mm::shim_pages_in_use(), before, "and none taken");
    assert_eq!(azos_mm::cow::page_getref(p), 0, "back to a private page");
    assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 0);
    release(A, clone_cap).expect("the clone goes");
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

#[test]
fn a_clone_of_a_writable_mapping_copies_and_a_budget_can_refuse_it() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let src_cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let src = cap_store::get(A, src_cap, CapPerms::READ).unwrap();
    let p = memobj_page_phys_ref(src, 0).unwrap().unwrap();
    unsafe { *(crate::addr::phys_to_virt(p) as *mut u8) = 0x5a };
    assert_eq!(memobj_note_mapping_ref(A, src, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
    let c = memobj_clone_cap(A, src_cap, MemPerms::ReadOnly, 1).expect("clone");
    let cr = cap_store::get(A, c, CapPerms::READ).unwrap();
    assert_ne!(memobj_page_phys_ref(cr, 0).unwrap().unwrap(), p, "a writable source is copied, not shared");
    assert_eq!(unsafe { *(crate::addr::phys_to_virt(memobj_page_phys_ref(cr, 0).unwrap().unwrap()) as *const u8) }, 0x5a);
    assert_eq!(memobj_describe_ref(cr).unwrap().cow_shared, 0);
    assert_eq!(memobj_clone_cap(A, src_cap, MemPerms::ReadOnly, 7).err(), Some(MemObjError::BadArg), "a wrong size");
    azos_sched::shim_set_limit(A, 2);
    let in_use = azos_mm::shim_pages_in_use();
    assert_eq!(memobj_clone_cap(A, src_cap, MemPerms::ReadOnly, 0).err(), Some(MemObjError::Quota));
    assert_eq!(azos_mm::shim_pages_in_use(), in_use);
    azos_sched::shim_set_limit(A, 0);
}

/// **Canaries.** `memobj-move-keeps-map-canary`: the record and the PTEs
/// stay, "MOVE dropped the sender's mapping" fails. `memobj-charge-stays-canary`:
/// the sender is never discharged, "the charge follows the holder" fails.
#[test]
fn a_move_drops_the_senders_mapping_and_the_charge_follows_the_holder() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap_a = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let r = cap_store::get(A, cap_a, CapPerms::READ).unwrap();
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 4, MapAccess::RW), Ok(true));
    assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_charged(B)), (4, 0));

    let epoch = memobj_stale_epoch();
    assert!(memobj_books_ref(r, ROOT_A, VA), "the mapping is booked before the MOVE");
    let cap_b = transfer(A, B, cap_a, false, None).expect("the capability moves");
    assert!(cap_store::get(A, cap_a, CapPerms::READ).is_err(), "the sender holds no capability");
    assert_eq!(UNMAPS.lock().unwrap().as_slice(), &[(ROOT_A, VA, 4)], "MOVE dropped the sender's mapping");
    assert_eq!(memobj_has_mapping_ref(A, r), Ok(false), "and its record");
    let charged = || (azos_sched::shim_charged(A), azos_sched::shim_charged(B), azos_sched::shim_borrowed(B));
    assert_eq!((charged(), memobj_owner(LAYOUT.idx(r))), ((4, 0, 0), holder_key(A)), "the receiver did not choose it yet");
    assert!(memobj_stale_epoch() > epoch, "the sender's record is stale for its space to find");
    assert!(!memobj_books_ref(r, ROOT_A, VA), "the object no longer books it");
    acquire(B, cap_b).expect("the receiver takes it");
    assert_eq!(charged(), (0, 0, payer::cost(4)), "the charge follows the holder");
    assert_eq!(memobj_owner(LAYOUT.idx(r)), holder_key(B), "ownership went with it");
    release(B, cap_b).expect("the receiver releases");
    assert_eq!(memobj_info(LAYOUT.idx(r)), None, "the sender's references moved: nothing keeps it");
    assert_eq!(azos_sched::shim_charged(B), 0);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary** `budget-exec-zeroes-canary` (`sched-wake-tests`): the exec keeps none.
#[test]
fn the_pages_an_exec_keeps_are_the_pages_the_objects_were_charged() {
    let _g = setup();
    let _h = Hooks::install();
    let (ka, kb) = (cap_store::domain_key_of(A), cap_store::domain_key_of(B));
    azos_sched::shim_set_current(A, 0x1000);
    let cap_a = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let cap_a2 = memobj_create_cap(A, 3, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    assert_eq!(memobj_charged_pages(ka), 7);
    assert_eq!(memobj_charged_pages(ka), azos_sched::shim_charged(A));
    assert_eq!(memobj_charged_pages(kb), 0);
    assert_eq!(memobj_charged_pages(0), 0, "no Domain, nothing");
    {
        // Out and in transit have already left the charge.
        let mut t = MEMOBJS.lock();
        let i = t.regions.iter().position(|r| r.active && r.page_count == 4).unwrap();
        t.regions[i].pages.put(Mark::Transit, 1, true);
        t.regions[i].pages.put(Mark::Out, 0, true);
    }
    assert_eq!(memobj_charged_pages(ka), 5, "4 - (1 out + 1 transit) + 3");
    {
        let mut t = MEMOBJS.lock();
        let i = t.regions.iter().position(|r| r.active && r.page_count == 4).unwrap();
        t.regions[i].pages.clear_all(Mark::Transit);
        t.regions[i].pages.clear_all(Mark::Out);
    }
    let cap_b = transfer(A, B, cap_a, false, None).expect("the capability moves");
    assert_eq!((memobj_charged_pages(ka), memobj_charged_pages(kb)), (7, 0), "nobody took it yet");
    acquire(B, cap_b).expect("taken");
    assert_eq!((memobj_charged_pages(ka), memobj_charged_pages(kb)), (3, 0), "what a Domain borrows is not in its own count");
    release(B, cap_b).expect("released");
    release(A, cap_a2).expect("released");
    assert_eq!((memobj_charged_pages(ka), memobj_charged_pages(kb)), (0, 0));
}

/// Mutant `memobj-metadata-stays`: the metadata stays with the creator once the receiver took the object.
#[test]
fn metadata_settled_with_its_object() {
    use crate::cap_store::{kmem_fake, KMEM_MEMOBJ_META};
    let _g = setup();
    let _h = Hooks::install();
    kmem_fake::install();
    let (ka, kb) = (cap_store::domain_key_of(A), cap_store::domain_key_of(B));
    kmem_fake::forget(ka);
    kmem_fake::forget(kb);
    cap_store::with_table(B, |_| ()).expect("the receiver has its table");
    let table = kmem_fake::total(kb);
    kmem_fake::set_limit(kb, table.max(1));
    azos_sched::shim_set_current(A, 0x1000);
    let (cap_a, r) = create(A);
    let paid = || (kmem_fake::used(ka, KMEM_MEMOBJ_META), kmem_fake::total(kb) - table);
    assert_eq!(paid(), (meta_bytes(1), 0), "charged at create");
    let cap_b = transfer(A, B, cap_a, false, None).expect("a receiver with no kernel memory left is not asked");
    assert_eq!(paid(), (meta_bytes(1), 0));
    acquire(B, cap_b).expect("nor when it takes the object");
    assert_eq!((paid(), azos_sched::shim_charged(A)), ((0, 0), 0), "the creator stops paying for all of it");
    release(B, cap_b).expect("the receiver releases");
    assert_eq!((memobj_info(LAYOUT.idx(r)), paid()), (None, (0, 0)));
    kmem_fake::forget(ka);
    kmem_fake::forget(kb);
}

#[test]
fn a_region_the_creator_cannot_hold_in_kernel_memory_is_refused_and_takes_nothing() {
    use crate::cap_store::kmem_fake;
    let _g = setup();
    let _h = Hooks::install();
    kmem_fake::install();
    let ka = cap_store::domain_key_of(A);
    kmem_fake::forget(ka);
    kmem_fake::set_limit(ka, meta_bytes(1) - 1);
    assert_eq!(
        memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).err(),
        Some(MemObjError::Quota),
    );
    assert_eq!((azos_sched::shim_charged(A), azos_mm::shim_pages_in_use()), (0, 0), "no frame, no frame charge");
    assert_eq!(kmem_fake::total(ka), 0, "and no metadata charge");
    kmem_fake::set_limit(ka, 0);
    let _ = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).expect("it fits once the limit is lifted");
    kmem_fake::forget(ka);
}

/// **Canary** `memobj-move-refusal-ignored-canary`: the hook drops the
/// object's refusal and the capability stays with the receiver, "the
/// receiver holds no capability" fails. The sender's mapping is gone even
/// when the move is refused.
#[test]
fn a_refused_move_goes_nowhere() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap_a = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let r = cap_store::get(A, cap_a, CapPerms::READ).unwrap();
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 4, MapAccess::RW), Ok(true));
    let crowd = C + 1..C + MAX_MEMOBJ_HOLDERS as u32;
    crowd.clone().for_each(|t| assert!(memobj_acquire_ref(t, r).is_ok(), "holder {t}"));
    let b_free = cap_store::with_table(B, |t| t.free_slots()).unwrap();
    let holding = |tid: u32| {
        let mut out = [(azos_abi::cap::CAP_NULL, CapPerms::READ, 0u32); 2];
        let (n, _) = cap_store::with_table(tid, |t| t.scan(0, &mut out, |k| k == crate::cap::ty::SHM)).unwrap();
        assert!(n <= 1);
        (n == 1).then(|| Cap::<Shm>::from_raw(out[0].0))
    };
    let intact = || {
        assert_eq!(memobj_owner(LAYOUT.idx(r)), holder_key(A), "the owner is still the sender");
        assert_eq!(refs(LAYOUT.idx(r)), Some(MAX_MEMOBJ_HOLDERS as u32), "the row keeps the sender's reference");
        assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_borrowed(B)), (4, 0), "the charge stays");
        assert_eq!(cap_store::with_table(B, |t| t.free_slots()), Some(b_free), "the receiver holds nothing");
        assert!(holding(B).is_none() && holding(A).is_some(), "the capability is the sender's");
    };

    assert_eq!(transfer(A, B, cap_a, false, None).err(), Some(CapError::NoSpace), "the message path fails");
    assert_eq!(UNMAPS.lock().unwrap().len(), 1, "the sender lost its mapping");
    intact();

    let moved = cap_store::move_cap(A, B, holding(A).unwrap().raw(), None);
    assert_eq!(moved.err(), Some(CapError::NoSpace), "the single move fails");
    intact();

    assert_eq!(memobj_release_ref(C + 1, r), Ok(()));
    let cap_a = holding(A).unwrap();
    let cap_b = transfer(A, B, cap_a, false, None).expect("it moves once there is a place for the receiver");
    assert!(acquire(B, cap_b).is_ok());
    assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_borrowed(B)), (0, payer::cost(4)));
    crowd.for_each(|t| memobj_release_all(t));
}

/// The owning reference makes its receiver the owner when it takes the object: not past its share of objects, and the refusal
/// changes nothing. A MOVE asks for no room in it.
/// Mutant `memobj-gift-past-share`.
#[test]
fn full_share_refuses_the_map() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let (cap_a, r) = create(A);
    let share: Vec<u32> = (0..MAX_MEMOBJS_PER_DOMAIN).map(|_| memobj_create_ref(B, 1, MemPerms::ReadWrite).unwrap()).collect();
    let cap_b = transfer(A, B, cap_a, false, None).expect("the MOVE does not ask");
    assert_eq!(acquire(B, cap_b).err(), Some(MemObjError::Quota), "B owns its share of objects");
    assert_eq!((memobj_owner(LAYOUT.idx(r)), refs(LAYOUT.idx(r))), (holder_key(A), Some(1)));
    assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_borrowed(B)), (1, 0));
    assert_eq!(memobj_release_ref(B, share[0]), Ok(()));
    assert!(acquire(B, cap_b).is_ok());
    memobj_release_all(B);
}

/// **Canary** `memobj-share-no-narrow-canary`: an attenuated copy resolves as
/// writable; "a READ share maps writable" fails.
#[test]
fn a_share_is_attenuated_and_charges_nobody_twice() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap_a = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    // The share keeps DELEGATE so the refusal below is the rights check,
    // not a missing TRANSFER.
    let view = CapPerms::READ.union(CapPerms::MAP).union(CapPerms::DELEGATE);
    let ro_b = transfer(A, B, cap_a, true, Some(view)).expect("share READ|MAP");
    let grant = cap_store::with_table(B, |t| memobj_resolve_map(t, ro_b, MAP_OP)).unwrap().expect("resolves");
    assert!(!grant.writable, "a READ share maps writable");
    assert_eq!(grant.desc.perms, MemPerms::ReadWrite, "the object is still writable for its owner");
    let own = cap_store::with_table(A, |t| memobj_resolve_map(t, cap_a, MAP_OP)).unwrap().expect("resolves");
    assert!(own.writable);
    assert!(transfer(A, C, cap_a, true, Some(CapPerms::RW)).is_ok(), "equal rights are fine");
    let again = transfer(B, C, ro_b, true, Some(CapPerms::WRITE));
    assert_eq!(again.err(), Some(CapError::MissingPerms), "a share cannot raise rights");
    assert_eq!(azos_sched::shim_charged(A), 2, "the object is charged once, to its holder");
    assert_eq!(azos_sched::shim_charged(B), 0);
    assert!(cap_store::get(A, cap_a, CapPerms::READ).is_ok(), "the sender keeps its capability");
    // Revoking the sender's capability takes the share with it (the warrant tree).
    cap_store::revoke(A, cap_a);
    assert!(cap_store::get(B, ro_b, CapPerms::READ).is_err(), "the share is a child of the sender's warrant");
}

/// **Canary.** Resolve the map with `READ` alone (`memobj_resolve_map`): the
/// `MissingPerms` assertions read `Ok(_)`.
#[test]
fn a_map_needs_map_and_read_does_not_give_it() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap_a = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let held = cap_store::with_table(A, |t| t.peek_raw(cap_a.raw())).unwrap().expect("held").1;
    assert!(held.contains(CapPerms::RW.union(CapPerms::MAP)), "the creator maps its own region");
    assert!(held.contains(CapPerms::DELEGATE), "and may share or gift it");
    let map = |who: u32, cap: Cap<Shm>| cap_store::with_table(who, |t| memobj_resolve_map(t, cap, MAP_OP)).unwrap();

    let no_map = transfer(A, B, cap_a, true, Some(CapPerms::RW)).expect("share RW");
    assert_eq!(map(B, no_map), Err(MemObjError::Cap(CapError::MissingPerms)), "RW is no window");
    assert_eq!(cap_store::get(B, no_map, CapPerms::READ).map(|_| ()), Ok(()), "READ still resolves");
    // The window is how the region is read, so MAP alone is not a map.
    let map_only = transfer(A, C, cap_a, true, Some(CapPerms::MAP)).expect("share MAP");
    assert_eq!(map(C, map_only), Err(MemObjError::Cap(CapError::MissingPerms)), "MAP alone reads nothing");
    let view = transfer(A, B, cap_a, true, Some(CapPerms::READ.union(CapPerms::MAP))).expect("share READ|MAP");
    let g = map(B, view).expect("READ|MAP maps");
    assert!(!g.writable, "without WRITE the window is read-only");
    let rw = transfer(A, C, cap_a, true, Some(CapPerms::RW.union(CapPerms::MAP))).expect("share RW|MAP");
    assert!(map(C, rw).expect("RW|MAP maps").writable);
}

/// **Canary** `memobj-protect-max-canary`: "protect raised past the map's
/// rights" fails.
#[test]
fn protect_never_goes_past_what_the_map_was_allowed() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    assert_eq!(memobj_acquire_ref(B, r).map(|_| ()), Ok(()));
    // B mapped read-only: the access its capability allowed.
    assert_eq!(memobj_note_mapping_ref(B, r, sp(0xB000), VA, 1, MapAccess::RO), Ok(true));
    let raised = memobj_protect_ref(B, r, true);
    assert_eq!(raised, Err(MemObjError::Cap(CapError::MissingPerms)), "protect raised past the map's rights");
    assert!(PROTECTS.lock().unwrap().is_empty(), "and no PTE changed");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA + 0x10_0000, 1, MapAccess::RW), Ok(true));
    assert_eq!(memobj_protect_ref(A, r, false), Ok(()));
    assert_eq!(memobj_protect_ref(A, r, true), Ok(()));
    assert_eq!(PROTECTS.lock().unwrap().len(), 2);
}

/// Move `cap` of `from` to `to` as the reply `to` asked for does.
fn answer(from: u32, to: u32, cap: Cap<Shm>) -> Result<Cap<Shm>, CapError> {
    let x = cap_store::CapXfer { asked: true, ..cap_store::CapXfer::new(cap.raw(), false) };
    let mut out = [crate::cap::CAP_NULL; 1];
    cap_store::move_caps(from, to, &[x], false, &mut out)?;
    Ok(Cap::<Shm>::from_raw(out[0]))
}

/// **A client that asks again and again and never maps what it gets does not drain the server.** Each region a reply moves is the
/// client's at once, in its own account; when that is full the reply is refused to the server, which keeps the region, its
/// capability and its mapping, and serves the others with it.
/// Mutants `memobj-reply-not-taken`, `memobj-reply-refusal-keeps-loan`, `cap-reply-not-asked`.
#[test]
fn hoarding_client_pays_itself() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_limit(A, 1);
    azos_sched::shim_set_borrow_limit(B, 2 * payer::cost(1) + 1);
    let paid = || (azos_sched::shim_charged(A), azos_sched::shim_borrowed(B));
    let mut hoard = Vec::new();
    for k in 1..=2 {
        let (cap, r) = create(A);
        hoard.push(answer(A, B, cap).expect("the client has room"));
        assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), ((0, k * payer::cost(1)), holder_key(B)), "region {k}");
    }
    let (cap, r) = created_and_mapped_by_a(1);
    assert_eq!(answer(A, B, cap).err(), Some(CapError::OverQuota));
    assert_eq!((paid(), memobj_owner(LAYOUT.idx(r))), ((1, 2 * payer::cost(1)), holder_key(A)), "nothing moved");
    assert!(UNMAPS.lock().unwrap().is_empty(), "the server reads it still");
    answer(A, C, cap).expect("another client gets it, by the same handle");
    assert_eq!((paid().0, azos_sched::shim_borrowed(C)), (0, payer::cost(1)));
    assert!(acquire(B, hoard[0]).is_ok(), "a map adds nothing");
    assert_eq!(paid(), (0, 2 * payer::cost(1)));
    azos_sched::shim_set_borrow_limit(B, 0);
    azos_sched::shim_set_limit(A, 0);
    [B, C].map(memobj_release_all);
    assert_eq!((paid(), azos_sched::shim_borrowed(C)), ((0, 0), 0));
}

/// A reply whose call is over comes back: the server has its region again, in its own account and not in that of the caller that
/// is gone. With no room for it there, the region goes, as any capability that cannot come back.
/// Mutant `cap-undo-forgets-asked`.
#[test]
fn undone_reply_leaves_no_loan() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    for (limit, lost) in [(0, 0), (1, 1)] {
        let (cap, r) = create(A);
        let x = cap_store::CapXfer { asked: true, ..cap_store::CapXfer::new(cap.raw(), false) };
        let got = answer(A, B, cap).expect("moved");
        azos_sched::shim_set_borrow_limit(A, limit);
        let mut back = [crate::cap::CAP_NULL; 1];
        assert_eq!(cap_store::undo_move_caps(A, B, &[x], &[got.raw()], &mut back), lost);
        let kept = lost == 0;
        let borrows = [A, B].map(azos_sched::shim_borrowed);
        assert_eq!((borrows, refs(LAYOUT.idx(r))), ([if kept { payer::cost(1) } else { 0 }, 0], kept.then_some(1)), "limit {limit}");
        azos_sched::shim_set_borrow_limit(A, 0);
        if kept {
            assert_eq!(release(A, Cap::from_raw(back[0])), Ok(()));
        }
    }
    assert_eq!([A, B].map(azos_sched::shim_borrowed), [0, 0]);
}

/// A bad frame is found in any hold of the walk, with every object that shares it, and a frame of nobody finds none.
#[test]
fn bad_frame_finds_every_holder() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let page = azos_arch::PAGE_SIZE;
    let (whole, base) = memobj_create_kernel(130, &MemSpec::contig(MemPerms::ReadOnly, false)).expect("kernel object");
    let view = memobj_create_kernel_view(whole, 64, 1, MemPerms::ReadOnly).expect("a view of page 64");
    let holders = |phys: usize| {
        let (found, n) = memobj_holding_frame(phys);
        found[..n].to_vec()
    };
    for i in [0, 63, 65, 128, 129] {
        assert_eq!(holders(base + i * page + 8), [whole], "page {i}");
    }
    let mut both = holders(base + 64 * page);
    both.sort_unstable();
    let mut expected = [whole, view];
    expected.sort_unstable();
    assert_eq!(both, expected, "the object and its view");
    assert!(holders(base + 130 * page).is_empty(), "the frame after the object");
}

static LET_IN: AtomicU32 = AtomicU32::new(0);

/// A walk for a bad frame looks at 64 pages in one hold of the table's lock, and between two holds others get it.
/// Mutant `memobj-bad-frame-one-hold`: an object is looked at whole in one hold.
#[test]
fn bad_frame_walk_lets_go() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let (obj, base) = memobj_create_kernel(65, &MemSpec::contig(MemPerms::ReadOnly, false)).expect("kernel object");
    for (page, let_in) in [(63, 0), (64, 1)] {
        LET_IN.store(0, Ordering::Relaxed);
        *super::super::share::LET_GO.lock() = Some(|| LET_IN.store(MEMOBJS.try_lock().is_some().into(), Ordering::Relaxed));
        let (found, n) = memobj_holding_frame(base + page * azos_arch::PAGE_SIZE);
        *super::super::share::LET_GO.lock() = None;
        assert_eq!((&found[..n], LET_IN.load(Ordering::Relaxed)), (&[obj][..], let_in), "page {page}");
    }
}
