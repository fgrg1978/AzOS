// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's words, spans and write holds.

use super::*;

/// **Canary (by hand).** In `memobj_with_word_ref`, `drop(regions)`
/// before calling `f`: red on "the region table was unlocked during the load".
#[test]
fn the_notify_word_is_loaded_with_the_region_table_locked() {
    let _g = setup();
    let (_cap, r) = create(A);
    let phys = memobj_page_phys_ref(r, 0).unwrap().unwrap();
    let w = azos_mm::addr::phys_to_virt(phys) + 8;
    unsafe { (*(w as *const AtomicU32)).store(0x5eed_f00d, Ordering::Release) };
    let (v, unlocked) = memobj_with_word_ref(r, 8, |word| {
        (word.load(Ordering::Acquire), __memobj_table_unlocked_for_tests())
    })
    .expect("a live reference")
    .expect("offset 8 is inside the region");
    assert_eq!(v, 0x5eed_f00d, "the word was not read through the region's page");
    assert!(!unlocked, "the region table was unlocked during the load");
    assert!(__memobj_table_unlocked_for_tests(), "the lock outlived the call");
    let page = azos_arch::PAGE_SIZE;
    assert_eq!(memobj_with_word_ref(r, page, |w| w.load(Ordering::Acquire)), Ok(None));
    assert_eq!(memobj_with_word_ref(r, 6, |w| w.load(Ordering::Acquire)), Ok(None));
}

/// **Canary (by hand).** Drop the `cow_shared` test: the shared region
/// hands out its address. Drop the contiguity loop: the broken region does.
#[test]
fn a_span_is_the_regions_own_memory_under_the_lock_and_only_when_whole() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (cap, r) = create(A);
    let phys = memobj_page_phys_ref(r, 0).unwrap().unwrap();
    let (base, unlocked) = memobj_with_span_ref(r, 64, |map| {
        unsafe { *(map.base() as *mut u8) = 0x5a };
        (map.base(), __memobj_table_unlocked_for_tests())
    })
    .expect("live")
    .expect("one page, read-write, whole");
    assert_eq!(base, azos_mm::addr::phys_to_virt(phys), "not the region's first frame");
    assert!(!unlocked, "the region table was unlocked during the closure");
    assert_eq!(unsafe { *(base as *const u8) }, 0x5a);
    assert_eq!(memobj_with_span_ref(r, page + 1, |_| ()), Ok(None), "longer than the region");
    assert_eq!(memobj_with_span_ref(r, 0, |_| ()), Ok(None), "an empty span names nothing");

    let set = |f: &dyn Fn(&mut MemObj)| {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        f(&mut regions[i]);
    };
    set(&|o| o.pages.put(Mark::Cow, 0, true));
    assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Ok(None), "a frame a clone shares");
    set(&|o| o.pages.put(Mark::Cow, 0, false));
    set(&|o| o.perms = MemPerms::ReadOnly);
    assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Ok(None), "a read-only region");
    set(&|o| o.perms = MemPerms::ReadWrite);
    set(&|o| o.attrs = ATTR_NO_KERNEL_MAP);
    assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Ok(None), "an object the kernel does not map");
    set(&|o| o.attrs = 0);
    assert_eq!(memobj_with_span_ref(r, 8, |_| ()).map(|o| o.is_some()), Ok(true), "back to whole");

    // Two pages, the second not the frame after the first.
    let two = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).expect("two pages");
    let r2 = cap_store::get(A, two, CapPerms::READ).expect("resolves");
    let fix = |delta: usize| {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r2).unwrap();
        let first = regions[i].frame(0).unwrap();
        regions[i].set_frame(1, first + page + delta);
    };
    fix(0);
    assert!(memobj_with_span_ref(r2, 2 * page, |_| ()).unwrap().is_some(), "contiguous frames");
    let kept = {
        let regions = MEMOBJS.lock();
        regions[live_index(&regions, r2).unwrap()].frame(1).unwrap()
    };
    fix(page);
    assert_eq!(memobj_with_span_ref(r2, 2 * page, |_| ()), Ok(None), "frames that are not contiguous");
    assert!(memobj_with_span_ref(r2, page, |_| ()).unwrap().is_some(), "the first page alone still is");
    {
        // Put the real frame back so the release frees what was allocated.
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r2).unwrap();
        regions[i].set_frame(1, kept);
    }

    cap_store::with_table(A, |t| memobj_release_cap(A, t, cap)).expect("a live tid").expect("released");
    assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Err(STALE), "a released region is never an address");
}

#[test]
fn the_notify_word_is_the_word_the_mapping_shows_on_every_page() {
    let _g = setup();
    const PAGES: usize = 3;
    const VA: usize = 0x4000_0000;
    let page = azos_arch::PAGE_SIZE;
    let cap = memobj_create_cap(A, PAGES, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
    let r = cap_store::get(A, cap, CapPerms::READ).expect("a fresh capability resolves");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(0x1000), VA, PAGES, MapAccess::RW), Ok(true));
    let mut tag = 0x5100_0000u32;
    for p in 0..PAGES {
        for off in [p * page, p * page + page / 2 + 4, p * page + page - 4] {
            tag += 1;
            assert_eq!(memobj_resolve_mapped(A, VA + off), Some((r, off)));
            assert_eq!(memobj_with_mapped_word(A, VA + off, true, |_, _, w| w.store(tag, Ordering::Release)), Ok(Some(())));
            let v = memobj_with_word_ref(r, off, |word| word.load(Ordering::Acquire));
            assert_eq!(v, Ok(Some(tag)), "offset {off:#x}: the notify word is not the mapped word");
        }
    }
    assert_eq!(memobj_with_word_ref(r, PAGES * page, |w| w.load(Ordering::Acquire)), Ok(None));
    assert_eq!(memobj_resolve_mapped(A, VA + PAGES * page), None);
    assert_eq!(memobj_with_mapped_word(A, VA + PAGES * page, false, |_, _, w| w.load(Ordering::Acquire)), Ok(None));
}

/// **Canary (by hand).** `map_off` ignored in `mapped_word_locked`, or in
/// `maps_page`: red.
#[test]
fn a_mapping_that_starts_inside_the_object_is_found_from_its_own_page() {
    let _g = setup();
    let _h = Hooks::install();
    const VA: usize = 0x4000_0000;
    const ROOT: usize = 0xA000;
    let page = azos_arch::PAGE_SIZE;
    let cap = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
    let r = cap_store::get(A, cap, CapPerms::READ).expect("a fresh capability resolves");
    assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT), VA, 2, 2, MapAccess::RW), Ok(true));
    assert_eq!(memobj_resolve_mapped(A, VA), Some((r, 2 * page)));
    assert_eq!(memobj_resolve_mapped(A, VA + page + 8), Some((r, 3 * page + 8)));
    assert_eq!(memobj_resolve_mapped(A, VA + 2 * page), None, "past the mapping");
    assert_eq!(memobj_resolve_mapped(A, VA - page), None, "before it");
    assert_eq!(memobj_mapping_of_ref(A, r), Ok(Some((VA, 2))));

    let regions = MEMOBJS.lock();
    let region = &regions[LAYOUT.idx(r) as usize];
    UNMAPS.lock().unwrap().clear();
    assert_eq!(unmap_frame_in(region, 0), 0, "page 0 is not mapped");
    assert_eq!(unmap_frame_in(region, 1), 0, "nor page 1");
    assert_eq!(unmap_frame_in(region, 3), 1);
    assert_eq!(UNMAPS.lock().unwrap().as_slice(), &[(ROOT, VA + page, 1)], "page 3 is the mapping's second");
    assert!(writable_mapped(region, 2) && writable_mapped(region, 3));
    assert!(!writable_mapped(region, 1) && !writable_mapped(region, 0));
}

/// Both split a region offset on `azos_arch::PAGE_SIZE` and mask the page
/// index after the bounds check (Spectre v1; a speculative load is invisible
/// here, so the mask is asserted in the source).
/// **Canary.** Delete the `array_index_nospec` line from
/// `memobj_with_word_ref`: red, naming it.
#[test]
fn no_fixed_page_size_in_the_offset_split() {
    const SRC: &str = include_str!("../word.rs");
    let body = |name: &str| {
        let start = SRC.find(&format!("fn {name}")).unwrap_or_else(|| panic!("{name} not found"));
        let end = start + SRC[start..].find("\n}\n").expect("end of fn");
        &SRC[start..end]
    };
    for name in ["memobj_with_word_ref", "mapped_word_locked"] {
        let b = body(name);
        assert!(b.contains("azos_arch::PAGE_SIZE"), "{name} does not take the build's granule");
        for fixed in ["4096", "0x1000", "16384", "65536"] {
            assert!(!b.contains(fixed), "{name} splits the offset with a fixed {fixed}");
        }
        let mask = b.find("nospec::array_index_nospec(")
            .unwrap_or_else(|| panic!("{name} indexes the slots without the Spectre v1 mask"));
        let load = b.find(".frame(").expect("frame load");
        assert!(mask < load, "{name} masks after its frame load");
    }
}

/// Canary `memobj-resolve-stale-canary`: a new mapping does not move
/// `map_epoch`, so a cached gap keeps answering "no mapping" over it: red.
#[test]
fn the_resolve_cache_answers_what_the_scan_answers() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    // A's cache entry, another process.
    const D: u32 = A + RESOLVE_WAYS as u32;
    let tids = [A, B, D];
    let base = |k: usize| 0x4000_0000 + k * 16 * page;
    let make = || {
        let r = memobj_create_ref(A, 3, MemPerms::ReadWrite).expect("create");
        for t in [B, D] {
            memobj_acquire_ref(t, r).expect("acquire");
        }
        r
    };
    let mut regs = [make(), make(), make()];
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut rnd = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let (mut hits, mut misses) = (0, 0);
    for step in 0..4000 {
        let t = tids[rnd(3)];
        let k = rnd(3);
        match rnd(8) {
            0 | 1 => {
                let _ = memobj_note_mapping_ref(t, regs[k], sp(0x1000), base(k) + rnd(3) * page, 1 + rnd(3), MapAccess::RW);
            }
            2 => {
                let _ = memobj_take_mapping_ref(t, regs[k]);
            }
            3 => {
                for t in tids {
                    let _ = memobj_take_mapping_ref(t, regs[k]);
                    while memobj_release_ref(t, regs[k]).is_ok() {}
                }
                regs[k] = make();
            }
            _ => {}
        }
        for _ in 0..4 {
            let q = tids[rnd(3)];
            // Mostly around one region's window (a page each side), else anywhere.
            let va = if rnd(4) != 0 {
                base(rnd(3)) - page + rnd(6 * page / 4) * 4
            } else {
                base(0) - 2 * page + rnd(52 * page / 4) * 4
            };
            let want = resolve_by_scan(q, va);
            assert_eq!(memobj_resolve_mapped(q, va), want, "step {step}: tid {q} at {va:#x}");
            if want.is_some() { hits += 1 } else { misses += 1 }
        }
    }
    // The walk reaches both answers often (not a vacuous run).
    assert!(hits > 700 && misses > 7000, "{hits} mapped answers, {misses} unmapped");
}

/// Canary `memobj-map-unrecorded-canary`: red.
#[test]
fn a_failed_map_and_a_kernel_pin_keep_the_frames_where_they_are() {
    let _g = setup();
    let frame = |r| memobj_page_phys_ref(r, 0).unwrap().unwrap();
    let shared = |r| memobj_describe_ref(r).unwrap().cow_shared != 0;

    let failed = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let earlier = memobj_clone(A, failed, A, MemPerms::ReadOnly).expect("clone");
    let f = frame(failed);
    let mut pages = [0usize; 1];
    assert_eq!(memobj_map_begin_ref(A, failed, false, &mut pages), Ok(()));
    memobj_map_abandon_ref(A, failed);
    assert_eq!(memobj_cow_break_all(failed), Err(MemObjError::Busy), "a break under a failed map's leaves");
    assert_eq!(frame(failed), f);
    assert_eq!(memobj_release_ref(A, earlier), Ok(()));

    let buffer = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let earlier = memobj_clone(A, buffer, A, MemPerms::ReadOnly).expect("clone");
    let f = frame(buffer);
    let mut addrs = [0usize; 1];
    assert_eq!(memobj_frames_pin(buffer, &mut addrs), Err(MemObjError::Busy), "addresses of frames a clone shares");
    assert_eq!(memobj_cow_break_all(buffer), Ok(()));
    assert_ne!(frame(buffer), f);
    assert_eq!(memobj_frames_pin(buffer, &mut addrs), Ok(1), "after the break the frames are its own");
    assert_eq!(memobj_cow_break_all(buffer), Ok(()), "nothing is shared any more");
    assert_eq!(memobj_release_ref(A, earlier), Ok(()));
    memobj_frames_unpin(buffer);

    let pinned = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_frames_pin(pinned, &mut addrs), Ok(1));
    let c = memobj_clone(A, pinned, A, MemPerms::ReadOnly).expect("clone");
    assert!(!shared(pinned), "a clone shared frames the kernel may write");
    assert_ne!(frame(c), frame(pinned));
    memobj_frames_unpin(pinned);
}

/// Canary `memobj-write-first-frame-canary` (page `k` is the first frame plus
/// `k` pages): red.
#[test]
fn a_write_hold_addresses_scattered_frames_and_outlives_its_owner() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let r = memobj_create_ref(A, 3, MemPerms::ReadWrite).expect("create");
    __memobj_swap_pages_for_tests(r, 0, 2);
    let want: [usize; 3] = core::array::from_fn(|k| crate::addr::phys_to_virt(memobj_page_phys_ref(r, k).unwrap().unwrap()));
    assert_ne!(want[1], want[0] + page, "the frames are not in order");
    let mut out = [0usize; 4];
    assert_eq!(memobj_write_pin(r, 2 * page + 10, &mut out), Ok(Some(3)), "a partial last page counts whole");
    assert_eq!(out[..3], want);
    assert!(__memobj_table_unlocked_for_tests(), "the table is free while the kernel writes");
    let before = azos_mm::shim_pages_in_use();
    assert_eq!(memobj_release_ref(A, r), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), before, "the hold keeps the frames the owner let go of");
    memobj_frames_unpin(r);
    assert_eq!(azos_mm::shim_pages_in_use(), 0, "and gives them back");
}

/// Canary: drop the `Paged` test in `memobj_write_pin`: red.
#[test]
fn a_write_hold_refuses_what_the_kernel_must_not_write_and_holds_nothing() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let mut out = [0usize; 2];
    let ro = memobj_create_ref(A, 1, MemPerms::ReadOnly).expect("create");
    assert_eq!(memobj_write_pin(ro, 1, &mut out), Ok(None), "read-only");
    let rw = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_write_pin(rw, 3 * page, &mut [0usize; 4]), Ok(None), "longer than the object");
    assert_eq!(memobj_write_pin(rw, 0, &mut out), Ok(None), "nothing to write");
    assert_eq!(memobj_write_pin(rw, 2 * page, &mut out[..1]), Ok(None), "more pages than room");
    let hidden = memobj_create_spec(A, 1, &MemSpec { attrs: ATTR_NO_KERNEL_MAP, ..MemSpec::anon(MemPerms::ReadWrite) }).expect("create");
    assert_eq!(memobj_write_pin(hidden, 1, &mut out), Ok(None), "hidden from the kernel");
    let clone = memobj_clone(A, rw, A, MemPerms::ReadOnly).expect("clone");
    assert_eq!(memobj_write_pin(rw, 1, &mut out), Ok(None), "shares a frame with a clone");
    assert_eq!(memobj_release_ref(A, clone), Ok(()));
    let cached = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    let set_kind = |kind| {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, cached).unwrap();
        regions[i].kind = kind;
    };
    set_kind(MemKind::Paged);
    assert_eq!(memobj_write_pin(cached, 1, &mut out), Ok(None), "a page cache's");
    set_kind(MemKind::Anon);
    assert_eq!(memobj_release_ref(A, cached), Ok(()));
    let holed = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, holed).unwrap();
        regions[i].clear_frame(0);
    }
    assert_eq!(memobj_write_pin(holed, 1, &mut out), Ok(None), "a page with no frame");
    for r in [ro, rw, hidden] {
        assert_eq!(memobj_release_ref(A, r), Ok(()));
    }
    assert_eq!(memobj_write_pin(rw, 1, &mut out), Err(MemObjError::Cap(CapError::Stale)), "a released object");
}

/// Canary `memobj-resolve-one-answer-canary`: one answer a process: red.
#[test]
fn a_process_alternating_a_shm_word_and_a_private_word_keeps_both_answers() {
    let _g = setup();
    const VA: usize = 0x4000_0000;
    const PRIVATE: usize = VA + 0x10_0000;
    let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
    let kept = |want_hit: bool| {
        MEMOBJS.lock_irqsave().resolved.iter().flatten().any(|e| e.key == holder_key(A).unwrap() && e.hit.is_some() == want_hit)
    };
    for _ in 0..2 {
        assert!(memobj_resolve_mapped(A, VA).is_some());
        assert_eq!(memobj_resolve_mapped(A, PRIVATE), None);
        assert!(kept(true), "the private word's answer evicted the shm word's");
        assert!(kept(false), "no answer for the private word was kept");
    }
    // Both stay correct: the gap answer still yields to a new mapping.
    let r2 = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, r2, sp(0x1000), PRIVATE, 1, MapAccess::RW), Ok(true));
    assert!(memobj_resolve_mapped(A, PRIVATE).is_some(), "a cached gap answered over a new mapping");
    assert!(memobj_resolve_mapped(A, VA).is_some());
}

/// Fails when the table is sized or indexed by a literal instead of
/// `MEMOBJ_RESOLVE_WAYS`.
#[test]
fn the_resolve_cache_keeps_one_process_per_kconfig_way() {
    let _g = setup();
    let ways = azos_limits::MEMOBJ_RESOLVE_WAYS as u32;
    // Outside every mapping: each answer fills its process's entry.
    const VA: usize = 0x4000_0000;
    let kept = |t: u32| MEMOBJS.lock().resolved.iter().flatten().any(|e| e.key == holder_key(t).unwrap());
    for t in A..A + ways {
        assert_eq!(memobj_resolve_mapped(t, VA), None);
    }
    assert!((A..A + ways).all(kept), "{ways} processes did not keep {ways} entries");
    assert_eq!(memobj_resolve_mapped(A + ways, VA), None);
    assert!(kept(A + ways), "the process past the last way kept no entry");
    assert!(!kept(A), "process {A} kept its entry past {ways} ways: the cache is wider than Kconfig says");
}

#[test]
fn a_mapped_word_is_written_only_through_a_writable_mapping() {
    let _g = setup();
    const VA: usize = 0x4000_0000;
    let store = |va: usize| memobj_with_mapped_word(A, va, true, |_, _, w| w.store(7, Ordering::Release)).ok().flatten();
    let load = |va: usize| memobj_with_mapped_word(A, va, false, |_, _, w| w.load(Ordering::Acquire)).ok().flatten();

    let rw = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, rw, sp(0x1000), VA, 1, MapAccess::RO), Ok(true));
    assert_eq!(store(VA), None, "a read-only mapping is written");
    assert_eq!(load(VA), Some(0));
    assert_eq!(memobj_take_mapping_ref(A, rw), Ok(Some((VA, 1))));
    assert_eq!(memobj_note_mapping_ref(A, rw, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
    assert_eq!(store(VA), Some(()));
    assert_eq!(load(VA), Some(7));
    assert_eq!(store(VA + 2), None, "a misaligned word");
    assert_eq!(memobj_take_mapping_ref(A, rw), Ok(Some((VA, 1))));

    let ro = memobj_create_ref(A, 1, MemPerms::ReadOnly).expect("create");
    assert_eq!(memobj_note_mapping_ref(A, ro, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
    assert_eq!(store(VA), None, "a read-only object is written");
    assert_eq!(load(VA), Some(0));
    assert_eq!(memobj_take_mapping_ref(A, ro), Ok(Some((VA, 1))));

    let _clone = memobj_clone(A, rw, A, MemPerms::ReadWrite).expect("clone");
    assert_ne!(memobj_describe_ref(rw).expect("live").cow_shared, 0, "the clone shares the frame");
    assert_eq!(memobj_note_mapping_ref(A, rw, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
    assert_eq!(store(VA), None, "a page a clone shares is written");
    assert_eq!(load(VA), Some(7));
}
