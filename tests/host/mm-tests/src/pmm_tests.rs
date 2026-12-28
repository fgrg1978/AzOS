// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The page allocator over a leaked host arena. A singleton, so these hold `PMM_SERIAL`.
//! Only the refill counter test enables the simulated hart cache.

use super::{addr::PhysAddr, frame::*, pmm};
use azos_arch::mmu::PAGE_SIZE;
use azos_common::error::KernelError;

mod claim_rollback;
mod heap_free;
mod owner_tests;
mod retire_tests;

const MEGA: usize = 2 * 1024 * 1024;
/// Frames of the main arena: 4 MiB.
const PAGES: usize = 1024;
const SIZE: usize = PAGES * PAGE_SIZE;
/// Frames the descriptor array (and with `page-owner` the site table) takes at its start.
const ARRAY: usize = super::frame::table_bytes(PAGES) / PAGE_SIZE;

fn serial() -> std::sync::MutexGuard<'static, ()> {
    super::PMM_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A real, 2 MiB-aligned arena of `bytes`, leaked: the allocator zeroes and
/// writes descriptors through the physical addresses it is given, which on a
/// host must be memory this process owns.
fn leak_arena(bytes: usize) -> usize {
    let raw = vec![0u8; bytes + MEGA].leak();
    (raw.as_ptr() as usize + MEGA - 1) & !(MEGA - 1)
}

fn arena_base() -> usize {
    use std::sync::OnceLock;
    static BASE: OnceLock<usize> = OnceLock::new();
    *BASE.get_or_init(|| leak_arena(SIZE))
}

/// Reserve the first `n` pages (the kernel image); the descriptor array
/// follows them.
fn init(reserved_pages: usize) {
    let base = arena_base();
    assert!(pmm::init(base, SIZE, base + reserved_pages * PAGE_SIZE));
}

fn first_free(reserved_pages: usize) -> usize {
    arena_base() + (reserved_pages + ARRAY) * PAGE_SIZE
}

/// Take every page, then give back `holes` (arena page indexes).
fn drained_with_holes(holes: &[usize]) -> usize {
    init(0);
    let base = arena_base();
    while pmm::alloc_page().is_ok() {}
    assert_eq!(pmm::free_pages(), 0);
    for &h in holes {
        pmm::try_free_page(PhysAddr::new(base + h * PAGE_SIZE)).expect("a drained page frees");
    }
    base
}

#[cfg(not(feature = "pmm-counters"))]
#[test]
fn disabled_counters_return_none() {
    assert!(pmm::counters().is_none());
}

#[cfg(feature = "pmm-counters")]
#[test]
fn pcp_miss_per_refill_batch() {
    let _g = serial();
    let batch = azos_limits::PMM_PCP_BATCH as usize;
    // One full batch followed by a one-frame refill, then an empty buddy.
    init(PAGES - ARRAY - batch - 1);
    pmm::enable_cpu_caches();
    let before = pmm::counters().unwrap();
    for _ in 0..batch {
        assert!(pmm::alloc_page().is_ok());
        assert_eq!(pmm::counters().unwrap().pcp_miss.wrapping_sub(before.pcp_miss), 1);
    }
    assert!(pmm::alloc_page().is_ok());
    assert_eq!(pmm::counters().unwrap().pcp_miss.wrapping_sub(before.pcp_miss), 2);
    assert!(pmm::alloc_page().is_err());
    let after = pmm::counters().unwrap();
    assert_eq!(after.pcp_miss.wrapping_sub(before.pcp_miss), 3);
    assert_eq!(after.buddy_spin, before.buddy_spin);
    init(0);
}

/// A CPU that stops gives its cached frames back and takes none until it starts again.
/// **Canary** `cpu-cache-kept-canary`: the cache stays full.
#[cfg(feature = "pmm-counters")]
#[test]
fn stopped_cpu_keeps_no_frame() {
    let _g = serial();
    init(0);
    pmm::enable_cpu_caches();
    let pages: Vec<_> = (0..4).map(|_| pmm::alloc_page().unwrap()).collect();
    for p in pages {
        pmm::free_page(p);
    }
    assert!(pmm::cached_frames() > 0, "frames freed on this CPU wait in its cache");
    pmm::cpu_cache_stop();
    assert_eq!(pmm::cached_frames(), 0, "the stopped CPU's cache is empty");
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    assert_eq!(pmm::cached_frames(), 0, "and takes nothing while stopped");
    pmm::cpu_cache_start();
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    assert!(pmm::cached_frames() > 0, "started again, it caches");
}

/// A CPU gives its cached frames back when another asks for them, once, and goes on caching.
/// Mutant `asked-cache-kept`.
#[cfg(feature = "pmm-counters")]
#[test]
fn asked_cpu_gives_frames_back() {
    let _g = serial();
    init(0);
    pmm::enable_cpu_caches();
    let fill = || pmm::free_page(pmm::alloc_page().unwrap());
    fill();
    pmm::serve_cache_want();
    assert!(pmm::cached_frames() > 0, "nobody asked");
    let free = pmm::free_pages();
    pmm::want_cache(0);
    assert!(pmm::cache_wanted(0));
    pmm::serve_cache_want();
    assert_eq!((pmm::cached_frames(), pmm::free_pages()), (0, free), "every frame is on the lists");
    assert!(!pmm::cache_wanted(0));
    fill();
    pmm::serve_cache_want();
    assert!(pmm::cached_frames() > 0, "one request, one time");
    init(0);
}

#[cfg(feature = "pmm-counters")]
#[test]
fn buddy_spins_sum_waits() {
    let _g = serial();
    init(0);
    let before = pmm::counters().unwrap();
    azos_sync::set_next_lock_spins(7);
    let block = pmm::alloc(1, pmm::ANY_COLOUR, pmm::ANY_NODE).unwrap();
    azos_sync::set_next_lock_spins(3);
    pmm::free(block, 1);
    let after = pmm::counters().unwrap();
    assert_eq!(after.buddy_spin.wrapping_sub(before.buddy_spin), 10);
    assert_eq!(after.pcp_miss, before.pcp_miss);
}

/// The image and the descriptor array are reserved, and the accounting
/// closes exactly, not approximately.
#[test]
fn init_reserves_exactly_the_kernel_pages_and_the_descriptor_array() {
    let _g = serial();
    init(8);
    assert_eq!(pmm::total_pages(), PAGES);
    assert_eq!(pmm::used_pages(), 8 + ARRAY);
    assert_eq!(pmm::free_pages(), PAGES - 8 - ARRAY);
    assert_eq!(pmm::total_pages(), pmm::used_pages() + pmm::free_pages());
    assert_eq!(pmm::frame_state(arena_base()), Some(F_RESERVED), "the image");
    assert_eq!(pmm::frame_state(arena_base() + (8 + ARRAY - 1) * PAGE_SIZE), Some(F_RESERVED),
               "the array's last page");
    assert_eq!(pmm::frame_state(first_free(8)), Some(F_FREE));
}

#[test]
fn the_descriptors_cover_all_the_ram_not_the_old_ceiling() {
    let _g = serial();
    let pages = (azos_limits::RAM_SIZE + 64) * 1024 * 1024 / PAGE_SIZE;
    let base = leak_arena(pages * PAGE_SIZE);
    assert!(pmm::init(base, pages * PAGE_SIZE, base));
    assert_eq!(pmm::total_pages(), pages, "every frame described");
    let array = table_bytes(pages) / PAGE_SIZE;
    assert_eq!(pmm::free_pages(), pages - array);
    let last = base + (pages - 1) * PAGE_SIZE;
    assert_eq!(pmm::frame_index(last), Some(pages - 1));
    // Drain without zeroing 300 MiB: the highest frame must come out.
    let mut top = 0;
    let mut n = 0;
    while let Some(p) = pmm::alloc(0, pmm::ANY_COLOUR, pmm::ANY_NODE) {
        top = top.max(p.phys());
        n += 1;
    }
    assert_eq!(n, pages - array);
    assert_eq!(top, last, "the last frame of RAM is allocatable");
    assert_eq!(pmm::free_pages(), 0);
}

#[test]
fn every_allocation_is_unique_and_in_range() {
    let _g = serial();
    init(4);
    let mut seen = std::collections::HashSet::new();
    while let Ok(p) = pmm::alloc_page() {
        let a = p.as_usize();
        assert!(seen.insert(a), "page {a:#x} handed out twice");
        assert!(a >= first_free(4), "allocated a reserved page {a:#x}");
        assert!(a < arena_base() + SIZE, "allocated past the arena: {a:#x}");
        assert_eq!(a % PAGE_SIZE, 0);
    }
    assert_eq!(seen.len(), PAGES - 4 - ARRAY);
}

#[test]
fn exhaustion_returns_an_error_rather_than_reusing() {
    let _g = serial();
    init(4);
    while pmm::alloc_page().is_ok() {}
    assert!(pmm::alloc_page().is_err());
    assert_eq!(pmm::free_pages(), 0);
    assert!(pmm::alloc(0, pmm::ANY_COLOUR, pmm::ANY_NODE).is_none());
}

#[test]
fn a_freed_page_is_reusable_and_the_count_returns() {
    let _g = serial();
    init(4);
    let before = pmm::free_pages();
    let p = pmm::alloc_page().expect("arena has free pages");
    assert_eq!(pmm::free_pages(), before - 1);
    assert_eq!(pmm::frame_state(p.as_usize()), Some(F_ALLOCATED));
    pmm::try_free_page(p).expect("a page just allocated must be freeable");
    assert_eq!(pmm::free_pages(), before, "free did not return the page");
    assert_eq!(pmm::frame_state(p.as_usize()), Some(F_FREE));
}

#[test]
fn range_is_free_refuses_a_used_page_and_the_arena_edges() {
    let _g = serial();
    init(4);
    let base = arena_base();
    let f = 4 + ARRAY; // first free page index
    let n = PAGES - f;
    assert!(pmm::range_is_free(base + f * PAGE_SIZE, n * PAGE_SIZE), "the free tail");
    assert!(!pmm::range_is_free(base + (f - 1) * PAGE_SIZE, 2 * PAGE_SIZE), "starts on a reserved page");
    assert!(!pmm::range_is_free(base + f * PAGE_SIZE, (n + 1) * PAGE_SIZE), "one page past the arena");
    assert!(!pmm::range_is_free(base - PAGE_SIZE, PAGE_SIZE), "below the arena");
    pmm::reserve_range(base + 40 * PAGE_SIZE, PAGE_SIZE);
    assert!(!pmm::range_is_free(base + f * PAGE_SIZE, n * PAGE_SIZE), "a used page in the middle");
    assert!(pmm::range_is_free(base + 41 * PAGE_SIZE, 23 * PAGE_SIZE), "the run after it");
    assert!(pmm::range_is_free(base + PAGES * PAGE_SIZE, 0), "an empty range at the end");
}

#[test]
fn freeing_outside_the_arena_is_refused() {
    let _g = serial();
    init(4);
    let base = arena_base();
    for a in [base - PAGE_SIZE, base + SIZE, base + SIZE + 0x10_0000] {
        assert_eq!(pmm::try_free_page(PhysAddr::new(a)), Err(KernelError::InvalidArg), "{a:#x}");
    }
    assert_eq!(pmm::try_free_page(PhysAddr::new(first_free(4) + 1)), Err(KernelError::NotAligned));
}

#[test]
fn a_double_free_is_refused_and_changes_nothing() {
    let _g = serial();
    init(4);
    let p = pmm::alloc_page().unwrap();
    pmm::try_free_page(p).unwrap();
    let free = pmm::free_pages();
    assert_eq!(pmm::try_free_page(p), Err(KernelError::DoubleFree));
    assert_eq!(pmm::free_pages(), free);
    // A frame that was never allocated is free, so also a double free.
    assert_eq!(pmm::try_free_page(PhysAddr::new(first_free(4) + 100 * PAGE_SIZE)),
               Err(KernelError::DoubleFree));
    assert_eq!(pmm::free_pages(), free);
}

#[test]
fn pinned_frames_are_not_freed() {
    let _g = serial();
    init(4);
    let p = pmm::alloc_page().unwrap().as_usize();
    assert!(pmm::is_freeable(p));
    assert!(pmm::set_frame_modifier(p, F_PINNED, true));
    assert_eq!(pmm::frame_state(p), Some(F_ALLOCATED | F_PINNED));
    assert!(!pmm::is_freeable(p));
    assert_eq!(pmm::try_free_page(PhysAddr::new(p)), Err(KernelError::InvalidArg));
    assert!(pmm::set_frame_modifier(p, F_PINNED, false));
    assert!(pmm::set_frame_modifier(p, F_COMPRESSED, true));
    pmm::try_free_page(PhysAddr::new(p)).expect("modifiers other than pinned do not stop a free");
    assert_eq!(pmm::frame_state(p), Some(F_FREE));
    assert!(!pmm::is_freeable(p));
    assert!(!pmm::set_frame_modifier(p, F_PINNED, true), "a free frame cannot be pinned");
    assert!(!pmm::set_frame_modifier(p, F_ALLOCATED, true), "not a modifier");
}

/// Canary `pmm-claim-reserved-canary`: `free` takes the reserved frame back.
#[test]
fn free_refuses_a_reserved_frame() {
    let _g = serial();
    init(4);
    let free = pmm::free_pages();
    let r = first_free(4) + 200 * PAGE_SIZE;
    pmm::reserve_range(r, 2 * PAGE_SIZE);
    assert_eq!(pmm::free_pages(), free - 2);
    assert!(!pmm::is_freeable(r));
    assert_eq!(pmm::try_free_page(PhysAddr::new(r)), Err(KernelError::InvalidArg));
    assert_eq!(pmm::try_free(super::frame::Pfn::from_phys(r), 0), Err(KernelError::InvalidArg));
    assert_eq!(pmm::try_free_run(PhysAddr::new(r), 2), Err(KernelError::InvalidArg));
    assert_eq!(pmm::frame_state(r), Some(F_RESERVED));
    assert_eq!(pmm::frame_state(r + PAGE_SIZE), Some(F_RESERVED), "a refused run puts back what it claimed");
    assert_eq!(pmm::free_pages(), free - 2);
    let bad = pmm::bad_frees().0;
    pmm::release_reserved(PhysAddr::new(r), 2);
    assert_eq!(pmm::bad_frees().0, bad);
    assert_eq!(pmm::free_pages(), free);
    assert_eq!(pmm::frame_state(r), Some(F_FREE));
}

/// The message of the panic `f` raised, or `None` if it returned.
fn panic_of(f: impl FnOnce()) -> Option<String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).err().map(|e| {
        e.downcast_ref::<String>().cloned().unwrap_or_default()
    })
}

/// `PMM_BAD_FREE_HALT` panics after counting; off, the boot goes on.
fn refused(f: impl FnOnce()) {
    match panic_of(f) {
        Some(m) => assert!(azos_limits::PMM_BAD_FREE_HALT && m.starts_with("pmm: bad free"), "{m}"),
        None => assert!(!azos_limits::PMM_BAD_FREE_HALT, "a refused free did not halt"),
    }
}

static ENDED: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// **A refused free of a program's frame ends the program, not the machine.** The frame stays out of the lists and is counted, as
/// any refused free; one in the kernel's books still halts.
/// Mutant `bad-free-program-halts`, with `PMM_BAD_FREE_HALT` on.
#[test]
fn refused_free_ends_the_program() {
    use pmm::Books;
    let _g = serial();
    init(4);
    pmm::set_end_program_hook(|b| ENDED.lock().unwrap().push(b));
    ENDED.lock().unwrap().clear();
    let p = pmm::alloc_page().unwrap();
    pmm::free_page_of(p, Books::Domain(7));
    assert!(ENDED.lock().unwrap().is_empty(), "a free the allocator took");
    let (bad, free) = (pmm::bad_frees().0, pmm::free_pages());
    for key in [7, 8] {
        assert_eq!(panic_of(|| pmm::free_page_of(p, Books::Domain(key))), None, "the machine stopped");
    }
    assert_eq!((pmm::bad_frees().0, pmm::free_pages()), (bad + 2, free));
    let want: &[u32] = if azos_limits::PMM_BAD_FREE_HALT || azos_limits::PMM_BAD_FREE_END_DOMAIN { &[7, 8] } else { &[] };
    assert_eq!(ENDED.lock().unwrap().as_slice(), want);
    refused(|| pmm::free_page_of(p, Books::Kernel));
    assert_eq!([Some(7), Some(0), None].map(Books::of), [Books::Domain(7), Books::Kernel, Books::Kernel]);
    assert_eq!(ENDED.lock().unwrap().len(), want.len(), "the kernel's books end no program");
}

/// **From Hardened (`PMM_BAD_FREE_END_DOMAIN`) a refused free ends the Domain whose books are wrong, `PMM_BAD_FREE_HALT` on or
/// off; below, it is recorded and nothing ends.** The kernel's books halt only with `PMM_BAD_FREE_HALT`.
/// Canary `bad-free-level-ignored-canary`, in the row with `PMM_BAD_FREE_END_DOMAIN=y` and the halt off.
#[test]
fn bad_free_level_ends_domain() {
    use pmm::Books;
    let _g = serial();
    init(4);
    pmm::set_end_program_hook(|b| ENDED.lock().unwrap().push(b));
    ENDED.lock().unwrap().clear();
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    let bad = pmm::bad_frees().0;
    assert_eq!(panic_of(|| pmm::free_page_of(p, Books::Domain(9))), None, "the machine stopped");
    assert_eq!(pmm::bad_frees().0, bad + 1, "a refusal is recorded at every level");
    let ends = azos_limits::PMM_BAD_FREE_HALT || azos_limits::PMM_BAD_FREE_END_DOMAIN;
    let want: &[u32] = if ends { &[9] } else { &[] };
    assert_eq!(ENDED.lock().unwrap().as_slice(), want, "the level decides whether the Domain ends");
    refused(|| pmm::free_page_of(p, Books::Kernel));
    assert_eq!(ENDED.lock().unwrap().as_slice(), want, "the kernel's books end no program");
}

#[test]
fn bad_free_offset_policy() {
    let _g = serial();
    init(4);
    let base = arena_base();
    assert_eq!(pmm::bad_free_offset(base + 7, false), u64::MAX);
    assert_eq!(pmm::bad_free_offset(base + 7, true), 7);
    assert_eq!(pmm::bad_free_offset(base - 1, true), u64::MAX);
    assert_eq!(pmm::bad_free_offset(base + SIZE, true), u64::MAX);
}

#[test]
fn last_refused_offset_follows_policy() {
    let _g = serial();
    init(4);
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    refused(|| pmm::free_page(p));
    let at = (p.as_usize() - arena_base()) as u64;
    let want = azos_limits::PMM_BAD_FREE_RECORD_OFFSET.then_some(at);
    assert_eq!(pmm::last_bad_free_offset(), want);
    let outside = arena_base() + SIZE + PAGE_SIZE;
    refused(|| pmm::free_page(PhysAddr::new(outside)));
    assert_eq!(pmm::last_bad_free_offset(), None, "an unmanaged address has no offset");
}

#[test]
fn bad_free_report_window() {
    let mut reports = pmm::BadFreeWindow::First;
    assert_eq!(reports.admit(1, Some(0)), Some(0));
    assert_eq!(reports.admit(2, Some(2_000_000_000)), None, "first writer is still in the sink");
    reports.published(1, Some(2_000_000_000));
    assert_eq!(reports.admit(3, Some(2_999_999_999)), None);
    assert_eq!(reports.admit(4, Some(3_000_000_000)), Some(2));
    reports.published(4, Some(3_000_000_000));
    assert_eq!(reports.admit(5, Some(4_000_000_000)), Some(0));
}

#[test]
fn bad_free_before_calibration() {
    let mut reports = pmm::BadFreeWindow::First;
    assert_eq!(reports.admit(1, None), Some(0));
    reports.published(1, None);
    assert_eq!(reports.admit(2, None), None);
    assert_eq!(reports.admit(3, Some(4_000_000_000)), None);
    assert_eq!(reports.admit(4, Some(5_000_000_000)), Some(2));
}

/// Canary `pmm-bad-free-uncounted-canary`: the refusals are not counted.
#[test]
fn a_refused_free_is_counted() {
    let _g = serial();
    init(4);
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    let (bad, free) = (pmm::bad_frees().0, pmm::free_pages());
    refused(|| pmm::free_page(p));
    assert_eq!(pmm::bad_frees(), (bad + 1, p.as_usize()));
    let r = first_free(4) + 300 * PAGE_SIZE;
    pmm::reserve_range(r, PAGE_SIZE);
    refused(|| pmm::free_run(PhysAddr::new(r), 1));
    assert_eq!(pmm::bad_frees(), (bad + 2, r));
    let array = arena_base() + 4 * PAGE_SIZE;
    assert_eq!(pmm::frame_state(array), Some(F_RESERVED), "the descriptor array");
    refused(|| pmm::release_reserved(PhysAddr::new(array), 1));
    assert_eq!(pmm::bad_frees(), (bad + 3, array));
    assert_eq!(pmm::frame_state(array), Some(F_RESERVED));
    assert_eq!(pmm::free_pages(), free - 1);
    assert_eq!(pmm::frame_state(p.as_usize()), Some(F_FREE));
}

#[test]
fn refusal_count_survives_later_frees() {
    let _g = serial();
    init(4);
    let p = pmm::alloc_page().unwrap();
    pmm::free_page(p);
    refused(|| pmm::free_page(p));
    let seen = pmm::bad_frees();
    assert!(seen.0 > 0);
    for _ in 0..8 {
        let q = pmm::alloc_page().unwrap();
        pmm::free_page(q);
        assert_eq!(pmm::bad_frees(), seen, "a free the allocator took changed the refusal record");
    }
}

#[test]
fn reserve_range_rounds_up_to_cover_a_partial_page() {
    let _g = serial();
    init(4);
    let before = pmm::free_pages();
    pmm::reserve_range(arena_base() + 100 * PAGE_SIZE, PAGE_SIZE + 1);
    assert_eq!(pmm::free_pages(), before - 2);
}

#[test]
fn reserve_range_counts_only_newly_reserved_pages() {
    let _g = serial();
    init(4);
    let base = arena_base();
    let before = pmm::free_pages();
    pmm::reserve_range(base + 400 * PAGE_SIZE, PAGE_SIZE);
    pmm::reserve_range(base + 390 * PAGE_SIZE, 31 * PAGE_SIZE);
    assert_eq!(pmm::free_pages(), before - 31, "pages 390..=420, page 400 once");
    pmm::reserve_range(base + (PAGES - 3) * PAGE_SIZE, 10 * PAGE_SIZE);
    assert_eq!(pmm::free_pages(), before - 34, "the last three only: the arena ends");
    assert!(!pmm::range_is_free(base + (PAGES - 1) * PAGE_SIZE, PAGE_SIZE), "the last page");
    // What is reserved is never handed out.
    while let Ok(p) = pmm::alloc_page() {
        let i = (p.as_usize() - base) / PAGE_SIZE;
        assert!(!(390..=420).contains(&i) && i < PAGES - 3, "page {i} was reserved");
    }
}

#[test]
fn next_free_addr_is_the_first_free_frame() {
    let _g = serial();
    init(4);
    assert_eq!(pmm::next_free_addr(), first_free(4));
    pmm::reserve_range(first_free(4), 3 * PAGE_SIZE);
    assert_eq!(pmm::next_free_addr(), first_free(4) + 3 * PAGE_SIZE);
    let _ = drained_with_holes(&[]);
    assert_eq!(pmm::next_free_addr(), arena_base() + SIZE, "none free: the end of RAM");
}

#[test]
fn a_reallocated_page_is_zeroed_not_the_old_content() {
    let _g = serial();
    let p = drained_with_holes(&[20]) + 20 * PAGE_SIZE;
    unsafe { core::ptr::write_bytes(p as *mut u8, 0xAA, PAGE_SIZE) };
    // `drained_with_holes` freed page 20 after the drain zeroed it; re-poison
    // and cycle it once more.
    let again = pmm::alloc_page().expect("the one free page");
    assert_eq!(again.as_usize(), p);
    unsafe { core::ptr::write_bytes(p as *mut u8, 0xAA, PAGE_SIZE) };
    pmm::try_free_page(again).unwrap();
    let again = pmm::alloc_page().expect("and again");
    assert_eq!(again.as_usize(), p);
    let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, PAGE_SIZE) };
    assert!(bytes.iter().all(|&b| b == 0), "the old 0xAA content survived the allocation");
}

#[test]
fn alloc_page_uninit_does_not_zero_old_content() {
    let _g = serial();
    let p = drained_with_holes(&[20]) + 20 * PAGE_SIZE;
    unsafe { core::ptr::write_bytes(p as *mut u8, 0xAA, PAGE_SIZE) };
    let again = unsafe { pmm::alloc_page_uninit() }.expect("the one free page");
    assert_eq!(again.as_usize(), p);
    let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, PAGE_SIZE) };
    assert!(bytes.iter().all(|&b| b == 0xAA), "alloc_page_uninit zeroed the page");
    assert_eq!(pmm::free_pages(), 0);
}

/// **Frames nobody took over go back by themselves; frames handed over do not.**
///
/// Mutants `new-frames-leak`, `new-frames-kept-owned`.
#[test]
fn unused_new_frames_go_back() {
    let _g = serial();
    init(4);
    let before = pmm::free_pages();
    let mut run = pmm::NewFrames::run(8, PAGE_SIZE).expect("a run");
    run.bytes()[8 * PAGE_SIZE - 1] = 7;
    assert_eq!(pmm::free_pages(), before - 8);
    drop(run);
    assert_eq!(pmm::free_pages(), before, "dropped");
    let page = pmm::NewFrames::one().expect("a page").hand_over();
    assert_eq!(pmm::free_pages(), before - 1, "handed over: ours to free");
    pmm::free_page(page);
}

/// A copy is made of a frame of the allocator and of nothing else, and a refusal takes no frame.
///
/// Mutant `new-frames-copy-any`.
#[test]
fn frame_copies_stay_managed() {
    let _g = serial();
    init(4);
    let mut from = pmm::NewFrames::one().expect("a page");
    from.bytes().fill(0x3C);
    from.bytes()[PAGE_SIZE - 1] = 7;
    let before = pmm::free_pages();
    for phys in [HOSTILE, from.phys() + 8] {
        assert!(pmm::NewFrames::copy_of(phys).is_err(), "{phys:#x}");
    }
    assert_eq!(pmm::free_pages(), before);
    let mut copy = pmm::NewFrames::copy_of(from.phys()).expect("a copy");
    assert_eq!(copy.bytes(), from.bytes());
}

/// Bytes are read and written only in a frame in use: allocated, or reserved since boot. A free one may be the next owner's already.
///
/// Mutants `free-frame-in-use`, `cached-frame-in-use`.
#[test]
fn free_frames_are_not_touched() {
    let _g = serial();
    init(4);
    let [held, gone, cached] = [(); 3].map(|()| pmm::alloc_page().expect("a page"));
    assert_eq!(pmm::with_frame_read(arena_base(), |_| ()), Some(()), "a reserved frame is in use");
    pmm::free_page(gone);
    assert_eq!(pmm::frame_state(gone.as_usize()), Some(F_FREE));
    pmm::shim_spoil(cached.as_usize());
    for phys in [gone.as_usize(), cached.as_usize()] {
        assert!(pmm::NewFrames::copy_of(phys).is_err(), "{phys:#x}");
        assert_eq!(pmm::with_frame_bytes(phys, |_| ()), None, "{phys:#x}");
        assert_eq!(pmm::with_frame_read(phys, |_| ()), None, "{phys:#x}");
        assert_eq!(pmm::with_frame_words(phys, |_| ()), None, "{phys:#x}");
        let free = PhysAddr::new(phys);
        assert!(panic_of(|| pmm::copy_frame(held, free)).is_some() && panic_of(|| pmm::copy_frame(free, held)).is_some(), "{phys:#x}");
    }
}

/// A holder of `len` bytes of frames from `first`.
struct Held {
    first: usize,
    len: usize,
}

impl pmm::FrameRun for Held {
    fn first_frame(&self, bytes: usize) -> Option<usize> {
        (bytes <= self.len).then_some(self.first)
    }
}

/// Shared memory is cut only from a run whose every frame is in use, from the run's first byte, and no longer than its holder's.
///
/// Mutants `shared-run-unchecked`, `shared-run-asks-one-page`.
#[test]
fn shared_run_frames_in_use() {
    let _g = serial();
    init(4);
    let run = pmm::alloc_contiguous(2).expect("a run").as_usize();
    let held = Held { first: run, len: 2 * PAGE_SIZE };
    let map = pmm::shared_run(&held, 2 * PAGE_SIZE).expect("two frames in use");
    assert_eq!((map.base(), map.len()), (super::addr::phys_to_virt(run), 2 * PAGE_SIZE));
    assert!(pmm::shared_run(&Held { first: run, len: PAGE_SIZE }, 2 * PAGE_SIZE).is_none(), "past what its holder holds");
    let [gone, cached] = [(); 2].map(|()| pmm::alloc_page().expect("a page"));
    pmm::free_page(gone);
    pmm::shim_spoil(cached.as_usize());
    for (phys, bytes) in [(gone.as_usize(), 64), (cached.as_usize(), 64), (HOSTILE, 64), (run + 64, 64), (run, 2 * PAGE_SIZE + 1)] {
        assert!(pmm::shared_run(&Held { first: phys, len: usize::MAX }, bytes).is_none(), "{phys:#x} {bytes}");
    }
    pmm::free_run(PhysAddr::new(run), 2);
    assert!(pmm::shared_run(&Held { first: run, len: PAGE_SIZE }, PAGE_SIZE).is_none(), "a run given back");
}

/// The bytes a holder keeps are the frames' own, and they go back whole.
///
/// Mutant `leaked-bytes-kept`.
#[test]
fn leaked_bytes_go_back() {
    let _g = serial();
    init(4);
    let before = pmm::free_pages();
    let bytes = pmm::NewFrames::run(4, PAGE_SIZE).expect("a run").leak();
    assert_eq!((bytes.len(), pmm::free_pages()), (4 * PAGE_SIZE, before - 4));
    bytes[4 * PAGE_SIZE - 1] = 1;
    pmm::free_bytes(bytes);
    assert_eq!(pmm::free_pages(), before);
}

/// Mutant `frame-words-any-address`.
#[test]
fn frame_words_stay_in_frames() {
    let _g = serial();
    init(4);
    let mut page = pmm::NewFrames::zeroed(1).expect("a page");
    page.bytes()[PAGE_SIZE - 8..].fill(0x22);
    let last = |phys| pmm::with_frame_words(phys, |w| w[w.len() - 1].load(core::sync::atomic::Ordering::Relaxed));
    assert_eq!(last(page.phys()), Some(0x2222_2222_2222_2222));
    assert_eq!((last(page.phys() + 8), last(HOSTILE)), (None, None));
}

/// Mutants `frame-bytes-any-address`, `frame-read-any-address`.
#[test]
fn frame_bytes_stay_in_frames() {
    let _g = serial();
    init(4);
    let page = pmm::NewFrames::zeroed(1).expect("a page");
    assert_eq!(pmm::with_frame_bytes(page.phys(), |b| b.fill(0x33)), Some(()));
    assert_eq!(pmm::with_frame_read(page.phys(), |b| b[PAGE_SIZE - 1]), Some(0x33));
    let outside = Box::leak(Box::new([0u8; 2 * PAGE_SIZE]));
    let outside = (outside.as_ptr() as usize + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    for phys in [page.phys() + 8, outside] {
        assert_eq!(pmm::with_frame_bytes(phys, |b| b[0]), None, "{phys:#x}");
        assert_eq!(pmm::with_frame_read(phys, |b| b[0]), None, "{phys:#x}");
    }
}

/// Zeroing is for the holder of a frame: a free one, one that is not a frame and an address inside one all halt.
///
/// Mutant `zero-any-frame`.
#[test]
fn only_held_frames_are_zeroed() {
    let _g = serial();
    init(4);
    let page = pmm::alloc_page().expect("a page");
    assert!(pmm::with_frame_bytes(page.as_usize(), |b| b.fill(0x44)).is_some());
    pmm::zero_frame(page);
    assert_eq!(pmm::with_frame_read(page.as_usize(), |b| b.iter().all(|&v| v == 0)), Some(true));
    for wrong in [HOSTILE, page.as_usize() + 8] {
        assert!(panic_of(|| pmm::zero_frame(PhysAddr::new(wrong))).is_some(), "{wrong:#x}");
    }
    pmm::free_page(page);
    assert!(panic_of(|| pmm::zero_frame(page)).is_some(), "a free frame was zeroed");
}

/// A cell lends the zeroed page put in it, for words or for cells of its own, and nothing once it is unhooked.
///
/// Mutants `word-page-not-zeroed`, `page-cell-keeps-unhooked`.
#[test]
fn page_cell_lends_its_page() {
    use core::sync::atomic::{AtomicU64, Ordering};
    let _g = serial();
    init(4);
    let dirty: Vec<_> = std::iter::from_fn(|| pmm::NewFrames::one().ok()).map(|mut p| { p.bytes().fill(0xFF); p }).collect();
    drop(dirty);
    let page = || pmm::WordPage::zeroed().expect("a page");
    let words = |c: &pmm::PageCell<AtomicU64>| c.get().map(|w| w.iter().map(|w| w.load(Ordering::Relaxed)).sum::<u64>());
    // SAFETY: a cell of 0 is an empty one.
    let dir: pmm::PageCell<pmm::PageCell<AtomicU64>> = unsafe { std::mem::zeroed() };
    assert!(dir.get().is_none() && dir.unhook().is_none());
    dir.install(page());
    let cells = dir.get().expect("installed");
    assert!(cells.iter().all(|c| c.get().is_none()), "a page of cells starts empty");
    cells[3].install(page());
    assert_eq!(words(&cells[3]), Some(0));
    cells[3].get().expect("installed")[511].store(7, Ordering::Relaxed);
    assert_eq!((words(&cells[3]), words(&cells[2])), (Some(7), None));
    let before = pmm::free_pages();
    let at = cells[3].get().map(|w| w.as_ptr() as usize);
    let held = cells[3].unhook().map(pmm::WordPage::hand_over);
    assert_eq!(held, at, "the page it lent");
    assert!(cells[3].get().is_none() && cells[3].unhook().is_none(), "an unhooked page is still lent");
    for va in [held, dir.unhook().map(pmm::WordPage::hand_over)] {
        pmm::free_page(PhysAddr::new(super::addr::virt_to_phys(va.expect("was installed"))));
    }
    assert_eq!(pmm::free_pages(), before + 2);
}

/// Mutant `peek-past-frame`.
#[test]
fn peek_stays_in_the_frame() {
    let _g = serial();
    init(4);
    let page = pmm::NewFrames::one().map(|mut p| { p.bytes().fill(0x11); p.hand_over().as_usize() }).unwrap();
    let mut w = [0u64; 2];
    assert!(pmm::peek(page, PAGE_SIZE - 16, &mut w) && w == [0x1111_1111_1111_1111; 2]);
    for (phys, off) in [(page, PAGE_SIZE - 8), (page, 4), (page + 8, 0), (HOSTILE, 0), (page, usize::MAX - 7)] {
        assert!(!pmm::peek(phys, off, &mut w), "{phys:#x}+{off:#x}");
    }
    pmm::free_page(PhysAddr::new(page));
}

/// `init` returns `false` and leaves the all-zero state, not the previous one.
#[test]
fn init_refuses_a_mem_start_past_kernel_end_instead_of_underflowing() {
    let _g = serial();
    init(4);
    assert_eq!(pmm::total_pages(), PAGES);
    let base = arena_base();
    assert!(!pmm::init(base, SIZE, base - PAGE_SIZE));
    assert_eq!(pmm::total_pages(), 0, "refusal must reset the previous init");
    assert_eq!(pmm::free_pages(), 0);
    assert!(pmm::alloc_page().is_err());
    assert!(pmm::frame_index(base).is_none());
}

#[test]
fn init_refuses_an_empty_range_and_one_the_array_does_not_fit() {
    let _g = serial();
    let base = arena_base();
    assert!(!pmm::init(base, 0, base), "no frame");
    assert!(!pmm::init(base, PAGE_SIZE - 1, base), "less than one frame");
    assert!(!pmm::init(base, SIZE, base + SIZE), "the image fills the RAM");
    assert!(!pmm::init(base, SIZE, base + SIZE - ARRAY * PAGE_SIZE + PAGE_SIZE),
            "one page short for the array");
    assert!(pmm::init(base, SIZE, base + SIZE - ARRAY * PAGE_SIZE), "exactly the array fits");
    assert_eq!(pmm::free_pages(), 0);
    assert_eq!(pmm::total_pages(), PAGES);
}

/// `mem_start == kernel_end` is the zero-reservation case: the guard is `>`, not `>=`.
#[test]
fn init_accepts_mem_start_exactly_equal_to_kernel_end() {
    let _g = serial();
    init(0);
    assert_eq!(pmm::total_pages(), PAGES);
    assert_eq!(pmm::free_pages(), PAGES - ARRAY, "only the array is reserved");
}

#[test]
fn alloc_and_free_take_naturally_aligned_blocks() {
    let _g = serial();
    init(4);
    let free = pmm::free_pages();
    for order in [0usize, 1, 3, 5, 8] {
        let p = pmm::alloc(order, pmm::ANY_COLOUR, pmm::ANY_NODE).expect("room");
        assert_eq!(p.0 % (1 << order), 0, "order {order}");
        assert_eq!(p.phys() % (PAGE_SIZE << order), 0, "physically aligned to its size");
        assert_eq!(pmm::free_pages(), free - (1 << order));
        for i in 0..1usize << order {
            assert_eq!(pmm::frame_state(p.phys() + i * PAGE_SIZE), Some(F_ALLOCATED));
        }
        pmm::try_free(p, order).unwrap();
        assert_eq!(pmm::free_pages(), free);
    }
    assert!(pmm::alloc(crate::buddy::MAX_ORDER + 1, pmm::ANY_COLOUR, pmm::ANY_NODE).is_none());
}

#[test]
fn free_refuses_a_misaligned_block_and_a_double_free_of_a_block() {
    let _g = serial();
    init(4);
    let p = pmm::alloc(3, pmm::ANY_COLOUR, pmm::ANY_NODE).unwrap();
    assert_eq!(pmm::try_free(Pfn(p.0 + 1), 3), Err(KernelError::NotAligned));
    assert_eq!(pmm::try_free(p, crate::buddy::MAX_ORDER + 1), Err(KernelError::InvalidArg));
    assert_eq!(pmm::frame_state(p.phys()), Some(F_ALLOCATED), "refusals changed nothing");
    pmm::try_free(p, 3).unwrap();
    assert_eq!(pmm::try_free(p, 3), Err(KernelError::DoubleFree));
    // A block can be given back a frame at a time, in any order.
    let q = pmm::alloc(2, pmm::ANY_COLOUR, pmm::ANY_NODE).unwrap();
    let free = pmm::free_pages();
    for i in [2usize, 0, 3, 1] {
        pmm::try_free(Pfn(q.0 + i), 0).unwrap();
    }
    assert_eq!(pmm::free_pages(), free + 4);
}

#[test]
fn a_reallocated_frame_starts_with_no_share_count() {
    let _g = serial();
    let p = drained_with_holes(&[20]) + 20 * PAGE_SIZE;
    crate::cow_table::shim_set_refcount(p, 5);
    let a = pmm::alloc_page().unwrap();
    assert_eq!(crate::cow_table::page_getref(a.as_usize()), 0);
}

/// **Canary** (by hand): drop the tail release in `Buddy::alloc_run` and the free count falls short by the surplus.
#[test]
fn a_run_is_aligned_exact_and_comes_back_a_page_at_a_time() {
    let _g = serial();
    init(4);
    let free = pmm::free_pages();
    let top = (0..=crate::buddy::MAX_ORDER).map(pmm::free_blocks).collect::<Vec<_>>();
    let p = pmm::alloc_contiguous(5).expect("room").as_usize();
    assert_eq!(p % (8 * PAGE_SIZE), 0, "a run of 5 is an order-3 block, aligned to 8 pages");
    assert_eq!(pmm::free_pages(), free - 5, "exactly the pages asked for");
    for i in 0..5 {
        assert_eq!(pmm::frame_state(p + i * PAGE_SIZE), Some(F_ALLOCATED));
    }
    for i in 5..8 {
        assert_eq!(pmm::frame_state(p + i * PAGE_SIZE), Some(F_FREE), "the surplus went back");
    }
    for i in [3usize, 0, 4, 1, 2] {
        pmm::try_free_page(PhysAddr::new(p + i * PAGE_SIZE)).unwrap();
    }
    assert_eq!(pmm::free_pages(), free);
    let back = (0..=crate::buddy::MAX_ORDER).map(pmm::free_blocks).collect::<Vec<_>>();
    assert_eq!(back, top, "the free blocks merged back to what they were");
}

#[test]
fn alloc_contiguous_refuses_what_does_not_exist_and_claims_nothing() {
    let _g = serial();
    init(4);
    let free = pmm::free_pages();
    assert!(pmm::alloc_contiguous(0).is_err(), "zero pages is an argument error");
    assert_eq!(pmm::alloc_contiguous(PAGES + 1), Err(KernelError::OutOfMemory));
    assert_eq!(pmm::alloc_contiguous((1 << crate::buddy::MAX_ORDER) + 1), Err(KernelError::OutOfMemory));
    assert_eq!(pmm::free_pages(), free);
}

#[test]
fn alloc_contiguous_refuses_isolated_pages_and_claims_nothing() {
    let _g = serial();
    let holes: Vec<usize> = (ARRAY..PAGES).step_by(2).collect();
    let _ = drained_with_holes(&holes);
    assert_eq!(pmm::free_pages(), holes.len());
    assert!(pmm::alloc_contiguous(2).is_err());
    assert_eq!(pmm::free_pages(), holes.len());
    assert!(pmm::alloc_page().is_ok(), "single frames are still there");
}

#[test]
fn alloc_contiguous_zeroes_every_page_of_a_recycled_run() {
    let _g = serial();
    init(4);
    let p = pmm::alloc_contiguous(3).expect("fresh arena").as_usize();
    unsafe { core::ptr::write_bytes(p as *mut u8, 0xAA, 3 * PAGE_SIZE) };
    for i in 0..3 {
        pmm::try_free_page(PhysAddr::new(p + i * PAGE_SIZE)).expect("each page frees alone");
    }
    let q = pmm::alloc_contiguous(3).expect("the same run is free again").as_usize();
    assert_eq!(q, p, "the block just freed is the one at the head of its list");
    let bytes = unsafe { core::slice::from_raw_parts(q as *const u8, 3 * PAGE_SIZE) };
    assert!(bytes.iter().all(|&b| b == 0), "a recycled run carries the old bytes");
}

/// A 2 MiB block is order 9. Frame numbers are absolute, so its base is a multiple of 2 MiB. The array sits in the first 2 MiB, so exactly one such block exists.
#[test]
fn a_two_mib_allocation_is_one_aligned_block() {
    let _g = serial();
    init(4);
    let order = 2 * 1024 * 1024 / PAGE_SIZE;
    let p = pmm::alloc_contiguous_aligned(order, MEGA).expect("the second megapage is free").as_usize();
    assert_eq!(p % MEGA, 0);
    assert_eq!(p, arena_base() + MEGA);
    assert_eq!(pmm::alloc_contiguous_aligned(order, MEGA), Err(KernelError::OutOfMemory),
               "the first megapage holds the image and the array");
    for i in 0..order {
        pmm::try_free_page(PhysAddr::new(p + i * PAGE_SIZE)).unwrap();
    }
    assert_eq!(pmm::alloc_contiguous_aligned(order, MEGA).unwrap().as_usize(), p, "and it merged back");
}

#[test]
fn alloc_contiguous_aligned_starts_on_the_alignment_and_claims_only_n() {
    let _g = serial();
    init(4);
    let free = pmm::free_pages();
    let align = 64 * PAGE_SIZE;
    let p = pmm::alloc_contiguous_aligned(4, align).expect("room").as_usize();
    assert_eq!(p % align, 0);
    assert_eq!(pmm::free_pages(), free - 4);
    assert!(pmm::alloc_contiguous_aligned(0, align).is_err());
    assert!(pmm::alloc_contiguous_aligned(1, 3 * PAGE_SIZE).is_err(), "not a power of two");
    assert!(pmm::alloc_contiguous_aligned(1, PAGE_SIZE / 2).is_err(), "below one page");
}

#[test]
fn the_dma_pool_reserves_a_run_and_releases_it_whole() {
    let _g = serial();
    init(4);
    let free = pmm::free_pages();
    let top = (0..=crate::buddy::MAX_ORDER).map(pmm::free_blocks).collect::<Vec<_>>();
    let base = pmm::reserve_dma_pool(100).expect("room").as_usize();
    assert_eq!(pmm::dma_pool(), (base, 100));
    assert_eq!(pmm::free_pages(), free - 100);
    assert_eq!(pmm::reserve_dma_pool(10), Err(KernelError::InvalidArg), "a second pool is refused");
    pmm::release_dma_pool();
    assert_eq!(pmm::dma_pool(), (0, 0));
    assert_eq!(pmm::free_pages(), free);
    let back = (0..=crate::buddy::MAX_ORDER).map(pmm::free_blocks).collect::<Vec<_>>();
    assert_eq!(back, top);
}

/// The first free frame is no use when a reserved range cuts the free run after it too short.
#[test]
fn first_free_run_skips_gaps_too_small_for_the_block() {
    let _g = serial();
    init(4);
    let base = arena_base();
    let f = first_free(4);
    assert_eq!(pmm::first_free_run(PAGE_SIZE), Some(f), "one frame: the first free frame");
    assert_eq!(pmm::first_free_run(PAGES * PAGE_SIZE), None, "more than the arena holds");
    // A reserved page 10 frames in leaves a 10-frame gap before it.
    pmm::reserve_range(f + 10 * PAGE_SIZE, PAGE_SIZE);
    assert_eq!(pmm::first_free_run(10 * PAGE_SIZE), Some(f), "the gap holds exactly ten");
    assert_eq!(pmm::first_free_run(11 * PAGE_SIZE), Some(f + 11 * PAGE_SIZE), "eleven starts after the reservation");
    assert_eq!(pmm::first_free_run(10 * PAGE_SIZE + 1), Some(f + 11 * PAGE_SIZE), "a partial page needs its frame");
    // The run after it is what is left of the arena.
    let after = (base + SIZE - (f + 11 * PAGE_SIZE)) / PAGE_SIZE;
    assert_eq!(pmm::first_free_run(after * PAGE_SIZE), Some(f + 11 * PAGE_SIZE));
    assert_eq!(pmm::first_free_run((after + 1) * PAGE_SIZE), None);
    // next_free_addr is the first frame whatever the run.
    assert_eq!(pmm::next_free_addr(), f);
}

const HOSTILE: usize = 1 << 40;

fn image_of(base: usize) -> (usize, usize) { (base, base + 4 * PAGE_SIZE) }

/// A `/memory` of 1 TiB on a board with `SIZE` bytes: with the ceiling the
/// descriptor array is sized from the clamp and `init` stays inside the arena.
/// Canary `mem-ceiling-skip-canary`: the claim goes through whole.
#[test]
fn fw_ram_claim_past_the_ceiling_is_cut_before_the_array_is_sized_from_it() {
    let _g = serial();
    let base = arena_base();
    use azos_memory_api::FirmwareRam;

    let v = pmm::Pmm::vet_range(base, HOSTILE, SIZE as u64, image_of(base), true, &[]).unwrap();
    assert_eq!((v.base, v.size, v.clamped), (base, SIZE, true), "cut to the ceiling");
    assert!(pmm::init(v.base, v.size, base + 4 * PAGE_SIZE));
    assert_eq!(pmm::total_pages(), PAGES, "one descriptor per frame of the clamp, none past it");
}

#[test]
fn fw_ram_without_a_ceiling_the_claim_is_not_cut() {
    let base = arena_base();
    let v = pmm::vet_range(base, HOSTILE, 0, image_of(base), true, &[]).unwrap();
    assert_eq!((v.size, v.clamped), (HOSTILE, false));
}

/// A device window over the start or the end of the claim is cut out, on the
/// side away from the image; with the check off the claim stays whole.
/// Canary `mem-window-skip-canary`: the windows are not looked at.
#[test]
fn fw_ram_device_window_inside_the_claim_is_cut_out_of_it() {
    let base = arena_base();
    let img = image_of(base);
    let low = [(base as u64 - PAGE_SIZE as u64, 3 * PAGE_SIZE as u64)];
    let v = pmm::vet_range(base, SIZE, 0, (base + 8 * PAGE_SIZE, base + 12 * PAGE_SIZE), true, &low).unwrap();
    assert_eq!((v.base, v.size, v.trimmed), (base + 2 * PAGE_SIZE, SIZE - 2 * PAGE_SIZE, true), "window below the image");
    let high = [((base + SIZE - 2 * PAGE_SIZE) as u64, 0x10_0000)];
    let v = pmm::vet_range(base, SIZE, 0, img, true, &high).unwrap();
    assert_eq!((v.base, v.size, v.trimmed), (base, SIZE - 2 * PAGE_SIZE, true), "window above the image");
    let v = pmm::vet_range(base, SIZE, 0, img, false, &high).unwrap();
    assert_eq!((v.size, v.trimmed), (SIZE, false), "check off: as claimed");
}

/// A window over the kernel image, or a claim that does not hold it, is
/// refused. Canary `mem-image-skip-canary`: the window over the image is cut
/// around like any other.
#[test]
fn fw_ram_window_over_the_image_or_a_claim_without_it_is_refused() {
    let base = arena_base();
    let img = image_of(base);
    let over = [(base as u64 + PAGE_SIZE as u64, PAGE_SIZE as u64)];
    assert_eq!(pmm::vet_range(base, SIZE, 0, img, true, &over), Err(pmm::RamRefusal::ImageOnWindow));
    assert_eq!(pmm::vet_range(base + 8 * PAGE_SIZE, SIZE, 0, img, true, &[]), Err(pmm::RamRefusal::ImageOutside));
    assert_eq!(pmm::vet_range(base, SIZE, 2 * PAGE_SIZE as u64, img, true, &[]), Err(pmm::RamRefusal::ImageOutside),
               "the ceiling leaves the image outside");
    assert_eq!(pmm::vet_range(base, 0, 0, img, true, &[]), Err(pmm::RamRefusal::Empty));
    assert!(pmm::vet_range(base, 0, 0, img, false, &[]).is_ok(), "check off: pmm::init refuses an empty claim itself");
}

/// The slow path raises the kick when the free count falls to the mark, and taking it clears it.
#[test]
fn low_free_raises_kick_once() {
    let _g = serial();
    init(0);
    pmm::set_low_mark(0);
    let _ = pmm::take_low_kick();
    pmm::set_low_mark(pmm::free_pages() - 4);
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(pmm::alloc_page().unwrap());
    }
    assert!(!pmm::low_kick_pending(), "above the mark");
    held.push(pmm::alloc_page().unwrap());
    assert!(pmm::low_kick_pending(), "at the mark");
    assert!(pmm::take_low_kick());
    assert!(!pmm::take_low_kick(), "taken once");
    held.push(pmm::alloc_page().unwrap());
    assert!(pmm::take_low_kick(), "below the mark it rises again");
    pmm::set_low_mark(0);
    held.push(pmm::alloc_page().unwrap());
    assert!(!pmm::take_low_kick(), "no mark, no kick");
    for p in held {
        pmm::free_page(p);
    }
}

/// **A frame word is lent only for an aligned word of a frame the allocator describes.**
///
/// Mutants `frame-word-misaligned`, `frame-word-any-address`.
#[test]
fn frame_word_stays_in_frames() {
    use core::sync::atomic::{AtomicU32, Ordering};
    static OUTSIDE: AtomicU32 = AtomicU32::new(0);
    let _g = serial();
    init(4);
    let page = pmm::alloc_page().expect("a page").as_usize();
    let last = page + PAGE_SIZE - 4;
    assert_eq!(pmm::with_frame_word(last, |w| w.fetch_add(5, Ordering::Relaxed)), Some(0));
    assert_eq!(unsafe { core::ptr::read(last as *const u32) }, 5, "the word of the frame itself");
    for at in [page + 2, last + 1, &OUTSIDE as *const AtomicU32 as usize] {
        assert_eq!(pmm::with_frame_word(at, |w| w.swap(9, Ordering::Relaxed)), None, "{at:#x}");
    }
    assert_eq!(OUTSIDE.load(Ordering::Relaxed), 0, "f never ran outside the arena");
    pmm::free_page(PhysAddr::new(page));
}
