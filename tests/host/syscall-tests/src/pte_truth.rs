// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A private anonymous page's state is its object's slot and its leaf a cache of
// it, on the real `handlers.rs`, `pager.rs`, `anon_obj.rs`, `slot.rs`, `cow.rs`
// and `vmm.rs` over the shim arena.
//
// * `a_resident_slot_whose_leaf_was_cleared_is_installed_again`: the fault
//   decides from the slot; a cleared leaf is a cache word, the slot's frame
//   goes back in. Canary `mm-pte-truth-canary` (the leaf believed): a zero page.
// * `a_leaf_the_slot_does_not_name_is_left_alone`: neither believed nor
//   replaced, no frame taken or lost.
// * `a_compressed_page_comes_back_from_its_slot`: a page the reclaimer stored
//   is restored from the marker in its slot, its leaf being empty. Same canary:
//   a zero page. Needs the compressed pool (Kconfig MM_RECLAIM_COMPRESS).
// * `a_copy_on_write_break_moves_the_slot_with_the_leaf`: after a fork, the
//   parent's write gives it a new frame and its slot follows, so the page is
//   still the reclaimer's to take. Canary `cow-slot-canary` (`pager::cow_swap`
//   leaves the slot): the unmap is refused (the slot names the child's frame).
// * `a_page_committed_before_the_clone_is_shared_with_the_child`: a sibling's
//   commit after the fork's walk is the child's, shared copy-on-write and
//   paid. Canary `cow-shared-write-canary` (the share keeps the write
//   permission): the parent's later store reaches the child. (That the
//   child's slot and leaf come from one read is structural, not this row's.)
//
// Included into `mod handlers` (see `lib.rs`), so `sys_*` resolve directly.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::pager::{Ages, DomainReclaim, Victim};
use azos_mm::zpool::Reclaimee;

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
const BRK: u64 = 0x10_0000;

fn space() -> usize {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(BRK);
    pt
}

fn map(pages: usize) -> usize {
    let r = sys_mmap(0, (pages * PAGE_SIZE) as u64, RW, 0, ANON, 0);
    assert!(r > 0, "mmap failed: {r}");
    r as usize
}

fn bytes<'a>(frame: usize) -> &'a mut [u8] {
    // SAFETY: a frame of the host arena, which the shim identity-maps.
    unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(frame) as *mut u8, PAGE_SIZE) }
}

/// Write `b` over the page at `va` the way a store does: a fault (or a
/// copy-on-write break) first, then the frame the leaf maps.
fn write(pt: usize, va: usize, b: u8) -> usize {
    let f = azos_mm::vmm::translate_user(pt, va, true).expect("writable") & !(PAGE_SIZE - 1);
    bytes(f).fill(b);
    f
}

#[test]
fn a_resident_slot_whose_leaf_was_cleared_is_installed_again() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    let f = write(pt, base, 0x3D);
    // The leaf goes, the slot still names the frame (a cleared cache word).
    azos_mm::vmm::unmap(pt, base);
    assert!(azos_mm::vmm::translate(pt, base).is_none());
    assert!(azos_mm::pager::resolve_fault(azos_sched::shim_space(pt), base).is_ok());
    assert_eq!(azos_mm::vmm::translate(pt, base), Some(f), "the slot's frame, installed again");
    assert!(bytes(f).iter().all(|&b| b == 0x3D), "the page, not a zero one");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (4, 1), "committed once");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

#[test]
fn a_leaf_the_slot_does_not_name_is_left_alone() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    let stale = azos_mm::pmm::alloc_page().unwrap().as_usize();
    bytes(stale).fill(0xEE);
    // A leaf no install of the object made: the fault neither takes it for
    // the page nor replaces it (its frame is nobody's it could free).
    azos_mm::vmm::map(pt, base, stale, azos_arch_api::PagePerms::USER_RW).unwrap();
    let used = azos_mm::shim_pages_in_use();
    // Not the pager's: the caller judges the leaf by the access.
    let r = azos_mm::pager::resolve_fault(azos_sched::shim_space(pt), base);
    assert!(r.as_ref().is_err_and(|e| format!("{e:?}") == "AlreadyMapped"), "{r:?}");
    assert_eq!(azos_mm::vmm::translate(pt, base), Some(stale), "left as it was");
    assert_eq!(azos_mm::shim_pages_in_use(), used, "no frame taken, none lost");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (4, 0), "nothing committed");
    azos_mm::vmm::unmap(pt, base);
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(stale));
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

#[test]
fn a_compressed_page_comes_back_from_its_slot() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    azos_crypto::entropy::mix(&[0x3c; 64], 512);
    let pt = space();
    let base = map(2);
    write(pt, base, 0x5C);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim));
    assert!(reclaim.store(victim).is_ok(), "the page is in the pool");
    reclaim.free(victim);
    assert!(azos_mm::vmm::translate(pt, base).is_none(), "and its leaf is empty");
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base).is_ok());
    let f = azos_mm::vmm::translate(pt, base).expect("restored");
    assert!(bytes(f).iter().all(|&b| b == 0x5C), "the stored page, not a zero one");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// The Domain slot charged for the last page restored.
static PAID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn note_payers() {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        azos_mm::pager::set_restore_hook(|slot| {
            PAID.store(slot, std::sync::atomic::Ordering::Relaxed);
            true
        });
    });
}

/// Pages stored for the Domain in slot 1, whose last task joins the one in slot 2: they are charged to that one when they come
/// back, before the pool's ledgers followed and after, and slot 1 has none left for its next Domain.
/// Mutant `restore-names-old-payer`.
#[test]
fn stored_pages_follow_join() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    note_payers();
    azos_crypto::entropy::mix(&[0x3c; 64], 512);
    let pt = space();
    let base = map(3);
    let space = azos_sched::shim_space(pt);
    let roots = [Some(space)];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 1, &mut ages);
    for i in 0..2 {
        write(pt, base + i * PAGE_SIZE, 0x51 + i as u8);
        let victim = Victim::Anon { space: pt, va: base + i * PAGE_SIZE };
        assert!(reclaim.unmap(victim) && reclaim.store(victim).is_ok());
        reclaim.free(victim);
    }
    let stored = || (azos_mm::pager::stored_pages(1), azos_mm::pager::stored_pages(2));
    let back = |i: usize| {
        PAID.store(usize::MAX, std::sync::atomic::Ordering::Relaxed);
        assert!(azos_mm::vmm::handle_demand_fault(space, base + i * PAGE_SIZE).is_ok());
        let f = azos_mm::vmm::translate(pt, base + i * PAGE_SIZE).expect("restored");
        assert!(bytes(f).iter().all(|&b| b == 0x51 + i as u8));
        PAID.load(std::sync::atomic::Ordering::Relaxed)
    };
    assert_eq!(stored(), (2, 0));
    assert_eq!(azos_mm::pager::payer_joins(1, 2, || 5), 5);
    assert_eq!(back(0), 2);
    azos_mm::pager::take_over_pages();
    assert_eq!(stored(), (0, 1));
    assert_eq!(back(1), 2);
    assert_eq!(stored(), (0, 0));
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// A stored page leaves the bill of its space and comes back to it when restored. Once an exit took the bill, the page is in what the
/// exit gives back, so the storm gives nothing.
#[test]
fn storm_and_exit_share_bill() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    note_payers();
    azos_crypto::entropy::mix(&[0x3c; 64], 512);
    let pt = space();
    let base = map(2);
    write(pt, base, 0x5C);
    let space = azos_sched::shim_space(pt);
    space.bill().reset();
    space.bill().add(2);
    let roots = [Some(space)];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim) && reclaim.store(victim).is_ok());
    reclaim.free(victim);
    assert!(!reclaim.settled(), "the storm gives the page back");
    assert!(azos_mm::vmm::handle_demand_fault(space, base).is_ok());
    assert_eq!(space.bill().take().pages, 2, "one page left the bill and came back");
    assert!(reclaim.unmap(victim) && reclaim.store(victim).is_ok());
    reclaim.free(victim);
    assert!(reclaim.settled(), "the exit gives the page back, the storm does not");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_copy_on_write_break_moves_the_slot_with_the_leaf() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    let shared = write(pt, base, 0x11);
    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
    // The parent's store breaks the sharing: a frame of its own.
    let mine = write(pt, base, 0x22);
    assert_ne!(mine, shared);
    assert_eq!(azos_mm::vmm::translate(child, base), Some(shared), "the child keeps the shared frame");
    assert!(bytes(shared).iter().all(|&b| b == 0x11));
    // The parent's page is its own again, so the reclaimer may take it.
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim), "the slot names the parent's frame, the one its leaf maps");
    reclaim.keep(victim);
    assert_eq!(azos_mm::vmm::translate(pt, base), Some(mine));
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_page_committed_before_the_clone_is_shared_with_the_child() {
    let _g = serial();
    let pt = space();
    let base = map(8);
    write(pt, base, 0x33);
    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    // A sibling's commit, after the walk and before the mappings are cloned.
    let late = write(pt, base + 2 * PAGE_SIZE, 0x44);
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
    assert_eq!(azos_mm::vmm::translate(child, base + 2 * PAGE_SIZE), Some(late), "the child shares the page");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (8, 2), "and holds it");
    assert_eq!(azos_sched::shim_other_pages(), 6, "and does not pay for it twice");
    let mine = write(pt, base + 2 * PAGE_SIZE, 0x55);
    assert_ne!(mine, late, "the parent's store broke the share");
    assert!(bytes(late).iter().all(|&b| b == 0x44), "the parent's store reached the child");
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A store whose range was unmapped and mapped again puts nothing back.**
/// The reclaimer has the page out; `munmap` and a new `mmap` of the same range
/// (the same object, its pages numbered by address) run before the store
/// fails. The put-back finds the slot is not its own: no leaf goes in for the
/// old frame, which is freed, and the new page is a zero page.
#[test]
fn a_failed_store_after_the_range_was_mapped_again_puts_nothing_back() {
    let _g = serial();
    let pt = space();
    // A Linux task's mmap honours a free hint: the range comes back.
    azos_sched::shim_set_linux(true);
    let base = map(2);
    write(pt, base, 0x66);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim));
    assert_eq!(sys_munmap(base as u64, (2 * PAGE_SIZE) as u64), 0);
    let used = azos_mm::shim_pages_in_use();
    assert_eq!(sys_mmap(base as u64, (2 * PAGE_SIZE) as u64, RW, 0, ANON, 0), base as i64, "the same range again");
    reclaim.keep(victim);
    assert!(azos_mm::vmm::translate(pt, base).is_none(), "no leaf for the old frame");
    assert_eq!(azos_mm::shim_pages_in_use() + 1, used, "the old frame is freed");
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base).is_ok());
    let f = azos_mm::vmm::translate(pt, base).expect("the new page");
    assert!(bytes(f).iter().all(|&b| b == 0), "a zero page, not the old one");
    azos_sched::shim_set_linux(false);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}


/// **No page of the parent leaves it while a fork copies it.** A sibling
/// commits a page after the fork's walk; the reclaimer must not store it before
/// the child's mappings are cloned, or the child would get a marker with no
/// entry in its share of the pool (the pool was shared before the store) and
/// die on its first touch. The fork's hold lasts until the clone.
/// **Canary** `clone-hold-canary`: the hold ends with the walk.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn the_reclaimer_takes_no_page_of_a_parent_until_its_fork_is_cloned() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    write(pt, base, 0x10);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    write(pt, base + PAGE_SIZE, 0x77);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base + PAGE_SIZE };
    assert!(!reclaim.unmap(victim), "the reclaimer took a page of a parent its fork is still copying");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
    drop(hold);
    // The page is the child's too (the clone shared it): the parent's store
    // makes it the parent's alone again.
    write(pt, base + PAGE_SIZE, 0x78);
    assert!(reclaim.unmap(victim), "the fork is over: the page may be taken");
    reclaim.keep(victim);
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A page out at the fork's walk is the child's, whatever a sibling does
/// meanwhile.** The parent's page is compressed when the fork walks; a sibling
/// touches it before the child's mappings are cloned. The restore waits for the
/// fork to end, so the child gets the parent's marker (and its share of the
/// pool's copy) and reads the page, not a zero page. Needs the compressed pool
/// (Kconfig MM_RECLAIM_COMPRESS).
/// **Canary** `clone-hold-canary`: the sibling restores at once, the child's
/// slot stays empty and it reads zeros.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_page_compressed_at_the_fork_is_the_childs_though_a_sibling_restores_it() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    azos_crypto::entropy::mix(&[0x4b; 64], 512);
    let pt = space();
    let base = map(2);
    write(pt, base, 0x5A);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim));
    assert!(reclaim.store(victim).is_ok());
    reclaim.free(victim);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    let parent_space = azos_sched::shim_space(pt);
    azos_sched::shim_serial_share(true);
    std::thread::scope(|sc| {
        // The sibling's access retries until its page is there.
        let sibling = sc.spawn(|| {
            while azos_mm::vmm::translate(pt, base).is_none() {
                azos_mm::vmm::handle_demand_fault(parent_space, base)?;
                std::thread::yield_now();
            }
            Ok::<(), azos_common::error::KernelError>(())
        });
        std::thread::sleep(std::time::Duration::from_millis(150));
        let early = azos_mm::vmm::translate(pt, base).is_some();
        azos_sched::shim_forget_space(child);
        azos_sched::shim_set_other_task(2, child, 0);
        assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
        drop(hold);
        assert!(sibling.join().unwrap().is_ok());
        assert!(!early, "the sibling restored the page while the fork copied the markers");
    });
    azos_sched::shim_serial_share(false);
    let f = azos_mm::vmm::translate(pt, base).expect("restored in the parent");
    assert!(bytes(f).iter().all(|&b| b == 0x5A));
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(child), base).is_ok());
    let cf = azos_mm::vmm::translate(child, base).expect("restored in the child");
    assert!(bytes(cf).iter().all(|&b| b == 0x5A), "the child reads the parent's page, not zeros");
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A `munmap` frees the slot chunks of the pages it leaves unmapped.** A
/// page past the object's inline slots takes a chunk of slot words on its
/// first touch; once no mapping of the object covers any page of the chunk,
/// the chunk goes back with the cut, though the object lives on.
/// **Canary** `slot-chunk-kept-canary`: the chunk stays until the object ends.
#[test]
fn a_munmap_frees_the_slot_chunks_of_the_pages_it_unmaps() {
    let _g = serial();
    let pt = space();
    let chunk = azos_mm::anon_obj::PER_CHUNK * PAGE_SIZE;
    let base = map(3 * chunk / PAGE_SIZE);
    let first_chunk = (base / chunk + 1) * chunk;
    write(pt, base, 0x01);
    let before = azos_mm::shim_pages_in_use();
    let tables = azos_mm::vmm::table_frames(pt);
    write(pt, first_chunk + PAGE_SIZE, 0x02);
    let built = azos_mm::vmm::table_frames(pt) - tables;
    // (With reservations on, the touch also took a run, which the cut gives back.)
    assert!(azos_mm::shim_pages_in_use() >= before + built + 2, "the page, its chunk and its tables");
    assert_eq!(sys_munmap(first_chunk as u64, chunk as u64), 0);
    assert_eq!(azos_mm::shim_pages_in_use(), before + built, "the page and its chunk are back, the tables stay");
    assert!(azos_mm::vmm::translate(pt, base).is_some(), "the object lives on");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A copy-on-write break through another task's root moves the slot too.**
/// A kernel write into a task that is not the running one (through
/// `translate_user` on its root) breaks the sharing there: the space is found
/// by its root (`aspace::with_root`), and its slot follows the leaf, so the
/// page is still the reclaimer's to take.
/// **Canary** `cow-slot-canary`: the slot stays on the shared frame.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_copy_on_write_break_through_another_tasks_root_moves_its_slot() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    let shared = write(pt, base, 0x11);
    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
    // The child runs; the kernel writes into the parent.
    azos_sched::set_current_user_pt(child);
    let mine = write(pt, base, 0x22);
    assert_ne!(mine, shared);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim), "the parent's slot names its new frame");
    reclaim.keep(victim);
    azos_sched::set_current_user_pt(pt);
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// The fork the install hook starts in `a_restore_begun_before_the_fork_*`:
/// the parent's root, then the child's root and the fork's hold.
static HOOK_PARENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static HOOK_FORK: std::sync::Mutex<Option<(usize, azos_mm::pager::ForkHold)>> = std::sync::Mutex::new(None);

/// Set when the sibling of `a_restore_begun_before_the_fork_*` finds the hold.
static RECHECK_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn recheck_held() {
    RECHECK_HELD.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn fork_at_install() {
    let pt = HOOK_PARENT.load(std::sync::atomic::Ordering::SeqCst);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    *HOOK_FORK.lock().unwrap() = Some((child, hold));
}

/// **A restore that was supplying when the fork began does not install during
/// it.** A sibling decides to restore a compressed page and decompresses it;
/// meanwhile the fork raises its hold. The install then finds the hold and is
/// refused; it waits for the fork's end, so the clone finds the page out and
/// gives the child the marker over its share of the pool's entry (a restore
/// that installed between that share and the clone's read would leave the
/// child an entry no slot names). The child reads the page, not a zero page.
/// Needs the compressed pool.
/// **Canary** `fork-install-recheck-canary`: the install goes through during
/// the hold, and the parent's page is resident before the fork ends.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_restore_begun_before_the_fork_does_not_install_during_it() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    azos_crypto::entropy::mix(&[0x2d; 64], 512);
    let pt = space();
    let base = map(2);
    write(pt, base, 0x5A);
    // A resident neighbour: the leaf table is not blank, so the fork's walk
    // does not prune it from under the sibling's install.
    write(pt, base + PAGE_SIZE, 0x5B);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim));
    assert!(reclaim.store(victim).is_ok());
    reclaim.free(victim);
    HOOK_PARENT.store(pt, std::sync::atomic::Ordering::SeqCst);
    RECHECK_HELD.store(false, std::sync::atomic::Ordering::SeqCst);
    azos_mm::pager::shim_set_held_hook(Some(recheck_held));
    azos_mm::pager::shim_set_install_hook(Some(fork_at_install));
    let parent_space = azos_sched::shim_space(pt);
    azos_sched::shim_serial_share(true);
    let child = std::thread::scope(|sc| {
        let sibling = sc.spawn(|| {
            while azos_mm::vmm::translate(pt, base).is_none() {
                azos_mm::vmm::handle_demand_fault(parent_space, base)?;
                std::thread::yield_now();
            }
            Ok::<(), azos_common::error::KernelError>(())
        });
        // The fork began at the sibling's install; it clones and ends here.
        let child = loop {
            if let Some((child, _)) = HOOK_FORK.lock().unwrap().as_ref() {
                break *child;
            }
            std::thread::yield_now();
        };
        azos_sched::shim_forget_space(child);
        azos_sched::shim_set_other_task(2, child, 0);
        assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
        // The sibling's install is refused for the hold (the hook), or goes
        // through: whichever comes first decides.
        while !RECHECK_HELD.load(std::sync::atomic::Ordering::SeqCst) && azos_mm::vmm::translate(pt, base).is_none() {
            std::thread::yield_now();
        }
        let early = azos_mm::vmm::translate(pt, base).is_some();
        drop(HOOK_FORK.lock().unwrap().take());
        assert!(sibling.join().unwrap().is_ok());
        assert!(!early, "the sibling's restore installed while the fork held the space");
        child
    });
    azos_sched::shim_serial_share(false);
    azos_mm::pager::shim_set_install_hook(None);
    azos_mm::pager::shim_set_held_hook(None);
    let f = azos_mm::vmm::translate(pt, base).expect("restored in the parent");
    assert!(bytes(f).iter().all(|&b| b == 0x5A));
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(child), base).is_ok());
    let cf = azos_mm::vmm::translate(child, base).expect("restored in the child");
    assert!(bytes(cf).iter().all(|&b| b == 0x5A), "the child reads the parent's page, not zeros");
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A kernel copy waits out a fork's hold.** A sibling's `read()` into a page
/// that is compressed while a fork holds the space: the copy's fault waits for
/// the fork's end, however long it runs, instead of answering Fault after
/// its tries. Needs the compressed pool.
/// **Canary** `fork-wait-counted-canary`: the waits count as tries and the
/// copy gives up.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_kernel_copy_waits_out_a_fork_hold() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    azos_crypto::entropy::mix(&[0x6e; 64], 512);
    let pt = space();
    let base = map(2);
    write(pt, base, 0x5A);
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim));
    assert!(reclaim.store(victim).is_ok());
    reclaim.free(victim);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    azos_sched::shim_serial_share(true);
    let copied = std::thread::scope(|sc| {
        let sibling = sc.spawn(|| azos_mm::vmm::translate_user(pt, base, true));
        std::thread::sleep(std::time::Duration::from_millis(100));
        azos_sched::shim_forget_space(child);
        azos_sched::shim_set_other_task(2, child, 0);
        assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
        drop(hold);
        sibling.join().unwrap()
    });
    azos_sched::shim_serial_share(false);
    let f = copied.expect("the copy gave up on a page the fork kept out");
    assert!(bytes(f & !(PAGE_SIZE - 1)).iter().all(|&b| b == 0x5A));
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A fault another install already resolved is spurious, not the task's.**
/// Two threads touch one fresh page; one installs it, the other's fault is
/// handled after: the page is mapped and allows the access, so that access
/// retries instead of the thread dying. A store to a read-only page is still
/// the task's fault, and so is a fetch from a mapped page that is not
/// executable (retried, it would fault forever).
/// **Canary** `spurious-fault-canary`: the second faulter is killed.
#[test]
fn a_fault_another_install_resolved_is_spurious() {
    use azos_mm::vmm::{handle_user_fault, Access, UserFault};
    let _g = serial();
    let pt = space();
    let base = map(2);
    let s = azos_sched::shim_space(pt);
    assert_eq!(handle_user_fault(s, base, Access::Write), UserFault::Resolved, "the first faulter installs");
    assert_eq!(handle_user_fault(s, base, Access::Write), UserFault::Spurious, "the second one retries");
    assert_eq!(handle_user_fault(s, base, Access::Read), UserFault::Spurious);
    assert_eq!(handle_user_fault(s, base, Access::Fetch), UserFault::No, "a fetch from a data page is the task's");
    let ro = sys_mmap(0, PAGE_SIZE as u64, 1, 0, ANON, 0) as usize;
    assert_eq!(handle_user_fault(s, ro, Access::Read), UserFault::Resolved);
    assert_eq!(handle_user_fault(s, ro, Access::Write), UserFault::No, "a store to a read-only page is the task's");
    assert_eq!(handle_user_fault(s, base + 64 * PAGE_SIZE, Access::Read), UserFault::No, "and so is a hole");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

static HOOK_RELEASE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn munmap_at_install() {
    let va = HOOK_RELEASE.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(sys_munmap(va as u64, PAGE_SIZE as u64), 0, "the release");
}

/// **An install after its release is refused.** A first touch supplies its
/// page with no lock held; a `munmap` of that page lands before the install.
/// The install looks for the mapping again under the space's lock, finds none,
/// and gives the frame back: no leaf maps the released page, nothing is
/// committed for it, and the fault is the task's (a hole).
/// **Canary** `mm-install-after-release-canary`: the install believes the
/// mapping its lookup found, and the released page gets a leaf.
#[test]
fn an_install_after_its_release_is_refused() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    let s = azos_sched::shim_space(pt);
    // The tables the range needs are built by a first touch next to it.
    assert!(azos_mm::vmm::handle_demand_fault(s, base + PAGE_SIZE).is_ok());
    let frames = azos_mm::shim_pages_in_use();
    HOOK_RELEASE.store(base, std::sync::atomic::Ordering::SeqCst);
    azos_mm::pager::shim_set_install_hook(Some(munmap_at_install));
    let r = azos_mm::vmm::handle_demand_fault(s, base);
    azos_mm::pager::shim_set_install_hook(None);
    assert!(azos_mm::vmm::translate(pt, base).is_none(), "no leaf maps the released page");
    assert!(r.is_err(), "the page is a hole now: the fault is the task's");
    assert_eq!(azos_mm::pager::space_pages(s), (3, 1), "nothing committed for it");
    assert_eq!(azos_mm::shim_pages_in_use(), frames, "the supplied frame went back");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

static HOOK_SIBLING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn sibling_installs_at_the_miss() {
    let va = HOOK_SIBLING.load(std::sync::atomic::Ordering::SeqCst);
    let pt = azos_sched::current_user_pt();
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), va).is_ok(), "the sibling's install");
}

/// **A kernel copy reaches a page a sibling installed after its miss.** The
/// copy finds the leaf empty, a sibling thread's first touch installs the page,
/// and the copy's fault finds it mapped (`AlreadyMapped` from the pager at the
/// first look): that is no refusal, and the leaf it looks at again is the
/// page.
/// **Canary** `uaccess-mapped-refused-canary`: the copy answers Fault.
#[test]
fn a_kernel_copy_reaches_a_page_a_sibling_installed_after_its_miss() {
    let _g = serial();
    let pt = space();
    let base = map(2);
    HOOK_SIBLING.store(base, std::sync::atomic::Ordering::SeqCst);
    azos_mm::vmm::shim_set_miss_hook(Some(sibling_installs_at_the_miss));
    let pa = azos_mm::vmm::translate_user(pt, base, true);
    azos_mm::vmm::shim_set_miss_hook(None);
    assert_eq!(pa, azos_mm::vmm::translate(pt, base), "the copy reaches the sibling's page");
    assert!(pa.is_some());
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (2, 1), "installed once");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A refusing leaf the slot does not name is the task's fault.** A leaf that
/// no install made (here planted read-only over an untouched page) is never
/// replaced, and a store to it is judged by the leaf, as any mapped page is:
/// the task's, not a fault to retry for ever.
/// **Canary** `fault-foreign-retry-canary`: the pager looks again, gives up
/// after its tries, and the store is "resolved".
#[test]
fn a_refusing_leaf_the_slot_does_not_name_is_the_tasks_fault() {
    use azos_mm::vmm::{handle_user_fault, Access, UserFault};
    let _g = serial();
    let pt = space();
    let base = map(2);
    let s = azos_sched::shim_space(pt);
    let frame = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let ro = azos_arch_api::PagePerms { accessed: true, dirty: false, write: false, ..azos_arch_api::PagePerms::USER_RW };
    azos_mm::vmm::map(pt, base, frame, ro).unwrap();
    assert_eq!(handle_user_fault(s, base, Access::Write), UserFault::No, "a store to it is the task's");
    assert_eq!(azos_mm::vmm::translate(pt, base), Some(frame), "and the leaf is left as it was");
    azos_mm::vmm::unmap(pt, base);
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(frame));
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// **A released page of a mapping is a hole** (the host twin of the ktest
/// `anon_released_page_is_a_hole_on_every_isa`, same steps over the shim): an
/// untouched page has an empty leaf and no commit, a released one faults as a
/// hole with nothing installed, and the pages the mapping keeps keep their
/// bytes. **Canary** (by hand): `pager::release_range` keeping the mapping
/// record, so the fault installs a zero page.
#[test]
fn a_released_page_of_a_mapping_is_a_hole() {
    let _g = serial();
    let pt = space();
    let base = map(4);
    let s = azos_sched::shim_space(pt);
    assert!(azos_mm::pager::resolve_fault(s, base + PAGE_SIZE).is_ok());
    assert!(azos_mm::pager::resolve_fault(s, base).is_ok());
    assert_eq!(azos_mm::vmm::user_page(pt, base + 2 * PAGE_SIZE), azos_mm::vmm::UserPage::Missing);
    assert_eq!(azos_mm::pager::space_pages(s), (4, 2), "two touches, two pages committed");
    let kept = write(pt, base + PAGE_SIZE, 0x6E);
    assert!(azos_mm::pager::release_range(s, base, base + PAGE_SIZE).is_ok());
    let _ = azos_mm::vmm::unmap_user_range_and_free(pt, base, base + PAGE_SIZE);
    let r = azos_mm::pager::resolve_fault(s, base);
    assert!(r.as_ref().is_err_and(|e| format!("{e:?}") == "NotMapped"), "a hole: {r:?}");
    assert_eq!(azos_mm::vmm::user_page(pt, base), azos_mm::vmm::UserPage::Missing, "no leaf");
    assert_eq!(azos_mm::vmm::translate(pt, base + PAGE_SIZE), Some(kept));
    assert!(bytes(kept).iter().all(|&b| b == 0x6E), "the kept page keeps its bytes");
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}
