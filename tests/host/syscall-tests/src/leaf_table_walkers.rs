// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A leaf table leaves a running space in two ways: a promotion trades it for one leaf, a fork unhooks a blank one. Whoever takes
// it swaps the level-1 word, shoots the space down and frees the table. These tests hold a walker of the same space at the
// point where it would lose the table, on the real walkers, and look at what the other CPU got through meanwhile.
// The taker is a fixture (`harness::move_leaf_table` and the shootdown every taker ends with), so no superpage is needed.

use super::harness::{leaf_slot, move_leaf_table, serial};
use azos_arch::mmu::PAGE_SIZE;
use azos_arch::ARCH;
use azos_arch_api::{Mmu, PagePerms};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

const ANON: u64 = u64::MAX;
const TEXT: usize = 0x1_0000;
const VA: usize = 0x40_0000;
/// Another page of the same leaf table.
const WINDOW: usize = VA + 7 * PAGE_SIZE;
/// Three orders of magnitude over what a shootdown or a merge takes.
const GRACE: Duration = Duration::from_millis(300);
const LIMIT: Duration = Duration::from_secs(10);

/// 0: no walker yet, 1: one is held in its section, 2: it may go on.
static STAGE: AtomicUsize = AtomicUsize::new(0);

fn hold_first_walk() {
    if STAGE.compare_exchange(0, 1, SeqCst, SeqCst).is_ok() {
        wait_for(|| STAGE.load(SeqCst) == 2, LIMIT);
    }
}

fn wait_for(cond: impl Fn() -> bool, limit: Duration) -> bool {
    let t = Instant::now();
    while !cond() && t.elapsed() < limit {
        std::thread::yield_now();
    }
    cond()
}

/// Hold `walk` (CPU 1) at the start of its walk of `root`; CPU 2 moves the leaf table of [`VA`] and shoots the space down, after
/// which it would free the old one. The entry of `VA` in the old table; the test fails if the shootdown ended under the walker.
fn walker_keeps_its_table(root: usize, walk: impl FnOnce() + Send + 'static) -> *mut u64 {
    STAGE.store(0, SeqCst);
    azos_mm::uaccess::shim_set_walk_hook(Some(hold_first_walk));
    let walker = std::thread::spawn(move || {
        azos_mm::uaccess::shim_set_cpu(1);
        walk();
    });
    let held = wait_for(|| STAGE.load(SeqCst) == 1, LIMIT);
    let taker = std::thread::spawn(move || {
        azos_mm::uaccess::shim_set_cpu(2);
        let old = move_leaf_table(root, VA) as usize;
        azos_mm::vmm::shootdown_user_range(root, 0, azos_arch_api::TLB_ALL);
        old
    });
    let freed = wait_for(|| taker.is_finished(), GRACE);
    STAGE.store(2, SeqCst);
    walker.join().expect("the walker");
    let old = taker.join().expect("the taker");
    azos_mm::uaccess::shim_set_walk_hook(None);
    assert!(held, "the walk is no read section");
    assert!(!freed, "the table could be freed under the walker");
    old as *mut u64
}

/// A root with one resident anonymous page at [`VA`].
fn one_page() -> usize {
    let pt = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(VA as u64);
    assert_eq!(sys_mmap(0, 4 * PAGE_SIZE as u64, 3, 0, ANON, 0), VA as i64);
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), VA).is_ok());
    pt
}

/// A CPU that keeps no Accessed or Dirty state itself has the fault path swap the leaf's word.
#[test]
fn accessed_fault_keeps_table() {
    let _g = serial();
    let pt = one_page();
    walker_keeps_its_table(pt, move || {
        azos_mm::vmm::handle_accessed_fault(pt, VA);
    });
}

/// Mutant `walk-section-open`: the walk runs outside the section.
#[test]
fn translation_keeps_table() {
    let _g = serial();
    let pt = one_page();
    let frame = azos_mm::vmm::translate(pt, VA);
    let seen = std::sync::Arc::new(AtomicUsize::new(0));
    let out = seen.clone();
    walker_keeps_its_table(pt, move || out.store(azos_mm::vmm::translate_user(pt, VA, true).unwrap_or(0), SeqCst));
    assert_eq!(Some(seen.load(SeqCst)), frame);
}

/// The last holder of a copy-on-write page takes it back in the table the root has now, not in the one taken from it.
#[test]
fn break_in_place_keeps_table() {
    let _g = serial();
    let pt = one_page();
    let slot = leaf_slot(pt, VA);
    // SAFETY: the page's leaf in a table of this test's own root.
    let cow = unsafe {
        *slot = ARCH.pte_share_cow(*slot);
        *slot
    };
    let old = walker_keeps_its_table(pt, move || {
        assert!(azos_mm::cow::handle_cow_fault(pt, VA).is_ok());
    });
    // SAFETY: as above; the old table is still this test's.
    assert_eq!(unsafe { *old }, cow, "the break wrote a table the root no longer has");
    assert!(azos_mm::vmm::user_page_writable(pt, VA));
}

static MOVE_ROOT: AtomicUsize = AtomicUsize::new(0);
static OLD_SLOT: AtomicUsize = AtomicUsize::new(0);

fn move_table_now() {
    OLD_SLOT.store(move_leaf_table(MOVE_ROOT.load(SeqCst), VA) as usize, SeqCst);
}

/// **A copy is swapped into the entry the root has under the lock.** The table goes after the break read the entry and before it
/// takes the space's lock: nothing is written to the old one, and the break starts again.
#[test]
fn cow_swap_finds_entry_again() {
    let _g = serial();
    let pt = one_page();
    let slot = leaf_slot(pt, VA);
    // SAFETY: the page's leaf in a table of this test's own root.
    let word = unsafe { *slot };
    let (shared, cow) = (ARCH.pte_phys(word), ARCH.pte_share_cow(word));
    azos_mm::vmm::page_addref(shared).expect("a managed frame");
    unsafe { *slot = cow };
    MOVE_ROOT.store(pt, SeqCst);
    azos_mm::pager::shim_set_install_hook(Some(move_table_now));
    let pa = azos_mm::vmm::translate_user(pt, VA, true);
    azos_mm::pager::shim_set_install_hook(None);
    // SAFETY: the old table is still this test's.
    assert_eq!(unsafe { *(OLD_SLOT.load(SeqCst) as *const u64) }, cow, "a leaf went into a table the root no longer has");
    assert!(pa.is_some_and(|p| p != shared), "the store reaches a copy: {pa:x?}");
    assert_eq!(azos_mm::vmm::page_getref(shared), 1, "one reference went back, once");
}

/// Share the page at [`VA`] with a child again, as a fork leaves it: one more holder, and the entry copy-on-write.
fn share_page(pt: usize) -> usize {
    let slot = leaf_slot(pt, VA);
    // SAFETY: the page's leaf in a table of this test's own root.
    unsafe {
        let frame = ARCH.pte_phys(*slot);
        azos_mm::vmm::page_addref(frame).expect("a managed frame");
        *slot = ARCH.pte_share_cow(*slot);
        frame
    }
}

fn store(pt: usize, byte: u8) {
    let pa = azos_mm::vmm::translate_user(pt, VA, true).expect("a store the mapping allows");
    // SAFETY: a frame of the arena the page maps now.
    unsafe { *(azos_mm::addr::phys_to_virt(pa) as *mut u8) = byte };
}

fn child_exits_sibling_stores_and_forks() {
    let pt = MOVE_ROOT.load(SeqCst);
    let frame = azos_mm::vmm::translate(pt, VA).expect("mapped");
    assert!(!azos_mm::vmm::page_decref(frame), "the parent still maps it");
    store(pt, 0x77);
    share_page(pt);
}

/// **A copy made for a break never brings old bytes back.** After the copy and before the swap the child exits, a sibling thread
/// stores to the page and forks: the entry is copy-on-write again. The store must be in what the late break installs.
/// Mutant `cow-copy-unheld`: the sibling writes the frame in place, the entry reads as it did, and the store is lost.
#[test]
fn late_swap_keeps_store() {
    let _g = serial();
    let pt = one_page();
    store(pt, 0x11);
    share_page(pt);
    MOVE_ROOT.store(pt, SeqCst);
    azos_mm::pager::shim_set_install_hook(Some(child_exits_sibling_stores_and_forks));
    let pa = azos_mm::vmm::translate_user(pt, VA, true).expect("the late store's page");
    azos_mm::pager::shim_set_install_hook(None);
    // SAFETY: as in `store`.
    assert_eq!(unsafe { *(azos_mm::addr::phys_to_virt(pa) as *const u8) }, 0x77, "the sibling's store was lost");
}

static COUNT_AT_SHOT: AtomicUsize = AtomicUsize::new(0);

fn count_at_shootdown(root: usize, _va: usize, _len: usize) {
    if root == MOVE_ROOT.load(SeqCst) {
        COUNT_AT_SHOT.store(azos_mm::vmm::page_getref(OLD_SLOT.load(SeqCst)) as usize, SeqCst);
    }
}

/// **An unmap gives up its count of a shared frame after the shootdown.** Given up before, another holder that goes meanwhile is the
/// last one and frees a frame this space's CPUs still translate to.
/// Mutant `unmap-count-before-shootdown`.
#[test]
fn unmap_counts_after_shootdown() {
    let _g = serial();
    let pt = one_page();
    let frame = share_page(pt);
    MOVE_ROOT.store(pt, SeqCst);
    OLD_SLOT.store(frame, SeqCst);
    COUNT_AT_SHOT.store(0, SeqCst);
    *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = Some(count_at_shootdown);
    let freed = azos_mm::vmm::unmap_user_range_and_free(pt, VA, VA + PAGE_SIZE);
    *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = None;
    assert_eq!(COUNT_AT_SHOT.load(SeqCst), 2, "the count went before the translations did");
    assert_eq!((freed, azos_mm::vmm::page_getref(frame)), (0, 1), "the child has the frame alone");
}

/// The fault's first look, a crash dump's list of maps and the search for a free range hold the table as well.
#[test]
fn fault_look_keeps_table() {
    let _g = serial();
    let pt = one_page();
    let space = azos_sched::shim_space(pt);
    walker_keeps_its_table(pt, move || {
        assert!(azos_mm::pager::resolve_fault(space, VA).is_err(), "the page is there already");
    });
}

#[test]
fn crash_maps_keep_table() {
    let _g = serial();
    let pt = one_page();
    walker_keeps_its_table(pt, move || {
        let mut runs = [azos_mm::vmm::UserRun::default(); 4];
        assert_eq!(azos_mm::vmm::user_runs(pt, &mut runs), (1, 1));
        assert_eq!((runs[0].start, runs[0].end), (VA, VA + PAGE_SIZE));
    });
}

#[test]
fn range_search_keeps_table() {
    let _g = serial();
    let pt = one_page();
    walker_keeps_its_table(pt, move || {
        assert!(!azos_mm::vmm::user_range_vacant(pt, VA, VA + PAGE_SIZE));
        assert!(azos_mm::vmm::user_range_vacant(pt, VA + PAGE_SIZE, VA + 2 * PAGE_SIZE));
    });
}

/// A root on the roster of merged ones, with its own table for the low gigabyte.
fn merged_root() -> usize {
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).expect("a kernel table");
    let root = azos_mm::vmm::create_pagetable().expect("a root");
    let text = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_mm::vmm::map(root, TEXT, text, PagePerms::USER_RX).expect("text");
    let data = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_mm::vmm::map(root, VA, data, PagePerms::USER_RW).expect("data");
    azos_mm::vmm::copy_kernel_entries_to_user(root);
    root
}

/// **A device window mapped late is written into the table the root has.** The merge read the level-1 word, then the table went:
/// it holds the table with its section, reads the word again there, and the window is in the new one.
/// Mutant `merge-trusts-first-read`: the kernel's leaf goes into the table taken away.
#[test]
fn late_window_keeps_table() {
    let _g = serial();
    let root = merged_root();
    walker_keeps_its_table(root, || azos_mm::vmm::map_mmio_region(WINDOW, PAGE_SIZE).expect("a window"));
    assert_eq!(azos_mm::vmm::translate(root, WINDOW), Some(WINDOW), "the root has no way to the device");
    let _ = azos_mm::vmm::destroy_user_pagetable(root);
}

static MAPPER: std::sync::Mutex<Option<std::thread::JoinHandle<bool>>> = std::sync::Mutex::new(None);
static BETWEEN: AtomicUsize = AtomicUsize::new(0);

fn map_window_between() {
    let t = std::thread::spawn(|| azos_mm::vmm::map_mmio_region(WINDOW, PAGE_SIZE).is_ok());
    BETWEEN.store(wait_for(|| t.is_finished(), GRACE) as usize, SeqCst);
    *MAPPER.lock().unwrap() = Some(t);
}

/// **A fork does not take a table a device window is being written into.** The window's merge starts between the fork's look, which
/// found the parent's table blank, and the unhook: it waits, and links the kernel's table where the blank one was.
/// Mutant `fork-prune-unlocked`: the merge writes the blank table, which the fork then frees: the parent cannot reach the device.
#[test]
fn late_window_survives_fork() {
    let _g = serial();
    let root = merged_root();
    assert!(azos_mm::vmm::unmap_user_and_free(root, VA));
    azos_mm::vmm::shim_set_prune_hook(Some(map_window_between));
    let child = azos_mm::vmm::fork_cow(root).expect("fork");
    azos_mm::vmm::shim_set_prune_hook(None);
    let mapped = MAPPER.lock().unwrap().take().expect("the fork found the blank table").join().unwrap();
    assert!(mapped);
    assert_eq!(BETWEEN.load(SeqCst), 0, "a merge ran between the look and the unhook");
    assert_eq!(azos_mm::vmm::translate(root, WINDOW), Some(WINDOW), "the parent lost the window");
    let _ = azos_mm::vmm::destroy_user_pagetable(child);
    let _ = azos_mm::vmm::destroy_user_pagetable(root);
}
