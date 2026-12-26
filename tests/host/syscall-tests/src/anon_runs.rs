// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A first touch of an anonymous page maps its whole aligned 64 KiB run (Kconfig `MM_ANON_RUNS`). Without the option every row returns at once: the gate row runs them with it on.
// Canary `anon-run-off-canary`: the fault never takes a run; `anon_fault_maps_whole_run` goes red.
// Canary `fork-run-kept-canary`: the fork's clone shares a leaf of a run without splitting it; `fork_splits_a_run` goes red.
// Canary `teardown-run-base-canary`: the teardown frees the frame a run's word names for every member (Svnapot); `teardown_frees_each_member` goes red.
// Canary `reclaim-run-kept-canary`: the reclaimer takes a page of a run without splitting it and is refused; `reclaim_takes_run_members` goes red.
// Canary `reclaim-split-early-canary`: the reclaimer splits before it takes the space's lock; `reclaim_split_follows_checks` goes red.
// Canary `reclaim-refused-split-unshot-canary`: a take refused after the split does not shoot the run down; `refused_take_shoots_split` goes red.
// Canary `compact-split-unshot-canary`: compaction lifts a page of a run and the split run is not shot down; `compaction_splits_a_run` goes red.
// Canary `contig-run-raw-read-canary`: a change that meets a parked member reads it as absent; `change_waits_for_parked_member` goes red.
// Canary `contig-run-parked-return-canary`: a split that lost the race returns with its word parked; `change_ends_when_run_parked` goes red.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::Mmu;
use azos_mm::pager::{Ages, DomainReclaim, Victim};
use azos_mm::zpool::Reclaimee;
use std::sync::atomic::Ordering;

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
const RO: u64 = 1;
const BRK: u64 = 0x10_0000;
const RUN: usize = 16;

/// Shootdowns the arch shim saw: `(root, va, len)`.
static SHOTS: std::sync::Mutex<Vec<(usize, usize, usize)>> = std::sync::Mutex::new(Vec::new());

fn note_shot(root: usize, va: usize, len: usize) {
    SHOTS.lock().unwrap_or_else(|e| e.into_inner()).push((root, va, len));
}

/// The two encodings of a run: aarch64's hint (each member names its own frame) and riscv64's Svnapot (sixteen identical words naming the base).
const ENCODINGS: [bool; 2] = [false, true];

/// The arch shim answers a 16-page run in the encoding asked for; put back when dropped.
struct RunScene;

impl RunScene {
    fn new(napot: bool) -> Self {
        SHOTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        azos_arch::CONTIG_RUN.store(RUN, Ordering::SeqCst);
        azos_arch::napot::select(napot, napot);
        *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = Some(note_shot);
        RunScene
    }
}

impl Drop for RunScene {
    fn drop(&mut self) {
        *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = None;
        azos_arch::napot::select(false, false);
        azos_arch::CONTIG_RUN.store(0, Ordering::SeqCst);
    }
}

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

fn region(pages: usize) -> usize {
    let r = sys_mmap(0, (pages * PAGE_SIZE) as u64, RW, 0, ANON, 0);
    assert_eq!(r, BRK as i64, "mmap failed: {r}");
    r as usize
}

fn touch(pt: usize, va: usize) {
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), va).is_ok(), "fault at {va:#x}");
}

fn pa(pt: usize, va: usize) -> Option<usize> {
    azos_mm::vmm::translate(pt, va)
}

fn hinted(pt: usize, va: usize) -> bool {
    azos_mm::vmm::leaf(pt, va).is_some_and(|(_, w)| azos_arch::ARCH.pte_is_contig(w))
}

fn used() -> usize {
    azos_mm::shim_pages_in_use()
}

fn committed(pt: usize) -> usize {
    azos_mm::pager::space_pages(azos_sched::shim_space(pt)).1
}

fn page_bytes(pa: usize) -> &'static [u8] {
    // SAFETY: a frame of the host arena, which the shim identity-maps.
    unsafe { core::slice::from_raw_parts(azos_mm::addr::phys_to_virt(pa) as *const u8, PAGE_SIZE) }
}

fn done(pt: usize) {
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// Level-1 and level-0 tables and a slot chunk: what a touched run may leave out after its frames go.
const TABLES: usize = 3;

#[test]
fn anon_fault_maps_whole_run() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        anon_fault_maps_whole_run_in(napot);
    }
}

fn anon_fault_maps_whole_run_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    let before = used();
    touch(pt, base + 5 * PAGE_SIZE);
    let first = pa(pt, base).expect("the run's first page maps");
    assert_eq!(first % (RUN * PAGE_SIZE), 0, "frames aligned to the run");
    for k in 0..RUN {
        let va = base + k * PAGE_SIZE;
        assert_eq!(pa(pt, va), Some(first + k * PAGE_SIZE), "page {k} is frame {k} of the run");
        assert!(hinted(pt, va), "page {k} carries the run hint");
        assert!(page_bytes(first + k * PAGE_SIZE).iter().all(|&b| b == 0), "page {k} handed out zeroed");
    }
    assert_eq!(pa(pt, base + RUN * PAGE_SIZE), None, "the next run is untouched");
    assert_eq!(committed(pt), RUN, "sixteen pages charged");
    assert!(used() - before >= RUN, "sixteen frames out of the allocator");
    // The second run's slot words need a chunk of their own.
    touch(pt, base + (RUN + 3) * PAGE_SIZE);
    assert!(hinted(pt, base + (RUN + 15) * PAGE_SIZE), "the second run is a run too");
    assert_eq!(committed(pt), 2 * RUN);
    done(pt);
}

#[test]
fn partial_region_falls_back() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    let _g = serial();
    let _s = RunScene::new(false);
    let pt = space();
    // The second run lies half past the region's end.
    let base = region(RUN + 8);
    touch(pt, base + (RUN + 2) * PAGE_SIZE);
    assert!(pa(pt, base + (RUN + 2) * PAGE_SIZE).is_some());
    assert!(!hinted(pt, base + (RUN + 2) * PAGE_SIZE), "a 4 KiB leaf");
    assert_eq!(pa(pt, base + RUN * PAGE_SIZE), None, "its neighbour is not mapped");
    assert_eq!(pa(pt, base + (RUN + 3) * PAGE_SIZE), None);
    assert_eq!(committed(pt), 1);
    done(pt);
}

#[test]
fn protect_one_page_breaks_run() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        protect_one_page_breaks_run_in(napot);
    }
}

fn protect_one_page_breaks_run_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let first = pa(pt, base).expect("a run");
    assert!(hinted(pt, base));
    assert_eq!(sys_mprotect((base + 3 * PAGE_SIZE) as u64, PAGE_SIZE as u64, RO), 0);
    for k in 0..RUN {
        let va = base + k * PAGE_SIZE;
        assert!(!hinted(pt, va), "page {k} is a plain leaf");
        assert_eq!(pa(pt, va), Some(first + k * PAGE_SIZE), "page {k} keeps its frame");
    }
    assert!(azos_mm::vmm::translate_user_writable_nofault(pt, base + 3 * PAGE_SIZE).is_none(), "the page is read-only");
    assert!(azos_mm::vmm::translate_user_writable_nofault(pt, base + 4 * PAGE_SIZE).is_some(), "its neighbour is not");
    assert!(SHOTS.lock().unwrap().contains(&(pt, base, RUN * PAGE_SIZE)), "the run was shot down whole");
    done(pt);
}

#[test]
fn munmap_part_keeps_the_rest() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        munmap_part_keeps_the_rest_in(napot);
    }
}

fn munmap_part_keeps_the_rest_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    let before = used();
    touch(pt, base);
    let first = pa(pt, base).expect("a run");
    assert_eq!(sys_munmap((base + 3 * PAGE_SIZE) as u64, PAGE_SIZE as u64), 0);
    assert_eq!(pa(pt, base + 3 * PAGE_SIZE), None);
    for k in (0..RUN).filter(|&k| k != 3) {
        assert_eq!(pa(pt, base + k * PAGE_SIZE), Some(first + k * PAGE_SIZE), "page {k} still maps its frame");
    }
    assert_eq!(sys_munmap(base as u64, (2 * RUN * PAGE_SIZE) as u64), 0);
    assert!(used() - before <= TABLES, "every frame of the run came back, {} still out", used() - before);
    done(pt);
}

static RACE_PT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Another thread's fault on a page of the same run, between the fault's look and its install.
fn another_thread_faults() {
    touch(RACE_PT.load(Ordering::SeqCst), BRK as usize + 7 * PAGE_SIZE);
}

/// A fault that lost its run to another thread between its look and its install gives the run's frames back.
#[test]
fn raced_run_frees_its_frames() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    let _g = serial();
    let _s = RunScene::new(false);
    let pt = space();
    let base = region(2 * RUN);
    RACE_PT.store(pt, Ordering::SeqCst);
    let before = used();
    azos_mm::pager::shim_set_install_hook(Some(another_thread_faults));
    touch(pt, base + 2 * PAGE_SIZE);
    azos_mm::pager::shim_set_install_hook(None);
    assert!(used() - before <= RUN + TABLES, "the lost run's frames stay out: {}", used() - before);
    assert_eq!(committed(pt), RUN);
    assert!(hinted(pt, base + 2 * PAGE_SIZE));
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_splits_a_run() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        fork_splits_a_run_in(napot);
    }
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_splits_a_run_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let first = pa(pt, base).expect("a run");
    SHOTS.lock().unwrap().clear();
    let (child, hold) = azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2), "the clone was refused");
    drop(hold);
    assert!(SHOTS.lock().unwrap().contains(&(pt, base, RUN * PAGE_SIZE)), "the run was split before its leaves were shared");
    for k in 0..RUN {
        let va = base + k * PAGE_SIZE;
        assert!(!hinted(pt, va) && !hinted(child, va), "page {k} is a plain leaf on both sides");
        assert_eq!(pa(child, va), Some(first + k * PAGE_SIZE), "the child maps the parent's frame");
    }
    azos_sched::shim_end_space(child);
    done(pt);
}

/// A page of a run the reclaimer takes leaves alone: the run is split, the other fifteen keep their frames as plain leaves, and a failed store puts the page back.
#[test]
fn reclaim_takes_run_members() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        reclaim_takes_run_members_in(napot);
    }
}

fn reclaim_takes_run_members_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let first = pa(pt, base).expect("a run");
    SHOTS.lock().unwrap().clear();
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base + 3 * PAGE_SIZE };
    assert!(reclaim.unmap(victim), "a page of a run is taken out");
    assert_eq!(pa(pt, base + 3 * PAGE_SIZE), None, "its leaf is the marker");
    for k in (0..RUN).filter(|&k| k != 3) {
        let va = base + k * PAGE_SIZE;
        assert!(!hinted(pt, va), "page {k} is a plain leaf");
        assert_eq!(pa(pt, va), Some(first + k * PAGE_SIZE), "page {k} keeps its frame");
    }
    assert!(SHOTS.lock().unwrap().contains(&(pt, base, RUN * PAGE_SIZE)), "the run was shot down whole, the victim with it");
    reclaim.keep(victim);
    assert_eq!(pa(pt, base + 3 * PAGE_SIZE), Some(first + 3 * PAGE_SIZE), "the failed store put the page back");
    done(pt);
}

/// The split is part of the take, behind the checks of the space: one whose records are gone (as at an exit) or that a fork or a pause holds is left as it is, run whole and nothing shot down.
#[test]
fn reclaim_split_follows_checks() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        reclaim_split_follows_checks_in(napot);
    }
}

fn reclaim_split_follows_checks_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let space = azos_sched::shim_space(pt);
    let roots = [Some(space)];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base + 3 * PAGE_SIZE };
    SHOTS.lock().unwrap().clear();
    let pause = azos_mm::pager::reclaim_pause(space).expect("a space with records");
    assert!(!reclaim.unmap(victim), "a paused space gives nothing");
    assert!(hinted(pt, base), "the run of a paused space is whole");
    assert!(SHOTS.lock().unwrap().is_empty(), "nothing was shot down for it");
    drop(pause);
    azos_mm::pager::forget(space);
    assert!(!reclaim.unmap(victim), "a space without records gives nothing");
    assert!(hinted(pt, base), "its run is whole");
    assert!(SHOTS.lock().unwrap().is_empty(), "nothing was shot down for it either");
    done(pt);
}

/// Compaction lifts a page of a run as the reclaimer does: the run is split under the space's lock and shot down whole, the other fifteen keep their frames as plain leaves, and the way back puts the page where it was.
#[test]
fn compaction_splits_a_run() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        compaction_splits_a_run_in(napot);
    }
}

fn compaction_splits_a_run_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let first = pa(pt, base).expect("a run");
    let va = base + 3 * PAGE_SIZE;
    SHOTS.lock().unwrap().clear();
    let seen = std::cell::Cell::new(None);
    assert!(azos_mm::pager::shim_undo_after(azos_sched::shim_space(pt), va, &|| {
        seen.set(Some((pa(pt, va), (0..RUN).filter(|&k| k != 3).all(|k| !hinted(pt, base + k * PAGE_SIZE) && pa(pt, base + k * PAGE_SIZE) == Some(first + k * PAGE_SIZE)))));
    }));
    assert_eq!(seen.get(), Some((None, true)), "the page is out, the other fifteen are plain leaves on their frames");
    assert!(SHOTS.lock().unwrap().contains(&(pt, base, RUN * PAGE_SIZE)), "the split run was shot down whole");
    assert_eq!(pa(pt, va), Some(first + 3 * PAGE_SIZE), "the way back put the page where it was");
    done(pt);
}

/// A take the checks refuse after the split (the frame is shared) leaves the run split: the run is shot down all the same, or a hart keeps translating the old run entry.
#[test]
fn refused_take_shoots_split() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        refused_take_shoots_split_in(napot);
    }
}

fn refused_take_shoots_split_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let va = base + 3 * PAGE_SIZE;
    let frame = pa(pt, va).expect("a run");
    assert_eq!(azos_mm::cow::page_addref(frame), Ok(()));
    SHOTS.lock().unwrap().clear();
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    assert!(!reclaim.unmap(Victim::Anon { space: pt, va }), "a shared frame is not taken");
    assert!(!hinted(pt, base), "the run was split before the checks that refused it");
    assert!(SHOTS.lock().unwrap().contains(&(pt, base, RUN * PAGE_SIZE)), "the split run was shot down though the take failed");
    assert_eq!(pa(pt, va), Some(frame), "the page keeps its frame");
    assert!(!azos_mm::cow::page_decref(frame), "the count taken above was not the last");
    done(pt);
}

/// Break-before-make on another CPU: the word of a member is parked and returns a moment later as the leaf it was. A change to that page waits for it, instead of reading it as absent and leaving the page as it was.
struct NeedsBbm;

impl NeedsBbm {
    fn on() -> Self {
        azos_arch::NEEDS_BBM.store(true, Ordering::SeqCst);
        NeedsBbm
    }
}

impl Drop for NeedsBbm {
    fn drop(&mut self) {
        azos_arch::NEEDS_BBM.store(false, Ordering::SeqCst);
    }
}

/// The level-0 slot that maps `va` under `root`.
fn l0_slot(root: usize, va: usize) -> *mut u64 {
    let word = |table: usize, i: usize| {
        // SAFETY: an entry of a table page of the host arena, which the shim identity-maps.
        unsafe { *(azos_mm::addr::phys_to_virt(table + i * 8) as *const u64) }
    };
    let l2 = word(root, azos_arch::mmu::vpn2(va));
    let l1 = word(azos_arch::ARCH.pte_phys(l2), azos_arch::mmu::vpn1(va));
    azos_mm::addr::phys_to_virt(azos_arch::ARCH.pte_phys(l1) + azos_arch::mmu::vpn0(va) * 8) as *mut u64
}

#[test]
fn change_waits_for_parked_member() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        change_waits_for_parked_member_in(napot);
    }
}

fn change_waits_for_parked_member_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    let va = base + 3 * PAGE_SIZE;
    let _b = NeedsBbm::on();
    let slot = l0_slot(pt, va);
    // SAFETY: the slot of a page the test mapped; no other thread touches it until the maker starts.
    let leaf = unsafe { *slot };
    unsafe { *slot = azos_arch_api::PTE_BBM_PARK };
    let at = slot as usize;
    let maker = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        // SAFETY: as above; the word is the one the test parked.
        unsafe { core::ptr::write_volatile(at as *mut u64, leaf) };
    });
    assert_eq!(sys_mprotect(va as u64, PAGE_SIZE as u64, RO), 0);
    maker.join().unwrap();
    assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none(), "the page ends read-only, not writable behind a word that was parked");
    assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va + PAGE_SIZE).is_some(), "its neighbour is not");
    done(pt);
}

static SPLIT_FIRST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SPLIT_OLD: std::sync::Mutex<[u64; RUN]> = std::sync::Mutex::new([0; RUN]);
static SPLIT_MAKER: std::sync::Mutex<Option<std::thread::JoinHandle<()>>> = std::sync::Mutex::new(None);

/// What another CPU's split does between this one's first read and its loop: park every member, lift them 100 ms later as 4 KiB leaves.
fn park_the_run() {
    let first = SPLIT_FIRST.load(Ordering::SeqCst) as *mut u64;
    let mut old = SPLIT_OLD.lock().unwrap();
    for k in 0..RUN {
        // SAFETY: the run's slots, which only this hook and the maker touch while the split is in flight.
        unsafe {
            old[k] = *first.add(k);
            *first.add(k) = azos_arch_api::PTE_BBM_PARK;
        }
    }
    let at = first as usize;
    let words = *old;
    *SPLIT_MAKER.lock().unwrap() = Some(std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        for k in 0..RUN {
            let w = azos_arch::ARCH.pte_contig_member(words[k], k);
            // SAFETY: as above.
            unsafe { core::ptr::write_volatile((at as *mut u64).add(k), w) };
        }
    }));
}

/// Two CPUs split one run. The other parks it after this one read its word as a member: this one finds nothing to park and must still wait for the leaf before the caller reads it.
/// Canary `contig-run-parked-return-canary`: the split returns with the word parked.
#[test]
fn change_ends_when_run_parked() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    for napot in ENCODINGS {
        change_ends_when_run_parked_in(napot);
    }
}

fn change_ends_when_run_parked_in(napot: bool) {
    let _g = serial();
    let _s = RunScene::new(napot);
    let pt = space();
    let base = region(2 * RUN);
    touch(pt, base);
    assert!(hinted(pt, base), "a run");
    let va = base + 3 * PAGE_SIZE;
    let _b = NeedsBbm::on();
    SPLIT_FIRST.store(l0_slot(pt, base) as usize, Ordering::SeqCst);
    azos_mm::vmm::shim_set_split_hook(Some(park_the_run));
    let r = sys_mprotect(va as u64, PAGE_SIZE as u64, RO);
    azos_mm::vmm::shim_set_split_hook(None);
    let maker = SPLIT_MAKER.lock().unwrap().take().expect("the hook ran: the split met a run member");
    maker.join().unwrap();
    assert_eq!(r, 0);
    assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none(), "the page ends read-only, not as it was");
    assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va + PAGE_SIZE).is_some(), "its neighbour is not");
    done(pt);
}

/// Tearing a space down frees each member's own frame: a NAPOT word names the run's base for every member, and freeing that frame sixteen times would leak the other fifteen.
#[test]
fn teardown_frees_each_member() {
    host_needs!(azos_limits::MM_ANON_RUNS, "CONFIG_MM_ANON_RUNS=y");
    let _g = serial();
    for napot in ENCODINGS {
        let _s = RunScene::new(napot);
        let before = used();
        let pt = space();
        let base = region(2 * RUN);
        touch(pt, base);
        assert!(hinted(pt, base), "a run");
        azos_sched::shim_forget_space(pt);
        azos_mm::vmm::destroy_user_pagetable(pt);
        azos_sched::set_current_user_pt(0);
        assert!(used() - before <= TABLES, "napot {napot}: {} frames out after the teardown", used() - before);
    }
}
