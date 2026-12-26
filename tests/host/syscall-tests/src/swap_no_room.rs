// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A fault on a page kept on swap, when there is no room to bring its segment back: the real pager, pool and swap over a medium in memory.

use super::harness::{serial, UserHandle};
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::aspace::SpaceRef;
use azos_mm::pager::{self, Ages, DomainReclaim, Victim};
use azos_mm::swap::{Policy, SwapDev, SECTOR};
use azos_mm::swap_extents::{RunIo, RunsDev};
use azos_mm::zpool::{self, Reclaimee};

/// Pages enough for two segments of the pool.
const PAGES: usize = 256;
/// Slots of the area.
const SLOTS: usize = 4;
/// The program's task.
const ME: u32 = 1;

struct Medium(std::sync::Mutex<Vec<u8>>);

impl SwapDev for Medium {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        let at = sector as usize * SECTOR;
        self.0.lock().unwrap()[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    /// Refused to a real-time task, as the block layer does.
    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        if azos_sched::shim_base_priority(ME) < azos_sched::RT_PRIORITY_THRESHOLD {
            return Err(());
        }
        let at = sector as usize * SECTOR;
        buf.copy_from_slice(&self.0.lock().unwrap()[at..at + buf.len()]);
        Ok(())
    }
}

/// Word `i` of page `n`: it compresses, and no two pages are alike.
fn word(n: usize, i: usize) -> u32 {
    match i % 8 {
        0 => 0x4000_0000 + (i as u32 / 8 % 4) * 8 + n as u32 * 0x1_0000,
        3 => i as u32 / 8 % 3 + n as u32,
        _ => 0,
    }
}

/// The bytes of the frame behind `va`, as words.
fn words(pt: usize, va: usize) -> &'static mut [u32] {
    let frame = azos_mm::vmm::translate(pt, va).expect("mapped");
    // SAFETY: a frame of the arena that only this thread uses.
    unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(frame) as *mut u32, PAGE_SIZE / 4) }
}

fn is_page(pt: usize, va: usize, n: usize) -> bool {
    words(pt, va).iter().enumerate().all(|(i, &w)| w == word(n, i))
}

/// A program with a segment of its pages on swap and one more in the pool.
struct Scene {
    pt: usize,
    space: SpaceRef,
    base: usize,
    /// The frames that leave the allocator no two together.
    held: Vec<azos_mm::addr::PhysAddr>,
    /// Pages that were stored, from the first.
    stored: usize,
}

impl Scene {
    fn new() -> Scene {
        azos_crypto::entropy::mix(&[0x5a; 64], 512);
        let medium: &'static Medium = Box::leak(Box::new(Medium(std::sync::Mutex::new(vec![0; SLOTS * zpool::SEGMENT_BYTES]))));
        let sectors = (SLOTS * zpool::SEGMENT_BYTES / SECTOR) as u64;
        let policy = Policy { pinned: |_| false, record: |_| {}, tamper: |slot| panic!("slot {slot} did not verify") };
        assert_eq!(pager::swap_attach(medium, sectors, &[7; 32], policy), Ok(SLOTS));

        let pt = azos_mm::pmm::alloc_page().expect("a root").as_usize();
        azos_sched::set_current_user_pt(pt);
        azos_sched::set_current_task_tid(ME);
        azos_sched::shim_set_page_limit(0);
        azos_sched::shim_set_mem_locked(false);
        azos_sched::shim_set_sched_class(3);
        azos_sched::shim_set_brk(0x10_0000);
        let base = sys_mmap(0, (PAGES * PAGE_SIZE) as u64, 3, 0, u64::MAX, 0);
        assert!(base > 0, "mmap failed: {base}");
        let mut me = Scene { pt, space: azos_sched::shim_space(pt), base: base as usize, held: Vec::new(), stored: 0 };
        let spaces = [Some(me.space)];
        let mut ages = Ages::new();
        let mut reclaim = DomainReclaim::new(&spaces, 0, 0, &mut ages);
        // Store pages until the first segment is full and a second one is open.
        let mut stored = 0;
        while pager::zpool_stats().segments < 2 {
            assert!(stored < PAGES, "the pages never filled a segment");
            me.touch(stored);
            words(pt, me.va(stored)).iter_mut().enumerate().for_each(|(i, w)| *w = word(stored, i));
            let victim = Victim::Anon { space: pt, va: me.va(stored) };
            assert!(reclaim.unmap(victim) && reclaim.store(victim).is_ok(), "page {stored}");
            reclaim.free(victim);
            stored += 1;
        }
        assert!(stored > 3, "a segment holds more than three pages");
        assert!(pager::swap_segment(false), "the full segment goes out");
        assert_eq!(kept(), (1, 1));
        me.stored = stored;
        me
    }

    fn va(&self, n: usize) -> usize {
        self.base + n * PAGE_SIZE
    }

    fn touch(&self, n: usize) {
        assert!(azos_mm::vmm::handle_demand_fault(self.space, self.va(n)).is_ok(), "page {n} is lost to its own program");
    }

    /// The program reads page `n`, and it is what was stored.
    fn reads(&self, n: usize) {
        self.touch(n);
        assert!(is_page(self.pt, self.va(n), n), "page {n} is what was stored");
    }

    /// A few single frames stay free, and no two together.
    fn crowd(&mut self) {
        self.held = core::iter::from_fn(|| azos_mm::pmm::alloc_page().ok()).collect();
        let alone = self.held.iter().enumerate().filter(|(_, p)| p.as_usize() / PAGE_SIZE % 64 == 1).map(|(i, _)| i).take(12).collect::<Vec<_>>();
        assert_eq!(alone.len(), 12);
        for i in alone.into_iter().rev() {
            azos_mm::pmm::free_page(self.held.swap_remove(i));
        }
    }

    fn end(self) {
        azos_sched::set_current_user_pt(0);
        azos_sched::shim_end_space(self.pt);
    }
}

/// Segments in the pool, and on swap.
fn kept() -> (usize, usize) {
    (pager::zpool_stats().segments, pager::zpool_stats().swapped)
}

/// **A program reads its own page back when nothing has room for the segment it is in**: no run of frames is free and no other
/// segment may leave. The page alone is read out of its segment, which stays on swap; with memory again the segment comes back.
/// Canary `swap-fault-dies-when-full-canary`: the fault fails.
#[test]
fn fault_reads_page_with_no_room() {
    host_needs!(zpool::SWAP, "CONFIG_MM_RECLAIM_COMPRESS=y+CONFIG_MM_SWAP_BACKEND_PARTITION=y");
    let _g = serial();
    let mut s = Scene::new();
    s.crowd();
    for n in 0..2 {
        s.reads(n);
        assert_eq!(kept(), (1, 1), "its segment stays where it is");
    }
    core::mem::take(&mut s.held).into_iter().for_each(azos_mm::pmm::free_page);
    s.reads(2);
    assert_eq!(kept(), (2, 0), "with memory the whole segment comes back");
    s.end();
}

struct NoDisk;

impl RunIo for NoDisk {
    fn disk(&self) -> Option<u32> {
        None
    }
    fn write(&self, _: u64, _: u32, _: &[u8]) -> Result<(), ()> {
        Err(())
    }
    fn read(&self, _: u64, _: u32, _: &mut [u8]) -> Result<(), ()> {
        Err(())
    }
    fn discard(&self, _: u64, _: u32) -> Result<(), ()> {
        Err(())
    }
}

struct Leaving {
    space: SpaceRef,
    /// The other page whose fault brings the segment back.
    va: usize,
    /// It happens at this look of the fault under test.
    look: u32,
    held: Vec<azos_mm::addr::PhysAddr>,
}

std::thread_local! {
    static LEAVING: core::cell::Cell<Option<Leaving>> = const { core::cell::Cell::new(None) };
}

/// The segment comes back for another page, and the empty area is taken away.
fn area_leaves() {
    let Some(mut l) = LEAVING.take() else { return };
    l.look -= 1;
    if l.look != 0 {
        LEAVING.set(Some(l));
        return;
    }
    l.held.into_iter().for_each(azos_mm::pmm::free_page);
    assert!(azos_mm::vmm::handle_demand_fault(l.space, l.va).is_ok());
    assert_eq!(kept(), (2, 0), "the segment is back");
    assert_eq!(pager::swap_detach_extents(&RunsDev::<1, NoDisk>::new(NoDisk), &|| false, &|| {}), Ok(()));
}

/// Page 0 is read while the area leaves at that look.
fn read_as_area_leaves(s: &mut Scene, look: u32) {
    LEAVING.set(Some(Leaving { space: s.space, va: s.va(1), look, held: core::mem::take(&mut s.held) }));
    pager::shim_set_found_out_hook(Some(area_leaves));
    let r = azos_mm::vmm::handle_demand_fault(s.space, s.va(0));
    pager::shim_set_found_out_hook(None);
    assert!(LEAVING.take().is_none() && !pager::swap_on(), "the area left during the fault");
    assert!(r.is_ok(), "the page is in the pool, and its program was refused it");
    assert!(is_page(s.pt, s.va(0), 0) && is_page(s.pt, s.va(1), 1));
}

/// A segment found on swap comes back for another page and the area is detached before the fault reaches it.
/// **Mutant** `swap-gone-area-loses-page`.
#[test]
fn page_outlives_its_area() {
    host_needs!(zpool::SWAP, "CONFIG_MM_RECLAIM_COMPRESS=y+CONFIG_MM_SWAP_BACKEND_PARTITION=y");
    let _g = serial();
    let mut s = Scene::new();
    read_as_area_leaves(&mut s, 1);
    s.end();
}

/// The area goes after the fault saw it attached. **Mutant** `swap-closed-area-loses-page`.
#[test]
fn page_in_outlives_its_area() {
    host_needs!(zpool::SWAP, "CONFIG_MM_RECLAIM_COMPRESS=y+CONFIG_MM_SWAP_BACKEND_PARTITION=y");
    let _g = serial();
    let mut s = Scene::new();
    read_as_area_leaves(&mut s, 2);
    s.end();
}

/// The same with no room for the segment, once the fault has turned to the page alone. **Mutant** `swap-late-read-loses-page`.
#[test]
fn lone_read_outlives_area() {
    host_needs!(zpool::SWAP, "CONFIG_MM_RECLAIM_COMPRESS=y+CONFIG_MM_SWAP_BACKEND_PARTITION=y");
    let _g = serial();
    let mut s = Scene::new();
    s.crowd();
    read_as_area_leaves(&mut s, 3);
    s.end();
}

/// A task becomes real-time with pages of its own in the pool and on swap: all of them are in memory when the call answers, the
/// ones on swap read while the task could still use the disk. **Mutant** `rt-entry-reads-swap-late`.
#[test]
fn rt_entry_reads_swap_first() {
    host_needs!(zpool::SWAP, "CONFIG_MM_RECLAIM_COMPRESS=y+CONFIG_MM_SWAP_BACKEND_PARTITION=y");
    let _g = serial();
    let s = Scene::new();
    azos_caps::cap_store::reset(ME);
    azos_sched::shim_bind_domain(ME, 1);
    let warrant = azos_ipc::endpoint::kernel_endpoint_cap(ME, azos_abi::cap::CapPerms::WRITE, azos_devif::key::TIME, 0)
        .map_or(0, |c| c.raw().user_word(ME));
    let base = azos_sched::shim_base_priority(ME);
    let ret = crate::schedctl::sys_schedctl(0, azos_abi::syscall_nr::SCHEDCTL_CLASS_RT, 5, 1_000_000, 10_000_000, warrant);
    azos_sched::rt::set_base_priority(ME as usize, base);
    azos_sched::shim_unbind_domains();
    azos_caps::cap_store::reset(ME);
    assert_eq!(ret, 0, "the entry is refused");
    for n in 0..s.stored {
        assert!(azos_mm::vmm::translate(s.pt, s.va(n)).is_some(), "page {n} is still out");
        assert!(is_page(s.pt, s.va(n), n), "page {n} is what was stored");
    }
    s.end();
}
