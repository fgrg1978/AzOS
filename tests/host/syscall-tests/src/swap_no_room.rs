// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A fault on a page kept on swap, when there is no room to bring its segment back: the real pager, pool and swap over a medium in memory.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::pager::{self, Ages, DomainReclaim, Victim};
use azos_mm::swap::{Policy, SwapDev, SECTOR};
use azos_mm::zpool::{self, Reclaimee};

/// Pages enough for two segments of the pool.
const PAGES: usize = 256;
/// Slots of the area.
const SLOTS: usize = 4;

struct Medium(std::sync::Mutex<Vec<u8>>);

impl SwapDev for Medium {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        let at = sector as usize * SECTOR;
        self.0.lock().unwrap()[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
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

/// **A program reads its own page back when nothing has room for the segment it is in**: no run of frames is free and no other
/// segment may leave. The page alone is read out of its segment, which stays on swap; with memory again the segment comes back.
/// Canary `swap-fault-dies-when-full-canary`: the fault fails.
#[test]
fn fault_reads_page_with_no_room() {
    if !zpool::SWAP {
        eprintln!("NOT RUN: MM_SWAP_BACKEND is off in this cell");
        return;
    }
    let _g = serial();
    azos_crypto::entropy::mix(&[0x5a; 64], 512);
    let medium: &'static Medium = Box::leak(Box::new(Medium(std::sync::Mutex::new(vec![0; SLOTS * zpool::SEGMENT_BYTES]))));
    let sectors = (SLOTS * zpool::SEGMENT_BYTES / SECTOR) as u64;
    let policy = Policy { pinned: |_| false, record: |_| {}, tamper: |slot| panic!("slot {slot} did not verify") };
    assert_eq!(pager::swap_attach(medium, sectors, &[7; 32], policy), Ok(SLOTS));

    let pt = azos_mm::pmm::alloc_page().expect("a root").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(0x10_0000);
    let base = sys_mmap(0, (PAGES * PAGE_SIZE) as u64, 3, 0, u64::MAX, 0);
    assert!(base > 0, "mmap failed: {base}");
    let space = azos_sched::shim_space(pt);
    let va = |n: usize| base as usize + n * PAGE_SIZE;
    let spaces = [Some(space)];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&spaces, 0, 0, &mut ages);
    // Store pages until the first segment is full and a second one is open.
    let mut stored = 0;
    while pager::zpool_stats().segments < 2 {
        assert!(stored < PAGES, "the pages never filled a segment");
        assert!(azos_mm::vmm::handle_demand_fault(space, va(stored)).is_ok());
        words(pt, va(stored)).iter_mut().enumerate().for_each(|(i, w)| *w = word(stored, i));
        let victim = Victim::Anon { space: pt, va: va(stored) };
        assert!(reclaim.unmap(victim) && reclaim.store(victim).is_ok(), "page {stored}");
        reclaim.free(victim);
        stored += 1;
    }
    assert!(stored > 3, "a segment holds more than three pages");
    assert!(pager::swap_segment(false), "the full segment goes out");
    let kept = || (pager::zpool_stats().segments, pager::zpool_stats().swapped);
    assert_eq!(kept(), (1, 1));

    // A few single frames are free, and no two together.
    let mut held: Vec<_> = core::iter::from_fn(|| azos_mm::pmm::alloc_page().ok()).collect();
    let alone = held.iter().enumerate().filter(|(_, p)| p.as_usize() / PAGE_SIZE % 64 == 1).map(|(i, _)| i).take(12).collect::<Vec<_>>();
    assert_eq!(alone.len(), 12);
    for i in alone.into_iter().rev() {
        azos_mm::pmm::free_page(held.swap_remove(i));
    }
    for n in 0..2 {
        assert!(azos_mm::vmm::handle_demand_fault(space, va(n)).is_ok(), "page {n} is lost to its own program");
        assert!(is_page(pt, va(n), n), "page {n} is what was stored");
        assert_eq!(kept(), (1, 1), "its segment stays where it is");
    }

    held.into_iter().for_each(azos_mm::pmm::free_page);
    assert!(azos_mm::vmm::handle_demand_fault(space, va(2)).is_ok());
    assert!(is_page(pt, va(2), 2));
    assert_eq!(kept(), (2, 0), "with memory the whole segment comes back");
    azos_sched::set_current_user_pt(0);
    azos_sched::shim_end_space(pt);
}
