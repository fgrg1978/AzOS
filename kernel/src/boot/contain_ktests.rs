// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Containment on the real worker: a domain holds a writable shared mapping of a file, the degrade level enters containment, and
//! once the worker has settled the edge the leaf is gone and the store made before it is in the volume; leaving gives the write back.
//!
//! Runtime canary `contain-hook-unset`: boot registers no edge hook, the worker never runs and the leaf stays.

use core::sync::atomic::{AtomicU8, Ordering};

use azos_arch::PagePerms;
use azos_ipc::memobj::{
    memobj_acquire_ref, memobj_create_paged, memobj_install_done_ref, memobj_note_mapping_ref, memobj_paged_close_ref,
    memobj_paged_frame_mapped_ref, memobj_paged_writeback_ref, memobj_release_ref, memobj_take_mapping_ref, MapAccess,
    MemPerms,
};
use azos_mm::pager::{PageBacking, PageIoError, PageKey, PAGE_KEY_LEN};
use azos_mm::{aspace, contain, vmm};

const VA: usize = 0x40_0000;

const STORED: u8 = 0xC1;
const WAIT_MS: u64 = 3000;
const POLL_MS: u64 = 10;

/// The file: its first byte is what a write-back leaves.
static VOLUME: AtomicU8 = AtomicU8::new(0);

struct Volume;

impl PageBacking for Volume {
    fn read_page(&self, _: &PageKey, _: u64, dst: &mut [u8]) -> Result<usize, PageIoError> {
        dst.fill(0);
        Ok(dst.len())
    }

    fn write_page(&self, _: &PageKey, _: u64, src: &[u8]) -> Result<(), PageIoError> {
        VOLUME.store(src[0], Ordering::SeqCst);
        Ok(())
    }
}

static BACKING: Volume = Volume;

fn sleep_ms(ms: u64) {
    let until = azos_time::now() + ms * azos_time::TIMER_FREQ / 1000;
    while azos_time::now() < until {
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    }
}

/// The worker has settled every edge counted so far.
fn settled() -> bool {
    for _ in 0..WAIT_MS / POLL_MS {
        if contain::contain_done_epoch() >= contain::contain_edge_seq() {
            return true;
        }
        sleep_ms(POLL_MS);
    }
    false
}

/// A leaf for page 0 as a fault of the record's space would install it.
fn fault_in(r: u32, root: usize, pt: usize) -> Result<(usize, bool), &'static str> {
    let (frame, write) = memobj_paged_frame_mapped_ref(r, root, 0, VA, true).map_err(|_| "the page was not read in for the mapping")?;
    let leaf = if write { PagePerms::USER_RW } else { PagePerms::USER_RO };
    let mapped = vmm::map(pt, VA, frame, leaf);
    memobj_install_done_ref(r, 0);
    mapped.map_err(|_| "the leaf was not installed")?;
    Ok((frame, write))
}

fn contained_and_back(r: u32, pt: usize, root: usize) -> Result<(), &'static str> {
    let (_, write) = fault_in(r, root, pt)?;
    if !write || vmm::translate_user_writable_nofault(pt, VA).is_none() {
        return Err("the mapping did not write before containment");
    }
    if !azos_mm::uaccess::copy_out(pt, VA, &STORED, 1) {
        return Err("the store through the mapping failed");
    }

    let edges = contain::contain_edge_seq();
    azos_caps::cap::degraded_set(true);
    if contain::contain_edge_seq() != edges + 1 {
        return Err("entering containment counted no edge");
    }
    if !settled() {
        return Err("the worker did not settle the edge");
    }
    if vmm::translate_user_readable_nofault(pt, VA).is_some() {
        return Err("the leaf of a contained shared file mapping is still there");
    }
    if memobj_paged_writeback_ref(r) != Ok(1) || VOLUME.load(Ordering::SeqCst) != STORED {
        return Err("the store made before the edge did not reach the volume");
    }
    if fault_in(r, root, pt)?.1 || vmm::translate_user_writable_nofault(pt, VA).is_some() {
        return Err("a fault in containment got a leaf that writes");
    }

    azos_caps::cap::degraded_set(false);
    if !settled() {
        return Err("the worker did not settle the leave");
    }
    if vmm::translate_user_readable_nofault(pt, VA).is_some() {
        return Err("the read leaf stayed after the leave");
    }
    if !fault_in(r, root, pt)?.1 || vmm::translate_user_writable_nofault(pt, VA).is_none() {
        return Err("leaving containment did not give the write back");
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn contain_takes_a_writable_shared_file_mapping_down_and_gives_it_back() {
        let me = azos_sched::current_task_tid();
        if vmm::va_is_kernel_mapped(VA) {
            return Err("the probe address is a kernel address");
        }
        let r = memobj_create_paged(&BACKING, PageKey([0x5A; PAGE_KEY_LEN]), 0, 1, azos_arch::PAGE_SIZE as u64, MemPerms::ReadWrite)
            .map_err(|_| "no paged object")?;
        let pt = vmm::create_pagetable().map_err(|_| "no page table")?;
        let Some(space) = aspace::create(pt) else {
            vmm::destroy_user_pagetable(pt);
            let _ = memobj_paged_close_ref(r);
            return Err("no address space");
        };
        VOLUME.store(0, Ordering::SeqCst);
        let held = memobj_acquire_ref(me, r).is_ok() && memobj_note_mapping_ref(me, r, space, VA, 1, MapAccess::RW) == Ok(true);
        let verdict = if held { contained_and_back(r, pt, space.root()) } else { Err("the mapping was not recorded") };
        azos_caps::cap::degraded_set(false);
        let _ = settled();
        let _ = memobj_take_mapping_ref(me, r);
        let _ = memobj_release_ref(me, r);
        aspace::destroy(space);
        let _ = memobj_paged_close_ref(r);
        verdict
    }
}
