// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The frame keeps its owner until the access ends. The hook parks after the frame is found.
// Canary `memobj-word-unlocked-canary`: the release returns at once and the parked access sees the new owner.

use super::harness::serial;
use azos_ipc::memobj::{
    memobj_create_ref, memobj_note_mapping_ref, memobj_page_phys_ref, memobj_release_ref, memobj_take_mapping_ref,
    memobj_with_mapped_word, shim_set_word_hook, MapAccess, MemPerms,
};
use azos_arch_api::PagePerms;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TID: u32 = 0x6C00_0001;
const VA: usize = 0x4000_0000;
const MINE: u32 = 5;
/// The value the wait expects, so a look at the reissued frame matches.
const THEIRS: u32 = 7;

/// A release of one page takes microseconds. Past this, the release got through.
const RELEASE_GRACE: Duration = Duration::from_millis(300);

/// 0 not there yet, 1 parked with its frame found, 2 told to go on.
static STAGE: AtomicU32 = AtomicU32::new(0);

fn park(_pa: usize) {
    STAGE.store(1, SeqCst);
    let t = Instant::now();
    // Bounded: a broken test must fail, not hang the suite.
    while STAGE.load(SeqCst) != 2 && t.elapsed() < Duration::from_secs(10) {
        std::thread::yield_now();
    }
}

fn wait_for(cond: impl Fn() -> bool, limit: Duration) -> bool {
    let t = Instant::now();
    while !cond() {
        if t.elapsed() >= limit {
            return false;
        }
        std::thread::yield_now();
    }
    true
}

struct Outcome<T> {
    freed_under_access: bool,
    /// `alloc_page` handed that frame out again.
    reissued: bool,
    answer: T,
    word_after: u32,
}

fn race<T: Send + 'static>(access: fn() -> T) -> Outcome<T> {
    let pt = azos_mm::pmm::alloc_page().expect("a page-table root").as_usize();
    azos_sched::set_current_task_tid(TID);
    azos_sched::set_current_proc_tid(0);
    azos_sched::set_current_user_pt(pt);
    let r = memobj_create_ref(TID, 1, MemPerms::ReadWrite).expect("a region");
    let frame = memobj_page_phys_ref(r, 0).expect("live").expect("a frame");
    let word = azos_mm::addr::phys_to_virt(frame) as *mut u32;
    unsafe { word.write_volatile(MINE) };
    assert_eq!(memobj_note_mapping_ref(TID, r, azos_sched::shim_space(pt), VA, 1, MapAccess::RW), Ok(true));
    azos_mm::vmm::map(pt, VA, frame, PagePerms::USER_RW).expect("map");

    STAGE.store(0, SeqCst);
    shim_set_word_hook(Some(park));
    // The shim's current task is lent to this thread until the join.
    let accessor = std::thread::spawn(move || {
        azos_sched::shim_serial_enter();
        access()
    });
    assert!(wait_for(|| STAGE.load(SeqCst) == 1, Duration::from_secs(10)), "the access never reached its frame");

    let returned = Arc::new(AtomicBool::new(false));
    let done = returned.clone();
    let releaser = std::thread::spawn(move || {
        let taken = memobj_take_mapping_ref(TID, r);
        let released = memobj_release_ref(TID, r);
        done.store(true, SeqCst);
        (taken, released)
    });
    let freed_under_access = wait_for(|| returned.load(SeqCst), RELEASE_GRACE);

    let mut held = Vec::new();
    let mut reissued = false;
    if freed_under_access {
        for _ in 0..256 {
            let Ok(p) = azos_mm::pmm::alloc_page() else { break };
            held.push(p);
            if p.as_usize() == frame {
                reissued = true;
                unsafe { word.write_volatile(THEIRS) };
                break;
            }
        }
    }
    STAGE.store(2, SeqCst);
    let answer = accessor.join().expect("accessor");
    azos_sched::shim_serial_enter();
    let (taken, released) = releaser.join().expect("releaser");
    shim_set_word_hook(None);
    azos_mm::vmm::unmap(pt, VA);
    azos_sched::set_current_user_pt(0);
    let word_after = unsafe { word.read_volatile() };
    for p in held {
        let _ = azos_mm::pmm::free_page(p);
    }
    assert_eq!(taken, Ok(Some((VA, 1))), "the mapping was taken");
    assert_eq!(released, Ok(()), "the last reference was given back");
    Outcome { freed_under_access, reissued, answer, word_after }
}

/// Divergence `memobj-word-unlocked-canary`: the look reads the new owner's word.
#[test]
fn a_futex_wait_keeps_its_shm_frame_until_its_look_ends() {
    let _g = serial();
    fn wait() -> i64 {
        crate::vdso_notify::sys_futex_wait(VA as u64, MINE as u64, 0)
    }
    let o = race(wait);
    assert!(
        !o.freed_under_access,
        "the region's last release freed the frame of a futex word still being read (reissued: {}, the wait answered {})",
        o.reissued, o.answer,
    );
    assert_eq!(o.answer, 0, "the wait's look reads its own word ({MINE}), not {THEIRS}");
}

/// With the word used outside the table lock the swap stores into the new owner's page.
#[test]
fn a_pi_swap_keeps_its_shm_frame_until_the_swap_ends() {
    let _g = serial();
    fn swap() -> Option<u32> {
        memobj_with_mapped_word(TID, VA, true, |_, _, w| match w.compare_exchange(THEIRS, 9, SeqCst, SeqCst) {
            Ok(v) | Err(v) => v,
        })
        .ok()
        .flatten()
    }
    let o = race(swap);
    assert!(
        !o.freed_under_access,
        "the region's last release freed the frame of a PI word still being swapped (reissued: {}, the new owner's word is now {})",
        o.reissued, o.word_after,
    );
    assert_eq!(o.answer, Some(MINE), "the swap saw its own word, which did not hold {THEIRS}");
}
