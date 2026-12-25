// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `mmap_file`: an address goes back when nothing names it any more. A sibling thread maps the same file while the call under
// test waits for the device, or between what a revoke read and what it does.

use std::sync::atomic::{AtomicI64, Ordering::SeqCst};

/// The capability the sibling maps through, the address it is after, and whether it unmaps what is there first.
static SIBLING: Mutex<(u64, usize, bool)> = Mutex::new((0, 0, false));
static SIBLING_VA: AtomicI64 = AtomicI64::new(0);

/// The quarantine is over, and `va` is the lowest address ready: the next page goes there. `false`: `va` was not given back.
fn ready_from(va: usize) -> bool {
    super::returned(|r| {
        while r.release_one() {}
        r.take(0, va);
        r.holds(va, va + PAGE_SIZE)
    }) == Some(true)
}

fn sibling_maps(off: usize) {
    let (cap, at, unmap) = *SIBLING.lock().unwrap();
    if unmap {
        assert_eq!(super::sys_munmap(at as u64, PAGE_SIZE as u64), 0);
    }
    assert!(ready_from(at), "the address was not given back");
    SIBLING_VA.store(crate::file_map::sys_file_mmap(cap, PAGE_SIZE as u64, off as u64, RW, SHARED), SeqCst);
}

/// What page `off / PAGE_SIZE` of file `A` holds, through the mapping at `va`.
fn shows(t: &Task, va: usize, off: usize) {
    fault(t, va);
    assert_eq!(&page_bytes(frame(t, va))[..8], &bytes_of(0)[off..off + 8], "the mapping shows another page of its file");
}

/// **The address of a file mapping comes back once its booking and its lease entry are gone.** One `munmap` ends two file mappings; while
/// the first is written back a sibling maps the file of the second there, at another offset. The new mapping keeps its booking,
/// shows its own page, and ends with its capability.
/// Mutant `munmap-address-before-booking`: the call then ends the sibling's booking for its own.
#[test]
fn address_returns_after_booking() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    fill_file(1, PAGE_SIZE);
    let a = task(7301, 51);
    let _h = hooked(&a);
    let (fa, fb) = (open_as(&a, b'A', READ_WRITE), open_as(&a, b'B', READ_WRITE));
    // Its row in the holder table is free when the sibling books, before the row of `upper`.
    let spare = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let upper = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let lower = mmap_ok(&a, fb, PAGE_SIZE, 0, RW, SHARED);
    assert_eq!(lower + PAGE_SIZE, upper, "one range holds both");
    assert_eq!(munmap_as(&a, spare, PAGE_SIZE), 0);
    touch(&a, lower);
    let obj = touch(&a, upper);
    *SIBLING.lock().unwrap() = (fa, upper, false);
    *AT_WRITE.lock().unwrap() = Some(|| {
        assert_eq!(azos_sched::group::shim_mm_depth(), 0, "the layout lock is held while the device is waited for");
        sibling_maps(PAGE_SIZE);
    });
    assert_eq!(munmap_as(&a, lower, 2 * PAGE_SIZE), 0);
    assert!(AT_WRITE.lock().unwrap().is_none(), "nothing was written back");
    assert_eq!(SIBLING_VA.load(SeqCst), upper as i64, "the sibling has the address");
    assert!(booked(&a, obj), "the sibling's booking went with the unmap");
    shows(&a, upper, PAGE_SIZE);
    revoke_cap(&a, fa);
    assert!(!mapped(&a, upper) && !booked(&a, obj), "a mapping no lease lists outlives the revoke");
    assert_eq!(munmap_as(&a, upper, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    drop(a);
    clean();
}

/// **A revoke ends the mappings of its lease, not what has their address now.** The sweep has read the list of the first capability's
/// lease; a sibling unmaps what it lists and maps the file again there through a capability of its own.
/// Mutant `lease-revoke-by-address`.
#[test]
fn swept_lease_spares_new_mapping() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7302, 52);
    let _h = hooked(&a);
    let (f1, f2) = (open_as(&a, b'A', READ_WRITE), open_as(&a, b'A', READ_WRITE));
    let va = mmap_ok(&a, f1, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    *SIBLING.lock().unwrap() = (f2, va, true);
    crate::file_lease::__set_after_sweep(Some(|| {
        crate::file_lease::__set_after_sweep(None);
        sibling_maps(PAGE_SIZE);
    }));
    revoke_cap(&a, f1);
    assert_eq!(SIBLING_VA.load(SeqCst), va as i64, "the sibling has the address");
    assert!(booked(&a, obj), "the revoke of one capability ended a mapping made through another");
    shows(&a, va, PAGE_SIZE);
    revoke_cap(&a, f2);
    assert!(!mapped(&a, va) && !booked(&a, obj), "its own capability ends it");
    drop(a);
    clean();
}

/// `t` runs another image, in a new space: the exec hook as the kernel runs it (`kernel/src/boot/sched/task.rs`), then the old space goes.
fn exec(t: &mut Task) {
    let old = core::mem::replace(&mut t.pt, azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize());
    enter(t);
    azos_ipc::memobj::memobj_exec(t.tid, old);
    crate::file_lease::image_replaced(t.tid);
    azos_sched::shim_forget_space(old);
    azos_sched::update_user_mmap_low(azos_sched::user_mmap_area().1 as u64);
}

/// **An exec leaves neither lease entry nor reference of the old image's file mappings.** A program that execs itself with a file mapped,
/// more often than a file has holder rows, still maps it; and the revoke of the capability the old image mapped through
/// leaves the new image's mapping at the same address.
/// Mutants `exec-lease-listed`, `exec-file-reference-kept`.
#[test]
fn exec_drops_file_mappings() {
    let _g = serial();
    clean();
    fill_file(0, PAGE_SIZE);
    let mut a = task(7303, 53);
    let _h = hooked(&a);
    let (f1, f2) = (open_as(&a, b'A', READ_WRITE), open_as(&a, b'A', READ_WRITE));
    let first = mmap_ok(&a, f1, PAGE_SIZE, 0, RW, SHARED);
    touch(&a, first);
    for _ in 0..=azos_ipc::memobj::MAX_MEMOBJ_HOLDERS {
        exec(&mut a);
        assert_eq!(crate::file_lease::__live_for_tests(), 0, "a lease lists a mapping of a space that is gone");
        assert_eq!(mmap_ok(&a, f1, PAGE_SIZE, 0, RW, SHARED), first);
    }
    exec(&mut a);
    assert_eq!(mmap_ok(&a, f2, PAGE_SIZE, 0, RW, SHARED), first);
    let obj = touch(&a, first);
    revoke_cap(&a, f1);
    assert!(mapped(&a, first) && booked(&a, obj), "the old image's capability ended the new one's mapping");
    revoke_cap(&a, f2);
    assert!(!mapped(&a, first) && !booked(&a, obj));
    drop(a);
    clean();
}
