// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `mmap_file`: containment of a shared file mapping follows the degrade level through the worker.

fn take_shoot(root: usize, va: usize, pages: usize) {
    azos_mm::vmm::shootdown_user_range(root, va, pages * PAGE_SIZE);
}

/// The hooks of a revoke and of a take, and the edge from the setter to the worker, until dropped.
struct ContainHooks(UnmapHook);

impl ContainHooks {
    fn install() -> ContainHooks {
        let unmap = UnmapHook::install();
        azos_ipc::memobj::set_take_hooks(azos_mm::vmm::clear_user_leaf_unflushed, take_shoot);
        if !cfg!(feature = "contain-edge-hook-unset-canary") {
            azos_caps::cap::set_degrade_edge_hook(azos_mm::contain::contain_edge);
        }
        ContainHooks(unmap)
    }
}

impl Drop for ContainHooks {
    fn drop(&mut self) {
        azos_caps::cap::__clear_degrade_edge_hook_for_tests();
        azos_caps::cap::degraded_set(false);
        azos_ipc::memobj::memobj_contain_writable_shared(false);
    }
}

/// Without the fault that `translate_user` would take.
fn leaf_reads(t: &Task, va: usize) -> bool {
    azos_mm::vmm::translate_user_readable_nofault(t.pt, va).is_some()
}

fn leaf_writes(t: &Task, va: usize) -> bool {
    azos_mm::vmm::translate_user_writable_nofault(t.pt, va).is_some()
}

fn demand(t: &Task, va: usize) -> Result<(), azos_common::error::KernelError> {
    enter(t);
    azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(t.pt), va)
}

/// **Containment stops the stores of a shared file mapping, keeps what was stored before, and leaving gives the write back.**
/// The setter only counts the edge; the worker turn brings the mapping down. After `contain_done_epoch` a store faults,
/// typed, and the volume holds the bytes stored before it. A read goes on. After the leave a fault installs a write leaf.
/// **Canary** `contain-holder-skipped-canary`: the pass leaves the holder writing, the leaf of the window stays.
/// **Canary** `contain-dirty-skipped-canary`: the pass skips the dirty marks, the store is not flushed after the edge.
#[test]
fn contain_stops_stores_leave_restores() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let _hooks = ContainHooks::install();
    let a = task(7121, 61);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    assert!(leaf_writes(&a, va));
    let obj = obj_at(&a, va);
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1));
    page_bytes(frame(&a, va))[5] = 0xC1;

    let mut applied = false;
    azos_caps::cap::degraded_set(true);
    let edge = azos_mm::contain::contain_edge_seq();
    azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);
    assert!(applied);
    assert_eq!(azos_mm::contain::contain_done_epoch(), edge, "the worker settled the edge");
    assert!(!leaf_reads(&a, va), "the leaf of the window went");
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1), "the store before the edge is flushed");
    assert_eq!(bytes_of(0)[5], 0xC1);

    assert_eq!(demand(&a, va), Ok(()), "a read faults in");
    assert!(leaf_reads(&a, va) && !leaf_writes(&a, va), "a read leaf in a writable mapping");
    assert_eq!(demand(&a, va), Err(azos_common::error::KernelError::AlreadyMapped), "a store to it is refused, typed");
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(0), "nothing stored after the epoch reaches the volume");

    azos_caps::cap::degraded_set(false);
    azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);
    assert!(!applied);
    assert!(!leaf_reads(&a, va), "the read leaf went with the leave");
    assert_eq!(demand(&a, va), Ok(()));
    assert!(leaf_writes(&a, va), "a fault after the leave installs a write leaf");
    drop(a);
    clean();
}

/// **The worker reads the level again.** An enter and a leave before its turn lose nothing and change nothing:
/// the mapping keeps writing, and the epoch is the count of both edges.
/// **Canary** `contain-worker-trusts-edge-canary`: a worker that applies the edge it was told of, and not the level it reads, brings the mapping down.
/// **Canary** `contain-edge-hook-unset-canary`: boot registered no edge hook, the setter counts no edge.
#[test]
fn enter_leave_before_worker_noop() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let _hooks = ContainHooks::install();
    let a = task(7122, 62);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    let before = azos_mm::contain::contain_edge_seq();
    azos_caps::cap::degraded_set(true);
    azos_caps::cap::degraded_set(false);
    assert_eq!(azos_mm::contain::contain_edge_seq(), before + 2);
    let mut applied = false;
    azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);
    assert_eq!(azos_mm::contain::contain_done_epoch(), before + 2);
    assert!(leaf_writes(&a, va), "the leaf was not touched");
    drop(a);
    clean();
}

static STORE_IN_SHOOT: std::sync::Mutex<Option<(usize, usize, u8)>> = std::sync::Mutex::new(None);

/// A shootdown during which another hart's stale entry still writes: the store lands after the leaf went and before the flush.
fn take_shoot_storing(root: usize, va: usize, pages: usize) {
    if let Some((phys, at, byte)) = STORE_IN_SHOOT.lock().unwrap().take() {
        page_bytes(phys)[at] = byte;
    }
    take_shoot(root, va, pages);
}

/// **A store between the containment edge and `contain_done_epoch` is not lost.**
/// One store lands after the setter counted the edge and before the worker's turn; another lands during the pass, after
/// the leaf was cleared and before the shootdown ended. Both are in the volume once the epoch is settled; a store after
/// the epoch is refused (the test above).
/// **Canary** `contain-dirty-skipped-canary`: a pass that skips the dirty marks leaves the page unflushed.
/// **Canary** `contain-shootdown-skipped-canary`: a pass that skips the shootdown never runs the store of the second hold.
#[test]
fn edge_store_reaches_volume() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let _hooks = ContainHooks::install();
    let a = task(7123, 63);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    let phys = frame(&a, va);
    let obj = obj_at(&a, va);
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1));
    azos_ipc::memobj::set_take_hooks(azos_mm::vmm::clear_user_leaf_unflushed, take_shoot_storing);

    azos_caps::cap::degraded_set(true);
    let edge = azos_mm::contain::contain_edge_seq();
    assert!(leaf_writes(&a, va), "the worker has not run: the mapping still writes");
    page_bytes(phys)[9] = 0xD1;
    *STORE_IN_SHOOT.lock().unwrap() = Some((phys, 10, 0xD2));
    let mut applied = false;
    azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);
    assert_eq!(azos_mm::contain::contain_done_epoch(), edge);
    assert!(STORE_IN_SHOOT.lock().unwrap().is_none(), "the shootdown ran");
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1), "the page the stores dirtied is flushed");
    assert_eq!(bytes_of(0)[9], 0xD1, "the store between the edge and the pass");
    assert_eq!(bytes_of(0)[10], 0xD2, "the store during the pass");
    drop(a);
    clean();
}

/// **A window that ends inside the containment pass is shot down and loses no store.** The pass cleared the leaf, which alone said the page
/// was written, and its shootdown is on its way: the `munmap` finds no leaf, gives the address back, and the store is in the file.
/// Mutants `contain-owes-nothing`, `ended-owed-write-lost`.
#[test]
fn unmap_inside_containment_pass() {
    let _g = serial();
    clean();
    fill_file(0, PAGE_SIZE);
    let _hooks = ContainHooks::install();
    let a = task(7124, 62);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    let obj = obj_at(&a, va);
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1), "clean in the cache");
    page_bytes(frame(&a, va))[5] = 0xC2;
    enter(&a);
    let shots = super::harness::shots_within(
        move || assert_eq!(super::sys_munmap(va as u64, PAGE_SIZE as u64), 0),
        || azos_ipc::memobj::memobj_contain_writable_shared(true),
    );
    assert_ne!(shots, 0, "the address went back with a translation of it alive");
    assert_eq!(bytes_of(0)[5], 0xC2, "a store before the unmap is lost");
    drop(a);
    clean();
}

/// **An exit with the leaf of its shared file mapping in gives no frame of the cache away**, outside containment, in it, and with the
/// edge entered or left between the end of the booking and the end of the space. A fault in between installs nothing. The unmap at the
/// booking's end is left out here: the space's end takes a leaf that is still in.
/// **Canary** `mm-rmap-missing-canary`: the space's end leaves the leaf to the sweep, which offers the cache's frame.
#[test]
fn exit_leaves_frame_to_cache() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let _hooks = ContainHooks::install();
    azos_ipc::memobj::set_unmap_hook(|_, _, _| {});
    let mut applied = false;
    let mut level = |on: bool| {
        azos_caps::cap::degraded_set(on);
        azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);
        assert_eq!(applied, on);
    };
    for (at_exit, at_end) in [(false, false), (true, true), (false, true), (true, false)] {
        let a = task(7125, 61);
        let fa = open_as(&a, b'A', READ_WRITE);
        let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
        fault(&a, va);
        if at_exit {
            level(true);
            assert_eq!(demand(&a, va), Ok(()), "a read faults in");
        }
        assert_eq!(leaf_writes(&a, va), !at_exit);
        let (obj, fr) = (obj_at(&a, va), frame(&a, va));
        let bad = azos_mm::pmm::bad_frees();

        enter(&a);
        crate::file_map::exit_writeback(a.tid);
        azos_ipc::memobj::memobj_exec(a.tid, a.pt);
        azos_ipc::memobj::memobj_release_all(a.tid);
        level(at_end);
        assert!(leaf_reads(&a, va), "the leaf is the space's to take");
        assert!(demand(&a, va + PAGE_SIZE).is_err() && !leaf_reads(&a, va + PAGE_SIZE), "a leaf with no booking");
        azos_sched::set_current_user_pt(0);
        azos_sched::shim_end_space(a.pt);

        assert_eq!(azos_ipc::memobj::memobj_page_phys_ref(obj, 0), Ok(Some(fr)), "the cache still names the frame");
        assert!(azos_mm::pmm::is_freeable(fr), "the end of the space freed the cache's frame");
        assert_eq!(azos_ipc::memobj::memobj_paged_close_ref(obj), Ok(()));
        assert_eq!(azos_mm::pmm::bad_frees(), bad, "a frame was freed twice");
        level(false);
        drop(a);
        clean();
    }
}

/// **A leaf that no record names cannot give a frame of the page cache away.** The end of its space, a munmap and the kernel's own free
/// are each refused and counted, and the cache keeps the frame with its bytes. The cache's own drop still frees it.
/// Mutants `cache-frame-unmarked`, `cache-frame-freed-by-leaf`, `cache-frame-mark-kept`.
#[test]
fn stray_leaf_leaves_cache_frame() {
    use azos_mm::{frame::F_FILE, pmm, vmm};
    let _g = serial();
    clean();
    fill_file(0, PAGE_SIZE);
    let _hooks = ContainHooks::install();
    pmm::set_end_program_hook(|_| {});
    let a = task(7126, 61);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    let (obj, fr) = (obj_at(&a, va), frame(&a, va));
    page_bytes(fr)[3] = 0xE7;
    let rw = PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW };
    let kept = |bad: usize| {
        assert_eq!(pmm::bad_frees(), (bad + 1, fr), "the free was not refused");
        assert!(pmm::frame_state(fr).is_some_and(|f| f & F_FILE != 0), "the frame left the cache");
        assert_eq!(azos_ipc::memobj::memobj_page_phys_ref(obj, 0), Ok(Some(fr)));
        assert_eq!(page_bytes(fr)[3], 0xE7);
    };

    let bad = pmm::bad_frees().0;
    let root = || pmm::alloc_page().expect("arena exhausted").as_usize();
    let ended = root();
    vmm::map(ended, 0x2_0000, fr, rw).unwrap();
    assert!(vmm::destroy_user_pagetable_of(ended, pmm::Books::Domain(7)).is_empty());
    kept(bad);
    let running = root();
    vmm::map(running, 0x2_0000, fr, rw).unwrap();
    vmm::unmap_user_range_and_free_tracking(running, 0x2_0000, 0x2_0000 + PAGE_SIZE, &mut [], pmm::Books::Domain(7));
    kept(bad + 1);
    assert!(pmm::try_free_page(azos_mm::addr::PhysAddr::new(fr)).is_err());
    kept(bad + 1);

    drop(a);
    clean();
    assert_eq!(pmm::bad_frees().0, bad + 2, "the cache's own drop was refused");
    assert!(!pmm::is_freeable(fr), "the cache's frame leaked");
}

/// **From the end of its booking no leaf reaches a page of the cache**, at an exit and at an exec: the cache drops the page while the old
/// space still stands, the frame goes to somebody else, and a walk of that space finds nothing. The store made through it is in the file.
/// Mutant `exit-leaf-outlives-booking`.
#[test]
fn ended_booking_leaves_no_leaf() {
    use azos_ipc::memobj;
    let _g = serial();
    for exec in [false, true] {
        clean();
        fill_file(0, PAGE_SIZE);
        let _hooks = ContainHooks::install();
        let a = task(7127, 61);
        let fa = open_as(&a, b'A', READ_WRITE);
        let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
        fault(&a, va);
        let (obj, fr) = (obj_at(&a, va), frame(&a, va));
        page_bytes(fr)[7] = 0xE8;
        let bad = azos_mm::pmm::bad_frees();

        enter(&a);
        if !exec {
            crate::file_map::exit_writeback(a.tid);
        }
        memobj::memobj_exec(a.tid, a.pt);
        if !exec {
            memobj::memobj_release_all(a.tid);
        }
        assert!(!leaf_reads(&a, va), "exec {exec}: a leaf outlived its booking");
        assert!(memobj::memobj_paged_writeback_ref(obj).is_ok());
        assert_eq!(bytes_of(0)[7], 0xE8, "exec {exec}: the store is lost");
        assert!(memobj::memobj_paged_drop_clean(8) >= 1);
        assert_eq!(memobj::memobj_page_phys_ref(obj, 0), Ok(None), "exec {exec}: the page stayed");
        assert!(!azos_mm::pmm::is_freeable(fr), "exec {exec}: the frame did not go back");
        azos_sched::set_current_user_pt(0);
        azos_sched::shim_end_space(a.pt);
        assert_eq!(azos_mm::pmm::bad_frees(), bad);
        drop(a);
        clean();
    }
}
