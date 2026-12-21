// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `mmap_file`: the holder of a shared file mapping is what lets a fault install a leaf.

fn host_unmap(root: usize, va: usize, pages: usize) {
    azos_mm::vmm::unmap_user_range_keep(root, va, va + pages * PAGE_SIZE);
}

/// The unmap hook of a revoke, until dropped.
struct UnmapHook;

impl UnmapHook {
    fn install() -> UnmapHook {
        azos_ipc::memobj::set_unmap_hook(host_unmap);
        UnmapHook
    }
}

impl Drop for UnmapHook {
    fn drop(&mut self) {
        azos_ipc::memobj::__clear_hooks_for_tests();
        azos_mm::pager::shim_set_install_hook(None);
    }
}

/// What the sweep of a revoked warrant does to `t`'s share of the cache object.
fn revoke(t: &Task, obj: u32) {
    azos_ipc::memobj::memobj_warrant_swept(obj, azos_caps::cap_store::domain_key_of(t.tid));
}

fn leaf_of(t: &Task, va: usize) -> bool {
    azos_mm::vmm::translate_user(t.pt, va, false).is_some()
}

static REVOKE_AT_INSTALL: Mutex<Option<(u32, u32)>> = Mutex::new(None);

fn revoke_at_install() {
    let (tid, obj) = REVOKE_AT_INSTALL.lock().unwrap().take().expect("armed");
    azos_ipc::memobj::memobj_warrant_swept(obj, azos_caps::cap_store::domain_key_of(tid));
}

/// **A fault after the holder is gone installs nothing.** The mapping's VMA outlives its holder
/// until a reap; a fault there must be the task's, never a writable leaf no holder can find.
/// By hand: `install_leaf` taking a resident frame as cover makes every fault below succeed;
/// `resolve_file_fault` asking the object and not the holder makes the last assertion red.
#[test]
fn fault_after_holder_gone_refused() {
    let _g = serial();
    clean();
    fill_file(0, 3 * PAGE_SIZE + 100);
    let _hook = UnmapHook::install();
    let a = task(7111, 61);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 4 * PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    assert!(leaf_of(&a, va));
    revoke(&a, obj_at(&a, va));
    assert!(!leaf_of(&a, va), "the revoke left the leaf");
    let reads = FILES[0].reads.lock().unwrap().len();
    for k in 0..4 {
        enter(&a);
        let r = azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(a.pt), va + k * PAGE_SIZE);
        assert_eq!(r, Err(azos_common::error::KernelError::NotMapped), "page {k}: a fault after the revoke");
        assert!(!leaf_of(&a, va + k * PAGE_SIZE), "page {k} has a leaf with no holder");
    }
    assert_eq!(FILES[0].reads.lock().unwrap().len(), reads, "a refused fault read the file");
    drop(a);
    clean();
}

/// **A fault that looked before the revoke publishes nothing after it.** The hook runs the revoke
/// where the fault is about to take the space's lock; the check and the publish are one section.
/// By hand: the fault publishing first and asking after, or taking the frame as cover, leaves the leaf.
#[test]
fn early_fault_leaves_no_leaf() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let _hook = UnmapHook::install();
    let a = task(7112, 62);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    let obj = obj_at(&a, va);
    *REVOKE_AT_INSTALL.lock().unwrap() = Some((a.tid, obj));
    azos_mm::pager::shim_set_install_hook(Some(revoke_at_install));
    enter(&a);
    let r = azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(a.pt), va + PAGE_SIZE);
    azos_mm::pager::shim_set_install_hook(None);
    assert_eq!(r, Err(azos_common::error::KernelError::NotMapped));
    assert!(!leaf_of(&a, va + PAGE_SIZE), "the fault published a leaf the revoke could not see");
    assert!(!leaf_of(&a, va));
    drop(a);
    clean();
}

/// **A store between the last flush and the revoke reaches the file.**
/// By hand: `end_write_mapping_locked` returning at once leaves the page clean, and the pass writes nothing.
#[test]
fn store_after_flush_reaches_file() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let _hook = UnmapHook::install();
    let a = task(7113, 63);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    fault(&a, va);
    let obj = obj_at(&a, va);
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1));
    page_bytes(frame(&a, va))[5] = 0xC3;
    revoke(&a, obj);
    assert_eq!(azos_ipc::memobj::memobj_paged_writeback_ref(obj), Ok(1), "the store is flushed after the revoke");
    assert_eq!(bytes_of(0)[5], 0xC3);
    drop(a);
    clean();
}
