// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `swap_rows`: a share revoked between a fault's look and its install.
use std::sync::atomic::{AtomicBool, AtomicUsize};

static REVOKED_PT: AtomicUsize = AtomicUsize::new(0);
static REVOKED_VA: AtomicUsize = AtomicUsize::new(0);
static LEAF_AFTER_REVOKE: AtomicBool = AtomicBool::new(false);

fn revoke_share_now() {
    let key = azos_caps::cap_store::domain_key_of(HOOK_TID.load(Ordering::SeqCst));
    mo::memobj_warrant_swept(HOOK_OBJ.load(Ordering::SeqCst), key);
}

fn note_leaf_after_revoke() {
    if translate(REVOKED_PT.load(Ordering::SeqCst), REVOKED_VA.load(Ordering::SeqCst)).is_some() {
        LEAF_AFTER_REVOKE.store(true, Ordering::SeqCst);
    }
}

/// Runs before the caller's own scene: the two would share the tasks' address-space slots. A fault never publishes a leaf of a share revoked after the fault looked: the record is gone
/// before the leaf would be written, and the leaf is never live in a revoked space, not even until a cleanup runs
/// (the hook sees every published leaf before its flush).
fn revoked_share_gets_no_leaf() {
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    resident_without_leaf(&p);
    HOOK_TID.store(b, Ordering::SeqCst);
    HOOK_OBJ.store(p.r, Ordering::SeqCst);
    REVOKED_PT.store(p.pt_b, Ordering::SeqCst);
    REVOKED_VA.store(p.va_b, Ordering::SeqCst);
    LEAF_AFTER_REVOKE.store(false, Ordering::SeqCst);
    pg::shim_set_install_hook(Some(revoke_share_now));
    pg::shim_set_published_hook(Some(note_leaf_after_revoke));
    let r = pg::resolve_fault(azos_sched::shim_space(p.pt_b), p.va_b);
    pg::shim_set_install_hook(None);
    pg::shim_set_published_hook(None);
    assert!(r.is_err(), "the share is gone, so is the mapping the fault was for");
    assert!(!LEAF_AFTER_REVOKE.load(Ordering::SeqCst), "a leaf was live after the revoke returned");
    assert!(translate(p.pt_b, p.va_b).is_none(), "the revoked space holds a leaf");
    assert!(!azos_mm::vmm::user_write_would_be_permitted(p.pt_b, p.va_b), "and a store could go through it");
}

/// A server's loan of a swappable object whose stored page is lost: the page reads zeros, the rest of the object
/// stays shared, and a plain mapping of the same page still fails.
/// **Canary** `loan-restore-kills-canary`: the fault is the server's death.
#[test]
fn unrestorable_loan_reads_zeros() {
    use azos_mm::vmm::{handle_user_fault, Access, UserFault};
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let (pt_a, pt_b) = (ring3(a, SLOT_A), ring3(b, SLOT_B));
    become_task(a, pt_a);
    let h_a = handle(sys_shm_create_typed(2, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, h_a);
    let va_a = sys_shm_map_typed(h_a, 0) as usize;
    let h_b = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let va = sys_shm_map_typed(h_b, azos_abi::syscall_nr::SHM_MAP_LOAN) as usize;
    fill(r, 0, 0x44);
    let kept = fill(r, 1, 0x45);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], mo::memobj_describe_ref(r).unwrap().charge_key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    pg::shim_forget_pool();

    let (sa, sb) = (azos_sched::shim_space(pt_a), azos_sched::shim_space(pt_b));
    assert_eq!(handle_user_fault(sb, va, Access::Read), UserFault::Resolved, "a page that is lost is not the server's death");
    let zero = translate(pt_b, va).expect("a page is there");
    assert!(bytes(zero & !(PAGE_SIZE - 1)).iter().all(|&x| x == 0));
    assert_eq!(translate(pt_b, va + PAGE_SIZE), Some(kept), "the page that is not lost is the object's");
    assert_eq!(handle_user_fault(sa, va_a, Access::Read), UserFault::No, "a mapping that is no loan");
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1, "the object's page is still out, for a later try");
    become_task(b, pt_b);
    assert_eq!(sys_munmap(va as u64, 2 * PAGE_SIZE as u64), 0);
    assert!(translate(pt_b, va).is_none(), "and the loan ends by its address");
}

/// A loan's page that finds no frame to come back to is not lost: the fault says the machine is dry, and the page is the same once
/// there is a frame. Mutant `loan-dry-restore-spins`.
#[test]
fn dry_loan_restore_is_answered() {
    use azos_mm::vmm::{handle_user_fault, Access, UserFault};
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let (pt_a, pt_b) = (ring3(a, SLOT_A), ring3(b, SLOT_B));
    become_task(a, pt_a);
    let h_a = handle(sys_shm_create_typed(2, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, h_a);
    let h_b = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let va = sys_shm_map_typed(h_b, azos_abi::syscall_nr::SHM_MAP_LOAN) as usize;
    fill(r, 0, 0x44);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], mo::memobj_describe_ref(r).unwrap().charge_key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);

    let sb = azos_sched::shim_space(pt_b);
    let held_frames: Vec<_> = core::iter::from_fn(|| azos_mm::pmm::alloc_page().ok()).collect();
    let dry = handle_user_fault(sb, va, Access::Read);
    held_frames.into_iter().for_each(azos_mm::pmm::free_page);
    let served = handle_user_fault(sb, va, Access::Read);
    assert_eq!(dry, UserFault::OutOfMemory, "an access that found no frame passed for a page");
    assert_eq!(served, UserFault::Resolved);
    let back = translate(pt_b, va).expect("a page is there");
    assert!(bytes(back & !(PAGE_SIZE - 1)).iter().all(|&x| x == 0x44), "and it is the page that was stored");
    assert_eq!(sys_munmap(va as u64, 2 * PAGE_SIZE as u64), 0);
}
