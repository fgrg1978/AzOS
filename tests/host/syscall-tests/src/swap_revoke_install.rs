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
