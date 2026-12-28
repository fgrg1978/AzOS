// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Tests of the lease a shared file mapping holds on its `Cap<File>`; part of `mmap_file`.

use super::harness::table_handle;
use azos_abi::cap::CapHandle;
use azos_caps::cap_store;

struct Hooks;

impl Drop for Hooks {
    fn drop(&mut self) {
        cap_store::__clear_lease_hook_for_tests();
        azos_ipc::memobj::__clear_hooks_for_tests();
    }
}

fn unmap(root: usize, va: usize, pages: usize) {
    azos_mm::vmm::unmap_user_range_keep(root, va, va + pages * PAGE_SIZE);
}

/// The page-table side of a revoke is the kernel's: the host gets a hook that clears leaves.
fn hooked(t: &Task) -> Hooks {
    cap_store::__clear_lease_hook_for_tests();
    cap_store::set_lease_hook(crate::file_lease::lease_swept);
    azos_ipc::memobj::set_unmap_hook(unmap);
    enter(t);
    Hooks
}

fn revoke_cap(t: &Task, cap: u64) -> u64 {
    enter(t);
    let h = cap_store::revoke_confirmed(t.tid, table_handle(t.tid, cap as u64)).expect("revoke");
    h.user_word(t.tid)
}

/// A leaf in `t`'s tables, looked up as another task: the owner's own lookup would fault the page in again.
fn mapped(t: &Task, va: usize) -> bool {
    azos_sched::set_current_user_pt(0);
    let leaf = azos_mm::vmm::translate_user(t.pt, va, false).is_some();
    enter(t);
    leaf
}

fn booked(t: &Task, obj: u32) -> bool {
    azos_ipc::memobj::memobj_has_mapping_ref(t.tid, obj) == Ok(true)
}

fn send_copy(from: &Task, to: &Task, cap: u64) -> u64 {
    use crate::file_ops::FileOps;
    use azos_caps::cap::{derive_warrant, CapExt, DeriveSpec};
    let h = table_handle(from.tid, cap);
    let owner = cap_store::domain_key_of(from.tid);
    let parent = azos_decision::warrant_ref(owner, h.slot().try_into().unwrap(), h.generation().try_into().unwrap());
    let (fd, rights, warrant) = cap_store::with_table(from.tid, |t| {
        let (_, rights, fd) = t.peek_raw(h).unwrap();
        let (rights, warrant) = derive_warrant(parent, rights, &t.warrant_of(h).unwrap(), &DeriveSpec::SAME).unwrap();
        t.note_child(h);
        (fd, rights, warrant)
    }).unwrap();
    let fd = u32::try_from(Disk.dup(fd as i32)).expect("independent descriptor");
    cap_store::with_table(to.tid, |t| {
        t.grant_warranted(azos_abi::cap::ty::FILE, rights, fd, CapExt::NONE, warrant).unwrap()
    }).unwrap().user_word(to.tid)
}

fn close_cap(t: &Task, cap: u64) {
    enter(t);
    assert_eq!(crate::handlers::sys_close_typed(cap), 0);
}

/// Fault the first page of a mapping in and report its object.
fn touch(t: &Task, va: usize) -> u32 {
    fault(t, va);
    obj_at(t, va)
}

#[test]
fn deadline_ends_resident_mapping() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7201, 51);
    let _h = hooked(&a);
    azos_caps::cap::set_clock(|| 1);
    let plain = open_as(&a, b'A', READ_WRITE);
    let timed = super::harness::caveated(a.tid, plain, azos_caps::cap::caveat::EXPIRY, 8);
    let other = mmap_ok(&a, plain, PAGE_SIZE, 0, RW, SHARED);
    touch(&a, other);
    use std::sync::atomic::{AtomicBool, Ordering};
    static WOKEN: AtomicBool = AtomicBool::new(false);
    WOKEN.store(false, Ordering::SeqCst);
    cap_store::set_sweeper_hook(|| WOKEN.store(true, Ordering::SeqCst));
    let va = mmap_ok(&a, timed, 2 * PAGE_SIZE, 0, RW, SHARED);
    cap_store::__clear_sweeper_hook_for_tests();
    assert!(WOKEN.load(Ordering::SeqCst));
    touch(&a, va);
    assert_eq!(mmap_as(&a, timed, PAGE_SIZE, 0, RW, PRIVATE), Status::CapPerms.to_syscall_ret());
    assert_eq!(crate::file_lease::next_end(), Some(8));
    close_cap(&a, timed);
    let slots = cap_store::occupied(a.tid);
    azos_caps::cap::set_clock(|| 7);
    crate::file_lease::end_due();
    assert!(mapped(&a, va));
    azos_mm::pager::shim_set_install_hook(Some(|| azos_caps::cap::set_clock(|| 8)));
    let late = demand_page(&a, va + PAGE_SIZE);
    azos_mm::pager::shim_set_install_hook(None);
    assert!(late.is_err());
    assert!(!mapped(&a, va + PAGE_SIZE));
    assert!(demand_page(&a, va + PAGE_SIZE).is_err());
    crate::file_lease::end_due();
    assert!(!mapped(&a, va));
    assert_eq!(cap_store::occupied(a.tid), slots - 1);
    use azos_mm::vmm::{handle_user_fault, Access, UserFault};
    assert_eq!(handle_user_fault(azos_sched::shim_space(a.pt), va, Access::Write), UserFault::No);
    assert!(mapped(&a, other));
    assert_eq!(crate::file_lease::next_end(), None);
    azos_caps::cap::set_clock(|| u64::MAX);
    drop(a);
    clean();
}

#[test]
fn revoke_ends_shared_mappings() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    fill_file(1, 2 * PAGE_SIZE);
    let a = task(7201, 51);
    let _h = hooked(&a);
    let (fa, fb) = (open_as(&a, b'A', READ_WRITE), open_as(&a, b'B', READ));
    let rw = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    let ro = mmap_ok(&a, fb, 2 * PAGE_SIZE, 0, RO, SHARED);
    let (o_rw, o_ro) = (touch(&a, rw), touch(&a, ro));
    page_bytes(frame(&a, rw))[0] = 0x5A;
    assert!(mapped(&a, rw) && booked(&a, o_rw) && mapped(&a, ro) && booked(&a, o_ro));

    let fa2 = revoke_cap(&a, fa);
    assert!(!mapped(&a, rw), "a store through the revoked mapping must not find a leaf");
    assert!(!booked(&a, o_rw), "the revoked mapping is no holder of its cache object");
    assert!(mapped(&a, ro) && booked(&a, o_ro), "another file's mapping is not touched");
    assert_ne!(fa2, fa, "the handle is replaced");
    assert!(mmap_as(&a, fa, PAGE_SIZE, 0, RW, SHARED) < 0, "the old handle maps nothing");
    let again = mmap_ok(&a, fa2, PAGE_SIZE, 0, RW, SHARED);
    assert!(booked(&a, obj_at(&a, again)), "the replacement handle maps again");

    revoke_cap(&a, fb);
    assert!(!mapped(&a, ro) && !booked(&a, o_ro), "a read-only shared mapping ends with its capability as well");
    drop(a);
    clean();
}

/// One window of a file at two addresses of a process, with different access: a revoke ends both.
/// Mutant `lease-sweeps-one-map`.
#[test]
fn revoke_ends_both_maps() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7261, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let rw = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    let ro = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RO, SHARED);
    let obj = touch(&a, rw);
    assert_eq!(touch(&a, ro), obj, "one object behind both");
    assert!(mapped(&a, rw) && mapped(&a, ro));

    revoke_cap(&a, fa);
    assert!(!mapped(&a, rw) && !mapped(&a, ro), "a second address outlives the revoke");
    assert!(!booked(&a, obj), "nor is the process a holder of the object");
    drop(a);
    clean();
}

#[test]
fn copy_holder_ends_own_subtree() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, b) = (task(7202, 51), task(7203, 52));
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let fb = send_copy(&a, &b, fa);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    let vb = mmap_ok(&b, fb, 2 * PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    touch(&b, vb);
    assert!(booked(&a, obj) && booked(&b, obj), "two domains hold one object");

    revoke_cap(&b, fb);
    assert!(!mapped(&b, vb) && !booked(&b, obj), "the copy's own revoke ends its mapping");
    assert!(mapped(&a, va) && booked(&a, obj), "the other domain's holder stays");

    let fb2 = send_copy(&a, &b, fa);
    let vb2 = mmap_ok(&b, fb2, 2 * PAGE_SIZE, 0, RW, SHARED);
    touch(&b, vb2);
    revoke_cap(&a, fa);
    assert!(!mapped(&a, va) && !booked(&a, obj), "the source's revoke ends its own mapping");
    assert!(!mapped(&b, vb2) && !booked(&b, obj), "and the mapping made through a copy of it");
    drop((a, b));
    clean();
}

#[test]
fn ancestor_revoke_ends_after_close() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    fill_file(2, 2 * PAGE_SIZE);
    let (a, b) = (task(7204, 51), task(7205, 52));
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let fb = send_copy(&a, &b, fa);
    let vb = mmap_ok(&b, fb, 2 * PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&b, vb);
    close_cap(&b, fb);
    assert!(mapped(&b, vb) && booked(&b, obj), "close(fd) does not end a mapping");
    revoke_cap(&a, fa);
    assert!(!mapped(&b, vb) && !booked(&b, obj), "the ancestor's revoke reaches a mapping whose descriptor is closed");

    let fc = open_as(&a, b'C', READ_WRITE);
    let held = cap_store::occupied(a.tid);
    let vc = mmap_ok(&a, fc, 2 * PAGE_SIZE, 0, RW, SHARED);
    let oc = touch(&a, vc);
    assert_eq!(cap_store::occupied(a.tid), held + 1, "the mapping holds one lease slot");
    close_cap(&a, fc);
    assert!(mapped(&a, vc) && booked(&a, oc), "a closed root descriptor leaves its mapping");
    assert_eq!(munmap_as(&a, vc, 2 * PAGE_SIZE), 0);
    assert_eq!(cap_store::occupied(a.tid), held - 1, "the unmap gives the lease slot back, with the closed capability");
    drop((a, b));
    clean();
}

#[test]
fn unmap_exit_return_lease() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7206, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let base = cap_store::occupied(a.tid);
    for _ in 0..3 * azos_ipc::memobj::MAX_MEMOBJS {
        let v = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
        assert_eq!(munmap_as(&a, v, PAGE_SIZE), 0);
    }
    assert_eq!(cap_store::occupied(a.tid), base, "every unmap returned its slot");
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "and its group");

    mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    assert_eq!(crate::file_lease::__live_for_tests(), 1);
    crate::file_map::exit_writeback(a.tid);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "exit frees the groups of the domain");
    drop(a);
    clean();
}

#[test]
fn revoke_before_booking_leaves_none() {
    static WHO: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn revoke_now() {
        let (who, cap) = (WHO.load(std::sync::atomic::Ordering::SeqCst), CAP.load(std::sync::atomic::Ordering::SeqCst));
        cap_store::revoke_confirmed(who as u32, table_handle(who as u32, cap as u64)).expect("revoke");
    }
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7207, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    WHO.store(a.tid as u64, std::sync::atomic::Ordering::SeqCst);
    CAP.store(fa, std::sync::atomic::Ordering::SeqCst);
    crate::file_lease::__set_after_enter(Some(revoke_now));
    let used = azos_mm::shim_pages_in_use();
    let r = mmap_as(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    crate::file_lease::__set_after_enter(None);
    assert!(r < 0, "the mapping was granted although its capability was revoked first: {r}");
    let mut out = [azos_mm::pager::FileRegion::NONE; 8];
    let n = azos_mm::pager::file_regions_in(azos_sched::shim_space(a.pt), 0, azos_sched::user_mmap_area().1, &mut out).expect("regions");
    assert_eq!(n, 0, "the refused mapping left no region");
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "and no group");
    assert_eq!(azos_mm::shim_pages_in_use(), used);
    drop(a);
    clean();
}

#[test]
fn one_lease_covers_every_window() {
    let _g = serial();
    clean();
    fill_file(0, (WINDOW + 2) * PAGE_SIZE);
    let a = task(7208, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let held = cap_store::occupied(a.tid);
    let first = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let second = mmap_ok(&a, fa, PAGE_SIZE, WINDOW * PAGE_SIZE, RW, SHARED);
    let (o1, o2) = (touch(&a, first), touch(&a, second));
    assert_ne!(o1, o2, "two windows are two cache objects");
    assert_eq!(cap_store::occupied(a.tid), held + 1, "one lease for the capability, not one per window");
    assert_eq!(crate::file_lease::__live_for_tests(), 1);

    assert_eq!(munmap_as(&a, first, PAGE_SIZE), 0);
    assert_eq!(cap_store::occupied(a.tid), held + 1, "the lease stays while a window is mapped");
    revoke_cap(&a, fa);
    assert!(!mapped(&a, second) && !booked(&a, o2), "the revoke ends the window the group still lists");
    assert_eq!(munmap_as(&a, second, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "the last unmap frees the dead group");
    drop(a);
    clean();
}

fn slow_unmap(root: usize, va: usize, pages: usize) {
    std::thread::sleep(std::time::Duration::from_micros(300));
    unmap(root, va, pages);
}

/// **Two revokers in two tables return only after every hook of the sweep ran, whichever hart ran it.**
/// Both leases are marked before either sweep scans; one sweep then runs both hooks, and the other revoker must not
/// return on the epoch alone while its own hook is still to run.
/// By hand: `hooks-inflight-ignored-canary` lets the epoch confirm with a hook in flight, and the revoker that
/// did not run its hook returns with its mapping still live.
#[test]
fn revokers_return_after_every_hook() {
    use std::sync::{Arc, Barrier};
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    fill_file(2, 2 * PAGE_SIZE);
    let (a, b) = (task(7209, 53), task(7210, 54));
    let _h = hooked(&a);
    azos_ipc::memobj::set_unmap_hook(slow_unmap);
    for _ in 0..40 {
        let (fa, fb) = (open_as(&a, b'A', READ_WRITE), open_as(&b, b'C', READ_WRITE));
        let (va, vb) = (mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED), mmap_ok(&b, fb, PAGE_SIZE, 0, RW, SHARED));
        let (oa, ob) = (touch(&a, va), touch(&b, vb));
        azos_sched::set_current_user_pt(0);
        let gate = Arc::new(Barrier::new(2));
        let run = |t: &Task, cap: u64, va: usize, obj: u32| {
            let (gate, tid, pt) = (gate.clone(), t.tid, t.pt);
            std::thread::spawn(move || {
                gate.wait();
                let r = cap_store::revoke_confirmed(tid, table_handle(tid, cap as u64));
                let live = azos_mm::vmm::translate_user(pt, va, false).is_some();
                let held = azos_ipc::memobj::memobj_has_mapping_ref(tid, obj) == Ok(true);
                (r, live, held)
            })
        };
        let (ta, tb) = (run(&a, fa, va, oa), run(&b, fb, vb, ob));
        let (ra, rb) = (ta.join().unwrap(), tb.join().unwrap());
        for (r, live, held) in [&ra, &rb] {
            if r.is_ok() {
                assert!(!live && !held, "a revoke that answered ok left its mapping live");
            }
        }
        assert!(ra.0.is_ok() || rb.0.is_ok(), "the revoker that ran the sweep confirms it");
        assert!(!leaf_of(&a, va) && !booked(&a, oa) && !leaf_of(&b, vb) && !booked(&b, ob), "both mappings are gone once both returned");
        enter(&a);
        assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
        assert_eq!(munmap_as(&b, vb, PAGE_SIZE), 0);
        for (t, r) in [(&a, ra.0), (&b, rb.0)] {
            if let Ok(h) = r {
                close_cap(t, h.user_word(t.tid));
            }
        }
    }
    drop((a, b));
    clean();
}

/// **Two revokers of the same capability: one replaces the handle, the other finds it stale, and neither returns
/// while the mapping lives.**
/// By hand: `file-lease-not-swept-canary` leaves the mapping live for both.
#[test]
fn two_revokers_leave_no_mapping() {
    use std::sync::{Arc, Barrier};
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7211, 53);
    let _h = hooked(&a);
    azos_ipc::memobj::set_unmap_hook(slow_unmap);
    for _ in 0..40 {
        let fa = open_as(&a, b'A', READ_WRITE);
        let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
        let oa = touch(&a, va);
        azos_sched::set_current_user_pt(0);
        let gate = Arc::new(Barrier::new(2));
        let (tid, pt) = (a.tid, a.pt);
        let spawn = || {
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.wait();
                let r = cap_store::revoke_confirmed(tid, table_handle(tid, fa as u64));
                let live = azos_mm::vmm::translate_user(pt, va, false).is_some();
                let held = azos_ipc::memobj::memobj_has_mapping_ref(tid, oa) == Ok(true);
                (r.ok().map(|h| h.user_word(tid)), live, held)
            })
        };
        let (t1, t2) = (spawn(), spawn());
        let (r1, r2) = (t1.join().unwrap(), t2.join().unwrap());
        for (h, live, held) in [r1, r2] {
            if h.is_some() {
                assert!(!live && !held, "a revoke that answered ok left the mapping live");
            }
        }
        let new = r1.0.or(r2.0).expect("one of the two revokes replaced the handle");
        assert!(r1.0.is_none() || r2.0.is_none(), "the old handle names one capability, replaced once");
        assert!(!leaf_of(&a, va) && !booked(&a, oa), "after both returned no mapping is left");
        enter(&a);
        assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
        close_cap(&a, new);
    }
    drop(a);
    clean();
}

/// **The lease paths take their locks in one order.** A mapper entering and forgetting groups, a revoker running the hooks, a
/// holder of a table slot deriving and closing leases, and an exit releasing a domain run against one another. The host has
/// no lockdep, so a deadlock shows as a run that does not finish.
/// By hand: the hook running the holder revoke with the leases lock held, the table lock taken under the leases lock, or
/// the lease slot closed under the leases lock hangs this run.
#[test]
fn lease_paths_do_not_deadlock() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{mpsc, Arc};
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, b) = (task(7212, 55), task(7213, 56));
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    azos_sched::set_current_user_pt(0);
    let cur = Arc::new(core::sync::atomic::AtomicUsize::new(table_handle(a.tid, fa).to_word()));
    let (tid, other) = (a.tid, b.tid);
    let (tx, rx) = mpsc::channel();
    let spawn = |body: Box<dyn FnOnce() + Send>| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            body();
            tx.send(()).unwrap();
        })
    };
    let c = cur.clone();
    spawn(Box::new(move || {
        for _ in 0..400 {
            if let Ok(id) = crate::file_lease::enter(tid, 0, c.load(Ordering::SeqCst), &[(obj, va)], 0) {
                crate::file_lease::alive(id);
            }
            crate::file_lease::forget_all(tid, &[(obj, va)]);
        }
    }));
    let c = cur.clone();
    spawn(Box::new(move || {
        for _ in 0..400 {
            match cap_store::revoke_confirmed(tid, CapHandle::from_word(c.load(Ordering::SeqCst)).expect("a table handle")) {
                Ok(h) => c.store(h.to_word(), Ordering::SeqCst),
                Err(_) => break,
            }
        }
    }));
    let c = cur.clone();
    spawn(Box::new(move || {
        for _ in 0..400 {
            if let Ok((l, _)) = cap_store::derive_lease(tid, CapHandle::from_word(c.load(Ordering::SeqCst)).expect("a table handle"), 0x00FF_FFFF) {
                cap_store::close_lease(tid, l);
            }
        }
    }));
    spawn(Box::new(move || {
        for _ in 0..400 {
            crate::file_lease::release_owner(other);
            crate::file_lease::lease_swept(0x00FF_FFFF, tid);
        }
    }));
    for _ in 0..4 {
        rx.recv_timeout(std::time::Duration::from_secs(30)).expect("a lease path did not finish: lock order");
    }
    crate::file_lease::release_owner(tid);
    drop((a, b));
    clean();
}

/// **The lease slot is the kernel's: a process that forges its handle can neither close it, map or protect through it,
/// nor revoke it, and the mapping still ends with the file capability.** `memobj_protect_ref` refuses a file's
/// object, so the Shm protect form is no way to change what a file mapping may do.
/// By hand: a close that deletes `FILE_MAP` slots, or a revoke that accepts them, leaves the mapping live after the
/// revoke of its file capability.
#[test]
fn forged_lease_ops_are_refused() {
    use azos_abi::syscall_nr::SHM_MAP_OP_PROTECT;
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7214, 57);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    let lease = crate::file_lease::__lease_handle_for_tests(a.tid).expect("a lease") as u64;
    let held = cap_store::occupied(a.tid);
    enter(&a);
    for (what, r) in [
        ("cap_close", crate::caps::sys_cap_close(lease)),
        ("close", crate::handlers::sys_close_typed(lease)),
        ("cap_revoke", crate::caps::sys_cap_revoke(lease, &mut crate::dispatch::SyscallOut::new())),
        ("shm map", crate::ipc_handlers::sys_shm_map_typed(lease, 0)),
        ("shm protect", crate::ipc_handlers::sys_shm_map_typed(lease, SHM_MAP_OP_PROTECT)),
    ] {
        assert!(r < 0, "{what} on the lease handle answered {r}");
    }
    assert_eq!(cap_store::occupied(a.tid), held, "the lease slot is still there");
    assert!(mapped(&a, va) && booked(&a, obj));
    revoke_cap(&a, fa);
    assert!(!mapped(&a, va) && !booked(&a, obj), "the revoke still ends the mapping");
    drop(a);
    clean();
}

/// Exhaust the cache object's spare holder rows so a new mapping fails after lease admission.
fn refuse_next_mapping(t: &Task, file: u64, obj: u32) {
    use azos_ipc::memobj::{memobj_acquire_ref, memobj_release_ref, MAX_MEMOBJ_HOLDERS};
    let mut held = 0;
    while memobj_acquire_ref(t.tid, obj).is_ok() {
        held += 1;
        assert!(held < MAX_MEMOBJ_HOLDERS);
    }
    let slots = cap_store::occupied(t.tid);
    assert_eq!(mmap_as(t, file, PAGE_SIZE, 0, RW, SHARED), Status::NoMemory.to_syscall_ret());
    assert_eq!(cap_store::occupied(t.tid), slots, "the failed map leaves no lease slot");
    for _ in 0..held {
        memobj_release_ref(t.tid, obj).unwrap();
    }
}

#[test]
fn refused_remap_keeps_first_lease() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7215, 58);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    let second = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    assert_ne!(second, va);
    assert_eq!(touch(&a, second), obj);
    refuse_next_mapping(&a, fa, obj);
    assert!(mapped(&a, va) && booked(&a, obj), "the refusal leaves the first mapping");

    revoke_cap(&a, fa);
    assert!(!mapped(&a, va) && !booked(&a, obj), "the first mapping is still under its lease");
    assert!(!mapped(&a, second), "the same lease also revoked the second mapping");
    drop(a);
    clean();
}

#[test]
fn refused_map_takes_no_lease() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7216, 59);
    let _h = hooked(&a);
    let (f1, f2) = (open_as(&a, b'A', READ_WRITE), open_as(&a, b'A', READ_WRITE));
    let va = mmap_ok(&a, f1, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    refuse_next_mapping(&a, f2, obj);

    revoke_cap(&a, f2);
    assert!(mapped(&a, va) && booked(&a, obj), "the capability the mapping was not made through does not end it");
    revoke_cap(&a, f1);
    assert!(!mapped(&a, va) && !booked(&a, obj), "the one it was made through does");
    drop(a);
    clean();
}

#[test]
fn refused_private_map_keeps_shared() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7217, 60);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    let _ = mmap_as(&a, fa, PAGE_SIZE, 0, RW, PRIVATE);
    revoke_cap(&a, fa);
    assert!(!mapped(&a, va) && !booked(&a, obj), "the shared mapping is still under its lease");
    drop(a);
    clean();
}
