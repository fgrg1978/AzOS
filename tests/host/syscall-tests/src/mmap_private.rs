// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Tests of the lease a private file mapping asks at its faults; part of `mmap_file`.

fn demand_page(t: &Task, va: usize) -> Result<(), azos_common::error::KernelError> {
    enter(t);
    azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(t.pt), va)
}

/// **A private page not yet copied cannot read the cache after the revoke; the pages already copied stay.**
/// By hand: `file-private-lease-ignored-canary` (the fault does not ask the lease) copies the page from the cache after the revoke.
#[test]
fn uncopied_page_cannot_read_cache() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7215, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    fault(&a, va);
    let copied = page_bytes(frame(&a, va))[3];
    assert_eq!(demand_page(&a, va + PAGE_SIZE), Ok(()), "before the revoke the second page reads the cache too");
    assert!(mapped(&a, va + PAGE_SIZE));
    revoke_cap(&a, fa);
    assert!(mapped(&a, va) && page_bytes(frame(&a, va))[3] == copied, "a page copied before the revoke stays, as bytes read() already returned do");

    let fb = open_as(&a, b'A', READ_WRITE);
    let vb = mmap_ok(&a, fb, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    let fa2 = open_as(&a, b'A', READ_WRITE);
    let vc = mmap_ok(&a, fa2, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    fault(&a, vc);
    revoke_cap(&a, fa2);
    assert!(demand_page(&a, vc + PAGE_SIZE).is_err(), "the page the revoked mapping had not copied is refused");
    assert!(!mapped(&a, vc + PAGE_SIZE), "and no leaf is installed");
    assert_eq!(demand_page(&a, vb), Ok(()), "a mapping made through another capability of the file reads on");
    drop(a);
    clean();
}

/// **A shared and a private mapping through one capability share its lease and both end with it; each unmap returns its part.**
/// By hand: `file-lease-unmap-leaks-canary` keeps the group, and the slot stays occupied.
#[test]
fn one_lease_covers_shared_private() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7216, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let base = cap_store::occupied(a.tid);
    let vs = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let vp = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    let os = touch(&a, vs);
    assert_eq!(cap_store::occupied(a.tid), base + 1, "one lease for both");
    assert_eq!(munmap_as(&a, vs, PAGE_SIZE), 0);
    assert_eq!(cap_store::occupied(a.tid), base + 1, "the private mapping keeps the lease");
    assert_eq!(demand_page(&a, vp), Ok(()));
    assert_eq!(munmap_as(&a, vp, 2 * PAGE_SIZE), 0);
    assert_eq!(cap_store::occupied(a.tid), base, "the last unmap returns the slot");

    let vs = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let vp = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    let os2 = touch(&a, vs);
    assert_eq!(os, os2);
    revoke_cap(&a, fa);
    assert!(!mapped(&a, vs) && !booked(&a, os2), "the shared mapping ends");
    assert!(demand_page(&a, vp).is_err(), "the private one reads no more");
    drop(a);
    clean();
}

/// **A private map loop does not run out of lease slots or groups, and a revoke between the lease and the reservation leaves no mapping.**
/// By hand: `file-lease-unmap-leaks-canary` fails the loop; `file-lease-recheck-skipped-canary` leaves the region.
#[test]
fn private_map_loop_returns_leases() {
    static WHO: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn revoke_now() {
        let (who, cap) = (WHO.load(std::sync::atomic::Ordering::SeqCst), CAP.load(std::sync::atomic::Ordering::SeqCst));
        cap_store::revoke_confirmed(who as u32, table_handle(who as u32, cap as u64)).expect("revoke");
    }
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7217, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let base = cap_store::occupied(a.tid);
    for _ in 0..3 * azos_ipc::memobj::MAX_MEMOBJS {
        let v = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
        assert_eq!(munmap_as(&a, v, 2 * PAGE_SIZE), 0);
    }
    assert_eq!(cap_store::occupied(a.tid), base);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);

    WHO.store(a.tid as u64, std::sync::atomic::Ordering::SeqCst);
    CAP.store(fa, std::sync::atomic::Ordering::SeqCst);
    crate::file_lease::__set_after_enter(Some(revoke_now));
    let r = mmap_as(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    crate::file_lease::__set_after_enter(None);
    assert!(r < 0, "a private mapping was granted although its capability was revoked first: {r}");
    let mut out = [azos_mm::pager::FileRegion::NONE; 8];
    let n = azos_mm::pager::file_regions_in(azos_sched::shim_space(a.pt), 0, azos_sched::user_mmap_area().1, &mut out).expect("regions");
    assert_eq!(n, 0, "the refused mapping left no region");
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "and no group");
    drop(a);
    clean();
}

/// **A revoke that lands while a page is being copied leaves no leaf.** The copy was read from the cache, the revoke ended the
/// lease, and the install finds it dead under the space's lock.
/// By hand: `file-private-lease-ignored-canary`, or a recheck before the cache read only, installs the page.
#[test]
fn revoke_mid_copy_no_leaf() {
    static WHO: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn revoke_now() {
        let (who, cap) = (WHO.load(std::sync::atomic::Ordering::SeqCst), CAP.load(std::sync::atomic::Ordering::SeqCst));
        cap_store::revoke_confirmed(who as u32, table_handle(who as u32, cap as u64)).expect("revoke");
    }
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7218, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    WHO.store(a.tid as u64, std::sync::atomic::Ordering::SeqCst);
    CAP.store(fa, std::sync::atomic::Ordering::SeqCst);
    azos_mm::pager::shim_set_install_hook(Some(revoke_now));
    let r = demand_page(&a, va);
    azos_mm::pager::shim_set_install_hook(None);
    assert!(r.is_err(), "the copy was installed after the revoke: {r:?}");
    assert!(!mapped(&a, va), "no leaf");
    drop(a);
    clean();
}

/// **An install finds its entry again under the space's lock.** The leaf table goes between the fault's walk and the lock: the old one
/// gets no leaf, and the next fault puts it in the table the root has.
/// Mutant `install-trusts-first-walk`: the leaf is written into the table taken away.
#[test]
fn install_finds_entry_again() {
    static AT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static OLD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    fn move_now() {
        let va = AT.load(std::sync::atomic::Ordering::SeqCst);
        OLD.store(super::harness::move_leaf_table(azos_sched::current_user_pt(), va) as usize, std::sync::atomic::Ordering::SeqCst);
    }
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7219, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    AT.store(va, std::sync::atomic::Ordering::SeqCst);
    azos_mm::pager::shim_set_install_hook(Some(move_now));
    let r = demand_page(&a, va);
    azos_mm::pager::shim_set_install_hook(None);
    assert_eq!(r, Ok(()), "the access retries");
    // SAFETY: the old table stays allocated (`move_leaf_table`).
    assert_eq!(unsafe { *(OLD.load(std::sync::atomic::Ordering::SeqCst) as *const u64) }, 0, "a leaf went into a table the root no longer has");
    assert_eq!(demand_page(&a, va), Ok(()));
    assert!(mapped(&a, va));
    drop(a);
    clean();
}

fn enter_private(task: &Task, domain: u32, file: u64) -> Result<u32, i64> {
    let handle = table_handle(task.tid, file);
    crate::file_lease::enter(task.tid, domain, handle.to_word(), &[], 1)
}

/// **A Domain cannot use the lease table up, however many processes it runs: past its share a group is refused `NoMemory` with nothing left behind, another Domain still gets one, and a group freed gives its place back.**
/// By hand: counting groups per process instead of per Domain lets the second process of the Domain take a share of its own.
#[test]
fn domain_cannot_take_every_group() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, a2, b) = (task(7219, 51), task(7221, 53), task(7220, 52));
    let _h = hooked(&a);
    let (share, ..) = crate::file_lease::__group_limits_for_tests();
    let (half, other) = (share / 2, share - share / 2);
    let caps: Vec<u64> = (0..half).map(|_| open_as(&a, b'A', READ_WRITE)).collect();
    let caps2: Vec<u64> = (0..=other).map(|_| open_as(&a2, b'A', READ_WRITE)).collect();
    let ids: Vec<u32> = caps.iter().map(|&c| enter_private(&a, 1, c).expect("within the share")).collect();
    for &c in &caps2[..other] {
        enter_private(&a2, 1, c).expect("the Domain's other process, within the share");
    }
    assert_eq!(crate::file_lease::__live_for_tests(), share);
    let refused = enter_private(&a2, 1, caps2[other]);
    assert_eq!(refused.err(), Some(Status::NoMemory.to_syscall_ret()), "past the Domain's share, whichever process asks");
    assert_eq!(crate::file_lease::__live_for_tests(), share, "the refused enter left no group");
    let fb = open_as(&b, b'A', READ_WRITE);
    assert!(enter_private(&b, 2, fb).is_ok(), "another Domain still gets one");
    crate::file_lease::forget_private(ids[0]);
    assert!(enter_private(&a2, 1, caps2[other]).is_ok(), "a group came back with the last mapping");
    for t in [&a, &a2, &b] {
        crate::file_lease::release_owner(t.tid);
    }
    drop((a, a2, b));
    clean();
}

/// **A revoked lease group that only private mappings hold survives the owner's next map of any file: it stays counted, still refuses, and ends only with its last mapping; a stale id never touches the group that took its slot.**
/// **Canary** `file-lease-scrub-ignores-privates-canary`: the next enter frees the dead group while its mappings still name it.
#[test]
fn dead_private_group_survives_enter() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7241, 51);
    let _h = hooked(&a);
    let (f1, f2, f3) = (open_as(&a, b'A', READ_WRITE), open_as(&a, b'A', READ_WRITE), open_as(&a, b'A', READ_WRITE));
    let old = enter_private(&a, 1, f1).expect("private group");
    cap_store::revoke_confirmed(a.tid as u32, table_handle(a.tid, f1 as u64)).expect("revoke");
    assert!(!crate::file_lease::alive(old), "the revoked group refuses");
    let second = enter_private(&a, 1, f2).expect("another file");
    assert_eq!(crate::file_lease::__live_for_tests(), 2, "the dead group is still counted beside the new one");
    assert!(!crate::file_lease::alive(old) && crate::file_lease::alive(second));
    crate::file_lease::forget_private(old);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "its last mapping ends it");
    let third = enter_private(&a, 1, f3).expect("third file");
    crate::file_lease::forget_private(old);
    assert_eq!(crate::file_lease::__live_for_tests(), 2, "a stale id left the groups alone");
    assert!(crate::file_lease::alive(second) && crate::file_lease::alive(third));
    crate::file_lease::release_owner(a.tid);
    drop(a);
    clean();
}

/// **A map through a file capability bound by a quota is refused `CapPerms`, shared or private, and leaves no group, lease slot or mapping; the capability without the bound maps.**
/// **Canary** `file-lease-bounded-cap-canary`: the lease is minted, and the mapping outlives the quota.
#[test]
fn bounded_cap_is_not_mapped() {
    use azos_caps::cap::{caveat, quota};
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7242, 51);
    let _h = hooked(&a);
    let plain = open_as(&a, b'A', READ_WRITE);
    let bounded = super::harness::caveated(a.tid, plain, caveat::QUOTA, quota::count(100).unwrap());
    let held = cap_store::occupied(a.tid);
    for flags in [SHARED, PRIVATE] {
        assert_eq!(mmap_as(&a, bounded, PAGE_SIZE, 0, RW, flags), Status::CapPerms.to_syscall_ret(), "flags {flags:#x}");
        assert_eq!(crate::file_lease::__live_for_tests(), 0, "no group");
        assert_eq!(cap_store::occupied(a.tid), held, "no lease slot");
    }
    let va = mmap_ok(&a, plain, PAGE_SIZE, 0, RW, SHARED);
    assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    drop(a);
    clean();
}

/// **With every group of the lease table in use a map is refused `NoMemory`, shared or private, and leaves nothing behind: no group taken from another owner, no lease slot, no mapping that no revoke could find. Once a place is free the same map succeeds under a group of its own.**
/// **Canary** `file-lease-full-steals-canary`: a full table hands out the first group again, the map is served over another owner's group.
#[test]
fn full_table_refuses_map_cleanly() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7235, 51);
    let _h = hooked(&a);
    let (share, _, _, all) = crate::file_lease::__group_limits_for_tests();
    let (mut left, mut dom) = (all, 100);
    while left > 0 {
        let n = left.min(share);
        crate::file_lease::__fill_for_tests(dom, n);
        left -= n;
        dom += 1;
    }
    assert_eq!(crate::file_lease::__live_for_tests(), all, "every group is in use");
    let fa = open_as(&a, b'A', READ_WRITE);
    let held = cap_store::occupied(a.tid);
    for flags in [SHARED, PRIVATE] {
        assert_eq!(mmap_as(&a, fa, PAGE_SIZE, 0, RW, flags), Status::NoMemory.to_syscall_ret(), "flags {flags:#x}: no group, no map");
        assert_eq!(crate::file_lease::__live_for_tests(), all, "the refused map took no group");
        assert_eq!(cap_store::occupied(a.tid), held, "and derived no lease slot");
    }
    crate::file_lease::release_owner(u32::MAX);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the map after the table was freed has its group");
    assert_eq!(cap_store::occupied(a.tid), held + 1, "under a lease slot");
    assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    drop(a);
    clean();
}

/// **Domains that took more than the reserve's share cannot dip into the reserve: a Domain that fills the table stops where the reserve begins, and a Domain with no group yet is served from it.**
/// By hand: dropping the reserve condition from `may_open` lets the greedy Domain take its whole share.
#[test]
fn greedy_domains_leave_reserve() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, b) = (task(7222, 51), task(7223, 52));
    let _h = hooked(&a);
    let (share, small, reserve, all) = crate::file_lease::__group_limits_for_tests();
    let full = (all - reserve) / share;
    for d in 0..full {
        crate::file_lease::__fill_for_tests(100 + d as u32, share);
    }
    assert_eq!(crate::file_lease::__live_for_tests(), full * share);
    let caps: Vec<u64> = (0..=small).map(|_| open_as(&a, b'A', READ_WRITE)).collect();
    for &c in &caps[..small] {
        enter_private(&a, 1, c).expect("a Domain gets its first groups from the reserve");
    }
    let refused = enter_private(&a, 1, caps[small]);
    assert_eq!(refused.err(), Some(Status::NoMemory.to_syscall_ret()), "past that share the reserve is not for it");
    let fb = open_as(&b, b'A', READ_WRITE);
    assert!(enter_private(&b, 2, fb).is_ok(), "a Domain with no group still gets one");
    crate::file_lease::release_owner(a.tid);
    crate::file_lease::release_owner(b.tid);
    drop((a, b));
    clean();
}

/// **A Domain past its small share takes groups only while more than the reserve is free: with one group more than the reserve left, it gets exactly one.**
/// By hand: `>=` for `>` in `may_open` lets it take the reserve's last group.
#[test]
fn past_share_stops_at_reserve() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7234, 51);
    let _h = hooked(&a);
    let (share, small, reserve, all) = crate::file_lease::__group_limits_for_tests();
    let own = small + 4;
    let mut left = all - reserve - 1 - own;
    let mut dom = 100;
    while left > 0 {
        let n = left.min(share);
        crate::file_lease::__fill_for_tests(dom, n);
        left -= n;
        dom += 1;
    }
    crate::file_lease::__fill_for_tests(1, own);
    assert_eq!(crate::file_lease::__live_for_tests(), all - reserve - 1);
    let caps: Vec<u64> = (0..2).map(|_| open_as(&a, b'A', READ_WRITE)).collect();
    assert!(enter_private(&a, 1, caps[0]).is_ok(), "one group more than the reserve is free: one is taken");
    let refused = enter_private(&a, 1, caps[1]);
    assert_eq!(refused.err(), Some(Status::NoMemory.to_syscall_ret()), "the reserve itself is not for a Domain past its small share");
    crate::file_lease::release_owner(a.tid);
    drop(a);
    clean();
}

/// **The table, a Domain's share and the reserve are the sizes the configuration gives, and the table's last place serves a mapping: its id finds it and a revoke ends it.**
#[test]
fn lease_sizes_follow_config() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (share, _, reserve, all) = crate::file_lease::__group_limits_for_tests();
    assert_eq!((all, share), (azos_limits::FILE_LEASE_GROUPS, azos_limits::FILE_LEASE_DOMAIN_GROUPS));
    assert_eq!(reserve, all * azos_limits::FILE_LEASE_RESERVE_PCT / 100);
    let a = task(7236, 51);
    let _h = hooked(&a);
    let mut dom = 100;
    let mut fill = |mut left: usize| {
        while left > 0 {
            let n = left.min(share);
            crate::file_lease::__fill_for_tests(dom, n);
            left -= n;
            dom += 1;
        }
    };
    // An index one bit short gives these two places one id.
    fill(all / 2 - 1);
    let m = open_as(&a, b'A', READ_WRITE);
    let middle = enter_private(&a, 1, m).expect("the last place of the first half");
    fill(all / 2 - 1);
    let f = open_as(&a, b'A', READ_WRITE);
    let last = enter_private(&a, 1, f).expect("the last place is for a Domain with one group");
    assert_ne!(middle, last, "two places, two ids");
    assert_eq!(crate::file_lease::__live_for_tests(), all);
    assert!(crate::file_lease::alive(last));
    cap_store::revoke_confirmed(a.tid as u32, table_handle(a.tid, f as u64)).expect("revoke");
    assert!(!crate::file_lease::alive(last), "the revoke reached the group in the last place");
    assert!(crate::file_lease::alive(middle), "and no other");
    crate::file_lease::forget_private(last);
    crate::file_lease::forget_private(middle);
    assert_eq!(crate::file_lease::__live_for_tests(), all - 2, "their last mappings gave them back");
    crate::file_lease::release_owner(u32::MAX);
    drop(a);
    clean();
}

/// **A group its owner left is nobody's: a later process that gets the owner's task id does not join it.**
/// By hand: keeping `proc` in `release_owner` lets the new process find the old group (one group where there must be two).
#[test]
fn reused_tid_skips_orphan_group() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, c, _va) = forked_pair(7234);
    let _h = hooked(&a);
    let tid = a.tid;
    exit_of(&a);
    drop(a);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the child holds the group the owner left");
    let a2 = task(tid, 51);
    let _h2 = hooked(&a2);
    let f2 = open_as(&a2, b'A', READ_WRITE);
    mmap_ok(&a2, f2, PAGE_SIZE, 0, RW, PRIVATE);
    assert_eq!(crate::file_lease::__live_for_tests(), 2, "the new process has a group of its own");
    exit_of(&a2);
    exit_of(&c);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    drop((a2, c));
    clean();
}

/// A new address for the same object has its own lease. Unmapping the stale region frees only its group.
#[test]
fn map_after_revoke_frees_group() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7221, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let base = cap_store::occupied(a.tid);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&a, va);
    let fa2 = revoke_cap(&a, fa);
    assert!(!booked(&a, obj));
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the dead group stays until the stale region goes");
    let vb = mmap_ok(&a, fa2, PAGE_SIZE, 0, RW, SHARED);
    assert_ne!(va, vb);
    assert_eq!(touch(&a, vb), obj);
    assert_eq!(crate::file_lease::__live_for_tests(), 2, "each address still has a region");
    assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the stale address released its group");
    assert!(mapped(&a, vb));
    assert!(booked(&a, obj));
    assert_eq!(munmap_as(&a, vb, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    assert_eq!(cap_store::occupied(a.tid), base, "the lease slot went back");
    drop(a);
    clean();
}

/// The clone of `parent`'s mappings into `child`, as `sys_fork` runs it. `false` when it is refused.
fn try_fork_to(parent: &Task, child: &Task) -> bool {
    enter(parent);
    azos_sched::shim_set_other_task(child.tid, child.pt, 0);
    crate::handlers::fork_regions_to_child(&azos_sched::group::mm_lock(), child.tid)
}

fn fork_to(parent: &Task, child: &Task) {
    assert!(try_fork_to(parent, child), "the fork was refused");
}

/// `t`'s end as the kernel runs it: the exit hook, then the table's wipe, then the address space's end.
fn end_of(t: &Task) {
    enter(t);
    crate::file_map::exit_writeback(t.tid);
    azos_ipc::memobj::memobj_release_all(t.tid);
    cap_store::reset(t.tid);
    azos_sched::shim_forget_space(t.pt);
}

/// **A fork child's private pages not yet copied read the cache only while the parent's capability stands: the child holds the parent's group, so one revoke ends both.**
/// By hand: `file-lease-child-unshared-canary` gives the child's copy no lease, and its untouched page reads the cache after the revoke.
#[test]
fn child_loses_pages_on_revoke() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, c) = (task(7224, 51), task(7225, 52));
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    fork_to(&a, &c);
    assert_eq!(region_at(&c, va).lease, region_at(&a, va).lease, "the child holds the parent's group");
    assert_eq!(demand_page(&c, va), Ok(()), "before the revoke the child reads the cache");
    revoke_cap(&a, fa);
    assert!(demand_page(&c, va + PAGE_SIZE).is_err(), "the child's untouched page is refused after the revoke");
    assert!(!mapped(&c, va + PAGE_SIZE), "and no leaf is installed");
    assert!(mapped(&c, va), "the page the child copied before stays");
    assert!(demand_page(&a, va + PAGE_SIZE).is_err(), "the parent's untouched page is refused too");
    drop((a, c));
    clean();
}

/// A parent and its fork child map the file privately; `a`'s page 0 is untouched.
fn forked_pair(tid: u32) -> (Task, Task, usize) {
    let (a, c) = (task(tid, 51), task(tid + 1, 52));
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    fork_to(&a, &c);
    (a, c, va)
}

/// **The child survives the parent's unmap and exit: the group ends with the last mapping of any process, and the child's own unmap returns it.**
/// By hand: `file-lease-owner-exit-frees-canary` frees the group at the parent's exit, and the child's untouched page is refused.
#[test]
fn child_keeps_group_after_unmap() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, c, va) = forked_pair(7226);
    let _h = hooked(&a);
    assert_eq!(crate::file_lease::__live_for_tests(), 1);
    assert_eq!(munmap_as(&a, va, 2 * PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the child's mapping holds the group");
    assert_eq!(demand_page(&c, va), Ok(()), "the parent's unmap does not end the child's reads");
    exit_of(&a);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "nor does the parent's exit");
    assert_eq!(demand_page(&c, va + PAGE_SIZE), Ok(()));
    assert_eq!(munmap_as(&c, va, 2 * PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "the last unmap frees the group");
    drop((a, c));
    clean();
}

/// **A parent that exits with its mappings leaves the child's group until the child's mappings go too.**
/// By hand: `file-lease-owner-exit-frees-canary`, as above; dropping the hold a fork takes (`lease_hold` in `count_file`) frees the group at the parent's exit.
#[test]
fn child_keeps_group_after_exit() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, c, va) = forked_pair(7228);
    let _h = hooked(&a);
    exit_of(&a);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the parent's records let go, the child's hold the group");
    assert_eq!(demand_page(&c, va), Ok(()));
    exit_of(&c);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "the child's exit frees it");
    drop((a, c));
    clean();
}

/// **A refused fork gives back the holds it took and leaves the parent's own.**
/// By hand: the `forget` of a refused clone not dropping the holds leaves the group after the parent's unmap; dropping holds that were never taken frees it under the parent's mapping.
#[test]
fn refused_fork_keeps_parent_group() {
    use azos_mm::pager::{shim_inject, Inject};
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, c) = (task(7230, 51), task(7231, 52));
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    shim_inject(Some(Inject::PoolShare));
    let r = azos_mm::pager::fork_clone(&azos_sched::group::mm_lock(), azos_sched::shim_space(a.pt), azos_sched::shim_space(c.pt));
    shim_inject(None);
    assert!(r.is_err(), "the clone was not refused");
    assert_eq!(demand_page(&a, va), Ok(()), "the parent's mapping still reads under its group");
    assert_eq!(munmap_as(&a, va, 2 * PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "no hold of the refused child is left");
    drop((a, c));
    clean();
}

/// **No lease hook, no reads: a leased private page that is not yet copied faults with a typed error.**
/// By hand: `map_or(true, ..)` in `lease_alive` copies the page.
#[test]
fn leased_page_refused_without_hook() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7232, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    azos_mm::pager::__clear_private_lease_hook_for_tests();
    assert_eq!(demand_page(&a, va), Err(azos_common::error::KernelError::NotMapped));
    assert!(!mapped(&a, va));
    azos_mm::pager::set_private_lease_hook(crate::file_map::private_lease);
    assert_eq!(demand_page(&a, va), Ok(()), "with the hook set the same page reads");
    drop(a);
    clean();
}

/// **The scrub of a dead group keeps it while a private mapping still counts on it; the last unmap frees it.**
/// By hand: freeing at `n == 0` alone leaves one group, and the private mapping's id finds nothing to return.
#[test]
fn scrub_keeps_private_group() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7224, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let base = cap_store::occupied(a.tid);
    let vs = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let vp = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    let obj = touch(&a, vs);
    let fa2 = revoke_cap(&a, fa);
    assert!(!booked(&a, obj));
    let vb = mmap_ok(&a, fa2, PAGE_SIZE, 0, RW, SHARED);
    assert_eq!(crate::file_lease::__live_for_tests(), 2, "the dead group stays for its private mapping beside the new one");
    assert_ne!(vs, vb);
    assert_eq!(munmap_as(&a, vs, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 2, "the private mapping still holds the old group");
    assert_eq!(munmap_as(&a, vp, 2 * PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the private mapping's unmap freed the dead group");
    assert_eq!(munmap_as(&a, vb, PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    assert_eq!(cap_store::occupied(a.tid), base);
    drop(a);
    clean();
}

/// **The kernel's boot code sets both lease hooks: the sweep of a lease slot, and the private mapping's check of its group.**
/// By hand: deleting either call from `install_memobj_hooks` turns it red (no host run reaches the kernel's boot code).
#[test]
fn boot_sets_both_lease_hooks() {
    let worker = include_str!("../../../../kernel/src/tasks/capsweep.rs");
    assert!(worker.lines().any(|line| line.trim() == "file_lease::end_due();"));
    let boot = include_str!("../../../../kernel/src/boot/ipc/mod.rs");
    let body = &boot[boot.find("fn install_memobj_hooks").expect("installer")..];
    let body = &body[..body.find("\n}\n").expect("end of the installer")];
    assert!(boot.contains("    azos_syscall::file_lease::lease_swept(id, owner);"), "the boot lease hook does not call the group sweep");
    for call in ["azos_caps::cap_store::set_lease_hook(lease_swept);", "azos_mm::pager::set_private_lease_hook(azos_syscall::file_map::private_lease);"] {
        assert!(body.lines().any(|l| l.trim() == call), "install_memobj_hooks lacks {call}");
    }
}

static IN_HOOK: std::sync::atomic::AtomicBool =std::sync::atomic::AtomicBool::new(false);
static RELEASE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn parked_unmap(root: usize, va: usize, pages: usize) {
    use std::sync::atomic::Ordering::SeqCst;
    IN_HOOK.store(true, SeqCst);
    let t = std::time::Instant::now();
    while !RELEASE.load(SeqCst) && t.elapsed() < std::time::Duration::from_secs(20) {
        std::thread::yield_now();
    }
    unmap(root, va, pages);
}

/// **A revoke that cannot confirm its epoch answers the replacement with `CAP_REVOKE_PENDING`, and the revoke stays done.**
/// Another revoker runs its lease hook, held here; the second `SYS_CAP_REVOKE` helps for its passes and gives up.
/// By hand: answering `Busy` for `Unconfirmed` in `sys_cap_revoke` turns it red.
#[test]
fn unconfirmed_revoke_answers_pending() {
    use std::sync::atomic::Ordering::SeqCst;
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (a, b) = (task(7222, 51), task(7223, 52));
    let _h = hooked(&a);
    azos_ipc::memobj::set_unmap_hook(parked_unmap);
    let fa = open_as(&a, b'A', READ_WRITE);
    let fb = open_as(&b, b'A', READ_WRITE);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RW, SHARED);
    let oa = touch(&a, va);
    IN_HOOK.store(false, SeqCst);
    RELEASE.store(false, SeqCst);
    azos_sched::set_current_user_pt(0);
    let (tid, pt) = (a.tid, a.pt);
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(tid, table_handle(tid, fa as u64)).map(|h| h.user_word(tid) as usize));
    while !IN_HOOK.load(SeqCst) {
        std::thread::yield_now();
    }
    enter(&b);
    let revoke = |h: u64| {
        let mut out = crate::dispatch::SyscallOut::new();
        (crate::caps::sys_cap_revoke(h, &mut out), out.regs[0])
    };
    let (new, owed) = revoke(fb);
    assert!(new > 0 && owed == azos_abi::syscall_nr::CAP_REVOKE_PENDING, "the sweep of the other revoker is still in its hook: {new:#x}");
    RELEASE.store(true, SeqCst);
    assert!(first.join().unwrap().is_ok());
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_none() && !booked(&a, oa));
    assert!(revoke(fb).0 < 0, "the old handle is stale: the first revoke replaced it");
    let (settled, owed) = revoke(new as u64);
    assert!(settled > 0 && owed == 0, "the replacement revokes again and confirms: {settled:#x}");
    azos_ipc::memobj::set_unmap_hook(unmap);
    drop((a, b));
    clean();
}

/// A granter `g` hands its file capability to `b`, which maps it privately; `c` is a task that maps nothing yet.
fn delegated(tid: u32) -> (Task, Task, Task, u64, u64, usize) {
    let (g, b, c) = (task(tid, 51), task(tid + 1, 52), task(tid + 2, 53));
    let fg = open_as(&g, b'A', READ_WRITE);
    let fb = send_copy(&g, &b, fg);
    let va = mmap_ok(&b, fb, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    (g, b, c, fg, fb, va)
}

/// **After the owner of a group exits, the granter's revoke still ends the child's untouched private pages.**
/// By hand: `file-lease-child-lease-skipped-canary` gives the child no lease, and its untouched page reads the cache after the revoke.
#[test]
fn revoke_after_exit_ends_child() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (g, b, c, fg, fb, va) = delegated(7240);
    let _h = hooked(&g);
    fork_to(&b, &c);
    let under_file = cap_store::with_table(b.tid, |t| t.warrant_of(table_handle(b.tid, fb as u64)).map(|w| w.parent)).flatten();
    let group = region_at(&c, va).lease;
    let under_lease = cap_store::with_table(c.tid, |t| t.lease_for(group).map(|(_, w)| w.parent)).flatten();
    assert!(under_file.is_some_and(|p| p != 0) && under_lease == under_file, "the child's lease hangs where the file capability does, not under the owner's slot");
    assert_eq!(demand_page(&c, va), Ok(()), "before the revoke the child reads the cache");
    end_of(&b);
    assert_eq!(crate::file_lease::__live_for_tests(), 1, "the child's mappings hold the group the owner left");
    revoke_cap(&g, fg);
    assert!(demand_page(&c, va + PAGE_SIZE).is_err(), "the child's untouched page is refused after the revoke");
    assert!(!mapped(&c, va + PAGE_SIZE), "and no leaf is installed");
    assert!(mapped(&c, va), "the page it copied before stays");
    end_of(&c);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    drop((g, b, c));
    clean();
}

/// **A child whose capability is not revoked keeps reading after the owner exits; the revoke of another capability of the granter does not end it.**
/// By hand: `file-lease-owner-exit-frees-canary` frees the group at the owner's exit.
#[test]
fn child_keeps_pages_after_exit() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (g, b, c, _, _, va) = delegated(7244);
    let _h = hooked(&g);
    fork_to(&b, &c);
    end_of(&b);
    assert_eq!(demand_page(&c, va), Ok(()), "the owner's exit does not end the child's reads");
    let other = open_as(&g, b'B', READ_WRITE);
    revoke_cap(&g, other);
    assert_eq!(demand_page(&c, va + PAGE_SIZE), Ok(()), "nor does the revoke of another capability of the granter");
    end_of(&c);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "the child's exit frees the group");
    drop((g, b, c));
    clean();
}

/// **A grandchild forked after the owner is gone is reached by the revoke too; a child gets one lease per group, however many mappings name it.**
/// By hand: `file-lease-child-lease-skipped-canary` leaves the grandchild with nothing the revoke reaches.
#[test]
fn grandchild_after_exit_own_lease() {
    let _g = serial();
    clean();
    fill_file(0, (WINDOW + 2) * PAGE_SIZE);
    let (g, b, c, fg, fb, va) = delegated(7248);
    let d = task(7251, 54);
    let _h = hooked(&g);
    enter(&b);
    azos_sched::shim_set_brk((va + 2 * PAGE_SIZE) as u64);
    mmap_ok(&b, fb, PAGE_SIZE, WINDOW * PAGE_SIZE, RW, PRIVATE);
    let before = cap_store::occupied(c.tid);
    fork_to(&b, &c);
    assert_eq!(cap_store::occupied(c.tid), before + 1, "one lease for the group both mappings name");
    end_of(&b);
    let before = cap_store::occupied(d.tid);
    fork_to(&c, &d);
    assert_eq!(cap_store::occupied(d.tid), before + 1, "the grandchild copies the child's lease");
    end_of(&c);
    assert_eq!(demand_page(&d, va), Ok(()), "the grandchild reads on while nothing is revoked");
    revoke_cap(&g, fg);
    assert!(demand_page(&d, va + PAGE_SIZE).is_err(), "the revoke reaches the grandchild's untouched page");
    end_of(&d);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    drop((g, b, c, d));
    clean();
}

/// **A fork whose child cannot hold the lease is refused and gives back what it took; the parent's group stays whole.**
/// By hand: ignoring the failure in `fork_regions_to_child` lets the fork through with no lease for the child.
#[test]
fn fork_refused_without_child_lease() {
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (g, b, c, _, _, va) = delegated(7252);
    let _h = hooked(&g);
    cap_store::with_table(c.tid, |t| {
        // Its program's slots, then those a lease has beside them.
        for kind in [azos_abi::cap::ty::FILE, azos_abi::cap::ty::FILE_MAP] {
            let w = azos_caps::cap::Warrant::ROOT;
            while t.grant_warranted(kind, CapPerms::NONE, 9, azos_caps::cap::CapExt::NONE, w).is_some() {}
        }
    });
    assert!(!try_fork_to(&b, &c), "the child's table has no slot for the lease");
    assert_eq!(demand_page(&b, va), Ok(()), "the parent's mapping reads under its group");
    assert_eq!(munmap_as(&b, va, 2 * PAGE_SIZE), 0);
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "no hold of the refused child is left");
    drop((g, b, c));
    clean();
}

/// The owner `b` maps a file shared and private, forks `c`, and the granter revokes: whichever of the two leases
/// of the group is swept first, `b`'s shared mapping ends. `slots` are the table slots of the granter, the child and the owner.
fn owner_shared_mapping_ends_with_the_revoke(tid: u32, slots: [usize; 3]) {
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let (g, c, b) = (task(tid, slots[0]), task(tid + 1, slots[1]), task(tid + 2, slots[2]));
    let fg = open_as(&g, b'A', READ_WRITE);
    let fb = send_copy(&g, &b, fg);
    let _h = hooked(&g);
    mmap_ok(&b, fb, 2 * PAGE_SIZE, 0, RW, PRIVATE);
    let vs = mmap_ok(&b, fb, 2 * PAGE_SIZE, 0, RW, SHARED);
    let obj = touch(&b, vs);
    fork_to(&b, &c);
    assert!(mapped(&b, vs) && booked(&b, obj), "the owner's shared mapping is live before the revoke");
    revoke_cap(&g, fg);
    assert!(!mapped(&b, vs) && !booked(&b, obj), "the revoke ends the owner's shared mapping, not only the child's lease");
    end_of(&b);
    end_of(&c);
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    drop((g, b, c));
    clean();
}

/// **A revoke that sweeps the child's lease of a group before the owner's still ends the owner's shared mapping.**
#[test]
fn child_sweep_ends_owner_mapping() {
    let _g = serial();
    owner_shared_mapping_ends_with_the_revoke(7260, [51, 52, 53]);
    owner_shared_mapping_ends_with_the_revoke(7264, [51, 53, 52]);
}

/// **A file mapping says which limit refused it.** A private one past the page budget is `Quota` and charges nothing, a
/// shared one is not charged; with no memory object left for the window either is `TableFull`, and maps once one is free.
/// **Canary** `map-over-budget-unnamed-canary`: the budget answers `-1`. By hand: `object_for` answers `NoMemory` for every
/// error of the object.
#[test]
fn refused_file_mapping_names_limit() {
    use azos_ipc::memobj::{memobj_create_ref, memobj_release_ref, MemPerms, MEMOBJ_KERNEL_OWNER};
    let _g = serial();
    clean();
    fill_file(0, 2 * PAGE_SIZE);
    let a = task(7245, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);

    let objects: Vec<u32> = std::iter::from_fn(|| memobj_create_ref(MEMOBJ_KERNEL_OWNER, 1, MemPerms::ReadWrite)).collect();
    for flags in [SHARED, PRIVATE] {
        assert_eq!(mmap_as(&a, fa, PAGE_SIZE, 0, RW, flags), Status::TableFull.to_syscall_ret(), "flags {flags:#x}: no object left");
    }
    for r in objects {
        assert_eq!(memobj_release_ref(MEMOBJ_KERNEL_OWNER, r), Ok(()));
    }

    azos_sched::shim_set_page_limit(1);
    assert_eq!(mmap_as(&a, fa, 2 * PAGE_SIZE, 0, RW, PRIVATE), Status::Quota.to_syscall_ret(), "past the page budget");
    assert_eq!(azos_sched::shim_user_pages(), 0, "a refusal charges nothing");
    assert_eq!(crate::file_lease::__live_for_tests(), 0, "and leaves no group");
    let va = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    assert_eq!(munmap_as(&a, va, 2 * PAGE_SIZE), 0);
    azos_sched::shim_set_page_limit(0);
    drop(a);
    clean();
}
