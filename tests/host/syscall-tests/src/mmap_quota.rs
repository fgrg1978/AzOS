// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

fn charged_windows(t: &Task) -> usize {
    crate::file_map::__charged_for_tests(azos_caps::cap_store::domain_key_of(t.tid))
}

#[test]
fn mmap_leaves_shm_room() {
    use azos_ipc::memobj::{MAX_MEMOBJS, MEMOBJ_RESERVED};
    let _g = serial();
    clean();
    let cache = crate::file_map::CACHE_OBJECTS;
    let windows = MAX_MEMOBJS - cache;
    let stride = WINDOW * PAGE_SIZE;
    fill_file(0, windows * stride);
    let (a, b, other) = (task(7301, 51), task(7302, 52), task(7303, 53));
    let fresh = task(7304, 54);
    let fa = open_as(&a, b'A', READ);
    let fb = open_as(&b, b'A', READ);
    enter(&other);
    // Occupy the cache-sized share with ordinary live objects. The final
    // shm create must actually need the slot mmap would otherwise take.
    let mut held = Vec::new();
    let occupied = (0..MAX_MEMOBJS).filter(|&i| azos_ipc::memobj::memobj_info(i as u32).is_some()).count();
    assert!(occupied <= cache);
    for _ in occupied..cache {
        let cap = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
        assert!(cap > 0);
        held.push(cap as u64);
    }
    let mut maps = Vec::new();
    for w in 0..windows {
        let (t, cap) = if w % 2 == 0 { (&a, fa) } else { (&b, fb) };
        let va = mmap_as(t, cap, PAGE_SIZE, w * stride, RO, PRIVATE);
        if va < 0 {
            assert_eq!(va, Status::NoMemory.to_syscall_ret());
            break;
        }
        maps.push((t, va as usize));
    }
    // A fourth Domain has no shm of its own yet.
    enter(&fresh);
    let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
    assert!(shm > 0, "file mappings consumed the shm reserve: {shm}");
    assert_eq!(maps.len(), windows - MEMOBJ_RESERVED);
    assert_eq!(crate::ipc_handlers::sys_shm_release_typed(shm as u64), 0);
    let (t, idle) = maps.pop().expect("last mmap window");
    assert_eq!(munmap_as(t, idle, PAGE_SIZE), 0);
    azos_ipc::memobj::memobj_paged_unpins_due();
    let last = (windows - 1) * stride;
    let va = mmap_ok(&a, fa, PAGE_SIZE, last, RO, PRIVATE);
    assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    for (t, va) in maps {
        assert_eq!(munmap_as(t, va, PAGE_SIZE), 0);
    }
    enter(&other);
    for cap in held {
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(cap), 0);
    }
    drop((a, b, other, fresh));
    clean();
}

#[test]
fn shared_window_charges_each_domain() {
    let _g = serial();
    clean();
    fill_file(0, PAGE_SIZE);
    let (a, b) = (task(7305, 51), task(7306, 52));
    let fa = open_as(&a, b'A', READ);
    let fb = open_as(&b, b'A', READ);
    let vb = mmap_ok(&b, fb, PAGE_SIZE, 0, RO, SHARED);
    let va = mmap_ok(&a, fa, PAGE_SIZE, 0, RO, SHARED);
    let alias = mmap_ok(&a, fa, PAGE_SIZE, 0, RO, PRIVATE);
    assert_eq!((charged_windows(&a), charged_windows(&b)), (1, 1));
    assert_eq!(munmap_as(&b, vb, PAGE_SIZE), 0);
    assert_eq!((charged_windows(&a), charged_windows(&b)), (1, 0));
    assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    assert_eq!(charged_windows(&a), 1);
    assert_eq!(munmap_as(&a, alias, PAGE_SIZE), 0);
    assert_eq!(charged_windows(&a), 0);
    drop((a, b));
    clean();
}

#[test]
fn domain_window_quota() {
    use azos_ipc::memobj::MAX_MEMOBJS_PER_DOMAIN;
    let _g = serial();
    clean();
    let quota = MAX_MEMOBJS_PER_DOMAIN;
    let stride = WINDOW * PAGE_SIZE;
    let size = (quota + 1) * stride;
    fill_file(0, size);
    let (a, b) = (task(7307, 51), task(7308, 52));
    let fa = open_as(&a, b'A', READ);
    // Shared-memory regions and distinct mapped windows consume one Domain quota.
    // Leave two slots for windows so the region table is not the limiting resource.
    enter(&a);
    let regions: Vec<_> = (2..quota).map(|_| {
        let h = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
        assert!(h > 0);
        h as u64
    }).collect();
    let windows = quota - regions.len();
    let mut maps = Vec::new();
    for w in 0..windows {
        // A cache hit needs no new mmap slot, but still consumes Domain quota.
        let off = w * stride;
        assert_eq!(crate::file_map::cache_read(&BACKING, &key_of(0), size as u64, off as u64, &mut [0]), Some(1));
        maps.push(mmap_ok(&a, fa, PAGE_SIZE, off, RO, PRIVATE));
    }
    assert_eq!(mmap_as(&a, fa, PAGE_SIZE, windows * stride, RO, PRIVATE), Status::NoMemory.to_syscall_ret());
    assert_eq!(charged_windows(&a), windows);
    // The first piece is an alias at quota. Refusal of the second piece
    // must release the temporary charge on the first.
    assert_eq!(mmap_as(&a, fa, stride + PAGE_SIZE, (windows - 1) * stride, RO, PRIVATE), Status::NoMemory.to_syscall_ret());
    enter(&b);
    let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
    assert!(shm > 0);
    assert_eq!(crate::ipc_handlers::sys_shm_release_typed(shm as u64), 0);
    let first = maps.pop().expect("last window");
    assert_eq!(munmap_as(&a, first, PAGE_SIZE), 0);
    assert_eq!(charged_windows(&a), windows - 1);
    maps.push(mmap_ok(&a, fa, PAGE_SIZE, windows * stride, RO, PRIVATE));
    for va in maps {
        assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    }
    assert_eq!(charged_windows(&a), 0);
    enter(&a);
    for h in regions { assert_eq!(crate::ipc_handlers::sys_shm_release_typed(h), 0); }
    drop((a, b));
    clean();
}

#[test]
fn fork_inherits_private_charges() {
    let _g = serial();
    clean();
    fill_file(0, PAGE_SIZE);
    let (parent, child) = (task(7309, 51), task(7310, 52));
    let fa = open_as(&parent, b'A', READ);
    let va = mmap_ok(&parent, fa, PAGE_SIZE, 0, RO, PRIVATE);
    fork_to(&parent, &child);
    assert_eq!(charged_windows(&child), 1);
    assert_eq!(munmap_as(&parent, va, PAGE_SIZE), 0);
    assert_eq!(charged_windows(&parent), 0);
    enter(&child);
    crate::file_map::exit_writeback(child.tid);
    assert_eq!(charged_windows(&child), 0);
    drop((parent, child));
    clean();
}

/// **A program that maps more than half its share still forks.** A window is one object however many spaces map it: the child's
/// share is the parent's, which paid already. It pays until the last of the two lets go.
/// Mutant `file-window-charged-per-space`.
#[test]
fn fork_past_half_the_share() {
    use azos_ipc::memobj::MAX_MEMOBJS_PER_DOMAIN;
    let _g = serial();
    clean();
    let stride = WINDOW * PAGE_SIZE;
    let windows = MAX_MEMOBJS_PER_DOMAIN / 2 + 1;
    fill_file(0, windows * stride);
    let (parent, child) = (task(7314, 51), task(7315, 52));
    let key = |t: &Task| azos_caps::cap_store::domain_key_of(t.tid);
    ipc_sched_shim::domain::shim_copy_domain(key(&child), key(&parent));
    let fa = open_as(&parent, b'A', READ);
    let maps: Vec<_> = (0..windows).map(|w| mmap_ok(&parent, fa, PAGE_SIZE, w * stride, RO, PRIVATE)).collect();
    let forked = try_fork_to(&parent, &child);
    assert!(forked, "the inherited windows were charged a second time");
    assert_eq!(charged_windows(&parent), windows);
    let room = |t: &Task| {
        enter(t);
        let made: Vec<_> = core::iter::from_fn(|| Some(crate::ipc_handlers::sys_shm_create_typed(1, 1, 0)).filter(|&h| h > 0)).collect();
        for &h in &made {
            assert_eq!(crate::ipc_handlers::sys_shm_release_typed(h as u64), 0);
        }
        made.len()
    };
    assert_eq!(room(&parent), MAX_MEMOBJS_PER_DOMAIN - windows);
    for va in maps {
        assert_eq!(munmap_as(&parent, va, PAGE_SIZE), 0);
    }
    assert_eq!(room(&parent), MAX_MEMOBJS_PER_DOMAIN - windows, "the child maps them still");
    enter(&child);
    crate::file_map::exit_writeback(child.tid);
    assert_eq!(room(&parent), MAX_MEMOBJS_PER_DOMAIN);
    ipc_sched_shim::domain::shim_copy_domain(key(&child), 0);
    drop((parent, child));
    clean();
}

/// One Domain at its worst: the system holds a third of the table, the Domain maps windows, creates regions until
/// it is refused, and fills what is left with idle cache windows. Another Domain still gets a region.
#[test]
fn one_domain_leaves_room() {
    use azos_ipc::memobj::{memobj_info, MAX_MEMOBJS, MAX_MEMOBJS_PER_DOMAIN, MEMOBJ_RESERVED};
    let _g = serial();
    clean();
    let stride = WINDOW * PAGE_SIZE;
    let size = MAX_MEMOBJS * stride;
    fill_file(0, size);
    let regions = |t: &Task, most: usize| {
        enter(t);
        let mut caps = Vec::new();
        while caps.len() < most {
            let cap = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
            if cap <= 0 {
                break;
            }
            caps.push(cap as u64);
        }
        caps
    };
    let live = || (0..MAX_MEMOBJS).filter(|&i| memobj_info(i as u32).is_some()).count();
    let (system, a, victim) = (task(7311, 51), task(7312, 52), task(7313, 53));
    let kernel = regions(&system, (MAX_MEMOBJS / 3).saturating_sub(live()));
    assert_eq!(live(), MAX_MEMOBJS / 3);

    let fa = open_as(&a, b'A', READ);
    let mut maps = Vec::new();
    for w in 0..MAX_MEMOBJS {
        let va = mmap_as(&a, fa, PAGE_SIZE, w * stride, RO, PRIVATE);
        if va < 0 {
            break;
        }
        maps.push(va as usize);
    }
    let own = regions(&a, MAX_MEMOBJS);
    assert_eq!(maps.len() + own.len(), MAX_MEMOBJS_PER_DOMAIN, "windows and regions are one share");
    for w in maps.len()..MAX_MEMOBJS {
        let _ = crate::file_map::cache_read(&BACKING, &key_of(0), size as u64, (w * stride) as u64, &mut [0]);
        if live() == MAX_MEMOBJS - MEMOBJ_RESERVED {
            break;
        }
    }
    assert_eq!(live(), MAX_MEMOBJS - MEMOBJ_RESERVED, "the places the others share are not full");

    let got = regions(&victim, 1);
    assert_eq!(got.len(), 1, "one Domain took the whole table");
    assert_eq!(live(), MAX_MEMOBJS - MEMOBJ_RESERVED + 1, "it got a reserved place, and no window was ended for it");

    for (t, caps) in [(&victim, got), (&a, own), (&system, kernel)] {
        enter(t);
        for cap in caps {
            assert_eq!(crate::ipc_handlers::sys_shm_release_typed(cap), 0);
        }
    }
    for va in maps {
        assert_eq!(munmap_as(&a, va, PAGE_SIZE), 0);
    }
    // The share comes back: the Domain can own a whole one again.
    let again = regions(&a, MAX_MEMOBJS);
    assert_eq!(again.len(), MAX_MEMOBJS_PER_DOMAIN);
    for cap in again {
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(cap), 0);
    }
    drop((system, a, victim));
    clean();
}
