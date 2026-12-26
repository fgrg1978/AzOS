// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `swap_rows`: the private pages of a program that becomes real-time.

/// `a`, current, with one private page of its own that says 0x71.
fn private_page(a: u32) -> (azos_mm::aspace::SpaceRef, usize, usize) {
    let pt = ring3(a, SLOT_A);
    become_task(a, pt);
    let va = sys_mmap(0, PAGE_SIZE as u64, 3, 0, u64::MAX, 0);
    assert!(va > 0, "mmap failed: {va}");
    let space = azos_sched::shim_space(pt);
    assert!(azos_mm::vmm::handle_demand_fault(space, va as usize).is_ok());
    bytes(translate(pt, va as usize).expect("resident")).fill(0x71);
    (space, pt, va as usize)
}

/// [`private_page`] with the page in the pool.
fn private_page_out(a: u32) -> (usize, usize) {
    let (space, pt, va) = private_page(a);
    let mut ages = Ages::new();
    let spaces = [Some(space)];
    let mut src = DomainReclaim::new(&spaces, 0, 0, &mut ages);
    let v = Victim::Anon { space: pt, va };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    assert!(translate(pt, va).is_none(), "the page is out");
    (pt, va)
}

/// The page is back when `SYS_SCHEDCTL` answers, before any touch, and the class was in force while it came back.
/// **Mutant** `rt-entry-leaves-private-out`.
#[test]
fn rt_entry_restores_private_pages() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let (pt, va) = private_page_out(a);
    let sc = SchedScene::new(a);
    let _ = azos_sched::shim_take_restore_saw_pin();
    assert_eq!(crate::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_RT, 5, 1_000_000, 10_000_000, sc.0), 0);
    let frame = translate(pt, va).expect("the page is back");
    assert!(bytes(frame).iter().all(|&b| b == 0x71), "with its bytes");
    assert_eq!(azos_sched::shim_take_restore_saw_pin(), Some(true), "after the class");
}

/// The pool lost the page: the entry is refused, the old priority is back and the refusal is recorded.
/// **Mutant** `rt-entry-lost-page-admitted`.
#[test]
fn rt_entry_refuses_lost_page() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let (pt, va) = private_page_out(a);
    let sc = SchedScene::new(a);
    let old = azos_sched::shim_base_priority(a);
    pg::shim_forget_pool();
    let before = azos_decision::total();
    let ret = crate::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_RT, 5, 1_000_000, 10_000_000, sc.0);
    assert_eq!(ret, Status::Busy.to_syscall_ret(), "the entry is refused");
    assert_eq!(azos_sched::shim_base_priority(a), old, "the old priority is back");
    assert!(translate(pt, va).is_none(), "the page is still out");
    let rec = azos_decision::lookup(before + 1).expect("recorded");
    assert_eq!((rec.rule, rec.subject, rec.n[1]), (azos_decision::Rule::PinRestore as u8, a, 3));
}

/// A storm that began before a task of the Domain became real-time takes no page of it after.
/// **Mutant** `anon-take-ignores-pin`.
#[test]
fn begun_storm_spares_rt_pages() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let (space, pt, va) = private_page(a);
    let r = resource_of::<Shm>(a, handle(sys_shm_create_typed(1, SWAPPABLE, 0)));
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let mut ages = Ages::new();
    let spaces = [Some(space)];
    let mut src = DomainReclaim::new(&spaces, key, 0, &mut ages);
    let v = Victim::Anon { space: pt, va };
    let _unpin = Unpin(a);
    azos_sched::shim_pin_task_memory(a, true);
    assert!(!src.unmap(v), "a real-time task's page was taken");
    assert!(translate(pt, va).is_some(), "the leaf stays");
    azos_sched::shim_pin_task_memory(a, false);
    assert!(src.unmap(v), "nobody pins it now");
    src.keep(v);
}
