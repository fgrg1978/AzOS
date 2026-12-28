// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use azos_abi::syscall_nr::{SHM_ATTR_SWAPPABLE, SHM_ATTR_VOLATILE, SHM_CREATE_ATTR_SHIFT};
use azos_arch::mmu::PAGE_SIZE;
use azos_ipc::memobj as mo;
use azos_mm::pager::{self as pg, Ages, DomainReclaim, Victim};
use azos_mm::vmm::{translate, translate_user};
use azos_mm::zpool::Reclaimee;

const SWAPPABLE: u64 = 1 | (SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT);

include!("swap_revoke_install.rs");
include!("rt_private_pages.rs");
include!("unmap_order_shm.rs");
mod contig_runs {
    include!("contig_runs.rs");
}

/// The unmap hook of a real kernel: leaves go, shot down, no frame freed.
fn hooks() -> MoveHooks {
    azos_crypto::entropy::mix(&[0x3c; 64], 512);
    MoveHooks::install()
}

fn bytes<'a>(frame: usize) -> &'a mut [u8] {
    // SAFETY: a frame of the host arena, which the shim identity-maps.
    unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(frame) as *mut u8, PAGE_SIZE) }
}

/// Two processes that map one swappable object of `pages` pages, `a` its
/// owner; `a` is the running task.
struct Pair {
    a: u32,
    b: u32,
    pt_a: usize,
    pt_b: usize,
    h_a: u64,
    r: u32,
    va_a: usize,
    va_b: usize,
    key: u32,
}

fn pair(a: u32, b: u32, pages: u64) -> Pair {
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let h_a = handle(sys_shm_create_typed(pages, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, h_a);
    let va_a = sys_shm_map_typed(h_a, 0);
    assert!(va_a > 0, "A's map returned {va_a}");
    let h_b = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let va_b = sys_shm_map_typed(h_b, 0);
    assert!(va_b > 0, "B's map returned {va_b}");
    become_task(a, pt_a);
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    Pair { a, b, pt_a, pt_b, h_a, r, va_a: va_a as usize, va_b: va_b as usize, key }
}

fn fill(r: u32, idx: usize, byte: u8) -> usize {
    let f = mo::memobj_page_phys_ref(r, idx).unwrap().expect("resident");
    bytes(f).fill(byte);
    f
}

/// A page that is not one repeated word, so the pool compresses it to a
/// blob and the restore decodes one.
fn pattern(seed: u8) -> Vec<u8> {
    (0..PAGE_SIZE).map(|i| seed ^ ((i / 8) % 5) as u8).collect()
}

/// **A shared page leaves every mapper, is stored once, and comes back for
/// whichever mapper touches it first.** The storm takes the page out of
/// the object: both address spaces lose their leaf (the object's holders
/// are its reverse map), the pool holds the bytes, and the page is out. B's
/// fault restores it with its own bytes; A's fault finds the frame B's
/// restore put back and installs it, with no second restore.
///
/// **Canaries.** `swap-rmap-skip-canary`: the leaves stay, and a mapper
/// reads a frame the storm frees. `restore-flip-canary`: the restore
/// flips a bit.
#[test]
fn a_shared_page_leaves_every_mapper_and_comes_back_for_either() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 2);
    let page = pattern(0x5C);
    bytes(mo::memobj_page_phys_ref(p.r, 0).unwrap().expect("resident")).copy_from_slice(&page);
    assert!(translate(p.pt_a, p.va_a).is_some() && translate(p.pt_b, p.va_b).is_some(), "mapped by both");
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v), "the page is taken out of the object");
    assert!(translate(p.pt_a, p.va_a).is_none(), "A lost its leaf");
    assert!(translate(p.pt_b, p.va_b).is_none(), "B lost its leaf");
    assert!(src.store(v).is_ok(), "the pool holds it");
    src.free(v);
    assert_eq!(mo::memobj_describe_ref(p.r).unwrap().out, 0b01, "page 0 is out");
    assert_eq!(mo::memobj_page_phys_ref(p.r, 0), Ok(None), "and has no frame");
    assert_eq!(pg::zpool_stats().entries, 1);

    become_task(p.b, p.pt_b);
    let fb = translate_user(p.pt_b, p.va_b, false).expect("B's fault restores it");
    assert!(bytes(fb) == &page[..], "the stored page, not a zero one");
    assert_eq!(mo::memobj_describe_ref(p.r).unwrap().out, 0, "resident again");
    assert_eq!(pg::zpool_stats().entries, 0, "the pool's copy went with the restore");
    become_task(p.a, p.pt_a);
    assert_eq!(translate_user(p.pt_a, p.va_a, false), Some(fb), "A maps the frame B's restore made");
}

/// **A take shoots its page down after it drops the object table, in each
/// space that maps it.** Both mappers lose their leaf in the take's hold;
/// the two shootdowns come after it, so no fault, map or object call waits
/// behind the IPIs.
///
/// **Canary.** `take-shootdown-under-table-canary`: the shootdowns run with
/// the table held.
#[test]
fn a_take_shoots_its_page_down_after_the_table() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    fill(p.r, 0, 0x50);
    assert!(translate(p.pt_a, p.va_a).is_some() && translate(p.pt_b, p.va_b).is_some(), "both map the page");
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v));
    assert!(translate(p.pt_a, p.va_a).is_none() && translate(p.pt_b, p.va_b).is_none(), "both leaves went");
    let shots = core::mem::take(&mut *SHOTS.lock().unwrap());
    assert_eq!(shots.iter().map(|&(root, va, _)| (root, va)).collect::<Vec<_>>(), vec![(p.pt_a, p.va_a), (p.pt_b, p.va_b)]);
    assert!(shots.iter().all(|&(_, _, held)| !held), "no shootdown under the table");
    src.keep(v);
}

/// **A take that meets a translation it may not clear leaves the frame with
/// the object.** The object is recorded over a 2 MiB block (a locked row's
/// kind of leaf, which the clear does not touch): the take answers no, the
/// page stays resident, and the block still translates.
///
/// **Canary.** `take-refused-leaf-ignored-canary`: a refused leaf counts as
/// none, and the frame leaves the object under the block.
#[test]
fn a_take_over_a_leaf_it_may_not_clear_leaves_the_frame_with_the_object() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let pt = ring3(a, SLOT_A);
    let va = 0x4020_0000;
    let mega = 2 << 20;
    let Ok(block) = azos_mm::pmm::alloc_contiguous_aligned(mega / PAGE_SIZE, mega) else {
        panic!("the arena has no 2 MiB run");
    };
    azos_mm::vmm::map_user_mega_range(pt, va, block.as_usize(), mega, PagePerms::USER_RW).expect("the block");
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    assert_eq!(mo::memobj_note_mapping_ref(a, r, azos_sched::shim_space(pt), va, 1, mo::MapAccess::RW), Ok(true));
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    assert!(!src.unmap(Victim::Obj { ident: r, idx: 0 }), "the take refuses");
    assert!(mo::memobj_page_phys_ref(r, 0).unwrap().is_some(), "the page stays resident");
    assert_eq!(translate(pt, va), Some(block.as_usize()), "and the block translates");
    assert_eq!(mo::memobj_take_mapping_ref(a, r).map(|m| m.is_some()), Ok(true));
}

static DEAD_SPACE: AtomicU32 = AtomicU32::new(0);
static DEAD_PT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static DEAD_OBJ: AtomicU32 = AtomicU32::new(0);

/// The first shootdown of a take ends B's space before B's comes (and drops
/// B's record, which a real exit drops before its space ends).
fn end_b_at_first_shot(_root: usize, _va: usize, _len: usize) {
    let pt = DEAD_PT.swap(0, Ordering::SeqCst);
    if pt != 0 {
        let _ = mo::memobj_take_mapping_ref(DEAD_SPACE.load(Ordering::SeqCst), DEAD_OBJ.load(Ordering::SeqCst));
        azos_sched::shim_end_space(pt);
    }
}

/// **A take does not shoot down a space that ended between its hold and its
/// shootdown.** A's shootdown runs first and B's space ends in it: B's is
/// skipped (nothing runs in it again), A's page is still out of every
/// mapping, and the frame is the store's only after the shootdowns.
///
/// **Canary.** `take-dead-space-shot-canary`: the ended space is shot down
/// as well.
#[test]
fn a_take_skips_the_shootdown_of_a_space_that_ended() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    fill(p.r, 0, 0x5a);
    DEAD_SPACE.store(b, Ordering::SeqCst);
    DEAD_OBJ.store(p.r, Ordering::SeqCst);
    DEAD_PT.store(p.pt_b, Ordering::SeqCst);
    *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = Some(end_b_at_first_shot);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    let took = src.unmap(v);
    *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = None;
    assert!(took);
    let shots = core::mem::take(&mut *SHOTS.lock().unwrap());
    assert_eq!(shots.iter().map(|&(root, _, _)| root).collect::<Vec<_>>(), vec![p.pt_a], "B's space ended: no shootdown for it");
    assert!(translate(p.pt_a, p.va_a).is_none());
    src.keep(v);
}

/// **Only an object that opted in is offered or taken.** One Domain holds a
/// swappable object and a plain one: the source offers the swappable
/// object's page and refuses to take the plain one's.
///
/// **Canary.** `swappable-ignored-canary`: the attribute is not read.
#[test]
fn an_object_that_did_not_opt_in_is_not_offered_or_taken() {
    host_needs!(azos_mm::zpool::ENABLED && azos_mm::aging::CEILING > 0, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let _pt = ring3(a, SLOT_A);
    let swap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let plain = handle(sys_shm_create_typed(1, 1, 0));
    let (r_swap, r_plain) = (resource_of::<Shm>(a, swap), resource_of::<Shm>(a, plain));
    let key = mo::memobj_describe_ref(r_swap).unwrap().charge_key;
    let mut ages = Ages::new();
    ages.begin(0);
    assert!(pg::age_objects(key, 0, &mut ages));
    ages.end(0);
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let mut offered = Vec::new();
    while let Some(v) = src.next() {
        offered.push(v);
    }
    assert_eq!(offered, [Victim::Obj { ident: r_swap, idx: 0 }], "only the opted-in page is offered");
    assert!(!src.unmap(Victim::Obj { ident: r_plain, idx: 0 }), "a plain object's page is not taken");
    assert_eq!(mo::memobj_page_phys_ref(r_plain, 0).map(|p| p.is_some()), Ok(true), "and stays resident");
}

/// **An object that a locked or real-time process maps is left alone,
/// whichever Domain owns it.** B, a real-time process, maps an object the
/// unlocked A owns: A's storm cannot take its page, and takes it once B
/// no longer pins memory.
///
/// **Canary.** `object-mapper-pin-canary`: only the owner is asked.
#[test]
fn an_object_a_pinned_process_maps_is_not_taken_whoever_owns_it() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    struct Unpin(u32);
    impl Drop for Unpin {
        fn drop(&mut self) {
            azos_sched::shim_pin_task_memory(self.0, false);
        }
    }
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    let _unpin = Unpin(b);
    azos_sched::shim_pin_task_memory(b, true);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(!src.unmap(v), "a pinned process maps the object");
    assert!(translate(p.pt_a, p.va_a).is_some() && translate(p.pt_b, p.va_b).is_some(), "both leaves stay");
    azos_sched::shim_pin_task_memory(b, false);
    assert!(src.unmap(v), "nobody pins it now");
    src.keep(v);
}

static HOOK_TID: AtomicU32 = AtomicU32::new(0);
static HOOK_OBJ: AtomicU32 = AtomicU32::new(0);

fn protect_read_only_now() {
    let _ = mo::memobj_protect_ref(HOOK_TID.load(Ordering::SeqCst), HOOK_OBJ.load(Ordering::SeqCst), false);
}

fn unmap_now() {
    let _ = mo::memobj_take_mapping_ref(HOOK_TID.load(Ordering::SeqCst), HOOK_OBJ.load(Ordering::SeqCst));
}

/// A page that is resident with no leaf anywhere: stored and put back.
fn resident_without_leaf(p: &Pair) -> usize {
    let frame = fill(p.r, 0, 0x33);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v));
    src.keep(v);
    assert_eq!(mo::memobj_page_phys_ref(p.r, 0), Ok(Some(frame)));
    frame
}

/// **A protect between a fault's look and its install does not leave a writable
/// leaf on a read-only mapping.** The hook runs the protect where the fault is
/// about to write the leaf; the install is found uncovered and undone.
///
/// **Canary.** `swap-access-unchecked-canary`: the access is not compared.
#[test]
fn a_protect_between_look_and_install_leaves_no_writable_leaf() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    resident_without_leaf(&p);
    HOOK_TID.store(b, Ordering::SeqCst); HOOK_OBJ.store(p.r, Ordering::SeqCst);
    pg::shim_set_install_hook(Some(protect_read_only_now));
    let r = pg::resolve_fault(azos_sched::shim_space(p.pt_b), p.va_b);
    pg::shim_set_install_hook(None);
    assert!(r.is_ok());
    assert!(!azos_mm::vmm::user_write_would_be_permitted(p.pt_b, p.va_b), "a writable leaf on a read-only mapping");
}

/// **A clone is refused while a fault's install is in flight.** B's fault
/// looked while the mapping was writable; both mappings are then made
/// read-only, so no record can write the frames, but B's leaf, once
/// written, would be writable until its cover check. A snapshot that shared
/// the frames then would see B's stores. When the install is done the clone
/// goes ahead.
///
/// **Canary.** `clone-install-ignored-canary`: installs in flight are not
/// asked, and the clone shares the frames under the leaf.
#[test]
fn a_clone_is_refused_while_an_install_is_in_flight() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    resident_without_leaf(&p);
    assert!(matches!(mo::memobj_fault_look(p.r, p.pt_b, 0, p.va_b), mo::ObjLook::Frame { write: true, .. }));
    assert_eq!(mo::memobj_protect_ref(a, p.r, false), Ok(()));
    assert_eq!(mo::memobj_protect_ref(b, p.r, false), Ok(()));
    assert_eq!(mo::memobj_clone(a, p.r, a, mo::MemPerms::ReadOnly).err(), Some(mo::MemObjError::Busy), "an install is in flight");
    mo::memobj_install_done_ref(p.r, 0);
    assert!(mo::memobj_clone(a, p.r, a, mo::MemPerms::ReadOnly).is_ok(), "nothing is in flight now");
}

/// **An unmap, then a revoke, between a fault's look and its install leave no leaf.** The
/// record no longer reaches the page, so nothing is published.
///
/// **Canary.** `shm-leaf-unchecked-canary`: the leaf is published with no look at the record.
#[test]
fn an_unmap_between_look_and_install_takes_the_leaf_back() {
    let _g = serial();
    revoked_share_gets_no_leaf();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    resident_without_leaf(&p);
    HOOK_TID.store(b, Ordering::SeqCst); HOOK_OBJ.store(p.r, Ordering::SeqCst);
    pg::shim_set_install_hook(Some(unmap_now));
    let _ = pg::resolve_fault(azos_sched::shim_space(p.pt_b), p.va_b);
    pg::shim_set_install_hook(None);
    assert!(translate(p.pt_b, p.va_b).is_none(), "the record went, and the leaf with it");
}

/// **A take waits for an install in flight and for a map being built.**
///
/// **Canary.** `swap-ready-ignored-canary`: neither stops it.
#[test]
fn a_take_waits_for_an_install_in_flight_and_for_a_map_being_built() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    resident_without_leaf(&p);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    // A fault holds the frame between its look and its install.
    let look = mo::memobj_fault_look(p.r, p.pt_b, 0, p.va_b);
    assert!(matches!(look, mo::ObjLook::Frame { .. }));
    assert!(!src.unmap(v), "an install is in flight");
    mo::memobj_install_done_ref(p.r, 0);
    // A map is being built: its leaves are in flight, no record names them.
    let held = held::<Shm>(a, CapPerms::RW.union(CapPerms::MAP), p.r);
    let _ = held;
    assert!(mo::memobj_unmap_begin_ref(b, p.r).is_ok());
    assert!(!src.unmap(v), "an unmap is being built");
    mo::memobj_unmap_end_ref(b, p.r);
    assert!(src.unmap(v), "nothing is in flight now");
    src.keep(v);
}

/// **A thread that touches a mapping before it is booked gets a retry, not a
/// kill.** The map's leaves are being made and no record names them yet: the
/// fault waits and tries again.
///
/// **Canary.** `swap-building-gone-canary`: it is a bad address.
#[test]
fn a_touch_of_a_mapping_being_booked_is_a_retry() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    assert!(mo::memobj_acquire_ref(b, r).is_ok());
    let mut pages = [0usize; 1];
    assert!(mo::memobj_map_begin_ref(b, r, true, &mut pages).is_ok(), "the map is being built");
    assert_eq!(mo::memobj_fault_look(r, pt_b, 0, 0x4000_0000), mo::ObjLook::Wait);
    mo::memobj_map_abandon_ref(b, r);
}

/// **The touch that waits for a booking is woken when the booking ends**,
/// committed, abandoned or an unmap's, not after a whole wait slice: each
/// end moves the sequence the fault sleeps on. A booking no fault waited on
/// wakes nobody (the wake walks the pager's wait queue).
///
/// **Canary.** `booking-wake-skipped-canary`: nobody is woken.
#[test]
fn the_end_of_a_booking_wakes_the_touch_that_waits_for_it() {
    let _g = serial();
    let (a, b, c) = (fresh_tid(), fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b, c]);
    let _h = hooks();
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    assert!(mo::memobj_acquire_ref(b, r).is_ok());
    let mut pages = [0usize; 1];
    let va = 0x4000_0000;
    // Commit.
    assert!(mo::memobj_map_begin_ref(b, r, true, &mut pages).is_ok());
    assert_eq!(mo::memobj_fault_look(r, pt_b, 0, 0x4000_0000), mo::ObjLook::Wait);
    let seen = pg::shim_marker_seq();
    assert_eq!(mo::memobj_map_commit_ref(b, r, azos_sched::shim_space(pt_b), va, 1, mo::MapAccess::RW), Ok(true));
    assert_ne!(pg::shim_marker_seq(), seen, "the commit wakes the waiter");
    // An unmap's end (the touch of a sibling between its begin and end).
    assert!(matches!(mo::memobj_unmap_begin_ref(b, r), Ok(Some(_))));
    assert_eq!(mo::memobj_fault_look(r, pt_b, 0, 0x4000_0000), mo::ObjLook::Wait);
    let seen = pg::shim_marker_seq();
    mo::memobj_unmap_end_ref(b, r);
    assert_ne!(pg::shim_marker_seq(), seen, "and so does an unmap's end");
    // Abandon.
    assert!(mo::memobj_map_begin_ref(b, r, true, &mut pages).is_ok());
    assert_eq!(mo::memobj_fault_look(r, pt_b, 0, 0x4000_0000), mo::ObjLook::Wait);
    let seen = pg::shim_marker_seq();
    mo::memobj_map_abandon_ref(b, r);
    assert_ne!(pg::shim_marker_seq(), seen, "and so does an abandon");
    // A booking nobody waited on.
    assert!(mo::memobj_acquire_ref(c, r).is_ok());
    assert!(mo::memobj_map_begin_ref(c, r, true, &mut pages).is_ok());
    let seen = pg::shim_marker_seq();
    mo::memobj_map_abandon_ref(c, r);
    assert_eq!(pg::shim_marker_seq(), seen, "no waiter, no wake");
}

/// **A restore that fails gives its claim up.** The pool lost the page's
/// entry: the fault fails, the page stays out, and the next fault is the
/// restore's again, not a waiter for one that never ends.
///
/// **Canary.** `swap-abort-leaves-claim-canary`: the claim stays.
#[test]
fn a_failed_restore_gives_its_claim_up() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    fill(p.r, 0, 0x44);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    pg::shim_forget_pool();
    become_task(p.b, p.pt_b);
    assert!(translate_user(p.pt_b, p.va_b, false).is_none(), "the page is lost");
    assert_eq!(mo::memobj_describe_ref(p.r).unwrap().out, 1, "and stays out");
    assert_eq!(mo::memobj_fault_look(p.r, p.pt_b, 0, p.va_b), mo::ObjLook::Restore, "the next fault owns the restore");
    mo::memobj_restore_abort(p.r, 0);
}

/// **An object that ends while a page is being stored drops the pool's copy
/// and the frame, and one that ends while a page is being restored leaves no
/// entry.**
///
/// **Canaries.** `swap-gone-entry-kept-canary`: the store's copy stays.
/// `swap-forget-skipped-canary`: the restoring page's entry stays.
#[test]
fn an_object_that_ends_mid_store_or_mid_restore_leaves_nothing() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 2);
    fill(p.r, 0, 0x55);
    fill(p.r, 1, 0x56);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    // Page 1 is out, page 0 is being stored when the object ends.
    let v1 = Victim::Obj { ident: p.r, idx: 1 };
    assert!(src.unmap(v1) && src.store(v1).is_ok());
    src.free(v1);
    let used = azos_mm::shim_pages_in_use();
    let v0 = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v0));
    // A fault claims page 1's restore.
    assert_eq!(mo::memobj_claim_restore(p.r, 1), mo::RestoreClaim::Claimed);
    for t in [a, b] {
        azos_ipc::memobj::memobj_release_all(t);
    }
    assert_eq!(pg::zpool_stats().entries, 0, "the object's pool copies went with it");
    assert!(src.store(v0).is_err(), "the store finds the object gone");
    assert_eq!(pg::zpool_stats().entries, 0, "and its copy does not stay");
    src.keep(v0);
    assert!(!mo::memobj_restore_install(p.r, 1, 0), "the restore finds the object gone");
    assert!(azos_mm::shim_pages_in_use() <= used, "no frame is left behind");
}

/// Undoes [`azos_sched::shim_pin_task_memory`] and
/// [`azos_sched::shim_set_realtime`] for a task when dropped.
struct Unpin(u32);
impl Drop for Unpin {
    fn drop(&mut self) {
        azos_sched::shim_pin_task_memory(self.0, false);
        azos_sched::shim_set_realtime(self.0, false);
    }
}

/// **A process that pins memory with no real-time thread (a locked Domain
/// alone) waits for the pages at its map.** It is not on a real-time path:
/// the map brings back the page another Domain's storm took and goes ahead.
///
/// **Canary.** `pinned-map-pages-out-canary`: the map goes ahead with the
/// page out.
#[test]
fn a_locked_process_with_no_real_time_thread_waits_for_the_pages_at_its_map() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let pt_b = ring3(b, SLOT_B);
    let _unpin = Unpin(b);
    azos_sched::shim_pin_task_memory(b, true);
    let hb = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    pg::set_restore_wait_hook(note_restore_depth);
    *RESTORE_DEPTH.lock().unwrap() = None;
    assert!(sys_shm_map_typed(hb, 0) > 0, "the map waits for the page");
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 0, "a pinned mapper has no page out");
    let seen = *RESTORE_DEPTH.lock().unwrap();
    assert_eq!(seen, Some(0), "the restore waits with no mm_lock held");
}

static RESTORE_DEPTH: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

/// Where a kernel restore sleeps: the deepest `mm_lock` nesting seen there.
fn note_restore_depth(_owner: usize) {
    let depth = azos_sched::group::shim_mm_depth();
    let mut seen = RESTORE_DEPTH.lock().unwrap_or_else(|e| e.into_inner());
    *seen = Some(seen.map_or(depth, |d| d.max(depth)));
}

/// **A real-time process is refused a map of an object with a page out, and
/// `MEMOBJ_RESTORE` is its way out.** The map answers `Busy` with a
/// `pin-restore` record of site 1 and brings nothing back (it would wait on
/// the pool or the swap device on a real-time path). The setup-phase op takes
/// the process's reference and brings the page back; from then on no storm
/// takes one, and the map goes ahead.
///
/// **Canaries.** `pinned-map-pages-out-canary`: the map goes ahead with the
/// page out. `pinned-map-rt-restores-canary`: the real-time map waits for the
/// page. `memobj-restore-op-skip-canary`: the op brings nothing back.
#[test]
fn a_real_time_process_is_refused_a_map_with_a_page_out_until_it_restores_the_object() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let pt_b = ring3(b, SLOT_B);
    let _unpin = Unpin(b);
    azos_sched::shim_set_realtime(b, true);
    let hb = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let before = azos_decision::total();
    assert_eq!(sys_shm_map_typed(hb, 0), azos_abi::error::Status::Busy.to_syscall_ret(), "a page is out");
    let rec = azos_decision::lookup(before + 1).expect("recorded");
    assert_eq!((rec.rule, rec.subject, rec.n[0], rec.n[1]), (azos_decision::Rule::PinRestore as u8, b, u64::from(r), 1));
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1, "the map brought nothing back");
    assert_eq!(crate::ipc_handlers::sys_shm_restore_typed(hb), 0);
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 0, "the op brought the page back");
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    assert!(!src.unmap(Victim::Obj { ident: r, idx: 0 }), "the op's reference keeps the storm off");
    assert!(sys_shm_map_typed(hb, 0) > 0, "with nothing out the map goes ahead");
}

/// **`MEMOBJ_RESTORE` is refused, with nothing brought back and no reference
/// taken, to a caller without `MAP` and to one whose process does not pin
/// memory.** The op precedes a map, so it needs a map's rights; and for a
/// process that does not pin, the next storm takes the pages again, so the op
/// would only charge restores to the object's owner.
///
/// **Canaries.** `memobj-restore-op-read-only-canary`: `READ` alone is
/// enough. `memobj-restore-op-unpinned-canary`: any caller restores.
#[test]
fn a_restore_op_needs_the_map_right_and_a_caller_that_pins() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let pt_b = ring3(b, SLOT_B);
    let _unpin = Unpin(b);
    azos_sched::shim_set_realtime(b, true);
    let read_only = held::<Shm>(b, CapPerms::READ, r);
    become_task(b, pt_b);
    assert_eq!(crate::ipc_handlers::sys_shm_restore_typed(read_only), errno(Status::CapPerms), "READ alone");
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1, "nothing came back for it");
    azos_sched::shim_set_realtime(b, false);
    let mapper = held::<Shm>(b, CapPerms::READ.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    assert_eq!(crate::ipc_handlers::sys_shm_restore_typed(mapper), errno(Status::Invalid), "a caller that does not pin");
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1, "nothing came back for it");
    assert_eq!(mo::memobj_release_ref(b, r), Err(mo::MemObjError::Closed), "and no reference was taken");
}

/// **A `MEMOBJ_RESTORE` that cannot bring a page back is refused and
/// recorded, and gives its reference back.** The pool lost the page.
///
/// **Canary.** `memobj-restore-op-skip-canary`: the op answers 0.
#[test]
fn a_restore_op_that_cannot_bring_a_page_back_is_refused_and_recorded() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let pt_b = ring3(b, SLOT_B);
    let _unpin = Unpin(b);
    azos_sched::shim_set_realtime(b, true);
    let hb = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    pg::shim_forget_pool();
    let before = azos_decision::total();
    assert!(crate::ipc_handlers::sys_shm_restore_typed(hb) < 0, "the page cannot come back");
    let rec = azos_decision::lookup(before + 1).expect("recorded");
    assert_eq!((rec.rule, rec.subject, rec.n[1]), (azos_decision::Rule::PinRestore as u8, b, 5));
    assert_eq!(mo::memobj_release_ref(b, r), Err(mo::MemObjError::Closed), "the reference went back");
}

/// Binds `tid` to a Domain so the scheduler shim answers for its slot, and a
/// time warrant for `SYS_SCHEDCTL`; undone when dropped.
struct SchedScene(u64, u32);
impl SchedScene {
    fn new(tid: u32) -> Self {
        azos_sched::shim_bind_domain(tid, 1);
        let w = azos_ipc::endpoint::kernel_endpoint_cap(tid, CapPerms::WRITE, azos_devif::key::TIME, 0)
            .map_or(0, |c| c.raw().user_word(tid));
        SchedScene(w, tid)
    }
}
impl Drop for SchedScene {
    fn drop(&mut self) {
        azos_sched::shim_unbind_domains();
        azos_sched::shim_pin_task_memory(self.1, false);
    }
}

/// An object of `a`'s with its page out and the task `a` current.
fn object_with_page_out(a: u32) -> u32 {
    object_with_page_out_at(a, SLOT_A)
}

/// [`object_with_page_out`] with `a` in pool slot `slot`.
fn object_with_page_out_at(a: u32, slot: usize) -> u32 {
    let pt = ring3(a, slot);
    become_task(a, pt);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    fill(r, 0, 0x71);
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1);
    r
}

/// **`SYS_SCHEDCTL` to a real-time class puts the class in force and then
/// brings the process's objects' pages back.** The class first, so a storm
/// between the two finds the process pinned and takes nothing more; the pages
/// after, so none stays out.
///
/// **Canaries.** `swap-class-change-no-restore-canary`: nothing is brought
/// back. `swap-class-change-order-canary`: they come back before the class.
#[test]
fn a_change_to_a_real_time_class_brings_the_objects_pages_back() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let sc = SchedScene::new(a);
    let _ = azos_sched::shim_take_restore_saw_pin();
    assert_eq!(crate::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_RT, 5, 1_000_000, 10_000_000, sc.0), 0);
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 0, "the page is back");
    assert_eq!(azos_sched::shim_take_restore_saw_pin(), Some(true), "and the class was in force while it came back");
    assert_eq!(azos_sched::shim_base_priority(a), 5);
}

/// **A class change whose pages cannot come back is undone and recorded.** The
/// pool lost the page: the call fails, the task has its old priority and does
/// not pin memory, and the refusal is a `pin-restore` record.
///
/// **Canary (by hand).** Leave the class in force when the restore fails
/// (drop the `withdraw` in `sys_schedctl`): red.
#[test]
fn a_class_change_whose_pages_cannot_come_back_is_undone_and_recorded() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let sc = SchedScene::new(a);
    let before_prio = azos_sched::shim_base_priority(a);
    pg::shim_forget_pool();
    let before = azos_decision::total();
    let ret = crate::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_RT, 5, 1_000_000, 10_000_000, sc.0);
    assert!(ret < 0, "the change is refused: {ret}");
    assert_eq!(azos_sched::shim_base_priority(a), before_prio, "the old priority is back");
    assert!(!azos_sched::thread_pins_memory(a), "and the task pins nothing");
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1, "the page is still out");
    let rec = azos_decision::lookup(before + 1).expect("recorded");
    assert_eq!((rec.rule, rec.verdict, rec.subject), (azos_decision::Rule::PinRestore as u8, azos_decision::Verdict::Refuse as u8, a));
    assert_eq!(rec.n[1], 3, "the site");
}

/// **A Domain that is locked with live processes has their objects' pages
/// back, and only theirs.** A's object and C's have a page out; A's Domain is
/// locked (an exec into a `mem = "locked"` row admits it, with the lock
/// already in force): A's page comes back, C's, in another Domain, stays out.
///
/// **Canary.** `pin-late-canary`: nothing comes back at the lock, the page
/// waits for a mapper's touch.
#[test]
fn a_domain_locked_with_live_processes_has_their_pages_back() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, c) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, c]);
    let _h = hooks();
    let rc = object_with_page_out_at(c, SLOT_B);
    let ra = object_with_page_out(a);
    let key = mo::memobj_describe_ref(ra).unwrap().charge_key;
    assert_ne!(mo::memobj_describe_ref(rc).unwrap().charge_key, key, "C is in another Domain");
    assert!(azos_mm::pager::restore_domain_objects(key).is_ok());
    assert_eq!(mo::memobj_describe_ref(ra).unwrap().out, 0, "the locked Domain's page is back");
    assert_eq!(mo::memobj_describe_ref(rc).unwrap().out, 1, "another Domain's is not");
}

static ADMIT_OBJ: AtomicU32 = AtomicU32::new(0);
static ADMIT_KEY: AtomicU32 = AtomicU32::new(0);
static ADMIT_LOCKED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A storm of the Domain under admission, between its lock and its restore.
fn storm_between() {
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], ADMIT_KEY.load(Ordering::SeqCst), 0, &mut ages);
    let v = Victim::Obj { ident: ADMIT_OBJ.load(Ordering::SeqCst), idx: 0 };
    if src.unmap(v) {
        assert!(src.store(v).is_ok());
        src.free(v);
    }
}

/// **A Domain lock is admitted lock first, restore second, and a lock whose
/// pages cannot come back is taken back and recorded.** A's Domain is locked
/// with A's page out; a storm runs between the lock and the restore and finds
/// A pinned, so the page is back at the end. Then the pool loses a page: the
/// admission is refused, the Domain is unlocked, and the refusal is a
/// `pin-restore` record of site 4.
///
/// **Canaries.** `domain-restore-before-lock-canary`: the restore comes first
/// and the storm takes the page again. `domain-lock-kept-canary`: the refusal
/// leaves the Domain locked. `domain-lock-unrecorded-canary`: no record.
#[test]
fn a_domain_lock_is_admitted_lock_first_and_taken_back_when_its_pages_cannot_come_back() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    struct Unhook(u32);
    impl Drop for Unhook {
        fn drop(&mut self) {
            pg::shim_set_admit_hook(None);
            azos_sched::shim_pin_task_memory(self.0, false);
        }
    }
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    ADMIT_OBJ.store(r, Ordering::SeqCst);
    ADMIT_KEY.store(key, Ordering::SeqCst);
    let _unhook = Unhook(a);
    pg::shim_set_admit_hook(Some(storm_between));
    let lock = |locked: bool| {
        ADMIT_LOCKED.store(locked, Ordering::SeqCst);
        azos_sched::shim_pin_task_memory(a, locked);
    };
    assert!(pg::admit_domain_lock(key, a, &lock).is_ok());
    assert!(ADMIT_LOCKED.load(Ordering::SeqCst), "the Domain is locked");
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 0, "nothing is out once the lock is admitted");
    // Out again, and the pool loses it.
    lock(false);
    pg::shim_set_admit_hook(None);
    storm_between();
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 1);
    pg::shim_forget_pool();
    let before = azos_decision::total();
    assert!(pg::admit_domain_lock(key, a, &lock).is_err(), "the page cannot come back");
    assert!(!ADMIT_LOCKED.load(Ordering::SeqCst), "and the lock is taken back");
    let rec = azos_decision::lookup(before + 1).expect("recorded");
    assert_eq!((rec.rule, rec.verdict, rec.subject, rec.n[1]), (azos_decision::Rule::PinRestore as u8, azos_decision::Verdict::Refuse as u8, a, 4));
}

/// The exec admits its Domain's lock (`admit_domain_lock`) as the last step
/// that may refuse it, and gives the lock back when it is aborted: `process.rs`
/// is not compiled here, so the wiring is read from its source. **Canary (by
/// hand).** Delete the call in `exec_admit`, the refusal's row release, or the
/// unlock in `exec_abort`: red.
#[test]
fn the_exec_admits_its_domain_lock_and_its_abort_gives_it_back() {
    let src: String = include_str!("../../../../crates/core/sched/src/process.rs")
        .lines()
        .map(|l| l.split("//").next().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let body = |f: &str| {
        let at = src.find(f).unwrap_or_else(|| panic!("{f} moved"));
        let end = src[at..].find("\n}\n").map_or(src.len(), |e| at + e);
        src[at..end].to_string()
    };
    let admit = body("fn exec_admit(");
    let lock = admit.find("locked_domain && !admit_domain_lock()").expect("exec_admit admits the Domain lock");
    assert!(admit[..lock].contains("row_claim("), "after the row claim, the last refusable step");
    assert!(admit[lock..].contains("row_release(spec.row)") && admit[lock..].contains("aspace::destroy(space)"), "a refusal gives back the row and the space");
    let abort = body("pub fn exec_abort(");
    assert!(abort.contains("if p.locked_domain") && abort.contains("set_mem_locked(d, false)"), "an abort unlocks");
}

/// **Another page of an object is taken while one installs, and the count of
/// installers does not wrap.** A fault holds page 0; page 1 is taken at once.
/// 300 installers hold page 0 (more than a byte counts) and the page is taken
/// only when the last one is done.
///
/// **Canaries.** `swap-ready-ignored-canary`: page 0 is taken under its
/// installers. `swap-install-count-narrow-canary`: a byte count reads zero
/// with installs still in flight.
#[test]
fn an_install_holds_off_only_its_page_and_every_installer_counts() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 2);
    for idx in 0..2 {
        fill(p.r, idx, 0x40 + idx as u8);
    }
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let (v0, v1) = (Victim::Obj { ident: p.r, idx: 0 }, Victim::Obj { ident: p.r, idx: 1 });
    const INSTALLERS: usize = 300;
    for _ in 0..INSTALLERS {
        assert!(matches!(mo::memobj_fault_look(p.r, p.pt_b, 0, p.va_b), mo::ObjLook::Frame { .. }));
    }
    assert!(src.unmap(v1), "page 1 is taken while page 0 installs");
    src.keep(v1);
    assert!(!src.unmap(v0), "page 0 is not");
    for _ in 0..INSTALLERS - 1 {
        mo::memobj_install_done_ref(p.r, 0);
    }
    assert!(!src.unmap(v0), "and not while one installer is left");
    mo::memobj_install_done_ref(p.r, 0);
    assert!(src.unmap(v0), "it is, when the last is done");
    src.keep(v0);
}

/// **A restored page is charged once, to the task that restores it, in the
/// hold that installs it.**
#[test]
fn a_restored_page_is_charged_once_when_it_is_installed() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let r = object_with_page_out(a);
    let used = azos_sched::shim_user_pages();
    let _ = azos_sched::shim_take_restore_saw_pin();
    assert!(azos_mm::pager::restore_objects_of(a).is_ok());
    assert_eq!(mo::memobj_describe_ref(r).unwrap().out, 0);
    assert!(azos_sched::shim_take_restore_saw_pin().is_some(), "the restore charged its page");
    assert_eq!(azos_sched::shim_user_pages(), used + 1, "once");
}

/// **A swappable object handed to the kernel as a call buffer (a key buffer, a
/// frame buffer) is refused and recorded; a plain one is not.**
///
/// **Canary.** `swappable-ring-allowed-canary`: the object is let through the
/// record (the buffer is still refused by the kernel-blind attribute, but
/// nothing says why).
#[test]
fn a_swappable_object_is_refused_as_a_call_buffer_and_recorded() {
    use crate::khost::Caller;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let swap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let plain = handle(sys_shm_create_typed(1, 1, 0));
    let who = Caller { tid: a, badge: 0, rights: CapPerms::RW, ep: 0 };
    let before = azos_decision::total();
    assert_eq!(who.with_buffer(swap as azos_abi::cap::HandleWord, 64, 64, |_| {}), Err(azos_devif::outcome::UNSUPPORTED));
    assert_eq!(azos_decision::total(), before + 1, "the refusal is a record");
    let rec = azos_decision::lookup(before + 1).expect("kept");
    assert_eq!((rec.rule, rec.n[2]), (azos_decision::Rule::SwappableRing as u8, 3), "of site 3");
    assert!(who.with_buffer(plain as azos_abi::cap::HandleWord, 64, 64, |_| {}).is_ok(), "a plain object is a buffer");
    assert_eq!(azos_decision::total(), before + 1);
}

/// **A fork does not free the leaf table of a shared mapping whose pages are
/// all out.** The reclaim reaches that table through the object's records with
/// no lock of the space, so it must stay hooked even when it holds no leaf.
///
/// **Canary.** `fork-prunes-shared-canary`: a blank table is unhooked and freed.
#[test]
fn a_fork_keeps_the_blank_leaf_table_of_a_shared_mapping() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 2);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    for idx in 0..2 {
        let v = Victim::Obj { ident: p.r, idx };
        assert!(src.unmap(v) && src.store(v).is_ok());
        src.free(v);
    }
    assert!(azos_mm::vmm::leaf_table_present(p.pt_a, p.va_a), "the table holds the mapping's window");
    let (child, hold) = azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(p.pt_a), false).expect("fork");
    assert!(azos_mm::vmm::leaf_table_present(p.pt_a, p.va_a), "and a fork leaves it hooked");
    drop(hold);
    azos_mm::vmm::destroy_user_pagetable(child);
}

/// **A real-time thread anywhere in a Domain pins what the Domain holds.**
/// B's leader is an ordinary task and a thread of B's group is real-time:
/// the object B maps is left alone, and taken once the thread leaves.
///
/// **Canary.** `memobj-pin-not-asked-canary`: no Domain is asked.
#[test]
fn a_real_time_thread_in_a_plain_group_pins_the_groups_mappings() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    struct Unpin(u32);
    impl Drop for Unpin {
        fn drop(&mut self) {
            azos_sched::shim_pin_task_memory(self.0, false);
            azos_sched::group::shim_join_group(self.0, 0);
        }
    }
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let thread = fresh_tid();
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    let _unpin = Unpin(thread);
    azos_sched::group::shim_join_group(thread, b);
    azos_sched::shim_pin_task_memory(thread, true);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(!src.unmap(v), "a thread of B's group is real-time");
    assert!(translate(p.pt_b, p.va_b).is_some(), "B's leaf stays");
    azos_sched::group::shim_join_group(thread, 0);
    assert!(src.unmap(v), "the thread left the group");
    src.keep(v);
}

/// **A storm that leaves a pinned mapper's object alone says so, once per
/// object.** Two pages of the object and one of another are offered: two
/// records, naming the object, the mapper and the size.
///
/// **Canaries.** `swap-skip-unrecorded-canary`: no record.
/// `swap-skip-every-page-canary`: one per page offered.
#[test]
fn a_skipped_pinned_object_is_recorded_once_per_storm() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    struct Unpin(u32);
    impl Drop for Unpin {
        fn drop(&mut self) {
            azos_sched::shim_pin_task_memory(self.0, false);
        }
    }
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 2);
    let other = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r2 = resource_of::<Shm>(a, other);
    let h2 = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r2);
    become_task(b, p.pt_b);
    assert!(sys_shm_map_typed(h2, 0) > 0);
    become_task(a, p.pt_a);
    let _unpin = Unpin(b);
    azos_sched::shim_pin_task_memory(b, true);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let before = azos_decision::total();
    for v in [
        Victim::Obj { ident: p.r, idx: 0 },
        Victim::Obj { ident: p.r, idx: 1 },
        Victim::Obj { ident: r2, idx: 0 },
        Victim::Obj { ident: p.r, idx: 0 },
    ] {
        assert!(!src.unmap(v));
    }
    assert_eq!(azos_decision::total(), before + 2, "one record for each object, none for each page");
    let rec = azos_decision::lookup(before + 1).expect("the first record is kept");
    assert_eq!(
        (rec.rule, rec.verdict, rec.subject, rec.n),
        (azos_decision::Rule::ReclaimSkip as u8, azos_decision::Verdict::Refuse as u8, p.key, [u64::from(p.r), u64::from(b), 2])
    );
}

/// **A swappable object is refused as the region of a ring the kernel
/// addresses, by name, and the refusal is a record.** A plain object is
/// accepted at the same call.
///
/// **Canary.** `swappable-ring-allowed-canary`: the object is let through.
#[test]
fn a_swappable_object_is_refused_as_a_kernel_ring_and_recorded() {
    use crate::devices::{ring_addressable, ring_region, RegionRefusal};
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let swap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let plain = handle(sys_shm_create_typed(1, 1, 0));
    let before = azos_decision::total();
    assert_eq!(ring_region(a, table_handle(a, swap), CapPerms::READ, azos_decision::numbers::RingSite::DeviceOrSound), Err(RegionRefusal::Swappable));
    assert_eq!(azos_decision::total(), before + 1, "the refusal is a record");
    let rec = azos_decision::lookup(before + 1).expect("kept");
    assert_eq!((rec.rule, rec.verdict, rec.subject), (azos_decision::Rule::SwappableRing as u8, azos_decision::Verdict::Refuse as u8, a));
    assert_eq!(rec.n[2], 1, "the site");
    assert!(ring_region(a, table_handle(a, plain), CapPerms::READ, azos_decision::numbers::RingSite::DeviceOrSound).is_ok(), "a plain object is a ring");
    assert!(ring_addressable(a, resource_of::<Shm>(a, plain), 1, azos_decision::numbers::RingSite::CallBuffer));
    assert_eq!(azos_decision::total(), before + 1, "and costs no record");
}

/// **A fault on a page being stored waits for the store; it never maps a
/// zero page, a page of nothing, or a leaf of its own.** The storm holds the
/// page in transit: the fault looks, waits (the host's wait queue returns at
/// once, so the fault gives up after its tries and the access would retry)
/// and installs nothing; once the store ends, the fault installs the page.
///
/// **Canary.** `swap-transit-ignored-canary`: a page in transit looks like
/// a page that has no copy, and the fault fails.
#[test]
fn a_fault_on_a_page_in_transit_waits_for_the_store() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    let frame = fill(p.r, 0, 0x6B);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v), "the store is in flight");
    let r = pg::resolve_fault(azos_sched::shim_space(p.pt_b), p.va_b);
    assert!(r.is_ok(), "a fault on a page in transit waits, it does not fail: {r:?}");
    assert!(translate(p.pt_b, p.va_b).is_none(), "and maps nothing while the store runs");
    src.keep(v);
    become_task(p.b, p.pt_b);
    assert_eq!(translate_user(p.pt_b, p.va_b, false), Some(frame), "the page is installed once it is back");
    assert!(bytes(frame).iter().all(|&x| x == 0x6B));
}

/// **A store that does not happen gives the page back unchanged.** The
/// frame is the object's again, no leaf is written, and a fault installs
/// the same frame.
///
/// **Canary.** `swap-put-back-lost-canary`: the frame is not given back.
#[test]
fn a_store_that_fails_gives_the_page_back_unchanged() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    let frame = fill(p.r, 0, 0x77);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v));
    src.keep(v);
    assert_eq!(mo::memobj_page_phys_ref(p.r, 0), Ok(Some(frame)), "the object has its frame again");
    assert_eq!(mo::memobj_describe_ref(p.r).unwrap().out, 0);
    assert!(translate(p.pt_a, p.va_a).is_none(), "no leaf was written for the retry");
    assert_eq!(translate_user(p.pt_a, p.va_a, false), Some(frame), "the next access installs the same frame");
    assert!(bytes(frame).iter().all(|&x| x == 0x77));
}

/// **When an object ends its pool copies go with it, and only the pages that
/// were resident give their charge back.** A two-page object with page 0
/// out is released next to a one-page object of the same Domain.
///
/// **Canaries.** `swap-forget-skipped-canary`: the pool keeps the copy.
/// `swap-discharge-all-canary`: the page that was out is discharged twice.
#[test]
fn an_ended_object_drops_its_pool_copies_and_discharges_only_what_was_resident() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let _pt = ring3(a, SLOT_A);
    let base = azos_sched::shim_user_pages();
    let swap = handle(sys_shm_create_typed(2, SWAPPABLE, 0));
    let other = handle(sys_shm_create_typed(1, 1, 0));
    let r = resource_of::<Shm>(a, swap);
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    assert_eq!(azos_sched::shim_user_pages(), base + 3);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    // What the storm's accounting does for a page it stored.
    azos_sched::mm_discharge(1);
    assert_eq!(pg::zpool_stats().entries, 1);
    assert_eq!(sys_shm_release_typed(swap), 0);
    assert_eq!(pg::zpool_stats().entries, 0, "the pool's copy ended with the object");
    assert_eq!(azos_sched::shim_user_pages(), base + 1, "the other object's page is all that is still charged");
    assert_eq!(sys_shm_release_typed(other), 0);
}

/// **The futex key of a page that is out is still its (object, offset); the
/// look at its word asks to settle, and the settle faults the page in.**
///
/// **Canary.** `swap-word-away-canary`: a page that is out names no word,
/// as a Paged page that is not cached, and a wake would find a private key.
#[test]
fn the_futex_word_of_a_page_that_is_out_keeps_its_key_and_settles() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let _pt = ring3(a, SLOT_A);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    let va = sys_shm_map_typed(cap, 0) as usize;
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let at = mo::memobj_resolve_mapped(a, va);
    assert_eq!(at, Some((r, 0)));
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    assert_eq!(mo::memobj_resolve_mapped(a, va), at, "the key does not change when the page goes out");
    assert!(mo::memobj_try_with_mapped_word(a, va, false, |_, _, _| ()).is_err(), "the word cannot be read: settle");
    assert!(translate_user(azos_sched::current_user_pt(), va, false).is_some(), "the settle faults the page in");
    assert_eq!(mo::memobj_try_with_mapped_word(a, va, false, |_, _, _| ()), Ok(Some(())));
}

/// **An exec forgets the shared mappings of the image it leaves, so the aging
/// pass and a take never reach a page table that is gone.** B maps the
/// object, then execs: only A's mapping is asked for its Accessed bits.
///
/// **Canary.** `swap-exec-stale-canary`: the record stays and names B's old
/// root.
#[test]
fn an_exec_forgets_the_mapping_records_that_reclaim_reaches_through() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    mo::memobj_exec(b, p.pt_b);
    let roots = std::cell::RefCell::new(Vec::new());
    let aged = mo::memobj_age_next(p.key, 0, &|root, _, _| {
        roots.borrow_mut().push(root);
        0
    });
    assert!(aged.is_some(), "the object is aged");
    assert_eq!(*roots.borrow(), [p.pt_a], "only the mapping that is still there is asked");
    assert_eq!(mo::memobj_has_mapping_ref(b, p.r), Ok(false), "B's record is gone");
}

/// **A priority-inheritance step on a shm word whose page is out settles by
/// faulting the page in, and then succeeds.** The step reads its word through
/// the object with the futex table held; with the page out it answers "settle",
/// and the settle must not give up for good.
///
/// **Canary.** `swap-settle-canary`: the settle gives up.
#[test]
fn a_pi_step_on_a_page_that_is_out_settles_by_faulting_it_in() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _h = hooks();
    let _pt = ring3(a, SLOT_A);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    let va = sys_shm_map_typed(cap, 0) as usize;
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let at = mo::memobj_resolve_mapped(a, va).expect("a shm word");
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    assert_eq!(
        crate::vdso_notify::with_keyed_shm_word(a, va as u64, at, false, |_| ()),
        None,
        "the look under the futex table finds the page out"
    );
    assert_eq!(crate::vdso_notify::keyed_shm_word_settle(a, va as u64, at, false), Ok(()), "the settle faults it in");
    assert_eq!(crate::vdso_notify::with_keyed_shm_word(a, va as u64, at, false, |_| ()), Some(()), "and the step goes through");
}

/// **The kernel does not read a swappable object through the direct map.**
///
/// **Canary.** `memobj-no-kernel-map-canary`: the hidden attributes are not
/// consulted.
#[test]
fn the_kernel_does_not_address_a_swappable_objects_frames() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    assert_eq!(mo::memobj_with_word_ref(r, 0, |_| ()), Ok(None));
    assert_eq!(mo::memobj_kernel_page_phys_ref(r, 0), Ok(None));
    assert_eq!(mo::memobj_with_span_ref(r, 8, |_| ()), Ok(None));
}

/// **The owner cannot MOVE or clone an object while a page is out: the Domain
/// that stored a page is the one that restores it, and a clone has no frame
/// to share.**
///
/// **Canary.** `swap-away-guards-canary`: a page is never away.
#[test]
fn an_object_with_a_page_out_is_not_moved_or_cloned() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let p = pair(a, b, 1);
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], p.key, 0, &mut ages);
    let v = Victim::Obj { ident: p.r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    assert_eq!(mo::memobj_move(p.a, p.b, p.r).err(), Some(mo::MemObjError::Busy), "MOVE of the owning reference");
    assert_eq!(mo::memobj_clone(p.a, p.r, p.a, mo::MemPerms::ReadOnly).err(), Some(mo::MemObjError::Busy), "clone");
}

/// **A map of an object with a page out maps the pages it has and the first
/// touch of the rest restores them.**
///
/// **Canary.** `swap-map-needs-frames-canary`: a map needs every frame, as
/// it does for an object that cannot be swapped.
#[test]
fn a_map_over_a_page_that_is_out_leaves_it_to_the_fault() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(2, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    fill(r, 0, 0x11);
    fill(r, 1, 0x22);
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 1 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    let held = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let va = sys_shm_map_typed(held, 0);
    assert!(va > 0, "the map of an object with a page out: {va}");
    let va = va as usize;
    assert!(translate(pt_b, va).is_some(), "the resident page has its leaf");
    assert!(translate(pt_b, va + PAGE_SIZE).is_none(), "the page that is out has none yet");
    let f = translate_user(pt_b, va + PAGE_SIZE, false).expect("the first touch restores it");
    assert!(bytes(f).iter().all(|&x| x == 0x22));
}

/// **A fork child inherits a mapping whose page is out: its record is booked
/// and the page is restored by its own first touch.**
///
/// **Canary.** `swap-inherit-dense-canary`: every leaf must be there.
#[test]
fn a_fork_inherits_a_mapping_whose_page_is_out() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _h = hooks();
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    let va = sys_shm_map_typed(cap, 0);
    assert!(va > 0, "map: {va}");
    let va = va as usize;
    let key = mo::memobj_describe_ref(r).unwrap().charge_key;
    let mut ages = Ages::new();
    let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
    let v = Victim::Obj { ident: r, idx: 0 };
    assert!(src.unmap(v) && src.store(v).is_ok());
    src.free(v);
    // The child holds a reference and no mapping yet, as a fork's child.
    assert!(mo::memobj_acquire_ref(b, r).is_ok());
    let mut leaves = azos_mm::cow::ForkLeaves { parent_pt: pt_a, child_pt: pt_b, va, pages: 1, sparse: true };
    let booked = mo::memobj_inherit_ref(a, b, r, azos_sched::shim_space(pt_b), va, 1, &mut leaves);
    assert!(booked.is_ok(), "the child is booked: {booked:?}");
    assert_eq!(mo::memobj_has_mapping_ref(b, r), Ok(true));
    assert!(translate(pt_b, va).is_none(), "and has no leaf for the page that is out");
    assert!(pg::reserve_obj(azos_sched::shim_space(pt_b), va, va + PAGE_SIZE, r).is_ok(), "the child's record, as the fork makes it");
    become_task(b, pt_b);
    assert!(translate_user(pt_b, va, false).is_some(), "its first touch restores it");
}

/// **Swapping and purging are exclusive on one object.**
///
/// **Canary.** `swappable-volatile-canary`: both are accepted.
#[test]
fn an_object_is_swappable_or_volatile_not_both() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let both = SWAPPABLE | (SHM_ATTR_VOLATILE << SHM_CREATE_ATTR_SHIFT);
    assert_eq!(sys_shm_create_typed(1, both, 0), errno(Status::Invalid));
}

/// **The aging pass reads a private mapping's slots: a page that was never
/// touched is not tracked and a resident one is.**
///
/// **Canary.** `age-slots-ignored-canary`: every page of the window counts as
/// resident.
#[test]
fn aging_tracks_the_pages_the_slots_name_resident() {
    host_needs!(azos_mm::zpool::ENABLED && azos_mm::aging::CEILING > 0, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let base = sys_mmap(0, (4 * PAGE_SIZE) as u64, 3, 0, u64::MAX, 0);
    assert!(base > 0);
    let base = base as usize;
    assert!(translate_user(pt, base + PAGE_SIZE, true).is_some(), "page 1 is touched");
    let mut ages = Ages::new();
    ages.begin(0);
    assert!(pg::age_slots(azos_sched::shim_space(pt), 0, &mut ages));
    ages.end(0);
    let vpn = |i: usize| (base + i * PAGE_SIZE) / PAGE_SIZE;
    assert!(ages.age_of(pt, vpn(1)).is_some(), "the touched page is tracked");
    assert!(ages.age_of(pt, vpn(0)).is_none(), "an untouched page is not");
    assert!(ages.age_of(pt, vpn(3)).is_none(), "nor the last");
}
