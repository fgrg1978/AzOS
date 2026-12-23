// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Stage 3 of the move to typed calls: the calls that replace the untyped
// shared-memory and port calls. 574 maps a region, 575 binds a source to a
// port, `PORT_SRC_IRQ` binds an IRQ to one, 577 waits on a port; 535
// unmaps before it releases. Each is driven through the pulled handler as a
// ring-3 caller with its own capability table and a real page table.
//
// The capability and port layers read their caller through
// `shims/ipc_sched`, which forwards to the `shims/sched` registers set below:
// the handlers and those layers see one caller, as in the kernel. The
// wait's block is `shims/sched`'s recording `task_block`, whose hook stands for
// what other tasks do while the caller sleeps.

use super::harness::{serial, table_handle, UserHandle};
use crate::ipc_handlers::*;
use azos_abi::cap::{CapHandle, CapKind, CapPerms, ty, CapType};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{
    SCHEDCTL_CLASS_RT, PORT_BIND_F_REMOVE, PORT_SRC_CALLS, PORT_SRC_CAPS, PORT_SRC_STOP, PORT_SRC_DOMAIN, PORT_SRC_DOORBELL, PORT_SRC_ENDPOINT,
    PORT_SRC_PRESSURE, PORT_SRC_RING, PORT_SRC_TIMER,
};
use azos_arch_api::PagePerms;
use azos_caps::cap::objref::PORT;
use azos_caps::cap::targets::{Endpoint, Irq, Port, Shm};
use azos_caps::cap::{Cap, CapTarget};
use azos_ipc::port::PortEvent;
use azos_sched::WaitReason;
use std::sync::atomic::{AtomicU32, Ordering};

/// Task-pool slots nothing else in the crate binds.
const SLOT_A: usize = 62;
const SLOT_B: usize = 63;
/// A page mapped user-RW in every caller's page table.
const BUF: usize = 0x0074_0000;
/// A non-null address no test here maps.
const UNMAPPED: u64 = 0x0078_0000;
/// An IRQ number no other test here binds.
const IRQ: u32 = 9;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7730_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

fn errno(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// Puts back every process static a test here can change, panic or not:
/// containment, the block hook, and every port, region, IRQ binding
/// and capability the callers left.
struct Scene {
    tids: Vec<u32>,
}

impl Scene {
    fn new(tids: &[u32]) -> Scene {
        let _ = azos_sched::shim_take_blocks();
        azos_sched::shim_set_block_hook(None);
        Scene { tids: tids.to_vec() }
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        azos_sched::shim_after_shm_map(Box::new(|| {}));
        azos_sched::shim_at_mm_lock(Box::new(|| {}));
        __set_unmap_begun(None);
        azos_caps::cap::degraded_set(false);
        azos_sched::shim_set_block_hook(None);
        let _ = azos_sched::shim_take_blocks();
        azos_sched::set_current_user_pt(0);
        azos_sched::set_current_task_tid(0);
        azos_sched::set_current_proc_tid(0);
        for &t in &self.tids {
            azos_ipc::irq_bind::irq_unbind_all(&azos_irq::fake::FakeChip::NEW, t);
            azos_ipc::port::port_release_all(t);
            azos_ipc::memobj::memobj_release_all(t);
            azos_caps::cap_store::reset(t);
        }
    }
}

/// `tid` as a ring-3 caller at `slot`: an empty capability table and a fresh
/// page table with `BUF` mapped user-RW. Returns the page-table root.
fn ring3(tid: u32, slot: usize) -> usize {
    ipc_task_pool::shim_bind(tid, slot);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, BUF, phys, PagePerms::USER_RW).expect("map");
    become_task(tid, pt);
    // A mapping goes at the break, as a native task's does.
    azos_sched::shim_set_brk(0x10_0000);
    pt
}

fn become_task(tid: u32, pt: usize) {
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
}

fn handle(ret: i64) -> u64 {
    assert!(ret > 0, "expected a capability handle, got {ret}");
    ret as u64
}

fn kind_of(h: u64) -> Option<CapType> {
    CapType::from_raw(CapHandle::from_wire(h as u64).expect("a handle").kind())
}

/// The packed reference `tid`'s capability `h` stores.
fn resource_of<T: CapTarget>(tid: u32, h: u64) -> u32 {
    azos_caps::cap_store::get(tid, Cap::<T>::from_raw(table_handle(tid, h as u64)), CapPerms::NONE)
        .expect("a live capability")
}

/// Grant `tid` a `Cap<T>` on `resource` straight into its table.
fn held<T: CapTarget>(tid: u32, perms: CapPerms, resource: u32) -> u64 {
    azos_caps::cap_store::grant::<T>(tid, perms, resource)
        .expect("cap table full")
        .raw()
        .user_word(tid)
}

fn put(at: usize, bytes: &[u8]) {
    assert!(azos_sched::copy_to_user(at, bytes.as_ptr(), bytes.len()), "put at {at:#x}");
}

/// What a poll or a wait that took an event answers.
const EVENT: i64 = azos_abi::syscall_nr::PORT_WAIT_EVENT_BYTES as i64;

fn take_event(at: usize) -> [u8; azos_abi::syscall_nr::PORT_WAIT_EVENT_BYTES] {
    let mut b = [0u8; azos_abi::syscall_nr::PORT_WAIT_EVENT_BYTES];
    assert!(azos_sched::copy_from_user(b.as_mut_ptr(), at, b.len()), "take at {at:#x}");
    b
}

/// The key of the event at `BUF`.
fn key_at_buf() -> u64 {
    u64::from_le_bytes(take_event(BUF)[..8].try_into().unwrap())
}

/// A source name past 32 bits: the event carries it whole.
const WIDE_SOURCE: u64 = 7 << 32 | 5;

fn event(key: u64) -> PortEvent {
    PortEvent { key, source_type: 3, source_id: WIDE_SOURCE, code: 0, cpu: 0 }
}

// ═════════════════════════════════════════════════════════════════════════
// 574 and 535
// ═════════════════════════════════════════════════════════════════════════

/// **574 maps a region with the region's own access mode and mints nothing;
/// 535 removes the mapping before it drops the reference.** Before the move the
/// release did not unmap: a task that had mapped the region was refused with
/// `BadHandle` and lost its capability anyway.
///
/// **Canaries.** Skip the unmap in `sys_shm_release_typed`: the release reads
/// `BadHandle`. Map every region writable: the read-only region's page resolves
/// for a write.
#[test]
fn a_typed_map_follows_the_region_and_the_release_unmaps_first() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);

    let rw = handle(sys_shm_create_typed(1, 1, 0));
    let before = azos_caps::cap_store::occupied(a);
    let va = sys_shm_map_typed(rw, 0);
    assert!(va > 0, "map returned {va}");
    let va = va as usize;
    assert_eq!(azos_caps::cap_store::occupied(a), before, "the map minted nothing");
    assert!(azos_mm::vmm::translate_user(pt, va, true).is_some(), "a writable region maps writable");
    put(va, b"shared");
    assert_eq!(sys_shm_map_typed(rw, 0), errno(Status::Busy), "one mapping per task and region");

    assert_eq!(sys_shm_release_typed(rw), 0, "the release of a mapped region");
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_none(), "the release unmapped it");
    assert_eq!(sys_shm_map_typed(rw, 0), errno(Status::CapStale), "the release revoked the capability");

    let ro = handle(sys_shm_create_typed(1, 0, 0));
    let va = sys_shm_map_typed(ro, 0);
    assert!(va > 0, "map returned {va}");
    let va = va as usize;
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_some(), "a read-only region maps");
    assert!(azos_mm::vmm::translate_user(pt, va, true).is_none(), "read-only");
    assert_eq!(sys_shm_release_typed(ro), 0);
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_none());
}

/// **535 unmaps a region in batches: one TLB shootdown per
/// `UNMAP_GATHER_PAGES` pages, not one per page, and no frame of the region is
/// freed by the unmap** (the region owns them until its last reference goes).
/// A 64-page region cost 64 shootdowns before.
///
/// **Canary.** Restore a per-page `vmm::unmap` loop in `pager::unmap_shared`:
/// the release costs 64 shootdowns, not 1; `unmap-stack-batch-canary`: 2. Free
/// what the unmap clears: the unmap frees the region's frames and the free-page
/// count moves.
#[test]
fn a_release_unmaps_a_region_with_one_shootdown_per_batch() {
    use azos_arch::{SHOOTDOWNS_ON_WATCHED_ROOT, SHOOTDOWN_WATCH_ROOT};
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);

    let pages = azos_ipc::memobj::MEMOBJ_RUN_PAGES;
    let h = handle(sys_shm_create_typed(pages as u64, 1, 0));
    let va = sys_shm_map_typed(h, 0);
    assert!(va > 0, "map returned {va}");
    let va = va as usize;
    let span = pages * azos_arch::mmu::PAGE_SIZE;
    assert!(azos_mm::vmm::translate_user(pt, va + span - 1, false).is_some(), "the last page maps");

    // A second holder keeps the region alive across the release, so a frame
    // the unmap wrongly freed would show in the free count.
    let region_frames_before = azos_mm::pmm::free_pages();
    SHOOTDOWNS_ON_WATCHED_ROOT.store(0, Ordering::SeqCst);
    SHOOTDOWN_WATCH_ROOT.store(pt, Ordering::SeqCst);
    let (unmapped, batches) = {
        // The unmap alone: what 535 runs before it drops the references.
        let mapping = azos_caps::cap_store::with_table(a, |table| {
            let cap: Cap<Shm> = Cap::from_raw(table_handle(a, h as u64));
            let r = table.get(cap, CapPerms::READ).ok()?;
            azos_ipc::memobj::memobj_take_mapping_ref(a, r).ok().flatten()
        })
        .flatten()
        .expect("the mapping is recorded");
        let space = azos_sched::shim_space(pt);
        azos_mm::pager::release_range(space, mapping.0, mapping.0 + span).expect("the record goes");
        (mapping.1, SHOOTDOWNS_ON_WATCHED_ROOT.load(Ordering::SeqCst))
    };
    SHOOTDOWN_WATCH_ROOT.store(0, Ordering::SeqCst);
    assert_eq!(unmapped, pages);
    assert!(pages > azos_mm::vmm::UNMAP_BATCH_PAGES, "a region that gathers");
    let per_batch = azos_mm::vmm::UNMAP_GATHER_PAGES;
    assert_eq!(batches, pages.div_ceil(per_batch), "shootdowns for a {pages}-page unmap");
    assert_eq!(azos_mm::pmm::free_pages(), region_frames_before, "the unmap freed a region frame");
    for p in 0..pages {
        let at = va + p * azos_arch::mmu::PAGE_SIZE;
        assert!(azos_mm::vmm::translate_user(pt, at, false).is_none(), "page {p} still maps");
    }
    assert_eq!(sys_shm_release_typed(h), 0, "the release after the unmap");
}

/// **An object longer than a run of pages is mapped whole**, page by page at its own frames, and a cycle keeps no frame.
///
/// **Canary** `page-map-inline-only-canary`: the kernel makes no object past the first run.
#[test]
fn multi_run_object_maps_whole() {
    use azos_arch::mmu::PAGE_SIZE;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let pages = 4 * azos_ipc::memobj::MEMOBJ_RUN_PAGES + 44;
    let mut left = None;
    for cycle in 0..2 {
        let h = handle(sys_shm_create_typed(pages as u64, 1, 0));
        let r = azos_caps::cap_store::with_table(a, |t| t.get(Cap::<Shm>::from_raw(table_handle(a, h as u64)), CapPerms::READ).ok()).flatten().expect("resolves");
        let va = sys_shm_map_typed(h, 0);
        assert!(va > 0, "map returned {va}");
        for p in 0..pages {
            let frame = azos_ipc::memobj::memobj_page_phys_ref(r, p).expect("live").expect("a frame");
            assert_eq!(azos_mm::vmm::translate_user(pt, va as usize + p * PAGE_SIZE, true), Some(frame), "page {p}");
        }
        assert_eq!(sys_shm_release_typed(h), 0);
        assert!(azos_mm::vmm::translate_user(pt, va as usize + (pages - 1) * PAGE_SIZE, false).is_none());
        let free = azos_mm::pmm::free_pages();
        assert_eq!(*left.get_or_insert(free), free, "cycle {cycle} kept frames");
    }
}

/// **A released mapping gives its record and its address back.** The record
/// of every cycle goes with the release (the space holds a few records), and
/// the range is vacant again: more cycles than the space has records, of the
/// largest region.
///
/// **Canary.** `shm-release-record-kept-canary`: the release leaves the record
/// and its leaves, and the space runs out of records.
#[test]
fn a_released_mapping_gives_its_record_and_its_address_back() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let space = azos_sched::shim_space(pt);

    let pages = azos_ipc::memobj::MEMOBJ_RUN_PAGES;
    let span = pages * azos_arch::mmu::PAGE_SIZE;
    for cycle in 0..2 * azos_mm::pager::MAPPINGS_PER_SPACE + 2 {
        let h = handle(sys_shm_create_typed(pages as u64, 1, 0));
        let va = sys_shm_map_typed(h, 0);
        assert!(va > 0, "cycle {cycle}: map returned {va}");
        let va = va as usize;
        assert_eq!(azos_mm::pager::shim_mappings(space), 1, "cycle {cycle}: the mapping is a record");
        assert_eq!(sys_shm_release_typed(h), 0, "cycle {cycle}: release");
        assert_eq!(azos_mm::pager::shim_mappings(space), 0, "cycle {cycle}: the release kept the record");
        assert!(azos_mm::vmm::user_range_vacant(pt, va, va + span), "cycle {cycle}: the range is not vacant");
    }
}

/// **574 needs `READ`; a writable region maps writable only for a capability
/// that holds `WRITE` too (a READ-only one maps it read-only), and that is the
/// only case containment refuses; a kernel caller is refused; a capability to
/// a released region does not map the region created next at its index.**
///
/// **Canaries.** `memobj-share-no-narrow-canary` (ipc crate): the attenuated
/// capability maps as writable as the object: the "not writable" check goes
/// red. Resolve the `WRITE` with `get_uncontained`: the contained writable map
/// succeeds.
#[test]
fn a_typed_map_asks_write_only_for_a_writable_region() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let rw = handle(sys_shm_create_typed(1, 1, 0));
    let ro = handle(sys_shm_create_typed(1, 0, 0));
    let chan = held::<Irq>(a, CapPerms::RW, IRQ);
    let r_rw = resource_of::<Shm>(a, rw);
    let r_ro = resource_of::<Shm>(a, ro);

    let rw_read = held::<Shm>(b, CapPerms::READ.union(CapPerms::MAP), r_rw);
    let rw_write = held::<Shm>(b, CapPerms::WRITE.union(CapPerms::MAP), r_rw);
    let rw_full = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r_rw);
    let ro_read = held::<Shm>(b, CapPerms::READ.union(CapPerms::MAP), r_ro);

    become_task(b, pt_b);
    assert_eq!(sys_shm_map_typed(0, 0), errno(Status::CapStale), "a forged handle");
    // The map is bounded by the capability: READ alone (a SHARE attenuated to
    // READ) maps a writable region read-only; WRITE alone maps nothing.
    let va = sys_shm_map_typed(rw_read, 0);
    assert!(va > 0, "a READ capability maps a writable region read-only: {va}");
    assert!(azos_mm::vmm::translate_user(pt_b, va as usize, false).is_some(), "mapped");
    assert!(
        azos_mm::vmm::translate_user(pt_b, va as usize, true).is_none(),
        "the mapping of a READ-only capability is not writable"
    );
    assert_eq!(sys_shm_release_typed(rw_read), 0);
    assert_eq!(sys_shm_map_typed(rw_write, 0), errno(Status::CapPerms), "and READ");
    become_task(a, pt_a);
    assert_eq!(sys_shm_map_typed(chan, 0), errno(Status::CapKind), "a handle of another kind");
    become_task(b, pt_b);

    azos_caps::cap::degraded_set(true);
    assert_eq!(sys_shm_map_typed(rw_full, 0), errno(Status::Contained), "a writable mapping is contained");
    let va = sys_shm_map_typed(ro_read, 0);
    assert!(va > 0, "a read-only mapping is not contained: {va}");
    azos_caps::cap::degraded_set(false);
    let va = sys_shm_map_typed(rw_full, 0);
    assert!(va > 0, "map returned {va}");

    azos_sched::set_current_user_pt(0);
    assert_eq!(sys_shm_map_typed(ro_read, 0), errno(Status::Invalid), "a kernel caller has no user address space");
    become_task(b, pt_b);
    assert_eq!(sys_shm_release_typed(ro_read), 0);
    assert_eq!(sys_shm_release_typed(rw_full), 0);

    become_task(a, pt_a);
    assert_eq!(sys_shm_release_typed(rw), 0, "the creator's release frees the region");
    let rw2 = handle(sys_shm_create_typed(1, 1, 0));
    assert_eq!(
        azos_caps::cap::objref::SHM.idx(resource_of::<Shm>(a, rw2)),
        azos_caps::cap::objref::SHM.idx(r_rw),
        "precondition: the index was reused"
    );
    become_task(b, pt_b);
    assert_eq!(sys_shm_map_typed(rw_read, 0), errno(Status::CapStale), "a capability to the released region");
}

/// References the region at `idx` holds in all, or `None` once it is freed.
fn shm_refs(idx: u32) -> Option<u32> {
    azos_ipc::memobj::memobj_info(idx).map(|(_, refs, _)| refs)
}

/// **535 gives back every reference the releasing task holds on the region —
/// the creation reference, 574's and 534's — so a create/map/release loop never
/// runs out.** The capability is the task's only name for those references and
/// the release revokes it: a reference left behind stays booked to the task,
/// unnameable, until the task exits. Each loop runs past `MAX_MEMOBJS`. The
/// per-task share (`MAX_MEMOBJS_PER_DOMAIN`, 8) counts the regions a task
/// still has booked, so a release that leaves one reference behind turns the
/// ninth create into `NoMemory`; the reference count read after each release
/// shows it on the first round.
///
/// **Canary.** Give back one reference in `memobj_release_cap`
/// (`memobj_release_ref`): the first round reads `Some(1)` after its release.
#[test]
fn a_typed_release_gives_back_every_reference_the_task_holds() {
    use azos_caps::cap::objref::SHM;
    use azos_ipc::memobj::MAX_MEMOBJS;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let occupied = azos_caps::cap_store::occupied(a);
    let rounds = MAX_MEMOBJS + 2;

    for i in 0..rounds {
        let h = sys_shm_create_typed(1, 1, 0);
        assert!(h > 0, "create, map, release: round {i}'s create answered {h}");
        let h = h as u64;
        let idx = SHM.idx(resource_of::<Shm>(a, h));
        let va = sys_shm_map_typed(h, 0);
        assert!(va > 0, "round {i}: the map answered {va}");
        assert_eq!(shm_refs(idx), Some(2), "round {i}: the creation reference and the map's");
        assert_eq!(sys_shm_release_typed(h), 0, "round {i}: the release");
        assert_eq!(shm_refs(idx), None, "round {i}: the release gave back both and freed the region");
        assert!(azos_mm::vmm::translate_user(pt, va as usize, false).is_none(), "round {i}: unmapped");
    }
    for i in 0..rounds {
        let h = sys_shm_create_typed(1, 0, 0);
        assert!(h > 0, "create, acquire, release: round {i}'s create answered {h}");
        let h = h as u64;
        let idx = SHM.idx(resource_of::<Shm>(a, h));
        // 8: `SHM_ACQUIRE_OUT_BYTES`, written to `BUF`.
        assert_eq!(sys_shm_acquire_typed(h, BUF as u64), 8, "round {i}: the acquire");
        assert_eq!(sys_shm_release_typed(h), 0, "round {i}: the release");
        assert_eq!(shm_refs(idx), None, "round {i}: the acquire's reference went too");
    }
    for i in 0..rounds {
        let h = sys_shm_create_typed(1, 1, 0);
        assert!(h > 0, "create, release: round {i}'s create answered {h}");
        assert_eq!(sys_shm_release_typed(h as u64), 0, "round {i}: the release");
    }
    assert_eq!(azos_caps::cap_store::occupied(a), occupied, "every release revoked its capability");
}

/// **One task's release leaves another task's references, capability and
/// mapping live; the region goes with the last holder's release.** A's release
/// gives back A's references only: B's mapping still resolves and still holds
/// B's bytes, B's capability still resolves (574 answers `Busy`: resolved, and
/// already mapped), and the region keeps its generation. B's release frees it.
/// B's capability is granted here the way `held` grants one: in production
/// `Cap<Shm>` is minted only to the creator.
///
/// **Canary.** Free the region at the first holder's release (give back the
/// region's whole count in `release_holder_locked`): the count after A's
/// release reads `None`.
#[test]
fn another_tasks_references_keep_the_region_live_through_a_release() {
    use azos_caps::cap::objref::SHM;
    use azos_ipc::memobj::memobj_ref;
    use azos_mm::vmm::translate_user;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_b = ring3(b, SLOT_B);
    let pt_a = ring3(a, SLOT_A);

    let h_a = handle(sys_shm_create_typed(1, 1, 0));
    let r = resource_of::<Shm>(a, h_a);
    let idx = SHM.idx(r);
    let va_a = sys_shm_map_typed(h_a, 0);
    assert!(va_a > 0, "A's map returned {va_a}");
    let h_b = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);

    become_task(b, pt_b);
    let va_b = sys_shm_map_typed(h_b, 0);
    assert!(va_b > 0, "B's map returned {va_b}");
    let va_b = va_b as usize;
    put(va_b, b"held by B");
    assert_eq!(shm_refs(idx), Some(3), "A's two references and B's map");

    become_task(a, pt_a);
    assert_eq!(sys_shm_release_typed(h_a), 0, "the creator's release");
    assert!(translate_user(pt_a, va_a as usize, false).is_none(), "A's mapping is gone");
    assert_eq!(shm_refs(idx), Some(1), "B's reference is all that is left");
    assert_eq!(memobj_ref(idx), Some(r), "the region kept its generation");

    become_task(b, pt_b);
    assert!(translate_user(pt_b, va_b, true).is_some(), "B's mapping survived A's release");
    let mut got = [0u8; 9];
    assert!(azos_sched::copy_from_user(got.as_mut_ptr(), va_b, got.len()));
    assert_eq!(&got, b"held by B");
    assert_eq!(sys_shm_map_typed(h_b, 0), errno(Status::Busy), "B's capability still resolves");
    assert_eq!(sys_shm_release_typed(h_b), 0, "the last holder's release");
    assert!(translate_user(pt_b, va_b, false).is_none());
    assert_eq!(shm_refs(idx), None, "the region went with the last reference");
    assert_eq!(memobj_ref(idx), None);
    assert_eq!(sys_shm_map_typed(h_b, 0), errno(Status::CapStale), "B's release revoked B's capability");
}

/// **A space that ends takes its mapping of a shared object back, and the
/// object's frames stay with its other mapper.** Two tasks map one object; the
/// first ends as a task's space does (its records, then its tables). The
/// second still reads what the first wrote, and the end freed the first's
/// tables and nothing of the object: the space's sweep frees every user leaf
/// it finds, so the leaves of the shared mapping go first (`pager::unmap_shared`).
///
/// **Canary.** `mm-rmap-missing-canary`: the end leaves the leaves, and the
/// sweep frees the object's frames under the second mapper.
#[test]
fn a_space_that_ends_leaves_a_shared_object_to_its_other_mapper() {
    use azos_mm::vmm::translate_user;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_b = ring3(b, SLOT_B);
    let pt_a = ring3(a, SLOT_A);
    let pages = 16;

    let h_a = handle(sys_shm_create_typed(pages as u64, 1, 0));
    let r = resource_of::<Shm>(a, h_a);
    let va_a = sys_shm_map_typed(h_a, 0);
    assert!(va_a > 0, "A's map returned {va_a}");
    put(va_a as usize, b"written by A");
    let h_b = held::<Shm>(b, CapPerms::RW.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let va_b = sys_shm_map_typed(h_b, 0);
    assert!(va_b > 0, "B's map returned {va_b}");
    let va_b = va_b as usize;

    let in_use = azos_mm::shim_pages_in_use();
    azos_sched::set_current_user_pt(0);
    azos_sched::shim_end_space(pt_a);
    let released = in_use - azos_mm::shim_pages_in_use();
    assert!(released < pages, "the end of A's space freed {released} pages: the object's frames among them");
    azos_sched::set_current_user_pt(pt_b);
    assert!(translate_user(pt_b, va_b, true).is_some(), "B's mapping survived A's end");
    let mut got = [0u8; 12];
    assert!(azos_sched::copy_from_user(got.as_mut_ptr(), va_b, got.len()));
    assert_eq!(&got, b"written by A", "B reads the frame A wrote");
}

/// **A shared object's mapping is placed in the mmap area and leaves the break
/// where it was, and it cannot be made executable.** The flip to RX
/// (`DOMAIN_MODULE_MAP_X`, `vmm::set_user_range_exec`) refuses any range a
/// shared mapping touches: the object's frames carry no count, and only the
/// space's record says that another writer reaches them. The range lies where
/// the module window would (the mmap area reaches it), as an attacker with a
/// token would place it.
///
/// **Canaries.** `exec-shared-record-canary`: the flip asks nothing and
/// succeeds. `mmap-break-only-canary` is not this row's.
#[test]
fn a_shared_mapping_is_placed_in_the_mmap_area_and_never_made_executable() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let brk = azos_sched::update_user_brk(0);
    let h = handle(sys_shm_create_typed(2, 1, 0));
    let va = sys_shm_map_typed(h, 0);
    assert!(va > 0, "map returned {va}");
    let va = va as usize;
    let (floor, ceiling) = azos_sched::user_mmap_area();
    assert!(va >= floor && va + 2 * azos_arch::mmu::PAGE_SIZE <= ceiling, "placed in the mmap area");
    assert_eq!(azos_sched::update_user_brk(0), brk, "the break did not move");
    let end = va + 2 * azos_arch::mmu::PAGE_SIZE;
    assert!(azos_mm::vmm::set_user_range_exec(pt, va, end).is_err(), "a shared object's frames were made executable");
    assert!(azos_mm::vmm::translate_user(pt, va, true).is_some(), "and the refusal left the mapping writable");
}

/// **A 574 that fails part-way leaves nothing behind.** The pages already
/// mapped go with the mapping's record, shot down, so the reference 574 took is
/// given back with them, and the region can be mapped again.
///
/// **Canary.** `shm-partial-map-kept-canary` keeps the pages and pins the
/// reference, as a map did when nothing named a partial mapping: the page
/// stays mapped and the record stays.
#[test]
fn a_map_that_fails_part_way_leaves_nothing_behind() {
    use azos_caps::cap::objref::SHM;
    use azos_mm::vmm::translate_user;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let space = azos_sched::shim_space(pt);

    let h = handle(sys_shm_create_typed(2, 1, 0));
    let idx = SHM.idx(resource_of::<Shm>(a, h));
    let next = azos_sched::user_mmap_area().1 - 2 * azos_arch::mmu::PAGE_SIZE;
    azos_sched::process::shim_fail_shm_map_after(Some(1));
    assert_eq!(sys_shm_map_typed(h, 0), errno(Status::NoMemory), "the second page could not be mapped");
    azos_sched::process::shim_fail_shm_map_after(None);
    assert!(translate_user(pt, next, false).is_none(), "the first page went with the map");
    assert_eq!(azos_mm::pager::shim_mappings(space), 0, "and the record");
    assert_eq!(shm_refs(idx), Some(1), "the failed map's reference went back");

    let va = sys_shm_map_typed(h, 0);
    assert!(va > 0, "the region maps again: {va}");
    assert_eq!(sys_shm_release_typed(h), 0);
    assert_eq!(shm_refs(idx), None, "and goes with its last reference");
}

// ═════════════════════════════════════════════════════════════════════════
// 575
// ═════════════════════════════════════════════════════════════════════════

/// An op through the entry, in the register form.
fn irq_invoke(line: u64, op: u16, w0: u64, w1: u64, w2: u64) -> i64 {
    let mut out = crate::dispatch::SyscallOut::new();
    crate::invoke::sys_invoke(line, azos_abi::invoke::INVOKE_REGS | op as u64, w0, w1, w2, 0, &mut out)
}

/// `PORT_BIND` of the line `line` (`PORT_SRC_IRQ`) on `port`.
fn irq_bind_op(line: u64, port: u64, key: u64, cpu: u64) -> i64 {
    let mut out = crate::dispatch::SyscallOut::new();
    let opw = azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64;
    crate::invoke::sys_invoke(port, opw, azos_abi::syscall_nr::PORT_SRC_IRQ, line, key, cpu, &mut out)
}

/// `PORT_BIND_F_REMOVE` of the line `line` on `port`.
fn irq_unbind_op(line: u64, port: u64) -> i64 {
    let mut out = crate::dispatch::SyscallOut::new();
    let opw = azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64;
    let ty = azos_abi::syscall_nr::PORT_SRC_IRQ | azos_abi::syscall_nr::PORT_BIND_F_REMOVE;
    crate::invoke::sys_invoke(port, opw, ty, line, 0, 0, &mut out)
}

fn irq_ack_op(line: u64) -> i64 {
    irq_invoke(line, azos_abi::invoke::DEVICE_IRQ_ACK, 0, 0, 0)
}

/// **`PORT_SRC_IRQ` binds the IRQ to the port its capability names, and the
/// binding delivers to no other port, the one created next at that index
/// included.**
///
/// **Canary.** Bind with the port's index (`PORT.idx(r)`) instead of its
/// reference: `irq_bind_port` refuses the bare index and the bind reads
/// `CapStale`.
#[test]
fn an_irq_bind_delivers_to_the_port_its_capability_names() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);

    let bound = handle(irq_bind_op(irq, port, 0xAB, azos_abi::invoke::DEVICE_IRQ_CPU_ANY));
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT);
    let e = take_event(BUF);
    assert_eq!(u64::from_le_bytes(e[..8].try_into().unwrap()), 0xAB, "the key");
    assert_eq!(e[8], azos_abi::syscall_nr::PORT_EVENT_IRQ, "an IRQ event");
    assert_eq!(u64::from_le_bytes(e[16..].try_into().unwrap()), u64::from(IRQ), "the IRQ number");
    assert_eq!(irq_ack_op(bound), 0, "the ACK unmasks");

    let r = resource_of::<Port>(a, port);
    assert_eq!(sys_port_destroy_typed(port), 0);
    let port2 = handle(sys_port_create_typed());
    assert_eq!(PORT.idx(resource_of::<Port>(a, port2)), PORT.idx(r), "precondition: the index was reused");
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(
        sys_port_poll_typed(port2, BUF as u64),
        errno(Status::Again),
        "the port created next at the index received the old binding's event"
    );
}

/// **An IRQ event reaches ring 3 with the CPU its line is routed to in byte 9**
/// (and 0 in the code); the other events carry 0 there.
///
/// **Canary.** Leave `buf[PORT_EVENT_CPU_OFFSET]` unwritten in
/// `copy_port_event_out`: byte 9 reads 0 for a line routed to CPU 1.
///
/// The bind answers the handle to acknowledge with, never the CPU. Mutant `irq-bind-answers-cpu`.
#[test]
fn an_irq_event_carries_its_cpu_on_the_wire() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    // With `IRQ_THREADED` the explicit CPU is the one the reservation runs on.
    ipc_sched_shim::rt::set_reservation_cpu(1);
    let bound = handle(irq_bind_op(irq, port, 0xAB, 1));
    ipc_sched_shim::rt::set_reservation_cpu(0);
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT);
    let e = take_event(BUF);
    assert_eq!(e[azos_abi::syscall_nr::PORT_EVENT_CPU_OFFSET], 1, "byte 9 is the CPU");
    assert_eq!(u16::from_le_bytes([e[10], e[11]]), 1, "one interrupt was delivered");
    assert_eq!(irq_ack_op(bound), 0);
    // An event that is not an interrupt's carries no CPU.
    azos_ipc::port::port_queue_event_ref(resource_of::<Port>(a, port), event(0x77)).unwrap();
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT);
    assert_eq!(take_event(BUF)[azos_abi::syscall_nr::PORT_EVENT_CPU_OFFSET], 0);
    assert_eq!(event_at_buf(), (0x77, 3, WIDE_SOURCE), "the source is a whole word");
    assert_eq!(take_event(BUF)[12..16], [0; 4], "and the reserved bytes are 0");
}

/// **`PORT_SRC_IRQ` refuses in its documented order.** The op first, then
/// the port's capability (`WRITE`; a bind adds a source, so containment
/// refuses it), then the line's (its right: `READ`), then the CPU; a line
/// another task binds is `Busy`. The ACK of a line nobody binds is
/// `NotFound`, and containment leaves an ACK live. The remove takes the
/// caller's binding and only it.
///
/// **Canaries.** Resolve the port with `get_uncontained`: the contained bind
/// reads 0. Ask `NONE` of the line: the one without `READ` binds. Take
/// the CPU as given: the bind to CPU 9 of 4 reads 0.
#[test]
fn an_irq_bind_refuses_in_its_documented_order() {
    use azos_abi::invoke::{op, CLASS_DRIVER, DEVICE_IRQ_CPU_ANY};
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let ro_port = held::<Port>(a, CapPerms::READ, r);
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    let wo_irq = held::<Irq>(a, CapPerms::WRITE, IRQ);
    let forged_irq = CapHandle::pack_checked(ty::IRQ, 1, 77).expect("handle fields fit").to_wire();
    let forged_port = CapHandle::pack_checked(ty::PORT, 1, 78).expect("handle fields fit").to_wire();
    let any = DEVICE_IRQ_CPU_ANY;

    assert_eq!(irq_invoke(irq, op(CapKind::Device, CLASS_DRIVER, 99), 0, 0, 0), errno(Status::Unsupported), "an unknown op");
    assert_eq!(irq_ack_op(forged_irq), errno(Status::CapStale), "a forged line, ACK");
    assert_eq!(irq_bind_op(forged_irq, port, 1, any), errno(Status::CapStale), "a forged line, bind");
    assert_eq!(irq_bind_op(wo_irq, port, 1, any), errno(Status::CapPerms), "a line without READ");
    assert_eq!(irq_ack_op(wo_irq), errno(Status::CapPerms), "a line without READ, ACK");
    assert_eq!(irq_bind_op(irq, forged_port, 1, any), errno(Status::CapStale), "a forged port");
    assert_eq!(irq_bind_op(irq, port | 1 << 32, 1, any), errno(Status::CapStale), "a port handle past 32 bits");
    assert_eq!(irq_bind_op(irq | 1 << 32, port, 1, any), errno(Status::Invalid), "a line handle past 32 bits");
    assert_eq!(irq_bind_op(irq, ro_port, 1, any), errno(Status::CapPerms), "a READ-only port");
    assert_eq!(irq_bind_op(irq, irq, 1, any), errno(Status::Invalid), "a line as the port");
    assert_eq!(irq_bind_op(port, port, 1, any), errno(Status::CapKind), "a port as the line");
    assert_eq!(irq_bind_op(irq, port, 1, 9), errno(Status::Invalid), "a CPU that is not online");
    assert_eq!(irq_bind_op(irq, port, 1, u64::MAX - 1), errno(Status::Invalid));
    assert_eq!(irq_ack_op(irq), errno(Status::CapStale), "a seed cannot ACK");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 0, "a refused bind stored a binding");

    azos_caps::cap::degraded_set(true);
    assert_eq!(irq_bind_op(irq, port, 1, any), errno(Status::Contained), "a bind is contained");
    azos_caps::cap::degraded_set(false);
    // With `IRQ_THREADED` the explicit CPU is the one the reservation runs on.
    ipc_sched_shim::rt::set_reservation_cpu(2);
    let bound = handle(irq_bind_op(irq, port, 1, 2));
    ipc_sched_shim::rt::set_reservation_cpu(0);

    // A second task holding the line cannot take it from the first.
    ring3(b, SLOT_B);
    let port_b = handle(sys_port_create_typed());
    let irq_b = held::<Irq>(b, CapPerms::READ, IRQ);
    assert_eq!(irq_bind_op(irq_b, port_b, 2, any), errno(Status::Busy), "a line another task binds");
    assert_eq!(irq_unbind_op(irq_b, port_b), errno(Status::NotFound), "a remove takes only the caller's binding");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 1);
    become_task(a, pt_a);
    azos_caps::cap::degraded_set(true);
    assert_eq!(irq_ack_op(bound), 0, "an ACK is not contained");
    azos_caps::cap::degraded_set(false);
    assert_eq!(irq_unbind_op(irq, port), 0, "the remove");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 0, "the line is bound no more");
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the remove told the port");
    let e = take_event(BUF);
    assert_eq!(e[8], azos_abi::syscall_nr::PORT_EVENT_SOURCE_GONE, "a source-gone event");
    assert_eq!(u16::from_le_bytes([e[10], e[11]]), azos_abi::error::Status::Revoked as u16);
    assert_eq!(u64::from_le_bytes(e[16..].try_into().unwrap()), u64::from(IRQ), "naming the line");
    assert_eq!(irq_ack_op(bound), errno(Status::CapStale), "and the binding cap is stale");
}

#[test]
fn delegated_binding_acks() {
    use azos_irq::{fake, IrqChip, CHIP};
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_b = ring3(b, SLOT_B);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let seed = held::<Irq>(a, CapPerms::READ.union(CapPerms::TRANSFER), IRQ);
    let any = azos_abi::invoke::DEVICE_IRQ_CPU_ANY;
    let old = handle(irq_bind_op(seed, port, 1, any));
    assert_eq!(irq_unbind_op(seed, port), 0);
    let bound = handle(irq_bind_op(seed, port, 2, any));
    CHIP.mask(IRQ);
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(irq_ack_op(seed), errno(Status::CapStale));
    assert_eq!(irq_ack_op(old), errno(Status::CapStale));
    assert!(fake::is_masked(IRQ));

    // The word is the caller's sealed handle, not the table's own.
    assert_ne!(azos_ipc::irq_bind::split_resource(resource_of::<Irq>(a, bound)).1, 0);
    let ack = azos_caps::cap_store::move_cap(a, b, table_handle(a, bound), None).unwrap().user_word(b);
    become_task(b, pt_b);
    assert_eq!(irq_ack_op(ack), 0);
    assert!(!fake::is_masked(IRQ));
    let _ = fake::take_log();
    assert_eq!(irq_ack_op(ack), 0);
    assert!(fake::take_log().is_empty(), "idle ACK wrote the controller");
    assert_eq!(crate::caps::sys_cap_close(ack), 0);
    assert_eq!(irq_ack_op(ack), errno(Status::CapStale));
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 1);
}

#[test]
fn wrap_sweeps_only_binding_caps() {
    use azos_ipc::irq_bind::{binding_resource, MSI_LINE};
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    ring3(a, SLOT_A);
    ring3(b, SLOT_B);
    let read = CapPerms::READ;
    let seed = held::<Irq>(a, read, IRQ);
    let msi = held::<Irq>(b, read, MSI_LINE | 1);
    let old = held::<Irq>(a, read, binding_resource(IRQ, 1));
    let copy = held::<Irq>(b, read, binding_resource(IRQ, 2));
    let other = held::<Irq>(b, read, binding_resource(IRQ + 1, 1));
    azos_caps::cap_store::sweep_irq_line(IRQ);
    for (tid, cap) in [(a, old), (b, copy)] {
        assert!(azos_caps::cap_store::with_table(tid, |t| t.peek_raw(table_handle(tid, cap)))
            .flatten().is_none());
    }
    assert_eq!(resource_of::<Irq>(a, seed), IRQ);
    assert_eq!(resource_of::<Irq>(b, msi), MSI_LINE | 1);
    assert_eq!(resource_of::<Irq>(b, other), binding_resource(IRQ + 1, 1), "another line's capability");
}

#[test]
fn full_table_rolls_back_bind() {
    use azos_irq::{IrqChip, CHIP};
    let _g = serial();
    let tid = fresh_tid();
    let _s = Scene::new(&[tid]);
    ring3(tid, SLOT_A);
    let port = handle(sys_port_create_typed());
    let seed = held::<Irq>(tid, CapPerms::READ, IRQ);
    azos_caps::cap_store::with_table(tid, |t| {
        while t.grant::<Irq>(CapPerms::READ, IRQ).is_some() {}
    }).unwrap();
    assert_eq!(irq_bind_op(seed, port, 1, azos_abi::invoke::DEVICE_IRQ_CPU_ANY), errno(Status::TableFull));
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 0);
    assert!(!CHIP.owned(IRQ));
}

/// **A message-signalled slot (`MSI_LINE | k`) does not bind, and nobody is told its message**: with the platform's MSI
/// up, the bind is `Unsupported`, no reply word is written and no vector is taken. Mutant `irq-msi-slot-binds`.
#[test]
fn msi_slot_does_not_bind() {
    use azos_ipc::irq_bind::{set_msi_ops, MsiOps, MSI_LINE};
    static TAKEN: AtomicU32 = AtomicU32::new(0);
    fn alloc() -> Option<u32> {
        TAKEN.fetch_add(1, Ordering::Relaxed);
        Some(77)
    }
    fn free(_: u32) {}
    fn enable(_: u32, _: u32) -> bool { true }
    fn message(id: u32, cpu: u32, _rid: u32) -> Option<(u64, u32)> { Some((0xFEE0_0000 + cpu as u64 * 0x1000, id)) }
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let slot = held::<Irq>(a, CapPerms::READ, MSI_LINE | 5);
    set_msi_ops(MsiOps { supported: || true, alloc, free, enable, message });
    ipc_sched_shim::rt::set_reservation_cpu(2);
    let mut out = crate::dispatch::SyscallOut::new();
    let rc = crate::invoke::sys_invoke(
        port,
        azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64,
        azos_abi::syscall_nr::PORT_SRC_IRQ, slot, 0x51, 2, &mut out,
    );
    ipc_sched_shim::rt::set_reservation_cpu(0);
    set_msi_ops(MsiOps { supported: || false, alloc: || None, free, enable, message });
    assert_eq!(rc, errno(Status::Unsupported));
    assert!(!out.written, "a reply word names the message: {:?}", out.regs);
    assert_eq!(TAKEN.load(Ordering::Relaxed), 0, "a vector was taken");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(MSI_LINE | 5), 0, "nothing is bound");
}

/// **A bind that names a reserved source or carries the reserved share flag
/// is `Invalid`**; a served source is the control.
///
/// **Canaries.** `port-object-known-canary`: the object source binds.
/// `port-bind-share-known-canary`: the share flag passes to the source's own
/// checks.
#[test]
fn reserved_bind_words_are_refused() {
    use azos_abi::syscall_nr::{PORT_BIND_F_SHARE, PORT_SRC_OBJECT};
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_RING, irq, 1, 0), errno(Status::CapKind), "the control: a served source reads its capability");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_OBJECT, irq, 1, 0), errno(Status::Unsupported), "the object source");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_RING | PORT_BIND_F_SHARE, irq, 1, 0), errno(Status::Invalid), "the share flag");
}

/// **A remove refuses the words it does not read**, and takes nothing away: the source and the offset of a keyed
/// remove, the key and the CPU of a line's.
///
/// Mutants: `port-remove-source-ignored`, `port-remove-line-words-ignored`.
#[test]
fn remove_refuses_unused_words() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let remove = |ty: u64, source: u64, offset: u64| sys_port_bind_typed(port, ty | PORT_BIND_F_REMOVE, source, 0x71, offset);
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 0x71, 0), 0);
    for (source, offset) in [(1, 0), (0, 4), (u64::MAX, 0)] {
        assert_eq!(remove(PORT_SRC_TIMER, source, offset), errno(Status::Invalid), "{source:#x} {offset}");
    }
    assert_eq!(remove(PORT_SRC_TIMER, 0, 0), 0, "the binding was still there");
    if azos_sched::futex_table::SHARED {
        assert_eq!(remove(PORT_SRC_DOORBELL, 0, 4), errno(Status::Invalid), "an offset is a bind's");
    }

    let line = held::<Irq>(a, CapPerms::READ, IRQ);
    let unbind = |key: u64, cpu: u64| {
        let mut out = crate::dispatch::SyscallOut::new();
        let opw = azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64;
        crate::invoke::sys_invoke(port, opw, azos_abi::syscall_nr::PORT_SRC_IRQ | PORT_BIND_F_REMOVE, line, key, cpu, &mut out)
    };
    assert_eq!(unbind(1, 0), errno(Status::Invalid));
    assert_eq!(unbind(0, 1), errno(Status::Invalid));
    assert_eq!(unbind(0, 0), errno(Status::NotFound), "read, and nothing is bound");
}

/// **575 refuses in its documented order.** The port capability first, then
/// the source type, then the source's capability; containment refuses a bind.
///
/// **Canaries.** Resolve the port with `get_uncontained`: the contained bind
/// reads 0. Resolve a ring source as an IRQ capability: the
/// IRQ handle as a ring source reads `CapKind`.
#[test]
fn a_typed_bind_refuses_in_its_documented_order() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let ro_port = held::<Port>(a, CapPerms::READ, r);
    // A handle of the wrong kind for every source.
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);

    assert_eq!(sys_port_bind_typed(0, PORT_SRC_ENDPOINT, irq, 1, 0), errno(Status::CapStale), "a forged port handle first");
    assert_eq!(sys_port_bind_typed(ro_port, PORT_SRC_RING, irq, 1, 0), errno(Status::CapPerms), "a READ-only port");
    assert_eq!(sys_port_bind_typed(irq, PORT_SRC_RING, irq, 1, 0), errno(Status::CapKind), "an IRQ handle as the port");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_STOP + 1, irq, 1, 0), errno(Status::Unsupported), "an unknown source type");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_CAPS, irq, 1, 0), errno(Status::Unsupported), "the revocation notices have no source yet");
    let me = azos_abi::invoke::DOMAIN_SELF.to_wire();
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_STOP, me, 1, 0), errno(Status::Unsupported), "the stop notice is reserved, not a source yet");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_RING, irq, 1, 4), errno(Status::Invalid), "an offset is a doorbell's");
    assert_eq!(sys_port_bind_typed(port, u64::MAX, irq, 1, 0), errno(Status::Invalid));
    // A ring and an endpoint take their own capability, a
    // timer none (its source is a deadline). Type 0 was the channel: no source;
    // type 2 was the IRQ line, which binds from its own side.
    assert_eq!(sys_port_bind_typed(port, 0, irq, 1, 0), errno(Status::Unsupported), "source type 0");
    let mut typed_sources = vec![PORT_SRC_RING, PORT_SRC_ENDPOINT, PORT_SRC_CALLS];
    if azos_limits::FUTEX_SHARED {
        typed_sources.push(PORT_SRC_DOORBELL);
    }
    if azos_limits::DOMAIN_DEATH_NOTICE {
        typed_sources.push(PORT_SRC_DOMAIN);
    }
    for typed in typed_sources {
        assert_eq!(sys_port_bind_typed(port, typed, 0, 1, 0), errno(Status::CapStale), "source type {typed}, forged");
        assert_eq!(sys_port_bind_typed(port, typed, irq, 1, 0), errno(Status::CapKind), "source type {typed}, an IRQ handle");
    }
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 1, 0), 0, "a timer needs no capability");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER | 0x200, 0, 1, 0), errno(Status::Invalid), "an unknown flag");

    azos_caps::cap::degraded_set(true);
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 1, 0), errno(Status::Contained), "a bind is contained");
    azos_caps::cap::degraded_set(false);
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 1, 0), 0);
}

/// **A pressure source names the caller's own Domain and binds its port.** The
/// source word is `DOMAIN_SELF` and nothing else; the Domain keeps the port's
/// reference and the key, a second bind replaces the first, and the remove form
/// takes it away only when the port and the key are the bound ones.
///
/// **Canary.** Store the binding without the key (0): the key row reads 0.
#[test]
fn a_pressure_bind_stores_the_port_on_the_callers_domain() {
    use azos_sched::domain;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let key = domain::create().unwrap();
    azos_sched::shim_bind_domain(a, key);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    let me = azos_abi::invoke::DOMAIN_SELF.to_wire();

    if !azos_limits::MM_RECLAIM_COMPRESS {
        assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, me, 7, 0), errno(Status::Unsupported), "no reclaim, no watermarks, no source");
        domain::leave(key);
        return;
    }
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, 0, 7, 0), errno(Status::Invalid), "only the Domain itself");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, u64::from(irq), 7, 0), errno(Status::Invalid), "not a capability");
    assert_eq!(domain::pressure_port(key), None);

    assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, me, 7, 0), 0);
    let bound = domain::pressure_port(key).expect("bound");
    assert_eq!((bound.port, bound.key), (r, 7));
    assert_eq!(bound.epoch, azos_ipc::port::port_live_epoch(r).unwrap());

    assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, me, 8, 0), 0, "a second bind replaces the first");
    assert_eq!(domain::pressure_port(key).unwrap().key, 8);

    let remove = PORT_SRC_PRESSURE | PORT_BIND_F_REMOVE;
    assert_eq!(sys_port_bind_typed(port, remove, 0, 7, 0), errno(Status::NotFound), "the old key is no longer bound");
    assert!(domain::pressure_port(key).is_some());
    assert_eq!(sys_port_bind_typed(port, remove, 0, 8, 0), 0);
    assert_eq!(domain::pressure_port(key), None);
    assert_eq!(sys_port_bind_typed(port, remove, 0, 8, 0), errno(Status::NotFound));

    // A binding names a Port: the reclaim task's clear takes away the one it
    // found stale and no other.
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, me, 9, 0), 0);
    let found = domain::pressure_port(key).unwrap();
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_PRESSURE, me, 10, 0), 0);
    assert!(!domain::clear_pressure_port(key, |now| *now == found), "rebound since: not cleared");
    let now = domain::pressure_port(key).unwrap();
    assert!(domain::clear_pressure_port(key, |b| *b == now));
    domain::leave(key);
}

/// **A pressure source on a `Cap<Domain>` with `READ` makes the caller's Port that Domain's observer,
/// beside the Port the Domain binds for itself.** One live observer per Domain: another Port is `Busy`,
/// the same Port may rebind its key, a Port that is gone is replaced, and the remove form takes only the
/// bound Port and key. A handle without `READ` is `CapPerms`, a Domain that ended `CapStale`.
///
/// **Canary.** `observer-takeover-canary`: a second Port takes a live observer's place.
#[test]
fn observer_binds_by_domain_cap() {
    use azos_caps::cap::targets::Domain;
    use azos_sched::domain;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let (ad, bd, vd) = (domain::create().unwrap(), domain::create().unwrap(), domain::create().unwrap());
    azos_sched::shim_bind_domain(a, ad);
    azos_sched::shim_bind_domain(b, bd);
    let port_a = handle(sys_port_create_typed());
    let r_a = resource_of::<Port>(a, port_a);
    let read_a = held::<Domain>(a, CapPerms::READ, vd);
    let write_a = held::<Domain>(a, CapPerms::WRITE, vd);
    let pt_b = ring3(b, SLOT_B);
    let port_b = handle(sys_port_create_typed());
    let r_b = resource_of::<Port>(b, port_b);
    let read_b = held::<Domain>(b, CapPerms::READ, vd);
    let remove = PORT_SRC_PRESSURE | PORT_BIND_F_REMOVE;
    become_task(a, pt_a);
    let pressure = azos_limits::MM_RECLAIM_COMPRESS || azos_limits::SCHED_PSI;
    if !pressure || !azos_limits::DOMAIN_CAP {
        let reason = if pressure { Status::Invalid } else { Status::Unsupported };
        assert_eq!(sys_port_bind_typed(port_a, PORT_SRC_PRESSURE, read_a, 5, 0), errno(reason));
        domain::leave(ad);
        domain::leave(bd);
        domain::leave(vd);
        return;
    }
    assert_eq!(sys_port_bind_typed(port_a, PORT_SRC_PRESSURE, write_a, 5, 0), errno(Status::CapPerms), "READ is the right");
    assert_eq!(domain::pressure_observer(vd), None);
    assert_eq!(sys_port_bind_typed(port_a, PORT_SRC_PRESSURE, read_a, 5, 0), 0);
    let bound = domain::pressure_observer(vd).expect("observing");
    assert_eq!((bound.port, bound.key), (r_a, 5));
    assert_eq!(bound.epoch, azos_ipc::port::port_live_epoch(r_a).unwrap());
    assert_eq!(domain::pressure_port(vd), None, "the Domain's own Port is another slot");

    become_task(b, pt_b);
    assert_eq!(sys_port_bind_typed(port_b, PORT_SRC_PRESSURE, read_b, 6, 0), errno(Status::Busy), "one live observer");
    assert_eq!(domain::pressure_observer(vd).unwrap().port, r_a);
    assert_eq!(sys_port_bind_typed(port_b, remove, read_b, 5, 0), errno(Status::NotFound), "not b's to take away");
    become_task(a, pt_a);
    assert_eq!(sys_port_bind_typed(port_a, PORT_SRC_PRESSURE, read_a, 7, 0), 0, "the same Port rebinds its key");
    assert_eq!(domain::pressure_observer(vd).unwrap().key, 7);
    assert_eq!(sys_port_bind_typed(port_a, remove, read_a, 5, 0), errno(Status::NotFound), "the old key");
    assert_eq!(sys_port_bind_typed(port_a, remove, read_a, 7, 0), 0);
    assert_eq!(domain::pressure_observer(vd), None);

    assert_eq!(sys_port_bind_typed(port_a, PORT_SRC_PRESSURE, read_a, 5, 0), 0);
    assert_eq!(sys_port_destroy_typed(port_a), 0);
    become_task(b, pt_b);
    assert_eq!(sys_port_bind_typed(port_b, PORT_SRC_PRESSURE, read_b, 6, 0), 0, "a Port that is gone is replaced");
    assert_eq!(domain::pressure_observer(vd).unwrap().port, r_b);

    assert!(domain::leave(vd));
    assert_eq!(sys_port_bind_typed(port_b, PORT_SRC_PRESSURE, read_b, 6, 0), errno(Status::CapStale), "the Domain ended");
    domain::leave(ad);
    domain::leave(bd);
}

/// **The observer slot starts empty in a Domain that takes a freed slot.** A Domain that ended with an
/// observer bound does not leave it to the one that takes its place.
///
/// **Mutation.** Drop the observer's reset where a Domain takes a slot: the new Domain reads the old binding.
#[test]
fn observer_does_not_outlive_domain() {
    use azos_sched::domain;
    let _g = serial();
    let vd = domain::create().unwrap();
    assert!(domain::set_pressure_observer(vd, domain::PressureBind { port: 3, epoch: 1, key: 9 }, None).is_ok());
    assert_eq!(domain::set_pressure_observer(vd, domain::PressureBind { port: 4, epoch: 1, key: 9 }, None), Err(true), "stale view");
    assert!(domain::clear_pressure_observer(vd, |b| b.port == 3));
    assert_eq!(domain::pressure_observer(vd), None);
    assert!(domain::set_pressure_observer(vd, domain::PressureBind { port: 3, epoch: 1, key: 9 }, None).is_ok());
    assert!(domain::leave(vd));
    assert_eq!(domain::pressure_observer(vd), None, "a key that names no Domain");
    let next = domain::create().unwrap();
    assert_eq!(domain::pressure_observer(next), None);
    domain::leave(next);
}

/// **A child Domain's end is a port source (`PORT_SRC_DOMAIN`):** the bind takes
/// a `Cap<Domain>` with `READ` to a live Domain, reports one `SOURCE_GONE`
/// (`PeerDied`, the exit code as `source_id`) when its last member ends and
/// none for a thread's exit, and can be removed by its key. Without Kconfig DOMAIN_DEATH_NOTICE the bind is
/// `Invalid`.
///
/// **Canaries.** `domain-bind-ignores-option-canary` (the off row): the bind is
/// known whatever the option says. `death-notice-on-thread-exit-canary`
/// (sched-wake-tests) and `domain-gone-queued-canary` (ipc-tests) cover the
/// hook and the slot.
#[test]
fn a_domain_bind_reports_the_domains_end_once_and_follows_its_handle() {
    use azos_caps::cap::targets::Domain as DomainCap;
    use azos_sched::domain;
    use azos_ipc::port::port_poll_ref;
    static HOOK: std::sync::Once = std::sync::Once::new();
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let cd = domain::create().unwrap();
    let dom = held::<DomainCap>(a, CapPerms::READ, cd);
    let bind = |h: u64, key: u64| sys_port_bind_typed(port, PORT_SRC_DOMAIN, h, key, 0);
    if !azos_limits::DOMAIN_DEATH_NOTICE {
        assert_eq!(bind(dom, 1), errno(Status::Unsupported), "no death notice in this build");
        domain::leave(cd);
        return;
    }
    HOOK.call_once(|| domain::set_death_hook(azos_ipc::port::port_domain_gone));
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    let write_only = held::<DomainCap>(a, CapPerms::WRITE, cd);
    assert_eq!(bind(0, 1), errno(Status::CapStale), "a forged handle");
    assert_eq!(bind(irq, 1), errno(Status::CapKind), "an IRQ handle");
    assert_eq!(bind(write_only, 1), errno(Status::CapPerms), "WRITE is not READ");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_DOMAIN, dom, 1, 4), errno(Status::Invalid), "an offset is a doorbell's");

    assert_eq!(bind(dom, 0xD0), 0);
    assert_eq!(port_poll_ref(r), Err(azos_ipc::port::PortCapError::Empty), "it lives");
    assert!(domain::join(cd));
    let last = domain::depart(cd);
    domain::end_member(cd, last, 9);
    assert_eq!(port_poll_ref(r), Err(azos_ipc::port::PortCapError::Empty), "a thread's exit is not the Domain's end");
    assert!(!domain::leave_departed(cd));
    let last = domain::depart(cd);
    domain::end_member(cd, last, 3);
    let e = port_poll_ref(r).expect("the end");
    assert_eq!(
        (e.source_type, e.key, e.source_id, e.code),
        (azos_ipc::port::PORT_EVENT_SOURCE_GONE, 0xD0, 3, Status::PeerDied as u16)
    );
    assert_eq!(port_poll_ref(r), Err(azos_ipc::port::PortCapError::Empty), "once");
    assert!(domain::leave_departed(cd));
    assert_eq!(bind(dom, 0xD1), errno(Status::CapStale), "a handle to an ended Domain");

    // Removal by key (the handle's revoke is `ipc-tests`: the capability event
    // hook is one per process and another suite of this crate owns it).
    let d2 = domain::create().unwrap();
    assert_eq!(bind(held::<DomainCap>(a, CapPerms::READ, d2), 0xE2), 0);
    let remove = PORT_SRC_DOMAIN | PORT_BIND_F_REMOVE;
    assert_eq!(sys_port_bind_typed(port, remove, 0, 0xE2, 0), 0);
    assert_eq!(sys_port_bind_typed(port, remove, 0, 0xE2, 0), errno(Status::NotFound));
    domain::end_member(d2, true, 1);
    domain::leave(d2);
    assert_eq!(port_poll_ref(r), Err(azos_ipc::port::PortCapError::Empty), "a removed binding is silent");
}

/// **Watching a Domain end is a wait on it:** the bind takes a capability whose
/// mask lists `WAIT` and refuses one that lists only another class, so a mask
/// that takes the wait away takes the port with it.
#[test]
fn domain_bind_needs_wait_class() {
    use azos_caps::cap::targets::Domain as DomainCap;
    use azos_sched::domain;
    let _g = serial();
    if !azos_limits::DOMAIN_DEATH_NOTICE {
        return;
    }
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let cd = domain::create().unwrap();
    let dom = held::<DomainCap>(a, CapPerms::READ, cd);
    let bind = |class: u8| sys_port_bind_typed(port, PORT_SRC_DOMAIN, only(a, dom, class), 0xE3, 0);
    for class in [CLASS_READ, CLASS_WRITE, CLASS_CTL] {
        assert_eq!(bind(class), errno(Status::CapPerms), "class {class}");
    }
    assert_eq!(bind(CLASS_WAIT), 0);
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_DOMAIN | PORT_BIND_F_REMOVE, 0, 0xE3, 0), 0);
    domain::end_member(cd, true, 1);
    domain::leave(cd);
}

// ═════════════════════════════════════════════════════════════════════════
// 577
// ═════════════════════════════════════════════════════════════════════════

/// **577 returns an event queued before it blocks without blocking, and one
/// queued while it blocks after one block on `WaitReason::Port` with the
/// port's packed reference.**
///
/// **Canary.** Block on the port's index (`PORT.idx(r)`) in
/// `sys_port_wait`: the recorded reason reads the index.
#[test]
fn a_typed_wait_returns_an_event_queued_before_or_while_it_blocks() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);

    assert_eq!(azos_ipc::port::port_queue_event_ref(r, event(0x11)), Ok(()));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT);
    assert_eq!(key_at_buf(), 0x11);
    assert!(azos_sched::shim_take_blocks().is_empty(), "a queued event needs no block");

    azos_sched::shim_set_block_hook(Some(Box::new(move |_| {
        let _ = azos_ipc::port::port_queue_event_ref(r, event(0x22));
    })));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT);
    assert_eq!(key_at_buf(), 0x22);
    assert_eq!(azos_sched::shim_take_blocks(), vec![WaitReason::Port(r)]);
    assert_ne!(r, PORT.idx(r), "precondition: the reference is not the bare index");
}

/// **The port wait ends at once when the port is destroyed while it waits.**
///
/// **Canary.** Wait on a gone port as on an empty one in `port_wait_until_ref`
/// (block and go round on any refusal but `Full`): the destroyed port's wait
/// blocks again, and the block count reads 2.
#[test]
fn a_typed_wait_ends_on_a_destroy() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);

    azos_sched::shim_set_block_hook(Some(Box::new(move |_| {
        let _ = azos_ipc::port::port_destroy_ref(r);
    })));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), errno(Status::CapStale));
    assert_eq!(azos_sched::shim_take_blocks().len(), 1, "a destroyed port is not waited on again");
    azos_sched::shim_set_block_hook(None);
}

/// **577 checks its capability and then its out pointer before it dequeues
/// anything; containment leaves it live; a kernel caller copies directly.**
///
/// **Canary.** Check the out pointer after the wait: the unwritable wait
/// consumes the event and the poll reads `Again`.
#[test]
fn a_typed_wait_checks_capability_and_out_pointer_before_it_dequeues() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let wo_port = held::<Port>(a, CapPerms::WRITE, r);
    let chan = held::<Irq>(a, CapPerms::RW, IRQ);

    assert_eq!(sys_port_wait(port, 0, u64::MAX), errno(Status::Invalid), "a null out pointer");
    assert_eq!(sys_port_wait(0, BUF as u64, u64::MAX), errno(Status::CapStale), "a forged handle");
    assert_eq!(sys_port_wait(chan, BUF as u64, u64::MAX), errno(Status::CapKind), "a handle of another kind");
    assert_eq!(sys_port_wait(wo_port, BUF as u64, u64::MAX), errno(Status::CapPerms), "no READ");
    assert!(azos_sched::shim_take_blocks().is_empty(), "no refusal blocked");

    assert_eq!(azos_ipc::port::port_queue_event_ref(r, event(0x33)), Ok(()));
    assert_eq!(sys_port_wait(port, UNMAPPED, u64::MAX), errno(Status::Fault));
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the refused wait left the event queued");
    assert_eq!(key_at_buf(), 0x33);

    azos_caps::cap::degraded_set(true);
    assert_eq!(azos_ipc::port::port_queue_event_ref(r, event(0x44)), Ok(()));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT, "a wait while contained");
    assert_eq!(key_at_buf(), 0x44);
    azos_caps::cap::degraded_set(false);

    assert_eq!(azos_ipc::port::port_queue_event_ref(r, event(0x55)), Ok(()));
    azos_sched::set_current_user_pt(0);
    let mut out = [0u8; 24];
    assert_eq!(sys_port_wait(port, out.as_mut_ptr() as u64, u64::MAX), EVENT, "a kernel caller");
    assert_eq!(u64::from_le_bytes(out[..8].try_into().unwrap()), 0x55);
    become_task(a, pt);
}

// ═════════════════════════════════════════════════════════════════════════
// 575 sources and 604 (PORTWAIT)
// ═════════════════════════════════════════════════════════════════════════

/// The event at `BUF`: `(key, source type, source id)`.
fn event_at_buf() -> (u64, u8, u64) {
    let e = take_event(BUF);
    (
        u64::from_le_bytes(e[..8].try_into().unwrap()),
        e[8],
        u64::from_le_bytes(e[16..].try_into().unwrap()),
    )
}

/// Ticks of the 10 MHz host counter at `ns`, rounded up: the `Timer` reason a
/// wait until `ns` blocks on.
fn ticks(ns: u64) -> u64 {
    azos_abi::time::ns_to_ticks_ceil(ns, azos_time::TIMER_FREQ)
}

/// **604 with a passed deadline polls; with a future one and nothing bound it
/// blocks once on `Timer` until that deadline and answers 0; an armed timer
/// earlier than the deadline ends the block at the timer and is the event
/// (type 4); with no deadline and no timer it blocks on `Port` and an event
/// sent meanwhile is returned; a refused block answers `Busy`.**
///
/// **Canaries.** Block on `WaitReason::Port` whatever `until` says
/// (`port_block_reason`): the deadline wait records `Port`. Treat the
/// timed-out wait as `Again`: the 0 answer reads -11.
#[test]
fn the_deadline_wait_blocks_until_the_earlier_of_its_deadline_and_a_timer() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    azos_drv_irqchip::clint::set_time(ticks(1_000_000));
    azos_sched::shim_arm_block_outcome(azos_sched::BlockOutcome::Returned);
    // The block stands for the sleep: the clock moves to the instant blocked on.
    let to_deadline = || -> azos_sched::BlockHook {
        Box::new(|reason| match reason {
            WaitReason::Timer(t) => azos_drv_irqchip::clint::set_time(t),
            other => panic!("a wait with a deadline blocked on {other:?}, which no timer ends"),
        })
    };

    assert_eq!(sys_port_wait(port, BUF as u64, 0), 0, "a passed deadline polls");
    assert!(azos_sched::shim_take_blocks().is_empty(), "without blocking");

    azos_sched::shim_set_block_hook(Some(to_deadline()));
    assert_eq!(sys_port_wait(port, BUF as u64, 3_000_000), 0, "timed out");
    assert_eq!(azos_sched::shim_take_blocks(), vec![WaitReason::Timer(ticks(3_000_000))]);

    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, 4_000_000, 0x7, 0), 0, "a timer at 4 ms");
    assert_eq!(sys_port_wait(port, BUF as u64, 9_000_000), EVENT);
    assert_eq!(event_at_buf(), (0x7, 4, 0));
    assert_eq!(azos_sched::shim_take_blocks(), vec![WaitReason::Timer(ticks(4_000_000))], "woke at the timer");

    azos_sched::shim_set_block_hook(Some(Box::new(move |_| {
        let _ = azos_ipc::port::port_queue_event_ref(r, event(0x99));
    })));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT);
    assert_eq!(key_at_buf(), 0x99);
    assert_eq!(azos_sched::shim_take_blocks(), vec![WaitReason::Port(r)], "no deadline: Port");

    azos_sched::shim_set_block_hook(None);
    azos_sched::shim_arm_block_outcome(azos_sched::BlockOutcome::Refused);
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), errno(Status::Busy));
    assert_eq!(azos_sched::shim_take_blocks().len(), 1, "one refused block, no spin");
    azos_sched::shim_disarm_block_outcome();
}

/// **577 never sleeps past an armed timer source: it blocks on `Timer` until
/// the timer and returns its event.**
///
/// **Canary.** Ignore `until` in `port_wait_ref_at` (always block on
/// `Port`): the recorded reason is `Port` and the wait reads `Again`.
#[test]
fn a_typed_wait_wakes_for_an_armed_timer() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    azos_drv_irqchip::clint::set_time(ticks(1_000_000));
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, 2_000_000, 0x42, 0), 0);
    azos_sched::shim_set_block_hook(Some(Box::new(|reason| match reason {
        WaitReason::Timer(t) => azos_drv_irqchip::clint::set_time(t),
        other => panic!("577 with an armed timer blocked on {other:?}, which no timer ends"),
    })));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT);
    assert_eq!(event_at_buf(), (0x42, 4, 0));
    assert_eq!(azos_sched::shim_take_blocks(), vec![WaitReason::Timer(ticks(2_000_000))]);
}

// ═════════════════════════════════════════════════════════════════════════
// 575 source 4: endpoint notices, and gone sources
// ═════════════════════════════════════════════════════════════════════════

/// The event code at `BUF` (bytes 10..12).
fn code_at_buf() -> u16 {
    let e = take_event(BUF);
    let c = azos_abi::syscall_nr::PORT_EVENT_CODE_OFFSET;
    u16::from_le_bytes([e[c], e[c + 1]])
}

/// **575 binds an endpoint's notices for its serving task only (`Refused` for
/// a holder of `READ` that does not serve it); revoking the last send
/// capability (`WRITE` without `READ`) anywhere posts one no-senders event
/// (type 5, code `NoSenders`, the server's handle); destroying the endpoint
/// posts one source-gone event (type 6, code `Revoked`) and frees the
/// slot.**
///
/// **Canaries.** Count every `WRITE` capability (drop the `!READ` in
/// `cap::senders::counted`): the server's own `RW` keeps the count at 1 and
/// the no-senders poll reads `Again`. Return before marking in
/// `port_source_gone`: the gone polls read `Again`.
#[test]
fn an_endpoint_bound_to_a_port_reports_no_senders_and_its_destruction() {
    use azos_caps::cap::targets::Endpoint;
    let _g = serial();
    azos_caps::cap::senders::set_hooks(azos_ipc::endpoint::sender_delta, azos_ipc::endpoint::flush_notices);
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_b = ring3(b, SLOT_B);
    let pt_a = ring3(a, SLOT_A);
    let ep = handle(sys_endpoint_create_typed());
    let r = resource_of::<Endpoint>(a, ep);
    assert_eq!(azos_ipc::endpoint::senders_of(r), Some(0), "the server's RW is not a sender");
    let send = azos_caps::cap_store::grant::<Endpoint>(b, CapPerms::WRITE, r).expect("client cap");
    let b_read = held::<Endpoint>(b, CapPerms::READ, r);
    assert_eq!(azos_ipc::endpoint::senders_of(r), Some(1));

    let port = handle(sys_port_create_typed());
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_ENDPOINT, ep, 0xE1, 0), 0);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), errno(Status::Again), "one sender left: nothing");

    // A holder of READ that does not serve the endpoint may not bind it.
    become_task(b, pt_b);
    let port_b = handle(sys_port_create_typed());
    assert_eq!(sys_port_bind_typed(port_b, PORT_SRC_ENDPOINT, b_read, 1, 0), errno(Status::Refused));

    azos_caps::cap_store::revoke(b, send);
    become_task(a, pt_a);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the last sender went");
    assert_eq!(event_at_buf(), (0xE1, 5, ep));
    assert_eq!(code_at_buf(), Status::NoSenders as u16);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), errno(Status::Again), "once");

    assert_eq!(azos_ipc::endpoint::destroy_ref_as(r, a), Ok(()));
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the endpoint went");
    assert_eq!(event_at_buf(), (0xE1, 6, ep));
    assert_eq!(code_at_buf(), Status::Revoked as u16);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), errno(Status::Again), "a gone source reports once");

}

// ── D4/L6: MemObj through the frozen syscalls ───────────────────────────────

/// **The creation word of 533 has fields, and the reserved ones are refused.**
/// The values 0 and 1 keep their meaning; ring 3 creates Anon and Contig (Phys
/// and Paged are not its to ask for); a Contig object takes neither the
/// swappable nor the volatile attribute and is never cloned; swappable,
/// volatile and NO_KERNEL_MAP are accepted on an Anon one; the clone bit and
/// the source capability go together.
#[test]
fn the_creation_word_has_fields_and_refuses_the_reserved_ones() {
    use azos_abi::syscall_nr::*;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let einval = errno(Status::Invalid);
    for ok in [
        0u64,
        1,
        1 | (SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT),
        1 | (SHM_ATTR_NO_KERNEL_MAP << SHM_CREATE_ATTR_SHIFT),
        1 | (SHM_ATTR_VOLATILE << SHM_CREATE_ATTR_SHIFT),
        1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT),
        1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT) | (SHM_ATTR_NO_KERNEL_MAP << SHM_CREATE_ATTR_SHIFT),
    ] {
        let h = handle(sys_shm_create_typed(1, ok, 0));
        assert_eq!(sys_shm_release_typed(h), 0, "word {ok:#x}");
    }
    for bad in [
        2u64,
        1 | (1 << SHM_CREATE_KIND_SHIFT),
        1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT) | (SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT),
        1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT) | (SHM_ATTR_VOLATILE << SHM_CREATE_ATTR_SHIFT),
        1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT) | SHM_CREATE_CLONE,
        1 | (3 << SHM_CREATE_KIND_SHIFT),
        1 | (8 << SHM_CREATE_ATTR_SHIFT),
        1 | SHM_CREATE_CLONE,
        1 | (1 << 30),
        1 | (1 << 32),
    ] {
        assert_eq!(sys_shm_create_typed(1, bad, 0), einval, "word {bad:#x}");
    }
    assert_eq!(sys_shm_create_typed(1, 1, 5), einval, "a source without the clone bit");
    let contig = 1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT) | SHM_CREATE_CLONE;
    assert_eq!(sys_shm_create_typed(1, contig, 1), einval, "a clone of the contiguous kind");
    // Nothing was left behind by the refusals.
    assert_eq!(azos_ipc::memobj::memobj_info(0), None);
}

/// **Clone through 533.** The snapshot shares frames until a write mapping
/// breaks them; a clone of a capability the caller does not hold is refused; the
/// size is the source's.
#[test]
fn a_clone_through_533_shares_frames_until_it_is_mapped_for_write() {
    use azos_abi::syscall_nr::*;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let src = handle(sys_shm_create_typed(2, 1, 0));
    let rs = resource_of::<Shm>(a, src);
    let p0 = azos_ipc::memobj::memobj_page_phys_ref(rs, 0).unwrap().unwrap();
    unsafe { *(p0 as *mut u8) = 0x42 };

    let word = 1 | SHM_CREATE_CLONE;
    assert_eq!(sys_shm_create_typed(3, word, src), errno(Status::Invalid), "a size that is not the source's");
    assert_eq!(sys_shm_create_typed(0, 1 | SHM_CREATE_CLONE, 0x7fff_ffffu64),
        errno(Status::CapStale), "a source nobody holds");
    assert_eq!(sys_shm_create_typed(0, word, src | 1 << 40), errno(Status::CapStale), "the source is the whole word");
    let clone = handle(sys_shm_create_typed(0, word, src));
    let rc = resource_of::<Shm>(a, clone);
    assert_ne!(rc, rs);
    assert_eq!(azos_ipc::memobj::memobj_page_phys_ref(rc, 0), Ok(Some(p0)), "frames are shared");
    // A write mapping gives the clone frames of its own first.
    let va = sys_shm_map_typed(clone, 0);
    assert!(va > 0, "map: {va}");
    let c0 = azos_ipc::memobj::memobj_page_phys_ref(rc, 0).unwrap().unwrap();
    assert_ne!(c0, p0, "the write mapping broke the share");
    assert_eq!(unsafe { *(c0 as *const u8) }, 0x42, "with the bytes it had");
    assert_eq!(azos_ipc::memobj::memobj_describe_ref(rc).unwrap().cow_shared, 0);
    assert_eq!(sys_shm_release_typed(clone), 0);
    assert_eq!(sys_shm_release_typed(src), 0);
}

/// **The protect form of 574 is the object's protect.** A writable mapping can
/// drop to read-only (the real PTE) and come back; a mapping a READ-only share
/// made cannot be raised; a task with no mapping, unknown bits and a protect
/// without the protect flag are refused; a clone's shared frames refuse a write
/// protect.
///
/// **Canary** `memobj-protect-max-canary`: the share's mapping is raised.
#[test]
fn the_protect_form_of_574_stays_within_what_the_map_was_allowed() {
    use azos_abi::syscall_nr::{SHM_MAP_OP_PROTECT, SHM_MAP_PROT_WRITE};
    use azos_mm::vmm::user_write_would_be_permitted as writable;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    let page = azos_arch::PAGE_SIZE;
    let ro_op = SHM_MAP_OP_PROTECT;
    let rw_op = SHM_MAP_OP_PROTECT | SHM_MAP_PROT_WRITE;

    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(2, 1, 0));
    assert_eq!(sys_shm_map_typed(cap, ro_op), errno(Status::BadHandle), "no mapping yet");
    let va = sys_shm_map_typed(cap, 0);
    assert!(va > 0, "map: {va}");
    let uva = va as usize;
    assert!(writable(pt_a, uva), "precondition");
    assert_eq!(sys_shm_map_typed(cap, ro_op), 0);
    assert!(!writable(pt_a, uva) && !writable(pt_a, uva + page), "the PTEs dropped to read-only");
    assert_eq!(sys_shm_map_typed(cap, rw_op), 0);
    assert!(writable(pt_a, uva) && writable(pt_a, uva + page), "and came back");
    assert_eq!(sys_shm_map_typed(cap, 1), errno(Status::Invalid), "a write bit without the protect flag");
    assert_eq!(sys_shm_map_typed(cap, ro_op | (1 << 20)), errno(Status::Invalid), "an unknown bit");

    // B maps through a READ-only share: read-only, and a protect cannot raise it.
    let r = resource_of::<Shm>(a, cap);
    let ro = held::<Shm>(b, CapPerms::READ.union(CapPerms::MAP), r);
    become_task(b, pt_b);
    let bva = sys_shm_map_typed(ro, 0);
    assert!(bva > 0, "map: {bva}");
    assert!(!writable(pt_b, bva as usize), "the share maps read-only");
    assert_eq!(sys_shm_map_typed(ro, rw_op), errno(Status::CapPerms), "protect raised past the map's rights");
    assert!(!writable(pt_b, bva as usize), "and the PTE did not change");
    assert_eq!(sys_shm_release_typed(ro), 0);

    // A clone's shared frames: a write protect is refused while they are shared,
    // and allowed again once the other sharer has gone.
    become_task(a, pt_a);
    assert_eq!(sys_shm_map_typed(cap, ro_op), 0);
    let clone = handle(sys_shm_create_typed(0, 1 | azos_abi::syscall_nr::SHM_CREATE_CLONE, cap));
    assert_eq!(sys_shm_map_typed(cap, rw_op), errno(Status::Busy), "the frames are shared with the clone");
    assert_eq!(sys_shm_release_typed(clone), 0);
    assert_eq!(sys_shm_map_typed(cap, rw_op), 0, "the clone is gone: the frames are the object's again");
    assert!(writable(pt_a, uva));
    assert_eq!(sys_shm_release_typed(cap), 0);
}

/// A fork child's real leaves ([`azos_mm::cow::ForkLeaves`]), with what another
/// hart does while the copy is made.
struct RacedLeaves {
    leaves: azos_mm::cow::ForkLeaves,
    during_copy: Option<Box<dyn FnOnce()>>,
}

impl azos_ipc::memobj::ChildLeaves for RacedLeaves {
    fn copy(&mut self) -> bool {
        let copied = self.leaves.copy();
        if let Some(f) = self.during_copy.take() {
            f();
        }
        copied
    }
    fn leaf(&self, va: usize) -> Option<(usize, bool)> {
        self.leaves.leaf(va)
    }
    fn set_write(&mut self, write: bool) {
        self.leaves.set_write(write)
    }
    fn remove(&mut self) {
        self.leaves.remove()
    }
}

/// **A fork child's inherited mapping: its record and its leaves agree, with
/// the parent's access at the booking.** The child's leaves are the parent's,
/// copied before the booking; the parent's mapping turns read-only meanwhile
/// and a clone is taken. The clone copies, and the child is booked read-only
/// with read-only leaves. The other way, leaves copied read-only and the
/// parent writable again by the booking: the child's leaves become writable
/// with its record.
///
/// **Canary** `memobj-inherit-unmarked-canary`: the clone shares the frame
/// under the child's writable leaf.
#[test]
fn a_fork_childs_inherited_record_and_leaves_agree_with_the_parent_at_the_booking() {
    use azos_ipc::memobj::{self as mo, ChildLeaves, MapAccess, MemPerms};
    use azos_mm::vmm::user_write_would_be_permitted as writable;
    use std::sync::Arc;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, 1, 0));
    let va = sys_shm_map_typed(cap, 0);
    assert!(va > 0, "map: {va}");
    let (uva, r) = (va as usize, resource_of::<Shm>(a, cap));
    assert!(mo::memobj_acquire_ref(b, r).is_ok());

    let shared = Arc::new(AtomicU32::new(u32::MAX));
    let seen = shared.clone();
    let mut leaves = RacedLeaves {
        leaves: azos_mm::cow::ForkLeaves { parent_pt: pt_a, child_pt: pt_b, va: uva, pages: 1, sparse: false },
        during_copy: Some(Box::new(move || {
            assert!(writable(pt_b, uva), "precondition: the copied leaf is writable");
            assert_eq!(mo::memobj_protect_ref(a, r, false), Ok(()));
            let c = mo::memobj_clone(a, r, a, MemPerms::ReadOnly).expect("clone");
            seen.store(mo::memobj_describe_ref(r).unwrap().cow_shared as u32, Ordering::SeqCst);
            assert_eq!(mo::memobj_release_ref(a, c), Ok(()));
        })),
    };
    assert_eq!(mo::memobj_inherit_ref(a, b, r, azos_sched::shim_space(pt_b), uva, 1, &mut leaves), Ok(MapAccess { write: false, max_write: true }));
    assert_eq!(shared.load(Ordering::SeqCst), 0, "a clone shares a frame under a writable leaf");
    assert!(!writable(pt_b, uva), "the child is booked read-only over a writable leaf");

    // Read-only leaves copied, the parent writable again by the booking.
    assert_eq!(mo::memobj_unmap_begin_ref(b, r), Ok(Some((uva, 1))));
    leaves.remove();
    mo::memobj_unmap_end_ref(b, r);
    leaves.during_copy = Some(Box::new(move || {
        assert!(!writable(pt_b, uva), "precondition: the copied leaf is read-only");
        assert_eq!(mo::memobj_protect_ref(a, r, true), Ok(()));
    }));
    assert_eq!(mo::memobj_inherit_ref(a, b, r, azos_sched::shim_space(pt_b), uva, 1, &mut leaves), Ok(MapAccess::RW));
    assert!(writable(pt_b, uva), "the child is booked writable over a read-only leaf");
    assert_eq!(sys_shm_release_typed(cap), 0);
}

/// **MOVE through the IPC transfer, end to end.** A task that maps an object
/// and sends its capability by a MOVE entry loses the mapping (the real PTE,
/// through the unmap hook), the receiver holds the references and the ownership,
/// and the charge follows. The window addresses the MOVE freed are the sender's
/// to take back.
///
/// **Canary** `memobj-move-keeps-map-canary`: the sender's mapping survives.
#[test]
fn a_moved_capability_takes_the_senders_mapping_with_it() {
    use azos_mm::vmm::translate_user;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let _pt_b = ring3(b, SLOT_B);
    fn unmap(root: usize, va: usize, pages: usize) {
        let end = va + pages * azos_arch::PAGE_SIZE;
        azos_mm::vmm::unmap_user_range_keep(root, va, end);
    }
    azos_ipc::memobj::set_unmap_hook(unmap);
    azos_caps::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            azos_ipc::memobj::__clear_hooks_for_tests();
            azos_caps::cap_store::__clear_move_hook_for_tests();
        }
    }
    let _u = Unhook;

    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, 1, 0));
    let va = sys_shm_map_typed(cap, 0) as usize;
    assert!(translate_user(pt_a, va, false).is_some(), "mapped");
    let r = resource_of::<Shm>(a, cap);
    let x = azos_caps::cap_store::CapXfer::new(table_handle(a, cap as u64), false);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    azos_caps::cap_store::move_caps(a, b, &[x], false, &mut out).expect("MOVE");
    assert!(translate_user(pt_a, va, false).is_none(), "MOVE left the sender's mapping");
    assert_eq!(azos_ipc::memobj::memobj_owner(azos_caps::cap::objref::SHM.idx(r)), Some(azos_caps::cap_store::domain_key_of(b)), "the receiver's Domain owns it");
    assert!(azos_ipc::memobj::memobj_has_mapping_ref(a, r) == Ok(false));
    // The sender's record is stale; its next shm call, `mmap` or `munmap` drops it.
    become_task(a, pt_a);
    let space = azos_sched::shim_space(pt_a);
    assert_eq!(azos_mm::pager::shim_mappings(space), 1, "the sender's record outlives the MOVE until it looks");
    assert!(azos_mm::pager::stale_pending(space));
    crate::ipc_handlers::reap_stale_mappings();
    assert_eq!(azos_mm::pager::shim_mappings(space), 0, "the sender dropped it");
    assert!(!azos_mm::pager::stale_pending(space), "and has looked");
}

/// **No record of a moved mapping outlives the sender's next look, however
/// many moved.** As many MOVEs as the space has records (more than the old
/// table of pending windows had rows): every record is stale, and one reap drops them all, so no address stays
/// blocked.
///
/// **Canary.** `stale-record-kept-canary`: the reap drops nothing.
#[test]
fn every_record_of_a_moved_mapping_is_dropped_by_the_senders_next_look() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let _pt_b = ring3(b, SLOT_B);
    fn unmap(root: usize, va: usize, pages: usize) {
        let end = va + pages * azos_arch::PAGE_SIZE;
        azos_mm::vmm::unmap_user_range_keep(root, va, end);
    }
    azos_ipc::memobj::set_unmap_hook(unmap);
    azos_caps::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            azos_ipc::memobj::__clear_hooks_for_tests();
            azos_caps::cap_store::__clear_move_hook_for_tests();
        }
    }
    let _u = Unhook;

    become_task(a, pt_a);
    let space = azos_sched::shim_space(pt_a);
    let moves = azos_mm::pager::MAPPINGS_PER_SPACE.min(azos_ipc::memobj::MAX_MEMOBJS_PER_DOMAIN);
    assert!(moves >= 8, "fewer MOVEs than the old table had rows");
    let mut caps = Vec::new();
    for k in 0..moves {
        let cap = handle(sys_shm_create_typed(1, 1, 0));
        let va = sys_shm_map_typed(cap, 0);
        assert!(va > 0, "map {k} returned {va}");
        caps.push(cap);
    }
    for cap in caps {
        let x = azos_caps::cap_store::CapXfer::new(table_handle(a, cap as u64), false);
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        azos_caps::cap_store::move_caps(a, b, &[x], false, &mut out).expect("MOVE");
    }
    assert_eq!(azos_mm::pager::shim_mappings(space), moves, "every record is stale");
    crate::ipc_handlers::reap_stale_mappings();
    assert_eq!(azos_mm::pager::shim_mappings(space), 0, "the next look dropped them all");
    let again = sys_shm_create_typed(1, 1, 0);
    let va = sys_shm_map_typed(handle(again), 0);
    assert!(va > 0, "and the space maps again: {va}");
}

/// **A share outlives the sharer's close, and an explicit revoke takes it back
/// (delete is not revoke).** A creates an object, shares
/// it with B by a DUP entry (the spawn's pipe-region share) and B maps it for
/// real. A closes its capability (`SYS_CAP_CLOSE`: its reference goes, its slot
/// goes): B's capability resolves and B's PTEs stay, and B reads what A wrote.
/// In a second setup A revokes what it derived (`SYS_CAP_REVOKE`) instead: B's
/// mapping is unmapped and its capability is stale.
///
/// **Canary** `delete-revokes-canary` (a close revokes the copies): the first
/// half fails. `memobj-sweep-no-hook-canary` (the sweep does not call the
/// hook): the second half fails.
#[test]
fn a_share_survives_the_sharers_close_and_dies_with_an_explicit_revoke() {
    use azos_mm::vmm::translate_user;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let pt_b = ring3(b, SLOT_B);
    fn unmap(root: usize, va: usize, pages: usize) {
        let end = va + pages * azos_arch::PAGE_SIZE;
        azos_mm::vmm::unmap_user_range_keep(root, va, end);
    }
    azos_ipc::memobj::set_unmap_hook(unmap);
    azos_caps::cap_store::set_swept_hook(azos_ipc::memobj::memobj_warrant_swept_keeping);
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            azos_ipc::memobj::__clear_hooks_for_tests();
            azos_caps::cap_store::__clear_swept_hook_for_tests();
        }
    }
    let _u = Unhook;
    let share = |cap: u64| -> u64 {
        let x = azos_caps::cap_store::CapXfer::new(table_handle(a, cap as u64), true);
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        azos_caps::cap_store::move_caps(a, b, &[x], true, &mut out).expect("DUP share");
        out[0].user_word(b)
    };

    // 1. A closes: B keeps the object, its mapping and its capability.
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, 1, 0));
    let shared = share(cap);
    become_task(b, pt_b);
    let bva = sys_shm_map_typed(shared, 0) as usize;
    assert!(translate_user(pt_b, bva, false).is_some(), "B mapped the share");
    become_task(a, pt_a);
    assert_eq!(sys_shm_release_typed(cap), 0, "A closes its capability (SYS_CAP_CLOSE's shm arm)");
    become_task(b, pt_b);
    assert!(translate_user(pt_b, bva, false).is_some(), "B's mapping survived A's close");
    assert!(azos_caps::cap_store::get(b, azos_caps::cap::Cap::<Shm>::from_raw(table_handle(b, shared as u64)),
        CapPerms::READ).is_ok(), "and B's capability resolves");

    // 2. A revokes what it derived: B loses the object and its mapping.
    become_task(a, pt_a);
    let cap = handle(sys_shm_create_typed(1, 1, 0));
    let shared = share(cap);
    become_task(b, pt_b);
    let bva = sys_shm_map_typed(shared, 0) as usize;
    assert!(translate_user(pt_b, bva, false).is_some());
    become_task(a, pt_a);
    assert!(azos_caps::cap_store::revoke_derived(a, table_handle(a, cap as u64)).is_ok(), "A revokes what it derived (SYS_CAP_REVOKE)");
    become_task(b, pt_b);
    assert!(translate_user(pt_b, bva, false).is_none(), "B's mapping went with the revoked share");
    assert_eq!(sys_shm_map_typed(shared, 0), errno(Status::CapStale), "and its capability is stale");
}

mod loans {
    use super::*;
    include!("loans.rs");
}

mod mo_create_refusals {
    use super::*;
    include!("mo_create_refusals.rs");
}

// ═════════════════════════════════════════════════════════════════════════
// Op masks: the op a resolve names
// ═════════════════════════════════════════════════════════════════════════
//
// A capability whose warrant carries an `OP_MASK` is used by the ops of the
// classes the mask lists. Every resolve of the calls above names the op it
// performs (`CapTable::get_op`), so the capability answers an op of a class
// in its mask and refuses one outside it with `CapPerms`. Before the op was
// threaded these calls resolved with `get`, which refuses an op mask for
// every class: the "allowed" half of each test below was `CapPerms`.

use super::harness::{classes, op_masked};
use azos_abi::invoke::{CLASS_CTL, CLASS_DRIVER, CLASS_READ, CLASS_WAIT, CLASS_WRITE};

/// The copy of `h` that only `class` may use.
fn only(tid: u32, h: u64, class: u8) -> u64 {
    op_masked(tid, h, classes(&[class]))
}

/// **A port capability answers the ops of the classes its mask lists and only
/// those: `PORT_POLL` is `READ`, `PORT_BIND` and `PORT_DESTROY` are `CTL`, and
/// `SYS_PORT_WAIT`, a numbered syscall with no op, is the class-only op of
/// `WAIT`.** A refusal leaves the port as it was, and the last destroy goes
/// through the one copy that may.
///
/// **Canary.** Resolve any of the four with `get` (no op): its "allowed" half
/// reads `CapPerms`. Name the wrong class in one (`CLASS_WRITE` for the
/// wait): its allowed half is refused and the half that is not its class is
/// admitted.
#[test]
fn an_op_mask_gates_each_port_op_by_its_class() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let (rd, ctl, wait, wr) = (
        only(a, port, CLASS_READ),
        only(a, port, CLASS_CTL),
        only(a, port, CLASS_WAIT),
        only(a, port, CLASS_WRITE),
    );
    let denied = errno(Status::CapPerms);

    // PORT_POLL: READ. An empty port answers Again, which is the op running.
    assert_eq!(sys_port_poll_typed(rd, BUF as u64), errno(Status::Again));
    for h in [ctl, wait, wr] {
        assert_eq!(sys_port_poll_typed(h, BUF as u64), denied);
    }
    // PORT_BIND: CTL.
    assert_eq!(sys_port_bind_typed(ctl, PORT_SRC_TIMER, u64::MAX, 1, 0), 0);
    for h in [rd, wait, wr] {
        assert_eq!(sys_port_bind_typed(h, PORT_SRC_TIMER, u64::MAX, 1, 0), denied);
    }
    // SYS_PORT_WAIT: WAIT.
    assert_eq!(azos_ipc::port::port_queue_event_ref(r, event(0x61)), Ok(()));
    for h in [rd, ctl, wr] {
        assert_eq!(sys_port_wait(h, BUF as u64, u64::MAX), denied);
    }
    assert_eq!(sys_port_wait(wait, BUF as u64, u64::MAX), EVENT);
    assert_eq!(key_at_buf(), 0x61, "the refused waits left the event queued");
    // PORT_DESTROY: CTL.
    for h in [rd, wait, wr] {
        assert_eq!(sys_port_destroy_typed(h), denied);
    }
    assert_eq!(sys_port_poll_typed(port, BUF as u64), errno(Status::Again), "the refusals left the port");
    assert_eq!(sys_port_destroy_typed(ctl), 0);
    assert_eq!(sys_port_destroy_typed(ctl), errno(Status::CapStale), "the destroy revoked the copy that made it");
}

/// **A memory object answers `SYS_MO_MAP`, `SYS_MO_UNMAP`, `MEMOBJ_ACQUIRE` and
/// `MEMOBJ_END_DROP` through a capability whose mask lists `CTL` (they make or
/// end the object's life) and refuses them through one that does not, with
/// the mapping and the references untouched.**
///
/// **Canary.** Resolve the release's mapping lookup (`table.get_op` in
/// `sys_shm_release_typed`) with `get`: the `CTL` copy's release unmaps
/// nothing and the translate below still finds the mapping, or the release
/// reads `CapPerms`.
#[test]
fn an_op_mask_gates_the_memory_object_ops_by_their_class() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let rw = handle(sys_shm_create_typed(1, 1, 0));
    let (ctl, rd, wr) = (only(a, rw, CLASS_CTL), only(a, rw, CLASS_READ), only(a, rw, CLASS_WRITE));
    let denied = errno(Status::CapPerms);

    // MEMOBJ_ACQUIRE and MEMOBJ_END_DROP.
    for h in [rd, wr] {
        assert_eq!(sys_shm_acquire_typed(h, BUF as u64), denied);
        assert_eq!(sys_shm_end_drop_typed(h, azos_abi::invoke::SHM_END_READ), denied);
    }
    assert_eq!(sys_shm_acquire_typed(ctl, BUF as u64), 8);
    assert_ne!(
        sys_shm_end_drop_typed(ctl, azos_abi::invoke::SHM_END_READ),
        denied,
        "the CTL copy runs the op (a region that is no pipe has no end to drop: 0)"
    );
    // SYS_MO_MAP.
    for h in [rd, wr] {
        assert_eq!(sys_shm_map_typed(h, 0), denied);
    }
    let va = sys_shm_map_typed(ctl, 0);
    assert!(va > 0, "map returned {va}");
    let va = va as usize;
    assert!(azos_mm::vmm::translate_user(pt, va, true).is_some());
    // SYS_MO_UNMAP.
    for h in [rd, wr] {
        assert_eq!(sys_shm_release_typed(h), denied);
    }
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_some(), "the refusals left the mapping");
    assert_eq!(sys_shm_release_typed(ctl), 0);
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_none(), "the release through the CTL copy unmapped");
}

/// **An interrupt line answers `PORT_SRC_IRQ` and `DEVICE_IRQ_ACK` through
/// a capability whose mask lists `DRIVER`, and the port a bind reports to is a
/// the handle the bind is an op of: `PORT_BIND` steers it (`CTL`).** The port
/// is checked first, then the line.
///
/// **Canary.** Resolve the line with `class_op(ty::IRQ, CLASS_CTL)` in
/// `port_bind_irq`: the bind through the `DRIVER` copy reads `CapPerms`.
#[test]
fn an_op_mask_gates_the_irq_ops_and_the_port_they_report_to() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    let (drv, rd) = (only(a, irq, CLASS_DRIVER), only(a, irq, CLASS_READ));
    let (port_ctl, port_rd) = (only(a, port, CLASS_CTL), only(a, port, CLASS_READ));
    let denied = errno(Status::CapPerms);
    let any = azos_abi::invoke::DEVICE_IRQ_CPU_ANY;

    // The class is checked before the binding generation.
    assert_eq!(irq_ack_op(rd), denied);
    assert_eq!(irq_ack_op(drv), errno(Status::CapStale));
    // The bind: the port's mask first, then the line's.
    assert_eq!(irq_bind_op(rd, port_ctl, 1, any), denied, "the line's mask excludes DRIVER");
    assert_eq!(irq_bind_op(drv, port_rd, 1, any), denied, "the port's mask excludes CTL");
    let bound = handle(irq_bind_op(drv, port_ctl, 0xCD, any));
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the bind delivers");
    assert_eq!(key_at_buf(), 0xCD);
    assert_eq!(irq_ack_op(bound), 0);
    assert_eq!(irq_ack_op(rd), denied);
}

// ── A map or an unmap under way, against what decides by the recorded mappings ──
//
// `shim_after_shm_map` and `__set_unmap_begun` run what another hart would at the
// instant the leaves exist and the object's record does not say so.

fn phys_of(r: u32) -> usize {
    azos_ipc::memobj::memobj_page_phys_ref(r, 0).unwrap().unwrap()
}

/// **A clone taken while a write mapping is being built copies.** The mapping's
/// leaves are writable before the object records them, so a clone that shared
/// the frames would change under the mapper's writes.
#[test]
fn a_clone_inside_a_write_map_does_not_share_the_frames() {
    use std::sync::Arc;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let src = handle(sys_shm_create_typed(1, 1, 0));
    let rs = resource_of::<Shm>(a, src);
    unsafe { *(phys_of(rs) as *mut u8) = 0x11 };

    let cloned = Arc::new(AtomicU32::new(0));
    let c = cloned.clone();
    azos_sched::shim_after_shm_map(Box::new(move || {
        let r = azos_ipc::memobj::memobj_clone(a, rs, a, azos_ipc::memobj::MemPerms::ReadWrite).expect("clone");
        c.store(r, Ordering::SeqCst);
    }));
    let va = sys_shm_map_typed(src, 0);
    assert!(va > 0, "map: {va}");
    let rc = cloned.load(Ordering::SeqCst);
    assert_ne!(rc, 0, "the clone ran");
    assert!(azos_mm::vmm::translate_user(pt, va as usize, true).is_some(), "the mapping is writable");
    assert_eq!(azos_ipc::memobj::memobj_describe_ref(rs).unwrap().cow_shared, 0, "a writable mapping over shared frames");
    assert_ne!(phys_of(rc), phys_of(rs), "the clone shares a frame the mapper writes");
    unsafe { *(phys_of(rs) as *mut u8) = 0x22 };
    assert_eq!(unsafe { *(phys_of(rc) as *const u8) }, 0x11, "the snapshot moved");
}

/// **A share is not broken under a mapping being built.** The mapper has read the
/// frame's address; a break in between would give the object another frame and
/// drop the old one, which the last sharer's release then frees under the leaves.
#[test]
fn a_cow_break_inside_a_map_does_not_move_the_frames_under_it() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let ro = handle(sys_shm_create_typed(1, 0, 0));
    let rs = resource_of::<Shm>(a, ro);
    let rc = azos_ipc::memobj::memobj_clone(a, rs, a, azos_ipc::memobj::MemPerms::ReadOnly).expect("clone");
    assert_ne!(azos_ipc::memobj::memobj_describe_ref(rs).unwrap().cow_shared, 0, "precondition: shared");

    azos_sched::shim_after_shm_map(Box::new(move || {
        let _ = azos_ipc::memobj::memobj_cow_break_all(rs);
    }));
    let va = sys_shm_map_typed(ro, 0);
    assert!(va > 0, "map: {va}");
    let leaf = azos_mm::vmm::translate_user(pt, va as usize, false).expect("mapped");
    assert_eq!(leaf, phys_of(rs), "the leaf names a frame the object no longer holds");
    let _ = rc;
}

/// **A holder that loses its references under a map keeps the frames until the
/// leaves are gone.** A MOVE takes the sender's references while its map is
/// installing leaves the record does not name: the map finds no booking, removes
/// them and fails; the reference that stayed behind kept the frames alive.
#[test]
fn a_move_inside_a_map_leaves_no_leaf_and_frees_no_frame_under_it() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_b = ring3(b, SLOT_B);
    let pt = ring3(a, SLOT_A);
    let _ = pt_b;
    let src = handle(sys_shm_create_typed(1, 1, 0));
    let rs = resource_of::<Shm>(a, src);

    azos_sched::shim_after_shm_map(Box::new(move || {
        assert!(azos_ipc::memobj::memobj_move(a, b, rs).expect("move").transferred);
        assert_eq!(azos_ipc::memobj::memobj_release_holder_ref(b, rs), Ok(()));
        assert!(azos_ipc::memobj::memobj_page_phys_ref(rs, 0).is_ok(), "the frames went back under the leaves");
    }));
    assert_eq!(sys_shm_map_typed(src, 0), errno(Status::BadHandle));
    let (_, hi) = azos_sched::user_mmap_area();
    assert!(azos_mm::vmm::translate_user(pt, hi - azos_arch::mmu::PAGE_SIZE, false).is_none(), "a leaf stayed after the failed map");
}

/// **One map at a time per holder**: a second thread's map finds the first in
/// flight, and a release of the holder's references waits for it.
#[test]
fn a_map_or_a_release_inside_a_map_is_refused() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _pt = ring3(a, SLOT_A);
    let src = handle(sys_shm_create_typed(1, 1, 0));
    let rs = resource_of::<Shm>(a, src);
    azos_sched::shim_after_shm_map(Box::new(move || {
        assert_eq!(sys_shm_map_typed(src, 0), errno(Status::Busy), "the second map");
        assert!(azos_ipc::memobj::memobj_release_holder_ref(a, rs).is_err(), "the release freed the frames");
    }));
    assert!(sys_shm_map_typed(src, 0) > 0);
}

/// **A doorbell names a word of its region, checked against the caller's raw
/// offset.** Misaligned, past the end, straddling it, and an offset whose end
/// overflows (`u64::MAX & !3`) are `Invalid`, never a panic; the last aligned
/// word binds. Canary `doorbell-wrap-canary`: the end wraps and the overflowing
/// offset binds.
#[test]
fn a_doorbell_offset_outside_its_region_is_refused() {
    if !azos_limits::FUTEX_SHARED {
        return;
    }
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let shm = handle(sys_shm_create_typed(1, 1, 0));
    let bytes = azos_arch::mmu::PAGE_SIZE as u64;
    for (off, why) in [(2, "misaligned"), (bytes, "past the end"), (bytes - 2, "straddling the end"), (u64::MAX & !3, "an end that overflows")] {
        assert_eq!(sys_port_bind_typed(port, PORT_SRC_DOORBELL, shm, 1, off), errno(Status::Invalid), "{why}");
    }
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_DOORBELL, shm, 1, bytes - 4), 0, "the last word");
}

/// **Only the endpoint's server binds its calls to a port.** A task holding a
/// `READ` capability on an endpoint another task serves is refused `Refused`;
/// the server binds.
#[test]
fn only_the_server_binds_an_endpoints_calls() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let ep = handle(sys_endpoint_create_typed());
    let r = resource_of::<Endpoint>(a, ep);
    let port_a = handle(sys_port_create_typed());
    ring3(b, SLOT_B);
    let port_b = handle(sys_port_create_typed());
    let theirs = held::<Endpoint>(b, CapPerms::READ, r);
    assert_eq!(sys_port_bind_typed(port_b, PORT_SRC_CALLS, theirs, 1, 0), errno(Status::Refused), "not its server");
    become_task(a, pt_a);
    assert_eq!(sys_port_bind_typed(port_a, PORT_SRC_CALLS, ep, 1, 0), 0, "its server");
}

/// **A space maps as many objects as it has records (the monitor's worst case:
/// every MemObj of a guest's RAM, one mapping record each, and an anonymous
/// mapping of its own), a fork's walk passes them all, and the space ends
/// without freeing the objects' frames.** The record count is the build's
/// (Kconfig `MM_REGIONS_PER_SPACE`; `hv-host`'s is 140, which the gate row
/// `shm: monitor worst case, hv-host` runs this under).
///
/// **Canary.** `mm-rmap-missing-canary`: the end leaves the leaves of every
/// object and the sweep frees their frames.
#[test]
fn a_space_maps_as_many_objects_as_it_has_records_and_ends_without_freeing_them() {
    use azos_mm::vmm::translate;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let space = azos_sched::shim_space(pt);
    let objs = (azos_mm::pager::MAPPINGS_PER_SPACE - 1).min(azos_ipc::memobj::MAX_MEMOBJS_PER_DOMAIN);
    let mut vas = Vec::new();
    for k in 0..objs {
        let h = handle(sys_shm_create_typed(1, 1, 0));
        let va = sys_shm_map_typed(h, 0);
        assert!(va > 0, "object {k} of {objs}: map returned {va}");
        vas.push(va as usize);
    }
    assert!(sys_mmap(0, azos_arch::mmu::PAGE_SIZE as u64, 3, 0, u64::MAX, 0) > 0, "and an anonymous mapping");
    assert_eq!(azos_mm::pager::shim_mappings(space), objs + 1);

    let (child, hold) = azos_mm::vmm::fork_cow_shared_held(space, false).expect("the fork's walk");
    for &va in &vas {
        assert!(translate(child, va).is_none(), "the walk gave the child a shared page");
    }
    drop(hold);
    azos_mm::vmm::destroy_user_pagetable(child);

    let in_use = azos_mm::shim_pages_in_use();
    azos_sched::set_current_user_pt(0);
    azos_sched::shim_end_space(pt);
    let released = in_use - azos_mm::shim_pages_in_use();
    assert!(released < objs, "the end of the space freed {released} pages: the objects' frames among them");
}

/// **A `munmap` over more records than one pass of `release_range` cuts takes
/// them all.** Alternating permissions keep neighbours from folding, so the
/// space holds one record per page; one call unmaps them. Under the monitor's
/// record count (140) that is many passes; under 8 it is one.
///
/// **Canary.** `release-one-pass-canary`: one pass of any size, which overruns
/// its pieces when the range holds more than a pass (red under a Kconfig with
/// more than 8 records, which is the hv-host row's).
#[test]
fn a_munmap_over_more_records_than_one_pass_cuts_takes_them_all() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let space = azos_sched::shim_space(pt);
    let page = azos_arch::mmu::PAGE_SIZE;
    let n = azos_mm::pager::MAPPINGS_PER_SPACE - 1;
    let first = sys_mmap(0, page as u64, 3, 0, u64::MAX, 0);
    assert!(first > 0);
    for k in 1..n {
        let prot = if k % 2 == 0 { 3 } else { 1 };
        assert_eq!(sys_mmap(0, page as u64, prot, 0, u64::MAX, 0), first + (k * page) as i64, "mapping {k}");
    }
    assert_eq!(azos_mm::pager::shim_mappings(space), n, "one record per page");
    assert_eq!(sys_munmap(first as u64, (n * page) as u64), 0);
    assert_eq!(azos_mm::pager::shim_mappings(space), 0, "one call took them all");
    assert!(azos_mm::vmm::user_range_vacant(pt, first as usize, first as usize + n * page));
}

/// The take's halves as the kernel registers them (`kernel/src/boot/ipc/mod.rs`),
/// each shootdown recorded with whether the object table was held.
fn take_clear(root: usize, va: usize) -> azos_ipc::memobj::LeafClear {
    azos_mm::vmm::clear_user_leaf_unflushed(root, va)
}
fn take_shoot(root: usize, va: usize, pages: usize) {
    SHOTS.lock().unwrap_or_else(|e| e.into_inner()).push((root, va, azos_ipc::memobj::shim_table_held()));
    azos_mm::vmm::shootdown_user_range(root, va, pages * azos_arch::PAGE_SIZE);
}
/// `(root, va, table held)` of every take shootdown since the hooks went in.
static SHOTS: std::sync::Mutex<Vec<(usize, usize, bool)>> = std::sync::Mutex::new(Vec::new());

/// The unmap and MOVE hooks of a MOVE row, taken off when it ends.
struct MoveHooks;
impl MoveHooks {
    fn install() -> MoveHooks {
        SHOTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        fn unmap(root: usize, va: usize, pages: usize) {
            let end = va + pages * azos_arch::PAGE_SIZE;
            azos_mm::vmm::unmap_user_range_keep(root, va, end);
        }
        azos_ipc::memobj::set_unmap_hook(unmap);
        azos_ipc::memobj::set_take_hooks(take_clear, take_shoot);
        azos_caps::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
        MoveHooks
    }
}
impl Drop for MoveHooks {
    fn drop(&mut self) {
        azos_ipc::memobj::__clear_hooks_for_tests();
        azos_caps::cap_store::__clear_move_hook_for_tests();
    }
}

/// **The address of a moved mapping comes back to the sender.** A producer maps
/// a buffer, MOVEs it, and maps the next one: every cycle lands at the same
/// address, so a loop of them never walks the mmap area's cursor down until
/// the area is gone.
///
/// **Canary.** `stale-va-kept-canary`: the reap drops the record and keeps the
/// cursor, and each cycle lands one buffer lower.
#[test]
fn a_moved_mappings_address_comes_back_to_its_sender() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let _pt_b = ring3(b, SLOT_B);
    let _hooks = MoveHooks::install();
    become_task(a, pt_a);
    let pages = azos_ipc::memobj::MEMOBJ_RUN_PAGES;
    let mut first = 0;
    for cycle in 0..12 {
        let cap = handle(sys_shm_create_typed(pages as u64, 1, 0));
        let va = sys_shm_map_typed(cap, 0);
        assert!(va > 0, "cycle {cycle}: map returned {va}");
        if cycle == 0 {
            first = va;
        }
        assert_eq!(va, first, "cycle {cycle}: the moved mapping's address did not come back");
        let x = azos_caps::cap_store::CapXfer::new(table_handle(a, cap as u64), false);
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        azos_caps::cap_store::move_caps(a, b, &[x], false, &mut out).expect("MOVE");
    }
}

static EXEC_SIBLING_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static EXEC_SIBLING_SPACE: std::sync::Mutex<Option<azos_mm::aspace::SpaceRef>> = std::sync::Mutex::new(None);
static EXEC_SIBLING_THREAD: std::sync::Mutex<Option<std::thread::JoinHandle<()>>> = std::sync::Mutex::new(None);
static EXEC_SIBLING_RAN_DURING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What a sibling thread does between the flip's checks and its flips: record a
/// shared mapping over the range. The hook gives it time to finish; it
/// finishes only if the flip let go of the space's lock.
fn exec_sibling() {
    let space = EXEC_SIBLING_SPACE.lock().unwrap().expect("a space");
    let t = std::thread::spawn(move || {
        let page = azos_arch::mmu::PAGE_SIZE;
        let _ = azos_mm::pager::reserve_obj(space, 0x7000_0000, 0x7000_0000 + page, 0);
        EXEC_SIBLING_DONE.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    for _ in 0..200 {
        if EXEC_SIBLING_DONE.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_micros(250));
    }
    EXEC_SIBLING_RAN_DURING.store(EXEC_SIBLING_DONE.load(std::sync::atomic::Ordering::SeqCst), std::sync::atomic::Ordering::SeqCst);
    *EXEC_SIBLING_THREAD.lock().unwrap() = Some(t);
}

/// **The flip to RX is atomic against the space's records.** `set_user_range_exec`
/// holds the space's lock from its look at the records to its last flip, so a
/// sibling cannot record a shared mapping in between: the sibling here, started
/// from a hook between the checks and the flips, is still waiting for the lock
/// when the hook gives up on it.
///
/// **Canary.** `exec-flip-unlocked-canary`: the lock is let go after the look
/// and the sibling gets in during the flip.
#[test]
fn the_flip_to_executable_holds_the_spaces_records_until_it_is_done() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let space = azos_sched::shim_space(pt);
    let page = azos_arch::mmu::PAGE_SIZE;
    let va = sys_mmap(0, page as u64, 3, 0, u64::MAX, 0);
    assert!(va > 0);
    let va = va as usize;
    assert!(azos_mm::vmm::handle_demand_fault(space, va).is_ok(), "the page is there");
    *EXEC_SIBLING_SPACE.lock().unwrap() = Some(space);
    EXEC_SIBLING_DONE.store(false, std::sync::atomic::Ordering::SeqCst);
    EXEC_SIBLING_RAN_DURING.store(false, std::sync::atomic::Ordering::SeqCst);
    azos_mm::vmm::shim_set_exec_hook(Some(exec_sibling));
    let flipped = azos_mm::vmm::set_user_range_exec(pt, va, va + page);
    azos_mm::vmm::shim_set_exec_hook(None);
    EXEC_SIBLING_THREAD.lock().unwrap().take().expect("the sibling").join().unwrap();
    assert_eq!(flipped, Ok(1), "a private page flips");
    assert!(
        !EXEC_SIBLING_RAN_DURING.load(std::sync::atomic::Ordering::SeqCst),
        "a sibling recorded a mapping between the flip's look and its flips"
    );
    assert!(EXEC_SIBLING_DONE.load(std::sync::atomic::Ordering::SeqCst), "and gets in after it");
}

/// **Module text is not executable until its digest has matched.**
/// `freeze_user_range` (phase one of `DOMAIN_MODULE_MAP_X`) leaves the page
/// read-only and not executable, which is when the kernel hashes it; only
/// `commit` adds execute; `abort` unmaps and frees it, executed never.
///
/// **Canary.** `exec-freeze-executable-canary`: the freeze leaves the page
/// executable, as a one-phase flip would, and the first assertion goes red.
#[test]
fn module_text_is_not_executable_between_the_freeze_and_the_commit() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let pt = ring3(a, SLOT_A);
    let space = azos_sched::shim_space(pt);
    let page = azos_arch::mmu::PAGE_SIZE;
    let va = sys_mmap(0, 2 * page as u64, 3, 0, u64::MAX, 0);
    assert!(va > 0);
    let va = va as usize;
    for p in [va, va + page] {
        assert!(azos_mm::vmm::handle_demand_fault(space, p).is_ok(), "the page is there");
    }
    let frozen = azos_mm::vmm::freeze_user_range(pt, va, va + page).expect("a private page freezes");
    assert!(!azos_mm::vmm::user_exec_is_set(pt, va), "the frozen page can be executed while it is hashed");
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, va), "the frozen page can still be written");
    assert_eq!(frozen.commit(), 1);
    assert!(azos_mm::vmm::user_exec_is_set(pt, va), "the commit did not add execute");
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, va), "committed text is writable");

    let second = azos_mm::vmm::freeze_user_range(pt, va + page, va + 2 * page).expect("a second page freezes");
    second.abort();
    assert!(!azos_mm::vmm::user_exec_is_set(pt, va + page), "an aborted range was ever executable");
    // Not `translate_user`: the mapping's record outlives the unmap, and that
    // call commits a reserved page afresh (zeroed, never the hashed bytes).
    assert!(azos_mm::vmm::translate_user_readable_nofault(pt, va + page).is_none(), "an aborted range is still mapped");
}

// ── Reclaim of named objects (ATTR_SWAPPABLE) ───────────────────────────────

mod swap_rows {
    use super::*;
    use azos_abi::syscall_nr::{SHM_ATTR_SWAPPABLE, SHM_ATTR_VOLATILE, SHM_CREATE_ATTR_SHIFT};
    use azos_arch::mmu::PAGE_SIZE;
    use azos_ipc::memobj as mo;
    use azos_mm::pager::{self as pg, Ages, DomainReclaim, Victim};
    use azos_mm::vmm::{translate, translate_user};
    use azos_mm::zpool::Reclaimee;

    const SWAPPABLE: u64 = 1 | (SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT);

    include!("swap_revoke_install.rs");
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED || azos_mm::aging::CEILING == 0 {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        assert!(crate::vdso_notify::keyed_shm_word_settle(a, va as u64, at, false), "the settle faults it in");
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED {
            return;
        }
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
        if !azos_mm::zpool::ENABLED || azos_mm::aging::CEILING == 0 {
            return;
        }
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
}

/// **A descriptor a task sends leaves the words only the kernel writes
/// alone:** a badge, `MSG_BADGED` and `MSG_MORE` are refused on a call and on
/// a reply (both go through this check in `ipc_v2::xfers`); `MSG_KEEP` is the
/// sender's own flag. Canary `ipc-send-badge-canary`: the badge passes.
#[test]
fn a_sent_descriptor_sets_no_word_the_kernel_writes() {
    use azos_abi::ipc_msg::{MsgDesc, MSG_BADGED, MSG_KEEP, MSG_MORE, MSG_VERSION};
    let d = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    assert!(sent_desc_kernel_words_clear(&d), "the control");
    assert!(sent_desc_kernel_words_clear(&MsgDesc { flags: MSG_KEEP, ..d }), "MSG_KEEP");
    assert!(!sent_desc_kernel_words_clear(&MsgDesc { badge: 1, ..d }), "a badge");
    assert!(!sent_desc_kernel_words_clear(&MsgDesc { endpoint: 1, ..d }), "an endpoint");
    assert!(!sent_desc_kernel_words_clear(&MsgDesc { flags: MSG_BADGED, ..d }), "MSG_BADGED");
    assert!(!sent_desc_kernel_words_clear(&MsgDesc { flags: MSG_MORE, ..d }), "MSG_MORE");
}

/// **What a sender asks for grows by a flag, and this kernel refuses every flag it does not serve.** So does another
/// major, an older minor and the pad. A later minor alone is served, so it can never be what gives a byte a meaning.
/// Mutant `ipc-unknown-flag-served`.
#[test]
fn new_sender_input_is_refused() {
    use azos_abi::ipc_msg::{MsgDesc, MSG_KEEP, MSG_MAJOR, MSG_MINOR, MSG_MIN_MINOR, MSG_VERSION};
    use azos_abi::version::Header;
    let ok = |d: &MsgDesc| sent_desc_ok(d, 8, 8);
    let d = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    assert!(ok(&d), "the control");
    for bit in 0..32 {
        assert_eq!(ok(&MsgDesc { flags: 1 << bit, ..d }), 1 << bit == MSG_KEEP, "flag bit {bit}");
        if bit < 8 {
            assert!(!ok(&MsgDesc { _pad: 1 << bit, ..d }), "pad bit {bit}");
        }
    }
    let size = core::mem::size_of::<MsgDesc>();
    for major in [0, MSG_MAJOR + 1, u16::MAX] {
        assert!(!ok(&MsgDesc { version: Header::new(major, MSG_MINOR, size), ..d }), "major {major}");
    }
    assert!(!ok(&MsgDesc { version: Header::new(MSG_MAJOR, MSG_MIN_MINOR - 1, size), ..d }), "an older minor");
    assert!(ok(&MsgDesc { version: Header::new(MSG_MAJOR, MSG_MINOR + 1, size), ..d }), "a later minor alone");
}

/// **The words past `n_words` and the entries past `n_caps` are not looked at**, on a send and on an invoke: a call
/// answers the same whatever a sender left there. Mutant `ipc-surplus-words-judged`.
#[test]
fn descriptor_surplus_means_nothing() {
    use azos_abi::ipc_msg::{CapDesc, MsgDesc, MSG_CAPS_MAX, MSG_VERSION, MSG_WORDS_MAX};
    let junk = CapDesc { handle: u64::MAX, mode: 0xFF, _pad: 0xFF, rights: u16::MAX, _pad2: u32::MAX, expiry_ns: u64::MAX };
    for n in 0..MSG_WORDS_MAX {
        let mut d = MsgDesc { version: MSG_VERSION, n_words: n as u8, ..MsgDesc::default() };
        d.words[n..].fill(u64::MAX);
        d.caps = [junk; MSG_CAPS_MAX];
        assert!(sent_desc_ok(&d, 8, 8) && d.well_formed(), "{n} words");
        d.n_caps = 1;
        assert!(!d.well_formed(), "an entry the count names is judged");
    }
}

/// **A handle word with its upper 32 bits set names no handle:** the port
/// wait and a bind's source are `CapStale`, though the low half is a handle
/// the caller holds; the same handles in 32 bits are served. Canary
/// `cap-open-truncates-canary`: the low half is taken and the wait reads
/// the event.
#[test]
fn a_handle_word_past_32_bits_names_no_handle() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let ep = handle(sys_endpoint_create_typed());
    assert_eq!(azos_ipc::port::port_queue_event_ref(r, event(0x33)), Ok(()));
    assert_eq!(sys_port_wait(port | 1 << 32, BUF as u64, u64::MAX), errno(Status::CapStale), "the wait");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_CALLS, ep | 1 << 32, 1, 0), errno(Status::CapStale), "a bind's source");
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT, "the wait in 32 bits");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_CALLS, ep, 1, 0), 0, "the bind in 32 bits");
}

/// One handler of a family, called with the register word of its handle.
struct Row {
    name: &'static str,
    /// The family the handler serves; `NULL` for one that takes a handle of any family.
    ty: CapType,
    grant: fn(u32) -> u64,
    call: fn(u64) -> i64,
    /// The call leaves the handle alone, so it is served in 32 bits after the wide word.
    serves: bool,
}

fn flat<T>(r: Result<T, i64>) -> i64 {
    r.map_or_else(|e| e, |_| 0)
}

fn rows() -> Vec<Row> {
    use azos_abi::invoke::{LOG_TRACE_INFO, NODE_READ};
    use azos_caps::cap::targets::{Domain, File, IoRing, Socket, Thread, Trace};
    fn word<T: CapTarget>(tid: u32, resource: u32) -> u64 {
        let cap = azos_caps::cap_store::grant::<T>(tid, CapPerms::RW, resource).unwrap();
        crate::caps::seal_handle(tid, cap.raw())
    }
    let file: fn(u32) -> u64 = |t| word::<File>(t, 7);
    let socket: fn(u32) -> u64 = |t| {
        azos_net::socket::close_all_for_test();
        word::<Socket>(t, azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, t) as u32)
    };
    let port: fn(u32) -> u64 = |_| handle(sys_port_create_typed());
    let shm: fn(u32) -> u64 = |_| handle(sys_shm_create_typed(1, 0, 0));
    let ring: fn(u32) -> u64 = |t| word::<IoRing>(t, 0);
    let trace: fn(u32) -> u64 = |t| word::<Trace>(t, 0);
    let domain: fn(u32) -> u64 = |t| word::<Domain>(t, 0);
    let thread: fn(u32) -> u64 = |t| word::<Thread>(t, 0);
    let endpoint: fn(u32) -> u64 = |_| handle(sys_endpoint_create_typed());
    let hosted: fn(u32) -> u64 = |t| {
        let cap = azos_ipc::endpoint::kernel_endpoint_cap(t, CapPerms::WRITE, azos_devif::key::TIME, 0);
        crate::caps::seal_handle(t, cap.expect("the time endpoint").raw())
    };
    let row = |name, ty, grant, call, serves| Row { name, ty, grant, call, serves };
    vec![
        row("file fd", ty::FILE, file, |w| flat(file_fd_for(w, CapPerms::READ, NODE_READ)), true),
        row("dir root", ty::FILE, file, |w| flat(dir_root_for(w, CapPerms::READ, NODE_READ, &mut [0; azos_caps::file_cap::TREE_PATH_MAX])), false),
        row("subdir", ty::FILE, file, |w| sys_subdir_typed(w, BUF as u64, CapPerms::READ.bits() as u64), false),
        row("close", ty::FILE, file, sys_close_typed, false),
        row("socket fd", ty::SOCKET, socket, |w| flat(socket_fd_for(w, CapPerms::READ, azos_abi::invoke::NODE_RECV)), false),
        row("port poll", ty::PORT, port, |w| sys_port_poll_typed(w, BUF as u64), true),
        row("port wait", ty::PORT, port, |w| sys_port_wait(w, BUF as u64, 0), false),
        row("port destroy", ty::PORT, port, sys_port_destroy_typed, false),
        row("port bind", ty::PORT, port, |w| sys_port_bind_typed(w, PORT_SRC_STOP, 0, 1, 0), false),
        row("shm acquire", ty::SHM, shm, |w| sys_shm_acquire_typed(w, BUF as u64), false),
        row("shm end drop", ty::SHM, shm, |w| sys_shm_end_drop_typed(w, azos_abi::invoke::SHM_END_READ), false),
        row("shm map", ty::SHM, shm, |w| sys_shm_map_typed(w, 0), false),
        row("shm restore", ty::SHM, shm, sys_shm_restore_typed, false),
        row("shm release", ty::SHM, shm, sys_shm_release_typed, false),
        row("ring submit", ty::IORING, ring, |w| sys_ioring_submit_typed(w, 0, 0), false),
        row("ring destroy", ty::IORING, ring, sys_ioring_destroy_typed, false),
        row("trace", ty::TRACE, trace, |w| crate::trace_ctl::trace_op(w, LOG_TRACE_INFO, 0), false),
        row("domain alert", ty::DOMAIN, domain, |w| flat(crate::domain_cap::resolve_alert(azos_sched::current_task_tid(), w)), false),
        row("thread", ty::THREAD, thread, |w| flat(crate::thread_cap::resolve(azos_sched::current_task_tid(), w)), false),
        row("cap derive", ty::ENDPOINT, endpoint, |w| crate::caps::sys_cap_derive(w, 1, 0, 0, 0), false),
        row("cap revoke", CapType::NULL, endpoint, |w| crate::caps::sys_cap_revoke(w, &mut crate::dispatch::SyscallOut::new()), false),
        row("cap close", ty::ENDPOINT, endpoint, crate::caps::sys_cap_close, false),
        row("cap info", CapType::NULL, endpoint, |w| {
            crate::caps::sys_cap_info(w, azos_abi::syscall_nr::CAP_INFO_QUERY, 0, 0, &mut crate::dispatch::SyscallOut::new())
        }, true),
        row("hosted call", ty::ENDPOINT, hosted, |w| {
            crate::khost::admit_word(azos_devif::key::TIME, azos_sched::current_task_tid(), w, 0).map_or(errno(Status::CapStale), |_| 0)
        }, false),
    ]
}

/// **A handle word with a bit past the handle's width is `CapStale` in every
/// handler that takes one:** the low half is a handle the caller holds, and
/// it stays held and served. Canary `cap-open-truncates-canary`: the decoder
/// takes the low half.
#[test]
fn wide_word_in_every_handler() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    put(BUF, b"a\0");
    for r in rows() {
        let h = (r.grant)(a);
        assert_eq!((r.call)(h | 1 << 32), errno(Status::CapStale), "{}", r.name);
        let live = azos_caps::cap_store::read_table(a, |t| t.peek_raw(crate::caps::open_handle(a, h).expect("a handle"))).flatten();
        assert!(live.is_some(), "{}: the handle is still held", r.name);
        if r.serves {
            assert_ne!((r.call)(h), errno(Status::CapStale), "{}: served in 32 bits", r.name);
        }
    }
}

#[test]
fn foreign_words_in_every_handler() {
    if !azos_limits::CAP_HANDLE_MASK {
        return;
    }
    let _g = serial();
    let a = fresh_tid();
    let b = fresh_tid();
    let _s = Scene::new(&[a, b]);
    let pa = ring3(a, SLOT_A);
    let pb = ring3(b, SLOT_B);
    put(BUF, b"a\0");
    for r in rows() {
        become_task(a, pa);
        let ha = (r.grant)(a);
        become_task(b, pb);
        let hb = (r.grant)(b);
        assert_eq!(crate::caps::open_handle(a, ha), crate::caps::open_handle(b, hb), "{}", r.name);
        assert_ne!(ha, hb, "{}", r.name);
        assert_eq!((r.call)(ha), errno(Status::CapStale), "{}", r.name);
        assert!(azos_caps::cap_store::read_table(b, |t| {
            t.peek_raw(crate::caps::open_handle(b, hb).unwrap()).is_some()
        }).unwrap(), "{}", r.name);
    }
}

/// **A word whose type field names a handler's family, over the slot and
/// generation of a handle of another family the caller holds, is refused by
/// that handler:** the type selects the handler, the slot authorises it, and
/// the slot's own type refuses the mismatch (`CapKind`, or `CapStale`).
/// Canary `handle-forged-type-served`: the slot's type is not compared.
#[test]
fn forged_type_reaches_no_handler() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    put(BUF, b"a\0");
    let rows = rows();
    let mut held_by: Vec<(CapType, CapHandle)> = Vec::new();
    for r in rows.iter().filter(|r| r.ty != CapType::NULL) {
        if !held_by.iter().any(|f| f.0 == r.ty) {
            held_by.push((r.ty, crate::caps::open_handle(a, (r.grant)(a)).expect("a handle")));
        }
    }
    for r in rows.iter().filter(|r| r.ty != CapType::NULL) {
        for &(held_ty, h) in held_by.iter().filter(|f| f.0 != r.ty) {
            let forged = crate::caps::seal_handle(a, CapHandle::pack_checked(r.ty, h.generation(), h.slot()).expect("handle fields fit"));
            let got = (r.call)(forged);
            assert!(
                got == errno(Status::CapKind) || got == errno(Status::CapStale),
                "{} on a {:?} slot with the type {:?}: {got}",
                r.name, held_ty, r.ty
            );
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════
// 575 source 2 with an interval, a clock and a step flag
// ═════════════════════════════════════════════════════════════════════════

/// **A timer's type word carries its clock and its flag, and its fourth word is
/// the interval.** The interval is 0 (once) or at least the machine's minimum;
/// a clock this kernel does not serve is `Unsupported`; the timer bits mean
/// nothing to another source or to a remove, and the interval means nothing to a remove.
/// **Canary.** Drop the minimum from the handler: the one-ns interval binds.
#[test]
fn timer_bind_checks_clock() {
    use azos_abi::syscall_nr::{PORT_TIMER_CLOCK_SHIFT, PORT_TIMER_F_CANCEL_ON_STEP};
    use azos_abi::time::ClockId;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let min_ns = azos_limits::PORT_TIMER_MIN_INTERVAL_US as u64 * 1_000;
    let on = |kind: u8| PORT_SRC_TIMER | (u64::from(kind) << PORT_TIMER_CLOCK_SHIFT);

    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 1, min_ns), 0, "the minimum interval");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 1, min_ns - 1), errno(Status::Invalid), "below it");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, u64::MAX, 1, 0), 0, "0: once");
    assert_eq!(sys_port_bind_typed(port, on(ClockId::KIND_REAL), u64::MAX, 2, min_ns), 0, "REAL");
    assert_eq!(sys_port_bind_typed(port, on(ClockId::KIND_BOOT), u64::MAX, 3, 0), 0, "BOOT");
    assert_eq!(
        sys_port_bind_typed(port, on(ClockId::KIND_REAL) | PORT_TIMER_F_CANCEL_ON_STEP, u64::MAX, 4, 0),
        0,
        "REAL with cancel on a step",
    );
    for reserved in [ClockId::KIND_TAI, ClockId::KIND_TSC_RAW, ClockId::KIND_RETIRED, ClockId::KIND_VCPU, 0xEE] {
        assert_eq!(sys_port_bind_typed(port, on(reserved), u64::MAX, 5, 0), errno(Status::Unsupported), "clock kind {reserved}");
    }
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_RING | PORT_TIMER_F_CANCEL_ON_STEP, 0, 6, 0), errno(Status::Invalid), "a flag of the timer on a ring");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_CALLS | (1 << PORT_TIMER_CLOCK_SHIFT), 0, 6, 0), errno(Status::Invalid), "a clock on a ring");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_RING, 0, 6, min_ns), errno(Status::Invalid), "an interval on a ring");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER | PORT_BIND_F_REMOVE | PORT_TIMER_F_CANCEL_ON_STEP, 0, 1, 0), errno(Status::Invalid), "a flag on a remove");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER | PORT_BIND_F_REMOVE, 0, 1, min_ns), errno(Status::Invalid), "an interval on a remove");
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER | PORT_BIND_F_REMOVE, 0, 1, 0), 0, "remove by key");
}

/// **A periodic timer through the typed call is one wait per period:** after
/// the first event the next is already armed, with the count of periods in its code.
/// **Canary** `port-timer-drift-canary` (ipc): the second deadline slides.
#[test]
fn a_typed_periodic_timer_rearms() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let period = (azos_limits::PORT_TIMER_MIN_INTERVAL_US as u64).max(1_000) * 1_000;
    azos_drv_irqchip::clint::set_time(ticks(1));
    assert_eq!(sys_port_bind_typed(port, PORT_SRC_TIMER, period, 0x31, period), 0);
    azos_sched::shim_set_block_hook(Some(Box::new(|reason| match reason {
        WaitReason::Timer(t) => azos_drv_irqchip::clint::set_time(t),
        other => panic!("blocked on {other:?}"),
    })));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT);
    assert_eq!((event_at_buf().0, code_at_buf()), (0x31, 1));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX), EVENT);
    assert_eq!(azos_sched::shim_take_blocks(), vec![WaitReason::Timer(ticks(period)), WaitReason::Timer(ticks(2 * period))], "the second deadline is first + period");
    assert_eq!((event_at_buf().0, code_at_buf()), (0x31, 1));
    azos_sched::shim_set_block_hook(None);
}

/// **A step of the wall clock reaches a port timer bound to cancel on it:** the
/// discipline's step ends the timer with one `PORT_EVENT_TIMER_CANCELLED` event.
/// **Canary.** Drop the `wall_stepped` call from the clock's `finish` and `seed_wall`: the wait reads nothing.
#[test]
fn wall_step_cancels_port_timer() {
    use azos_abi::syscall_nr::{PORT_EVENT_TIMER_CANCELLED, PORT_TIMER_CLOCK_SHIFT, PORT_TIMER_F_CANCEL_ON_STEP};
    use azos_abi::time::ClockId;
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    crate::clock::__clock_reset_for_tests();
    let port = handle(sys_port_create_typed());
    let word = PORT_SRC_TIMER | (u64::from(ClockId::KIND_REAL) << PORT_TIMER_CLOCK_SHIFT) | PORT_TIMER_F_CANCEL_ON_STEP;
    assert_eq!(sys_port_bind_typed(port, word, u64::MAX - 1, 0x51, 0), 0);
    assert_eq!(sys_port_wait(port, BUF as u64, 0), 0, "nothing before the step");
    assert!(crate::clock::seed_wall(1_789_257_600));
    assert_eq!(sys_port_wait(port, BUF as u64, 0), EVENT);
    assert_eq!(event_at_buf(), (0x51, PORT_EVENT_TIMER_CANCELLED, 0));
    assert_eq!(sys_port_wait(port, BUF as u64, 0), 0, "one event, and the timer is gone");
}
