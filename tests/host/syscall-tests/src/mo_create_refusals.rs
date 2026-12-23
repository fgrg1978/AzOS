// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `SYS_MO_CREATE` says which limit refused it: the Domain's, a table's or the allocator's.

use azos_abi::syscall_nr::{SHM_CREATE_CLONE, SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG};
use azos_ipc::memobj::{memobj_create_ref, MemPerms, MAX_MEMOBJS, MAX_MEMOBJS_PER_DOMAIN};
use azos_mm::pmm;

const CONTIG: u64 = 1 | (SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT);

/// Every free frame of the arena, given back when dropped.
struct Hoard(Vec<azos_mm::addr::PhysAddr>);

impl Hoard {
    fn all() -> Hoard {
        Hoard(std::iter::from_fn(|| pmm::alloc_page().ok()).collect())
    }

    /// Give back every other frame by address: room, and no two free frames side by side.
    fn leave_holes(&mut self) {
        self.0.sort_by_key(|p| p.as_usize());
        let (holes, kept): (Vec<_>, Vec<_>) = self.0.drain(..).partition(|p| p.as_usize() / azos_arch::mmu::PAGE_SIZE % 2 == 0);
        self.0 = kept;
        holes.into_iter().for_each(pmm::free_page);
    }
}

impl Drop for Hoard {
    fn drop(&mut self) {
        self.0.drain(..).for_each(pmm::free_page);
    }
}

/// Billing hooks that refuse kernel memory, and the ones that bill nothing when dropped.
struct NoKernelMemory;

impl NoKernelMemory {
    fn new() -> NoKernelMemory {
        azos_caps::cap_store::set_kmem_hooks(|_, class, _| class != azos_caps::cap_store::KMEM_MEMOBJ_META, |_, _, _| {});
        NoKernelMemory
    }
}

impl Drop for NoKernelMemory {
    fn drop(&mut self) {
        azos_caps::cap_store::set_kmem_hooks(|_, _, _| true, |_, _, _| {});
    }
}

/// **A refused create names the limit it met.** The Domain's own limits (its
/// page budget, its kernel memory, its share of objects) are `Quota`; the
/// machine's object table is `TableFull`; the allocator, with no frame or with
/// no run of the length, is `NoMemory`. A clone answers the same, no refusal
/// keeps a frame, and the call works again once the limit is gone.
///
/// **Canary** `memobj-refusals-alike-canary`: each reads `NoMemory`.
#[test]
fn refused_create_names_the_limit() {
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let _pt_b = ring3(b, SLOT_B);
    let _pt_a = ring3(a, SLOT_A);
    let src = handle(sys_shm_create_typed(2, 1, 0));
    let clone = || sys_shm_create_typed(0, 1 | SHM_CREATE_CLONE, src);
    let held = azos_mm::shim_pages_in_use();

    azos_sched::shim_set_page_limit(1);
    assert_eq!(sys_shm_create_typed(2, 1, 0), errno(Status::Quota), "past the page budget");
    assert_eq!(sys_shm_create_typed(2, CONTIG, 0), errno(Status::Quota), "a contiguous one too");
    assert_eq!(clone(), errno(Status::Quota), "and a clone");
    azos_sched::shim_set_page_limit(0);
    {
        let _k = NoKernelMemory::new();
        assert_eq!(sys_shm_create_typed(1, 1, 0), errno(Status::Quota), "past the kernel memory");
    }
    assert_eq!(azos_mm::shim_pages_in_use(), held, "a refusal keeps no frame");

    {
        let mut hoard = Hoard::all();
        assert_eq!(sys_shm_create_typed(1, 1, 0), errno(Status::NoMemory), "no free frame");
        hoard.leave_holes();
        assert_eq!(sys_shm_create_typed(2, CONTIG, 0), errno(Status::NoMemory), "no run of two");
        let two = handle(sys_shm_create_typed(2, 1, 0));
        assert_eq!(sys_shm_release_typed(two), 0);
    }

    // `src` is one of A's share.
    let mine: Vec<u64> = (1..MAX_MEMOBJS_PER_DOMAIN).map(|_| handle(sys_shm_create_typed(1, 1, 0))).collect();
    assert_eq!(sys_shm_create_typed(1, 1, 0), errno(Status::Quota), "past the Domain's share of objects");
    assert_eq!(clone(), errno(Status::Quota), "a clone is an object");
    for h in mine {
        assert_eq!(sys_shm_release_typed(h), 0);
    }

    // B takes its share and the kernel the rest: A holds one object and the table is full.
    let others = (0..MAX_MEMOBJS_PER_DOMAIN).filter(|_| memobj_create_ref(b, 1, MemPerms::ReadWrite).is_some()).count();
    assert_eq!(others, MAX_MEMOBJS_PER_DOMAIN);
    let kernels: Vec<u32> = std::iter::from_fn(|| memobj_create_ref(azos_ipc::memobj::MEMOBJ_KERNEL_OWNER, 1, MemPerms::ReadWrite)).collect();
    assert!(kernels.len() < MAX_MEMOBJS, "the kernel's share is bounded by the table");
    assert_eq!(sys_shm_create_typed(1, 1, 0), errno(Status::TableFull), "the machine's table is full");
    assert_eq!(clone(), errno(Status::TableFull), "for a clone too");
    for r in kernels {
        assert_eq!(azos_ipc::memobj::memobj_release_ref(azos_ipc::memobj::MEMOBJ_KERNEL_OWNER, r), Ok(()));
    }
    let again = handle(sys_shm_create_typed(1, 1, 0));
    assert_eq!(sys_shm_release_typed(again), 0, "and it works once a slot is free");
}
