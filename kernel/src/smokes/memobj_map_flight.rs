// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each clone's byte is watched across two stores, so the check holds at any relative hart speed.
//! **Canary** `memobj-map-unrecorded-canary`: a clone does not see the map in flight, shares the frame and the byte moves: `not ok`; so does `memobj_fork_inherit_books_the_parents_access_and_a_clone_copies`, whose child is booked as building.
//! **Canary** `memobj-inherit-unmarked-canary`: the clone shares the frame under the child's writable leaf: `not ok`.

use azos_ipc::memobj::{
    memobj_acquire_ref, memobj_clone, memobj_cow_break_all, memobj_create_ref, memobj_describe_ref, memobj_inherit_ref,
    memobj_map_begin_ref, memobj_map_commit_ref, memobj_note_mapping_ref, memobj_page_phys_ref, memobj_protect_ref,
    memobj_release_ref, memobj_take_mapping_ref, memobj_unmap_begin_ref, memobj_unmap_end_ref, ChildLeaves, MapAccess,
    MemObjError, MemPerms,
};
use azos_mm::aspace::{self, SpaceRef};
use azos_mm::vmm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

const CLONES: u32 = 300;
/// Far from kernel mappings (the `tlb_probe` choice): aarch64 QEMU virt 0x4000_0000 is in the kernel's RAM map, and x86_64 PML4 slot 0 is the kernel's.
#[cfg(not(target_arch = "x86_64"))]
const VA: usize = 0x20_0000_0000;
#[cfg(target_arch = "x86_64")]
const VA: usize = 0x80_0000_0000;

static OBJECT: AtomicU32 = AtomicU32::new(0);
static STORES: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static WRITER_DONE: AtomicBool = AtomicBool::new(false);
/// Where the mapper stands with its leaves in flight until the cloner has met it there: 1 while it maps, 2 while it unmaps.
static AT: AtomicU32 = AtomicU32::new(0);
static MET: AtomicU32 = AtomicU32::new(0);

fn byte_at(phys: usize) -> &'static AtomicU8 {
    // SAFETY: a live frame of an object this task holds; the direct map covers it.
    unsafe { &*(azos_mm::addr::phys_to_virt(phys) as *const AtomicU8) }
}

fn store_a_while(byte: &AtomicU8, seq: &mut u8) {
    for _ in 0..8 {
        *seq = seq.wrapping_add(1);
        byte.store(*seq, Ordering::Relaxed);
        STORES.fetch_add(1, Ordering::Relaxed);
        core::hint::spin_loop();
    }
}

/// A clone lands in a map in flight by chance only, so the first two are waited for.
fn stand(place: u32, byte: &AtomicU8, seq: &mut u8) {
    if MET.load(Ordering::Acquire) + 1 != place {
        return;
    }
    AT.store(place, Ordering::Release);
    while MET.load(Ordering::Acquire) < place && !STOP.load(Ordering::Acquire) {
        store_a_while(byte, seq);
    }
}

fn writer(_: usize) {
    let me = azos_sched::current_task_tid();
    let r = OBJECT.load(Ordering::Acquire);
    // The space the record names: an empty table, never walked.
    let Some(space) = vmm::create_pagetable().ok().and_then(aspace::create) else {
        WRITER_DONE.store(true, Ordering::Release);
        return;
    };
    let _ = memobj_acquire_ref(me, r);
    let mut seq = 0u8;
    while !STOP.load(Ordering::Acquire) {
        let mut pages = [0usize; 1];
        match memobj_map_begin_ref(me, r, true, &mut pages) {
            Ok(()) => {}
            Err(MemObjError::Busy) => {
                let _ = memobj_cow_break_all(r);
                continue;
            }
            Err(_) => break,
        }
        // The frame the map read: a break cannot move it under a map in flight.
        let byte = byte_at(pages[0]);
        stand(1, byte, &mut seq);
        store_a_while(byte, &mut seq);
        let _ = memobj_map_commit_ref(me, r, space, VA, 1, MapAccess::RW);
        store_a_while(byte, &mut seq);
        let _ = memobj_unmap_begin_ref(me, r);
        stand(2, byte, &mut seq);
        store_a_while(byte, &mut seq);
        memobj_unmap_end_ref(me, r);
        // Out of every map: a clone may share now, and the next map breaks it.
        for _ in 0..64 {
            core::hint::spin_loop();
        }
    }
    let _ = memobj_release_ref(me, r);
    aspace::destroy(space);
    WRITER_DONE.store(true, Ordering::Release);
}

/// Takes a clone and watches its byte across two stores. `true`: the clone has frames of its own.
fn clone_holds_still(me: u32, r: u32) -> Result<bool, &'static str> {
    let c = memobj_clone(me, r, me, MemPerms::ReadOnly).map_err(|_| "a clone failed")?;
    let copied = memobj_describe_ref(c).is_ok_and(|d| d.cow_shared == 0);
    let still = match memobj_page_phys_ref(c, 0) {
        Ok(Some(phys)) => {
            let byte = byte_at(phys);
            let seen = byte.load(Ordering::Relaxed);
            let from = STORES.load(Ordering::Relaxed);
            crate::ktest::wait("the mapper stopped storing", || {
                byte.load(Ordering::Relaxed) != seen || STORES.load(Ordering::Relaxed).wrapping_sub(from) >= 2
            })
            .and_then(|()| if byte.load(Ordering::Relaxed) == seen { Ok(()) } else { Err("a snapshot changed under a mapper's stores") })
        }
        _ => Err("a clone has no frame"),
    };
    let _ = memobj_release_ref(me, c);
    still.map(|()| copied)
}

fn clones_hold_still(me: u32, r: u32) -> Result<(), &'static str> {
    for place in 1..=2 {
        crate::ktest::wait("the mapper never stood in a map", || AT.load(Ordering::Acquire) == place)?;
        if !clone_holds_still(me, r)? {
            return Err("a clone shared a frame with a map in flight");
        }
        MET.store(place, Ordering::Release);
    }
    for _ in 0..CLONES {
        clone_holds_still(me, r)?;
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn memobj_clone_stays_a_snapshot_against_maps_in_flight() {
        let cpus = azos_percpu::nr_cpu_ids();
        if cpus < 2 {
            return azos_ktest::skip!("needs 2 CPUs (the cloner and the mapper)");
        }
        let me = azos_sched::current_task_tid();
        let Some(r) = memobj_create_ref(me, 1, MemPerms::ReadWrite) else {
            return Err("no object");
        };
        OBJECT.store(r, Ordering::Release);
        for n in [&STORES, &AT, &MET] {
            n.store(0, Ordering::Release);
        }
        for f in [&STOP, &WRITER_DONE] {
            f.store(false, Ordering::Release);
        }
        azos_sched::task_create_affinity("mo-flight", writer, 0, azos_sched::DEFAULT_PRIORITY, (cpus - 1) as i8);
        let result = clones_hold_still(me, r);
        STOP.store(true, Ordering::Release);
        let ended = crate::ktest::wait("the mapper never ended", || WRITER_DONE.load(Ordering::Acquire));
        let _ = memobj_release_ref(me, r);
        result.and(ended)
    }
}

/// Holder of the fork child: a kernel task of its own Domain, alive until the test is done.
static CHILD_TID: AtomicU32 = AtomicU32::new(0);
static CHILD_GO: AtomicBool = AtomicBool::new(false);

fn child(_: usize) {
    CHILD_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !CHILD_GO.load(Ordering::Acquire) {
        azos_sched::task_yield();
    }
}

fn parent_and_child(frame: usize) -> Option<(SpaceRef, SpaceRef)> {
    if vmm::va_is_kernel_mapped(VA) {
        return None;
    }
    let parent = vmm::create_pagetable().ok()?;
    let Ok(child) = vmm::create_pagetable() else {
        vmm::destroy_user_pagetable(parent);
        return None;
    };
    let spaces = (aspace::create(parent), aspace::create(child));
    match spaces {
        (Some(p), Some(c)) if vmm::map(parent, VA, frame, azos_arch::PagePerms::USER_RW).is_ok() => Some((p, c)),
        _ => {
            for (s, root) in [(spaces.0, parent), (spaces.1, child)] {
                match s {
                    Some(s) => drop(aspace::destroy(s)),
                    None => drop(vmm::destroy_user_pagetable(root)),
                }
            }
            None
        }
    }
}

/// The child's leaves, and the race while they are copied: the parent's access flips and a clone is taken.
struct RacedLeaves {
    leaves: azos_mm::cow::ForkLeaves,
    parent: u32,
    r: u32,
    copied_write: bool,
    clone_shared: bool,
}

impl ChildLeaves for RacedLeaves {
    fn copy(&mut self) -> bool {
        if !self.leaves.copy() {
            return false;
        }
        self.copied_write = vmm::user_write_would_be_permitted(self.leaves.child_pt, VA);
        let _ = memobj_protect_ref(self.parent, self.r, !self.copied_write);
        if let Ok(c) = memobj_clone(self.parent, self.r, self.parent, MemPerms::ReadOnly) {
            self.clone_shared = memobj_describe_ref(self.r).map_or(true, |d| d.cow_shared != 0);
            let _ = memobj_release_ref(self.parent, c);
        }
        true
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

fn inherit_once(parent: u32, child: u32, r: u32, parent_space: SpaceRef, child_space: SpaceRef) -> Result<MapAccess, &'static str> {
    let (parent_pt, child_pt) = (parent_space.root(), child_space.root());
    let mut leaves = RacedLeaves {
        leaves: azos_mm::cow::ForkLeaves { parent_pt, child_pt, va: VA, pages: 1, sparse: false },
        parent,
        r,
        copied_write: false,
        clone_shared: false,
    };
    let access = memobj_inherit_ref(parent, child, r, child_space, VA, 1, &mut leaves).map_err(|_| "the child was not booked")?;
    if leaves.clone_shared && leaves.copied_write {
        return Err("a clone shared the frame under the child's writable leaf");
    }
    if access.write == leaves.copied_write {
        return Err("the booking took the copied leaf's access, not the parent's");
    }
    if vmm::user_write_would_be_permitted(child_pt, VA) != access.write {
        return Err("the child's leaf and its record disagree");
    }
    Ok(access)
}

azos_ktest::ktest_late! {
    fn memobj_fork_inherit_books_the_parents_access_and_a_clone_copies() {
        let me = azos_sched::current_task_tid();
        CHILD_GO.store(false, Ordering::Release);
        CHILD_TID.store(0, Ordering::Release);
        azos_sched::task_create("mo-child", child, 0, azos_sched::DEFAULT_PRIORITY);
        crate::ktest::wait("the child task never ran", || CHILD_TID.load(Ordering::Acquire) != 0)?;
        let kid = CHILD_TID.load(Ordering::Acquire);
        let result = fork_inherit(me, kid);
        CHILD_GO.store(true, Ordering::Release);
        result
    }
}

fn fork_inherit(me: u32, kid: u32) -> Result<(), &'static str> {
    let Some(r) = memobj_create_ref(me, 1, MemPerms::ReadWrite) else {
        return Err("no object");
    };
    let Ok(Some(frame)) = memobj_page_phys_ref(r, 0) else {
        let _ = memobj_release_ref(me, r);
        return Err("the object has no frame");
    };
    let Some((parent_space, child_space)) = parent_and_child(frame) else {
        let _ = memobj_release_ref(me, r);
        return Err("no page tables");
    };
    let (parent_pt, child_pt) = (parent_space.root(), child_space.root());
    let mut result = Ok(());
    if memobj_note_mapping_ref(me, r, parent_space, VA, 1, MapAccess::RW) != Ok(true) || memobj_acquire_ref(kid, r).is_err() {
        result = Err("the parent's mapping was not booked");
    }
    // Writable leaves copied and the parent read-only by the booking, then the reverse.
    for _ in 0..2 {
        if result.is_err() {
            break;
        }
        result = inherit_once(me, kid, r, parent_space, child_space).map(|_| ());
        if memobj_unmap_begin_ref(kid, r).is_ok() {
            vmm::unmap(child_pt, VA);
            memobj_unmap_end_ref(kid, r);
        }
    }
    let _ = memobj_release_ref(kid, r);
    let _ = memobj_take_mapping_ref(me, r);
    vmm::unmap(parent_pt, VA);
    aspace::destroy(parent_space);
    aspace::destroy(child_space);
    let _ = memobj_release_ref(me, r);
    result
}
