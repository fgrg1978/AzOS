// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Typed `Cap<Shm>` over the object table, and the [`Host`] that reaches the scheduler and the capability store.

use crate::cap::objref;
use crate::cap::{CapError, CapType};
use crate::memobj_core::*;

struct Up;

impl Host for Up {
    fn domain_of(&self, tid: u32) -> Option<u32> {
        azos_sched::tid_domain(tid)
    }
    fn objects_of(&self, key: u32) -> u64 {
        azos_sched::domain::objects_of(key)
    }
    fn charge(&self, key: u32, pages: u32) -> bool {
        azos_sched::mm_charge_domain(key, pages)
    }
    fn discharge(&self, key: u32, pages: u32) {
        azos_sched::mm_discharge_domain(key, pages)
    }
    fn meta_charge(&self, key: u32, bytes: u64) -> bool {
        crate::cap_store::kmem_charge(key, crate::cap_store::KMEM_MEMOBJ_META, bytes)
    }
    fn meta_discharge(&self, key: u32, bytes: u64) {
        crate::cap_store::kmem_discharge(key, crate::cap_store::KMEM_MEMOBJ_META, bytes)
    }
    fn charge_restore(&self, key: u32) {
        azos_sched::mm_charge_restore_domain(key)
    }
    fn borrow(&self, key: u32, pages: u32) -> bool {
        azos_sched::domain::borrow(key, pages)
    }
    fn borrow_end(&self, key: u32, pages: u32) {
        azos_sched::domain::borrow_end(key, pages)
    }
    fn task_charge(&self, pages: u32) -> bool {
        azos_sched::mm_charge(pages)
    }
    fn task_discharge(&self, pages: u32) {
        azos_sched::mm_discharge(pages)
    }
    fn domain_shared(&self, tid: u32) -> bool {
        azos_sched::domain_shared(tid)
    }
    fn domain_live(&self, key: u32) -> bool {
        azos_sched::domain::live(key) != 0
    }
    fn space_root(&self, tid: u32) -> usize {
        azos_sched::task_space_root(tid)
    }
    fn exit_ends_space(&self, tid: u32) -> bool {
        azos_sched::group::proc_tid(tid) == tid
    }
    fn wake_shared(&self, obj: u32, offset: u32) {
        let _ = azos_sched::futex::wake_key(azos_sched::futex::Key::Shared { obj, offset }, u32::MAX);
        crate::port::port_ring_doorbell(obj, offset);
    }
    fn sweep_slot(&self, slot: u32) {
        objref::sweep_index(crate::cap::ty::SHM, slot);
    }
    fn current_domain(&self) -> u32 {
        crate::cap_store::domain_key_of(azos_sched::current_proc_tid())
    }
    /// A live real-time task in the Domain, or a locked Domain, pins what the Domain holds.
    fn pins_memory(&self, key: u32) -> Option<u32> {
        azos_sched::domain_pinning_task(key)
    }
}

static UP: Up = Up;
static HOST_BOX: HostBox = HostBox(&UP);

/// Hand the object table its scheduler and capability store. Boot, before the first object.
pub fn install_host() {
    set_host(&HOST_BOX);
}

/// `READ` and `MAP` are required. A kernel read is not a ring-3 window: `MAP` is the right to have one. `WRITE` decides the writable bit of a read-write object. Any other refusal is the map's.
pub fn memobj_resolve_map(
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::Shm>,
    op: u16,
) -> Result<MapGrant, MemObjError> {
    let r = table.get_op(cap, crate::cap::CapPerms::READ.union(crate::cap::CapPerms::MAP), op)?;
    let desc = memobj_describe_ref(r)?;
    // A purged object has no frame to map: say so, not "not reachable".
    if desc.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    let writable = if desc.perms == MemPerms::ReadWrite {
        let (_, rights, _) = table.peek_raw(cap.raw()).ok_or(CapError::Stale)?;
        if rights.contains(crate::cap::CapPerms::WRITE) {
            if crate::cap::degraded_active() {
                return Err(MemObjError::Cap(CapError::Contained));
            }
            true
        } else {
            cfg!(feature = "memobj-share-no-narrow-canary")
        }
    } else {
        false
    };
    Ok(MapGrant { r, desc, writable })
}

/// The object half of a capability MOVE: [`crate::cap_store::MoveHook`] for `Cap<Shm>`.
pub fn memobj_moved(entries: &[(CapType, u32)], from_tid: u32, to_tid: u32, asked: bool) -> Result<(), CapError> {
    let objects = entries.iter().filter_map(|&(kind, r)| (kind == crate::cap::ty::SHM).then_some(r));
    memobj_moved_shm(objects, from_tid, to_tid, asked)
}

fn cap_perms_for(perms: MemPerms) -> crate::cap::CapPerms {
    use crate::cap::CapPerms;
    let access = match perms {
        MemPerms::ReadOnly => CapPerms::READ,
        MemPerms::ReadWrite => CapPerms::RW,
    };
    access.union(CapPerms::MAP).union(CapPerms::DELEGATE)
}

/// A region of `page_count` pages and a `Cap<Shm>` in `tid`'s table. On cap-table exhaustion the region is released.
pub fn memobj_create_cap(
    tid: u32,
    page_count: usize,
    spec: &MemSpec,
) -> Result<crate::cap::Cap<crate::cap::targets::Shm>, MemObjError> {
    let r = memobj_create_spec(tid, page_count, spec)?;
    // A POSIX pipe starts with one reader and one writer, both the creator's. A region that is no pipe ignores the record.
    pipe_creator_ends(tid, r);
    let perms = spec.perms;
    // Packed `(index, generation)`. `MAP` and `DELEGATE`: the creator maps the region and may hand it on.
    match objref::grant_packed::<crate::cap::targets::Shm>(tid, cap_perms_for(perms), r) {
        Some(cap) => Ok(cap),
        None => {
            // One reference was booked against `tid`, so one release frees the pages. Nothing is mapped yet, so the live-mapping refusal cannot fire.
            let _ = memobj_release_ref(tid, r);
            Err(MemObjError::Full)
        }
    }
}

/// COW snapshot of `src` (`READ`), owned by `tid` and charged to its Domain. `page_count` is 0 or the source's page count (`BadArg` otherwise).
pub fn memobj_clone_cap(
    tid: u32,
    src: crate::cap::Cap<crate::cap::targets::Shm>,
    perms: MemPerms,
    page_count: usize,
) -> Result<crate::cap::Cap<crate::cap::targets::Shm>, MemObjError> {
    let r = crate::cap_store::get(tid, src, crate::cap::CapPerms::READ)?;
    if page_count != 0 && page_count != memobj_describe_ref(r)?.page_count {
        return Err(MemObjError::BadArg);
    }
    let nr = memobj_clone(tid, r, tid, perms)?;
    match objref::grant_packed::<crate::cap::targets::Shm>(tid, cap_perms_for(perms), nr) {
        Some(cap) => Ok(cap),
        None => {
            let _ = memobj_release_ref(tid, nr);
            Err(MemObjError::Full)
        }
    }
}

/// Bump `tid`'s reference (`READ`). Returns `(page_count, perms)`. `tid` must own the table: the reference is booked against it. Generation is compared under that lock. A freed or reused region answers `Stale`.
pub fn memobj_acquire_cap(
    tid: u32,
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::Shm>,
    op: u16,
) -> Result<(usize, MemPerms), MemObjError> {
    let r = table.get_op(cap, crate::cap::CapPerms::READ, op)?;
    memobj_acquire_ref(tid, r)
}

/// Give back every reference `tid` holds except a pinned one, and delete the slot. A share made from it stays. Delete is not revoke. `Closed` while `tid` still has a mapping. The slot is deleted on every answer.
/// Shm ids are first-free-slot, and `CapTable::get` checks only the cap-table slot's generation, which a teardown does not touch. A live cap after the reference is given up names the next region at that id.
// `inline`: a kernel where nothing calls it carries no copy of it.
#[inline]
pub fn memobj_release_cap(
    tid: u32,
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::Shm>,
) -> Result<(), MemObjError> {
    let op = azos_abi::invoke::op(azos_abi::cap::CapKind::MemObj, azos_abi::invoke::CLASS_CTL, 0);
    let r = table.get_op(cap, crate::cap::CapPerms::READ, op)?;
    let released = memobj_release_holder_ref(tid, r);
    table.delete(cap);
    released
}

#[cfg(test)]
mod map_tests {
    use super::*;
    use crate::cap::{caveat, Cap, CapExt, CapPerms, Caveat, Caveats, Warrant};
    use crate::cap_store;

    #[test]
    fn one_use_maps_once() {
        let _g = crate::harness::serial();
        let tid = 21;
        install_host();
        __memobj_reset_for_tests();
        cap_store::reset(tid);
        let r = memobj_create_spec(tid, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        cap_store::with_table(tid, |t| {
            for (access, writable) in [(CapPerms::RW, true), (CapPerms::READ, false)] {
                let caveats = Caveats::NONE.with(Caveat::new(caveat::QUOTA, 1)).unwrap();
                let h = t.grant_warranted(crate::cap::ty::SHM, access.union(CapPerms::MAP), r,
                    CapExt::NONE, Warrant { caveats, ..Warrant::ROOT }).unwrap();
                let resolve = || memobj_resolve_map(t, Cap::from_raw(h), azos_abi::invoke::MEMOBJ_ACQUIRE);
                assert_eq!(resolve().map(|g| g.writable), Ok(writable));
                assert_eq!(resolve().err(), Some(MemObjError::Cap(CapError::Revoked)));
            }
        }).unwrap();
    }
}
