// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds an object: a MOVE, a Domain rekeyed to another, a capability swept.

use super::*;

/// Does the Domain `from` hold a reference to an object the Domain `to` holds
/// too? A live-update swap asks before its successor (`from`) joins the old
/// server's Domain (`to`): such a pair of holder rows cannot become one (each
/// may record a mapping, each may count pipe ends), so the swap is refused.
#[cfg(feature = "driver-swap")]
pub fn memobj_domains_share(from: u32, to: u32) -> bool {
    domains_share(&MEMOBJS.lock(), from, to)
}

#[cfg(feature = "driver-swap")]
fn domains_share(regions: &MemObjTable, from: u32, to: u32) -> bool {
    regions.iter().filter(|r| r.active).any(|r| {
        let holds = |k: u32| r.holders.iter().any(|h| h.refs > 0 && h.key == k);
        holds(from) && holds(to)
    })
}

/// Metadata bytes to move. Task adoption carries the resident page bill.
#[cfg(feature = "driver-swap")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RekeyBill {
    pub meta: u64,
}

#[cfg(feature = "driver-swap")]
fn bill_row(r: &MemObj, from: u32) -> RekeyBill {
    RekeyBill { meta: if r.meta_key == from { meta_bytes(r.page_count) } else { 0 } }
}

#[cfg(feature = "driver-swap")]
fn bill_charge(to: u32, b: RekeyBill) -> bool {
    b.meta == 0 || host().meta_charge(to, b.meta)
}

#[cfg(feature = "driver-swap")]
fn bill_discharge(key: u32, b: RekeyBill) {
    if b.meta != 0 {
        host().meta_discharge(key, b.meta);
    }
}

#[cfg(feature = "driver-swap")]
fn rekey_bill(regions: &MemObjTable, from: u32) -> RekeyBill {
    RekeyBill { meta: regions.iter().filter(|r| r.active).map(|r| bill_row(r, from).meta).sum() }
}

/// Reserve metadata in the joined Domain before a swap. A refusal charges nothing.
/// No spinlock held: a refusal may flush its record.
#[cfg(feature = "driver-swap")]
pub fn memobj_rekey_reserve(from: u32, to: u32) -> Option<RekeyBill> {
    if from == to || from == 0 || to == 0 {
        return Some(RekeyBill::default());
    }
    let bill = rekey_bill(&MEMOBJS.lock(), from);
    bill_charge(to, bill).then_some(bill)
}

/// Give back a [`memobj_rekey_reserve`] the swap did not use.
#[cfg(feature = "driver-swap")]
pub fn memobj_rekey_release(to: u32, held: RekeyBill) {
    bill_discharge(to, held);
}

/// Settle the metadata bill before adopting the Domain and changing object rows.
/// `adopt` carries the pages and must take no MemObj lock or issue a durable record.
/// On refusal the entire reserve is released and no rows change.
///
/// Canary `memobj-rekey-skipped-canary`: nothing is moved.
#[cfg(feature = "driver-swap")]
pub fn memobj_rekey(from: u32, to: u32, mut held: RekeyBill, adopt: impl FnOnce() -> bool) -> bool {
    if from == to || from == 0 || to == 0 {
        memobj_rekey_release(to, held);
        return false;
    }
    for attempt in 0..=2 {
        let mut regions = MEMOBJS.lock();
        let moved = rekey_bill(&regions, from);
        if moved.meta > held.meta {
            drop(regions);
            let extra = RekeyBill { meta: moved.meta - held.meta };
            if attempt == 2 || !bill_charge(to, extra) {
                break;
            }
            held.meta += extra.meta;
            continue;
        }
        if domains_share(&regions, from, to) || !adopt() {
            break;
        }
        if cfg!(feature = "memobj-rekey-skipped-canary") {
            return true;
        }
        for r in regions.iter_mut().filter(|r| r.active) {
            if r.owner_key == from {
                set_owner(r, to);
            }
            if r.charge_key == from {
                r.charge_key = to;
            }
            if r.meta_key == from {
                r.meta_key = to;
            }
            for h in r.holders.iter_mut().filter(|h| h.refs > 0 && h.key == from) {
                h.key = to;
            }
        }
        // Cached answers name the old key.
        regions.map_epoch += 1;
        drop(regions);
        bill_discharge(from, moved);
        bill_discharge(to, RekeyBill { meta: held.meta - moved.meta });
        return true;
    }
    memobj_rekey_release(to, held);
    false
}

/// The lease of a file mapping ended: the mapping of `r` that Domain `key` has at `va` under `lease` is unmapped and its reference goes.
/// The caller read `va` under no lock of the space: another mapping may have the address by now, under a lease of its own.
///
/// Mutant `lease-revoke-by-address`: whatever mapping of the file is there goes.
pub fn memobj_revoke_mapping_ref(key: u32, r: u32, va: usize, lease: u32) {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return };
    let region = &mut regions[i];
    let Some(hi) = region.holders.iter().position(|h| h.is_mapped() && h.key == key && h.map_va == va && h.map_lease == lease) else { return };
    let freed = revoke_row_locked(region, hi);
    drop(regions);
    if let Some(f) = freed {
        f.free();
    }
}

/// Unmap what holder `hi` records and return its references, but a pinned one. The PTEs go under the table lock: the root is
/// live, and no reference returns while they exist.
fn revoke_row_locked(region: &mut MemObj, hi: usize) -> Option<Reclaim> {
    if region.holders[hi].is_mapped() {
        let e = take_ended_locked(region, hi);
        let written = unmap_range_written(e.root, e.va, e.pages);
        mark_ended_locked(region, &e, written);
        note_stale();
    }
    region.holders[hi].strand_leaves_in_flight();
    let h = region.holders[hi];
    let n = if h.pinned { h.refs - 1 } else { h.refs };
    (n > 0).then(|| drop_refs_locked(region, hi, n))
}

/// The holder lost its capability: unmap its mapping and return its references.
/// It has no handle left to unmap or release with, and those refuse while a mapping
/// is recorded. Pipe ends first, then the record and its PTEs, then the references.
/// A pinned holder keeps its pin until exit. `Closed` if it holds no reference.
/// Other holders are untouched.
pub(super) fn memobj_revoke_holder_ref(key: u32, r: u32) -> Result<(), MemObjError> {
    pipe_drop_all_ref_key(key, r);
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let hi = holder_index(region, key).ok_or(MemObjError::Closed)?;
    let freed = revoke_row_locked(region, hi);
    drop(regions);
    if let Some(f) = freed {
        f.free();
    }
    Ok(())
}

/// The object half of a swept warrant: a `Cap<Shm>` slot of Domain `owner` was
/// revoked with the warrant it derived from, so no task of that Domain keeps a
/// reference to `resource` or a mapping of it. The revoker's own capability is
/// granted again, not swept. Called after the table lock is released.
pub fn memobj_warrant_swept(resource: u32, owner: u32) {
    memobj_warrant_swept_keeping(resource, owner, CapPerms::NONE);
}

/// [`memobj_warrant_swept`] for a Domain that still holds `kept` over the object
/// by other capabilities: a holder whose reference, mapping or write access
/// those rights cover stays, any other loses the object. A mapping that stays
/// read-only gives up the write access it could be raised to, when `kept` has
/// no `WRITE`. Execute is not a right a shared mapping has.
pub fn memobj_warrant_swept_keeping(resource: u32, owner: u32, kept: CapPerms) {
    let mut keys = [0u32; MAX_MEMOBJ_HOLDERS];
    let mut n = 0;
    {
        let mut regions = MEMOBJS.lock();
        let Ok(i) = live_index(&regions, resource) else { return };
        let paged = regions[i].paged.is_some();
        for h in regions[i].holders.iter_mut().filter(|h| h.refs > 0) {
            // Canary `memobj-sweep-every-domain-canary`: the owner is not
            // consulted, every Domain's holder loses the object.
            if h.key != owner && !cfg!(feature = "memobj-sweep-every-domain-canary") {
                continue;
            }
            if h.outruns(kept) {
                keys[n] = h.key;
                n += 1;
            } else if !paged && !cfg!(feature = "memobj-sweep-max-write-kept-canary") {
                h.map_max_write &= kept.contains(CapPerms::WRITE);
            }
        }
    }
    for &key in &keys[..n] {
        let _ = memobj_revoke_holder_ref(key, resource);
    }
}

/// Admit every object under one table lock. A refusal returns only the receiver's
/// reservations. Sender references, including any pinned ones, stay in their rows.
pub fn memobj_moved_shm(objects: impl Iterator<Item = u32>, from_tid: u32, to_tid: u32) -> Result<(), CapError> {
    let mut objects = objects.peekable();
    if objects.peek().is_none() {
        return Ok(());
    }
    let (Some(from), Some(to)) = (holder_key(from_tid), holder_key(to_tid)) else { return Ok(()) };
    if from == to {
        return Ok(());
    }
    let to_key = charge_key_of(to_tid);
    let mut regions = MEMOBJS.lock();
    let mut plans = [MovePlan::default(); azos_abi::ipc_msg::MSG_CAPS_MAX];
    let mut count = 0;
    let mut owning = 0;
    let mut reserved = 0;
    let admission = (|| {
        for r in objects {
            let i = live_index(&regions, r)?;
            // The first MOVE takes every movable reference to this object.
            if plans[..count].iter().any(|plan| plan.i == i) {
                return Err(if regions[i].holders.iter().any(|h| h.key == from && h.pinned) {
                    MemObjError::Full
                } else {
                    MemObjError::Closed
                });
            }
            let slot = plans.get_mut(count).ok_or(MemObjError::Full)?;
            let (_, plan) = prepare_move(&mut regions, from, to, to_key, i, owning)?;
            *slot = plan?;
            if regions[i].owner_key == from {
                owning += 1;
                if regions[i].charge_key != 0 {
                    reserved += regions[i].page_count as u32;
                }
            }
            count += 1;
        }
        Ok(())
    })();
    if let Err(e) = admission {
        if reserved != 0 {
            host().discharge(to_key, reserved);
        }
        if cfg!(feature = "memobj-move-refusal-ignored-canary") {
            return Ok(());
        }
        return Err(match e {
            MemObjError::Cap(e) => e,
            MemObjError::Closed => CapError::Stale,
            MemObjError::Quota => CapError::OverQuota,
            _ => CapError::NoSpace,
        });
    }
    for plan in &plans[..count] {
        commit_move(&mut regions, *plan, from, to, to_key);
    }
    Ok(())
}

/// What [`memobj_move`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Moved {
    /// The sender's recorded mapping `(va, pages)`: dropped from the record and
    /// removed from its page table. Its record is the sender's to drop
    /// ([`memobj_books_ref`]).
    pub mapping: Option<(usize, usize)>,
    /// The references (and, for the owning reference, the ownership and the
    /// charge) are now the receiver's. `false`: the receiver could not take
    /// them (no holder slot, over quota, over budget); the sender keeps them,
    /// and nothing was charged.
    pub transferred: bool,
}

/// MOVE the object `r` names from `from` to `to`: the sender's mapping is always
/// dropped, and its references go to the receiver. An owning reference moves the
/// ownership and the charge: the receiver's Domain is charged first, all or
/// nothing. The capability itself moves by the IPC MOVE entry; this is the object half.
/// `Closed` when `from` holds no reference. A pinned reference stays with the sender.
pub fn memobj_move(from_tid: u32, to_tid: u32, r: u32) -> Result<Moved, MemObjError> {
    let (Some(from), Some(to)) = (holder_key(from_tid), holder_key(to_tid)) else {
        return Err(MemObjError::BadArg);
    };
    if from == to || to == MEMOBJ_KERNEL_OWNER {
        return Err(MemObjError::BadArg);
    }
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let to_key = charge_key_of(to_tid);
    let (mapping, plan) = prepare_move(&mut regions, from, to, to_key, i, 0)?;
    if let Ok(plan) = plan {
        commit_move(&mut regions, plan, from, to, to_key);
    }
    Ok(Moved { mapping, transferred: plan.is_ok() })
}

#[derive(Clone, Copy, Default)]
struct MovePlan {
    i: usize,
    fi: usize,
    ti: usize,
    total: u32,
}

/// The sender's mapping, gone whatever comes next, and the plan or why the receiver cannot have the references:
/// `Quota` for its Domain's share of objects or page budget, `Full` for no holder place, a pinned reference or no Domain.
type Prepared = (Option<(usize, usize)>, Result<MovePlan, MemObjError>);

fn prepare_move(
    regions: &mut MemObjTable, from: u32, to: u32, to_key: u32, i: usize, pending_owners: usize,
) -> Result<Prepared, MemObjError> {
    if to == MEMOBJ_KERNEL_OWNER {
        return Err(MemObjError::BadArg);
    }
    // The cache is the kernel's, charged to no Domain: there is no charge to move.
    if regions[i].kind == MemKind::Paged {
        return Err(MemObjError::BadArg);
    }
    // The Domain that stored a page restores it: the charge stays put while a
    // page is out or moving.
    if regions[i].owner_key == from && away_pages(&regions[i]) != 0 {
        return Err(MemObjError::Busy);
    }
    let fi = (0..MAX_MEMOBJ_HOLDERS)
        .find(|&k| regions[i].holders[k].refs > 0 && regions[i].holders[k].key == from)
        .ok_or(MemObjError::Closed)?;
    // The sender's mapping goes whether or not the references can follow.
    // Canary `memobj-move-keeps-map-canary`: the record stays, and with it the
    // sender's PTEs.
    let taken = if cfg!(feature = "memobj-move-keeps-map-canary") {
        None
    } else {
        take_mapping_root_locked(&mut regions[i], from)
    };
    // The PTEs go now, shot down on every hart, with the table locked: the
    // record's root is a live address space (`map_space`), so nothing can free
    // it under this call, and no reference moves while they exist.
    let mapping = taken.map(|e| {
        let written = unmap_range_written(e.root, e.va, e.pages);
        mark_ended_locked(&mut regions[i], &e, written);
        note_stale();
        (e.va, e.pages)
    });
    regions[i].holders[fi].strand_leaves_in_flight();
    let sender = regions[i].holders[fi];
    let movable = sender.refs - u32::from(sender.pinned);
    if movable == 0 {
        return Ok((mapping, Err(MemObjError::Full)));
    }
    let Some((ti, existing)) = holder_slot(&regions[i], to) else { return Ok((mapping, Err(MemObjError::Full))) };
    let base = if existing { regions[i].holders[ti].refs } else { 0 };
    let Some(total) = base.checked_add(movable) else { return Ok((mapping, Err(MemObjError::Full))) };
    if regions[i].owner_key == from {
        if !has_owner_capacity(regions, to, pending_owners) {
            return Ok((mapping, Err(refused(MemObjError::Quota))));
        }
        if regions[i].charge_key != 0 {
            if to_key == 0 {
                return Ok((mapping, Err(MemObjError::Full)));
            }
            if !host().charge(to_key, regions[i].page_count as u32) {
                return Ok((mapping, Err(refused(MemObjError::Quota))));
            }
        }
    }
    Ok((mapping, Ok(MovePlan { i, fi, ti, total })))
}

fn commit_move(regions: &mut MemObjTable, plan: MovePlan, from: u32, to: u32, to_key: u32) {
    let MovePlan { i, fi, ti, total } = plan;
    let sender = regions[i].holders[fi];
    if regions[i].owner_key == from {
        if regions[i].charge_key != 0 {
            if !cfg!(feature = "memobj-charge-stays-canary") {
                host().discharge(regions[i].charge_key, regions[i].page_count as u32);
            }
            regions[i].charge_key = to_key;
        }
        set_owner(&mut regions[i], to);
    }
    if regions[i].holders[ti].refs != 0 {
        regions[i].holders[ti].refs = total;
    } else {
        regions[i].holders[ti] = MemHolder { key: to, refs: total, ..MemHolder::empty() };
    }
    // A pipe's ends go with the references (counted once per holding task).
    ends_merge_locked(&mut regions[i], sender.ends, ti);
    regions[i].holders[fi].ends = 0;
    if sender.pinned {
        regions[i].holders[fi].refs = 1;
    } else {
        regions[i].holders[fi] = MemHolder::empty();
    }
}
