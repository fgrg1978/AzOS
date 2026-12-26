// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who pays for an object of a Domain. The Domain that made it, in its own budgets, until it ends or a receiver of its
//! reference takes it. Every other Domain that chose to use it, in its account of borrowed memory ([`Host::borrow`]), where
//! nothing but its own maps can put a page. What a MOVE brings is charged to nobody until the receiver takes it.

use super::*;

impl MemHolder {
    /// This Domain took the object, or reaches its frames. The kernel pays for nothing.
    fn pays(&self) -> bool {
        self.is_program() && (self.loan != Loan::None || self.fixes_frames())
    }

    /// This Domain was given a reference and has not taken the object.
    fn waits(&self) -> bool {
        self.is_program() && !self.pays()
    }

    fn is_program(&self) -> bool {
        self.refs > 0 && self.key != MEMOBJ_KERNEL_OWNER
    }
}

/// Pages an object of `pages` counts in an account of borrowed memory: its frames, and its metadata rounded up.
pub(super) const fn cost(pages: usize) -> u32 {
    (pages as u32).saturating_add(meta_bytes(pages).div_ceil(PAGE_BYTES as u64) as u32)
}

/// Somebody pays for `o`, or it is the kernel's own.
///
/// Mutant `memobj-pin-pays-gift`: a reference the kernel holds for a while pays too.
fn is_paid(o: &MemObj) -> bool {
    o.owner_key == MEMOBJ_KERNEL_OWNER
        || o.charge_key != 0
        || o.meta_key != 0
        || o.giver != 0
        || o.holders.iter().any(MemHolder::pays)
}

/// The Domain that made `o` stops paying for it. A page being stored left the object and not yet the charge: it is given
/// back here, and the storm that has it is told ([`memobj_swap_publish`]). `true`: [`settle_stored`] is due.
///
/// Canary `memobj-charge-stays-canary`: its frames stay charged.
fn settle(o: &mut MemObj) -> bool {
    let (frames, meta) = (core::mem::take(&mut o.charge_key), core::mem::take(&mut o.meta_key));
    if frames != 0 && !cfg!(feature = "memobj-charge-stays-canary") {
        // A page that is out gave its charge back when it left. Canary `swap-discharge-all-canary`: it is given back twice.
        let out = if cfg!(feature = "swap-discharge-all-canary") { 0 } else { o.pages.count(Mark::Out) };
        host().discharge(frames, o.page_count as u32 - out);
    }
    if meta != 0 {
        host().meta_discharge(meta, meta_bytes(o.page_count));
    }
    (frames != 0 || meta != 0) && o.pages.any(Mark::Out)
}

/// Nobody's Domain has the object's stored pages in its ledgers any more. No lock held.
pub(super) fn settle_stored(ident: u32) {
    crate::pager::disown_object(pool_container(ident));
}

/// Domain `key` pays for `o`, or the object is in its account already: it borrows it, or gave it away and nobody took it yet.
///
/// Mutant `memobj-giver-charged-twice`.
fn counts_for(o: &MemObj, key: u32) -> bool {
    o.charge_key == key
        || o.meta_key == key
        || o.giver == key
        || holder_index(o, key).is_some_and(|hi| o.holders[hi].loan != Loan::None)
}

/// Domain `key`, which holds object `i`, chose to use it. It borrows the object unless that counts for it already; a reference
/// that came from the owner by a MOVE makes it the owner, unless the owner holds the object again, and who gave it away stops
/// paying: who pays for an object is always its owner. `Quota`, with nothing changed, when its account of borrowed memory is
/// full, or its share of objects. `Ok(true)`: [`settle_stored`] is due.
///
/// Mutants `memobj-borrow-unbounded`, `memobj-gift-stays-billed`, `memobj-gift-robs-owner`.
pub(super) fn take_locked(regions: &mut MemObjTable, i: usize, key: u32) -> Result<bool, MemObjError> {
    let hi = holder_index(&regions[i], key).ok_or(MemObjError::Closed)?;
    let owns = regions[i].holders[hi].gift && holder_index(&regions[i], regions[i].owner_key).is_none();
    admit_locked(regions, i, key, owns, 0)?;
    Ok(accept_locked(&mut regions[i], key))
}

/// Room for object `i` in the accounts of Domain `key`: pages charged to what it borrows, 0 when the object counts for it
/// already. [`accept_locked`] goes after it. `owns`: it becomes the owner, beside `more` other objects. An object in a reserved
/// place goes to a Domain that has none: with a friend to give them to, one Domain would take every reserved place.
///
/// Mutant `memobj-reserve-given-away`.
pub(super) fn admit_locked(regions: &MemObjTable, i: usize, key: u32, owns: bool, more: usize) -> Result<u32, MemObjError> {
    let o = &regions[i];
    if key == MEMOBJ_KERNEL_OWNER || o.owner_key == MEMOBJ_KERNEL_OWNER {
        return Ok(0);
    }
    if owns && table::share_tag(o.ident) != share_of(key) {
        let crowded = o.reserved && !more_free_than(&regions.next_gen, MEMOBJ_RESERVED - 1);
        if !has_owner_capacity(regions, key, more) || (crowded && (more != 0 || !owns_nothing(regions, key))) {
            return Err(refused(MemObjError::Quota));
        }
    }
    let pages = if counts_for(o, key) { 0 } else { cost(o.page_count) };
    if pages != 0 && !host().borrow(key, pages) {
        return Err(refused(MemObjError::Quota));
    }
    Ok(pages)
}

/// Domain `key`, which holds `o` and was admitted, has it. `true`: [`settle_stored`] is due.
pub(super) fn accept_locked(o: &mut MemObj, key: u32) -> bool {
    let Some(hi) = holder_index(o, key).filter(|_| key != MEMOBJ_KERNEL_OWNER && o.owner_key != MEMOBJ_KERNEL_OWNER) else {
        return false;
    };
    let owns = o.holders[hi].gift && holder_index(o, o.owner_key).is_none();
    let borrows = o.charge_key != key && o.meta_key != key;
    // The loan of who gave it away ends, or is the taker's own again.
    let giver = core::mem::take(&mut o.giver);
    let gave = giver == key || o.holders[hi].loan == Loan::Given;
    o.holders[hi].loan = if borrows { Loan::Held } else { Loan::None };
    // Who it gave the object to has not taken it yet: the loan is still theirs to come.
    // Mutants `memobj-retaken-gift-lost`, `memobj-returned-loan-given`.
    if borrows && gave && o.holders.iter().any(MemHolder::waits) {
        o.holders[hi].loan = Loan::Given;
    }
    if giver != 0 && giver != key {
        host().borrow_end(giver, cost(o.page_count));
    }
    if !owns {
        return false;
    }
    o.holders[hi].gift = false;
    set_owner(o, key);
    settle(o)
}

/// Would a MOVE of every reference `from` can give make `to` the owner of `o`, once it takes it?
pub(super) fn will_own(o: &MemObj, from: u32, to: u32) -> bool {
    let row = |key: u32| holder_index(o, key).map(|hi| &o.holders[hi]);
    let given = o.owner_key == from || [from, to].into_iter().any(|k| row(k).is_some_and(|h| h.gift));
    // The owner still holds it after the MOVE.
    let held = match row(o.owner_key) {
        Some(h) => o.owner_key != from || h.stays() != 0,
        None => o.owner_key == to,
    };
    given && !held
}

/// Pages the object `r` names adds to what the Domain of `tid` borrows when it takes it: 0 when it pays for the object or
/// it counts in its account already, and for the kernel's.
pub fn memobj_loan_pages(tid: u32, r: u32) -> Result<u32, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let regions = MEMOBJS.lock();
    let o = &regions[live_index(&regions, r)?];
    Ok(if o.owner_key == MEMOBJ_KERNEL_OWNER || counts_for(o, key) { 0 } else { cost(o.page_count) })
}

/// Take `n` references off holder `hi`. Its loan ends with the last, or follows the references it gave away.
fn leave(o: &mut MemObj, hi: usize, n: u32) {
    let h = &mut o.holders[hi];
    // `saturating_sub`: an underflow here would abort the board.
    h.refs = h.refs.saturating_sub(n);
    if h.refs == 0 {
        // The generation stays: the region is still live for its other
        // holders, and their capabilities must keep resolving.
        let gone = core::mem::replace(h, MemHolder::empty());
        match gone.loan {
            Loan::None => {}
            Loan::Held => host().borrow_end(gone.key, cost(o.page_count)),
            Loan::Given => give_loan_locked(o, gone.key),
        }
    }
}

/// Take `n` references off holder `hi`. An object left with nobody that pays loses the references its other holders were
/// given and never took.
pub(super) fn leave_locked(o: &mut MemObj, hi: usize, n: u32) {
    leave(o, hi, n);
    drop_unpaid(o);
}

/// What nobody pays for goes with the one that did, but not under a reference of the kernel's.
fn drop_unpaid(o: &mut MemObj) {
    if is_paid(o) || holder_index(o, MEMOBJ_KERNEL_OWNER).is_some() {
        return;
    }
    for hi in 0..MAX_MEMOBJ_HOLDERS {
        let refs = o.holders[hi].refs;
        leave(o, hi, refs);
    }
}

/// Domain `key` ends: it pays for `o` no more. Who took the object keeps it, in the account it is in; what nobody took goes,
/// as its last reference does. `true`: [`settle_stored`] is due.
///
/// Mutant `memobj-orphan-stays`: what nobody took stays.
pub(super) fn end_payer_locked(o: &mut MemObj, key: u32) -> bool {
    if o.giver == key {
        o.giver = 0;
        host().borrow_end(key, cost(o.page_count));
    }
    let stored = (o.charge_key == key || o.meta_key == key) && settle(o);
    drop_unpaid(o);
    stored
}

/// The sender's reference is the receiver's: the loan of a sender that is the last to pay stays with it until the receiver
/// takes the object, or it ends, whatever the kernel holds meanwhile. The sender's row is gone.
///
/// Mutant `memobj-gift-unpaid`: the loan ends with the MOVE.
pub(super) fn give_loan_locked(o: &mut MemObj, from: u32) {
    if is_paid(o) {
        host().borrow_end(from, cost(o.page_count));
    } else {
        o.giver = from;
    }
}

/// What the last reference gives back: the charge of who made the object, and a loan nobody took over.
pub(super) fn end_locked(o: &mut MemObj) {
    let giver = core::mem::take(&mut o.giver);
    if giver != 0 {
        host().borrow_end(giver, cost(o.page_count));
    }
    settle(o);
}
