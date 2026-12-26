// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An address space goes away and its Domain may live on: the space's part of the ledgers goes back.

use super::domain;
use azos_mm::space_bill::{Left, SpaceBill};
use core::sync::atomic::{fence, Ordering};

/// `pages` charged to the Domain `d` go into `bill`; `now` reads the task's Domain. A task moved meanwhile (`adopt.rs`) has its new
/// Domain charged too, as the move may have looked before the charge: a bill never holds more than its Domain was charged.
pub(super) fn add_pages(bill: &SpaceBill, d: domain::Key, now: impl FnOnce() -> domain::Key, pages: u32) {
    if let Some(key) = moved(d, now) {
        let _ = domain::charge_unrefused(key, pages);
    }
    bill.add(pages);
}

/// [`add_pages`] for the kernel memory of page tables.
pub(super) fn add_tables(bill: &SpaceBill, d: domain::Key, now: impl FnOnce() -> domain::Key, bytes: u64) {
    if let Some(key) = moved(d, now) {
        domain::kmem_charge_unrefused(key, domain::KmemClass::PageTable, bytes);
    }
    bill.add_tables(bytes);
}

/// The Domain a live update moved the task to after `d` was charged. Pairs with the fence of `adopt.rs`: this sees the new Domain,
/// or the move sees the charge. Without live updates no task that runs changes its Domain, and a charge pays for no fence.
fn moved(d: domain::Key, now: impl FnOnce() -> domain::Key) -> Option<domain::Key> {
    if !cfg!(feature = "driver-swap") {
        return None;
    }
    fence(Ordering::SeqCst);
    Some(now()).filter(|&key| key != d)
}

/// The exit of a task of the Domain `key` tore its space down, which held `left`. A `refused` teardown keeps the frames, and the
/// Domain pays on for them.
pub(super) fn torn_down(key: domain::Key, left: Option<Left>, refused: bool) {
    if let Some(left) = left.filter(|_| !refused) {
        give_back(key, left);
    }
}

/// The teardown of a space an exec left was refused, after [`image_left`] gave back what it `held`: its frames stay, so they are
/// charged again, past the limit if need be. `now` reads the task's Domain, as in [`add_pages`].
pub(super) fn charge_again(now: impl Fn() -> domain::Key, held: Left) {
    let charge = |key| {
        let _ = domain::charge_unrefused(key, held.pages);
        domain::kmem_charge_unrefused(key, domain::KmemClass::PageTable, held.table_bytes);
    };
    let d = now();
    charge(d);
    if let Some(key) = moved(d, now) {
        charge(key);
    }
}

/// Give the Domain `key` back what a space held. Nothing to do for a Domain that ended.
fn give_back(key: domain::Key, left: Left) {
    domain::discharge(key, left.pages);
    domain::kmem_discharge(key, domain::KmemClass::PageTable, left.table_bytes);
}

/// An exec in the Domain `key` left a space that held `left` ([`domain::leave_image`]).
pub(super) fn image_left(key: domain::Key, left: Option<Left>) {
    let left = left.unwrap_or_default();
    domain::leave_image(key, left.pages, left.table_bytes);
}
