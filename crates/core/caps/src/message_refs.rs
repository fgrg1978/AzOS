// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A named MSI binding lives until its last ACK handle goes. Count under the
//! capability table lock and retire the hardware entry outside it.

use super::{objref::IRQ_MESSAGE, ty, CapSlotCell, CapType};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

type Delta = fn(u32, i32) -> bool;
type Flush = fn();
azos_common::ro_hook! { static DELTA: Delta; }
azos_common::ro_hook! { static FLUSH: Flush; }
static PENDING: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicU32 = AtomicU32::new(0);

/// Register the IRQ table's reference counter and retirement callback at boot.
pub fn set_hooks(delta: Delta, flush: Flush) {
    DELTA.set(delta);
    FLUSH.set(flush);
}

pub(super) fn installed() -> bool {
    DELTA.get().is_some()
}

pub(super) fn slot(word: u64, change: i32) {
    if CapSlotCell::w_occupied(word) && CapSlotCell::w_ty_is(word, ty::IRQ) {
        delta(ty::IRQ, CapSlotCell::w_resource(word), change);
    }
}

pub(crate) fn delta(kind: CapType, resource: u32, change: i32) {
    if kind == ty::IRQ && resource & IRQ_MESSAGE == IRQ_MESSAGE
        && DELTA.get().is_some_and(|update| update(resource & !IRQ_MESSAGE, change))
    {
        PENDING.store(true, Ordering::Release);
    }
}

pub(crate) fn flush() {
    if PENDING.load(Ordering::Acquire) {
        RUNNING.fetch_add(1, Ordering::AcqRel);
        if PENDING.swap(false, Ordering::AcqRel) {
            if let Some(retire) = FLUSH.get() {
                retire();
            }
        }
        RUNNING.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) fn busy() -> bool {
    PENDING.load(Ordering::Acquire) || RUNNING.load(Ordering::Acquire) != 0
}
