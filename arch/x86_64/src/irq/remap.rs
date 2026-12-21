// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupt-remapping seam. The kernel installs the VT-d router and calls [`set_on`] once the unit translates; until then every route keeps the compatibility format.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_arch_api::MSI_RID_NONE;

/// The MSI a function is programmed with, and the table index an IOAPIC RTE names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub address: u64,
    pub data: u32,
    pub index: u16,
}

azos_common::ro_hook! {
    /// (requester id, vector, destination APIC id). One IDT, so vectors are unique: a second route of a vector replaces the first.
    static ROUTE: fn(u32, u8, u32) -> Option<Entry>;
}
azos_common::ro_hook! {
    /// Drops the entry of `vector`.
    static UNROUTE: fn(u8);
}

static ON: AtomicBool = AtomicBool::new(false);

/// Before the boot seal.
pub fn install(route: fn(u32, u8, u32) -> Option<Entry>, unroute: fn(u8)) {
    ROUTE.set(route);
    UNROUTE.set(unroute);
}

/// Once the unit translates and the router is installed.
pub fn set_on() {
    ON.store(true, Ordering::Release);
}

#[inline]
pub fn on() -> bool {
    ON.load(Ordering::Acquire)
}

/// `None` when remapping is off, the requester is unknown, or the router refuses.
pub fn route(rid: u32, vector: u8, dest: u32) -> Option<Entry> {
    if !on() || rid == MSI_RID_NONE {
        return None;
    }
    let f = ROUTE.get()?;
    f(rid, vector, dest)
}

pub fn unroute(vector: u8) {
    if !on() {
        return;
    }
    if let Some(f) = UNROUTE.get() {
        f(vector);
    }
}

#[cfg(test)]
pub fn reset_for_tests() {
    ON.store(false, Ordering::Release);
    ROUTE.clear_for_tests();
    UNROUTE.clear_for_tests();
}
