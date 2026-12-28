// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sched::task::MAX_TASKS;

// Kernel memory charged to the Domain, against the row's `kmem_kib`. The
// ledger lives in `azos_sched`, so this file reaches it through hooks a
// harness may leave unset (then nothing is charged). A class byte equals
// `azos_mm::budget::KmemClass`.

/// [`kmem_charge`] class: the Domain's capability table.
pub const KMEM_CAP_TABLE: u8 = 0;
/// [`kmem_charge`] class: one endpoint's slot and call queue.
pub const KMEM_EP_QUEUE: u8 = 1;
/// [`kmem_charge`] class: one MemObj region's metadata.
pub const KMEM_MEMOBJ_META: u8 = 2;
/// [`kmem_charge`] class: one io_ring's table entry.
pub const KMEM_IO_RING: u8 = 4;
/// [`kmem_charge`] class: one event port.
pub const KMEM_PORT: u8 = 5;
/// [`kmem_charge`] class: a block call's bounce buffer.
pub const KMEM_BOUNCE: u8 = 6;
/// [`kmem_charge`] class: one ring-3 interrupt binding.
pub const KMEM_IRQ_BINDING: u8 = 8;

/// Charge `bytes` of `class` to Domain `key`, all or nothing. A key that
/// names no Domain is not billed.
pub type KmemChargeHook = fn(key: u32, class: u8, bytes: u64) -> bool;
/// Give `bytes` of `class` back to the Domain `key` names.
pub type KmemDischargeHook = fn(key: u32, class: u8, bytes: u64);

azos_common::ro_hook! {
    static KMEM_CHARGE_HOOK: KmemChargeHook;
}
azos_common::ro_hook! {
    static KMEM_DISCHARGE_HOOK: KmemDischargeHook;
}

azos_common::ro_hook! {
    static KMEM_CHARGE_ATOMIC_HOOK: KmemChargeHook;
}

/// Charge for a context that may hold a spinlock or run with interrupts off.
/// A refusal is recorded in the lock-free ring only. Boot, once.
pub fn set_kmem_atomic_hook(charge: KmemChargeHook) {
    KMEM_CHARGE_ATOMIC_HOOK.set(charge);
}

/// [`kmem_charge`] for such a context. Without the atomic hook registered it is
/// the plain charge.
#[inline]
pub fn kmem_charge_atomic(key: u32, class: u8, bytes: u64) -> bool {
    match KMEM_CHARGE_ATOMIC_HOOK.get() {
        Some(f) => counted(key, f(key, class, bytes)),
        None => kmem_charge(key, class, bytes),
    }
}

/// Charges refused since boot, by the table index of the Domain charged.
static KMEM_REFUSED: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

#[inline]
fn counted(key: u32, granted: bool) -> bool {
    if !granted {
        if let Some(n) = KMEM_REFUSED.get(azos_sched::domain::index(key)) {
            n.fetch_add(1, Ordering::Relaxed);
        }
    }
    granted
}

/// The count of refused charges ([`kmem_charge`], [`kmem_charge_atomic`]) of the Domain `key`. A caller that must tell a refusal for
/// want of memory from a decline reads it before and after; what another Domain is refused meanwhile does not show.
pub fn kmem_refusals(key: u32) -> u32 {
    KMEM_REFUSED.get(azos_sched::domain::index(key)).map_or(0, |n| n.load(Ordering::Relaxed))
}

/// Register the kernel-memory hooks. Boot, once.
pub fn set_kmem_hooks(charge: KmemChargeHook, discharge: KmemDischargeHook) {
    KMEM_DISCHARGE_HOOK.set(discharge);
    KMEM_CHARGE_HOOK.set(charge);
}

/// Charge `bytes` of `class` to Domain `key`. A refusal may flush a decision
/// record: call this before taking a spinlock, never under one. `true` with
/// no hook registered.
#[inline]
pub fn kmem_charge(key: u32, class: u8, bytes: u64) -> bool {
    match KMEM_CHARGE_HOOK.get() {
        Some(f) => counted(key, f(key, class, bytes)),
        None => true,
    }
}

/// Give `bytes` of `class` back. Atomic subtractions only: safe under any lock.
pub fn kmem_discharge(key: u32, class: u8, bytes: u64) {
    if let Some(f) = KMEM_DISCHARGE_HOOK.get() {
        f(key, class, bytes);
    }
}

/// Domain key of `tid`. `0` (nothing billed) when no live task.
#[inline]
pub fn domain_key_of(tid: u32) -> u32 {
    azos_sched::domain_of_tid(tid)
}

/// Host ledger: bytes per `(key, class)`, a limit per key. Nothing is
/// charged until [`install`](kmem_fake::install).
#[cfg(test)]
pub mod kmem_fake {
    use std::sync::Mutex;

    static LEDGER: Mutex<Vec<(u32, u8, u64)>> = Mutex::new(Vec::new());
    static LIMITS: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());

    fn lock<T>(m: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn charge(key: u32, class: u8, bytes: u64) -> bool {
        let mut l = lock(&LEDGER);
        let used: u64 = l.iter().filter(|e| e.0 == key).map(|e| e.2).sum();
        let limit = lock(&LIMITS).iter().find(|e| e.0 == key).map_or(0, |e| e.1);
        if limit != 0 && used + bytes > limit {
            return false;
        }
        match l.iter_mut().find(|e| e.0 == key && e.1 == class) {
            Some(e) => e.2 += bytes,
            None => l.push((key, class, bytes)),
        }
        true
    }

    fn discharge(key: u32, class: u8, bytes: u64) {
        if let Some(e) = lock(&LEDGER).iter_mut().find(|e| e.0 == key && e.1 == class) {
            e.2 = e.2.saturating_sub(bytes);
        }
    }

    /// Register the fake hooks (idempotent).
    pub fn install() {
        super::set_kmem_hooks(charge, discharge);
    }

    /// Bytes of `class` charged to `key`.
    pub fn used(key: u32, class: u8) -> u64 {
        lock(&LEDGER).iter().find(|e| e.0 == key && e.1 == class).map_or(0, |e| e.2)
    }

    /// Bytes charged to `key`, all classes.
    pub fn total(key: u32) -> u64 {
        lock(&LEDGER).iter().filter(|e| e.0 == key).map(|e| e.2).sum()
    }

    /// Declare `key`'s limit in bytes (0 = none).
    pub fn set_limit(key: u32, bytes: u64) {
        let mut l = lock(&LIMITS);
        l.retain(|e| e.0 != key);
        l.push((key, bytes));
    }

    /// Forget `key`'s charges and limit (the domain the key named is gone).
    pub fn forget(key: u32) {
        lock(&LEDGER).retain(|e| e.0 != key);
        lock(&LIMITS).retain(|e| e.0 != key);
    }

    /// Bytes a capability table costs its Domain.
    pub const TABLE_BYTES: u64 = super::super::KMEM_TABLE_BYTES;
}

