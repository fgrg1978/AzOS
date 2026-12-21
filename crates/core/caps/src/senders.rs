// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Send capabilities to endpoints, counted where the slots change (Kconfig
//! `IPC_PORT_NOTICES`): the count behind an endpoint's
//! no-senders notice.
//!
//! A **send capability** is a `Cap<Endpoint>` with `WRITE` and without
//! `READ`. `READ` is the right to serve (accept), so the server's own `RW`
//! capability is its receive right and is not counted: otherwise the
//! creator of every endpoint (`endpoint_create_cap` mints `RW | DELEGATE`) and a
//! topology server (`RW`, "a server that may also call itself") would hold
//! a sender for as long as it lives and the count could never reach zero.
//! The property is the slot's own, so the count needs no holder lookup and
//! survives a change of serving task.
//!
//! Every write of a slot goes through [`CapTable`]'s few store and clear
//! points (`grant_raw`, `install_at`, `clear_at`, `clear_all`), so the count
//! is exact through every caller: `cap_store`'s grant, revoke, move and exit
//! wipe, the fork copy (`azos_syscall::foreign_fork`'s `install_at` / `grant_raw` /
//! `clear_slot`), and an exec's `delete_where`. Each change calls the delta
//! hook (`endpoint::sender_delta`) with the slot's resource, under the
//! table's lock; the hook only adjusts an atomic count and, on a fall to
//! zero, marks the endpoint for a notice. Posting the notice takes the port
//! pool and wakes a waiter, so it runs later, from [`flush`], which
//! `cap_store` calls after it releases the table lock.

use core::sync::atomic::{AtomicBool, Ordering};

use super::{ty, CapPerms, CapType};

/// `fn(resource, delta) -> bool`: apply `delta` (+1 / -1) to the count
/// of the endpoint `resource` (its packed reference) names; `true` when
/// it fell to zero and a notice is now pending.
pub type DeltaHook = fn(u32, i32) -> bool;
/// Post the pending notices (no table lock held).
pub type FlushHook = fn();

azos_common::ro_hook! {
    static DELTA: DeltaHook;
}
azos_common::ro_hook! {
    static FLUSH: FlushHook;
}
/// Some notice is pending: one load is the whole cost of [`flush`]
/// otherwise.
static PENDING: AtomicBool = AtomicBool::new(false);
/// Runtime canary `ipc-no-senders-wipe`: a table wipe (a task's exit)
/// forgets to count its send capabilities out.
static CANARY_NO_WIPE: AtomicBool = AtomicBool::new(false);

/// Register the hooks. Boot, once, before the first user task (host
/// suites per test). Unregistered, nothing is counted outside the
/// tables' own tallies.
pub fn set_hooks(delta: DeltaHook, flush: FlushHook) {
    DELTA.set(delta);
    FLUSH.set(flush);
}

/// Arm the `ipc-no-senders-wipe` canary (runtime `canary=` flag, boot).
pub fn canary_no_wipe() {
    CANARY_NO_WIPE.store(true, Ordering::Relaxed);
}

#[inline(always)]
pub(super) fn canary_armed() -> bool {
    CANARY_NO_WIPE.load(Ordering::Relaxed)
}

/// Is a slot of `kind` with `perms` a send capability?
#[inline(always)]
pub const fn counted(kind: CapType, perms: CapPerms) -> bool {
    kind.raw() == ty::ENDPOINT.raw()
        && perms.contains(CapPerms::WRITE)
        && !perms.contains(CapPerms::READ)
}

/// Tell the hook a send capability to `resource` came (`+1`) or went
/// (`-1`). Table lock held.
#[inline]
pub(super) fn delta(resource: u32, d: i32) {
    if let Some(f) = DELTA.get() {
        if f(resource, d) {
            PENDING.store(true, Ordering::Release);
        }
    }
}

/// Post the notices pending since the last flush. Called with no table
/// lock held (and no pool lock: it takes the endpoint and port pools).
/// One load when nothing is pending.
#[inline]
pub fn flush() {
    if !PENDING.load(Ordering::Acquire) || !PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if let Some(f) = FLUSH.get() {
        f();
    }
}
