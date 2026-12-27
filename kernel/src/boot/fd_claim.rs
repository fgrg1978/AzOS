// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The claim of a descriptor, where the file table meets the capability tables.

use azos_abi::error::Status;
use azos_fs::FdTable;

/// The answer when the caller has as many descriptors as one task may hold: its own ceiling, which closing one of its own frees.
/// Canary `fd-quota-as-full-canary`: it reads as the machine's table being full.
pub(crate) const OWN_CEILING: i64 =
    if cfg!(feature = "fd-quota-as-full-canary") { Status::TableFull } else { Status::Quota }.to_syscall_ret();

/// The answer of a claim that got no descriptor, asked with the table still held: [`OWN_CEILING`] when `admit` refuses the caller
/// one more, `TableFull` when the table every task shares has no room.
pub(crate) fn refused(t: &FdTable, admit: &dyn Fn(&FdTable) -> bool) -> i64 {
    if admit(t) { Status::TableFull.to_syscall_ret() } else { OWN_CEILING }
}

/// The table still held, and the descriptor `take` allocates in it once `admit` lets the caller have one more. When every free slot has
/// spent its incarnations, one starts again once no capability names its index.
pub(crate) fn fd_claim_in<G: core::ops::DerefMut<Target = FdTable>>(
    lock: &dyn Fn() -> G,
    admit: &dyn Fn(&FdTable) -> bool,
    take: &mut dyn FnMut(&mut FdTable) -> i32,
) -> (G, Option<i32>) {
    azos_fs::fd_claim_with(lock, admit, take, &mut |spent| {
        let revoked = azos_caps::cap::objref::sweep_index(azos_abi::cap::ty::FILE, spent);
        azos_records::kwarn!("[FS] descriptor {} starts its incarnations again, {} stale handles revoked", spent, revoked);
        revoked
    })
}
