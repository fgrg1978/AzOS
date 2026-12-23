// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The claim of a descriptor, where the file table meets the capability tables.

use azos_fs::FdTable;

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
