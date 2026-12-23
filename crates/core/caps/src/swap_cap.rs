// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The resource of a `Cap<Swap>` is the place of its `[swap.NAME]` row in this table, filled when a topology row grants the capability. No op takes a name: the holder reaches the row its capability names and no other.

use azos_abi::cap::swap_name;
use azos_sync::SpinLock;

use crate::cap::{targets, Cap, CapPerms};

/// Rows the table holds. Kconfig `TOPOLOGY_MAX_SWAPS` is at most this (asserted where both are in sight).
pub const SWAP_ROWS_MAX: usize = 4;

struct Rows {
    names: [[u8; swap_name::MAX]; SWAP_ROWS_MAX],
    lens: [u8; SWAP_ROWS_MAX],
    count: usize,
}

static ROWS: SpinLock<Rows> = SpinLock::new(Rows { names: [[0; swap_name::MAX]; SWAP_ROWS_MAX], lens: [0; SWAP_ROWS_MAX], count: 0 });

/// The resource of row `name`, interning it; `None` for a name [`swap_name::is_valid`] refuses or a full table.
pub fn swap_resource(name: &[u8]) -> Option<u32> {
    if !swap_name::is_valid(name) {
        return None;
    }
    let mut t = ROWS.lock();
    if let Some(i) = (0..t.count).find(|&i| &t.names[i][..t.lens[i] as usize] == name) {
        return Some(i as u32);
    }
    if t.count >= SWAP_ROWS_MAX {
        return None;
    }
    let i = t.count;
    t.names[i][..name.len()].copy_from_slice(name);
    t.lens[i] = name.len() as u8;
    t.count += 1;
    Some(i as u32)
}

/// The resource row `name` was interned under, without interning it: a row no grant names has none, and no capability can name it.
pub fn swap_resource_of(name: &[u8]) -> Option<u32> {
    let t = ROWS.lock();
    (0..t.count).find(|&i| &t.names[i][..t.lens[i] as usize] == name).map(|i| i as u32)
}

/// The row a resource names: its bytes into `out`, and their count.
pub fn swap_row(resource: u32, out: &mut [u8; swap_name::MAX]) -> Option<usize> {
    let t = ROWS.lock();
    let i = resource as usize;
    (i < t.count).then(|| {
        let n = t.lens[i] as usize;
        out[..n].copy_from_slice(&t.names[i][..n]);
        n
    })
}

/// Mint a `Cap<Swap>` on the row `target` (`swap.NAME`) into `tid`: `WRITE` and nothing else, so the holder can neither lend nor copy it. Any other right is refused. Canary `swap-grant-lendable-canary`: it also carries the right to hand it on.
pub fn swap_grant_cap(tid: u32, target: &str, perms: CapPerms) -> Option<Cap<targets::Swap>> {
    if perms != CapPerms::WRITE {
        return None;
    }
    let resource = swap_resource(swap_name::of_target(target)?.as_bytes())?;
    let granted = if cfg!(feature = "swap-grant-lendable-canary") { perms.union(CapPerms::DELEGATE) } else { perms };
    crate::cap_store::grant::<targets::Swap>(tid, granted, resource)
}

/// Empty the table (host tests only).
#[doc(hidden)]
pub fn __swap_rows_reset_for_tests() {
    ROWS.lock().count = 0;
}
