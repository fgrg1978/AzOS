// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A revoke that will take a write mapping from another Domain tells it first, and waits a short time for it to unmap.
//!
//! The told Domain still holds its capability while the revoker waits, so it can end its stores and unmap by its own handle. The
//! revoke then runs as it always does: what it answers still means that nobody it reached has access left.

use super::*;

/// How long a revoker waits for the Domains it told (Kconfig `MM_WRITE_REVOKE_NOTICE_MS`).
pub const WRITE_REVOKE_NOTICE_MS: u64 = azos_limits::MM_WRITE_REVOKE_NOTICE_MS as u64;

/// The Domains a revoke told, by holder key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    keys: [u32; MAX_MEMOBJ_HOLDERS],
    n: usize,
}

impl Told {
    pub const NONE: Told = Told { keys: [0; MAX_MEMOBJ_HOLDERS], n: 0 };

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn keys(&self) -> &[u32] {
        &self.keys[..self.n]
    }
}

/// Does a revoke wait for anybody? Not with the option 0 (its default from the Separation level), not while the writable shared
/// mappings are contained, and never for a real-time revoker.
pub fn write_revoke_waits(notice_ms: u64, contained: bool, revoker_rt: bool) -> bool {
    notice_ms != 0 && !contained && !revoker_rt
}

/// Before `revoker` revokes a capability with `WRITE` over `r`: tell (`tell`) each other Domain that holds a writable mapping of
/// it and that the revoke reaches (`below`). Those `tell` found no watch for are not waited for: they were not told. Nothing is told
/// when the revoke would not wait ([`write_revoke_waits`]). `below` and `tell` run with no lock of this table held.
///
/// Mutant `write-notice-every-holder`: a Domain the revoke does not reach is told too.
pub fn memobj_write_revoke_tell(r: u32, revoker: u32, revoker_rt: bool, below: impl Fn(u32) -> bool, tell: impl Fn(u32) -> bool) -> Told {
    let mut writers = Told::NONE;
    {
        let regions = MEMOBJS.lock();
        if !write_revoke_waits(WRITE_REVOKE_NOTICE_MS, regions.contained, revoker_rt) {
            return Told::NONE;
        }
        let Ok(i) = live_index(&regions, r) else { return Told::NONE };
        for h in regions[i].holders.iter().filter(|h| h.refs > 0 && h.key != revoker && writes(h)) {
            writers.keys[writers.n] = h.key;
            writers.n += 1;
        }
    }
    let mut told = Told::NONE;
    for &key in writers.keys() {
        if below(key) && tell(key) {
            told.keys[told.n] = key;
            told.n += 1;
        }
    }
    told
}

/// A mapping that writes now or may be raised to write.
fn writes(h: &MemHolder) -> bool {
    h.is_mapped() && (h.map_write || h.map_max_write)
}

/// Has every Domain in `told` given up its writable mapping of `r`? An object that is gone has none left.
///
/// Mutant `write-notice-settled-at-once`: the revoker never waits.
pub fn memobj_write_revoke_settled(r: u32, told: &Told) -> bool {
    let regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return true };
    !regions[i].holders.iter().any(|h| h.refs > 0 && told.keys().contains(&h.key) && writes(h))
}
