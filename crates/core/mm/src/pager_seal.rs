// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// The loader's last step on an image's pages, once their bytes are in place: `[s, e)` goes read-only and no later call unmaps, remaps or makes it writable. A fork's child inherits the seal, an exec starts a space without one.
/// Canary `seal-ignored-canary`: the pages are protected and the range is not held.
pub fn seal_range(r: SpaceRef, s: usize, e: usize) -> Result<(), MapError> {
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        sp.open();
        let res = sp.seals.add(s, e);
        if res.is_err() {
            sp.close_unused();
            return res;
        }
    }
    vmm::protect_user_range(r.root(), s, e, false);
    Ok(())
}

/// Does `[s, e)` touch a sealed range?
pub fn sealed_overlaps(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.seals.overlaps(s, e))
}

/// The sealed ranges of `r`, for a report. Returns how many were written to `out`.
pub fn sealed_ranges(r: SpaceRef, out: &mut [(usize, usize)]) -> usize {
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return 0 };
    let held = sp.seals.as_slice();
    let n = held.len().min(out.len());
    out[..n].copy_from_slice(&held[..n]);
    n
}

/// A fork's child holds what its parent sealed. Canary `fork-seal-dropped-canary`: it does not.
pub(super) fn inherit_seals(parent: SpaceRef, child: SpaceRef) {
    if cfg!(feature = "fork-seal-dropped-canary") {
        return;
    }
    let seals = parent.lock().filter(|sp| sp.recorded).map(|sp| sp.seals);
    let Some(seals) = seals.filter(|s| !s.is_empty()) else { return };
    if let Some(mut c) = child.lock() {
        c.open();
        c.seals = seals;
    }
}

/// `Sealed` when `[s, e)` touches a sealed range, for the calls that change a range's layout or permission.
pub(super) fn unsealed(r: SpaceRef, s: usize, e: usize) -> Result<(), MapError> {
    if sealed_overlaps(r, s, e) { Err(MapError::Sealed) } else { Ok(()) }
}
