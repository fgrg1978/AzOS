// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// The loader's last step on an image's pages, once their bytes are in place: `[s, e)` goes read-only and no later call unmaps, remaps or makes it writable. A fork's child inherits the seal, an exec starts a space without one.
/// Canary `seal-ignored-canary`: the pages are protected and the range is not held.
pub fn seal_range(r: SpaceRef, s: usize, e: usize) -> Result<(), MapError> {
    hold_range(r, s, e).map(|_| ())
}

/// How many pages of the range are mapped, and read-only from here on.
fn hold_range(r: SpaceRef, s: usize, e: usize) -> Result<usize, MapError> {
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        sp.open();
        if let Err(why) = sp.seals.add(s, e) {
            sp.close_unused();
            return Err(why);
        }
    }
    Ok(vmm::protect_memobj_mapping(r.root(), s, (e - s) / PAGE_SIZE, false, false))
}

/// [`seal_range`] over each range that is not empty, whose pages the loader has all mapped. False: one could not be sealed or a
/// page of it is not there read-only, and the space must not run.
pub fn seal_ranges(r: SpaceRef, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().all(|&(s, e)| s == e || hold_range(r, s, e) == Ok((e.wrapping_sub(s)) / PAGE_SIZE))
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

/// A fork's child holds what its parent sealed. Canary `clone-seal-dropped-canary`: it does not.
pub(super) fn inherit_seals(parent: SpaceRef, child: SpaceRef) {
    if cfg!(feature = "clone-seal-dropped-canary") {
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
