// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which ring's record goes out next, for the one reader of several rings.

pub(super) trait Sources {
    /// Why no record can go out now.
    type Stop;
    fn rings(&self) -> usize;
    /// Whether a record of `ring` waits here to go out.
    fn has(&self, ring: usize) -> bool;
    /// Read the next record of `ring`. False when it has none.
    fn load(&mut self, ring: usize) -> Result<bool, Self::Stop>;
    fn ts(&self, ring: usize) -> u64;
}

/// The ring of the oldest record here, once every ring has one or is empty.
pub(super) fn oldest<S: Sources>(s: &mut S) -> Result<Option<usize>, S::Stop> {
    loop {
        let mut took = false;
        for ring in 0..s.rings() {
            if !s.has(ring) {
                took |= s.load(ring)?;
            }
        }
        // A ring found empty before that record was read may have an older one: its producer can
        // have published there first. Each turn takes a record of one more ring, so it ends.
        if !took {
            break;
        }
    }
    let here = (0..s.rings()).filter(|&r| s.has(r));
    // Canary: the first ring with a record.
    Ok(if cfg!(feature = "canary-record-unordered") { here.min() } else { here.min_by_key(|&r| (s.ts(r), r)) })
}
