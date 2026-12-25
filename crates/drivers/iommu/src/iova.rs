// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a domain's bus addresses come from when they are not the physical ones (Kconfig `IOMMU_IOVA_ALLOC`).

use crate::PAGE;

/// Addresses a domain hands out, `lo..hi`, whole pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    lo: u64,
    hi: u64,
}

const LOW: u64 = 1 << 20;
const FOUR_GIB: u64 = 1 << 32;

/// The first page after the one left free past `last`.
const fn clear_of(last: u64) -> u64 {
    last.saturating_add(2 * PAGE)
}

impl Window {
    /// The largest run of `memory`, `(base, bytes)`, below 4 GiB, so a 32-bit bus master reaches any page. A bridge forwards no address of memory
    /// to another device, which it would do with one of its own windows before the unit sees it. `None`: there is none.
    pub fn of(memory: impl Iterator<Item = (u64, u64)>) -> Option<Self> {
        memory
            .filter_map(|(base, bytes)| {
                let lo = base.max(LOW).checked_next_multiple_of(PAGE)?;
                let hi = base.saturating_add(bytes).min(FOUR_GIB) & !(PAGE - 1);
                (lo < hi).then_some(Window { lo, hi })
            })
            .max_by_key(|w| w.hi - w.lo)
    }

    /// The highest address it hands out.
    pub fn top(&self) -> u64 {
        self.hi - 1
    }

    /// `bytes` of whole pages that no range of `taken` (first and last page) touches, looked for from `next` on and then from the start. A free page is
    /// left after them, so a device that runs past its buffer faults.
    pub fn place(&self, next: u64, bytes: u64, taken: impl Iterator<Item = (u64, u64)> + Clone) -> Option<u64> {
        let (mut at, mut again) = (if (self.lo..self.hi).contains(&next) { next } else { self.lo }, false);
        loop {
            let end = at.checked_add(bytes)?;
            if end > self.hi {
                if again {
                    return None;
                }
                (at, again) = (self.lo, true);
                continue;
            }
            // Each step passes one range whole, so there are at most two for each.
            let in_the_way = taken.clone().filter(|&(first, last)| first <= end && at < clear_of(last)).map(|(_, last)| clear_of(last));
            match in_the_way.max() {
                Some(past) => at = past,
                None => return Some(at),
            }
        }
    }
}
