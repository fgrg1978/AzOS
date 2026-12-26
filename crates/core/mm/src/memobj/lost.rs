// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which memory objects a bad frame belongs to.

use super::*;

/// More objects than share one frame: an object and its kernel views.
pub const LOST_MAX: usize = 4;

/// Pages looked at in one hold of the table's lock, which the timer interrupt and every fault wait for.
const PAGES_PER_HOLD: usize = 64;

/// The live objects that hold the frame at `phys`, by packed reference, and how many. A walk of the whole table: for an error, not
/// for a fault. The frame is out of service already, so no object made during the walk can take it.
pub fn memobj_holding_frame(phys: usize) -> ([u32; LOST_MAX], usize) {
    let page = phys & !(azos_arch::PAGE_SIZE - 1);
    let mut out = ([0; LOST_MAX], 0);
    for i in 0..slots() {
        if out.1 == LOST_MAX {
            break;
        }
        if let Some(r) = holds(i, page) {
            out.0[out.1] = r;
            out.1 += 1;
        }
    }
    out
}

/// The object of slot `i`, if it holds `page`. Another object in the slot by the next hold ends the look: the first one is gone.
fn holds(i: usize, page: usize) -> Option<u32> {
    let mut seen = None;
    let mut from = 0;
    loop {
        let regions = MEMOBJS.lock();
        let o = &regions[i];
        if !o.active || seen.is_some_and(|generation| generation != o.generation) {
            return None;
        }
        seen = Some(o.generation);
        let to = o.page_count.min(from + PAGES_PER_HOLD);
        if (from..to).any(|p| o.frame(p) == Some(page)) {
            return Some(LAYOUT.pack(i as u32, o.generation));
        }
        if to == o.page_count {
            return None;
        }
        share::let_go(regions);
        from = to;
    }
}
