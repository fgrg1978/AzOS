// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which memory objects a bad frame belongs to.

use super::*;

/// More objects than share one frame: an object and its kernel views.
pub const LOST_MAX: usize = 4;

/// The live objects that hold the frame at `phys`, by packed reference, and how many. A walk of the whole table: for an error, not
/// for a fault.
pub fn memobj_holding_frame(phys: usize) -> ([u32; LOST_MAX], usize) {
    let page = phys & !(azos_arch::PAGE_SIZE - 1);
    let regions = MEMOBJS.lock();
    let mut out = ([0; LOST_MAX], 0);
    for (i, o) in regions.iter().enumerate() {
        if out.1 < LOST_MAX && o.active && (0..o.page_count).any(|p| o.frame(p) == Some(page)) {
            out.0[out.1] = LAYOUT.pack(i as u32, o.generation);
            out.1 += 1;
        }
    }
    out
}
