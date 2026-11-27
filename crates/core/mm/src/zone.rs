// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A zoned frame never leaves its type. `pmm::free` of a tagged frame goes to that zone's list, and only the same zone takes it back. The high-water mark stays (Kconfig `PMM_ZONE_MAX_PAGES`). `free_pages` counts those frames free, and a general allocation still cannot have them.
//! Only order-0 frames. A user page later given to a zone is not protected against a stale pointer to that data page. The zones stop a zoned frame becoming data. Task, capability, endpoint and MemObj slots are static tables, so they are already one type.

use core::sync::atomic::Ordering;
use crate::frame::{FrameTable, Pfn, F_ALLOCATED, F_CACHED, NIL};

/// Tag stored in `FrameDesc::zone`. `0` is no zone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Zone {
    /// Every level, user and kernel-half copies.
    PageTable = 1,
    /// Shared submission and completion rings the kernel parses.
    Ring = 2,
}

pub const ZONES: usize = 2;

impl Zone {
    pub const ALL: [Zone; ZONES] = [Zone::PageTable, Zone::Ring];

    #[inline(always)]
    pub const fn tag(self) -> u32 { self as u32 }

    #[inline(always)]
    pub const fn index(self) -> usize { self as usize - 1 }

    #[inline(always)]
    pub const fn of_tag(tag: u32) -> Option<Zone> {
        match tag {
            1 => Some(Zone::PageTable),
            2 => Some(Zone::Ring),
            _ => None,
        }
    }
}

/// Stack through `next`. `total` counts free and handed out.
pub struct ZoneList {
    head: u32,
    pooled: u32,
    total: u32,
}

impl ZoneList {
    pub const fn new() -> ZoneList { ZoneList { head: NIL, pooled: 0, total: 0 } }

    pub fn reset(&mut self) { *self = ZoneList::new(); }

    #[inline(always)]
    pub fn pooled(&self) -> usize { self.pooled as usize }

    #[inline(always)]
    pub fn total(&self) -> usize { self.total as usize }

    #[inline]
    pub fn pop(&mut self, t: &FrameTable) -> Option<Pfn> {
        if self.head == NIL { return None; }
        let idx = self.head as usize;
        let d = t.at(idx);
        self.head = d.next.load(Ordering::Relaxed);
        self.pooled -= 1;
        d.next.store(NIL, Ordering::Relaxed);
        d.flags.store(F_ALLOCATED, Ordering::Relaxed);
        d.refcount.store(0, Ordering::Relaxed);
        Some(t.pfn(idx))
    }

    /// `idx` is `F_CACHED`: free, in nobody's list.
    #[inline]
    pub fn push(&mut self, t: &FrameTable, idx: usize) {
        let d = t.at(idx);
        d.flags.store(F_CACHED, Ordering::Relaxed);
        d.next.store(self.head, Ordering::Relaxed);
        self.head = idx as u32;
        self.pooled += 1;
    }

    /// `limit == 0` is no bound. On `true` the total has grown. The caller tags a buddy frame or calls [`ZoneList::ungrow`].
    #[inline]
    pub fn grow(&mut self, limit: usize) -> bool {
        if limit != 0 && self.total as usize >= limit { return false; }
        self.total += 1;
        true
    }

    #[inline]
    pub fn ungrow(&mut self) { self.total -= 1; }
}

#[inline]
pub fn tag_frame(t: &FrameTable, pfn: Pfn, z: Zone) {
    if let Some(d) = t.get(pfn) { d.zone.store(z.tag(), Ordering::Relaxed); }
}
