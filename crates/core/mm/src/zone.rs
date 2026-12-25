// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A zoned frame never leaves its type. `pmm::free` of a tagged frame goes to that zone's list, and only the same zone takes it back. The high-water mark stays, up to [`bound`]. `free_pages` counts those frames free, and a general allocation still cannot have them.
//! A zoned run of contiguous frames goes back to the pool of its zone and joins the free runs it touches, so a zone grows only when no pooled run holds the request.
//! An idle zone keeps its frames too. Erasing one before a general allocation got it would hide its old bytes, not stop a write through a stale kernel pointer or table entry from landing in the new owner's data.
//! A user page later given to a zone is not protected against a stale pointer to that data page. The zones stop a zoned frame becoming data. Task, capability, endpoint and MemObj slots are static tables, so they are already one type.

use core::sync::atomic::Ordering;
use crate::frame::{FrameTable, Pfn, F_ALLOCATED, F_CACHED, NIL, NOT_HEAD};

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

/// The most frames zone `z` may own on a machine of `frames`: `fixed` for every zone unless it is 0, else the zone's share of them.
pub fn bound(z: Zone, frames: usize, fixed: usize) -> usize {
    if fixed != 0 { return fixed; }
    let percent = match z {
        Zone::PageTable => azos_limits::PMM_ZONE_PAGE_TABLE_PCT,
        Zone::Ring => azos_limits::PMM_ZONE_RING_PCT,
    } as usize;
    (frames / 100 * percent + frames % 100 * percent / 100).max(1)
}

/// Class `k` lists the pooled runs of `2^k` to `2^(k+1) - 1` frames.
const CLASSES: usize = u32::BITS as usize;

/// Free runs, no two of them touching, linked through `next` and `prev` of their first frame. A run's length is in `order` of its first and last frame, `NOT_HEAD` in every other zoned frame. `pooled` counts free frames, `total` free and handed out.
pub struct ZoneList {
    heads: [u32; CLASSES],
    pooled: u32,
    total: u32,
}

/// Length of the pooled run of zone `tag` with an end at `idx`, `0` for none. `F_CACHED` does not tell: a frame another hart is freeing has it before it is in the list.
fn pooled_at(t: &FrameTable, idx: usize, tag: u32) -> usize {
    let d = t.at(idx);
    // Pairs with `tag_frame`: a frame seen with the tag is seen without the order the buddy lists gave it.
    if d.zone.load(Ordering::Acquire) != tag { return 0; }
    match d.order.load(Ordering::Relaxed) {
        NOT_HEAD => 0,
        n => n as usize,
    }
}

impl ZoneList {
    pub const fn new() -> ZoneList { ZoneList { heads: [NIL; CLASSES], pooled: 0, total: 0 } }

    pub fn reset(&mut self) { *self = ZoneList::new(); }

    #[inline(always)]
    pub fn pooled(&self) -> usize { self.pooled as usize }

    #[inline(always)]
    pub fn total(&self) -> usize { self.total as usize }

    fn link(&mut self, t: &FrameTable, lo: usize, n: usize) {
        let head = &mut self.heads[n.ilog2() as usize];
        let d = t.at(lo);
        d.prev.store(NIL, Ordering::Relaxed);
        d.next.store(*head, Ordering::Relaxed);
        if *head != NIL { t.at(*head as usize).prev.store(lo as u32, Ordering::Relaxed); }
        *head = lo as u32;
        d.order.store(n as u32, Ordering::Relaxed);
        t.at(lo + n - 1).order.store(n as u32, Ordering::Relaxed);
    }

    fn unlink(&mut self, t: &FrameTable, lo: usize, n: usize) {
        let head = &mut self.heads[n.ilog2() as usize];
        let d = t.at(lo);
        let (prev, next) = (d.prev.load(Ordering::Relaxed), d.next.load(Ordering::Relaxed));
        let (p, x, me) = (prev as usize, next as usize, lo as u32);
        let back = if prev == NIL { *head == me } else { p < t.len() && t.at(p).next.load(Ordering::Relaxed) == me };
        let fwd = next == NIL || (x < t.len() && t.at(x).prev.load(Ordering::Relaxed) == me);
        assert!(back && fwd, "pmm zone: corrupt run list at frame index {lo}");
        if prev == NIL { *head = next } else { t.at(p).next.store(next, Ordering::Relaxed) }
        if next != NIL { t.at(x).prev.store(prev, Ordering::Relaxed); }
        d.next.store(NIL, Ordering::Relaxed);
        d.prev.store(NIL, Ordering::Relaxed);
        d.order.store(NOT_HEAD, Ordering::Relaxed);
        t.at(lo + n - 1).order.store(NOT_HEAD, Ordering::Relaxed);
    }

    /// Frames `idx .. idx + n`, `n > 0`, all of one zone, are free and in nobody's list.
    pub fn push_run(&mut self, t: &FrameTable, idx: usize, n: usize) {
        for i in idx..idx + n {
            t.at(i).flags.store(F_CACHED, Ordering::Relaxed);
        }
        let tag = t.at(idx).zone.load(Ordering::Relaxed);
        let (mut lo, mut end) = (idx, idx + n);
        let below = if lo == 0 { 0 } else { pooled_at(t, lo - 1, tag) };
        if below != 0 {
            lo -= below;
            self.unlink(t, lo, below);
        }
        let above = if end == t.len() { 0 } else { pooled_at(t, end, tag) };
        if above != 0 {
            self.unlink(t, end, above);
            end += above;
        }
        self.link(t, lo, end - lo);
        self.pooled += n as u32;
    }

    /// First frame and length of a pooled run of at least `n` frames: the smallest of its class, else one of the next class that has any. One frame never walks.
    fn find(&self, t: &FrameTable, n: usize) -> Option<(usize, usize)> {
        let len_of = |head: u32| t.at(head as usize).order.load(Ordering::Relaxed) as usize;
        let class = n.checked_ilog2()? as usize;
        let mut best: Option<(usize, usize)> = None;
        let mut cur = *self.heads.get(class)?;
        while cur != NIL {
            let len = len_of(cur);
            if len >= n && best.is_none_or(|(_, b)| len < b) {
                best = Some((cur as usize, len));
                if len == n { break; }
            }
            cur = t.at(cur as usize).next.load(Ordering::Relaxed);
        }
        best.or_else(|| {
            let head = *self.heads[class + 1..].iter().find(|&&h| h != NIL)?;
            Some((head as usize, len_of(head)))
        })
    }

    /// The first `n` frames of a pooled run that holds them; the rest of it stays pooled.
    pub fn take_run(&mut self, t: &FrameTable, n: usize) -> Option<Pfn> {
        let (lo, len) = self.find(t, n)?;
        self.unlink(t, lo, len);
        if len > n { self.link(t, lo + n, len - n); }
        self.pooled -= n as u32;
        for i in lo..lo + n {
            let d = t.at(i);
            d.flags.store(F_ALLOCATED, Ordering::Relaxed);
            d.refcount.store(0, Ordering::Relaxed);
        }
        Some(t.pfn(lo))
    }

    /// `limit == 0` is no bound. On `true` the total has grown. The caller tags a buddy frame or calls [`ZoneList::ungrow`].
    #[inline]
    pub fn grow(&mut self, limit: usize) -> bool { self.grow_by(1, limit) }

    #[inline]
    pub fn ungrow(&mut self) { self.ungrow_by(1) }

    /// [`ZoneList::grow`] by `n` frames at once: all or none.
    #[inline]
    pub fn grow_by(&mut self, n: usize, limit: usize) -> bool {
        let Some(after) = (self.total as usize).checked_add(n) else { return false };
        if after > u32::MAX as usize || (limit != 0 && after > limit) { return false; }
        self.total = after as u32;
        true
    }

    #[inline]
    pub fn ungrow_by(&mut self, n: usize) { self.total -= n as u32; }
}

#[inline]
pub fn tag_frame(t: &FrameTable, pfn: Pfn, z: Zone) {
    if let Some(d) = t.get(pfn) { d.zone.store(z.tag(), Ordering::Release); }
}
