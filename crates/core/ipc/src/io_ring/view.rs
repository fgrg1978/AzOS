// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a claimed ring's arrays are and how long: the kernel's own copy of what the page's `Geometry` tells ring 3.

use super::*;

/// SQ entries of the ring in each slot, written at its create and never read from the page, which
/// ring 3 can rewrite.
static ENTRIES: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(RING_SQ_SIZE as u32) }; MAX_IO_RINGS];

/// The layout of a ring asked for with `entries` SQ entries, 0 for the default. `None` for a count
/// that is not a power of two between the default and Kconfig `IORING_SQ_MAX`.
pub fn ring_geometry(entries: u64) -> Option<Geometry> {
    let entries = if entries == 0 { RING_SQ_SIZE as u64 } else { entries };
    if entries > azos_limits::IORING_SQ_MAX as u64 {
        return None;
    }
    Geometry::sized(entries as u32, azos_arch::PAGE_SIZE as u32)
}

/// Pages of a ring laid out as `geo`: one run, charged to the owner's Domain.
pub const fn ring_pages(geo: &Geometry) -> usize {
    geo.map_len as usize / azos_arch::PAGE_SIZE
}

pub(super) fn set_entries(i: usize, geo: &Geometry) {
    ENTRIES[i].store(geo.sq_entries, Ordering::Relaxed);
}

/// The layout of the ring in slot `i`.
#[inline(always)]
pub(super) fn geometry_of(i: usize) -> Geometry {
    match ENTRIES[i].load(Ordering::Relaxed) {
        n if n == RING_SQ_SIZE as u32 => RING_GEOMETRY,
        n => Geometry::sized(n, azos_arch::PAGE_SIZE as u32).unwrap_or(RING_GEOMETRY),
    }
}

/// A claimed ring's page and arrays. Indices are masked here, so no caller can leave an array.
#[derive(Clone, Copy)]
pub(super) struct View {
    pub(super) ring: *mut IoRing,
    sq: *const SqEntry,
    cq: *mut CqEntry,
    handles: *const AtomicU64,
    pub(super) sq_len: u32,
    pub(super) cq_len: u32,
}

impl View {
    /// # Safety
    /// `phys` is the page of the ring in slot `i`, claimed for as long as the view is used.
    #[inline(always)]
    pub(super) unsafe fn of(i: usize, phys: usize) -> Self {
        let geo = geometry_of(i);
        let base = azos_mm::addr::phys_to_virt(phys) as *mut u8;
        Self {
            ring: base.cast(),
            sq: base.add(geo.sq_off as usize).cast::<SqEntry>(),
            cq: base.add(geo.cq_off as usize).cast(),
            handles: base.add(geo.cq_handles_off as usize).cast::<AtomicU64>(),
            sq_len: geo.sq_entries,
            cq_len: geo.cq_entries,
        }
    }

    /// The SQ entry at queue position `head`.
    #[inline(always)]
    pub(super) fn sqe(&self, head: u32) -> *const SqEntry {
        self.sq.wrapping_add((head & (self.sq_len - 1)) as usize)
    }

    /// Post a completion at queue position `cq_tail`.
    ///
    /// # Safety
    /// The caller holds the ring's claim and found room for one more completion.
    pub(super) unsafe fn push(&self, cq_tail: u32, user_data: u64, result: i32, flags: u32) {
        *self.cq.add((cq_tail & (self.cq_len - 1)) as usize) = CqEntry { user_data, result, flags };
        (*self.ring).cq_tail.store(cq_tail.wrapping_add(1), Ordering::Release);
    }

    /// The handle slot beside the completion at `cq_tail`.
    ///
    /// # Safety
    /// The caller holds the ring's claim.
    pub(super) unsafe fn handle(&self, cq_tail: u32) -> &AtomicU64 {
        &*self.handles.add((cq_tail & (self.cq_len - 1)) as usize)
    }
}
