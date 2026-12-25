// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Program the [`DmaAddr`] from [`DmaDomain::map`]. With no IOMMU that is the physical address. An IOVA must not be assumed equal to the PA. No allocator and no locks here.
#![no_std]

pub mod alloc;
pub mod bind;
pub mod cache;
pub mod ccache;
pub mod domain;
pub mod irq_remap;
pub mod order;
pub mod owned;
pub mod registry;

pub use alloc::{alloc_below, canary_free_anyway, free_after_failed_map, leaked_bytes, note_leak, unmap_and_free, unmap_kept, PageSource};
pub use irq_remap::InterruptRemapping;
pub use domain::{DmaDomain, DomainKind, DomainOps, IdentityDomain, SoftState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaAddr(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ToDevice,
    FromDevice,
    Bidirectional,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    TableFull,
    /// `unmap` named a range that is not mapped, or was unmapped already. A driver bug. Do not retry.
    NotMapped,
    /// Zero length, or `addr + len` overflows.
    BadRange,
    OutsideRam,
    /// The buffer sits outside what the device can address, and this domain has no IOMMU to remap it. A bounce buffer is the remaining option.
    NeedsBounce,
    NoMemory,
    Iommu,
    /// A map failed after the translation was written, and the unit did not confirm taking it back. The device may still reach the range, so the frames stay out of the allocator.
    MaybeMapped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddrRange {
    pub start: u64,
    /// Exclusive end.
    pub end: u64,
}

impl AddrRange {
    pub const fn new(start: u64, end: u64) -> Self {
        AddrRange { start, end }
    }

    /// Whether `[addr, addr+len)` lies entirely inside. Overflow is not a range: a wrapping add, or a saturating add when `end == u64::MAX`, can report a fit.
    pub const fn contains_range(&self, addr: u64, len: u64) -> bool {
        match addr.checked_add(len) {
            Some(far_end) => addr >= self.start && far_end <= self.end,
            None => false,
        }
    }
}

/// Device window when the caller has nothing narrower. QEMU `virt` virtio addresses all of RAM, so the no-IOMMU default is the whole 64-bit space. A 32-bit master passes its own range.
pub const FULL_RANGE: AddrRange = AddrRange::new(0, u64::MAX);

/// Whether streaming `[phys, phys+len)` must be copied into a bounce buffer. False when an IOMMU is active. Cache maintenance is separate ([`cache`]).
pub const fn needs_bounce(iommu_active: bool, device_capable: AddrRange, phys: u64, len: u64) -> bool {
    if iommu_active {
        return false;
    }
    !device_capable.contains_range(phys, len)
}
