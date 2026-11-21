// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DMA mapping for drivers.
//!
//! Program the [`DmaAddr`] from [`DmaDomain::map`]. With no IOMMU that bus
//! address is the physical address. An IOMMU domain returns an IOVA it chose.
//! `azos_iommu` happens to pick IOVA == PA and permit only the mapped pages,
//! but a driver must not rely on that. Turning the IOMMU on then changes what
//! this crate returns, not every driver.
//!
//! No allocator and no locks here. `azos_dma_tests` drives the bookkeeping on
//! the host. The kernel wraps the `&mut self` states in a lock
//! (`kernel/src/boot/dma.rs`) and hands out `&self` domains.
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

pub use alloc::{alloc_below, canary_free_anyway, free_after_failed_map, leaked_bytes, note_leak, unmap_and_free, PageSource};
pub use irq_remap::InterruptRemapping;
pub use domain::{DmaDomain, DomainKind, DomainOps, IdentityDomain, SoftState};

/// Bus address to program into the device. An IOVA while an IOMMU domain is
/// active for that device, the physical address otherwise.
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
    /// The domain's mapping table (fixed capacity) is full.
    TableFull,
    /// `unmap` named a range that is not mapped, or was unmapped already.
    /// A driver bug. Do not retry.
    NotMapped,
    /// Zero length, or `addr + len` overflows.
    BadRange,
    /// The buffer is not inside memory the domain may hand to a device.
    OutsideRam,
    /// The buffer sits outside what the device can address, and this domain
    /// has no IOMMU to remap it. A bounce buffer is the remaining option.
    NeedsBounce,
    /// The domain could not get memory for its own tables.
    NoMemory,
    /// The IOMMU refused a command or did not answer.
    Iommu,
    /// A map failed after the translation was written, and the unit did not
    /// confirm taking it back. The device may still reach the range, so the
    /// frames stay out of the allocator.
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

    /// Whether `[addr, addr+len)` lies entirely inside this range.
    ///
    /// Overflow is not a range, so the answer is false. A wrapping add can
    /// report a fit after the end wraps below `start`. A saturating add does
    /// the same when `end == u64::MAX`, because the clamped sum is still
    /// `<= end`.
    pub const fn contains_range(&self, addr: u64, len: u64) -> bool {
        match addr.checked_add(len) {
            Some(far_end) => addr >= self.start && far_end <= self.end,
            None => false,
        }
    }
}

/// Device window used when the caller has nothing narrower.
///
/// QEMU `virt` virtio addresses all of RAM, so the no-IOMMU default is the
/// whole 64-bit space. A 32-bit-only master passes its own range. Treating
/// that narrower window as the default would bounce every buffer above 4 GiB
/// on the machines this crate runs on.
pub const FULL_RANGE: AddrRange = AddrRange::new(0, u64::MAX);

/// Whether streaming `[phys, phys+len)` must be copied into a bounce buffer.
///
/// An active IOMMU can place any physical page at an IOVA inside the
/// device's window, so this is false. With no IOMMU the CPU cannot move the
/// buffer, and the copy is the only way into `device_capable`.
///
/// Maintenance for a non-coherent master is a separate choice ([`cache`]).
/// Mixing the two would hide which reason forced the copy.
pub const fn needs_bounce(iommu_active: bool, device_capable: AddrRange, phys: u64, len: u64) -> bool {
    if iommu_active {
        return false;
    }
    !device_capable.contains_range(phys, len)
}
