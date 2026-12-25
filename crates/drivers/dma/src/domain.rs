// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Map a physical buffer to the bus address a device is told.
//! [`IdentityDomain`] does not check. [`SoftState`] checks and records mappings but cannot stop a device that ignores them. Hardware refuses every unmapped page.

use crate::{needs_bounce, AddrRange, Direction, DmaAddr, DmaError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainKind {
    Identity,
    Soft,
    /// Hardware IOMMU. The string is the flavour (`"riscv-iommu"`, `"smmuv3"`, `"vt-d"`, `"amd-vi"`).
    Iommu(&'static str),
}

/// `&mut self` bookkeeping. A host test drives this directly.
pub trait DomainOps {
    /// Map `[pa, pa + len)` for `dir`. Returns the bus address of the first byte. The run stays contiguous.
    fn map(&mut self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError>;
    /// Drop a mapping [`Self::map`] returned. Bus address and length must match.
    fn unmap(&mut self, bus: DmaAddr, len: usize) -> Result<(), DmaError>;
    /// Pay the translation flush earlier unmaps still owe. Frames of those unmaps go back to the allocator only after this succeeds.
    fn settle(&mut self) -> Result<(), DmaError> {
        Ok(())
    }
    /// Whether devices snoop CPU caches. If not, bracket each transfer with `cache::sync_for_device` and `cache::sync_for_cpu`.
    fn coherent(&self) -> bool;
    fn kind(&self) -> DomainKind;
    /// Start enforcing, before the device starts and before any buffer is mapped. No hardware means nothing to start.
    fn enable(&mut self) -> Result<(), DmaError> {
        Ok(())
    }
    /// Let the device DMA-write the doorbell page at `doorbell`. A translating domain refuses a page it was not given.
    fn allow_msi(&mut self, _doorbell: u64) -> Result<(), DmaError> {
        Ok(())
    }
    /// As [`DmaDomain::message`].
    fn message(&mut self, (doorbell, data): (u64, u32)) -> Result<(u64, u32), DmaError> {
        self.allow_msi(doorbell)?;
        Ok((doorbell, data))
    }
    /// As [`DmaDomain::cpu_limit`].
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        bus_limit
    }
}

pub trait DmaDomain: Sync {
    fn map(&self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError>;
    fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError>;
    /// Same as [`DomainOps::settle`]. No default: a wrapper that forgot to forward it would free frames the device still reaches.
    fn settle(&self) -> Result<(), DmaError>;
    fn coherent(&self) -> bool;
    fn kind(&self) -> DomainKind;
    /// Start enforcing. Same point in bring-up as [`DomainOps::enable`].
    fn enable(&self) -> Result<(), DmaError>;
    /// Open the MSI doorbell page. Same reason as [`DomainOps::allow_msi`].
    fn allow_msi(&self, doorbell: u64) -> Result<(), DmaError>;
    /// What the device is told to write so that the message `(doorbell, data)` of the interrupt controller arrives, opened for it. The
    /// same one unless the IOMMU gives the device a doorbell of its own; asked again with another doorbell, `data` moves there.
    fn message(&self, (doorbell, data): (u64, u32)) -> Result<(u64, u32), DmaError> {
        self.allow_msi(doorbell)?;
        Ok((doorbell, data))
    }
    /// Highest CPU physical address (inclusive) that maps at or below `bus_limit`. Allocate under this when the device cannot reach past it.
    /// Except on a translated bus (`registry::declare_mmio` with an offset) and behind an IOMMU that hands out addresses of its own, the bus address is the
    /// physical address, so this returns `bus_limit`.
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        bus_limit
    }
    /// CPU physical address behind `bus` when the domain slides the bus but does not remap. The inverse of the add in `map`, or `bus` itself off a translated bus.
    /// An IOMMU bus address does not name a physical address by arithmetic.
    fn phys_of(&self, bus: u64) -> u64 {
        bus
    }
}

fn end_of(pa: u64, len: usize) -> Result<u64, DmaError> {
    if len == 0 {
        return Err(DmaError::BadRange);
    }
    pa.checked_add(len as u64).ok_or(DmaError::BadRange)
}

/// No checks: the bus address is the physical address. Stateless, so [`DmaDomain`] needs no lock.
/// The registry also returns it when nobody installed a domain for the device.
#[derive(Clone, Copy, Debug)]
pub struct IdentityDomain {
    coherent: bool,
}

impl IdentityDomain {
    pub const fn new(coherent: bool) -> Self {
        IdentityDomain { coherent }
    }
}

impl DomainOps for IdentityDomain {
    fn map(&mut self, pa: u64, len: usize, _dir: Direction) -> Result<DmaAddr, DmaError> {
        end_of(pa, len)?;
        Ok(DmaAddr(pa))
    }
    fn unmap(&mut self, _bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        if len == 0 {
            return Err(DmaError::BadRange);
        }
        Ok(())
    }
    fn coherent(&self) -> bool {
        self.coherent
    }
    fn kind(&self) -> DomainKind {
        DomainKind::Identity
    }
}

impl DmaDomain for IdentityDomain {
    fn map(&self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        let mut s = *self;
        DomainOps::map(&mut s, pa, len, dir)
    }
    fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        let mut s = *self;
        DomainOps::unmap(&mut s, bus, len)
    }
    fn settle(&self) -> Result<(), DmaError> {
        Ok(())
    }
    fn coherent(&self) -> bool {
        self.coherent
    }
    fn kind(&self) -> DomainKind {
        DomainKind::Identity
    }
    fn enable(&self) -> Result<(), DmaError> {
        Ok(())
    }
    fn allow_msi(&self, _doorbell: u64) -> Result<(), DmaError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct SoftEntry {
    pa: u64,
    len: usize,
}

/// No IOMMU. `ram` is memory the kernel may let a device touch, `device` is what that device can address, and at most `N` mappings are live.
pub struct SoftState<const N: usize> {
    ram: AddrRange,
    device: AddrRange,
    coherent: bool,
    entries: [Option<SoftEntry>; N],
}

impl<const N: usize> SoftState<N> {
    pub const fn new(ram: AddrRange, device: AddrRange, coherent: bool) -> Self {
        SoftState { ram, device, coherent, entries: [None; N] }
    }
}

impl<const N: usize> DomainOps for SoftState<N> {
    fn map(&mut self, pa: u64, len: usize, _dir: Direction) -> Result<DmaAddr, DmaError> {
        end_of(pa, len)?;
        if !self.ram.contains_range(pa, len as u64) {
            return Err(DmaError::OutsideRam);
        }
        // No IOMMU here, so the device reaches the buffer or the map is refused.
        if needs_bounce(false, self.device, pa, len as u64) {
            return Err(DmaError::NeedsBounce);
        }
        let slot = self.entries.iter().position(|e| e.is_none()).ok_or(DmaError::TableFull)?;
        self.entries[slot] = Some(SoftEntry { pa, len });
        Ok(DmaAddr(pa))
    }

    fn unmap(&mut self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        let slot = self
            .entries
            .iter()
            .position(|e| matches!(e, Some(e) if e.pa == bus.0 && e.len == len))
            .ok_or(DmaError::NotMapped)?;
        self.entries[slot] = None;
        Ok(())
    }

    fn coherent(&self) -> bool {
        self.coherent
    }
    fn kind(&self) -> DomainKind {
        DomainKind::Soft
    }
}
