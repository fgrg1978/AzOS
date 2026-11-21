// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a driver maps its buffers through.
//!
//! [`DmaDomain::map`] turns a physical buffer into the bus address the device
//! is told. [`DmaDomain::unmap`] takes that mapping back.
//!
//! [`IdentityDomain`] does no checking. The bus address is the physical
//! address. [`SoftState`] is for a board with no IOMMU. Every map is checked
//! against RAM the kernel may share and against what the device can address,
//! and recorded so a second unmap is caught. It cannot stop a device that
//! ignores its descriptors. It does stop a driver from handing over the wrong
//! page. An `azos_iommu` domain checks too, and the hardware refuses every
//! page that was not mapped.
//!
//! [`DomainOps`] is the `&mut self` bookkeeping a host test drives.
//! [`DmaDomain`] is the `&self` object a driver holds. The kernel builds one
//! from the other with a lock.

use crate::{needs_bounce, AddrRange, Direction, DmaAddr, DmaError};

/// Which kind of domain this is. Boot prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainKind {
    Identity,
    Soft,
    /// A hardware IOMMU domain. The string names the flavour
    /// (`"riscv-iommu"`, `"smmuv3"`, `"vt-d"`, `"amd-vi"`).
    Iommu(&'static str),
}

/// `&mut self` bookkeeping of one domain. A host test drives this directly.
pub trait DomainOps {
    /// Make `[pa, pa + len)` reachable by the device for `dir`. Returns the
    /// bus address of the first byte. The run stays contiguous in bus space.
    fn map(&mut self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError>;
    /// Drop a mapping [`Self::map`] returned. Bus address and length must match.
    fn unmap(&mut self, bus: DmaAddr, len: usize) -> Result<(), DmaError>;
    /// Whether devices in this domain snoop the CPU caches. If they do not,
    /// the driver brackets each transfer with `cache::sync_for_device` and
    /// `cache::sync_for_cpu`.
    fn coherent(&self) -> bool;
    fn kind(&self) -> DomainKind;
    /// Start enforcing. After this the device reaches what is mapped and
    /// nothing else. A domain with no hardware has nothing to start. Call it
    /// once the buffers are mapped, and before the device is started.
    fn enable(&mut self) -> Result<(), DmaError> {
        Ok(())
    }
    /// Let the device write the interrupt doorbell page that holds physical
    /// address `doorbell`. A message-signalled interrupt is a DMA write, and
    /// a translating domain refuses any page it was not given. A domain that
    /// refuses nothing has nothing to open.
    fn allow_msi(&mut self, _doorbell: u64) -> Result<(), DmaError> {
        Ok(())
    }
}

/// `&self` domain a driver holds for its device.
pub trait DmaDomain: Sync {
    fn map(&self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError>;
    fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError>;
    fn coherent(&self) -> bool;
    fn kind(&self) -> DomainKind;
    /// Start enforcing. Same point in bring-up as [`DomainOps::enable`].
    fn enable(&self) -> Result<(), DmaError>;
    /// Open the MSI doorbell page. Same reason as [`DomainOps::allow_msi`].
    fn allow_msi(&self, doorbell: u64) -> Result<(), DmaError>;
    /// Highest CPU physical address (inclusive) whose mapping lands at or below
    /// bus address `bus_limit`. Allocate under this for a device that can only
    /// reach `bus_limit`.
    ///
    /// Everywhere except a translated bus (`registry::declare_mmio` with an
    /// offset) the bus address is the physical address, so this returns
    /// `bus_limit` unchanged.
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        bus_limit
    }
    /// CPU physical address behind bus address `bus`, for a domain that does
    /// not remap pages but may slide the bus. The inverse of the add in `map`.
    /// `bus` itself, except on a translated bus.
    ///
    /// Meaningful for an identity or software-checked domain. An IOMMU bus
    /// address does not name a physical address by arithmetic.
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

/// No IOMMU and no checks. The bus address is the physical address.
///
/// Stateless, so it implements [`DmaDomain`] with no lock around it. The
/// registry also returns it when nobody installed a domain for the device.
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

/// Software-checked domain for a board with no IOMMU.
///
/// VisionFive 2, the K1, QEMU without `riscv-iommu-pci`, `intel-iommu` or an
/// SMMU, or a device the IOMMU does not sit in front of (virtio-mmio). `ram`
/// is memory the kernel may let a device touch. `device` is what that device
/// can address. At most `N` mappings are live.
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
        // No IOMMU in this domain, so the device either reaches the buffer
        // or the map is refused.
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
