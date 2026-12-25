// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which DMA domain a device sits in.
//! A PCI device is keyed by requester id (`bus << 8 | device << 3 | function`). A platform device uses the default, through [`declare_mmio`] when its coherence or `dma-ranges` differ.

use azos_common::cell::SetOnce;

use crate::domain::{DmaDomain, IdentityDomain};

/// How many devices may have a domain of their own (the units hand out as many domain ids). The table does not grow.
pub const MAX_BOUND: usize = 64;

static DEFAULT: SetOnce<&'static dyn DmaDomain> = SetOnce::new();
static BOUND: [SetOnce<(u32, &'static dyn DmaDomain)>; MAX_BOUND] = [const { SetOnce::new() }; MAX_BOUND];

/// `v` in the first free slot. Every installer walks the slots in the same order and looks at each value it passes, so of two that clash one sees the other.
fn put_first<V: Copy + 'static>(slots: impl Iterator<Item = &'static SetOnce<V>>, v: V, clash: impl Fn(V) -> bool) -> Result<(), InstallError> {
    for s in slots {
        match s.try_put(v) {
            Ok(()) => return Ok(()),
            Err(there) if clash(there) => return Err(InstallError::Taken),
            Err(_) => {}
        }
    }
    Err(InstallError::Full)
}

/// Unchecked coherent domain used when boot installed no default. Machines that never install one never ask.
static FALLBACK: IdentityDomain = IdentityDomain::new(true);

/// Stand-in for a device with no installed domain. A `const` initialiser, so a driver's `static` state can name it.
pub const fn fallback() -> &'static dyn DmaDomain {
    &FALLBACK
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// Already recorded: a domain for that device or the default, or a register range that overlaps one stored. A reversed range counts.
    Taken,
    /// The fixed table for that kind of install is full ([`MAX_BOUND`] or [`MAX_MMIO`]).
    Full,
}

/// Install the domain used by every device that has none of its own. Once.
pub fn install_default(d: &'static dyn DmaDomain) -> Result<(), InstallError> {
    DEFAULT.try_put(d).map_err(|_| InstallError::Taken)
}

/// Install the domain of PCI device `requester_id`. Once for that device.
pub fn install_for(requester_id: u32, d: &'static dyn DmaDomain) -> Result<(), InstallError> {
    put_first(BOUND.iter(), (requester_id, d), |(dev, _)| dev == requester_id)
}

/// Domain for `requester_id`: its own, else the default, else the unchecked identity stand-in.
pub fn domain_for(requester_id: Option<u32>) -> &'static dyn DmaDomain {
    if let Some(id) = requester_id {
        if let Some((_, d)) = BOUND.iter().filter_map(SetOnce::get).find(|(dev, _)| *dev == id) {
            return d;
        }
    }
    DEFAULT.get().unwrap_or(&FALLBACK)
}

/// Platform devices whose coherence or bus window may differ from the default.
pub const MAX_MMIO: usize = 16;

/// Where a platform device differs from the default domain. Recorded by [`declare_mmio`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioView {
    /// This device's coherence. `None` keeps the default domain's answer.
    pub coherent: Option<bool>,
    /// What the device's bus adds to a CPU physical address. Device-tree `dma-ranges`.
    pub offset: u64,
    /// Highest CPU physical address (inclusive) this bus can reach.
    pub cpu_limit: u64,
}

impl MmioView {
    /// Default domain, with only the coherence overridden. Offset stays zero and the window stays open.
    pub const fn coherent(coherent: bool) -> Self {
        MmioView { coherent: Some(coherent), offset: 0, cpu_limit: u64::MAX }
    }

    /// Default domain behind a bus that adds `offset` to a CPU address at or below `cpu_limit`.
    pub const fn translated(offset: u64, cpu_limit: u64) -> Self {
        MmioView { coherent: None, offset, cpu_limit }
    }

    /// Bus address of a `len`-byte mapping at CPU address `bus` (default-domain numbering).
    /// `None` when that range runs past the window.
    pub const fn bus_of(&self, bus: u64, len: usize) -> Option<u64> {
        match bus.checked_add(len as u64 - 1) {
            Some(end) if end <= self.cpu_limit => Some(bus.wrapping_add(self.offset)),
            _ => None,
        }
    }

    /// CPU address to allocate under so the result stays within this window and `bus_limit`.
    pub const fn cpu_limit_for(&self, bus_limit: u64) -> u64 {
        if self.offset == 0 {
            return if bus_limit < self.cpu_limit { bus_limit } else { self.cpu_limit };
        }
        // CPU [0, cpu_limit] is bus [offset, offset + cpu_limit]. A bus limit below `offset` reaches no CPU address.
        if bus_limit < self.offset {
            return 0;
        }
        let reach = bus_limit - self.offset;
        if reach < self.cpu_limit { reach } else { self.cpu_limit }
    }
}

/// One recorded range of platform-device register bases, and how those devices see the default domain. `[lo, hi]` is inclusive.
struct MmioSlot(SetOnce<((u64, u64), MmioView)>);

impl MmioSlot {
    fn holds(&self, base: u64) -> bool {
        self.0.get().is_some_and(|((lo, hi), _)| lo <= base && base <= hi)
    }

    /// A device gets its slot as a domain only once [`holds`](Self::holds) saw the record.
    fn view(&self) -> MmioView {
        self.0.get().map_or(MmioView::translated(0, u64::MAX), |(_, view)| view)
    }
}

static MMIO: [MmioSlot; MAX_MMIO] = [const { MmioSlot(SetOnce::new()) }; MAX_MMIO];

impl DmaDomain for MmioSlot {
    fn map(&self, pa: u64, len: usize, dir: crate::Direction) -> Result<crate::DmaAddr, crate::DmaError> {
        let v = self.view();
        let b = domain_for(None).map(pa, len, dir)?;
        match v.bus_of(b.0, len) {
            Some(bus) => Ok(crate::DmaAddr(bus)),
            None => {
                let _ = domain_for(None).unmap(b, len);
                Err(crate::DmaError::NeedsBounce)
            }
        }
    }
    fn unmap(&self, bus: crate::DmaAddr, len: usize) -> Result<(), crate::DmaError> {
        domain_for(None).unmap(crate::DmaAddr(bus.0.wrapping_sub(self.view().offset)), len)
    }
    fn settle(&self) -> Result<(), crate::DmaError> {
        domain_for(None).settle()
    }
    fn coherent(&self) -> bool {
        self.view().coherent.unwrap_or_else(|| domain_for(None).coherent())
    }
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        self.view().cpu_limit_for(domain_for(None).cpu_limit(bus_limit))
    }
    fn phys_of(&self, bus: u64) -> u64 {
        domain_for(None).phys_of(bus.wrapping_sub(self.view().offset))
    }
    fn kind(&self) -> crate::DomainKind {
        domain_for(None).kind()
    }
    fn enable(&self) -> Result<(), crate::DmaError> {
        domain_for(None).enable()
    }
    fn allow_msi(&self, doorbell: u64) -> Result<(), crate::DmaError> {
        domain_for(None).allow_msi(doorbell)
    }
}

/// Once: devices with registers in `[lo, hi]` share `view` (coherence, bus offset, window). Record only devices that differ, and never a range that also covers a device which does not share the view.
/// A reversed range or an overlap is [`InstallError::Taken`].
pub fn declare_mmio(lo: u64, hi: u64, view: MmioView) -> Result<(), InstallError> {
    if lo > hi {
        return Err(InstallError::Taken);
    }
    put_first(MMIO.iter().map(|s| &s.0), ((lo, hi), view), |((a, b), _)| a <= hi && lo <= b)
}

/// Domain of the platform device whose registers start at `base`: the default seen through its record, or the plain default if it declared nothing.
pub fn domain_for_mmio(base: u64) -> &'static dyn DmaDomain {
    match MMIO.iter().find(|s| s.holds(base)) {
        Some(s) => s,
        None => domain_for(None),
    }
}
