// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which domain a device sits in.
//!
//! A PCI device is named by its requester id (`bus << 8 | device << 3 |
//! function`), the number every IOMMU flavour keys on. A platform device
//! (virtio-mmio) has none and uses the default domain. Boot installs the
//! default, and one domain per device an IOMMU translates. A driver asks
//! [`domain_for`] at probe and keeps the answer.
//!
//! A platform device can also differ in cache coherence, and in the bus
//! between it and memory. Firmware says so per device, with `dma-coherent` on
//! the node and `dma-ranges` on a bus above it. A Raspberry Pi's VideoCore bus
//! sees RAM at `0xc000_0000`. Boot records the difference with
//! [`declare_mmio`]. [`domain_for_mmio`] is the default domain seen through
//! that record. Mapping rules stay those of the default. `coherent()` is this
//! device's answer. Every bus address is shifted by the bus offset, inside
//! the window the bus reaches.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::domain::{DmaDomain, IdentityDomain};

/// How many devices may have a domain of their own. The table does not grow.
pub const MAX_BOUND: usize = 16;

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const READY: u8 = 2;

struct Slot {
    state: AtomicU8,
    dev: UnsafeCell<u32>,
    domain: UnsafeCell<Option<&'static dyn DmaDomain>>,
}

// SAFETY: `dev` and `domain` are written only by the installer that won
// EMPTY -> WRITING, and read only after a READY load with Acquire.
unsafe impl Sync for Slot {}

impl Slot {
    const fn new() -> Self {
        Slot { state: AtomicU8::new(EMPTY), dev: UnsafeCell::new(0), domain: UnsafeCell::new(None) }
    }

    fn install(&self, dev: u32, d: &'static dyn DmaDomain) -> bool {
        if self.state.compare_exchange(EMPTY, WRITING, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        // SAFETY: this thread won EMPTY -> WRITING, so no other thread reads or writes the fields until READY.
        unsafe {
            *self.dev.get() = dev;
            *self.domain.get() = Some(d);
        }
        self.state.store(READY, Ordering::Release);
        true
    }

    fn get(&self) -> Option<(u32, &'static dyn DmaDomain)> {
        if self.state.load(Ordering::Acquire) != READY {
            return None;
        }
        // SAFETY: READY was loaded with Acquire, pairing with the installer's Release. The fields are not written again.
        unsafe { (*self.domain.get()).map(|d| (*self.dev.get(), d)) }
    }
}

static DEFAULT: Slot = Slot::new();
static BOUND: [Slot; MAX_BOUND] = [const { Slot::new() }; MAX_BOUND];

/// Domain used when boot has not installed a default yet. Unchecked, and
/// coherent. The machines that never install one are the machines that never
/// ask.
static FALLBACK: IdentityDomain = IdentityDomain::new(true);

/// Stand-in domain for a device nobody installed one for. Usable from a
/// `const` initialiser, which is how a driver's `static` state starts.
pub const fn fallback() -> &'static dyn DmaDomain {
    &FALLBACK
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// Already recorded. A domain for that device or for the default, or a
    /// register range that overlaps one already stored. A reversed range counts.
    Taken,
    /// The fixed table for that kind of install is full ([`MAX_BOUND`] or [`MAX_MMIO`]).
    Full,
}

/// Install the domain used by every device that has none of its own. Once.
pub fn install_default(d: &'static dyn DmaDomain) -> Result<(), InstallError> {
    if DEFAULT.install(0, d) { Ok(()) } else { Err(InstallError::Taken) }
}

/// Install the domain of PCI device `requester_id`. Once for that device.
pub fn install_for(requester_id: u32, d: &'static dyn DmaDomain) -> Result<(), InstallError> {
    if BOUND.iter().filter_map(Slot::get).any(|(dev, _)| dev == requester_id) {
        return Err(InstallError::Taken);
    }
    for s in BOUND.iter() {
        if s.install(requester_id, d) {
            return Ok(());
        }
    }
    Err(InstallError::Full)
}

/// Domain for `requester_id`. Its own if one was installed, otherwise the
/// default, otherwise the unchecked identity stand-in.
pub fn domain_for(requester_id: Option<u32>) -> &'static dyn DmaDomain {
    if let Some(id) = requester_id {
        if let Some((_, d)) = BOUND.iter().filter_map(Slot::get).find(|(dev, _)| *dev == id) {
            return d;
        }
    }
    match DEFAULT.get() {
        Some((_, d)) => d,
        None => &FALLBACK,
    }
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

    /// Where the default's bus address `bus` lands on this device's bus.
    ///
    /// `bus` is still the CPU physical address, in the default domain's
    /// numbering, for a mapping `len` bytes long. `None` when that range runs
    /// past the window.
    pub const fn bus_of(&self, bus: u64, len: usize) -> Option<u64> {
        match bus.checked_add(len as u64 - 1) {
            Some(end) if end <= self.cpu_limit => Some(bus.wrapping_add(self.offset)),
            _ => None,
        }
    }

    /// CPU address to allocate under so the result stays within both this window and `bus_limit`. [`DmaDomain::cpu_limit`] is the driver-facing form.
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
struct MmioSlot {
    state: AtomicU8,
    range: UnsafeCell<(u64, u64)>,
    view: UnsafeCell<MmioView>,
}

// SAFETY: `range` and `view` are written only by the installer that won
// EMPTY -> WRITING, and read only after a READY load with Acquire.
unsafe impl Sync for MmioSlot {}

impl MmioSlot {
    const fn new() -> Self {
        MmioSlot { state: AtomicU8::new(EMPTY), range: UnsafeCell::new((0, 0)), view: UnsafeCell::new(MmioView::translated(0, u64::MAX)) }
    }

    fn declare(&self, range: (u64, u64), view: MmioView) -> bool {
        if self.state.compare_exchange(EMPTY, WRITING, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        // SAFETY: the compare-exchange won, so this thread owns `range` and `view` until it stores READY.
        unsafe {
            *self.range.get() = range;
            *self.view.get() = view;
        }
        self.state.store(READY, Ordering::Release);
        true
    }

    fn range(&self) -> Option<(u64, u64)> {
        // SAFETY: the Acquire load of READY pairs with the declarer's Release. `range` is not written after that.
        (self.state.load(Ordering::Acquire) == READY).then(|| unsafe { *self.range.get() })
    }

    fn holds(&self, base: u64) -> bool {
        self.range().is_some_and(|(lo, hi)| lo <= base && base <= hi)
    }

    fn view(&self) -> MmioView {
        // SAFETY: callers reach this only after `holds` has observed READY. `view` does not change after that.
        unsafe { *self.view.get() }
    }
}

static MMIO: [MmioSlot; MAX_MMIO] = [const { MmioSlot::new() }; MAX_MMIO];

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

/// Record how platform devices whose registers start in `[lo, hi]` differ
/// from the default domain.
///
/// `view` carries their coherence, the bus offset, and the window. `lo == hi`
/// is one device. A wider range is every device on a bus that moves DMA the
/// same way, such as a Raspberry Pi's `/soc`. Once per range. Boot records
/// only devices that differ, and never a range that also covers a device
/// which does not share the view. A reversed range or an overlap is
/// [`InstallError::Taken`].
pub fn declare_mmio(lo: u64, hi: u64, view: MmioView) -> Result<(), InstallError> {
    if lo > hi || MMIO.iter().any(|s| s.range().is_some_and(|(a, b)| a <= hi && lo <= b)) {
        return Err(InstallError::Taken);
    }
    for s in MMIO.iter() {
        if s.declare((lo, hi), view) {
            return Ok(());
        }
    }
    Err(InstallError::Full)
}

/// Domain of the platform device whose registers start at `base`. The default,
/// seen through what that device declared, or the plain default if it declared nothing.
pub fn domain_for_mmio(base: u64) -> &'static dyn DmaDomain {
    match MMIO.iter().find(|s| s.holds(base)) {
        Some(s) => s,
        None => domain_for(None),
    }
}
