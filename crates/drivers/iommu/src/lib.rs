// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Four IOMMUs, one translation stage per device ([`DomainMode`]): block,
//! pass-through, or a page table. No ATS, PASID, nested translation, or
//! interrupt remapping; MSI is untouched and fault queues are polled.
//! Encoders are checked against hand-computed vectors (`tests/host/iommu-tests`),
//! not these constants. Hardware acceptance is out of scope.
#![no_std]
#![forbid(unsafe_code)]

pub mod amdvi;
pub mod domain;
pub mod pgtable;
pub mod riscv;
pub mod smmuv3;
pub mod vtd;

pub use pgtable::{IoPageTable, Perm, PtFormat, PtKind};

/// Page size of the I/O page tables and of every table the units read.
pub const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainMode {
    /// Every access is refused (and recorded).
    Block,
    /// Every access passes through untranslated: bus address == physical.
    Bypass,
    /// Translate through the page table whose root is at `root_pa`.
    Translate { root_pa: u64 },
}

/// Whether `driver` maps every DMA through its function's domain. NVMe and AHCI
/// do only when `storage` is set (`IOMMU_STORAGE_TRANSLATE`); others stay in pass-through.
pub fn maps_its_dma(driver: &str, storage: bool) -> bool {
    match driver {
        "virtio-net-pci" | "virtio-gpu-pci" | "virtio-snd-pci" | "e1000e" | "igc" | "xhci" => true,
        "nvme" | "ahci" => storage && !cfg!(feature = "storage-pass-through-canary"),
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Translating, pass-through the driver accepted, or blocked with no driver.
pub enum Settled {
    Translating,
    PassThrough,
    Blocked,
}

/// `bound`: a driver took the function; `enabled`: it pointed the unit at its domain.
pub const fn settle(bound: bool, enabled: bool) -> Settled {
    match (bound, enabled) {
        (false, _) => Settled::Blocked,
        (true, true) => Settled::Translating,
        (true, false) => Settled::PassThrough,
    }
}

/// What the unit was last told for a function (a [`DomainMode`] without the page table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attached {
    Block,
    Bypass,
    Translate,
}

impl From<DomainMode> for Attached {
    fn from(m: DomainMode) -> Self {
        match m {
            DomainMode::Block => Attached::Block,
            DomainMode::Bypass => Attached::Bypass,
            DomainMode::Translate { .. } => Attached::Translate,
        }
    }
}

/// How each function is attached, as the unit accepted it. The ring-3 window policy trusts this.
pub struct AttachLog<const N: usize> {
    slots: [Option<(u32, Attached)>; N],
}

impl<const N: usize> Default for AttachLog<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AttachLog<N> {
    pub const fn new() -> Self {
        AttachLog { slots: [None; N] }
    }

    /// Record `rid` as `how`. `false` when full: the function reads as unknown and confines nothing.
    pub fn note(&mut self, rid: u32, how: Attached) -> bool {
        let slot = self.slots.iter().position(|s| matches!(s, Some((r, _)) if *r == rid)).or_else(|| self.slots.iter().position(Option::is_none));
        match slot {
            Some(i) => {
                self.slots[i] = Some((rid, how));
                true
            }
            None => false,
        }
    }

    pub fn get(&self, rid: u32) -> Option<Attached> {
        self.slots.iter().flatten().find(|(r, _)| *r == rid).map(|&(_, a)| a)
    }

    /// `rid` is confined: blocked, or translated. Pass-through, a refused attach, and an unnoted function are not.
    pub fn confines(&self, rid: u32) -> bool {
        cfg!(feature = "attach-assumed-canary") || matches!(self.get(rid), Some(Attached::Block | Attached::Translate))
    }
}

/// Attach `rid` as `mode`. `note` runs only after the unit accepts it.
pub fn attach_noting(
    unit: &dyn UnitHandle,
    rid: u32,
    mode: DomainMode,
    note: &mut dyn FnMut(Attached),
) -> Result<(), IommuError> {
    let attached = unit.attach(rid, mode);
    if attached.is_ok() || cfg!(feature = "attach-assumed-canary") {
        note(mode.into());
    }
    attached
}

/// Settle `rid` as `s`. `Translating` notes `Translate`. `Blocked` attaches Block
/// and is noted only if the unit accepts it. Pass-through keeps the boot's note.
pub fn settle_function(
    unit: &dyn UnitHandle,
    rid: u32,
    s: Settled,
    note: &mut dyn FnMut(Attached),
) -> Result<(), IommuError> {
    match s {
        Settled::Translating => {
            note(Attached::Translate);
            Ok(())
        }
        Settled::Blocked => attach_noting(unit, rid, DomainMode::Block, note),
        Settled::PassThrough => Ok(()),
    }
}

/// Enable `domain`; `note` says `Translate` only if the unit took it.
pub fn enable_noting(domain: &mut dyn azos_dma::DomainOps, note: &mut dyn FnMut(Attached)) -> Result<(), azos_dma::DmaError> {
    if cfg!(feature = "translate-assumed-canary") {
        note(Attached::Translate);
    }
    domain.enable()?;
    if !cfg!(feature = "translate-assumed-canary") {
        note(Attached::Translate);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavour {
    Riscv,
    Smmuv3,
    Vtd,
    AmdVi,
}

impl Flavour {
    pub const fn name(self) -> &'static str {
        match self {
            Flavour::Riscv => "riscv-iommu",
            Flavour::Smmuv3 => "smmuv3",
            Flavour::Vtd => "vt-d",
            Flavour::AmdVi => "amd-vi",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuError {
    /// A table or queue page could not be allocated.
    NoMemory,
    /// The unit lacks something this crate needs (the string says what).
    Unsupported(&'static str),
    /// A register did not reach the state the bring-up waits for.
    Timeout(&'static str),
    /// The device id does not fit the device table the unit was set up with.
    DeviceOutOfRange,
    /// The unit reported an error while executing a command.
    Hardware(&'static str),
}

/// 4 KiB zeroed pages by physical address. The CPU uses the implementor's
/// mapping of the same bytes (different on aarch64 and x86_64), one word at a time.
pub trait TableMem: Sync {
    fn alloc_page(&self) -> Option<u64>;
    /// `bytes` of zeroed, physically contiguous memory, address a multiple of `align` (a power of two).
    fn alloc_aligned(&self, bytes: usize, align: usize) -> Option<u64>;
    /// Volatile load of word `idx` at `pa` (a unit may write it). `pa` is from this `TableMem`; `idx` stays in the caller's structure.
    fn read64(&self, pa: u64, idx: usize) -> u64;
    /// Volatile store of word `idx` at `pa` (a unit may read it at any time). `pa` and `idx` as [`TableMem::read64`].
    fn write64(&self, pa: u64, idx: usize, val: u64);
    /// Make CPU stores to `[pa, pa + len)` visible to a unit that does not snoop. No-op if the unit is coherent.
    fn clean(&self, pa: u64, len: usize);
    /// Drop the CPU's cached copy of `[pa, pa + len)` so the next load reads
    /// what the unit wrote. No-op if coherent. The range must already be clean:
    /// zeroing leaves dirty lines, so `clean` it once before enable and never
    /// store to it after (a write-back would cover the unit's record).
    fn invalidate(&self, pa: u64, len: usize);
}

pub fn rd64(mem: &dyn TableMem, pa: u64, idx: usize) -> u64 {
    mem.read64(pa, idx)
}

pub fn wr64(mem: &dyn TableMem, pa: u64, idx: usize, val: u64) {
    mem.write64(pa, idx, val)
}

pub(crate) fn wait_for(tries: u32, mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..tries {
        if cond() {
            return true;
        }
        core::hint::spin_loop();
    }
    cond()
}

/// Polls of a handshake bit before the unit is treated as dead.
pub(crate) const POLL: u32 = 2_000_000;

/// Translating devices a unit holds at once.
pub(crate) const TAGS: usize = 16;

/// Per-device cache tag (ASID, PSCID, or domain id) over `first..first + len`.
/// A flush names one tag, given back once the unit has dropped it.
pub(crate) struct Tags {
    first: u16,
    len: usize,
    /// The device holding tag `first + i`; `FREE` for none.
    owners: [u32; TAGS],
}

const FREE: u32 = u32::MAX;

impl Tags {
    pub(crate) const fn new(first: u16, len: usize) -> Self {
        Tags { first, len: if len < TAGS { len } else { TAGS }, owners: [FREE; TAGS] }
    }

    pub(crate) fn of(&self, dev: u32) -> Option<u16> {
        self.owners[..self.len].iter().position(|&d| d == dev).map(|i| self.first + i as u16)
    }

    pub(crate) fn take(&mut self, dev: u32) -> Option<u16> {
        if let Some(tag) = self.of(dev) {
            return Some(tag);
        }
        let i = self.owners[..self.len].iter().position(|&d| d == FREE)?;
        self.owners[i] = dev;
        Some(self.first + i as u16)
    }

    /// `dev` stopped translating: its tag is free for another device.
    pub(crate) fn release(&mut self, dev: u32) {
        if let Some(d) = self.owners[..self.len].iter_mut().find(|d| **d == dev) {
            *d = FREE;
        }
    }
}

/// A DMA fault, independent of the unit's raw record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaFault {
    pub device_id: u32,
    /// IOVA that faulted. For a table-structure fault, the address the walk was on.
    pub fault_addr: u64,
    pub kind: FaultKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// No translation, or it does not permit the access. VT-d reports a non-present
    /// entry as the missing permission; RISC-V reports a page fault.
    UnmappedIova,
    /// The device's table entry is missing, invalid, or malformed.
    BadDeviceEntry,
    /// A cause this crate does not name. Still reported, so the fault stays visible.
    Other(u32),
}

pub trait IommuUnit: Send {
    fn flavour(&self) -> Flavour;
    fn pt_format(&self) -> PtFormat;
    /// Put device `dev` (a PCI requester id) in `mode`. Returns once the unit has executed it.
    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError>;
    /// Drop cached translations of device `dev`. Called after a mapping goes away or loses a permission.
    fn flush(&mut self, dev: u32) -> Result<(), IommuError>;
    /// Hand every pending fault record to `sink`. Returns how many.
    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize;
}

/// A unit shared by domains, behind the kernel's lock.
pub trait UnitHandle: Sync {
    fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError>;
    fn flush(&self, dev: u32) -> Result<(), IommuError>;
    fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize;
}
