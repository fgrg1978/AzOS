// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Five IOMMUs, one translation stage per device ([`DomainMode`]): block, pass-through, or a page table. No ATS, PASID, nested translation, or interrupt remapping. MSI is untouched and fault queues are polled.
//! Encoders are checked against hand-computed vectors, not these constants. Hardware acceptance is out of scope.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod amdvi;
pub mod cover;
pub mod domain;
pub mod fleet;
pub mod group;
pub mod idmap;
pub mod iova;
pub mod pgtable;
pub mod riscv;
pub mod smmuv3;
pub mod virtio;
pub mod vtd;
pub mod vtd_ir;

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

/// When an unmapped page leaves the unit's caches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalidation {
    /// Before `unmap` returns: the device cannot reach the page any more.
    Strict,
    /// Up to `batch` unmaps share one flush (or the next map's, or [`domain::IoDomain::flush_deferred`], which the boot calls
    /// every `flush_ms`). Until then the device can still reach pages it was told are gone.
    Lazy { batch: u8, flush_ms: u64 },
}

impl Invalidation {
    /// How often the boot's periodic task must run: a lazy build also sweeps the owed flushes every `flush_ms`.
    pub const fn sweep_period_ms(self, poll_ms: u64) -> u64 {
        match self {
            Invalidation::Lazy { flush_ms, .. } if poll_ms > flush_ms => flush_ms,
            _ => poll_ms,
        }
    }

    pub const fn of(strict: bool, batch: u8, flush_ms: u64) -> Self {
        if strict && !cfg!(feature = "lazy-always-canary") {
            Invalidation::Strict
        } else {
            Invalidation::Lazy { batch, flush_ms }
        }
    }

    pub const fn is_strict(self) -> bool {
        matches!(self, Invalidation::Strict)
    }
}

/// How the boot places a PCI function behind the unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// An explicit opt-out (`IOMMU_BYPASS`) or the unit's own function.
    Bypass,
    /// Its driver declared it maps all its DMA: a domain of its own.
    Translate,
    /// Its driver hands the device physical addresses.
    Unconfined,
    /// No kernel driver.
    Block,
}

/// PCI class `class` (`base << 16 | sub << 8 | interface`) is a display: the one kind of function that goes on without a driver
/// over the memory the firmware keeps for it.
pub const fn is_display(class: u32) -> bool {
    class >> 16 == 0x03
}

/// `driver` is `None` with no kernel driver, else whether it declared (`hwbus.ids`) that it maps all its DMA.
pub const fn place(bypass: bool, own: bool, driver: Option<bool>) -> Placement {
    if bypass || own {
        return Placement::Bypass;
    }
    match driver {
        Some(true) if !cfg!(feature = "declared-dma-ignored-canary") => Placement::Translate,
        Some(_) => Placement::Unconfined,
        None => Placement::Block,
    }
}

/// What the unit holds a function in from `iommu_init` on. `domain`: a translating domain of its own exists.
/// A build that fails closed holds even a function with a domain in Block until its driver enables it.
pub const fn init_mode(p: Placement, domain: bool, fail_closed: bool) -> DomainMode {
    match p {
        Placement::Bypass => DomainMode::Bypass,
        Placement::Block => DomainMode::Block,
        Placement::Translate if domain && fail_closed && !cfg!(feature = "translate-starts-open-canary") => DomainMode::Block,
        Placement::Translate if domain => DomainMode::Bypass,
        Placement::Translate | Placement::Unconfined => unconfined(fail_closed),
    }
}

/// Why a function is held in Block, or passed through without a domain of its own. [`Why::code`] is the `why` word
/// of its decision record (`Rule::DmaGate`, Documentation/observability.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Why {
    /// No kernel driver took it.
    NoDriver = 1,
    /// Its driver hands the device physical addresses.
    PhysicalAddresses = 2,
    /// Every domain of the pool (`IOMMU_DOMAINS`) is taken.
    PoolExhausted = 3,
    NoPageTableMemory = 4,
    /// The DMA registry is full, or already holds the function.
    RegistryFull = 5,
    /// Its domain is made: blocked until its driver enables it.
    UntilEnabled = 6,
    /// A driver bound it and never enabled its domain.
    NotEnabled = 7,
    /// No driver bound it.
    NotBound = 8,
    /// The unit refused the attach: the function stays as the unit had it.
    AttachRefused = 9,
    /// The firmware puts it past every unit the kernel drives (`iommu-map`, or the scopes of the ACPI tables), or gives it a device id another
    /// function has too.
    Uncovered = 10,
    /// What the firmware keeps for it is more than a domain holds.
    KeptMemory = 11,
}

impl Why {
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The reason a boot line gives for a function left without a domain.
    pub const fn text(self) -> &'static str {
        match self {
            Why::NoDriver => "no kernel driver",
            Why::PhysicalAddresses => "its driver hands the device physical addresses",
            Why::PoolExhausted => "no translating domain left (IOMMU_DOMAINS)",
            Why::NoPageTableMemory => "no memory for its page table",
            Why::RegistryFull => "the domain registry is full or taken",
            Why::UntilEnabled => "domain ready, DMA blocked until its driver enables it",
            Why::NotEnabled => "its driver does not translate",
            Why::NotBound => "its driver did not bind",
            Why::AttachRefused => "the unit refused it",
            Why::KeptMemory => "the memory the firmware keeps for it does not fit a domain",
            Why::Uncovered => "not behind an IOMMU the kernel drives, or with no device id of its own there",
        }
    }
}

/// One function at `iommu_init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Started {
    /// How it ended up placed: a function that lost its domain is `Unconfined`.
    pub placed: Placement,
    /// Why it has no domain of its own: no driver, a driver that hands out physical addresses, or a domain that
    /// could not be made. `None` for a [`Placement::Translate`] function that has one, and for a bypassed one.
    pub why: Option<Why>,
    pub mode: DomainMode,
    pub attached: Result<(), IommuError>,
}

impl Started {
    /// Why the unit holds it in Block now, for its decision record: `None` when it is not blocked, or when the unit
    /// refused the attach (that refusal is [`Why::AttachRefused`]).
    pub fn block_why(&self) -> Option<Why> {
        if self.attached.is_err() || self.mode != DomainMode::Block {
            return None;
        }
        self.why.or(Some(Why::UntilEnabled))
    }

    /// It is held for want of a unit that covers it or of a domain of its own, and for nothing else: what a signed allowance
    /// answers. `covered`: a unit holds it, so a refused attach is that unit's.
    pub const fn unconfinable(&self, covered: bool) -> bool {
        matches!(self.mode, DomainMode::Block)
            && matches!(self.why, Some(Why::PhysicalAddresses | Why::PoolExhausted | Why::Uncovered))
            && (self.attached.is_ok() || !covered)
    }
}

/// Make the domain of a [`Placement::Translate`] function with `domain`, then attach it in [`init_mode`] and note it.
/// A function whose domain could not be made is [`Placement::Unconfined`].
pub fn start_function(
    unit: &dyn UnitHandle,
    rid: u32,
    p: Placement,
    domain: impl FnOnce() -> Result<(), Why>,
    fail_closed: bool,
    note: &mut dyn FnMut(Attached),
) -> Started {
    let (placed, why) = match p {
        Placement::Translate => match domain() {
            Ok(()) => (p, None),
            Err(why) => (Placement::Unconfined, Some(why)),
        },
        Placement::Unconfined => (p, Some(Why::PhysicalAddresses)),
        Placement::Block => (p, Some(Why::NoDriver)),
        Placement::Bypass => (p, None),
    };
    let mode = init_mode(placed, placed == Placement::Translate, fail_closed);
    Started { placed, why, mode, attached: attach_noting(unit, rid, mode, note) }
}

/// The mode of a function whose DMA no domain of its own confines (none left, or a driver that hands it
/// physical addresses): blocked when the build fails closed (Kconfig `DEVICE_FAIL_CLOSED`), else pass-through.
pub const fn unconfined(fail_closed: bool) -> DomainMode {
    if fail_closed && !cfg!(feature = "fail-closed-ignored-canary") {
        DomainMode::Block
    } else {
        DomainMode::Bypass
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Translating, pass-through the driver accepted, or blocked.
pub enum Settled {
    Translating,
    PassThrough,
    Blocked,
}

/// `bound`: a driver took the function; `enabled`: it pointed the unit at its domain. A bound function
/// that does not translate is [`unconfined`].
pub const fn settle(bound: bool, enabled: bool, fail_closed: bool) -> Settled {
    match (bound, enabled, unconfined(fail_closed)) {
        (true, true, _) => Settled::Translating,
        (true, false, DomainMode::Bypass) => Settled::PassThrough,
        _ => Settled::Blocked,
    }
}

impl Settled {
    /// Why a [`Settled::Blocked`] function is blocked, for its decision record. `bound`: a driver took it.
    pub const fn why(self, bound: bool) -> Option<Why> {
        match (self, bound) {
            (Settled::Blocked, true) => Some(Why::NotEnabled),
            (Settled::Blocked, false) => Some(Why::NotBound),
            _ => None,
        }
    }
}

/// What the unit was last told for a function (a [`DomainMode`] without the page table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attached {
    Block,
    Bypass,
    Translate,
    /// It translates to the memory the firmware keeps for it and nothing else, for as long as no driver takes it
    /// ([`is_display`]).
    Kept,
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
        cfg!(feature = "attach-assumed-canary") || matches!(self.get(rid), Some(Attached::Block | Attached::Translate | Attached::Kept))
    }

    /// The function goes on with what the firmware left it doing (a lit screen), so its bus mastering is not cleared.
    pub fn left_running(&self, rid: u32) -> bool {
        self.get(rid) == Some(Attached::Kept)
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

/// Hold requester ids no function owns in Block (the aliases a bridge to conventional PCI may tag requests with): a unit that
/// passes an unknown id through would let that DMA reach memory. `refused` hears each id the unit would not take; returns how many it did.
pub fn block_aliases(unit: &dyn UnitHandle, ids: &[u32], refused: &mut dyn FnMut(u32, IommuError)) -> usize {
    let mut held = 0;
    for &id in ids {
        match unit.attach(id, DomainMode::Block) {
            Ok(()) => held += 1,
            Err(e) => refused(id, e),
        }
    }
    held
}

/// `Translating` notes `Translate`. `Blocked` attaches Block and is noted only if the unit accepts it. Pass-through keeps the boot's note.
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
    Virtio,
}

impl Flavour {
    pub const fn name(self) -> &'static str {
        match self {
            Flavour::Riscv => "riscv-iommu",
            Flavour::Smmuv3 => "smmuv3",
            Flavour::Vtd => "vt-d",
            Flavour::AmdVi => "amd-vi",
            Flavour::Virtio => "virtio-iommu",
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

/// 4 KiB zeroed pages by physical address. The CPU uses the implementor's mapping of the same bytes (different on aarch64 and x86_64), one word at a time.
pub trait TableMem: Sync {
    fn alloc_page(&self) -> Option<u64>;
    /// `bytes` of zeroed, physically contiguous memory, address a multiple of `align` (a power of two).
    fn alloc_aligned(&self, bytes: usize, align: usize) -> Option<u64>;
    /// Take back a page of [`TableMem::alloc_page`] that no unit reads any more.
    fn free_page(&self, pa: u64);
    /// Volatile load of word `idx` at `pa` (a unit may write it). `pa` is from this `TableMem`; `idx` stays in the caller's structure.
    fn read64(&self, pa: u64, idx: usize) -> u64;
    /// Volatile store of word `idx` at `pa` (a unit may read it at any time). `pa` and `idx` as [`TableMem::read64`].
    fn write64(&self, pa: u64, idx: usize, val: u64);
    /// Make CPU stores to `[pa, pa + len)` visible to a unit that does not snoop. No-op if the unit is coherent.
    fn clean(&self, pa: u64, len: usize);
    /// Drop the CPU's cached copy of `[pa, pa + len)` so the next load reads what the unit wrote. No-op if coherent.
    /// The range must already be clean: zeroing leaves dirty lines, so `clean` it once before enable and never store to it after (a write-back would cover the unit's record).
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
pub const TAGS: usize = azos_dma::registry::MAX_BOUND;

/// Per-device cache tag (ASID, PSCID, or domain id) over `first..first + len`. A flush names one tag, given back once the unit has dropped it.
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
    /// No translation, or it does not permit the access. VT-d reports a non-present entry as the missing permission; RISC-V reports a page fault.
    UnmappedIova,
    /// The device's table entry is missing, invalid, or malformed.
    BadDeviceEntry,
    /// A cause this crate does not name. Still reported, so the fault stays visible.
    Other(u32),
}

/// What a PCI function is programmed with so its interrupt goes through the unit's remapping table: the MSI address and data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntrMsi {
    pub address: u64,
    pub data: u32,
}

/// What an entry's destination must be able to say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApicIds {
    /// The local APICs are in x2APIC mode.
    pub x2apic: bool,
    /// A CPU has an APIC id that does not fit 8 bits.
    pub above_255: bool,
}

const NO_REMAP: IommuError = IommuError::Unsupported("no interrupt remapping");

pub trait IommuUnit: Send {
    fn flavour(&self) -> Flavour;
    fn pt_format(&self) -> PtFormat;
    /// Put device `dev` (a PCI requester id) in `mode`. Returns once the unit has executed it.
    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError>;
    /// Drop cached translations of device `dev`. Called after a mapping goes away or loses a permission.
    fn flush(&mut self, dev: u32) -> Result<(), IommuError>;
    /// Hand every pending fault record to `sink`. Returns how many.
    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize;
    /// The unit walks no table: it is told of every page with [`IommuUnit::page`], and again of all of them after an attach.
    fn holds_mappings(&self) -> bool {
        false
    }
    /// Page `iova` of the domain `dev` is in now goes to `to`, or nowhere; `was`: it went somewhere before. Done, and any refusal said, by the
    /// next flush.
    fn page(&mut self, _dev: u32, _iova: u64, _was: bool, _to: Option<(u64, pgtable::Perm)>) -> Result<(), IommuError> {
        Ok(())
    }
    /// Interrupt remapping on, interrupts in the old format still passing.
    fn intr_remap_enable(&mut self, _ids: ApicIds) -> Result<(), IommuError> {
        Err(NO_REMAP)
    }
    /// Refuse interrupts in the old format: every source must be remapped, which is what confines it.
    fn intr_remap_seal(&mut self) -> Result<(), IommuError> {
        Err(NO_REMAP)
    }
    /// A table entry that delivers `vector` to APIC id `dest` for requester id `rid` only, and the MSI address and data that name it.
    fn intr_route(&mut self, _rid: u32, _vector: u8, _dest: u32) -> Result<IntrMsi, IommuError> {
        Err(NO_REMAP)
    }
    /// Take away what [`IommuUnit::intr_route`] gave `rid`.
    fn intr_unroute(&mut self, _rid: u32, _msi: IntrMsi) -> Result<(), IommuError> {
        Err(NO_REMAP)
    }
    /// From its next attach that translates, what `rid` writes in a window at bus address `at` raises what [`IommuUnit::msi_route`] put
    /// there and nothing else. The window's length, `None` from a unit that makes none. RISC-V, whose interrupt files take any identity from whoever reaches them.
    fn msi_window(&mut self, _rid: u32, _at: u64) -> Result<Option<u64>, IommuError> {
        Ok(None)
    }
    /// The message of `rid` that raises identity `id` in the interrupt file at `file`. Asked again, the same message, for the new file.
    fn msi_route(&mut self, _rid: u32, _id: u32, _file: u64) -> Result<IntrMsi, IommuError> {
        Err(NO_REMAP)
    }
    /// Function `rid` no longer raises `id` through this unit. `Err`: one still may.
    fn msi_unroute(&mut self, _rid: u32, _id: u32) -> Result<(), IommuError> {
        Ok(())
    }
}

/// A unit shared by domains, behind the kernel's lock.
pub trait UnitHandle: Sync {
    fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError>;
    fn flush(&self, dev: u32) -> Result<(), IommuError>;
    fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize;
    fn holds_mappings(&self) -> bool {
        false
    }
    fn page(&self, _dev: u32, _iova: u64, _was: bool, _to: Option<(u64, pgtable::Perm)>) -> Result<(), IommuError> {
        Ok(())
    }
    fn intr_remap_enable(&self, _ids: ApicIds) -> Result<(), IommuError> {
        Err(NO_REMAP)
    }
    fn intr_remap_seal(&self) -> Result<(), IommuError> {
        Err(NO_REMAP)
    }
    fn intr_route(&self, _rid: u32, _vector: u8, _dest: u32) -> Result<IntrMsi, IommuError> {
        Err(NO_REMAP)
    }
    fn intr_unroute(&self, _rid: u32, _msi: IntrMsi) -> Result<(), IommuError> {
        Err(NO_REMAP)
    }
    fn msi_window(&self, _rid: u32, _at: u64) -> Result<Option<u64>, IommuError> {
        Ok(None)
    }
    fn msi_route(&self, _rid: u32, _id: u32, _file: u64) -> Result<IntrMsi, IommuError> {
        Err(NO_REMAP)
    }
    fn msi_unroute(&self, _rid: u32, _id: u32) -> Result<(), IommuError> {
        Ok(())
    }
}
