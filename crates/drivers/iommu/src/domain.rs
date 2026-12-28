// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A bus address is the physical one, or, with a [`Window`], one of the domain's own that says nothing of where the memory is. With physical addresses a shared
//! page holds the union of its mappings' permissions until the last one goes; with its own every mapping has its own pages.
//! The hardware page is the granule. A buffer that shares a page leaves the rest of that page reachable.

use alloc::boxed::Box;
use alloc::vec::Vec;

use azos_dma::{DmaAddr, DmaError, Direction, DomainKind, DomainOps};

use crate::iova::Window;
use crate::pgtable::{IoPageTable, Perm, PtError, PtFormat};
use crate::{DomainMode, Flavour, Invalidation, IommuError, TableMem, UnitHandle, PAGE};

/// Memory a device reaches, by its first byte and its length: neither is page-aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub pa: u64,
    pub len: usize,
    pub perm: Perm,
}

/// Regions the firmware keeps that one domain holds, and their bytes together: more is taken for a table that lies.
pub const MAX_KEPT: usize = 8;
const KEPT_BYTES: u64 = 1 << 30;

impl Region {
    /// Where a device writes its interrupt messages.
    pub const fn doorbell(pa: u64, len: usize) -> Region {
        Region { pa, len, perm: Perm::of(Direction::FromDevice) }
    }

    /// The bytes of its pages; `None` when it has none or runs off the address space.
    fn page_bytes(&self) -> Option<u64> {
        let end = self.pa.checked_add(self.len as u64).filter(|_| self.len != 0)?;
        Some(end.checked_next_multiple_of(PAGE)? - self.first_page())
    }
    fn first_page(&self) -> u64 {
        self.pa & !(PAGE - 1)
    }
    fn covers(&self, page: u64) -> bool {
        (self.first_page()..=self.last_page()).contains(&page)
    }
    fn last_page(&self) -> u64 {
        (self.pa + self.len as u64 - 1) & !(PAGE - 1)
    }
}

/// A region and the bus address of its first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapping {
    bus: u64,
    region: Region,
}

impl Mapping {
    const fn identity(region: Region) -> Self {
        Mapping { bus: region.pa, region }
    }
    fn first_page(&self) -> u64 {
        self.bus & !(PAGE - 1)
    }
    fn last_page(&self) -> u64 {
        self.first_page() + (self.region.last_page() - self.region.first_page())
    }
    /// The physical page behind bus page `page`.
    fn page_of(&self, page: u64) -> Option<u64> {
        (self.first_page()..=self.last_page()).contains(&page).then(|| self.region.first_page() + (page - self.first_page()))
    }
}

/// What the firmware keeps for each function: `(rid, region)`, or `(rid, None)` for one whose region is not to be opened.
#[derive(Clone, Copy)]
pub struct KeptList(&'static [(u32, Option<Region>)]);

impl KeptList {
    pub const fn new(all: &'static [(u32, Option<Region>)]) -> Self {
        KeptList(all)
    }

    pub fn of(self, rid: u32) -> impl Iterator<Item = Region> {
        self.0.iter().filter(move |k| k.0 == rid).filter_map(|k| k.1)
    }

    /// A ring-3 driver may have `rid`. The firmware may still use what it keeps, and neither the DMAR nor the IVRS says when it
    /// stops, so a function named with such memory stays with the kernel, a screen and a USB controller too.
    pub fn open_to_ring3(self, rid: u32) -> bool {
        self.0.iter().all(|k| k.0 != rid)
    }
}

/// Requester ids one domain serves: the members of an isolation group.
pub const MAX_RIDS: usize = 8;

/// Where a requester id writes its interrupt messages: a region of the unit's making, `None` from a unit that makes none.
pub type Doorbells = fn(u32) -> Result<Option<Region>, IommuError>;

/// One device's translation domain with room for `N` live mappings.
pub struct IoDomain<const N: usize> {
    dev: u32,
    rids: [u32; MAX_RIDS],
    nrids: usize,
    flavour: Flavour,
    unit: &'static dyn UnitHandle,
    mem: &'static dyn TableMem,
    pt: IoPageTable,
    coherent: bool,
    enabled: bool,
    /// A unit was told of the table and has not taken every member back to `Block` since: it may walk it.
    walked: bool,
    /// A flush failed. The unit may still hold translations the table no longer has.
    stale: bool,
    invalidation: Invalidation,
    /// Unmaps whose flush is still owed (lazy only).
    deferred: u8,
    /// `N` of them, on the heap: a domain is built and moved on a task stack, which `N` records would not fit.
    entries: Box<[Option<Mapping>]>,
    /// What the firmware keeps for the device: mapped whatever the driver does.
    kept: [Option<Region>; MAX_KEPT],
    /// Where a kernel driver's device writes its messages, if the unit has a place for them ([`Self::open_doorbells`]).
    doorbells: Option<Doorbells>,
    /// Without such a place a message is refused, not told as it is.
    held_only: bool,
    /// Where the unit has the window each page of which raises one interrupt, if it makes the device's messages.
    msi_at: Option<u64>,
    /// Where bus addresses come from. `None`: they are the physical ones.
    window: Option<Window>,
    /// Where the next is looked for: past the last, so an address comes back as late as it can.
    next: u64,
}

fn pt_err(e: PtError) -> DmaError {
    match e {
        PtError::NoMemory => DmaError::NoMemory,
        PtError::OutOfRange => DmaError::OutsideRam,
        PtError::Corrupt => DmaError::Iommu,
    }
}

impl<const N: usize> IoDomain<N> {
    /// Empty domain for requester id `dev`. The unit does not know it until `enable`. `NoMemory`: no room for its table root or
    /// its `N` records.
    pub fn new(
        dev: u32,
        flavour: Flavour,
        fmt: PtFormat,
        unit: &'static dyn UnitHandle,
        mem: &'static dyn TableMem,
        coherent: bool,
    ) -> Result<Self, DmaError> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(N).map_err(|_| DmaError::NoMemory)?;
        entries.resize(N, None);
        let pt = IoPageTable::new(fmt, mem).map_err(pt_err)?;
        let mut rids = [0; MAX_RIDS];
        rids[0] = dev;
        Ok(IoDomain {
            dev,
            rids,
            nrids: 1,
            flavour,
            unit,
            mem,
            pt,
            coherent,
            enabled: false,
            walked: false,
            stale: false,
            invalidation: Invalidation::Strict,
            deferred: 0,
            entries: entries.into_boxed_slice(),
            kept: [None; MAX_KEPT],
            doorbells: None,
            held_only: false,
            msi_at: None,
            window: None,
            next: 0,
        })
    }

    /// Strict until told otherwise.
    pub fn with_invalidation(mut self, invalidation: Invalidation) -> Self {
        self.invalidation = invalidation;
        self
    }

    /// Hand out bus addresses of `window`; `None` keeps the physical ones. Before the first mapping.
    pub fn with_window(mut self, window: Option<Window>) -> Self {
        self.window = window;
        self
    }

    /// The first message of a kernel driver opens what `doorbells` says. Where the unit makes no window, `held_only` (Kconfig
    /// `IOMMU_MSI_HELD_ONLY`) refuses the message, and the driver polls; without it the device is told the interrupt file.
    pub fn with_doorbells(mut self, doorbells: Doorbells, held_only: bool) -> Self {
        self.doorbells = Some(doorbells);
        self.held_only = held_only;
        self
    }

    /// Switch to strict, paying what lazy unmaps left owed. For a domain a ring-3 driver is about to use.
    pub fn require_strict(&mut self) -> Result<(), DmaError> {
        self.invalidation = Invalidation::Strict;
        self.flush_deferred()
    }

    /// Flush what lazy unmaps left owed. The boot's periodic task calls this every lazy `flush_ms`.
    pub fn flush_deferred(&mut self) -> Result<(), DmaError> {
        if self.deferred == 0 {
            return Ok(());
        }
        self.flush()
    }

    pub fn dev(&self) -> u32 {
        self.dev
    }

    /// Serve every id of `rids` through this table (an isolation group); `dev` stays the lead.
    /// More than [`MAX_RIDS`] distinct ids is `TableFull`. `enable` that cannot take every member back to `Block`
    /// after one refused says `MaybeMapped`: those members still reach what this table maps.
    pub fn with_members(mut self, rids: &[u32]) -> Result<Self, DmaError> {
        for &r in rids {
            if self.rids[..self.nrids].contains(&r) {
                continue;
            }
            if self.nrids == MAX_RIDS {
                return Err(DmaError::TableFull);
            }
            self.rids[self.nrids] = r;
            self.nrids += 1;
        }
        Ok(self)
    }

    /// Map what the firmware keeps for the device to itself, for as long as the domain lives: a driver's own mapping there can add
    /// a permission and its unmap takes nothing away. Call it before `enable`. `BadRange` or `TableFull` for more than a firmware keeps.
    pub fn with_kept(mut self, kept: impl Iterator<Item = Region>) -> Result<Self, DmaError> {
        let (mut n, mut left) = (0, KEPT_BYTES);
        for r in kept {
            // A table may name one twice.
            if self.kept[..n].contains(&Some(r)) {
                continue;
            }
            left = r.page_bytes().and_then(|bytes| left.checked_sub(bytes)).ok_or(DmaError::BadRange)?;
            *self.kept.get_mut(n).ok_or(DmaError::TableFull)? = Some(r);
            n += 1;
            self.sync_pages(r.first_page(), r.last_page())?;
        }
        Ok(self)
    }

    /// Every device of the domain may write its interrupt messages where `doorbell` says, for as long as the domain lives: no
    /// mapping of a driver's, so the domain still reads as empty. All have such a place or none does (then nothing changes): they
    /// share one table, and one without a window of its own would write to what lies behind another's. So each place is asked for
    /// first, then the devices are attached with it, then the pages are mapped. A domain in use is refused as it is. An error after
    /// the attach leaves the pages out and the domain never handed out again.
    pub fn open_doorbells(&mut self, doorbell: impl Fn(u32) -> Result<Option<Region>, IommuError>) -> Result<(), DmaError> {
        let mut bells = [None; MAX_RIDS];
        for (bell, &rid) in bells.iter_mut().zip(self.members()) {
            *bell = doorbell(rid).map_err(|_| DmaError::Iommu)?;
        }
        let bells = &bells[..self.nrids];
        if bells.iter().all(Option::is_none) || bells.iter().all(|b| b.is_some() && self.kept.contains(b)) {
            return Ok(());
        }
        // A driver maps its rings before it starts the device: only one that translates already is in use.
        let live = self.enabled && !self.is_empty();
        if bells.iter().any(Option::is_none) || live || self.stale {
            return Err(DmaError::Iommu);
        }
        if self.enabled {
            self.enable().inspect_err(|_| self.stale = true)?;
        }
        let before = self.kept;
        let opened = self.keep_mapped(bells);
        self.msi_at = bells.iter().flatten().find(|b| opened.is_ok() && b.page_bytes() != Some(PAGE)).map(|b| b.pa);
        if opened.is_err() {
            self.kept = before;
            for r in bells.iter().flatten() {
                let _ = self.sync_pages(r.first_page(), r.last_page());
            }
            let _ = self.flush();
            self.stale = true;
        }
        opened
    }

    fn keep_mapped(&mut self, regions: &[Option<Region>]) -> Result<(), DmaError> {
        for r in regions.iter().flatten() {
            if self.kept.contains(&Some(*r)) {
                continue;
            }
            *self.kept.iter_mut().find(|k| k.is_none()).ok_or(DmaError::TableFull)? = Some(*r);
            self.sync_pages(r.first_page(), r.last_page())?;
        }
        if self.enabled { self.flush() } else { Ok(()) }
    }

    pub fn members(&self) -> &[u32] {
        &self.rids[..self.nrids]
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The device raises only the interrupts routed for it, by the unit's doing.
    pub fn windowed(&self) -> bool {
        self.msi_at.is_some()
    }

    /// No mapping of a driver's recorded, and no failed flush (a failed flush may leave translations the table dropped).
    pub fn is_empty(&self) -> bool {
        cfg!(feature = "domain-empty-canary")
            || (!(self.stale && !cfg!(feature = "domain-stale-canary"))
                && (self.deferred == 0 || cfg!(feature = "owed-empty-canary"))
                && self.entries.iter().all(Option::is_none))
    }

    fn mappings(&self) -> impl Iterator<Item = Mapping> + Clone + '_ {
        self.entries.iter().flatten().copied().chain(self.kept.iter().flatten().map(|&r| Mapping::identity(r)))
    }

    /// The physical page behind bus page `page` and what the device may do there: the union of the mappings that hold it.
    fn behind(&self, page: u64) -> (u64, Perm) {
        // Two that share a bus page are both identity, or the page would not be theirs to share.
        self.mappings()
            .filter_map(|m| m.page_of(page).map(|pa| (pa, m.region.perm)))
            .fold((page, Perm::NONE), |acc, (pa, perm)| (pa, acc.1.union(perm)))
    }

    /// Tell a unit that walks no table every page of the domain, once each.
    fn tell_all(&self) -> Result<(), DmaError> {
        for (i, m) in self.mappings().enumerate() {
            let pages = (m.first_page()..=m.last_page()).step_by(PAGE as usize);
            for page in pages.filter(|&p| !self.mappings().take(i).any(|before| before.page_of(p).is_some())) {
                self.unit.page(self.dev, page, false, Some(self.behind(page))).map_err(|_| DmaError::Iommu)?;
            }
        }
        self.unit.flush(self.dev).map_err(|_| DmaError::Iommu)
    }

    /// The bus address `region` gets.
    fn place(&self, region: &Region) -> Option<u64> {
        let Some(w) = self.window else { return Some(region.pa) };
        let taken = self.mappings().map(|m| (m.first_page(), m.last_page()));
        Some(w.place(self.next, region.page_bytes()?, taken)? + region.pa % PAGE)
    }

    /// Record `new` and put its pages in the table.
    fn insert(&mut self, new: Mapping) -> Result<(), DmaError> {
        let slot = self.entries.iter().position(|e| e.is_none()).ok_or(DmaError::TableFull)?;
        self.entries[slot] = Some(new);
        match self.sync_progress(new.first_page(), new.last_page()) {
            (changed, Ok(())) => {
                if (changed || self.deferred > 0) && self.flush().is_err() {
                    return Err(self.take_back(slot, new, DmaError::Iommu, true));
                }
                Ok(())
            }
            // Pages before the failing one may be written, and cached.
            (true, Err(e)) => Err(self.take_back(slot, new, e, false)),
            (false, Err(e)) => {
                self.entries[slot] = None;
                Err(e)
            }
        }
    }

    /// Bus pages `first..=last` take the union of what covers them, or are unmapped.
    /// A changed leaf may be a stale translation or a cached miss (VT-d caching mode, AMD-Vi `NpCache`).
    fn sync_pages(&mut self, first: u64, last: u64) -> Result<bool, DmaError> {
        let (changed, r) = self.sync_progress(first, last);
        r.map(|()| changed)
    }

    /// [`Self::sync_pages`], but the bool counts pages changed before an error.
    fn sync_progress(&mut self, first: u64, last: u64) -> (bool, Result<(), DmaError>) {
        let mut changed = false;
        let mut page = first;
        let told = self.unit.holds_mappings();
        loop {
            let (pa, perm) = self.behind(page);
            let was = told && self.pt.lookup(self.mem, page).is_some();
            let step = if perm.is_none() {
                self.pt.unmap_page(self.mem, page)
            } else {
                self.pt.map_page(self.mem, page, pa, perm)
            };
            match step {
                Ok(c) => {
                    changed |= c;
                    if told && c && self.unit.page(self.dev, page, was, (!perm.is_none()).then_some((pa, perm))).is_err() {
                        return (changed, Err(DmaError::Iommu));
                    }
                }
                Err(e) => return (changed, Err(pt_err(e))),
            }
            if page == last {
                return (changed, Ok(()));
            }
            page += PAGE;
        }
    }

    /// Flush cached translations of this device. Success clears `stale` and the owed flushes: the unit dropped what it held.
    fn flush(&mut self) -> Result<(), DmaError> {
        let mut r = Ok(());
        for &rid in &self.rids[..self.nrids] {
            if self.unit.flush(rid).is_err() {
                r = Err(DmaError::Iommu);
            }
        }
        self.stale = r.is_err();
        if r.is_ok() && !cfg!(feature = "owed-kept-canary") {
            self.deferred = 0;
        }
        r
    }

    /// A page left the table: flush now, or owe the flush when lazy and the batch is not full.
    fn retire(&mut self) -> Result<(), DmaError> {
        if let Invalidation::Lazy { batch, .. } = self.invalidation {
            if self.deferred + 1 < batch || cfg!(feature = "batch-unbounded-canary") {
                self.deferred += 1;
                return Ok(());
            }
        }
        self.flush()
    }

    /// An attach was refused after `done` members took the table: those go back to `Block`, and so does the refused one, whose entry the
    /// unit may have written before it failed. `MaybeMapped`: one of the `done` still reaches what the table maps.
    fn give_back(&mut self, done: usize, before: bool) -> DmaError {
        let unit = self.unit;
        let blocked = |rids: &[u32]| rids.iter().filter(|&&rid| unit.attach(rid, DomainMode::Block).is_err()).count() == 0;
        let all_back = blocked(&self.rids[..done]);
        let refused_back = blocked(&self.rids[done..self.nrids.min(done + 1)]);
        self.walked = before || !all_back || !refused_back;
        if all_back { DmaError::Iommu } else { DmaError::MaybeMapped }
    }

    /// Undo a `map` that failed with `why` after writing. Returns `why`, or
    /// `MaybeMapped` if the rollback or its flush failed (`flushed_once` counts as seen).
    fn take_back(&mut self, slot: usize, entry: Mapping, why: DmaError, flushed_once: bool) -> DmaError {
        self.entries[slot] = None;
        let undone = match self.sync_pages(entry.first_page(), entry.last_page()) {
            Ok(changed) => !(changed || flushed_once) || self.flush().is_ok(),
            Err(_) => false,
        };
        if undone {
            return why;
        }
        self.stale = true;
        if cfg!(feature = "map-keeps-frames-canary") {
            why
        } else {
            DmaError::MaybeMapped
        }
    }
}

impl<const N: usize> DomainOps for IoDomain<N> {
    fn map(&mut self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        if len == 0 {
            return Err(DmaError::BadRange);
        }
        pa.checked_add(len as u64).ok_or(DmaError::BadRange)?;
        let region = Region { pa, len, perm: Perm::of(dir) };
        // No room among the addresses is as full a domain as no record left.
        let new = Mapping { bus: self.place(&region).ok_or(DmaError::TableFull)?, region };
        self.insert(new)?;
        // Past the page left free after it.
        self.next = new.last_page() + 2 * PAGE;
        Ok(DmaAddr(new.bus))
    }

    fn unmap(&mut self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        let slot = self
            .entries
            .iter()
            .position(|e| matches!(e, Some(e) if e.bus == bus.0 && e.region.len == len))
            .ok_or(DmaError::NotMapped)?;
        let entry = self.entries[slot].take().unwrap();
        let (changed, walked) = self.sync_progress(entry.first_page(), entry.last_page());
        if let Err(e) = walked {
            self.entries[slot] = Some(entry);
            self.stale |= changed;
            return Err(e);
        }
        if self.stale {
            self.flush()
        } else if changed {
            self.retire()
        } else {
            Ok(())
        }
    }

    fn settle(&mut self) -> Result<(), DmaError> {
        self.flush_deferred()
    }

    fn coherent(&self) -> bool {
        self.coherent
    }

    fn kind(&self) -> DomainKind {
        DomainKind::Iommu(self.flavour.name())
    }

    /// Map the MSI doorbell for device writes if needed. `BadRange` inside a wider region the domain keeps. The device stays as the unit left it (bypass after the boot sweep) until `enable`.
    fn allow_msi(&mut self, doorbell: u64) -> Result<(), DmaError> {
        let page = doorbell & !(PAGE - 1);
        // A window of the unit's lies over it: the message would raise what the window's page does, or fault.
        if self.kept.iter().flatten().any(|k| k.covers(page) && k.page_bytes() != Some(PAGE)) {
            return Err(DmaError::BadRange);
        }
        // The device WRITES the doorbell, at the address its message says: the physical one.
        let doorbell = Mapping::identity(Region { pa: page, len: PAGE as usize, perm: Perm::of(Direction::FromDevice) });
        if self.entries.iter().flatten().any(|e| e.bus == page && e.region.pa == page && e.region.len == PAGE as usize) {
            return Ok(());
        }
        self.insert(doorbell)
    }

    /// Behind a window the message is the unit's, whatever hart's interrupt file it goes to; the file itself, which takes any identity
    /// from whoever reaches it, stays out of the table.
    fn message(&mut self, (doorbell, data): (u64, u32)) -> Result<(u64, u32), DmaError> {
        if let Some(doorbells) = self.doorbells.filter(|_| !self.enabled || !self.windowed()) {
            self.open_doorbells(doorbells)?;
        }
        if self.held_only && !self.windowed() {
            return Err(DmaError::Iommu);
        }
        if !self.windowed() {
            self.allow_msi(doorbell)?;
            return Ok((doorbell, data));
        }
        // Which member of a group a kernel driver has is not known here.
        if self.nrids != 1 {
            return Err(DmaError::Iommu);
        }
        let m = self.unit.msi_route(self.dev, data, doorbell).map_err(|_| DmaError::Iommu)?;
        Ok((m.address, m.data))
    }

    /// Any memory does when every address the domain hands out is within the limit.
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        match self.window {
            Some(w) if w.top() <= bus_limit => u64::MAX,
            _ => bus_limit,
        }
    }

    fn enable(&mut self) -> Result<(), DmaError> {
        // Its pages are those of the interrupt files: a device whose window went to another while it was blocked would reach them.
        let held = |at| self.members().iter().all(|&rid| matches!(self.unit.msi_window(rid, at), Ok(Some(_))));
        if !self.msi_at.is_none_or(held) {
            return Err(DmaError::Iommu);
        }
        let mode = DomainMode::Translate { root_pa: self.pt.root_pa() };
        // Before this call a unit may already walk the table for members this one does not reach.
        let before = core::mem::replace(&mut self.walked, true);
        for i in 0..self.nrids {
            if self.unit.attach(self.rids[i], mode).is_err() {
                return Err(self.give_back(i, before));
            }
        }
        if self.unit.holds_mappings() && self.tell_all().is_err() {
            return Err(self.give_back(self.nrids, before));
        }
        self.enabled = true;
        Ok(())
    }
}

/// A domain dropped while it was refused gives its table back. One a unit may walk leaves it where it is: it outlives the domain.
impl<const N: usize> Drop for IoDomain<N> {
    fn drop(&mut self) {
        if !self.walked {
            self.pt.free(self.mem);
        }
    }
}
