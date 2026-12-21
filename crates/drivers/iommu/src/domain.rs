// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IOVA equals the physical address, so a driver keeps the addresses it has. A shared page holds the union of its mappings' permissions until the last one goes.
//! The hardware page is the granule. A buffer that shares a page leaves the rest of that page reachable.

use azos_dma::{DmaAddr, DmaError, Direction, DomainKind, DomainOps};

use crate::pgtable::{IoPageTable, Perm, PtError, PtFormat};
use crate::{DomainMode, Flavour, Invalidation, TableMem, UnitHandle, PAGE};

#[derive(Clone, Copy, Debug)]
struct Entry {
    /// First byte as the driver gave it, not page-aligned. `len` is the driver's length.
    pa: u64,
    len: usize,
    perm: Perm,
}

impl Entry {
    fn first_page(&self) -> u64 {
        self.pa & !(PAGE - 1)
    }
    fn last_page(&self) -> u64 {
        (self.pa + self.len as u64 - 1) & !(PAGE - 1)
    }
    fn covers(&self, page: u64) -> bool {
        page >= self.first_page() && page <= self.last_page()
    }
}

/// Requester ids one domain serves: the members of an isolation group.
pub const MAX_RIDS: usize = 8;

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
    /// A flush failed. The unit may still hold translations the table no longer has.
    stale: bool,
    invalidation: Invalidation,
    /// Unmaps whose flush is still owed (lazy only).
    deferred: u8,
    entries: [Option<Entry>; N],
}

fn pt_err(e: PtError) -> DmaError {
    match e {
        PtError::NoMemory => DmaError::NoMemory,
        PtError::OutOfRange => DmaError::OutsideRam,
        PtError::Corrupt => DmaError::Iommu,
    }
}

impl<const N: usize> IoDomain<N> {
    /// Empty domain for requester id `dev`. The unit does not know it until `enable`.
    pub fn new(
        dev: u32,
        flavour: Flavour,
        fmt: PtFormat,
        unit: &'static dyn UnitHandle,
        mem: &'static dyn TableMem,
        coherent: bool,
    ) -> Result<Self, DmaError> {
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
            stale: false,
            invalidation: Invalidation::Strict,
            deferred: 0,
            entries: [None; N],
        })
    }

    /// Strict until told otherwise.
    pub fn with_invalidation(mut self, invalidation: Invalidation) -> Self {
        self.invalidation = invalidation;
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

    pub fn members(&self) -> &[u32] {
        &self.rids[..self.nrids]
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// No mapping recorded, and no failed flush (a failed flush may leave translations the table dropped).
    pub fn is_empty(&self) -> bool {
        cfg!(feature = "domain-empty-canary")
            || (!(self.stale && !cfg!(feature = "domain-stale-canary"))
                && (self.deferred == 0 || cfg!(feature = "owed-empty-canary"))
                && self.entries.iter().all(Option::is_none))
    }

    /// Pages `first..=last` take the union of covering entries, or are unmapped.
    /// A changed leaf may be a stale translation or a cached miss (VT-d caching mode, AMD-Vi `NpCache`).
    fn sync_pages(&mut self, first: u64, last: u64) -> Result<bool, DmaError> {
        let (changed, r) = self.sync_progress(first, last);
        r.map(|()| changed)
    }

    /// [`Self::sync_pages`], but the bool counts pages changed before an error.
    fn sync_progress(&mut self, first: u64, last: u64) -> (bool, Result<(), DmaError>) {
        let mut changed = false;
        let mut page = first;
        loop {
            let perm = self
                .entries
                .iter()
                .flatten()
                .filter(|e| e.covers(page))
                .fold(Perm::NONE, |acc, e| acc.union(e.perm));
            let step = if perm.is_none() {
                self.pt.unmap_page(self.mem, page)
            } else {
                self.pt.map_page(self.mem, page, page, perm)
            };
            match step {
                Ok(c) => changed |= c,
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

    /// Undo a `map` that failed with `why` after writing. Returns `why`, or
    /// `MaybeMapped` if the rollback or its flush failed (`flushed_once` counts as seen).
    fn take_back(&mut self, slot: usize, entry: Entry, why: DmaError, flushed_once: bool) -> DmaError {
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
        let slot = self.entries.iter().position(|e| e.is_none()).ok_or(DmaError::TableFull)?;
        let entry = Entry { pa, len, perm: Perm::of(dir) };
        self.entries[slot] = Some(entry);
        match self.sync_progress(entry.first_page(), entry.last_page()) {
            (changed, Ok(())) => {
                if (changed || self.deferred > 0) && self.flush().is_err() {
                    return Err(self.take_back(slot, entry, DmaError::Iommu, true));
                }
                Ok(DmaAddr(pa))
            }
            // Pages before the failing one may be written, and cached.
            (true, Err(e)) => Err(self.take_back(slot, entry, e, false)),
            (false, Err(e)) => {
                self.entries[slot] = None;
                Err(e)
            }
        }
    }

    fn unmap(&mut self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        let slot = self
            .entries
            .iter()
            .position(|e| matches!(e, Some(e) if e.pa == bus.0 && e.len == len))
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

    /// Map the MSI doorbell for device writes if needed. The device stays as the unit left it (bypass after the boot sweep) until `enable`.
    fn allow_msi(&mut self, doorbell: u64) -> Result<(), DmaError> {
        let page = doorbell & !(PAGE - 1);
        if self.entries.iter().flatten().any(|e| e.pa == page && e.len == PAGE as usize) {
            return Ok(());
        }
        // The device WRITES the doorbell.
        self.map(page, PAGE as usize, Direction::FromDevice).map(|_| ())
    }

    fn enable(&mut self) -> Result<(), DmaError> {
        let mode = DomainMode::Translate { root_pa: self.pt.root_pa() };
        for i in 0..self.nrids {
            if self.unit.attach(self.rids[i], mode).is_err() {
                let kept = self.rids[..i].iter().filter(|&&done| self.unit.attach(done, DomainMode::Block).is_err()).count();
                return Err(if kept == 0 { DmaError::Iommu } else { DmaError::MaybeMapped });
            }
        }
        self.enabled = true;
        Ok(())
    }
}
