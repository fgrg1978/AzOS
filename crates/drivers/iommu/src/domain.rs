// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One device's I/O page table. IOVA equals the physical address, so a driver
//! keeps the addresses it has. A shared page takes the union of the mappings'
//! permissions until the last one goes.
//!
//! The hardware page is the granule. A buffer that shares a page with other
//! data leaves that data reachable; virtio aligns only what a non-coherent
//! device requires.

use azos_dma::{DmaAddr, DmaError, Direction, DomainKind, DomainOps};

use crate::pgtable::{IoPageTable, Perm, PtError, PtFormat};
use crate::{DomainMode, Flavour, TableMem, UnitHandle, PAGE};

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

/// One device's translation domain with room for `N` live mappings.
pub struct IoDomain<const N: usize> {
    dev: u32,
    flavour: Flavour,
    unit: &'static dyn UnitHandle,
    mem: &'static dyn TableMem,
    pt: IoPageTable,
    coherent: bool,
    enabled: bool,
    /// A flush failed. The unit may still hold translations the table no longer has. Never cleared.
    stale: bool,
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
        Ok(IoDomain { dev, flavour, unit, mem, pt, coherent, enabled: false, stale: false, entries: [None; N] })
    }

    pub fn dev(&self) -> u32 {
        self.dev
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// No mapping recorded, and no failed flush (a failed flush may leave translations the table dropped).
    pub fn is_empty(&self) -> bool {
        cfg!(feature = "domain-empty-canary")
            || (!(self.stale && !cfg!(feature = "domain-stale-canary")) && self.entries.iter().all(Option::is_none))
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

    /// Flush cached translations of this device. Success clears `stale`: the unit dropped what it held.
    fn flush(&mut self) -> Result<(), DmaError> {
        let r = self.unit.flush(self.dev).map_err(|_| DmaError::Iommu);
        self.stale = r.is_err();
        r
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
                if changed && self.flush().is_err() {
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
        if self.sync_pages(entry.first_page(), entry.last_page())? {
            self.flush()?;
        }
        Ok(())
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
        self.unit
            .attach(self.dev, DomainMode::Translate { root_pa: self.pt.root_pa() })
            .map_err(|_| DmaError::Iommu)?;
        self.enabled = true;
        Ok(())
    }
}
