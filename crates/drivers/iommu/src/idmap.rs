// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! From a PCI requester id to the device id the unit sees: a host bridge's `iommu-map` and `iommu-map-mask`
//! (device tree binding `pci/pci-iommu.yaml`).

use crate::pgtable::PtFormat;
use crate::{DmaFault, DomainMode, Flavour, IntrMsi, IommuError, IommuUnit};

pub(crate) const PAST: IommuError = IommuError::Unsupported("the function is not behind the unit");

/// Rows of one `iommu-map`. A longer one is refused.
const MAX_ROWS: usize = 16;
/// Device ids several functions share, at most.
const MAX_SHARED: usize = 8;
const ROW_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    rid: u32,
    id: u32,
    len: u32,
}

/// Where the DMA of a function goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Through the unit, under this device id.
    Unit(u32),
    /// Past it: no row names the function.
    Direct,
    /// Through the unit under an id another function has too: one entry would confine both.
    Shared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdMap {
    mask: u32,
    rows: [Row; MAX_ROWS],
    n: usize,
    shared: [u32; MAX_SHARED],
    n_shared: usize,
    /// More ids are shared than `shared` holds.
    all_shared: bool,
}

impl IdMap {
    /// No function is behind the unit.
    pub const NONE: IdMap = IdMap {
        mask: u32::MAX,
        rows: [Row { rid: 0, id: 0, len: 0 }; MAX_ROWS],
        n: 0,
        shared: [0; MAX_SHARED],
        n_shared: 0,
        all_shared: false,
    };

    /// `map` as the tree holds it: rows of `<rid-base &unit id-base length>`. Rows of another unit than `unit` (a phandle) are
    /// left out; with `None` the map must name one unit only. `None` for a map that is damaged, too long, or gives one
    /// requester id two device ids.
    pub fn parse(map: &[u8], mask: u32, unit: Option<u32>) -> Option<IdMap> {
        if map.len() % ROW_BYTES != 0 || map.len() / ROW_BYTES > MAX_ROWS {
            return None;
        }
        let cell = |row: usize, k: usize| {
            let at = row * ROW_BYTES + k * 4;
            u32::from_be_bytes([map[at], map[at + 1], map[at + 2], map[at + 3]])
        };
        let mut out = IdMap { mask, ..IdMap::NONE };
        for i in 0..map.len() / ROW_BYTES {
            let (row, phandle) = (Row { rid: cell(i, 0), id: cell(i, 2), len: cell(i, 3) }, cell(i, 1));
            let last = row.len.checked_sub(1)?;
            if row.rid & !mask != 0 || row.rid.checked_add(last).is_none() || row.id.checked_add(last).is_none() {
                return None;
            }
            for j in 0..i {
                let (base, len) = (cell(j, 0), cell(j, 3));
                if row.rid <= base + (len - 1) && base <= row.rid + last {
                    return None;
                }
            }
            match unit {
                Some(u) if u != phandle => continue,
                None if phandle != cell(0, 1) => return None,
                _ => {}
            }
            out.rows[out.n] = row;
            out.n += 1;
        }
        Some(out)
    }

    /// The same map, knowing the functions there are: an id two of them have is [`Route::Shared`].
    pub fn with_functions(mut self, rids: impl Iterator<Item = u32> + Clone) -> Self {
        if cfg!(feature = "shared-id-canary") {
            return self;
        }
        for (i, rid) in rids.clone().enumerate() {
            let Some(id) = self.id_of(rid) else { continue };
            if self.shared[..self.n_shared].contains(&id) || !rids.clone().take(i).any(|r| self.id_of(r) == Some(id)) {
                continue;
            }
            if self.n_shared == MAX_SHARED {
                self.all_shared = true;
                return self;
            }
            self.shared[self.n_shared] = id;
            self.n_shared += 1;
        }
        self
    }

    fn id_of(&self, rid: u32) -> Option<u32> {
        let rid = rid & self.mask;
        self.rows[..self.n].iter().find_map(|r| rid.checked_sub(r.rid).filter(|&off| off < r.len).map(|off| r.id + off))
    }

    pub fn route(&self, rid: u32) -> Route {
        if cfg!(feature = "rid-untranslated-canary") {
            return Route::Unit(rid);
        }
        match self.id_of(rid) {
            None => Route::Direct,
            Some(id) if self.all_shared || self.shared[..self.n_shared].contains(&id) => Route::Shared,
            Some(id) => Route::Unit(id),
        }
    }

    /// The highest device id of `rids`: what the unit's table must hold.
    pub fn max_id(&self, rids: impl Iterator<Item = u32>) -> u32 {
        rids.filter_map(|r| self.id_of(r)).max().unwrap_or(0)
    }

    /// The requester id a fault of device `id` is of (the masked one).
    fn rid_of(&self, id: u32) -> Option<u32> {
        self.rows[..self.n].iter().find_map(|r| id.checked_sub(r.id).filter(|&off| off < r.len).map(|off| r.rid + off))
    }
}

/// How a unit knows the functions.
pub trait DeviceIds: Copy + Send {
    fn route(&self, rid: u32) -> Route;
    /// The requester id a fault of device `id` is of.
    fn rid_of(&self, id: u32) -> Option<u32>;
}

impl DeviceIds for IdMap {
    fn route(&self, rid: u32) -> Route {
        IdMap::route(self, rid)
    }
    fn rid_of(&self, id: u32) -> Option<u32> {
        IdMap::rid_of(self, id)
    }
}

/// `unit` addressed by requester id: every id goes through the map on the way in, and back in a fault.
pub struct Behind<U, I = IdMap> {
    unit: U,
    ids: I,
}

impl<U: IommuUnit, I: DeviceIds> Behind<U, I> {
    pub const fn new(unit: U, ids: I) -> Self {
        Behind { unit, ids }
    }
}

impl<U: IommuUnit, I: DeviceIds> IommuUnit for Behind<U, I> {
    fn flavour(&self) -> Flavour {
        self.unit.flavour()
    }

    fn pt_format(&self) -> PtFormat {
        self.unit.pt_format()
    }

    /// Pass-through is what a function past the unit has already; the unit can neither block nor translate it.
    fn attach(&mut self, rid: u32, mode: DomainMode) -> Result<(), IommuError> {
        match (self.ids.route(rid), mode) {
            (Route::Unit(id), _) => self.unit.attach(id, mode),
            (Route::Direct, DomainMode::Bypass) => Ok(()),
            (Route::Direct, _) => Err(PAST),
            (Route::Shared, _) => Err(IommuError::Unsupported("the function shares its device id with another (iommu-map-mask)")),
        }
    }

    fn flush(&mut self, rid: u32) -> Result<(), IommuError> {
        match self.ids.route(rid) {
            Route::Unit(id) => self.unit.flush(id),
            Route::Direct | Route::Shared => Ok(()),
        }
    }

    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        let ids = self.ids;
        self.unit.poll_faults(&mut |f| sink(DmaFault { device_id: ids.rid_of(f.device_id).unwrap_or(f.device_id), ..f }))
    }

    fn holds_mappings(&self) -> bool {
        self.unit.holds_mappings()
    }

    fn page(&mut self, rid: u32, iova: u64, was: bool, to: Option<(u64, crate::pgtable::Perm)>) -> Result<(), IommuError> {
        match self.ids.route(rid) {
            Route::Unit(id) => self.unit.page(id, iova, was, to),
            Route::Direct | Route::Shared => Ok(()),
        }
    }

    fn intr_remap_enable(&mut self, ids: crate::ApicIds) -> Result<(), IommuError> {
        self.unit.intr_remap_enable(ids)
    }

    fn intr_remap_seal(&mut self) -> Result<(), IommuError> {
        self.unit.intr_remap_seal()
    }

    /// An entry of this unit's table means nothing to the unit a function past it is behind.
    fn intr_route(&mut self, rid: u32, vector: u8, dest: u32) -> Result<IntrMsi, IommuError> {
        match self.ids.route(rid) {
            Route::Unit(id) => self.unit.intr_route(id, vector, dest),
            Route::Direct | Route::Shared => Err(PAST),
        }
    }

    fn intr_unroute(&mut self, rid: u32, msi: IntrMsi) -> Result<(), IommuError> {
        match self.ids.route(rid) {
            Route::Unit(id) => self.unit.intr_unroute(id, msi),
            Route::Direct | Route::Shared => Err(PAST),
        }
    }

    fn msi_window(&mut self, rid: u32, at: u64) -> Result<Option<u64>, IommuError> {
        match self.ids.route(rid) {
            Route::Unit(id) => self.unit.msi_window(id, at),
            Route::Direct | Route::Shared => Err(PAST),
        }
    }

    fn msi_route(&mut self, rid: u32, id: u32, file: u64) -> Result<IntrMsi, IommuError> {
        match self.ids.route(rid) {
            Route::Unit(dev) => self.unit.msi_route(dev, id, file),
            Route::Direct | Route::Shared => Err(PAST),
        }
    }

    fn msi_unroute(&mut self, rid: u32, id: u32) -> Result<(), IommuError> {
        match self.ids.route(rid) {
            Route::Unit(dev) => self.unit.msi_unroute(dev, id),
            Route::Direct | Route::Shared => Err(PAST),
        }
    }
}
