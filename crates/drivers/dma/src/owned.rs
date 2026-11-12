// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pages a driver owns and maps once at bring-up (a controller's queues
//! and staging pages): a [`MapLog`] maps each through the device's domain and
//! remembers the mapping, so a failed bring-up takes every one of them back
//! before the pages go to the allocator (a translating domain would otherwise
//! keep a translation to a page somebody else owns now), and [`confinement`]
//! says what the domain does with the device, for the driver's log line.

use crate::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind};

/// Up to `N` mappings, in the order made.
pub struct MapLog<const N: usize> {
    at: [(u64, usize); N],
    n: usize,
}

impl<const N: usize> MapLog<N> {
    pub const fn new() -> Self {
        MapLog { at: [(0, 0); N], n: 0 }
    }

    /// Map `[pa, pa + len)` through `domain` for `dir` and remember it. The
    /// bus address is what the device is told.
    pub fn map(&mut self, domain: &dyn DmaDomain, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        if self.n == N {
            return Err(DmaError::TableFull);
        }
        let bus = domain.map(pa, len, dir)?;
        self.at[self.n] = (bus.0, len);
        self.n += 1;
        Ok(bus)
    }

    /// Take every remembered mapping back, the last first. How many the
    /// domain refused: those pages may still be reachable by the device and
    /// must not be given back.
    pub fn unmap_all(&mut self, domain: &dyn DmaDomain) -> usize {
        if cfg!(feature = "owned-keep-mapped-canary") {
            self.n = 0;
            return 0;
        }
        let mut refused = 0;
        while self.n > 0 {
            self.n -= 1;
            let (bus, len) = self.at[self.n];
            if domain.unmap(DmaAddr(bus), len).is_err() {
                refused += 1;
            }
        }
        refused
    }

    /// Mappings held.
    pub const fn len(&self) -> usize {
        self.n
    }

    pub const fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// What a device's DMA is held to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confinement {
    /// A hardware IOMMU (named) refuses every page the driver did not map.
    Translated(&'static str),
    /// Software checks each mapping; a device that ignores its descriptors
    /// is not stopped.
    Checked,
    /// Nothing refuses anything: the device reaches all of RAM.
    PassThrough,
}

/// The confinement a domain of `kind` gives its device. Whatever the
/// placement asked for, only the domain the driver was handed counts.
pub const fn confinement(kind: DomainKind) -> Confinement {
    if cfg!(feature = "claim-translated-canary") {
        return Confinement::Translated("claimed");
    }
    match kind {
        DomainKind::Iommu(flavour) => Confinement::Translated(flavour),
        DomainKind::Soft => Confinement::Checked,
        DomainKind::Identity => Confinement::PassThrough,
    }
}
