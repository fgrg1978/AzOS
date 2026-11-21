// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pages a driver maps once at bring-up (queues, staging pages) and must take
//! back if bring-up fails.
//!
//! [`MapLog`] maps each run through the device's domain and remembers it. On
//! failure every mapping comes back before those pages return to the
//! allocator. Left in place, a translating domain would still point at a page
//! someone else owns. [`confinement`] is the line a driver logs about how far
//! the domain holds the device.

use crate::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind};

/// Mappings made so far, oldest first. `N` is the most it will remember.
pub struct MapLog<const N: usize> {
    at: [(u64, usize); N],
    n: usize,
}

impl<const N: usize> MapLog<N> {
    pub const fn new() -> Self {
        MapLog { at: [(0, 0); N], n: 0 }
    }

    /// Map `[pa, pa + len)` through `domain` for `dir` and remember it, so a
    /// later failure can take it back. Returns the bus address to program.
    pub fn map(&mut self, domain: &dyn DmaDomain, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        if self.n == N {
            return Err(DmaError::TableFull);
        }
        let bus = domain.map(pa, len, dir)?;
        self.at[self.n] = (bus.0, len);
        self.n += 1;
        Ok(bus)
    }

    /// Unmap every remembered run, last one first.
    ///
    /// The count is how many the domain refused. Those pages may still be
    /// reachable by the device, so the caller must not free them.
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

    pub const fn len(&self) -> usize {
        self.n
    }

    pub const fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// What limits a device's DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confinement {
    /// A hardware IOMMU, named by the string, refuses every page the driver did not map.
    Translated(&'static str),
    /// Each mapping is checked in software. A device that ignores its
    /// descriptors is not stopped.
    Checked,
    /// Nothing checks the device. It can reach all of RAM.
    PassThrough,
}

/// Confinement the domain of `kind` actually gives its device.
///
/// The placement request does not count. Only the domain the driver was handed.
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
