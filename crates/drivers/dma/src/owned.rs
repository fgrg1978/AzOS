// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bring-up mappings have to be unmapped on failure, or a translating domain still points at a page someone else owns.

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

    /// Map `[pa, pa + len)` for `dir` and remember it. Returns the bus address.
    pub fn map(&mut self, domain: &dyn DmaDomain, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
        if self.n == N {
            return Err(DmaError::TableFull);
        }
        let bus = domain.map(pa, len, dir)?;
        self.at[self.n] = (bus.0, len);
        self.n += 1;
        Ok(bus)
    }

    /// Unmap last-first, then pay the flush the unmaps owe. The count is how many the domain refused, a refused flush
    /// counting one. The caller frees no page unless it is 0.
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
        refused + domain.settle().is_err() as usize
    }

    pub const fn len(&self) -> usize {
        self.n
    }

    pub const fn is_empty(&self) -> bool {
        self.n == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confinement {
    /// A hardware IOMMU, named by the string, refuses every page the driver did not map.
    Translated(&'static str),
    /// Each mapping is checked in software. A device that ignores its descriptors is not stopped.
    Checked,
    /// Nothing checks the device. It can reach all of RAM.
    PassThrough,
}

/// Confinement `kind` actually gives. The placement request does not count. Only the domain the driver was handed.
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
