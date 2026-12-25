// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pages of the MSI-X self-test's TX ring, and the bus address each was mapped at.

use azos_dma::Direction;

use super::Dma;

const PAGE: usize = azos_arch::PAGE_SIZE;

pub struct Rings {
    pa: [u64; 4],
    bus: [Option<u64>; 4],
    taken: usize,
}

impl Default for Rings {
    fn default() -> Self {
        Rings { pa: [0; 4], bus: [None; 4], taken: 0 }
    }
}

impl Rings {
    /// The next zeroed page, as its kernel address and physical address.
    pub fn take(&mut self) -> Result<(usize, u64), ()> {
        let pa = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, PAGE).ok_or(())? as usize;
        self.pa[self.taken] = pa as u64;
        self.taken += 1;
        Ok((super::dma_page_ptr(pa), pa as u64))
    }

    pub fn map(&mut self, dma: &Dma, i: usize, dir: Direction) -> Result<u64, ()> {
        let bus = dma.map_phys(self.pa[i], PAGE, dir).map_err(|_| ())?;
        self.bus[i] = Some(bus);
        Ok(bus)
    }

    /// Unmap what was mapped and return every page taken, once the device is stopped. A page whose unmap or flush failed
    /// stays out, counted as leaked: the device may still reach it.
    pub fn release(&mut self, dma: &Dma) {
        let mut gone = [true; 4];
        for (g, bus) in gone.iter_mut().zip(self.bus) {
            if let Some(b) = bus {
                *g = dma.unmap(b, PAGE).is_ok();
            }
        }
        let settled = dma.settle().is_ok();
        for (pa, g) in self.pa[..self.taken].iter().zip(gone) {
            if g && settled {
                azos_dma::PageSource::free(&azos_mm::dma_pages::DmaPages, *pa, PAGE);
            } else {
                azos_dma::note_leak(PAGE);
            }
        }
        self.bus = [None; 4];
        self.taken = 0;
    }
}
