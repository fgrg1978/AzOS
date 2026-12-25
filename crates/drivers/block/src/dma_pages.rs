// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Controller memory of the PCI storage drivers, and the line each logs about how its DMA is confined.

use azos_dma::owned::{confinement, Confinement};
use azos_dma::{DmaAddr, DmaDomain, DmaError};
use azos_records::kprintln;

pub(crate) use azos_mm::dma_pages::DmaPages;

/// A storage controller's page. Its structures are aligned to this one, whatever the kernel's is.
pub(crate) const DEV_PAGE: usize = 4096;
/// Device pages in one kernel frame.
pub(crate) const FRAME_PAGES: usize = if cfg!(feature = "dma-frame-per-structure-canary") { 1 } else { azos_arch_api::PAGE_SIZE / DEV_PAGE };

/// `n` device pages in as few runs, and so as few mappings and frames, as there is memory for: one run, else one per kernel frame.
/// `take(first, pages)` allocates and maps that many as one run, `first` being the number of its first page. Returns how many it got.
pub(crate) fn in_runs(n: usize, mut take: impl FnMut(usize, usize) -> bool) -> usize {
    let mut want = if cfg!(feature = "dma-frame-per-structure-canary") { 1 } else { n };
    let mut got = 0;
    while got < n {
        let pages = want.min(n - got);
        if take(got, pages) {
            got += pages;
        } else if want > FRAME_PAGES {
            want = FRAME_PAGES;
        } else {
            break;
        }
    }
    got
}

/// `len` bytes at or below bus address `mask`, mapped by `map`: `(physical, bus)`. A run `map` refused goes back to the
/// allocator, unless the domain may still map it.
pub(crate) fn alloc_mapped(
    dma: &dyn DmaDomain,
    mask: u64,
    len: usize,
    map: impl FnOnce(u64) -> Result<DmaAddr, DmaError>,
) -> Result<(u64, DmaAddr), DmaError> {
    let pa = azos_dma::alloc_below(&DmaPages, dma.cpu_limit(mask), len)?;
    map(pa).map(|bus| (pa, bus)).map_err(|e| {
        azos_dma::free_after_failed_map(&DmaPages, pa, len, e);
        e
    })
}

pub(crate) fn log_confinement(who: &str, dma: &dyn DmaDomain) {
    match confinement(dma.kind()) {
        Confinement::Translated(unit) => {
            kprintln!("[{}] DMA translated by {}: the controller reaches only the pages mapped for it", who, unit)
        }
        Confinement::Checked => kprintln!("[{}] DMA mappings software-checked", who),
        Confinement::PassThrough => kprintln!("[{}] DMA NOT translated (pass-through)", who),
    }
}
