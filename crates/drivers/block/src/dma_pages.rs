// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Controller memory of the PCI storage drivers, and the line each logs about how its DMA is confined.

use azos_dma::owned::{confinement, Confinement};
use azos_dma::{DmaAddr, DmaDomain, DmaError};
use azos_records::kprintln;

pub(crate) struct Pmm;

/// The allocator counts kernel frames (16 or 64 KiB under those aarch64 granules), not the devices' 4 KiB pages.
fn frames(len: usize) -> usize {
    let unit = if cfg!(feature = "dma-pages-4k-unit-canary") { 4096 } else { azos_arch_api::PAGE_SIZE };
    len.div_ceil(unit)
}

impl azos_dma::PageSource for Pmm {
    fn alloc(&self, len: usize) -> Option<u64> {
        let run = match frames(len) {
            1 => azos_mm::pmm::alloc_page(),
            n => azos_mm::pmm::alloc_contiguous(n),
        };
        run.ok().map(|p| p.0 as u64)
    }
    fn alloc_within(&self, len: usize, top: u64) -> Option<Option<u64>> {
        Some(azos_mm::pmm::alloc_contiguous_below(frames(len), top).ok().map(|p| p.0 as u64))
    }
    fn free(&self, pa: u64, len: usize) {
        // Asked once: between a refusal and a second try another hart can own the frames.
        azos_mm::pmm::free_run(azos_mm::addr::PhysAddr(pa as usize), frames(len));
    }
}

/// `len` bytes at or below bus address `mask`, mapped by `map`: `(physical, bus)`. A run `map` refused goes back to the
/// allocator, unless the domain may still map it.
pub(crate) fn alloc_mapped(
    dma: &dyn DmaDomain,
    mask: u64,
    len: usize,
    map: impl FnOnce(u64) -> Result<DmaAddr, DmaError>,
) -> Result<(u64, DmaAddr), DmaError> {
    let pa = azos_dma::alloc_below(&Pmm, dma.cpu_limit(mask), len)?;
    map(pa).map(|bus| (pa, bus)).map_err(|e| {
        azos_dma::free_after_failed_map(&Pmm, pa, len, e);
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
