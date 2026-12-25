// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The page allocator as every DMA driver takes it: byte lengths in, runs of kernel frames out.

use crate::addr::PhysAddr;
use crate::pmm;

pub struct DmaPages;

/// Devices count 4 KiB pages; the allocator counts kernel frames (16 or 64 KiB under those aarch64 granules).
pub fn frames(len: usize) -> usize {
    let unit = if cfg!(feature = "dma-pages-4k-unit-canary") { 4096 } else { azos_arch_api::PAGE_SIZE };
    len.div_ceil(unit)
}

impl azos_dma::PageSource for DmaPages {
    fn alloc(&self, len: usize) -> Option<u64> {
        let run = match frames(len) {
            1 => pmm::alloc_page(),
            n => pmm::alloc_contiguous(n),
        };
        run.ok().map(|p| p.0 as u64)
    }
    fn alloc_within(&self, len: usize, top: u64) -> Option<Option<u64>> {
        Some(pmm::alloc_contiguous_below(frames(len), top).ok().map(|p| p.0 as u64))
    }
    fn free(&self, pa: u64, len: usize) {
        // Asked once: between a refusal and a second try another hart can own the frames.
        pmm::free_run(PhysAddr(pa as usize), frames(len));
    }
}
