// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One member changed alone can still translate the old state: hardware may cache the run as one TLB entry.

pub const A64_HINT: bool = azos_limits::A64_CONTIG_HINT;

pub const MAX_RUN_PAGES: usize = 128;

pub fn is_run(page_size: usize, run_pages: usize, va: usize, phys: &[usize]) -> bool {
    if run_pages < 2 || !run_pages.is_power_of_two() || !page_size.is_power_of_two() || phys.len() < run_pages {
        return false;
    }
    let bytes = run_pages * page_size;
    if va & (bytes - 1) != 0 || phys[0] & (bytes - 1) != 0 {
        return false;
    }
    phys[..run_pages].windows(2).all(|w| w[1] == w[0] + page_size)
}

pub fn step_pages(page_size: usize, run_pages: usize, va: usize, phys: &[usize]) -> usize {
    if is_run(page_size, run_pages, va, phys) { run_pages } else { 1 }
}
