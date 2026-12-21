// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VettedRam {
    pub base: usize,
    pub size: usize,
    pub clamped: bool,
    pub trimmed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamRefusal {
    Empty,
    ImageOutside,
    ImageOnWindow,
}

pub trait FirmwareRam {
    /// Round to whole pages, cap at `ceiling` (0 = none), optionally trim conflicts with the image and device windows.
    fn vet_range(
        base: usize, size: usize, ceiling: u64, image: (usize, usize),
        check_windows: bool, windows: &[(u64, u64)],
    ) -> Result<VettedRam, RamRefusal>;
}

pub trait BootCache {
    /// Allocate what the cache needs, once the heap is up. `Err` names the cache that could not.
    fn provision() -> Result<(), &'static str>;
    /// Fill and seal the cache (`MM_PRELOAD_CACHES`). True when the cache has nothing to fill.
    fn preload() -> bool;
    fn sealed() -> bool;
}
