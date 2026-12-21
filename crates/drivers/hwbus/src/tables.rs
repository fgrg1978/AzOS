// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native ids from each driver's `hwbus.ids`. A line whose Kconfig symbol is off is omitted, so that driver claims nothing.

use crate::pattern::Pattern;

#[derive(Clone, Copy, Debug)]
pub struct NativeEntry {
    pub pattern: Pattern<'static>,
    pub driver: &'static str,
    /// Brought up before the bus existed. Bound whatever policy and topology say, and never unclaimed.
    pub boot: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct DriverIds {
    pub name: &'static str,
    pub ids: &'static [Pattern<'static>],
    /// Same as [`NativeEntry::boot`], on every id line of the driver.
    pub boot: bool,
    /// The driver declared (`dma` in `hwbus.ids`) that it maps every page its device reaches through its DMA domain.
    pub dma: bool,
}

#[cfg(feature = "foreign")]
#[derive(Clone, Copy, Debug)]
pub struct ForeignEntry {
    pub pattern: Pattern<'static>,
    pub class: &'static str,
    pub module: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/hwbus_native.rs"));

#[cfg(feature = "foreign")]
pub fn first_conflict(native: &[NativeEntry], foreign: &[ForeignEntry]) -> Option<(usize, usize)> {
    crate::pattern::first_overlap(native, foreign, |n| n.pattern, |l| l.pattern)
}
