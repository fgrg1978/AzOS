// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The screen surface, cut into bands of whole rows.
//!
//! Each band is a memory object of at most 64 pages (`azos_devif::display`).
//! Band `i` holds `rows` whole rows; the last band keeps whatever remains.
//! [`plan`] picks the object size and the count. [`Bands`] is the
//! `azos_compose` sink over those mappings: one row, one slice.

use azos_compose::{Format, Sink};

/// Bands the compositor keeps at most (one MemObj each).
pub const BANDS_MAX: usize = 32;

/// Band size and how many a surface needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Pages of each band's memory object.
    pub pages: u64,
    /// Whole rows each band holds.
    pub rows: u32,
    /// How many bands.
    pub count: u32,
}

/// Cut `height` rows of `stride` bytes into bands of at most `max_pages`
/// pages of `page_bytes`.
///
/// A band takes only the pages its rows need, so the last band holds no spare
/// memory. `None` when a row is longer than a band, there is nothing to show,
/// or the cut needs more than [`BANDS_MAX`] bands.
pub fn plan(height: u32, stride: u32, page_bytes: usize, max_pages: u64) -> Option<Plan> {
    if height == 0 || stride == 0 || page_bytes == 0 || max_pages == 0 {
        return None;
    }
    let rows = (max_pages * page_bytes as u64 / stride as u64).min(height as u64) as u32;
    if rows == 0 {
        return None;
    }
    let count = height.div_ceil(rows);
    if count as usize > BANDS_MAX {
        return None;
    }
    let pages = (rows as u64 * stride as u64).div_ceil(page_bytes as u64);
    Some(Plan { pages, rows, count })
}

/// The bands' mappings as an `azos_compose` sink.
pub struct Bands {
    bases: [usize; BANDS_MAX],
    plan: Plan,
    stride: usize,
    height: u32,
    format: Format,
}

impl Bands {
    /// `bases[i]` maps band `i` (`plan.count` of them). Each mapping is
    /// writable for at least `plan.rows * stride` bytes.
    pub fn new(bases: [usize; BANDS_MAX], plan: Plan, stride: u32, height: u32, format: Format) -> Bands {
        Bands { bases, plan, stride: stride as usize, height, format }
    }
}

impl Sink for Bands {
    fn format(&self) -> Format {
        self.format
    }

    fn row_mut(&mut self, y: u32) -> Option<&mut [u8]> {
        if y >= self.height {
            return None;
        }
        let band = (y / self.plan.rows) as usize;
        let base = *self.bases.get(band)?;
        if band >= self.plan.count as usize || base == 0 {
            return None;
        }
        let off = (y % self.plan.rows) as usize * self.stride;
        // SAFETY: `new`'s contract: band `band` is mapped at `base` for
        // `plan.rows * stride` writable bytes, and `off + stride` is within that
        // (`y % rows < rows`). The slice is borrowed from `&mut self`, so only one
        // row is alive at a time; the mapping lives as long as the server (it is
        // never unmapped).
        Some(unsafe { core::slice::from_raw_parts_mut((base + off) as *mut u8, self.stride) })
    }
}
