// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The window the Linux vDSO object maps into: checked at build time for the largest object, and at boot for the one sealed.

/// `image_len` bytes in `pages` pages of `page` bytes at `base` sit page aligned at or above `floor` and end at or below `ceiling`.
pub const fn fits(base: usize, pages: usize, image_len: usize, page: usize, floor: usize, ceiling: usize) -> bool {
    if base < floor || base % page != 0 {
        return false;
    }
    let Some(len) = pages.checked_mul(page) else { return false };
    match base.checked_add(len) {
        Some(end) => len >= image_len && end <= ceiling,
        None => false,
    }
}
