// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copy a rectangle onto the scanout (`Display` `present`). Same pixel format. `src` may be a band of rows starting at `src_top`. Rows are copied whole: the scanout is write-combining and is never read back.

use crate::pixel::Surface;
use crate::Rect;

/// Copy `r` from `src` onto `dst`. Scanout pixel format, rows `src_stride` apart, first row at screen row `src_top`. Clipped to the screen first.
/// Returns `None` and writes nothing if `r` is empty or off-screen, starts above `src_top`, `src` cannot hold the last row, or the stride is shorter than a screen row.
pub fn copy_rect(dst: &Surface, src: &[u8], src_stride: usize, src_top: usize, r: Rect) -> Option<Rect> {
    // SAFETY: `src` is a live slice of `src.len()` readable bytes.
    unsafe { copy_rect_raw(dst, src.as_ptr(), src.len(), src_stride, src_top, r) }
}

/// [`copy_rect`] for an image another party writes while it is read. No slice is formed over memory that changes under it.
/// # Safety
/// `src` must be readable for `src_len` bytes for the whole call. The bytes may change meanwhile (a mix of two frames). The memory must not be freed or unmapped.
pub unsafe fn copy_rect_raw(
    dst: &Surface,
    src: *const u8,
    src_len: usize,
    src_stride: usize,
    src_top: usize,
    r: Rect,
) -> Option<Rect> {
    let r = r.clip(dst.width as u32, dst.height as u32)?;
    let bpp = dst.fmt.bytes();
    let (x, y, w, h) = (r.x as usize, r.y as usize, r.w as usize, r.h as usize);
    if bpp == 0 || src_stride < dst.width * bpp || y < src_top {
        return None;
    }
    let need = (y - src_top + h - 1).checked_mul(src_stride)?.checked_add((x + w) * bpp)?;
    if src_len < need {
        return None;
    }
    for row in y..y + h {
        let from = (row - src_top) * src_stride + x * bpp;
        // SAFETY: the rectangle is inside the screen, so the destination row lies within `dst.len()` bytes of `dst.base`, which the `Surface` creator promised is writable. The source lies within `src_len` bytes of `src` by the length check and the caller's promise. The scanout is a device or its own RAM and the image a client's pages, so they do not overlap.
        unsafe {
            core::ptr::copy_nonoverlapping(src.add(from), dst.base.add(row * dst.stride + x * bpp), w * bpp);
        }
    }
    Some(r)
}
