// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The framebuffer the firmware's graphics output (GOP) leaves on.

use crate::map::{range, u32_at, DESC_MIN};

/// GOP mode in the common framebuffer representation. A zero base means absent.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GopInfo {
    pub base: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub red_shift: u8,
    pub red_size: u8,
    pub green_shift: u8,
    pub green_size: u8,
    pub blue_shift: u8,
    pub blue_size: u8,
}

/// The two packed RGB formats and contiguous, non-overlapping bit masks.
pub fn gop(
    base: u64,
    size: u64,
    width: u32,
    height: u32,
    pixels: u32,
    format: u32,
    masks: [u32; 3],
) -> Option<GopInfo> {
    let pitch = pixels.checked_mul(4)?;
    let bytes = u64::from(pitch).checked_mul(u64::from(height))?;
    if base == 0
        || width == 0
        || height == 0
        || pixels < width
        || bytes > size
        || base.checked_add(bytes).is_none()
    {
        return None;
    }
    let [r, g, b] = match format {
        0 => [0xff, 0xff00, 0xff0000],
        1 => [0xff0000, 0xff00, 0xff],
        2 => masks,
        _ => return None,
    };
    if r & g != 0 || r & b != 0 || g & b != 0 {
        return None;
    }
    let channel = |mask: u32| {
        let shift = mask.trailing_zeros();
        let size = mask.count_ones();
        (size != 0 && size <= 8 && (mask >> shift).trailing_ones() == size)
            .then_some((shift as u8, size as u8))
    };
    let (red_shift, red_size) = channel(r)?;
    let (green_shift, green_size) = channel(g)?;
    let (blue_shift, blue_size) = channel(b)?;
    Some(GopInfo {
        base,
        width,
        height,
        pitch,
        red_shift,
        red_size,
        green_shift,
        green_size,
        blue_shift,
        blue_size,
    })
}

impl GopInfo {
    /// The `format` of a `simple-framebuffer` node, for the two layouts UEFI names.
    pub fn dt_format(&self) -> Option<&'static [u8]> {
        if [self.red_size, self.green_size, self.blue_size] != [8; 3] {
            return None;
        }
        match [self.red_shift, self.green_shift, self.blue_shift] {
            [16, 8, 0] => Some(b"x8r8g8b8"),
            [0, 8, 16] => Some(b"x8b8g8r8"),
            _ => None,
        }
    }
}

/// The framebuffer aperture may be absent from the map, or explicitly MMIO.
/// Reject a GOP address that aliases any other described physical memory.
pub fn gop_range(map: &[u8], stride: usize, fb: GopInfo) -> bool {
    if fb.base == 0 || stride < DESC_MIN {
        return false;
    }
    let Some(end) = fb
        .base
        .checked_add(u64::from(fb.pitch) * u64::from(fb.height))
    else {
        return false;
    };
    map.chunks_exact(stride).all(|d| {
        u32_at(d, 0) == 11
            || range(d, stride, 0).is_ok_and(|(_, start, stop)| end <= start || stop <= fb.base)
    })
}
