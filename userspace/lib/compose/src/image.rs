// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where pixels come from and go to: rows of bytes.
//!
//! The compositor never sees an address range. A display surface is bands,
//! separate objects that each hold whole rows (`azos_devif::display`). A
//! client image may be split the same way, so [`Source`] and [`Sink`] return
//! one row and the server picks the memory behind it. [`Image`] and
//! [`ImageMut`] are one slice.

use crate::pixel::Format;

/// A client buffer the compositor reads.
pub trait Source {
    /// Pixels per row.
    fn width(&self) -> u32;
    /// Rows.
    fn height(&self) -> u32;
    fn format(&self) -> Format;
    /// Row `y`: at least `width * bytes` bytes. `None` when it cannot be read.
    fn row(&self, y: u32) -> Option<&[u8]>;
}

/// A display surface the compositor writes.
pub trait Sink {
    fn format(&self) -> Format;
    /// Row `y`: at least the output's `width * bytes` bytes. `None` when the
    /// band is not attached. A frame counts that in [`crate::Frame::missing`].
    fn row_mut(&mut self, y: u32) -> Option<&mut [u8]>;
}

/// Byte length of one pixel row. `None` when this geometry cannot be an image.
fn check(len: usize, width: u32, height: u32, stride: usize, format: Format) -> Option<usize> {
    let row = (width as usize).checked_mul(format.bytes())?;
    if width == 0 || height == 0 || stride < row {
        return None;
    }
    let need = (height as usize - 1).checked_mul(stride)?.checked_add(row)?;
    if len < need { None } else { Some(row) }
}

/// One slice, read as a [`Source`].
#[derive(Clone, Copy)]
pub struct Image<'a> {
    data: &'a [u8],
    width: u32,
    height: u32,
    stride: usize,
    format: Format,
    row_bytes: usize,
}

impl<'a> Image<'a> {
    /// `data` holds `height` rows of `width` pixels, `stride` bytes apart.
    pub fn new(data: &'a [u8], width: u32, height: u32, stride: usize, format: Format) -> Option<Image<'a>> {
        let row_bytes = check(data.len(), width, height, stride, format)?;
        Some(Image { data, width, height, stride, format, row_bytes })
    }
}

impl Source for Image<'_> {
    fn width(&self) -> u32 {
        self.width
    }
    fn height(&self) -> u32 {
        self.height
    }
    fn format(&self) -> Format {
        self.format
    }
    fn row(&self, y: u32) -> Option<&[u8]> {
        if y >= self.height {
            return None;
        }
        let at = y as usize * self.stride;
        self.data.get(at..at + self.row_bytes)
    }
}

/// One slice, written as a [`Sink`].
pub struct ImageMut<'a> {
    data: &'a mut [u8],
    height: u32,
    stride: usize,
    format: Format,
    row_bytes: usize,
}

impl<'a> ImageMut<'a> {
    /// `data` holds `height` rows of `width` pixels, `stride` bytes apart.
    pub fn new(data: &'a mut [u8], width: u32, height: u32, stride: usize, format: Format) -> Option<ImageMut<'a>> {
        let row_bytes = check(data.len(), width, height, stride, format)?;
        Some(ImageMut { data, height, stride, format, row_bytes })
    }
}

impl Sink for ImageMut<'_> {
    fn format(&self) -> Format {
        self.format
    }
    fn row_mut(&mut self, y: u32) -> Option<&mut [u8]> {
        if y >= self.height {
            return None;
        }
        let at = y as usize * self.stride;
        self.data.get_mut(at..at + self.row_bytes)
    }
}
