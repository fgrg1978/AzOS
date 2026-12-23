// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Byte offsets, not page numbers: the granule is 4, 16 or 64 KiB and the file layer must not repeat it. A page past the end is filled with the file's bytes and zeros after them, and written back as the file's bytes only. A write-back never grows the file.
//! Called with no lock held, from task context. A failed fill maps nothing. A failed write-back leaves the page dirty.

/// The file layer's `InodeKey` is this long, so a name costs no table and no handle.
pub const PAGE_KEY_LEN: usize = 72;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageKey(pub [u8; PAGE_KEY_LEN]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageIoError {
    Io,
}

pub trait PageBacking: Sync {
    /// Fewer than `dst.len()` means the file ended there, and the rest of the page is zeros. A read that failed is `Err`.
    fn read_page(&self, key: &PageKey, off: u64, dst: &mut [u8]) -> Result<usize, PageIoError>;

    /// All of `src`, or an error.
    fn write_page(&self, key: &PageKey, off: u64, src: &[u8]) -> Result<(), PageIoError>;

    /// A file that dies with its name stays alive until [`unpin`](Self::unpin).
    fn pin(&self, _key: &PageKey) {}

    fn unpin(&self, _key: &PageKey) {}

    /// Destroyed: pages are discarded, not written back.
    fn gone(&self, _key: &PageKey) -> bool { false }

    /// `pages` clean pages of the file became dirty by a store the file layer did not see (the kernel writing a futex word of a mapped page): count them as a write's.
    /// Called with no lock of the region table held, possibly under the futex table: take only your own spinlock.
    fn note_dirty(&self, _key: &PageKey, _pages: usize) {}
}

pub const fn valid_len(file_size: u64, off: u64, page_bytes: usize) -> usize {
    let left = file_size.saturating_sub(off);
    if left < page_bytes as u64 {
        left as usize
    } else {
        page_bytes
    }
}

pub fn fill_page(
    b: &dyn PageBacking,
    key: &PageKey,
    off: u64,
    file_size: u64,
    dst: &mut [u8],
) -> Result<(), PageIoError> {
    let n = valid_len(file_size, off, dst.len());
    let got = if n == 0 { 0 } else { b.read_page(key, off, &mut dst[..n])?.min(n) };
    dst[got..].fill(0);
    Ok(())
}

pub fn write_back_page(
    b: &dyn PageBacking,
    key: &PageKey,
    off: u64,
    file_size: u64,
    src: &[u8],
) -> Result<(), PageIoError> {
    let n = valid_len(file_size, off, src.len());
    if n == 0 {
        return Ok(());
    }
    b.write_page(key, off, &src[..n])
}
