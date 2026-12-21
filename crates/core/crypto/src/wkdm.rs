// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! WKdm (Wilson, Kaplan, Smaragdakis, USENIX 1999). The paper fixes the structure, not the 16-slot hash, so this stream
//! is not bit-compatible with other WKdm.
//! A nonempty stream starts with four little-endian u32s giving the page word count and the word offsets of
//! the index section, low-bit section and stream end. Packed 2-bit tags and full miss words follow the header.
//! The index section packs eight 4-bit indices per word for partial and exact hits. The low-bit section packs
//! three 10-bit values per word for partial hits. Both sections are filled in a second pass, least significant bits first.

const HEADER_WORDS: usize = 4;
const TAG_ZERO: u32 = 0;
const TAG_PARTIAL: u32 = 1;
const TAG_MISS: u32 = 2;
const TAG_EXACT: u32 = 3;
const LOW_MASK: u32 = 0x3ff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Page length is not 4096, 16384 or 65536.
    BadPageSize,
    /// Does not shrink enough to fit in `out` below the page size. Store the page raw.
    Incompressible,
    /// The stream is not a well-formed WKdm stream for this page size.
    Malformed,
}

/// Supported page sizes: 4 KiB, 16 KiB, 64 KiB.
pub const fn is_page_size(len: usize) -> bool {
    len == 4096 || len == 16384 || len == 65536
}

#[inline(always)]
fn slot(w: u32) -> usize {
    ((w >> 10).wrapping_mul(0x9E37_79B1) >> 28) as usize
}

#[inline(always)]
fn word_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]])
}

#[inline(always)]
fn put_word(b: &mut [u8], i: usize, w: u32) {
    b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
}

fn is_zero_page(page: &[u8]) -> bool {
    let mut acc = 0u64;
    for c in page.chunks_exact(8) {
        acc |= u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    }
    acc == 0
}

/// Stream length in `out`. `Ok(0)` is an all-zero page; a result that does not shrink into `out` is
/// [`Error::Incompressible`].
pub fn compress(page: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if !is_page_size(page.len()) {
        return Err(Error::BadPageSize);
    }
    if is_zero_page(page) {
        return Ok(0);
    }
    let n = page.len() / 4;
    let tag_words = n / 16;
    let limit = out.len().min(page.len() - 1);
    let miss_start = HEADER_WORDS + tag_words;
    if limit < miss_start * 4 {
        return Err(Error::Incompressible);
    }

    let mut dict = [0u32; 16];
    let (mut n_miss, mut n_idx, mut n_low) = (0usize, 0usize, 0usize);
    let mut tag_acc = 0u32;
    for i in 0..n {
        let w = word_at(page, i);
        let tag = if w == 0 {
            TAG_ZERO
        } else {
            let s = slot(w);
            let d = dict[s];
            if d == w {
                n_idx += 1;
                TAG_EXACT
            } else if (d ^ w) >> 10 == 0 {
                dict[s] = w;
                n_idx += 1;
                n_low += 1;
                TAG_PARTIAL
            } else {
                dict[s] = w;
                if (miss_start + n_miss + 1) * 4 > limit {
                    return Err(Error::Incompressible);
                }
                put_word(out, miss_start + n_miss, w);
                n_miss += 1;
                TAG_MISS
            }
        };
        tag_acc |= tag << (2 * (i % 16));
        if i % 16 == 15 {
            put_word(out, HEADER_WORDS + i / 16, tag_acc);
            tag_acc = 0;
        }
    }

    let idx_start = miss_start + n_miss;
    let low_start = idx_start + n_idx.div_ceil(8);
    let end = low_start + n_low.div_ceil(3);
    if end * 4 > limit {
        return Err(Error::Incompressible);
    }

    // Slot is a hash of the word, so this pass does not read the dictionary.
    let (mut ip, mut lp) = (0usize, 0usize);
    let (mut idx_acc, mut low_acc) = (0u32, 0u32);
    for i in 0..n {
        let tag = (word_at(out, HEADER_WORDS + i / 16) >> (2 * (i % 16))) & 3;
        if tag == TAG_PARTIAL || tag == TAG_EXACT {
            let w = word_at(page, i);
            idx_acc |= (slot(w) as u32) << (4 * (ip % 8));
            ip += 1;
            if ip % 8 == 0 {
                put_word(out, idx_start + ip / 8 - 1, idx_acc);
                idx_acc = 0;
            }
            if tag == TAG_PARTIAL {
                low_acc |= (w & LOW_MASK) << (10 * (lp % 3));
                lp += 1;
                if lp % 3 == 0 {
                    put_word(out, low_start + lp / 3 - 1, low_acc);
                    low_acc = 0;
                }
            }
        }
    }
    if ip % 8 != 0 {
        put_word(out, idx_start + ip / 8, idx_acc);
    }
    if lp % 3 != 0 {
        put_word(out, low_start + lp / 3, low_acc);
    }

    put_word(out, 0, n as u32);
    put_word(out, 1, idx_start as u32);
    put_word(out, 2, low_start as u32);
    put_word(out, 3, end as u32);
    Ok(end * 4)
}

/// `page`'s length is the page size. Empty `src` is a zero page. A bad offset is [`Error::Malformed`], not an
/// out-of-bounds read.
pub fn decompress(src: &[u8], page: &mut [u8]) -> Result<(), Error> {
    if !is_page_size(page.len()) {
        return Err(Error::BadPageSize);
    }
    if src.is_empty() {
        page.fill(0);
        return Ok(());
    }
    let n = page.len() / 4;
    let miss_start = HEADER_WORDS + n / 16;
    if src.len() % 4 != 0 || src.len() < miss_start * 4 {
        return Err(Error::Malformed);
    }
    let total = src.len() / 4;
    let (idx_start, low_start, end) =
        (word_at(src, 1) as usize, word_at(src, 2) as usize, word_at(src, 3) as usize);
    if word_at(src, 0) as usize != n
        || end != total
        || !(miss_start <= idx_start && idx_start <= low_start && low_start <= end)
    {
        return Err(Error::Malformed);
    }

    let mut dict = [0u32; 16];
    let (mut mp, mut ip, mut lp) = (miss_start, 0usize, 0usize);
    for i in 0..n {
        let tag = (word_at(src, HEADER_WORDS + i / 16) >> (2 * (i % 16))) & 3;
        let w = match tag {
            TAG_ZERO => 0,
            TAG_MISS => {
                if mp >= idx_start {
                    return Err(Error::Malformed);
                }
                let w = word_at(src, mp);
                mp += 1;
                dict[slot(w)] = w;
                w
            }
            _ => {
                let iw = idx_start + ip / 8;
                if iw >= low_start {
                    return Err(Error::Malformed);
                }
                let s = ((word_at(src, iw) >> (4 * (ip % 8))) & 0xf) as usize;
                ip += 1;
                if tag == TAG_EXACT {
                    dict[s]
                } else {
                    let lw = low_start + lp / 3;
                    if lw >= end {
                        return Err(Error::Malformed);
                    }
                    let low = (word_at(src, lw) >> (10 * (lp % 3))) & LOW_MASK;
                    lp += 1;
                    let w = (dict[s] & !LOW_MASK) | low;
                    dict[s] = w;
                    w
                }
            }
        };
        put_word(page, i, w);
    }
    // Sections must be consumed exactly: no trailing or missing payload.
    if mp != idx_start || idx_start + ip.div_ceil(8) != low_start || low_start + lp.div_ceil(3) != end {
        return Err(Error::Malformed);
    }
    Ok(())
}
