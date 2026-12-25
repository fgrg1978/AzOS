// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The UEFI memory map and configuration tables.

/// Bytes of the `EFI_MEMORY_DESCRIPTOR` fields we read. Firmware may use a larger stride.
pub const DESC_MIN: usize = 40;
/// A map with more descriptors is refused: the overlap check is quadratic.
pub const MAX_DESCRIPTORS: usize = 1024;
const PAGE: u64 = 4096;
pub const MAP_BYTES: usize = 64 * MAX_DESCRIPTORS;
pub const MAX_TABLES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadStride,
    TooManyDescriptors,
    Misaligned,
    Empty,
    Wraps,
    Overlap,
    /// More ranges than the output holds. Dropping a reserved range would hand it to the allocator.
    OutputFull { count: usize },
    NoRam,
}

pub fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// A `0x` address the build passes in the environment; anything else stops the build.
pub const fn hex(s: &str) -> u64 {
    let b = s.as_bytes();
    assert!(b.len() > 2 && b.len() <= 18 && b[0] == b'0' && b[1] == b'x', "expected a 0x address");
    let (mut v, mut i) = (0u64, 2);
    while i < b.len() {
        let d = match b[i] {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'f' => c - b'a' + 10,
            c @ b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("expected a 0x address"),
        };
        v = v << 4 | d as u64;
        i += 1;
    }
    v
}

/// `(type, base, end)` of descriptor `i`. Callers have checked the stride and the length.
pub fn range(map: &[u8], stride: usize, i: usize) -> Result<(u32, u64, u64), Error> {
    let d = &map[i * stride..];
    let (mut ty, base, pages) = (u32_at(d, 0), u64_at(d, 8), u64_at(d, 24));
    // Runtime memory remains firmware-owned even if its type is unexpected.
    if u64_at(d, 32) & (1 << 63) != 0 {
        ty = 0;
    }
    if base % PAGE != 0 {
        return Err(Error::Misaligned);
    }
    if pages == 0 {
        return Err(Error::Empty);
    }
    let end = pages.checked_mul(PAGE).and_then(|n| base.checked_add(n)).ok_or(Error::Wraps)?;
    Ok((ty, base, end))
}

fn overlaps(map: &[u8], stride: usize, n: usize) -> Result<bool, Error> {
    for i in 0..n {
        let (_, a0, a1) = range(map, stride, i)?;
        for j in i + 1..n {
            let (_, b0, b1) = range(map, stride, j)?;
            if cfg!(feature = "overlap-canary") {
                continue;
            }
            if a0 < b1 && b0 < a1 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Every descriptor as `(type, base, end)`, by address. A malformed or overlapping map is refused before the first call.
pub fn ascending(map: &[u8], stride: usize, mut f: impl FnMut(u32, u64, u64)) -> Result<(), Error> {
    if stride < DESC_MIN || stride % 8 != 0 || map.len() % stride != 0 {
        return Err(Error::BadStride);
    }
    let n = map.len() / stride;
    if n > MAX_DESCRIPTORS {
        return Err(Error::TooManyDescriptors);
    }
    if overlaps(map, stride, n)? {
        return Err(Error::Overlap);
    }
    let mut floor = 0u64;
    loop {
        let mut next: Option<(u32, u64, u64)> = None;
        for i in 0..n {
            let (ty, b, e) = range(map, stride, i)?;
            if b >= floor && next.is_none_or(|(_, nb, _)| b < nb) {
                next = Some((ty, b, e));
            }
        }
        let Some((ty, b, e)) = next else { return Ok(()) };
        f(ty, b, e);
        floor = e;
    }
}

/// Vendor-table pointer for `guid` in the 24-byte `EFI_CONFIGURATION_TABLE` array. A pointer of 0 is none.
pub fn config_table(tables: &[u8], guid: &[u8; 16]) -> Option<u64> {
    if tables.len() % 24 != 0 || tables.len() / 24 > MAX_TABLES {
        return None;
    }
    tables
        .chunks_exact(24)
        .find(|t| t[..16] == guid[..])
        .map(|t| u64_at(t, 16))
        .filter(|&p| p != 0)
}

/// The firmware table must be in a readable memory descriptor wholly below the
/// supplied address limit. Call after [`ascending`] accepted the map.
pub fn firmware_range(map: &[u8], stride: usize, base: u64, len: usize, limit: u64) -> bool {
    let Some(end) = base.checked_add(len as u64) else {
        return false;
    };
    if base == 0 || len == 0 || end > limit || stride < DESC_MIN {
        return false;
    }
    map.chunks_exact(stride).any(|d| {
        let ty = u32_at(d, 0);
        matches!(ty, 1..=7 | 9 | 10)
            && u64_at(d, 32) & 0x2000 == 0
            && range(d, stride, 0).is_ok_and(|(_, start, stop)| start <= base && end <= stop)
    })
}

/// RAM the kernel must leave alone after `ExitBootServices`. Loader and boot-services memory is free by the
/// specification; the kernel keeps its own image and device tree. Device windows are no RAM. A type this code does not know is kept.
pub const fn keeps(ty: u32) -> bool {
    !matches!(ty, 1..=4 | 7 | 11 | 12) && !(cfg!(feature = "runtime-is-free-canary") && matches!(ty, 5 | 6))
}

/// Every byte of `[base, end)` is memory `ExitBootServices` leaves to the kernel. Call after [`ascending`] accepted the map.
pub fn freed(map: &[u8], stride: usize, base: u64, end: u64) -> Result<bool, Error> {
    let mut at = base;
    ascending(map, stride, |ty, b, e| {
        if b <= at && at < e && matches!(ty, 1..=4 | 7) {
            at = e;
        }
    })?;
    Ok(base < end && at >= end)
}

/// The ranges the firmware keeps as `(base, size)`, by address, adjacent ones merged.
pub fn kept_ranges(map: &[u8], stride: usize, out: &mut [(u64, u64)]) -> Result<usize, Error> {
    let mut count = 0;
    let mut last_end = None;
    ascending(map, stride, |ty, b, e| {
        if !keeps(ty) {
            return;
        }
        if last_end == Some(b) {
            if let Some(r) = out.get_mut(count - 1) {
                r.1 += e - b;
            }
        } else {
            if let Some(r) = out.get_mut(count) {
                *r = (b, e - b);
            }
            count += 1;
        }
        last_end = Some(e);
    })?;
    if count > out.len() { Err(Error::OutputFull { count }) } else { Ok(count) }
}

/// A free place for `bytes` at `offset` past a multiple of `align`, inside the `window`-sized, `window`-aligned block RAM starts in.
/// `pick`, a random word, chooses among all of them with the same chance (within `places / 2^64`); without it, the lowest.
pub fn place(map: &[u8], stride: usize, window: u64, align: u64, offset: u64, bytes: u64, pick: Option<u64>) -> Result<Option<u64>, Error> {
    let mut places = 0u64;
    each_run(map, stride, window, align, offset, bytes, |_, n| places += n)?;
    let pick = pick.filter(|_| !cfg!(feature = "place-lowest-canary")).unwrap_or(0);
    let mut nth = ((pick as u128 * places as u128) >> 64) as u64;
    let mut found = None;
    each_run(map, stride, window, align, offset, bytes, |first, n| {
        if found.is_none() {
            if nth < n {
                found = Some(first + nth * align);
            } else {
                nth -= n;
            }
        }
    })?;
    Ok(found)
}

/// `(first, count)` of the places in each free range that has one: `count` of them, `align` apart.
fn each_run(map: &[u8], stride: usize, window: u64, align: u64, offset: u64, bytes: u64, mut f: impl FnMut(u64, u64)) -> Result<(), Error> {
    let mut ram = None;
    ascending(map, stride, |ty, b, e| {
        if !matches!(ty, 1..=4 | 7) {
            return;
        }
        let lo = *ram.get_or_insert(b) & !(window - 1);
        if ty != 7 {
            return;
        }
        let first = b.saturating_sub(offset).checked_next_multiple_of(align).and_then(|a| a.checked_add(offset));
        let last = e.min(lo.saturating_add(window)).checked_sub(bytes);
        if let (Some(first), Some(last)) = (first, last) {
            if first <= last {
                f(first, (last - first) / align + 1);
            }
        }
    })?;
    ram.ok_or(Error::NoRam).map(|_| ())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitError {
    StaleKey,
    Firmware,
}

/// The attempt must acquire and validate a fresh map before each exit call.
pub fn exit_with_retry(mut attempt: impl FnMut() -> Result<(), ExitError>) -> Result<(), ExitError> {
    for _ in 0..4 {
        match attempt() {
            Err(ExitError::StaleKey) => continue,
            result => return result,
        }
    }
    Err(ExitError::StaleKey)
}
