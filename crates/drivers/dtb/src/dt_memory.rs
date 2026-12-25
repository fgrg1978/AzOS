// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RAM as the tree gives it: every `/memory` bank, the reservation block and `/reserved-memory`.

use super::*;

pub const MAX_RAM_BANKS: usize = 32;
pub const MAX_RESERVED: usize = 64;

/// Why a tree cannot say which RAM the firmware keeps. Dropping a reservation would hand its memory out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemMapError {
    /// The blob ends before its tree or its reservation block does.
    Damaged,
    /// A reservation that overflows, or a `reg` its cells cannot decode in full.
    BadReservation,
    TooManyReservations,
}

/// `[start, end)` ranges, sorted; ranges that touch are one.
#[derive(Clone, Copy)]
struct Ranges<const N: usize> {
    r: [(u64, u64); N],
    n: usize,
}

impl<const N: usize> Ranges<N> {
    const EMPTY: Self = Self { r: [(0, 0); N], n: 0 };

    fn get(&self) -> &[(u64, u64)] {
        &self.r[..self.n]
    }

    /// False when the table is full.
    fn insert(&mut self, mut start: u64, mut end: u64) -> bool {
        let first = self.get().iter().position(|r| r.1 >= start).unwrap_or(self.n);
        let mut last = first;
        while last < self.n && self.r[last].0 <= end {
            start = start.min(self.r[last].0);
            end = end.max(self.r[last].1);
            last += 1;
        }
        if last == first && self.n == N {
            return false;
        }
        self.r.copy_within(last..self.n, first + 1);
        self.n = self.n + 1 + first - last;
        self.r[first] = (start, end);
        true
    }
}

/// Page-aligned RAM banks and the ranges in them the firmware keeps.
#[derive(Clone, Copy)]
pub struct BootMemMap {
    ram: Ranges<MAX_RAM_BANKS>,
    reserved: Ranges<MAX_RESERVED>,
    no_map: Ranges<MAX_RESERVED>,
    dropped: u64,
}

impl BootMemMap {
    pub const EMPTY: Self = Self { ram: Ranges::EMPTY, reserved: Ranges::EMPTY, no_map: Ranges::EMPTY, dropped: 0 };

    /// Whole pages of the bank. One that overflows or finds the table full is left out and counted.
    pub fn add_ram(&mut self, page: u64, base: u64, size: u64) {
        let whole = base.checked_add(size).and_then(|end| Some((base.checked_add(page - 1)? & !(page - 1), end & !(page - 1))));
        let kept = match whole {
            Some((start, end)) => start >= end || self.ram.insert(start, end),
            None => false,
        };
        if !kept {
            self.dropped = self.dropped.saturating_add(size);
        }
    }

    /// Every page the range touches.
    fn reserve(&mut self, page: u64, base: u64, size: u64, no_map: bool) -> Result<(), MemMapError> {
        if size == 0 {
            return Ok(());
        }
        let end = base.checked_add(size).and_then(|e| e.checked_add(page - 1)).ok_or(MemMapError::BadReservation)?;
        let (start, end) = (base & !(page - 1), end & !(page - 1));
        if self.reserved.insert(start, end) && (!no_map || self.no_map.insert(start, end)) {
            Ok(())
        } else {
            Err(MemMapError::TooManyReservations)
        }
    }

    pub fn ram(&self) -> &[(u64, u64)] {
        self.ram.get()
    }

    /// Never to be allocated, `no-map` ranges included. A `reusable` range counts: no driver here can give it back.
    pub fn reserved(&self) -> &[(u64, u64)] {
        self.reserved.get()
    }

    /// Never to be mapped either.
    pub fn no_map(&self) -> &[(u64, u64)] {
        self.no_map.get()
    }

    /// Bytes of RAM the tree names and this map leaves out.
    pub fn dropped_ram(&self) -> u64 {
        self.dropped
    }

    /// The firmware keeps all of `[start, end)`.
    pub fn keeps(&self, start: u64, end: u64) -> bool {
        self.reserved().iter().any(|r| r.0 <= start && end <= r.1)
    }

    /// Memory the kernel may map: a bank reaches into `[start, end)` and no `no-map` range holds all of it.
    pub fn mappable(&self, start: u64, end: u64) -> bool {
        self.ram().iter().any(|b| b.0 < end && start < b.1) && !self.no_map().iter().any(|r| r.0 <= start && end <= r.1)
    }

    /// The bank that holds all of `[start, end)`.
    pub fn bank_of(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        self.ram().iter().copied().find(|b| b.0 <= start && end <= b.1)
    }

    /// The end of the RAM below `limit`.
    pub fn top_below(&self, limit: u64) -> Option<u64> {
        self.ram().iter().rev().find(|b| b.0 < limit).map(|b| b.1.min(limit))
    }

    /// The parts of `[start, end)` that are not RAM, as `(start, end)`.
    pub fn holes(&self, start: u64, end: u64, mut f: impl FnMut(u64, u64)) {
        let mut at = start;
        for &(s, e) in self.ram().iter().filter(|b| b.1 > start && b.0 < end) {
            if s > at {
                f(at, s);
            }
            at = e;
        }
        if at < end {
            f(at, end);
        }
    }

    /// The first `len` bytes at or above `from`, in its bank, clear of every reservation and of `keep`.
    fn clear_from(&self, from: u64, len: u64, keep: (u64, u64)) -> Option<u64> {
        let bank = self.bank_of(from, from)?;
        let mut at = from;
        loop {
            let end = at.checked_add(len).filter(|&e| e <= bank.1)?;
            match self.reserved().iter().chain([&keep]).filter(|r| r.0 < end && at < r.1).map(|r| r.1).max() {
                Some(next) => at = next,
                None => return Some(at),
            }
        }
    }

    /// `(end, tables)`: the highest end of a span from `start` whose frame descriptors, `need(span)` bytes, fit in
    /// the image's own bank, and where they go. A descriptor in a hole or a reservation is a write to someone else's
    /// memory, so banks are left out from the top until they fit.
    pub fn fit(
        &self, start: u64, limit: u64, image: (u64, u64), keep: (u64, u64), need: impl Fn(u64) -> u64,
    ) -> Option<(u64, u64)> {
        self.ram().iter().rev().filter(|b| b.0 < limit && b.1 > image.1).find_map(|b| {
            let end = b.1.min(limit);
            let len = need(end.checked_sub(start)?);
            let at = self.clear_from(image.1, len, keep)?;
            (at + len <= end).then_some((end, at))
        })
    }
}

#[derive(Clone, Copy)]
enum Region {
    Ram,
    Reserved { no_map: bool },
}

/// Call `f` with each enabled bank node's or `/reserved-memory` child's `reg` and the cells to read it with.
fn memory_nodes(blob: &[u8], f: &mut dyn FnMut(Region, &[u8], (u32, u32))) -> Result<(), MemMapError> {
    #[derive(Clone, Copy)]
    struct Open {
        region: Region,
        reg: Option<(usize, usize, (u32, u32))>,
        enabled: bool,
    }
    const DEPTH: usize = 4;

    let mut cells = [(2u32, 1u32); DEPTH];
    let mut depth = 0usize;
    let mut in_reserved = false;
    let mut open: Option<Open> = None;
    let mut cur = TokCursor::open(blob).ok_or(MemMapError::Damaged)?;
    while let Some(tok) = cur.next() {
        if matches!(tok, Tok::Begin | Tok::End) {
            // A node's properties precede its children, so an open node is complete here.
            if let Some(Open { region, reg: Some((off, len, c)), enabled: true }) = open.take() {
                f(region, cur.bytes(off, len), c);
            }
        }
        match tok {
            Tok::Begin => {
                depth += 1;
                if depth < DEPTH {
                    cells[depth] = cells[depth - 1];
                }
                let name = cur.node_name();
                let region = match depth {
                    2 => {
                        in_reserved = name == b"reserved-memory";
                        (name == b"memory" || name.starts_with(b"memory@")).then_some(Region::Ram)
                    }
                    3 if in_reserved => Some(Region::Reserved { no_map: false }),
                    _ => None,
                };
                open = region.map(|region| Open { region, reg: None, enabled: true });
            }
            Tok::End => {
                depth = depth.checked_sub(1).ok_or(MemMapError::Damaged)?;
                if depth == 0 {
                    return Ok(());
                }
            }
            Tok::Prop(name, off, len) if depth < DEPTH => {
                if len == 4 && cur.name_is(name, b"#address-cells") {
                    cells[depth].0 = cur.be32(off, 0);
                } else if len == 4 && cur.name_is(name, b"#size-cells") {
                    cells[depth].1 = cur.be32(off, 0);
                } else if let Some(o) = &mut open {
                    if cur.name_is(name, b"reg") {
                        o.reg = Some((off, len, cells[depth]));
                    } else if cur.name_is(name, b"status") {
                        let v = cur.bytes(off, len).split(|&b| b == 0).next().unwrap_or(&[]);
                        o.enabled = v == b"okay" || v == b"ok";
                    } else if cur.name_is(name, b"no-map") {
                        if let Region::Reserved { no_map } = &mut o.region {
                            *no_map = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Err(MemMapError::Damaged)
}

/// False when `cells` has no decoder or `reg` ends inside an entry.
fn each_reg(reg: &[u8], (ac, sc): (u32, u32), mut f: impl FnMut(u64, u64)) -> bool {
    if !matches!(ac, 1 | 2) || !matches!(sc, 1 | 2) {
        return false;
    }
    let entries = reg.chunks_exact((ac + sc) as usize * 4);
    let whole = entries.remainder().is_empty();
    for (base, size) in entries.filter_map(|e| decode_reg_first(e, ac, sc)) {
        f(base, size);
    }
    whole
}

/// The header's memory reservation block (specification v0.4, 5.3), ended by a zero entry.
fn reservation_block(blob: &[u8], f: &mut dyn FnMut(u64, u64) -> Result<(), MemMapError>) -> Result<(), MemMapError> {
    let mut off = be32_at(blob, 16).ok_or(MemMapError::Damaged)? as usize;
    if off < FDT_HEADER_SIZE {
        return Err(MemMapError::Damaged);
    }
    loop {
        let entry = be64_at(blob, off).zip(be64_at(blob, off.saturating_add(8))).ok_or(MemMapError::Damaged)?;
        if entry == (0, 0) {
            return Ok(());
        }
        f(entry.0, entry.1)?;
        off += 16;
    }
}

/// Fill `map` from the tree, in pages of `page` bytes (a power of two).
/// On an error the map is not complete and must not be used.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_mem_map(ptr: *const u8, page: u64, map: &mut BootMemMap) -> Result<(), MemMapError> {
    // SAFETY: the caller's precondition.
    mem_map(unsafe { blob_at(ptr) }.ok_or(MemMapError::Damaged)?, page, map)
}

pub(crate) fn mem_map(blob: &[u8], page: u64, map: &mut BootMemMap) -> Result<(), MemMapError> {
    *map = BootMemMap::EMPTY;
    let mut kept = Ok(());
    reservation_block(blob, &mut |base, size| map.reserve(page, base, size, false))?;
    memory_nodes(blob, &mut |region, reg, cells| match region {
        Region::Ram => {
            each_reg(reg, cells, |base, size| map.add_ram(page, base, size));
        }
        Region::Reserved { no_map } => {
            if !each_reg(reg, cells, |base, size| kept = kept.and(map.reserve(page, base, size, no_map))) {
                kept = kept.and(Err(MemMapError::BadReservation));
            }
        }
    })?;
    kept
}

/// `ranges`, cut to `span`.
pub fn ranges_in(ranges: &[(u64, u64)], span: (u64, u64)) -> impl Iterator<Item = (u64, u64)> + '_ {
    ranges.iter().map(move |r| (r.0.max(span.0), r.1.min(span.1))).filter(|r| r.0 < r.1)
}

/// Write `ranges` to `out`, in fewer when they do not fit: the last one then stretches over the rest, so
/// nothing is left out. Returns how many were written.
pub fn pack_ranges(ranges: impl Iterator<Item = (u64, u64)>, out: &mut [(u64, u64)]) -> usize {
    let mut n = 0;
    for r in ranges {
        if let Some(slot) = out.get_mut(n) {
            *slot = r;
            n += 1;
        } else if let Some(last) = out.last_mut() {
            *last = (last.0.min(r.0), last.1.max(r.1));
        }
    }
    n
}

/// `(base, size)` from the lowest bank to the end of the highest, `(0, 0)` without one. What was read before a
/// damaged tree's end counts.
pub(crate) fn ram_span(blob: &[u8]) -> (u64, u64) {
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    let _ = memory_nodes(blob, &mut |region, reg, cells| {
        if let Region::Ram = region {
            each_reg(reg, cells, |base, size| {
                if let Some(end) = base.checked_add(size).filter(|&end| end > base) {
                    (lo, hi) = (lo.min(base), hi.max(end));
                }
            });
        }
    });
    hi.checked_sub(lo).map_or((0, 0), |size| (lo, size))
}
