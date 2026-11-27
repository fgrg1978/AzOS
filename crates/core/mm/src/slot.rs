// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One 64-bit word per page. `0` empty, `pa | 1` a resident frame, `payload << 32 | code << 1` a marker.
//! A fault decides from the slot. The page-table entry is only a cache of it. Bits 1..12 of a frame word are free.

use core::sync::atomic::{AtomicU64, Ordering};

pub trait PageWords {
    /// A page the reclaimer may take: resident in a frame.
    fn is_victim_leaf(&self, word: u64) -> bool;
    fn is_valid(&self, word: u64) -> bool;
    fn make_marker(&self, kind: PageMarker, payload: u32) -> u64;
    fn marker(&self, word: u64) -> Option<(PageMarker, u32)>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PageMarker {
    /// Payload is the pool entry's generation, so a marker never restores another store of the same page.
    Compressed = 1,
    /// The entry's segment is on swap. A fault brings it back before reading the entry.
    Swapped = 2,
    /// The store is in flight. A fault waits instead of zero-filling the page.
    InTransit = 3,
}

impl PageMarker {
    /// Never 0.
    #[inline(always)]
    pub const fn code(self) -> u8 {
        self as u8
    }

    #[inline(always)]
    pub const fn from_code(code: u8) -> Option<PageMarker> {
        match code {
            1 => Some(PageMarker::Compressed),
            2 => Some(PageMarker::Swapped),
            3 => Some(PageMarker::InTransit),
            _ => None,
        }
    }
}

pub const EMPTY: u64 = 0;

const FRAME: u64 = 1;
const CODE_SHIFT: u32 = 1;
const CODE_MASK: u64 = 0b11 << CODE_SHIFT;
const PAYLOAD_SHIFT: u32 = 32;
const ADDR_MASK: u64 = !0xfff;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    Empty,
    Frame(usize),
    /// Out of the address space, with the marker's payload.
    Marker(PageMarker, u32),
}

#[inline(always)]
pub const fn frame(pa: usize) -> u64 {
    (pa as u64 & ADDR_MASK) | FRAME
}

#[inline(always)]
pub const fn marker(kind: PageMarker, payload: u32) -> u64 {
    ((payload as u64) << PAYLOAD_SHIFT) | ((kind.code() as u64) << CODE_SHIFT)
}

/// A stray code is `None`.
#[inline(always)]
pub const fn decode(w: u64) -> Option<Slot> {
    if w == EMPTY {
        return Some(Slot::Empty);
    }
    if w & FRAME != 0 {
        return Some(Slot::Frame((w & ADDR_MASK) as usize));
    }
    match PageMarker::from_code(((w & CODE_MASK) >> CODE_SHIFT) as u8) {
        Some(kind) => Some(Slot::Marker(kind, (w >> PAYLOAD_SHIFT) as u32)),
        None => None,
    }
}

#[inline(always)]
pub const fn frame_of(w: u64) -> Option<usize> {
    if w & FRAME != 0 { Some((w & ADDR_MASK) as usize) } else { None }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resolve {
    Supply,
    Install(usize),
    /// Another thread resolved it. The access retries.
    Present,
    Wait,
    Restore(PageMarker, u32),
    /// A leaf the slot does not name is never replaced, and its frame is never freed here.
    Foreign,
}

/// `leaf` is the 4 KiB frame the entry maps. `None` for a word no encoder made.
///
/// Canary `mm-pte-truth-canary`: the entry is believed over the slot (a leaf is present, no leaf is a zero page), so a cleared leaf and a compressed page both come back as zeros.
#[inline]
pub fn resolve(word: u64, leaf: Option<usize>) -> Option<Resolve> {
    if cfg!(feature = "mm-pte-truth-canary") {
        return Some(if leaf.is_some() { Resolve::Present } else { Resolve::Supply });
    }
    Some(match (decode(word)?, leaf) {
        (Slot::Frame(f), Some(l)) if l == f => Resolve::Present,
        (_, Some(_)) => Resolve::Foreign,
        (Slot::Empty, None) => Resolve::Supply,
        (Slot::Frame(f), None) => Resolve::Install(f),
        (Slot::Marker(PageMarker::InTransit, _), None) => Resolve::Wait,
        (Slot::Marker(kind, payload), None) => Resolve::Restore(kind, payload),
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PutBack {
    Back,
    /// The slot is not this store's. Nothing was written.
    NotMine,
    /// A leaf was already there. The slot is emptied so it is not left in transit.
    Emptied,
}

/// The slot must still hold this store's `InTransit` marker before anything is written. Unless [`PutBack::Back`], the caller frees `frame`.
///
/// Canary `keep-leaf-first-canary`: the leaf is written before the slot is looked at.
pub fn put_back_page(slot: &AtomicU64, ticket: u32, frame: usize, install: impl FnOnce() -> bool) -> PutBack {
    let mine = marker(PageMarker::InTransit, ticket);
    let mut install = Some(install);
    let early = if cfg!(feature = "keep-leaf-first-canary") { install.take().map(|f| f()) } else { None };
    if slot.load(Ordering::Acquire) != mine {
        return PutBack::NotMine;
    }
    if !early.unwrap_or_else(|| install.take().is_some_and(|f| f())) {
        slot.store(EMPTY, Ordering::Release);
        return PutBack::Emptied;
    }
    slot.store(self::frame(frame), Ordering::Release);
    PutBack::Back
}

pub struct SlotWords;

impl PageWords for SlotWords {
    #[inline]
    fn is_victim_leaf(&self, word: u64) -> bool {
        frame_of(word).is_some()
    }

    #[inline]
    fn is_valid(&self, word: u64) -> bool {
        frame_of(word).is_some()
    }

    #[inline]
    fn make_marker(&self, kind: PageMarker, payload: u32) -> u64 {
        marker(kind, payload)
    }

    #[inline]
    fn marker(&self, word: u64) -> Option<(PageMarker, u32)> {
        match decode(word) {
            Some(Slot::Marker(kind, payload)) => Some((kind, payload)),
            _ => None,
        }
    }
}
