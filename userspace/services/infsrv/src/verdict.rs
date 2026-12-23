// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Latest-verdict cell for one context, lent to that client read-only.
//!
//! Each context has its own object, and the service is the only writer, so a
//! lease shows nothing of any other context. When a context ends, its object gets a last
//! verdict with code [`ENDED`] and no more: a reader that sees it asks for its log again. Check the [`Header`] (magic,
//! version, cell size, alignment) before trusting the cell.

use crate::config::CONTEXTS;
use azos_rings::{Log, Writer};
use core::mem::{align_of, size_of};

pub const MAGIC: u32 = u32::from_le_bytes(*b"IFVL");
/// `code` of the last verdict of a context that ended.
pub const ENDED: u32 = azos_devif::outcome::NO_RESOURCE;
/// Layout version of the object.
pub const VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Verdict {
    pub model_ref: u64,
    pub receipt: u64,
    pub variant_id: u32,
    pub backend: u32,
    pub code: u32,
    pub reason: u32,
    pub latency_us: u32,
    pub energy_uj: u32,
    pub overrun_us: u32,
    pub _pad: u32,
    pub at_ns: u64,
}

/// Two slots: ring 3 cannot mask preemption, and a reader of one slot would wait for a writer
/// preempted, or killed, in its store. This one takes the verdict before it.
const SLOTS: usize = 2;
type Cell = Log<Verdict, SLOTS>;

/// Readers check this before trusting the cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Header {
    pub magic: u32,
    pub version: u32,
    pub cell_bytes: u32,
    pub cell_align: u32,
    pub cells_off: u32,
    pub verdict_bytes: u32,
    pub _pad: u32,
}

const HEADER_BYTES: usize = size_of::<Header>();

const fn cells_off() -> usize {
    HEADER_BYTES.div_ceil(align_of::<Cell>()) * align_of::<Cell>()
}

/// Size of one context's object.
pub const fn region_bytes() -> usize {
    cells_off() + size_of::<Cell>()
}

/// Alignment the object requires.
pub const fn region_align() -> usize {
    align_of::<Cell>()
}

fn header() -> Header {
    Header {
        magic: MAGIC,
        version: VERSION,
        cell_bytes: size_of::<Cell>() as u32,
        cell_align: align_of::<Cell>() as u32,
        cells_off: cells_off() as u32,
        verdict_bytes: size_of::<Verdict>() as u32,
        _pad: 0,
    }
}

pub struct Publisher {
    writers: [Option<Writer<'static, Verdict, SLOTS>>; CONTEXTS],
}

impl Publisher {
    pub const fn new() -> Publisher {
        Publisher { writers: [const { None }; CONTEXTS] }
    }

    /// # Safety
    ///
    /// `base .. base + len` is memory this program may write, aligned to
    /// [`region_align`], that stays mapped until [`Publisher::end`] of `slot` returns and
    /// that nothing else in it refers to.
    pub unsafe fn add(&mut self, slot: usize, base: *mut u8, len: usize) -> bool {
        if slot >= CONTEXTS || self.writers[slot].is_some() || len < region_bytes() || base as usize % region_align() != 0 {
            return false;
        }
        // SAFETY: the caller's contract; every write is inside `region_bytes()`.
        unsafe {
            core::ptr::write(base as *mut Header, header());
            let cell = base.add(cells_off()) as *mut Cell;
            core::ptr::write(cell, Cell::new(Verdict::default()));
            self.writers[slot] = (*cell).writer();
        }
        self.writers[slot].is_some()
    }

    /// Publish the last verdict of `slot` and let go of its region.
    pub fn end(&mut self, slot: usize, at_ns: u64) {
        let _ = self.publish(slot, Verdict { code: ENDED, at_ns, ..Verdict::default() });
        if let Some(w) = self.writers.get_mut(slot) {
            *w = None;
        }
    }

    pub fn publish(&mut self, slot: usize, v: Verdict) -> Option<u64> {
        self.writers.get_mut(slot)?.as_mut().map(|w| w.publish(v))
    }
}

pub struct LogReader {
    cell: *const Cell,
}

impl LogReader {
    /// # Safety
    ///
    /// `base .. base + len` is memory this program may read, aligned to
    /// [`region_align`], that stays mapped while the reader is used.
    pub unsafe fn open(base: *const u8, len: usize) -> Option<LogReader> {
        if len < HEADER_BYTES || base as usize % region_align() != 0 {
            return None;
        }
        // SAFETY: the caller's contract; the header is inside `len`.
        let h = unsafe { core::ptr::read(base as *const Header) };
        let own = header();
        if h.magic != own.magic
            || h.version != own.version
            || h.cell_bytes != own.cell_bytes
            || h.cell_align != own.cell_align
            || h.cells_off != own.cells_off
            || h.verdict_bytes != own.verdict_bytes
            || len < cells_off() + size_of::<Cell>()
        {
            return None;
        }
        // SAFETY: inside `len`, as checked.
        Some(LogReader { cell: unsafe { base.add(cells_off()) as *const Cell } })
    }

    pub fn latest(&self) -> (u64, Verdict) {
        // SAFETY: `open` checked the cell is inside the object; `latest` only
        // loads (a read-only mapping is enough).
        unsafe { (*self.cell).latest() }
    }
}
