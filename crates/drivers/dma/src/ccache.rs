// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Line flushes for a SiFive composable cache (`sifive,ccache0`), for cores with no Zicbom (the U74).
//! `Flush64` writes one physical line back and drops it. There is no clean-only operation, so both
//! halves of [`crate::cache`] use this walk; a flush where a clean would do costs only a refill.
//! The register write and its fences are the kernel's, so this walk is what a host test records.
//! The offset and the 64-byte line come from the DT binding and `sifive_ccache.c`, which is not in
//! the pinned checkout; confirm both against the TRM.

/// Byte offset of `Flush64` in the controller's register window.
pub const FLUSH64: usize = 0x200;

/// Bytes one `Flush64` write covers. The DT `cache-block-size`.
pub const LINE: u64 = 64;

/// Fenced on both sides: the line reaches the controller before the write, and the write finishes before the next.
pub trait Flush64 {
    /// Write back and drop the line at the aligned physical address `pa`.
    fn flush_line(&self, pa: u64);
}

/// Flush every line of `[pa, pa + len)`, low address first. Returns how many lines were written.
/// An edge line is taken whole, so a neighbour's dirty bytes are written back before the line is dropped.
/// A range that would run past the top of the address space stops at the last line that still fits.
pub fn flush_range(w: &dyn Flush64, pa: u64, len: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    let first = pa & !(LINE - 1);
    let last = pa.saturating_add(len - 1) & !(LINE - 1);
    let mut line = first;
    let mut n = 0;
    loop {
        w.flush_line(line);
        n += 1;
        if line >= last {
            return n;
        }
        line += LINE;
    }
}
