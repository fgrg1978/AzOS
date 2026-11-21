// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Line flushes for a SiFive composable cache (`sifive,ccache0`, the JH7110's
//! `starfive,jh7110-ccache`), for cores with no Zicbom (the U74 on the
//! VisionFive 2).
//!
//! The controller owns the shared L2. `Flush64` takes a physical line address
//! and writes that line back, then drops it (Linux
//! `sifive_ccache_flush_range`). There is no clean-only operation, so the arch
//! layer uses this walk for both halves of [`crate::cache`]. Flushing where a
//! clean would do costs a refill, not data.
//!
//! What lives here is which lines a byte range covers, and the order of the
//! register writes. The write, its fences, and the virtual-to-physical step
//! are the kernel's (`kernel/src/boot/dma.rs`, `azos_arch::cache`), so the
//! walk host-tests against a recorder. The offset and the 64-byte line come
//! from the DT binding and `sifive_ccache.c`. That file is not in the pinned
//! Linux checkout, so confirm both against the TRM on the board.

/// Byte offset of `Flush64` in the controller's register window.
pub const FLUSH64: usize = 0x200;

/// Bytes one `Flush64` write covers. The DT `cache-block-size`.
pub const LINE: u64 = 64;

/// The register write the kernel performs for one line. Fenced on both sides,
/// so the line's data reaches the controller before the write, and the write
/// finishes before the next one.
pub trait Flush64 {
    /// Write back and drop the cache line at physical address `pa`. `pa` is line-aligned.
    fn flush_line(&self, pa: u64);
}

/// Flush every line of `[pa, pa + len)`, low address first.
///
/// Edge lines are taken whole. A buffer that does not start or end on a line
/// shares that line with a neighbour, and the flush writes the neighbour's
/// dirty bytes back before dropping them. A zero length writes nothing. A
/// range that would run off the top of the address space stops at the last
/// line that still fits. Returns how many lines were written.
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
