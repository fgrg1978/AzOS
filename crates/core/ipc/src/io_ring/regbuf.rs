// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Registered buffers: pinned at registration, named by index.

use super::*;

/// One registered buffer ([`OP_BUF_REGISTER`]).
#[derive(Clone, Copy)]
pub(super) struct RegBuf {
    /// The pinned object's packed reference; 0 for a free slot.
    pub(super) r: u32,
    /// The Domain the pin counts for.
    pub(super) holder: u32,
    /// Length of the registered range in bytes.
    pub(super) len: u32,
    /// Kernel address of byte 0 of the range: the pin keeps the frames, and
    /// the run was physically contiguous when it was registered.
    pub(super) kva: usize,
}

impl RegBuf {
    pub(super) const FREE: Self = Self { r: 0, holder: 0, len: 0, kva: 0 };
}

/// The buffers one ring has registered, kernel-side (never on the shared page).
#[derive(Clone, Copy)]
pub(super) struct RegBufSet {
    pub(super) e: [RegBuf; RING_MAX_REGBUFS],
}

impl RegBufSet {
    pub(super) const EMPTY: Self = Self { e: [RegBuf::FREE; RING_MAX_REGBUFS] };
}

/// The registered-buffer slot an SQE's `reg` names, masked against Spectre v1
/// (`reg` is ring 3's word).
#[inline(always)]
pub(super) fn reg_slot(reg: u16) -> Result<usize, i32> {
    let slot = reg as usize;
    if slot >= RING_MAX_REGBUFS {
        return Err(IO_ERR_INVALID_PARAM);
    }
    Ok(azos_limits::nospec::array_index_nospec(slot, RING_MAX_REGBUFS))
}

/// [`sqe_window`] for a registered buffer.
#[inline(never)]
pub(super) fn fixed_window<'p>(owner_tid: u32, reg: u16, offset: usize, len: usize, bufs: &'p RegBufSet, ops: &IoRingOps, sink: bool) -> Result<SharedWindow<'p>, i32> {
    let b = bufs.e[reg_slot(reg)?];
    if b.r == 0 {
        return Err(IO_ERR_INVALID_PARAM);
    }
    // SAFETY: the pin of a registered buffer keeps its frames, and its slot is only emptied through `&mut RegBufSet`.
    let buf = unsafe { SharedWindow::<'p>::new(b.kva as *mut u8, b.len as usize) };
    let win = buf.part(offset, len).ok_or(IO_ERR_INVALID_PARAM)?;
    if !(ops.buf_usable)(owner_tid, b.r, sink) {
        return Err(IO_ERR_BUF_GONE);
    }
    Ok(win)
}

/// The pin behind the registered buffer a fixed entry names, 0 for an entry of the data buffer.
pub(super) fn entry_pin(sqe: &SqEntry, bufs: &RegBufSet) -> u32 {
    if sqe.flags & SQE_F_FIXED == 0 {
        return 0;
    }
    reg_slot(sqe.reg).map_or(0, |slot| bufs.e[slot].r)
}

/// The window of a parked block read in registered buffer `reg`, as it was queued: refused once the slot no longer
/// holds the pin `pin` (given back, or another buffer registered there), so the bytes never land in memory the entry
/// did not name.
pub(super) fn pinned_window<'p>(owner_tid: u32, reg: u16, pin: u32, off: u32, len: u32, bufs: &'p RegBufSet, ops: &IoRingOps) -> Result<SharedWindow<'p>, i32> {
    if bufs.e[reg_slot(reg)?].r != pin {
        return Err(IO_ERR_BUF_GONE);
    }
    fixed_window(owner_tid, reg, off as usize, len as usize, bufs, ops, true)
}
