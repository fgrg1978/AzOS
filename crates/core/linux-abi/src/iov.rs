// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `readv` / `writev`: the iovec walk, pure half.
//!
//! Linux moves a vectored call as one transfer. `writev` gathers the
//! segments and writes once, so another writer of the same open file
//! description, pipe, or terminal cannot land between two segments. A pipe
//! write of at most `PIPE_BUF` bytes is all-or-nothing. A regular-file write
//! holds the description's position lock. `readv` reads once, then scatters.
//! The translation (`crates/core/syscall/src/linux.rs`) hands [`writev`] and
//! [`readv`] one bounce buffer and one operation, called once per call.
//!
//! The iovec array is caller memory and untrusted. Every access goes through
//! [`IovMem`]. As in Linux `import_iovec`, every entry is read and checked
//! before any byte moves. More than [`UIO_MAXIOV`] entries, or a length that
//! is negative as `ssize_t`, is `-EINVAL`. An unreadable array is `-EFAULT`.
//! The transfer stops at the bounce buffer (Kconfig `LINUX_IO_MAX`). The
//! count comes back short, the same way a plain `write` or `read` does past
//! that clamp.

use crate::errno as le;

/// Most iovec entries one call takes (Linux `UIO_MAXIOV`).
pub const UIO_MAXIOV: u64 = 1024;
/// `sizeof(struct iovec)` on a 64-bit ISA: `iov_base`, `iov_len`.
pub const IOVEC_LEN: u64 = 16;

/// The calling thread's memory, as the walk needs it.
pub trait IovMem {
    /// The 64-bit word at `addr`. `None` if the thread cannot read it.
    fn word(&mut self, addr: u64) -> Option<u64>;
    /// `dst.len()` bytes from user `base`. False on a fault, and `dst` is
    /// then unspecified.
    fn copy_in(&mut self, dst: &mut [u8], base: u64) -> bool;
    /// `src` to user `base`. False on a fault.
    fn copy_out(&mut self, base: u64, src: &[u8]) -> bool;
    /// Can `[base, base + len)` be written? Asked before the read, so a bad
    /// destination does not consume bytes.
    fn writable(&mut self, base: u64, len: usize) -> bool;
}

/// Entry `i` as `(base, len)`. `Err` is already a negative Linux errno.
fn entry<M: IovMem>(mem: &mut M, iov: u64, i: u64) -> Result<(u64, u64), i64> {
    let at = iov.checked_add(i * IOVEC_LEN).ok_or(-le::EFAULT)?;
    let (Some(base), Some(len)) = (mem.word(at), at.checked_add(8).and_then(|a| mem.word(a))) else {
        return Err(-le::EFAULT);
    };
    if (len as i64) < 0 {
        return Err(-le::EINVAL);
    }
    Ok((base, len))
}

/// Gather the segments, in order, into `buf` (at most its length) and `write`
/// once. Returns the count `write` returned, a negative Linux errno, or 0
/// when there is nothing to write (`write` is not called). A fault ends the
/// gather: bytes already copied are still written (Linux's short count).
/// Nothing copied is `-EFAULT`.
pub fn writev<M: IovMem>(
    mem: &mut M,
    iov: u64,
    cnt: u64,
    buf: &mut [u8],
    mut write: impl FnMut(&[u8]) -> i64,
) -> i64 {
    if cnt > UIO_MAXIOV {
        return -le::EINVAL;
    }
    let mut n = 0usize;
    let mut fault = false;
    for i in 0..cnt {
        let (base, len) = match entry(mem, iov, i) {
            Ok(e) => e,
            Err(e) => return e,
        };
        if fault || len == 0 || n == buf.len() {
            continue; // every entry is still checked
        }
        let k = (len.min((buf.len() - n) as u64)) as usize;
        if mem.copy_in(&mut buf[n..n + k], base) {
            n += k;
        } else {
            fault = true;
        }
    }
    if n == 0 {
        return if fault { -le::EFAULT } else { 0 };
    }
    if cfg!(feature = "writev-per-segment-canary") {
        // Gate canary: the per-segment loop this replaced (one write per
        // iovec, so another writer can land between segments). Breaks K2.
        return per_segment(mem, iov, cnt, &buf[..n], &mut write);
    }
    write(&buf[..n])
}

/// Canary shape: the gathered bytes, one `write` per segment.
fn per_segment<M: IovMem>(mem: &mut M, iov: u64, cnt: u64, all: &[u8], write: &mut impl FnMut(&[u8]) -> i64) -> i64 {
    let mut done = 0usize;
    for i in 0..cnt {
        let Ok((_, len)) = entry(mem, iov, i) else { break };
        let k = (len as usize).min(all.len() - done);
        if k == 0 {
            continue;
        }
        let r = write(&all[done..done + k]);
        if r < 0 {
            return if done > 0 { done as i64 } else { r };
        }
        done += r as usize;
        if (r as usize) < k || done == all.len() {
            break;
        }
    }
    done as i64
}

/// One `read` of at most `buf.len()` bytes, and at most the segments' writable
/// prefix, then scatter in order. Returns the count scattered, a negative
/// Linux errno, or 0 when there is nothing to read (`read` is not called).
/// Destinations are checked writable before the read. The first bad one ends
/// the plan (none writable is `-EFAULT`). If another thread rewrites the
/// iovec, a fault during the scatter stops at the bytes already delivered.
pub fn readv<M: IovMem>(
    mem: &mut M,
    iov: u64,
    cnt: u64,
    buf: &mut [u8],
    read: impl FnOnce(&mut [u8]) -> i64,
) -> i64 {
    if cnt > UIO_MAXIOV {
        return -le::EINVAL;
    }
    let mut want = 0usize;
    let mut fault = false;
    for i in 0..cnt {
        let (base, len) = match entry(mem, iov, i) {
            Ok(e) => e,
            Err(e) => return e,
        };
        if fault || len == 0 || want == buf.len() {
            continue;
        }
        let k = (len.min((buf.len() - want) as u64)) as usize;
        if mem.writable(base, k) {
            want += k;
        } else {
            fault = true;
        }
    }
    if want == 0 {
        return if fault { -le::EFAULT } else { 0 };
    }
    let r = read(&mut buf[..want]);
    if r <= 0 {
        return r;
    }
    let got = (r as usize).min(want);
    let mut done = 0usize;
    for i in 0..cnt {
        if done == got {
            break;
        }
        let Ok((base, len)) = entry(mem, iov, i) else { break };
        let k = (len.min((got - done) as u64)) as usize;
        if k == 0 {
            continue;
        }
        if !mem.copy_out(base, &buf[done..done + k]) {
            break;
        }
        done += k;
    }
    done as i64
}
