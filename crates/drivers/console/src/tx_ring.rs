// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The console's transmit ring: what waits for the UART, and how much of it one lock hold moves there. No device access, so the host tests run it.

pub struct Ring<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
    hwm: usize,
}

/// The time bound of one [`Ring::refill`]. The device's fill asks [`more`](Self::more) before each byte: under a hypervisor a byte is
/// an exit or two, and on a busy host each can take a good part of a millisecond.
pub struct Share<F> {
    begun: bool,
    in_time: F,
}

impl<F: FnMut() -> bool> Share<F> {
    pub fn new(in_time: F) -> Self {
        Share { begun: false, in_time }
    }

    /// The first byte always goes, so a refill moves something whenever the FIFO has room.
    #[inline]
    pub fn more(&mut self) -> bool {
        !core::mem::replace(&mut self.begun, true) || (self.in_time)()
    }
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Self {
        Ring { buf: [0; N], head: 0, len: 0, hwm: 0 }
    }

    #[inline]
    pub fn queued(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn free(&self) -> usize {
        N - self.len
    }

    /// Most bytes ever queued.
    pub fn high_water(&self) -> usize {
        self.hwm
    }

    /// `b` fits (`free` was checked). Wraps at most once.
    #[inline]
    fn copy_in(&mut self, b: &[u8]) {
        let t = (self.head + self.len) % N;
        let first = (N - t).min(b.len());
        self.buf[t..t + first].copy_from_slice(&b[..first]);
        self.buf[..b.len() - first].copy_from_slice(&b[first..]);
        self.len += b.len();
    }

    fn consume(&mut self, n: usize) {
        self.head = (self.head + n) % N;
        self.len -= n;
        if self.len == 0 {
            self.head = 0;
        }
    }

    /// Longest prefix that fits. With `translate`, a `\n` is stored only with its `\r`.
    /// Returns how many input bytes were stored.
    ///
    /// A run with no `\n` is at most two copies. The UART lock is held and
    /// interrupts are masked. A byte loop on a 230-byte report was 3.5 us
    /// under -icount.
    pub fn put(&mut self, bytes: &[u8], translate: bool) -> usize {
        let mut i = 0;
        while i < bytes.len() {
            let run_end = if translate {
                bytes[i..].iter().position(|&b| b == b'\n').map_or(bytes.len(), |p| i + p)
            } else {
                bytes.len()
            };
            if run_end > i {
                let n = (run_end - i).min(self.free());
                if n == 0 {
                    break;
                }
                self.copy_in(&bytes[i..i + n]);
                i += n;
                if i < run_end {
                    break;
                }
                continue;
            }
            // `\n` and its `\r` are one unit. Leave both out when they do not fit.
            if self.free() < 2 {
                break;
            }
            self.copy_in(b"\n\r");
            i += 1;
        }
        self.hwm = self.hwm.max(self.len);
        i
    }

    /// Moves the oldest bytes, at most `budget`, for as long as `share` has time and `fifo` takes some. `fifo` writes a prefix of its
    /// slice, asks `share` before each byte, and never waits. What does not go stays, in order. Returns how many went.
    pub fn refill<F: FnMut() -> bool>(
        &mut self,
        budget: usize,
        mut share: Share<F>,
        mut fifo: impl FnMut(&[u8], &mut Share<F>) -> usize,
    ) -> usize {
        let mut moved = 0;
        while self.len > 0 && moved < budget {
            let end = (self.head + self.len).min(N).min(self.head + (budget - moved));
            let n = fifo(&self.buf[self.head..end], &mut share);
            if n == 0 {
                break;
            }
            self.consume(n);
            moved += n;
        }
        moved
    }

    /// Everything queued, oldest first, whatever it takes. `wire` returns when its slice is out.
    pub fn drain(&mut self, mut wire: impl FnMut(&[u8])) {
        while self.len > 0 {
            let end = (self.head + self.len).min(N);
            wire(&self.buf[self.head..end]);
            self.consume(end - self.head);
        }
    }
}
