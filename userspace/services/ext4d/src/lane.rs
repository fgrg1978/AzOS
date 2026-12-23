// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One block read at a time through the ring's data window.
//! The kernel may write the window until the entry's completion, and a block entry cannot be cancelled. A read that gives up leaves the window to its entry, and the next read waits for that end first.

use azos_ext4::IoError;

pub trait Port {
    /// Queue a read of `len` bytes into the window. `false`, with nothing queued, when there is no room.
    fn queue(&mut self, sector: u64, len: usize, tag: u64) -> bool;
    /// Has the kernel still to take a queued entry?
    fn untaken(&self) -> bool;
    /// Run the queued entries and hand every completion's tag and result to `each`. `false` when the kernel refused.
    fn enter(&mut self, each: &mut dyn FnMut(u64, i32)) -> bool;
    fn pop(&mut self) -> Option<(u64, i32)>;
    /// The window's first bytes.
    fn copy(&mut self, out: &mut [u8]);
    /// Sleep a millisecond.
    fn nap(&mut self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    Mine(i32),
    /// An earlier entry's: dropped.
    Stale,
    /// A tag no entry of this ring was given: the ring is not this server's.
    Stray,
}

/// Tags are handed out increasing, one entry in flight at a time.
pub fn completion(want: u64, tag: u64, result: i32) -> Completion {
    if tag == want {
        Completion::Mine(result)
    } else if tag < want && !cfg!(feature = "stale-completion-canary") {
        Completion::Stale
    } else {
        Completion::Stray
    }
}

pub struct Lane<P> {
    port: P,
    /// The last entry queued.
    tag: u64,
    /// That entry can still complete, so the window is not free.
    owed: bool,
}

impl<P: Port> Lane<P> {
    pub fn new(port: P) -> Self {
        Lane { port, tag: 0, owed: false }
    }

    /// Fill `buf` from `sector` within `wait_ms`, the wait for an earlier read's end included.
    pub fn read(&mut self, sector: u64, buf: &mut [u8], wait_ms: u64) -> Result<(), IoError> {
        let mut left = wait_ms;
        if self.owed {
            self.settle(&mut left)?;
        }
        self.tag += 1;
        if !self.port.queue(sector, buf.len(), self.tag) {
            return Err(IoError);
        }
        self.owed = true;
        if usize::try_from(self.settle(&mut left)?) != Ok(buf.len()) {
            return Err(IoError);
        }
        self.port.copy(buf);
        Ok(())
    }

    /// Wait for the last entry's end and answer its result. An error leaves the window owed.
    fn settle(&mut self, left: &mut u64) -> Result<i32, IoError> {
        let want = self.tag;
        loop {
            let (mut ended, mut stray) = (None, false);
            let mut each = |tag: u64, result: i32| match completion(want, tag, result) {
                Completion::Mine(r) => ended = Some(r),
                Completion::Stale => {}
                Completion::Stray => stray = true,
            };
            let entered = !self.port.untaken() || self.port.enter(&mut each);
            while let Some((tag, result)) = self.port.pop() {
                each(tag, result);
            }
            if let Some(r) = ended {
                self.owed = false;
                return Ok(r);
            }
            if stray || !entered || *left == 0 {
                return Err(IoError);
            }
            self.port.nap();
            *left -= 1;
        }
    }
}
