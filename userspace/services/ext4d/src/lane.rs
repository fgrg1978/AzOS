// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lanes over io_rings: one block read at a time through each ring's data window.
//! The kernel may write the window until the entry's completion, and a block entry cannot be cancelled. A read that gives up leaves the window to its entry, and [`Gather`](crate::gather::Gather) asks that lane for nothing before that end.

use azos_ext4::IoError;

use crate::gather::{Lanes, Pool, LANES, SECTOR};

/// One ring.
pub trait Port {
    /// The window's bytes.
    fn window(&self) -> usize;
    /// Queue a read of `len` bytes into the window. `false`, with nothing queued, when there is no room.
    fn queue(&self, sector: u64, len: usize, tag: u64) -> bool;
    /// Has the kernel still to take a queued entry?
    fn untaken(&self) -> bool;
    /// Run the queued entries and hand every completion's tag and result to `each`. `false` when the kernel refused.
    fn enter(&self, each: &mut dyn FnMut(u64, i32)) -> bool;
    fn pop(&self) -> Option<(u64, i32)>;
    /// The window's bytes from `skip` on.
    fn copy(&self, skip: usize, out: &mut [u8]);
}

pub trait Naps {
    /// [`Lanes::pause`]'s sleep and its limit.
    fn nap(&mut self, idle: u32) -> bool;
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

/// The last entry of a lane.
#[derive(Clone, Copy)]
struct Asked {
    tag: u64,
    len: usize,
    ended: Option<i32>,
    /// The kernel refused to run the ring, or the ring answered for an entry it was never given: this read ends, the next one looks again.
    broken: bool,
}

pub struct Rings<P, N> {
    pub ports: Pool<P>,
    asked: [Asked; LANES],
    naps: N,
}

impl<P: Port, N: Naps> Rings<P, N> {
    pub fn new(first: P, naps: N) -> Self {
        Rings { ports: Pool::new(first), asked: [Asked { tag: 0, len: 0, ended: None, broken: false }; LANES], naps }
    }

    /// Give back every ring but the first.
    pub fn narrow(&mut self) {
        self.ports.narrow();
        for asked in &mut self.asked[1..] {
            asked.broken = false;
        }
    }

    /// Have the kernel take what is queued, and read what has ended.
    fn run(&mut self, lane: usize) {
        let Some(port) = self.ports.get(lane) else { return };
        let (want, mut ended, mut stray) = (self.asked[lane].tag, None, false);
        let mut each = |tag: u64, result: i32| match completion(want, tag, result) {
            Completion::Mine(r) => ended = Some(r),
            Completion::Stale => {}
            Completion::Stray => stray = true,
        };
        let entered = !port.untaken() || port.enter(&mut each);
        while let Some((tag, result)) = port.pop() {
            each(tag, result);
        }
        self.asked[lane].ended = ended;
        self.asked[lane].broken = ended.is_none() && (stray || !entered);
    }
}

impl<P: Port, N: Naps> Lanes for Rings<P, N> {
    fn count(&self) -> usize {
        self.ports.count()
    }

    fn room(&self) -> usize {
        (0..self.ports.count()).filter_map(|i| self.ports.get(i)).map(Port::window).min().unwrap_or(0) / SECTOR * SECTOR
    }

    /// A queued entry can run at any later enter, so one the kernel refuses to take now is asked all the same.
    fn start(&mut self, lane: usize, sector: u64, len: usize) -> bool {
        let tag = self.asked[lane].tag + 1;
        if !self.ports.get(lane).is_some_and(|p| p.queue(sector, len, tag)) {
            return false;
        }
        self.asked[lane] = Asked { tag, len, ended: None, broken: false };
        self.run(lane);
        true
    }

    fn poll(&mut self, lane: usize) -> Option<Result<(), IoError>> {
        if self.asked[lane].ended.is_none() && !self.asked[lane].broken {
            self.run(lane);
        }
        let got = self.asked[lane].ended.take()?;
        Some(if usize::try_from(got) == Ok(self.asked[lane].len) { Ok(()) } else { Err(IoError) })
    }

    fn take(&mut self, lane: usize, skip: usize, out: &mut [u8]) {
        if let Some(port) = self.ports.get(lane) {
            port.copy(skip, out);
        }
    }

    fn pause(&mut self, idle: u32) -> bool {
        let mut broken = false;
        for asked in &mut self.asked {
            broken |= core::mem::take(&mut asked.broken);
        }
        !broken && self.naps.nap(idle)
    }
}
