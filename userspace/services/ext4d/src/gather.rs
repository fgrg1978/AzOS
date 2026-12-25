// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One read of the partition as several block requests in flight. A block entry carries what one ring's data buffer holds, so each lane is a ring.

use azos_ext4::IoError;

pub const SECTOR: usize = 512;
pub const LANES: usize = 4;

/// Up to [`LANES`] places for one request each.
pub trait Lanes {
    /// How many there are, at least 1.
    fn count(&self) -> usize;
    /// Bytes one request carries: whole sectors.
    fn room(&self) -> usize;
    /// Ask for `len` bytes from `sector`. `false`: not asked.
    fn start(&mut self, lane: usize, sector: u64, len: usize) -> bool;
    /// The outcome of the lane's last request, once. `None` while it runs.
    fn poll(&mut self, lane: usize) -> Option<Result<(), IoError>>;
    /// Copy the lane's bytes from `skip` on.
    fn take(&mut self, lane: usize, skip: usize, out: &mut [u8]);
    /// Sleep a little: no request of this read has completed for `idle` pauses, the wait for an earlier read's end included. `false` when that has lasted too long.
    fn pause(&mut self, idle: u32) -> bool;
}

/// The rings behind the lanes. They come from a table the whole system shares, so all but the first are borrowed for one long read, and only
/// while the table can spare them.
pub struct Pool<R> {
    held: [Option<R>; LANES],
    /// This long read has asked already.
    asked: bool,
}

impl<R> Pool<R> {
    pub fn new(first: R) -> Self {
        let mut held = [const { None }; LANES];
        held[0] = Some(first);
        Pool { held, asked: false }
    }

    pub fn count(&self) -> usize {
        self.held.iter().take_while(|r| r.is_some()).count()
    }

    pub fn get(&self, lane: usize) -> Option<&R> {
        self.held.get(lane)?.as_ref()
    }

    /// Borrow the other lanes from `take`, all of them or none: a table with no ring left after them is short, and another service may be
    /// about to ask.
    pub fn widen(&mut self, mut take: impl FnMut() -> Option<R>) {
        if core::mem::replace(&mut self.asked, true) {
            return;
        }
        for r in self.held.iter_mut().skip(1) {
            *r = take();
            if r.is_none() {
                break;
            }
        }
        // One more, given back at once.
        let spare = self.count() == LANES && (cfg!(feature = "ring-pool-greedy-canary") || take().is_some());
        if !spare {
            self.narrow();
            self.asked = true;
        }
    }

    /// Give back all but the first.
    pub fn narrow(&mut self) {
        for r in self.held.iter_mut().skip(1) {
            *r = None;
        }
        self.asked = false;
    }
}

pub struct Gather<L> {
    pub lanes: L,
    /// The lane still owes the answer of a request whose reader gave up. Its buffer is the device's until then.
    owed: [bool; LANES],
}

impl<L: Lanes> Gather<L> {
    pub const fn new(lanes: L) -> Self {
        Gather { lanes, owed: [false; LANES] }
    }

    /// Lanes 1 and up are gone, and what they owed with them.
    pub fn narrowed(&mut self) {
        self.owed[1..].fill(false);
    }

    /// `buf` from byte `off`. Pieces land by lane, in whatever order they complete. An error leaves `buf` partly written.
    pub fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let end = off.checked_add(buf.len() as u64).ok_or(IoError)?;
        let room = self.lanes.room();
        if room == 0 {
            return Err(IoError);
        }
        let mut next = off - off % SECTOR as u64;
        let mut held: [Option<(u64, usize)>; LANES] = [None; LANES];
        let (mut failed, mut idle) = (false, 0);
        loop {
            let (mut moved, mut served) = (false, false);
            for lane in 0..self.lanes.count().min(LANES) {
                if self.owed[lane] || held[lane].is_some() {
                    let Some(done) = self.lanes.poll(lane) else { continue };
                    moved = true;
                    self.owed[lane] = false;
                    if let Some((at, len)) = held[lane].take() {
                        served = true;
                        match done {
                            Ok(()) => {
                                let (from, to) = (at.max(off), (at + len as u64).min(end));
                                let out = &mut buf[(from - off) as usize..(to - off) as usize];
                                self.lanes.take(lane, (from - at) as usize, out);
                            }
                            Err(_) => failed = true,
                        }
                    }
                }
                if next < end && !failed {
                    let len = ((end - next).div_ceil(SECTOR as u64) * SECTOR as u64).min(room as u64) as usize;
                    if self.lanes.start(lane, next / SECTOR as u64, len) {
                        held[lane] = Some((next, len));
                        next += len as u64;
                        moved = true;
                    } else {
                        failed = true;
                    }
                }
            }
            if held.iter().all(Option::is_none) && (failed || next >= end) {
                return if failed { Err(IoError) } else { Ok(()) };
            }
            if served {
                idle = 0;
            }
            if moved {
                continue;
            }
            if !self.lanes.pause(idle) {
                for (owed, held) in self.owed.iter_mut().zip(held) {
                    *owed |= held.is_some() && !cfg!(feature = "owed-lane-reused-canary");
                }
                return Err(IoError);
            }
            idle += 1;
        }
    }
}
