// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The virtio-blk backend (device id 2): a guest's disk is a file vmmd holds.
//!
//! The device keeps no authority of its own. Every request becomes a read, a
//! write or a flush on a [`BlockStore`], and the store is a file opened
//! through the `Cap<Dir>` of vmmd's row, so what a guest's disk can do is
//! what that capability allows and every effect passes the kernel's gate and
//! its record like a native task's. A store that is refused answers an
//! error; the device turns it into `VIRTIO_BLK_S_IOERR` and goes on. The
//! guest never learns more than "that request failed".
//!
//! The guest picks sector numbers and lengths, so each request is checked
//! against the capacity before the store sees it (a write past the end must
//! not grow the file), against the read-only flag (offered as `F_RO`; a
//! write is refused regardless of what the driver negotiated), and for whole
//! sectors.

use crate::guest::GuestMem;
use crate::mmio::{Device, MAX_QUEUES};
use crate::virtq::{Chain, Virtq, VqError, MAX_CHAIN};
use azos_virtio_proto::blk::{
    F_FLUSH, F_RO, F_SEG_MAX, REQ_HDR_BYTES, SECTOR_SIZE, S_IOERR, S_OK, S_UNSUPP, T_FLUSH, T_GET_ID, T_IN, T_OUT,
};
use azos_virtio_proto::{feature, VIRTIO_DEV_BLOCK};

/// Bytes moved between the store and guest memory at a time.
const CHUNK: usize = 4096;

/// Not on the wire: a request refused while degraded mode is armed, which the
/// guest sees as `S_IOERR` and the device counts apart.
const S_CONTAINED: u8 = 0xFE;

/// What the device reports for `GET_ID` (20 bytes, zero padded).
const ID: &[u8] = b"azos-vmmd";

/// Why the store did not do what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// The authority behind the store does not allow it.
    Denied,
    /// Degraded mode is armed and refuses writes for now. The authority is
    /// fine and the medium is fine, so it is neither of the others; the guest
    /// still sees `IOERR` (virtio has no "try later"), but it is counted on
    /// its own.
    Contained,
    /// The medium failed.
    Device,
    /// The store spent its work budget before it finished and did nothing the
    /// caller must undo: make the same call again after the next
    /// [`BlockStore::refill`].
    Again,
}

impl IoError {
    /// What a failed file call (its negative result `rc`) means for the disk.
    pub fn from_status(rc: isize) -> IoError {
        // Refused, Denied and the capability errors are the authority saying
        // no; Again is what a write answers while degraded mode (containment)
        // is armed; the rest is the medium.
        use azos_abi::error::Status as S;
        match S::from_syscall_ret(rc as i64) {
            Some(S::Refused | S::Denied | S::NotOwner | S::CapKind | S::CapPerms | S::CapStale) => IoError::Denied,
            Some(S::Again) => IoError::Contained,
            _ => IoError::Device,
        }
    }
}

/// The medium behind a disk: sector-addressed, bounded.
pub trait BlockStore {
    /// Sectors the disk has.
    fn capacity(&self) -> u64;
    /// Writes are refused.
    fn read_only(&self) -> bool;
    /// Read whole sectors starting at `sector` into `buf`.
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), IoError>;
    /// Write whole sectors starting at `sector`.
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), IoError>;
    /// Make the writes so far durable.
    fn flush(&mut self) -> Result<(), IoError>;
    /// A new budget of work begins (a store that never answers
    /// [`IoError::Again`] has nothing to renew).
    fn refill(&mut self) {}
}

/// A read or a write the store has not finished: the chain stays with the
/// device, and the guest sees nothing until the status byte is written.
#[derive(Clone, Copy)]
struct Job {
    chain: Chain,
    /// A flush: no data phase, one budgeted call to the store.
    flush: bool,
    write: bool,
    sector: u64,
    bytes: u64,
    done: u64,
}

/// The device.
pub struct Blk<S: BlockStore> {
    pub store: S,
    /// Requests answered with an error status (`Contained` ones apart).
    pub errors: u32,
    /// Writes the store refused because degraded mode is armed.
    pub contained: u32,
    /// The request being worked on across passes, if any.
    job: Option<Job>,
    /// A pass stopped at the queue's size with requests possibly left.
    more: bool,
}

impl<S: BlockStore> Blk<S> {
    pub fn new(store: S) -> Self {
        Blk { store, errors: 0, contained: 0, job: None, more: false }
    }

    /// Run the data phase of `j` as far as the store's budget allows: the
    /// status when it is over, `None` when the store asked to be called again.
    fn advance(&mut self, j: &mut Job, mem: &mut dyn GuestMem) -> Option<u8> {
        if j.flush {
            return match self.store.flush() {
                Ok(()) => Some(S_OK),
                Err(IoError::Again) => None,
                Err(IoError::Contained) => {
                    self.contained += 1;
                    Some(S_CONTAINED)
                }
                Err(_) => Some(S_IOERR),
            };
        }
        let mut buf = [0u8; CHUNK];
        while j.done < j.bytes {
            let n = (j.bytes - j.done).min(CHUNK as u64) as usize;
            let at = j.sector + j.done / SECTOR_SIZE as u64;
            let r = if j.write {
                // The data follows the 16-byte header in the readable run.
                if j.chain.read_at(mem, REQ_HDR_BYTES as u64 + j.done, &mut buf[..n]).is_err() {
                    return Some(S_IOERR);
                }
                self.store.write(at, &buf[..n])
            } else {
                match self.store.read(at, &mut buf[..n]) {
                    Ok(()) if j.chain.write_at(mem, j.done, &buf[..n]).is_err() => return Some(S_IOERR),
                    r => r,
                }
            };
            match r {
                Ok(()) => j.done += n as u64,
                Err(IoError::Again) => return None,
                Err(IoError::Contained) => {
                    self.contained += 1;
                    return Some(S_CONTAINED);
                }
                Err(_) => return Some(S_IOERR),
            }
        }
        Some(S_OK)
    }

    /// Check a read or write the guest asked for before the store sees it.
    fn start(&mut self, chain: Chain, write: bool, sector: u64, bytes: u64) -> Result<Job, u8> {
        if bytes % SECTOR_SIZE as u64 != 0 {
            return Err(S_IOERR);
        }
        // The used entry's length is 32 bits (the data and the status byte): a
        // request of 4 GiB, which aliased descriptors can name on a big enough
        // disk, would report a wrong length.
        #[cfg(not(feature = "canary-blk-len-truncates"))]
        if bytes > u32::MAX as u64 - 1 {
            return Err(S_IOERR);
        }
        let sectors = bytes / SECTOR_SIZE as u64;
        #[cfg(not(feature = "canary-blk-no-capacity-check"))]
        if sector.checked_add(sectors).map_or(true, |end| end > self.store.capacity()) {
            return Err(S_IOERR);
        }
        #[cfg(not(feature = "canary-blk-ro-ignored"))]
        if write && self.store.read_only() {
            return Err(S_IOERR);
        }
        Ok(Job { chain, flush: false, write, sector, bytes, done: 0 })
    }

    /// Write the status byte; the length the used entry reports (the status
    /// and, when the request succeeded, the `data` bytes before it). `0` when
    /// there is no way to answer.
    fn finish(&mut self, c: &Chain, mem: &mut dyn GuestMem, status: u8, data: u64) -> u32 {
        if status == S_IOERR {
            self.errors += 1;
        }
        // An error leaves the data buffer untouched; only the status counts.
        let written = if status == S_OK { data } else { 0 };
        let wire = if status == S_CONTAINED { S_IOERR } else { status };
        if c.write_at(mem, c.writable() - 1, &[wire]).is_err() {
            return 0;
        }
        (written + 1) as u32
    }

    /// Answer a request, or park it: the used length when it is over.
    fn request(&mut self, c: Chain, mem: &mut dyn GuestMem) -> Option<u32> {
        let wlen = c.writable();
        // The status byte is the last writable byte; without one there is no
        // way to answer and the request is dropped.
        if wlen == 0 {
            return Some(0);
        }
        let mut h = [0u8; REQ_HDR_BYTES];
        if c.readable() < REQ_HDR_BYTES as u64 || c.read_at(mem, 0, &mut h).is_err() {
            return Some(self.finish(&c, mem, S_IOERR, 0));
        }
        let ty = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let sector = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let (write, bytes) = match ty {
            T_IN => (false, wlen - 1),
            T_OUT => (true, c.readable() - REQ_HDR_BYTES as u64),
            // One flush is a budget's worth of work, so a guest that posts them
            // in a loop is paced at one per pass instead of one per request.
            T_FLUSH => {
                let j = Job { chain: c, flush: true, write: false, sector: 0, bytes: 0, done: 0 };
                return self.run(j, mem);
            }
            T_GET_ID => {
                let mut id = [0u8; 20];
                id[..ID.len()].copy_from_slice(ID);
                let n = (wlen - 1).min(20) as usize;
                let st = if c.write_at(mem, 0, &id[..n]).is_ok() { S_OK } else { S_IOERR };
                return Some(self.finish(&c, mem, st, n as u64));
            }
            _ => return Some(self.finish(&c, mem, S_UNSUPP, 0)),
        };
        match self.start(c, write, sector, bytes) {
            Ok(j) => self.run(j, mem),
            Err(st) => Some(self.finish(&c, mem, st, 0)),
        }
    }

    /// Work on `j`; park it if the store asked for another pass.
    fn run(&mut self, mut j: Job, mem: &mut dyn GuestMem) -> Option<u32> {
        match self.advance(&mut j, mem) {
            Some(st) => Some(self.finish(&j.chain, mem, st, if j.write { 0 } else { j.bytes })),
            None => {
                self.job = Some(j);
                None
            }
        }
    }

    /// One pass: the parked request first, then the ones the driver has made
    /// available, until the budget parks one or the queue is empty.
    fn serve(&mut self, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        self.store.refill();
        let mut any = false;
        // A queue the driver turned off took its parked request with it.
        if !vqs[0].ready {
            self.job = None;
        }
        if let Some(j) = self.job.take() {
            match self.run(j, mem) {
                Some(n) => {
                    vqs[0].push_used(mem, &j.chain, n)?;
                    any = true;
                }
                None => return Ok(false),
            }
        }
        self.more = false;
        // At most what the ring holds per pass: a second vCPU that keeps
        // publishing the same buffer is served next pass, not for ever.
        let mut chains = if cfg!(feature = "canary-vmmd-pass-unbounded") { u32::MAX } else { vqs[0].num as u32 };
        loop {
            if chains == 0 {
                self.more = true;
                break;
            }
            chains -= 1;
            let Some(chain) = vqs[0].pop(mem)? else { break };
            match self.request(chain, mem) {
                Some(n) => {
                    vqs[0].push_used(mem, &chain, n)?;
                    any = true;
                }
                None => {
                    // Parked: the next pass goes on with it, then the queue.
                    self.more = true;
                    break;
                }
            }
        }
        Ok(any)
    }
}

// A request is the header, data in at most this many descriptors and a status.
const _: () = assert!(MAX_CHAIN >= 3);

impl<S: BlockStore> Device for Blk<S> {
    fn id(&self) -> u32 {
        VIRTIO_DEV_BLOCK
    }

    fn features(&self) -> u64 {
        feature::VERSION_1 | F_SEG_MAX | F_FLUSH | if self.store.read_only() { F_RO } else { 0 }
    }

    fn queues(&self) -> usize {
        1
    }

    /// `capacity` (u64) at 0, `size_max` (u32) at 8, `seg_max` (u32) at 12.
    fn read_config(&self, off: usize, out: &mut [u8]) {
        let mut cfg = [0u8; 16];
        cfg[..8].copy_from_slice(&self.store.capacity().to_le_bytes());
        cfg[12..16].copy_from_slice(&((MAX_CHAIN - 2) as u32).to_le_bytes());
        for (i, b) in out.iter_mut().enumerate() {
            *b = cfg.get(off + i).copied().unwrap_or(0);
        }
    }

    fn notify(&mut self, q: usize, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        debug_assert_eq!(q, 0);
        self.serve(vqs, mem)
    }

    /// Goes on with the parked request, and with the ones queued behind it
    /// (the driver kicked once for all of them).
    fn poll(&mut self, vqs: &mut [Virtq; MAX_QUEUES], mem: &mut dyn GuestMem) -> Result<bool, VqError> {
        if self.job.is_none() && !self.more {
            return Ok(false);
        }
        self.serve(vqs, mem)
    }

    fn busy(&self) -> bool {
        self.job.is_some() || self.more
    }

    fn reset(&mut self) {
        self.job = None;
        self.more = false;
    }
}
