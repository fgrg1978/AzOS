// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! A lock word records its owner so the kernel can open a lock a dead process still holds. The ring publishes an index only after the copy.
//! Every header word sits in memory each holder can write, so the counts, locks and events are advisory: a forged one
//! misleads or stalls only this pipe's holders. The kernel acts on them only to wake, to refuse an end count past
//! `u32::MAX` and to open a dead holder's lock, and a kernel caller stays killable through [`Sys::stopping`].
//! A waker bumps the event word after the state change. The last writer leaving moves no ring index, and without the word that wake is lost.

pub use azos_rings::region::{Scatter, SCATTER_MAX};
use azos_rings::region::{RingStep, SpscStream, RING_SLOTS};
use core::sync::atomic::{AtomicU32, Ordering};

/// Writes up to this size are atomic. POSIX asks for 512 or more.
pub const PIPE_BUF: usize = 4096;

/// The ring header, with this crate's words in its spare space.
pub const HEADER_BYTES: usize = RING_SLOTS;

const MAGIC: u32 = u32::from_le_bytes(*b"BPIP");

// u32 words at offsets the ring's own words (0, 64, 128, 192) leave free.
const H_MAGIC: usize = 4;
const H_CAP: usize = 8;
const H_WRITERS: usize = 12;
const H_READERS: usize = 16;
const H_RD_EVENT: usize = 20;
const H_WR_EVENT: usize = 24;
const H_WLOCK: usize = 32;
const H_RLOCK: usize = 36;

// A lock word: 0 free, else the owner's id above two flag bits.
const LOCKED: u32 = 1;
const WAITERS: u32 = 2;
const LOCK_OWNER_SHIFT: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeError {
    WouldBlock,
    Broken,
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slept {
    Again,
    Interrupted,
}

pub trait Sys {
    fn wait(&self, addr: usize, expected: u32) -> Slept;
    /// Wakes every waiter on `addr`: a lock taken after a sleep does not keep the waiters bit.
    fn wake(&self, addr: usize);
    /// The caller's Domain ([`owner_of`]). 0 names nobody and is never recovered.
    fn me(&self) -> u32;
    /// True once the caller's task is being stopped. A peer can keep any wait loop going, so each retry asks;
    /// a process needs none, the kernel tears it down.
    fn stopping(&self) -> bool {
        false
    }
}

/// Above the two flag bits.
pub const MAX_OWNER: u32 = u32::MAX >> LOCK_OWNER_SHIFT;

/// The owner a lock word records for a Domain, by its label or by its key, which is the label's low half: a process and
/// the kernel that opens its locks after it name it alike. Two live Domains differ here, by their slot. 0 is nobody.
pub const fn owner_of(domain: u64) -> u32 {
    match domain as u32 & MAX_OWNER {
        0 if domain != 0 => MAX_OWNER,
        owner => owner,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BytePipe {
    base: usize,
    ring: SpscStream,
    /// Frames of the region, when the kernel sees them through its direct map.
    scatter: Option<Scatter>,
}

fn word(base: usize, off: usize) -> &'static AtomicU32 {
    // SAFETY: `base` maps at least HEADER_BYTES, 64-byte aligned by the constructors' contract, shared only with holders of this layout. The words are atomics.
    unsafe { &*((base + off) as *const AtomicU32) }
}

/// Counts, locks and events. Enough for a kernel that does not map the pipe.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    base: usize,
}

impl Header {
    /// # Safety
    /// `base` starts a mapping of at least [`HEADER_BYTES`], 64-byte aligned, valid while the
    /// view is used.
    pub unsafe fn at(base: usize) -> Option<Header> {
        (base % 64 == 0 && word(base, H_MAGIC).load(Ordering::Acquire) == MAGIC).then_some(Header { base })
    }

    fn count(&self, end: End) -> &'static AtomicU32 {
        word(self.base, if end == End::Write { H_WRITERS } else { H_READERS })
    }

    pub fn add_end(&self, end: End) -> bool {
        self.count(end)
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .is_ok()
    }

    /// The last holder bumps the other side's event. `wake` gets that offset. A count never wraps.
    pub fn drop_end(&self, end: End, wake: impl FnOnce(usize)) {
        let left = match self.count(end).fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)) {
            Ok(was) => was - 1,
            Err(_) => return,
        };
        if left != 0 {
            return;
        }
        let event = if end == End::Write { H_RD_EVENT } else { H_WR_EVENT };
        word(self.base, event).fetch_add(1, Ordering::SeqCst);
        wake(event);
    }

    /// `wake` gets the offset of each lock `owner` still held.
    pub fn recover_locks(&self, owner: u32, mut wake: impl FnMut(usize)) {
        if owner == 0 || owner > MAX_OWNER {
            return;
        }
        for off in [H_WLOCK, H_RLOCK] {
            let w = word(self.base, off);
            let mut v = w.load(Ordering::Acquire);
            while v & LOCKED != 0 && v >> LOCK_OWNER_SHIFT == owner {
                match w.compare_exchange(v, 0, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => {
                        wake(off);
                        break;
                    }
                    Err(now) => v = now,
                }
            }
        }
    }

    pub fn writers(&self) -> u32 {
        self.count(End::Write).load(Ordering::SeqCst)
    }

    pub fn readers(&self) -> u32 {
        self.count(End::Read).load(Ordering::SeqCst)
    }
}

impl BytePipe {
    pub const fn region_bytes(cap: u32) -> usize {
        SpscStream::bytes(cap)
    }

    /// `None` below [`PIPE_BUF`].
    pub fn cap_for(bytes: usize) -> Option<u32> {
        let room = bytes.checked_sub(HEADER_BYTES)?;
        if room < PIPE_BUF {
            return None;
        }
        let cap = 1usize << (usize::BITS - 1 - room.leading_zeros());
        u32::try_from(cap.min(1 << 30)).ok()
    }

    /// A pipe with the creator's reader and writer ends.
    ///
    /// # Safety
    /// `base` starts a writable mapping of [`BytePipe::region_bytes`]`(cap)` that no one
    /// uses yet. Only the header is written, so a creator may pass the first frame alone.
    // `inline`: a kernel where nothing calls it carries no copy of it.
    #[inline]
    pub unsafe fn init(base: usize, cap: u32) -> Option<BytePipe> {
        if base % 64 != 0 || !cap.is_power_of_two() || (cap as usize) < PIPE_BUF || cap > 1 << 30 {
            return None;
        }
        let ring = SpscStream { base, cap };
        ring.init();
        for off in [H_WRITERS, H_READERS, H_RD_EVENT, H_WR_EVENT, H_WLOCK, H_RLOCK] {
            word(base, off).store(0, Ordering::Relaxed);
        }
        word(base, H_WRITERS).store(1, Ordering::Relaxed);
        word(base, H_READERS).store(1, Ordering::Relaxed);
        word(base, H_CAP).store(cap, Ordering::Relaxed);
        word(base, H_MAGIC).store(MAGIC, Ordering::Release);
        Some(BytePipe { base, ring, scatter: None })
    }

    /// # Safety
    /// `base` starts a mapping of `mapped` bytes, 64-byte aligned.
    pub unsafe fn open(base: usize, mapped: usize) -> Option<BytePipe> {
        if base % 64 != 0 || mapped < HEADER_BYTES || word(base, H_MAGIC).load(Ordering::Acquire) != MAGIC {
            return None;
        }
        let cap = word(base, H_CAP).load(Ordering::Relaxed);
        if !cap.is_power_of_two() || (cap as usize) < PIPE_BUF || Self::region_bytes(cap) > mapped {
            return None;
        }
        Some(BytePipe { base, ring: SpscStream { base, cap }, scatter: None })
    }

    /// The pipe in a region the kernel reaches frame by frame through its direct map.
    ///
    /// # Safety
    /// `scatter` names live frames of one region, valid while the pipe is used.
    pub unsafe fn open_scattered(scatter: Scatter) -> Option<BytePipe> {
        // SAFETY: the first frame is the region's start; the contract.
        let mut p = unsafe { Self::open(scatter.first(), scatter.bytes()) }?;
        p.scatter = Some(scatter);
        Some(p)
    }

    /// Cached geometry of a flat pipe (the ring-3 table stores these words).
    pub fn flat_parts(&self) -> Option<(usize, u32)> {
        self.scatter.is_none().then_some((self.base, self.ring.cap))
    }

    /// # Safety
    /// These are the cached words from `flat_parts` of a pipe whose mapping is still live.
    pub unsafe fn from_flat_parts(base: usize, cap: u32) -> Self {
        Self { base, ring: SpscStream { base, cap }, scatter: None }
    }

    pub fn header(&self) -> Header {
        Header { base: self.base }
    }

    pub fn len(&self) -> u32 {
        self.ring.len()
    }

    pub fn has_room(&self) -> bool {
        self.ring.len() < self.ring.cap
    }

    pub fn writers(&self) -> u32 {
        self.header().writers()
    }

    pub fn readers(&self) -> u32 {
        self.header().readers()
    }

    fn ring_bell<S: Sys>(&self, sys: &S, event: usize) {
        word(self.base, event).fetch_add(1, Ordering::SeqCst);
        sys.wake(self.base + event);
    }

    fn lock<'a, S: Sys>(&self, sys: &'a S, off: usize) -> Result<Lock<'a, S>, PipeError> {
        let w = word(self.base, off);
        // An id too wide for the word is recorded as nobody: never recovered, still a lock.
        let me = sys.me();
        let mine = LOCKED | if me <= MAX_OWNER { me << LOCK_OWNER_SHIFT } else { 0 };
        loop {
            let v = w.load(Ordering::Relaxed);
            if v == 0 {
                if w.compare_exchange(0, mine, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    return Ok(Lock { sys, addr: self.base + off, w });
                }
            } else if v & WAITERS != 0 || w.compare_exchange(v, v | WAITERS, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                // A signal does not end a lock wait, the holder is mid-copy; a stop does.
                let _ = sys.wait(self.base + off, v | WAITERS);
            }
            if sys.stopping() {
                return Err(PipeError::Interrupted);
            }
        }
    }

    /// `Ok(0)` is end of file.
    pub fn read<S: Sys>(&self, sys: &S, buf: &mut [u8], nonblock: bool) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let ev = word(self.base, H_RD_EVENT).load(Ordering::Acquire);
            // Writers before bytes: a writer publishes, then leaves, so "none left"
            // seen first means its bytes are already visible.
            let gone = self.writers() == 0;
            if let Some(n) = self.take(sys, buf)? {
                return Ok(n);
            }
            if gone {
                return Ok(0);
            }
            if nonblock {
                return Err(PipeError::WouldBlock);
            }
            if sys.stopping() {
                return Err(PipeError::Interrupted);
            }
            self.ring.announce_consumer();
            if !self.ring.is_empty() || self.writers() == 0 {
                continue;
            }
            if sys.wait(self.base + H_RD_EVENT, ev) == Slept::Interrupted {
                return Err(PipeError::Interrupted);
            }
        }
    }

    fn take<S: Sys>(&self, sys: &S, buf: &mut [u8]) -> Result<Option<usize>, PipeError> {
        if self.ring.is_empty() {
            return Ok(None);
        }
        let g = self.lock(sys, H_RLOCK)?;
        let (n, step) = match &self.scatter {
            None => self.ring.read(buf),
            // SAFETY: `open_scattered`'s contract.
            Some(sc) => unsafe { self.ring.read_scattered(buf, sc) },
        };
        drop(g);
        if n == 0 {
            return Ok(None);
        }
        if matches!(step, RingStep::DoneWake { .. }) {
            self.ring_bell(sys, H_WR_EVENT);
        }
        Ok(Some(n))
    }

    /// Up to [`PIPE_BUF`] bytes land whole. Once some bytes moved, an error comes after their count.
    pub fn write<S: Sys>(&self, sys: &S, buf: &[u8], nonblock: bool) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let atomic = buf.len() <= PIPE_BUF;
        let mut done = 0usize;
        let ended = |done: usize, e: PipeError| if done > 0 { Ok(done) } else { Err(e) };
        loop {
            if self.readers() == 0 {
                return ended(done, PipeError::Broken);
            }
            let ev = word(self.base, H_WR_EVENT).load(Ordering::Acquire);
            let need = if atomic { buf.len() - done } else { 1 };
            match self.put(sys, &buf[done..], need) {
                Ok(Some(n)) => {
                    done += n;
                    if done == buf.len() {
                        return Ok(done);
                    }
                    continue;
                }
                Ok(None) => {}
                Err(e) => return ended(done, e),
            }
            if nonblock {
                return ended(done, PipeError::WouldBlock);
            }
            if sys.stopping() {
                return ended(done, PipeError::Interrupted);
            }
            self.ring.announce_producer();
            if self.ring.free() as usize >= need || self.readers() == 0 {
                continue;
            }
            if sys.wait(self.base + H_WR_EVENT, ev) == Slept::Interrupted {
                return ended(done, PipeError::Interrupted);
            }
        }
    }

    fn put<S: Sys>(&self, sys: &S, src: &[u8], need: usize) -> Result<Option<usize>, PipeError> {
        if (self.ring.free() as usize) < need {
            return Ok(None);
        }
        let g = self.lock(sys, H_WLOCK)?;
        // Another writer may have filled the room before the lock was ours.
        if (self.ring.free() as usize) < need {
            return Ok(None);
        }
        let (n, step) = match &self.scatter {
            None => self.ring.write(src),
            // SAFETY: `open_scattered`'s contract.
            Some(sc) => unsafe { self.ring.write_scattered(src, sc) },
        };
        drop(g);
        if n == 0 {
            return Ok(None);
        }
        if matches!(step, RingStep::DoneWake { .. }) {
            self.ring_bell(sys, H_RD_EVENT);
        }
        Ok(Some(n))
    }
}

struct Lock<'a, S: Sys> {
    sys: &'a S,
    addr: usize,
    w: &'static AtomicU32,
}

impl<S: Sys> Drop for Lock<'_, S> {
    fn drop(&mut self) {
        if self.w.swap(0, Ordering::Release) & WAITERS != 0 {
            self.sys.wake(self.addr);
        }
    }
}
