// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! The POSIX byte pipe: an [`azos_rings::region::SpscStream`] in a region both
//! ends map, end counts and sleep events in its header, the futex as doorbell.
//! Bytes move without a kernel entry unless a side has to sleep.
//!
//! Many processes may hold one end (fork, `2>&1`), so writers take a lock word
//! around the head and readers one around the tail. A lock word records its
//! owner, so the kernel can open the lock of a process that died holding it;
//! that is safe because the ring publishes an index only after the copy.
//!
//! Only the kernel writes the end counts ([`Header`]), per holding process: a
//! process that dies at any instruction cannot leave a count half given up.
//! `O_NONBLOCK` belongs to the open file description, not the region, so it is
//! an argument of each call.
//!
//! A sleeper loads its event word, looks, announces, looks again and sleeps
//! while the word is unchanged; a waker changes the state, then bumps the word.
//! Without the word, a change that moves no ring index (the last writer
//! leaving) would be a lost wake.

pub use azos_rings::region::{Scatter, SCATTER_MAX};
use azos_rings::region::{RingStep, SpscStream, RING_SLOTS};
use core::sync::atomic::{AtomicU32, Ordering};

/// Writes up to this size are atomic (Linux's value; POSIX asks for 512 or more).
pub const PIPE_BUF: usize = 4096;

/// Header bytes before the data: the ring's header, with this crate's words in its spare space.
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
    /// `Again`: an `O_NONBLOCK` call would have slept.
    WouldBlock,
    /// `BrokenPipe`: no reader end is left.
    Broken,
    /// `Interrupted`: a stop request ended the sleep.
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slept {
    /// A wake, a changed word or a backstop timeout: look again.
    Again,
    Interrupted,
}

/// The futex doorbell, keyed by region and offset.
pub trait Sys {
    /// Sleep while the word at `addr` equals `expected`.
    fn wait(&self, addr: usize, expected: u32) -> Slept;
    fn wake(&self, addr: usize);
    /// The caller's process id, recorded as a lock's owner; 0 names nobody, never recovered.
    fn me(&self) -> u32;
}

/// The largest process id a lock word can record above its two flag bits.
pub const MAX_OWNER: u32 = u32::MAX >> LOCK_OWNER_SHIFT;

#[derive(Clone, Copy, Debug)]
pub struct BytePipe {
    base: usize,
    ring: SpscStream,
    /// The region's frames, when the kernel sees them through its direct map, not as one run.
    scatter: Option<Scatter>,
}

fn word(base: usize, off: usize) -> &'static AtomicU32 {
    // SAFETY: `base` maps at least HEADER_BYTES, 64-byte aligned by the constructors'
    // contract, shared only with holders of this layout; the words are atomics.
    unsafe { &*((base + off) as *const AtomicU32) }
}

/// The counts, locks and events of the first page: all the kernel needs of a pipe it does not map.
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

    /// `false` when the count cannot grow.
    pub fn add_end(&self, end: End) -> bool {
        self.count(end)
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .is_ok()
    }

    /// On the last holder of `end` the other side's event is bumped and `wake` gets its
    /// offset, so its sleepers see end of file or `BrokenPipe`. A count never wraps.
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

    /// Open the locks `owner` died holding; `wake` gets the offset of each.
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

    /// The largest power-of-two capacity that fits in `bytes`; `None` below [`PIPE_BUF`].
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

    pub fn header(&self) -> Header {
        Header { base: self.base }
    }

    pub fn len(&self) -> u32 {
        self.ring.len()
    }

    /// `poll`'s writable.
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

    fn lock<'a, S: Sys>(&self, sys: &'a S, off: usize) -> Lock<'a, S> {
        let w = word(self.base, off);
        // An id too wide for the word is recorded as nobody: never recovered, still a lock.
        let me = sys.me();
        let mine = LOCKED | if me <= MAX_OWNER { me << LOCK_OWNER_SHIFT } else { 0 };
        loop {
            let v = w.load(Ordering::Relaxed);
            if v == 0 {
                if w.compare_exchange(0, mine, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    break;
                }
                continue;
            }
            let want = v | WAITERS;
            if v & WAITERS == 0 && w.compare_exchange(v, want, Ordering::Relaxed, Ordering::Relaxed).is_err() {
                continue;
            }
            let _ = sys.wait(self.base + off, want);
        }
        Lock { sys, addr: self.base + off, w }
    }

    /// Blocks while empty with a writer left, unless `nonblock`. `Ok(0)` is end of file.
    pub fn read<S: Sys>(&self, sys: &S, buf: &mut [u8], nonblock: bool) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let ev = word(self.base, H_RD_EVENT).load(Ordering::Acquire);
            // Writers before bytes: a writer publishes, then leaves, so "none left"
            // seen first means its bytes are already visible.
            let gone = self.writers() == 0;
            if let Some(n) = self.take(sys, buf) {
                return Ok(n);
            }
            if gone {
                return Ok(0);
            }
            if nonblock {
                return Err(PipeError::WouldBlock);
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

    fn take<S: Sys>(&self, sys: &S, buf: &mut [u8]) -> Option<usize> {
        if self.ring.is_empty() {
            return None;
        }
        let g = self.lock(sys, H_RLOCK);
        let (n, step) = match &self.scatter {
            None => self.ring.read(buf),
            // SAFETY: `open_scattered`'s contract.
            Some(sc) => unsafe { self.ring.read_scattered(buf, sc) },
        };
        drop(g);
        if n == 0 {
            return None;
        }
        if matches!(step, RingStep::DoneWake { .. }) {
            self.ring_bell(sys, H_WR_EVENT);
        }
        Some(n)
    }

    /// Up to [`PIPE_BUF`] bytes are atomic. Blocks while full, unless `nonblock`; once
    /// some bytes moved, an error comes after their count.
    pub fn write<S: Sys>(&self, sys: &S, buf: &[u8], nonblock: bool) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let atomic = buf.len() <= PIPE_BUF;
        let mut done = 0usize;
        loop {
            if self.readers() == 0 {
                return if done > 0 { Ok(done) } else { Err(PipeError::Broken) };
            }
            let ev = word(self.base, H_WR_EVENT).load(Ordering::Acquire);
            let need = if atomic { buf.len() - done } else { 1 };
            if let Some(n) = self.put(sys, &buf[done..], need) {
                done += n;
                if done == buf.len() {
                    return Ok(done);
                }
                continue;
            }
            if nonblock {
                return if done > 0 { Ok(done) } else { Err(PipeError::WouldBlock) };
            }
            self.ring.announce_producer();
            if self.ring.free() as usize >= need || self.readers() == 0 {
                continue;
            }
            if sys.wait(self.base + H_WR_EVENT, ev) == Slept::Interrupted {
                return if done > 0 { Ok(done) } else { Err(PipeError::Interrupted) };
            }
        }
    }

    /// All of `src` that fits once `need` bytes are free, so an atomic write lands whole.
    fn put<S: Sys>(&self, sys: &S, src: &[u8], need: usize) -> Option<usize> {
        if (self.ring.free() as usize) < need {
            return None;
        }
        let g = self.lock(sys, H_WLOCK);
        // Under the lock the room can only have grown.
        if (self.ring.free() as usize) < need {
            return None;
        }
        let (n, step) = match &self.scatter {
            None => self.ring.write(src),
            // SAFETY: `open_scattered`'s contract.
            Some(sc) => unsafe { self.ring.write_scattered(src, sc) },
        };
        drop(g);
        if n == 0 {
            return None;
        }
        if matches!(step, RingStep::DoneWake { .. }) {
            self.ring_bell(sys, H_RD_EVENT);
        }
        Some(n)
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
