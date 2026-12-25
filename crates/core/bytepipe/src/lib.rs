// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! A lock word records its owner so the kernel can open a lock a dead process still holds. The ring publishes an index only after the copy.
//! Every header word sits in memory each holder can write, so the counts, locks and events are advisory: a forged one
//! misleads or stalls only this pipe's holders. The kernel acts on them only to wake, to refuse an end count past
//! `u32::MAX` and to open a dead holder's lock, and a kernel caller stays killable through [`Sys::stopping`].
//! A waker bumps the event word after the state change. The last writer leaving moves no ring index, and without the word that wake is lost.

pub use azos_rings::region::{Scatter, SharedMap, SCATTER_MAX};
use azos_rings::region::{RingHead, RingStep, ScatterStream, SpscStream, StreamHead, RING_SLOTS};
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
    fn wait(&self, word: &AtomicU32, expected: u32) -> Slept;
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
    ring: StreamHead<'static>,
    data: Data,
}

/// Who copies the bytes.
#[derive(Clone, Copy, Debug)]
enum Data {
    Flat(SpscStream<'static>),
    /// The kernel, through its direct map of each frame.
    Frames(ScatterStream),
}

fn word<'m, const OFF: usize>(head: RingHead<'m>) -> &'m AtomicU32 {
    head.word::<AtomicU32, OFF>()
}

/// A word and its address, which is what a waker names.
type At = (usize, &'static AtomicU32);

fn at<const OFF: usize>(head: RingHead<'static>) -> At {
    (head.base() + OFF, word::<OFF>(head))
}

/// Counts, locks and events. Enough for a kernel that does not map the pipe.
#[derive(Clone, Copy, Debug)]
pub struct Header<'m> {
    head: RingHead<'m>,
}

impl<'m> Header<'m> {
    /// `None` when `head` is no pipe's.
    fn new(head: RingHead<'m>) -> Option<Self> {
        (word::<H_MAGIC>(head).load(Ordering::Acquire) == MAGIC).then_some(Header { head })
    }

    /// The pipe at the start of `map`.
    pub fn at(map: SharedMap<'m>) -> Option<Self> {
        Self::new(map.words()?)
    }

    /// The bytes the ring holds, `None` for a number no pipe has.
    fn cap(&self) -> Option<u32> {
        let cap = word::<H_CAP>(self.head).load(Ordering::Relaxed);
        (cap.is_power_of_two() && cap as usize >= PIPE_BUF).then_some(cap)
    }

    fn count(&self, end: End) -> &'m AtomicU32 {
        if end == End::Write { word::<H_WRITERS>(self.head) } else { word::<H_READERS>(self.head) }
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
        let (off, event) = match end {
            End::Write => (H_RD_EVENT, word::<H_RD_EVENT>(self.head)),
            End::Read => (H_WR_EVENT, word::<H_WR_EVENT>(self.head)),
        };
        event.fetch_add(1, Ordering::SeqCst);
        wake(off);
    }

    /// `wake` gets the offset of each lock `owner` still held.
    pub fn recover_locks(&self, owner: u32, mut wake: impl FnMut(usize)) {
        if owner == 0 || owner > MAX_OWNER {
            return;
        }
        for (off, w) in [(H_WLOCK, word::<H_WLOCK>(self.head)), (H_RLOCK, word::<H_RLOCK>(self.head))] {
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

    /// A pipe with the creator's reader and writer ends, at the start of `map`, which nobody uses yet.
    // `inline`: a kernel where nothing calls it carries no copy of it.
    #[inline]
    pub fn init(map: SharedMap<'static>, cap: u32) -> Option<BytePipe> {
        Self::start(Self::flat(SpscStream::new(map, cap)?))
    }

    /// As [`init`](Self::init), in a region the kernel reaches frame by frame.
    #[inline]
    pub fn init_scattered(frames: Scatter, cap: u32) -> Option<BytePipe> {
        Self::start(Self::scattered(ScatterStream::new(frames, cap)?))
    }

    #[inline]
    fn start(self) -> Option<BytePipe> {
        let (head, cap) = (self.ring.head(), self.ring.cap());
        if (cap as usize) < PIPE_BUF || cap > 1 << 30 {
            return None;
        }
        self.ring.init();
        for w in [word::<H_RD_EVENT>(head), word::<H_WR_EVENT>(head), word::<H_WLOCK>(head), word::<H_RLOCK>(head)] {
            w.store(0, Ordering::Relaxed);
        }
        word::<H_WRITERS>(head).store(1, Ordering::Relaxed);
        word::<H_READERS>(head).store(1, Ordering::Relaxed);
        word::<H_CAP>(head).store(cap, Ordering::Relaxed);
        word::<H_MAGIC>(head).store(MAGIC, Ordering::Release);
        Some(self)
    }

    fn flat(ring: SpscStream<'static>) -> BytePipe {
        BytePipe { ring: *ring, data: Data::Flat(ring) }
    }

    fn scattered(ring: ScatterStream) -> BytePipe {
        BytePipe { ring: *ring, data: Data::Frames(ring) }
    }

    /// The pipe at the start of `map`. `None` when it is none, or states more bytes than the map has.
    pub fn open(map: SharedMap<'static>) -> Option<BytePipe> {
        SpscStream::new(map, Header::at(map)?.cap()?).map(Self::flat)
    }

    /// As [`open`](Self::open), in a region the kernel reaches frame by frame.
    pub fn open_scattered(frames: Scatter) -> Option<BytePipe> {
        ScatterStream::new(frames, Header::new(frames.head())?.cap()?).map(Self::scattered)
    }

    /// Cached geometry of a flat pipe (the ring-3 table stores these words).
    pub fn flat_parts(&self) -> Option<(usize, u32)> {
        matches!(self.data, Data::Flat(_)).then_some((self.ring.base(), self.ring.cap()))
    }

    /// # Safety
    /// These are the cached words from `flat_parts` of a pipe whose mapping is still live.
    #[inline]
    pub unsafe fn from_flat_parts(base: usize, cap: u32) -> Self {
        // SAFETY: the caller's. The same two words made this ring before, so neither step refuses them and neither is checked.
        Self::flat(unsafe {
            SharedMap::from_mapping(base, Self::region_bytes(cap)).and_then(|map| SpscStream::new(map, cap)).unwrap_unchecked()
        })
    }

    pub fn header(&self) -> Header<'static> {
        Header { head: self.ring.head() }
    }

    pub fn len(&self) -> u32 {
        self.ring.len()
    }

    pub fn has_room(&self) -> bool {
        self.ring.len() < self.ring.cap()
    }

    pub fn writers(&self) -> u32 {
        self.header().writers()
    }

    pub fn readers(&self) -> u32 {
        self.header().readers()
    }

    fn ring_bell<S: Sys>(&self, sys: &S, (addr, event): At) {
        event.fetch_add(1, Ordering::SeqCst);
        sys.wake(addr);
    }

    fn lock<'a, S: Sys>(&self, sys: &'a S, (addr, w): At, nonblock: bool) -> Result<Lock<'a, S>, PipeError> {
        // An id too wide for the word is recorded as nobody: never recovered, still a lock.
        let me = sys.me();
        let mine = LOCKED | if me <= MAX_OWNER { me << LOCK_OWNER_SHIFT } else { 0 };
        let mut tried = false;
        loop {
            let v = w.load(Ordering::Relaxed);
            if v == 0 {
                if w.compare_exchange(0, mine, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    return Ok(Lock { sys, addr, w });
                }
            } else if nonblock && tried {
                return Err(PipeError::WouldBlock);
            } else if v & WAITERS != 0 || w.compare_exchange(v, v | WAITERS, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                // A signal does not end a lock wait, the holder is mid-copy; a stop does.
                let _ = sys.wait(w, v | WAITERS);
            }
            if sys.stopping() {
                return Err(PipeError::Interrupted);
            }
            // One wait even for a caller that does not block: the holder may be a task of lower priority that has yet to run.
            tried = true;
        }
    }

    /// `Ok(0)` is end of file.
    pub fn read<S: Sys>(&self, sys: &S, buf: &mut [u8], nonblock: bool) -> Result<usize, PipeError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let event = word::<H_RD_EVENT>(self.ring.head());
            let ev = event.load(Ordering::Acquire);
            // Writers before bytes: a writer publishes, then leaves, so "none left"
            // seen first means its bytes are already visible.
            let gone = self.writers() == 0;
            if let Some(n) = self.take(sys, buf, nonblock)? {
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
            if sys.wait(event, ev) == Slept::Interrupted {
                return Err(PipeError::Interrupted);
            }
        }
    }

    fn take<S: Sys>(&self, sys: &S, buf: &mut [u8], nonblock: bool) -> Result<Option<usize>, PipeError> {
        if self.ring.is_empty() {
            return Ok(None);
        }
        let g = self.lock(sys, at::<H_RLOCK>(self.ring.head()), nonblock)?;
        let (n, step) = match &self.data {
            Data::Flat(ring) => ring.read(buf),
            Data::Frames(ring) => ring.read(buf),
        };
        drop(g);
        if n == 0 {
            return Ok(None);
        }
        if matches!(step, RingStep::DoneWake { .. }) {
            self.ring_bell(sys, at::<H_WR_EVENT>(self.ring.head()));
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
            let event = word::<H_WR_EVENT>(self.ring.head());
            let ev = event.load(Ordering::Acquire);
            let need = if atomic { buf.len() - done } else { 1 };
            match self.put(sys, &buf[done..], need, nonblock) {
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
            if sys.wait(event, ev) == Slept::Interrupted {
                return ended(done, PipeError::Interrupted);
            }
        }
    }

    fn put<S: Sys>(&self, sys: &S, src: &[u8], need: usize, nonblock: bool) -> Result<Option<usize>, PipeError> {
        if (self.ring.free() as usize) < need {
            return Ok(None);
        }
        let g = self.lock(sys, at::<H_WLOCK>(self.ring.head()), nonblock)?;
        // Another writer may have filled the room before the lock was ours.
        if (self.ring.free() as usize) < need {
            return Ok(None);
        }
        let (n, step) = match &self.data {
            Data::Flat(ring) => ring.write(src),
            Data::Frames(ring) => ring.write(src),
        };
        drop(g);
        if n == 0 {
            return Ok(None);
        }
        if matches!(step, RingStep::DoneWake { .. }) {
            self.ring_bell(sys, at::<H_RD_EVENT>(self.ring.head()));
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
