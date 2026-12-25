// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The frame pool: one producer, up to `C` readers, `N` buffers of `SZ` bytes the owner lends
//! ([`FramePool::install`]). Each frame's id goes into an [`azos_rings::Log`] and the frame
//! stays in its buffer; a reader takes a reference on the buffer instead of pinning a slot.
//!
//! [`Policy::OverwriteOldest`] never waits: it refuses only after `4 * N` claims lost a race to
//! a reader. [`Policy::Backpressure`] refuses rather than overwrite a frame an owed reader
//! ([`FramePool::attach_owed`]) has not taken; a plain reader never holds it back.
//!
//! A referenced buffer is never written: the reader increments `refs` then re-reads `seq`, the
//! producer stores `FILLING` into `seq` then reads `refs`, both `SeqCst`, so one sees the other
//! (Dekker) and backs off. `N >= C + 2` leaves a free buffer. One [`Claimed`] exists at a time,
//! so two sources feeding one pool never overlap between claim and commit.

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use azos_rings::{Log, Next};

use crate::sink::{FrameInfo, FrameSink};

/// Host-test stop points in the handshake (`fn(pool address)`, 0: none); never in the kernel.
#[cfg(feature = "race-hook")]
pub mod race {
    use core::sync::atomic::{AtomicUsize, Ordering};
    pub struct Point(AtomicUsize);
    pub static BEFORE_REF: Point = Point(AtomicUsize::new(0));
    pub static AFTER_REF: Point = Point(AtomicUsize::new(0));
    pub static BEFORE_FILL: Point = Point(AtomicUsize::new(0));

    pub(crate) fn at(point: &Point, pool: usize) {
        let f = point.0.load(Ordering::Acquire);
        if f != 0 {
            // SAFETY: the field is private to this module, and only `set` writes it: a `fn(usize)` or 0.
            unsafe { core::mem::transmute::<usize, fn(usize)>(f)(pool) }
        }
    }

    pub fn set(point: &Point, f: Option<fn(usize)>) {
        point.0.store(f.map_or(0, |f| f as usize), Ordering::Release);
    }
}

/// What the producer does when every free buffer holds a frame an attached reader has not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    OverwriteOldest,
    Backpressure,
}

/// The owner lent fewer buffers than the pool needs (`C + 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRoom;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameId {
    pub slot: u32,
    pub seq: u64,
}

/// `seq` of a buffer that has never held a frame (or whose write was aborted).
const EMPTY: u64 = 0;
const FILLING: u64 = u64::MAX;

struct FSlot {
    seq: AtomicU64,
    refs: AtomicUsize,
    len: AtomicUsize,
    stamp: AtomicU64,
    /// What the bytes are ([`FrameInfo::pack`]); zero is a JPEG of unknown size.
    info: AtomicU64,
    /// `SZ` bytes the pool owns, once `active` counts this slot.
    base: AtomicPtr<u8>,
}

impl FSlot {
    const fn new() -> Self {
        FSlot {
            seq: AtomicU64::new(EMPTY),
            refs: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
            stamp: AtomicU64::new(0),
            info: AtomicU64::new(0),
            base: AtomicPtr::new(core::ptr::null_mut()),
        }
    }
}

pub struct FramePool<const N: usize, const SZ: usize, const C: usize> {
    slots: [FSlot; N],
    ids: Log<FrameId, N>,
    active: AtomicUsize,
    /// A [`Claimed`] is out, or `claim` or `install` is running.
    claimed: AtomicBool,
    cursors: [AtomicU64; C],
    attached: AtomicUsize,
    owed: AtomicUsize,
    policy: Policy,
    produced: AtomicU64,
    refused: AtomicU64,
    overwritten: AtomicU64,
}

/// A reference on a committed frame, ended on drop; read-only by construction.
pub struct FrameRef<'a, const N: usize, const SZ: usize, const C: usize> {
    pool: &'a FramePool<N, SZ, C>,
    idx: usize,
    seq: u64,
    skipped: u64,
}

impl<const N: usize, const SZ: usize, const C: usize> FrameRef<'_, N, SZ, C> {
    pub fn bytes(&self) -> &[u8] {
        let s = &self.pool.slots[self.idx];
        let len = s.len.load(Ordering::Acquire).min(SZ);
        let base = s.base.load(Ordering::Relaxed);
        // SAFETY: the buffer is referenced and holds committed frame
        // `self.seq`, which the producer never writes; `base` is `SZ` lent bytes.
        unsafe { core::slice::from_raw_parts(base, len) }
    }
    pub fn stamp(&self) -> u64 {
        self.pool.slots[self.idx].stamp.load(Ordering::Acquire)
    }
    pub fn info(&self) -> FrameInfo {
        FrameInfo::unpack(self.pool.slots[self.idx].info.load(Ordering::Acquire))
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    /// Frames committed since this reader's previous one that it never took.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }
}

impl<const N: usize, const SZ: usize, const C: usize> Drop for FrameRef<'_, N, SZ, C> {
    fn drop(&mut self) {
        self.pool.slots[self.idx].refs.fetch_sub(1, Ordering::Release);
    }
}

/// The buffer a producer is writing. A commit consumes it; dropped, it goes back unpublished
/// and the frame it held before is gone.
#[must_use = "dropping it gives the buffer back unpublished"]
pub struct Claimed<'a, const N: usize, const SZ: usize, const C: usize> {
    pool: &'a FramePool<N, SZ, C>,
    idx: usize,
}

impl<const N: usize, const SZ: usize, const C: usize> Claimed<'_, N, SZ, C> {
    pub fn bytes(&mut self) -> &mut [u8] {
        let base = self.pool.slots[self.idx].base.load(Ordering::Relaxed);
        // SAFETY: `base` is `SZ` lent bytes. `claim` saw no reference after marking the buffer
        // FILLING, so no `FrameRef` points here, and no second `Claimed` exists until this one
        // is gone. The slice borrows `self`, so it ends before the commit.
        unsafe { core::slice::from_raw_parts_mut(base, SZ) }
    }

    /// Publish the buffer as a JPEG of `len` bytes (clamped to `SZ`) taken at `stamp`.
    pub fn commit(self, len: usize, stamp: u64) -> u64 {
        self.commit_info(len, stamp, FrameInfo::JPEG)
    }

    /// [`commit`](Self::commit) with `info` saying what the bytes are.
    pub fn commit_info(self, len: usize, stamp: u64, info: FrameInfo) -> u64 {
        let pool = self.pool;
        let s = &pool.slots[self.idx];
        s.len.store(len.min(SZ), Ordering::Relaxed);
        s.stamp.store(stamp, Ordering::Relaxed);
        s.info.store(info.pack(), Ordering::Relaxed);
        // `claimed` makes this the only writer.
        let mut w = pool.ids.writer().expect("one producer at a time");
        let q = w.head() + 1;
        s.seq.store(q, Ordering::SeqCst);
        w.publish(FrameId { slot: self.idx as u32, seq: q });
        drop(w);
        pool.produced.fetch_add(1, Ordering::Relaxed);
        // Published: the drop would mark it empty.
        core::mem::forget(self);
        // Last, with Release: the next producer's claim sees the log as this commit left it.
        pool.claimed.store(false, Ordering::Release);
        q
    }
}

impl<const N: usize, const SZ: usize, const C: usize> AsMut<[u8]> for Claimed<'_, N, SZ, C> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes()
    }
}

impl<const N: usize, const SZ: usize, const C: usize> Drop for Claimed<'_, N, SZ, C> {
    fn drop(&mut self) {
        self.pool.slots[self.idx].seq.store(EMPTY, Ordering::SeqCst);
        self.pool.claimed.store(false, Ordering::Release);
    }
}

impl<const N: usize, const SZ: usize, const C: usize> FramePool<N, SZ, C> {
    /// Fewest buffers it works with: one reference per reader, the newest, the one being written.
    pub const LEAST: usize = C + 2;

    pub const fn new(policy: Policy) -> Self {
        const { assert!(N >= Self::LEAST, "FramePool: N must be >= C + 2 (one reference per reader, the newest, the one being written)") };
        const { assert!(C >= 1 && C <= usize::BITS as usize, "FramePool: 1..=usize::BITS readers") };
        const { assert!(SZ > 0, "FramePool: SZ must be > 0") };
        FramePool {
            slots: [const { FSlot::new() }; N],
            ids: Log::new(FrameId { slot: 0, seq: 0 }),
            active: AtomicUsize::new(0),
            claimed: AtomicBool::new(false),
            cursors: [const { AtomicU64::new(0) }; C],
            attached: AtomicUsize::new(0),
            owed: AtomicUsize::new(0),
            policy,
            produced: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            overwritten: AtomicU64::new(0),
        }
    }

    /// Lend buffers for good; once, with at least [`LEAST`](Self::LEAST). A pool that has its
    /// buffers takes none from the iterator.
    pub fn install(&self, buffers: impl Iterator<Item = &'static mut [u8; SZ]>) -> Result<usize, NoRoom> {
        // Two owners lending at once would mix their buffers.
        if self.claimed.swap(true, Ordering::Acquire) {
            return Err(NoRoom);
        }
        let mut n = 0;
        if !self.ready() {
            for (s, b) in self.slots.iter().zip(buffers) {
                s.base.store(b.as_mut_ptr(), Ordering::Relaxed);
                n += 1;
            }
        }
        let enough = n >= Self::LEAST;
        if enough {
            self.active.store(n, Ordering::Release);
        }
        self.claimed.store(false, Ordering::Release);
        if enough { Ok(n) } else { Err(NoRoom) }
    }

    pub fn ready(&self) -> bool {
        self.active.load(Ordering::Acquire) != 0
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// The cursor starts at the newest frame committed before the call, so only later frames are
    /// taken. `false`: the pool has no buffers.
    pub fn attach(&self, c: usize) -> bool {
        assert!(c < C);
        if !self.ready() {
            return false;
        }
        let bit = 1usize << c;
        if self.attached.load(Ordering::Acquire) & bit == 0 {
            self.cursors[c].store(self.ids.head(), Ordering::Release);
            self.attached.fetch_or(bit, Ordering::AcqRel);
        }
        true
    }

    /// [`attach`](Self::attach) as a reader the producer holds frames for under Backpressure.
    pub fn attach_owed(&self, c: usize) -> bool {
        let attached = self.attach(c);
        if attached {
            self.owed.fetch_or(1usize << c, Ordering::AcqRel);
        }
        attached
    }

    pub fn detach(&self, c: usize) {
        assert!(c < C);
        self.attached.fetch_and(!(1usize << c), Ordering::AcqRel);
        self.owed.fetch_and(!(1usize << c), Ordering::AcqRel);
    }

    pub fn is_attached(&self, c: usize) -> bool {
        c < C && self.attached.load(Ordering::Acquire) & (1usize << c) != 0
    }

    pub fn any_attached(&self) -> bool {
        self.attached.load(Ordering::Acquire) != 0
    }

    /// The newest frame `c` has not taken, referenced; older ones count as skipped.
    pub fn acquire_latest(&self, c: usize) -> Option<FrameRef<'_, N, SZ, C>> {
        assert!(c < C);
        let cursor = self.cursors[c].load(Ordering::Acquire);
        // Each miss is a newer frame taking the buffer; the bound stops a far faster producer.
        for _ in 0..2 * N {
            let (head, id) = self.ids.latest();
            if head <= cursor {
                return None;
            }
            let s = &self.slots[id.slot as usize];
            #[cfg(feature = "race-hook")]
            race::at(&race::BEFORE_REF, self as *const Self as usize);
            s.refs.fetch_add(1, Ordering::SeqCst);
            let whole = s.seq.load(Ordering::SeqCst) == id.seq;
            if whole {
                #[cfg(feature = "race-hook")]
                race::at(&race::AFTER_REF, self as *const Self as usize);
                self.cursors[c].store(id.seq, Ordering::Release);
                return Some(FrameRef { pool: self, idx: id.slot as usize, seq: id.seq, skipped: id.seq - cursor - 1 });
            }
            s.refs.fetch_sub(1, Ordering::Release);
        }
        None
    }

    /// An owed reader under Backpressure takes the oldest frame not taken; others the newest.
    pub fn acquire(&self, c: usize) -> Option<FrameRef<'_, N, SZ, C>> {
        if self.policy == Policy::Backpressure && self.owed.load(Ordering::Acquire) & (1usize << c) != 0 {
            self.acquire_next(c)
        } else {
            self.acquire_latest(c)
        }
    }

    /// Frames the log or the pool already overwrote count as skipped.
    fn acquire_next(&self, c: usize) -> Option<FrameRef<'_, N, SZ, C>> {
        assert!(c < C);
        let cursor = self.cursors[c].load(Ordering::Acquire);
        let mut ids = self.ids.reader_at(cursor + 1);
        for _ in 0..2 * N {
            match ids.next() {
                Next::Empty => return None,
                Next::Overrun(_) => {}
                Next::Item(id) => {
                    let s = &self.slots[id.slot as usize];
                    s.refs.fetch_add(1, Ordering::SeqCst);
                    if s.seq.load(Ordering::SeqCst) == id.seq {
                        self.cursors[c].store(id.seq, Ordering::Release);
                        return Some(FrameRef { pool: self, idx: id.slot as usize, seq: id.seq, skipped: id.seq - cursor - 1 });
                    }
                    s.refs.fetch_sub(1, Ordering::Release);
                }
            }
        }
        None
    }

    fn min_cursor(&self, mask: usize) -> Option<u64> {
        (0..C).filter(|c| mask & (1usize << c) != 0)
            .map(|c| self.cursors[c].load(Ordering::Acquire))
            .min()
    }

    /// `None`: no buffers, Backpressure, every bounded attempt lost a race, or another producer
    /// holds a claim.
    pub fn claim(&self) -> Option<Claimed<'_, N, SZ, C>> {
        let active = self.active.load(Ordering::Acquire);
        if active == 0 || self.claimed.swap(true, Ordering::Acquire) {
            return None;
        }
        let (head, newest) = self.ids.latest();
        let latest = (head != 0).then_some(newest.slot as usize);
        // A retry means a reader referenced the chosen buffer or moved its reference mid-scan;
        // readers reference only frames past their cursor and nothing commits now, so it ends.
        for _ in 0..4 * active {
            // The oldest free buffer: EMPTY sorts first.
            let mut pick: Option<(usize, u64)> = None;
            for (i, s) in self.slots[..active].iter().enumerate() {
                if Some(i) == latest || s.refs.load(Ordering::SeqCst) != 0 {
                    continue;
                }
                let q = s.seq.load(Ordering::Relaxed);
                if pick.is_none_or(|(_, b)| q < b) {
                    pick = Some((i, q));
                }
            }
            // N >= C + 2: some buffer is free at any instant.
            let Some((idx, old)) = pick else { continue };
            let attached = self.attached.load(Ordering::Acquire);
            let pending = old != EMPTY && self.min_cursor(attached).is_some_and(|m| old > m);
            let owed = attached & self.owed.load(Ordering::Acquire);
            let owed_pending = old != EMPTY && self.min_cursor(owed).is_some_and(|m| old > m);
            if owed_pending && self.policy == Policy::Backpressure {
                break;
            }
            let s = &self.slots[idx];
            #[cfg(feature = "race-hook")]
            race::at(&race::BEFORE_FILL, self as *const Self as usize);
            s.seq.store(FILLING, Ordering::SeqCst);
            let held = s.refs.load(Ordering::SeqCst) != 0;
            if held {
                // A reader referenced it between the scan and the store.
                s.seq.store(old, Ordering::SeqCst);
                continue;
            }
            if pending {
                self.overwritten.fetch_add(1, Ordering::Relaxed);
            }
            return Some(Claimed { pool: self, idx });
        }
        self.refused.fetch_add(1, Ordering::Relaxed);
        self.claimed.store(false, Ordering::Release);
        None
    }

    pub fn produced(&self) -> u64 {
        self.produced.load(Ordering::Relaxed)
    }
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
    /// Frames overwritten before an attached reader took them; for a newest-only reader, by design.
    pub fn overwritten(&self) -> u64 {
        self.overwritten.load(Ordering::Relaxed)
    }
    pub fn last_seq(&self) -> u64 {
        self.ids.head()
    }
    pub fn references(&self) -> usize {
        self.slots.iter().map(|s| s.refs.load(Ordering::Acquire)).sum()
    }
    pub const fn slot_size() -> usize {
        SZ
    }
}

impl<const N: usize, const SZ: usize, const C: usize> FrameSink for FramePool<N, SZ, C> {
    type Claimed<'a> = Claimed<'a, N, SZ, C>;

    fn wanted(&self) -> bool {
        self.any_attached()
    }
    fn claim(&self) -> Option<Claimed<'_, N, SZ, C>> {
        FramePool::claim(self)
    }
    fn commit(slot: Claimed<'_, N, SZ, C>, len: usize, stamp: u64, info: FrameInfo) {
        slot.commit_info(len, stamp, info);
    }
}
