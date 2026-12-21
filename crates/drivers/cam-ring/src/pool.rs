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
//! (Dekker) and backs off. `N >= C + 2` leaves a free buffer. A claim is a CAS on `writing`,
//! so two sources feeding one pool never overlap between claim and commit.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use azos_rings::{Log, Next};

use crate::sink::{FrameInfo, FrameSink};

/// Host-test stop points in the handshake (`fn(pool address)`, 0: none); never in the kernel.
#[cfg(feature = "race-hook")]
pub mod race {
    use core::sync::atomic::{AtomicUsize, Ordering};
    pub static BEFORE_REF: AtomicUsize = AtomicUsize::new(0);
    pub static AFTER_REF: AtomicUsize = AtomicUsize::new(0);
    pub static BEFORE_FILL: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn at(point: &AtomicUsize, pool: usize) {
        let f = point.load(Ordering::Acquire);
        if f != 0 {
            // SAFETY: only a `fn(usize)` is ever stored here (`set`).
            unsafe { core::mem::transmute::<usize, fn(usize)>(f)(pool) }
        }
    }

    pub fn set(point: &AtomicUsize, f: Option<fn(usize)>) {
        point.store(f.map_or(0, |f| f as usize), Ordering::Release);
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
const NO_SLOT: usize = usize::MAX;
/// `writing` while a claim is choosing its buffer.
const PICKING: usize = usize::MAX - 1;

struct FSlot {
    seq: AtomicU64,
    refs: AtomicUsize,
    len: AtomicUsize,
    stamp: AtomicU64,
    /// What the bytes are ([`FrameInfo::pack`]); zero is a JPEG of unknown size.
    info: AtomicU64,
    base: AtomicUsize,
}

pub struct FramePool<const N: usize, const SZ: usize, const C: usize> {
    slots: [FSlot; N],
    ids: Log<FrameId, N>,
    active: AtomicUsize,
    /// The claimed buffer; `PICKING` while a claim chooses, `NO_SLOT` while none holds the pool.
    writing: AtomicUsize,
    cursors: [AtomicU64; C],
    attached: AtomicUsize,
    owed: AtomicUsize,
    policy: Policy,
    produced: AtomicU64,
    refused: AtomicU64,
    overwritten: AtomicU64,
}

// SAFETY: only the single producer writes a buffer, between claim and commit or abort and
// while it is unreferenced (module doc); readers read only what they referenced after commit.
unsafe impl<const N: usize, const SZ: usize, const C: usize> Sync for FramePool<N, SZ, C> {}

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
        let base = s.base.load(Ordering::Relaxed) as *mut u8;
        // SAFETY: the buffer is referenced and holds committed frame
        // `self.seq`, which the producer never writes; `base` is `SZ` lent bytes.
        unsafe { core::slice::from_raw_parts(base as *const u8, len) }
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

impl<const N: usize, const SZ: usize, const C: usize> FramePool<N, SZ, C> {
    const _SLOTS: () = assert!(N >= C + 2, "FramePool: N must be >= C + 2 (one reference per reader, the newest, the one being written)");
    const _READERS: () = assert!(C >= 1 && C <= usize::BITS as usize, "FramePool: 1..=usize::BITS readers");
    const _SZ: () = assert!(SZ > 0, "FramePool: SZ must be > 0");

    pub const fn new(policy: Policy) -> Self {
        let _: () = Self::_SLOTS;
        let _: () = Self::_READERS;
        let _: () = Self::_SZ;
        // SAFETY: every field of `FSlot` and `AtomicU64` is valid all-zero (EMPTY, no buffer).
        let slots: [FSlot; N] = unsafe { core::mem::zeroed() };
        let cursors: [AtomicU64; C] = unsafe { core::mem::zeroed() };
        FramePool {
            slots,
            ids: Log::new(FrameId { slot: 0, seq: 0 }),
            active: AtomicUsize::new(0),
            writing: AtomicUsize::new(NO_SLOT),
            cursors,
            attached: AtomicUsize::new(0),
            owed: AtomicUsize::new(0),
            policy,
            produced: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            overwritten: AtomicU64::new(0),
        }
    }

    /// Lend `SZ` bytes at each address, for good; once, with at least `C + 2` ([`NoRoom`]).
    pub fn install(&self, buffers: &[usize]) -> Result<usize, NoRoom> {
        if buffers.len() < C + 2 || self.active.load(Ordering::Acquire) != 0 {
            return Err(NoRoom);
        }
        let n = buffers.len().min(N);
        for (s, b) in self.slots.iter().zip(&buffers[..n]) {
            s.base.store(*b, Ordering::Relaxed);
        }
        self.active.store(n, Ordering::Release);
        Ok(n)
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
    /// holds a claim. The buffer is the caller's until commit or abort.
    #[allow(clippy::mut_from_ref, reason = "the claim is exclusive until commit or abort")]
    pub fn claim(&self) -> Option<&mut [u8]> {
        let active = self.active.load(Ordering::Acquire);
        if active == 0 {
            return None;
        }
        // The claim window, taken for good only once a buffer is chosen.
        if self.writing.compare_exchange(NO_SLOT, PICKING, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return None;
        }
        let (head, newest) = self.ids.latest();
        let latest = if head == 0 { NO_SLOT } else { newest.slot as usize };
        // A retry means a reader referenced the chosen buffer or moved its reference mid-scan;
        // readers reference only frames past their cursor and nothing commits now, so it ends.
        for _ in 0..4 * active {
            // The oldest free buffer: EMPTY sorts first.
            let mut pick: Option<(usize, u64)> = None;
            for (i, s) in self.slots[..active].iter().enumerate() {
                if i == latest || s.refs.load(Ordering::SeqCst) != 0 {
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
                self.refused.fetch_add(1, Ordering::Relaxed);
                self.writing.store(NO_SLOT, Ordering::Release);
                return None;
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
            self.writing.store(idx, Ordering::Relaxed);
            // SAFETY: `seq` is FILLING and no reader holds a reference (the handshake above), so no
            // `FrameRef` points here until `commit`; `writing` keeps other producers out;
            // `base` is `SZ` lent bytes.
            return Some(unsafe { core::slice::from_raw_parts_mut(s.base.load(Ordering::Relaxed) as *mut u8, SZ) });
        }
        self.refused.fetch_add(1, Ordering::Relaxed);
        self.writing.store(NO_SLOT, Ordering::Release);
        None
    }

    /// Publish the claimed buffer as a JPEG of `len` bytes (clamped to `SZ`) taken at `stamp`.
    pub fn commit(&self, len: usize, stamp: u64) -> u64 {
        self.commit_info(len, stamp, FrameInfo::JPEG)
    }

    /// [`commit`](Self::commit) with `info` saying what the bytes are.
    pub fn commit_info(&self, len: usize, stamp: u64, info: FrameInfo) -> u64 {
        let idx = self.writing.load(Ordering::Relaxed);
        assert!(idx < N, "commit without claim");
        let s = &self.slots[idx];
        s.len.store(len.min(SZ), Ordering::Relaxed);
        s.stamp.store(stamp, Ordering::Relaxed);
        s.info.store(info.pack(), Ordering::Relaxed);
        // The claim window makes this the only writer.
        let mut w = self.ids.writer().expect("one producer at a time");
        let q = w.head() + 1;
        s.seq.store(q, Ordering::SeqCst);
        w.publish(FrameId { slot: idx as u32, seq: q });
        drop(w);
        self.produced.fetch_add(1, Ordering::Relaxed);
        // The window closes last, with Release: the next producer's claim
        // sees the log as this commit left it.
        self.writing.store(NO_SLOT, Ordering::Release);
        q
    }

    /// Give the claimed buffer back unpublished; its previous frame is gone.
    pub fn abort(&self) {
        let idx = self.writing.load(Ordering::Relaxed);
        if idx < N {
            self.slots[idx].seq.store(EMPTY, Ordering::SeqCst);
            self.writing.store(NO_SLOT, Ordering::Release);
        }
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
    pub const fn capacity() -> usize {
        N
    }
    pub const fn slot_size() -> usize {
        SZ
    }
}

impl<const N: usize, const SZ: usize, const C: usize> FrameSink for FramePool<N, SZ, C> {
    fn wanted(&self) -> bool {
        self.any_attached()
    }
    fn claim(&self) -> Option<&mut [u8]> {
        FramePool::claim(self)
    }
    fn commit(&self, len: usize, stamp: u64, info: FrameInfo) {
        self.commit_info(len, stamp, info);
    }
    fn abort(&self) {
        FramePool::abort(self);
    }
}
