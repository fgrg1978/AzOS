// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Item `s` (1-based; 0 is the initial value) lives in slot `s % N`. Stamp `2s - 1` is mid-store, `2s` is committed. A reader wants `2c`, copies, and reads the stamp again.

use crate::log_slot::{self, oldest, Slots};
use crate::word::Word;
use crate::{Doorbell, NoPreempt, Pad, CLAIM_PRODUCER};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::DerefMut;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub use crate::log_slot::Next;

/// C layout: a writer and its readers may be separate programs mapping one region.
#[repr(C)]
pub struct Log<T: Copy, const N: usize, D: Doorbell = ()> {
    /// Items published (the writer owns it), on a line of its own.
    head: Pad<AtomicU64>,
    claims: AtomicU32,
    stamps: [AtomicU64; N],
    data: UnsafeCell<[T; N]>,
    bell: D,
}

const _: () = {
    use core::mem::offset_of;
    type Probe = Log<u64, 2>;
    assert!(offset_of!(Probe, head) == 0 && offset_of!(Probe, claims) == 64 && offset_of!(Probe, stamps) == 72);
    assert!(offset_of!(Probe, data) == 88 && core::mem::size_of::<Probe>() == 128);
};

// Safety: one writer, claimed once. Readers only copy out under the stamp protocol.
unsafe impl<T: Copy + Send, const N: usize, D: Doorbell + Sync> Sync for Log<T, N, D> {}
unsafe impl<T: Copy + Send, const N: usize, D: Doorbell + Send> Send for Log<T, N, D> {}

/// The writer may be storing into `src`. A torn copy is only dropped if this really copied.
///
/// # Safety
/// `src` and `dst` are valid for a `T`, do not overlap, and `dst` is writable.
unsafe fn copy_racing<T>(src: *const T, dst: *mut T) {
    use core::mem::{align_of, size_of};
    // Widest unit the alignment of `T` allows. `size_of::<T>()` is a multiple
    // of that alignment, so it divides into whole units.
    unsafe fn units<U>(s: *const u8, d: *mut u8, n: usize) {
        for i in (0..n).step_by(size_of::<U>()) {
            // Safety: in bounds, and aligned for `U` because the caller picked `U` from `T`'s alignment.
            unsafe {
                let w = core::ptr::read_volatile(s.add(i) as *const MaybeUninit<U>);
                core::ptr::write(d.add(i) as *mut MaybeUninit<U>, w);
            }
        }
    }
    let (s, d, n) = (src as *const u8, dst as *mut u8, size_of::<T>());
    // Safety: see `units`.
    unsafe {
        match align_of::<T>() {
            a if a >= size_of::<usize>() => units::<usize>(s, d, n),
            a if a >= 4 => units::<u32>(s, d, n),
            a if a >= 2 => units::<u16>(s, d, n),
            _ => units::<u8>(s, d, n),
        }
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Slots for Log<T, N, D> {
    #[inline(always)]
    fn slots(&self) -> u64 {
        N as u64
    }
    #[inline(always)]
    fn head_word(&self) -> impl Word<V = u64> {
        &self.head.0
    }
    #[inline(always)]
    fn stamp_word(&self, slot: usize) -> impl Word<V = u64> {
        &self.stamps[slot]
    }
    #[inline(always)]
    fn pause(&self) {
        core::hint::spin_loop();
    }
}

impl<T: Copy, const N: usize> Log<T, N, ()> {
    pub const fn new(init: T) -> Self {
        Self::with_bell(init, ())
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Log<T, N, D> {
    pub const fn with_bell(init: T, bell: D) -> Self {
        assert!(N >= 1);
        Log {
            head: Pad(AtomicU64::new(0)),
            claims: AtomicU32::new(0),
            stamps: [const { AtomicU64::new(0) }; N],
            data: UnsafeCell::new([init; N]),
            bell,
        }
    }

    /// 0 means nothing has been published.
    #[inline]
    pub fn head(&self) -> u64 {
        self.head.0.load(Ordering::Acquire)
    }

    /// `None` once it has been handed out.
    pub fn writer(&self) -> Option<Writer<'_, T, N, D>> {
        let old = self.claims.fetch_or(CLAIM_PRODUCER, Ordering::AcqRel);
        if old & CLAIM_PRODUCER != 0 {
            return None;
        }
        Some(Writer { log: self })
    }

    pub fn reader(&self) -> Reader<'_, T, N, D> {
        Reader { log: self, cursor: self.head() + 1 }
    }

    /// 1-based. If that item is gone, the first `next` reports how many were lost.
    pub fn reader_at(&self, item: u64) -> Reader<'_, T, N, D> {
        Reader { log: self, cursor: item.max(1) }
    }

    pub fn reader_oldest(&self) -> Reader<'_, T, N, D> {
        let h = self.head();
        Reader { log: self, cursor: oldest(h, N as u64) }
    }

    /// Newest item and its sequence (0 is the initial value).
    /// Does not block the writer. With one slot, waits while a store is in progress.
    pub fn latest(&self) -> (u64, T) {
        let mut v = MaybeUninit::uninit();
        let (h, ()) = log_slot::latest(self, |slot| self.copy(slot, v.as_mut_ptr()));
        (h, whole(v))
    }

    /// Copies once into `out`. A large `T` does not land on this frame first.
    pub fn latest_into(&self, out: &mut T) -> u64 {
        log_slot::latest(self, |slot| self.copy(slot, out)).0
    }

    /// `out` is writable for a `T`. What lands there counts only when the slot functions say so.
    fn copy(&self, slot: usize, out: *mut T) {
        // Safety: both sides are a `T` and do not overlap. The slot functions catch a store racing this copy.
        unsafe { copy_racing((self.data.get() as *const T).add(slot), out) }
    }
}

/// `v` as [`Log::copy`] left it, once the slot functions took the copy as an item.
fn whole<T: Copy>(v: MaybeUninit<T>) -> T {
    // Safety: every byte was copied from an item no store raced.
    unsafe { v.assume_init() }
}

impl<T: Copy> Log<T, 1> {
    /// Publish through the one writer, kept behind a lock whose guard masks preemption. The first
    /// call takes the writer.
    ///
    /// # Panics
    /// When the writer is somewhere else.
    pub fn publish(&'static self, tx: &mut (impl NoPreempt + DerefMut<Target = Option<Writer<'static, T, 1>>>), v: T) -> u64 {
        tx.get_or_insert_with(|| self.writer().expect("the log's writer is out")).store(v)
    }
}

/// Dropping it lets [`Log::writer`] hand out another.
pub struct Writer<'a, T: Copy, const N: usize, D: Doorbell = ()> {
    log: &'a Log<T, N, D>,
}

impl<T: Copy, D: Doorbell> Writer<'_, T, 1, D> {
    /// [`publish`](Self::publish) for a log of one slot. `_held` lives across the store.
    pub fn publish_held(&mut self, v: T, _held: &impl NoPreempt) -> u64 {
        self.store(v)
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Writer<'_, T, N, D> {
    /// Not for a log of one slot, whose readers wait for a store in progress: see
    /// [`publish_held`](Writer::publish_held).
    pub fn publish(&mut self, v: T) -> u64 {
        const { assert!(N > 1, "a log of one slot is published under a NoPreempt guard") };
        self.store(v)
    }

    fn store(&mut self, v: T) -> u64 {
        let log = self.log;
        // Safety: the only writer. Readers throw away a torn copy.
        let s = log_slot::publish(log, |slot| unsafe { core::ptr::write_volatile((log.data.get() as *mut T).add(slot), v) });
        log.bell.ring(s);
        s
    }

    pub fn head(&self) -> u64 {
        self.log.head.0.load(Ordering::Relaxed)
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Drop for Writer<'_, T, N, D> {
    fn drop(&mut self) {
        self.log.claims.fetch_and(!CLAIM_PRODUCER, Ordering::AcqRel);
    }
}

pub struct Reader<'a, T: Copy, const N: usize, D: Doorbell = ()> {
    log: &'a Log<T, N, D>,
    cursor: u64,
}

impl<T: Copy, const N: usize, D: Doorbell> Reader<'_, T, N, D> {
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Does not wait: an item mid-store is [`Next::Empty`].
    pub fn next(&mut self) -> Next<T> {
        let (log, mut v) = (self.log, MaybeUninit::uninit());
        match log_slot::next(log, &mut self.cursor, |slot| log.copy(slot, v.as_mut_ptr())) {
            Next::Item(()) => Next::Item(whole(v)),
            Next::Empty => Next::Empty,
            Next::Overrun(n) => Next::Overrun(n),
        }
    }
}
