// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Item `s` (1-based; 0 is the initial value) lives in slot `s % N`. Stamp `2s - 1` is mid-store, `2s` is committed. A reader wants `2c`, copies, and reads the stamp again.

use crate::{Doorbell, Pad, CLAIM_PRODUCER};
use core::cell::UnsafeCell;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

pub struct Log<T: Copy, const N: usize, D: Doorbell = ()> {
    /// Items published (the writer owns it), on a line of its own.
    head: Pad<AtomicU64>,
    claims: AtomicU32,
    stamps: [AtomicU64; N],
    data: UnsafeCell<[T; N]>,
    bell: D,
}

// Safety: one writer, claimed once. Readers only copy out under the stamp protocol.
unsafe impl<T: Copy + Send, const N: usize, D: Doorbell + Sync> Sync for Log<T, N, D> {}
unsafe impl<T: Copy + Send, const N: usize, D: Doorbell + Send> Send for Log<T, N, D> {}

/// The writer may be storing into `src`. A torn copy is only dropped if this really copied.
///
/// # Safety
/// `src` and `dst` are valid for a `T`, do not overlap, and `dst` is writable.
unsafe fn copy_racing<T>(src: *const T, dst: *mut T) {
    use core::mem::{align_of, size_of, MaybeUninit};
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

enum Try<T> {
    Got(T),
    /// Not published yet.
    Empty,
    /// The slot has moved on to a newer item.
    Overrun,
    /// The writer is mid-store of this very item.
    Spin,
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
        Reader { log: self, cursor: (h + 1).saturating_sub(N as u64).max(1) }
    }

    /// Newest item and its sequence (0 is the initial value).
    /// Does not block the writer. Retries while a store is in progress.
    pub fn latest(&self) -> (u64, T) {
        loop {
            let h = self.head();
            match self.try_read(h) {
                Try::Got(v) => return (h, v),
                // Mid-store, or already one item behind: look again.
                _ => core::hint::spin_loop(),
            }
        }
    }

    /// Copies once into `out`. A large `T` does not land on this frame first.
    pub fn latest_into(&self, out: &mut T) -> u64 {
        loop {
            let h = self.head();
            match self.try_read_into(h, out) {
                Try::Got(()) => return h,
                // Mid-store, or already one item behind: look again.
                _ => core::hint::spin_loop(),
            }
        }
    }

    fn try_read(&self, c: u64) -> Try<T> {
        let mut v = core::mem::MaybeUninit::<T>::uninit();
        match self.try_read_into(c, v.as_mut_ptr()) {
            // Safety: `Got` means the whole item was copied in.
            Try::Got(()) => Try::Got(unsafe { v.assume_init() }),
            Try::Empty => Try::Empty,
            Try::Overrun => Try::Overrun,
            Try::Spin => Try::Spin,
        }
    }

    fn try_read_into(&self, c: u64, out: *mut T) -> Try<()> {
        let slot = (c % N as u64) as usize;
        let s1 = self.stamps[slot].load(Ordering::Acquire);
        let want = 2 * c;
        if s1 == want {
            // Safety: both sides are a `T` and do not overlap. A store racing this copy is caught by the stamp re-read below.
            unsafe { copy_racing((self.data.get() as *const T).add(slot), out) };
            #[cfg(not(feature = "canary-no-fence"))]
            fence(Ordering::Acquire);
            #[cfg(feature = "canary-no-recheck")]
            return Try::Got(());
            #[cfg(not(feature = "canary-no-recheck"))]
            {
                // Stamp moved: the slot belongs to a newer item.
                if self.stamps[slot].load(Ordering::Relaxed) == s1 {
                    Try::Got(())
                } else {
                    Try::Overrun
                }
            }
        } else if c > 0 && s1 == want - 1 {
            Try::Spin
        } else if s1 < want {
            Try::Empty
        } else {
            Try::Overrun
        }
    }
}

/// Dropping it lets [`Log::writer`] hand out another.
pub struct Writer<'a, T: Copy, const N: usize, D: Doorbell = ()> {
    log: &'a Log<T, N, D>,
}

impl<T: Copy, const N: usize, D: Doorbell> Writer<'_, T, N, D> {
    pub fn publish(&mut self, v: T) -> u64 {
        let log = self.log;
        let s = log.head.0.load(Ordering::Relaxed) + 1;
        let slot = (s % N as u64) as usize;
        log.stamps[slot].store(2 * s - 1, Ordering::Relaxed);
        fence(Ordering::Release);
        // Safety: the only writer. Readers throw away a torn copy.
        unsafe { core::ptr::write_volatile((log.data.get() as *mut T).add(slot), v) };
        log.stamps[slot].store(2 * s, Ordering::Release);
        log.head.0.store(s, Ordering::Release);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<T> {
    Empty,
    Item(T),
    /// The cursor has moved to the oldest item still kept.
    Overrun(u64),
}

pub struct Reader<'a, T: Copy, const N: usize, D: Doorbell = ()> {
    log: &'a Log<T, N, D>,
    cursor: u64,
}

impl<T: Copy, const N: usize, D: Doorbell> Reader<'_, T, N, D> {
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    pub fn next(&mut self) -> Next<T> {
        loop {
            match self.log.try_read(self.cursor) {
                Try::Got(v) => {
                    self.cursor += 1;
                    return Next::Item(v);
                }
                Try::Empty => return Next::Empty,
                Try::Spin => core::hint::spin_loop(),
                Try::Overrun => {
                    let h = self.log.head();
                    let oldest = (h + 1).saturating_sub(N as u64).max(1);
                    let lost = oldest.saturating_sub(self.cursor);
                    // Mid-store of the head: the cursor is already at `oldest`. Nothing was lost.
                    if lost == 0 {
                        core::hint::spin_loop();
                        continue;
                    }
                    self.cursor = oldest;
                    // Canary: skip ahead silently, the loss goes unreported.
                    #[cfg(feature = "canary-no-overrun")]
                    continue;
                    #[cfg(not(feature = "canary-no-overrun"))]
                    return Next::Overrun(lost);
                }
            }
        }
    }
}
