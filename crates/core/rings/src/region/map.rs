// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a ring sits. [`SharedMap::from_mapping`] is the one place an address becomes memory a ring may touch: every
//! handle of this module is cut from what it returns, and checks its own shape once, there.

use super::{SpscSlots, RING_SLOTS};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8};

/// What the head of every shared layout is aligned to: a cache line.
pub const MAP_ALIGN: usize = 64;

/// Every bit pattern is valid, so a word the other side never wrote can still be loaded.
pub trait RegionWord: sealed::Sealed {}
mod sealed {
    pub trait Sealed {}
    impl Sealed for core::sync::atomic::AtomicU8 {}
    impl Sealed for core::sync::atomic::AtomicU32 {}
    impl Sealed for core::sync::atomic::AtomicU64 {}
}
impl RegionWord for AtomicU8 {}
impl RegionWord for AtomicU32 {}
impl RegionWord for AtomicU64 {}

/// Memory shared with another task, mapped for `'m`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedMap<'m> {
    base: usize,
    len: usize,
    live: PhantomData<&'m ()>,
}

impl<'m> SharedMap<'m> {
    /// `None` for a null or misaligned (`MAP_ALIGN`) `base`, or a `len` that runs past the address space.
    ///
    /// # Safety
    /// The `len` bytes at `base` stay mapped readable for `'m`, and writable if anything made from this stores. For `'m` no Rust
    /// reference covers them but the atomics made here, and every other view of them is one of this module's layouts.
    #[inline(always)]
    pub const unsafe fn from_mapping(base: usize, len: usize) -> Option<SharedMap<'m>> {
        if base == 0 || base % MAP_ALIGN != 0 || base.checked_add(len).is_none() {
            return None;
        }
        Some(SharedMap { base, len, live: PhantomData })
    }

    pub const fn base(&self) -> usize {
        self.base
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `len` bytes from `off`, which is aligned as a base is. `None` when they do not lie inside.
    pub const fn part(self, off: usize, len: usize) -> Option<SharedMap<'m>> {
        match off.checked_add(len) {
            Some(end) if end <= self.len && off % MAP_ALIGN == 0 => Some(SharedMap { base: self.base + off, len, live: PhantomData }),
            _ => None,
        }
    }

    /// The first `N` bytes, for words at offsets known when compiling.
    pub const fn words<const N: usize>(self) -> Option<SharedWords<'m, N>> {
        self.words_at(0)
    }

    /// As [`words`](Self::words), from `off`, a multiple of 8.
    pub const fn words_at<const N: usize>(self, off: usize) -> Option<SharedWords<'m, N>> {
        if off % 8 != 0 || off > self.len || self.len - off < N {
            return None;
        }
        Some(SharedWords { base: self.base + off, live: PhantomData })
    }

    /// `n` words from `off`, for an offset known only when running: one check for all of them. `None` when they do not lie
    /// inside, or `off` is not aligned for a `T`.
    #[inline]
    pub fn cells<T: RegionWord>(self, off: usize, n: usize) -> Option<&'m [T]> {
        if off % size_of::<T>() != 0 {
            return None;
        }
        // SAFETY: `from_mapping`'s contract covers these bytes for `'m`, `MAP_ALIGN` is a multiple of every `RegionWord`'s
        // alignment, and every bit pattern of `T` is valid.
        let all: &'m [T] = unsafe { core::slice::from_raw_parts(self.base as *const T, self.len / size_of::<T>()) };
        let first = off / size_of::<T>();
        all.get(first..first.checked_add(n)?)
    }
}

/// The first `N` bytes of a [`SharedMap`]. An offset outside them does not compile, so a word costs no check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedWords<'m, const N: usize> {
    base: usize,
    live: PhantomData<&'m ()>,
}

/// The header lines of a ring, whichever its slots are.
pub type RingHead<'m> = SharedWords<'m, RING_SLOTS>;

impl<'m, const N: usize> SharedWords<'m, N> {
    /// Stands for no mapping. Whoever holds one never asks it for a word.
    pub(super) const fn none() -> Self {
        SharedWords { base: 0, live: PhantomData }
    }

    /// Lines inside a map already checked.
    ///
    /// # Safety
    /// [`SharedMap::from_mapping`]'s contract for the `N` bytes at `base`, which is 8-byte aligned and not null.
    #[inline(always)]
    pub(crate) const unsafe fn at(base: usize) -> Self {
        SharedWords { base, live: PhantomData }
    }

    #[inline(always)]
    pub const fn base(&self) -> usize {
        self.base
    }

    /// Ring `i` of the `COUNT` that lie `STRIDE` bytes apart from `OFF`, each of `CAP` slots of `W` words. One that is no ring, or
    /// runs past these lines, does not compile, so only `i` is checked.
    #[inline(always)]
    pub fn slots<const W: usize, const OFF: usize, const STRIDE: usize, const COUNT: usize, const CAP: u32>(&self, i: usize) -> SpscSlots<'m, W> {
        const {
            assert!(CAP.is_power_of_two() && OFF % MAP_ALIGN == 0 && STRIDE % MAP_ALIGN == 0, "not a ring");
            assert!(OFF + (COUNT - 1) * STRIDE + SpscSlots::<W>::bytes(CAP) <= N, "a ring outside its lines");
        }
        assert!(i < COUNT, "no such ring");
        SpscSlots { head: SharedWords { base: self.base + OFF + i * STRIDE, live: PhantomData }, cap: CAP }
    }

    #[inline(always)]
    pub fn word<T: RegionWord, const OFF: usize>(&self) -> &'m T {
        const { assert!(OFF % align_of::<T>() == 0 && OFF <= N && size_of::<T>() <= N - OFF, "a word outside its lines") };
        // SAFETY: `from_mapping`'s contract covers these `N` bytes for `'m`, the assert above puts the word inside them and
        // aligned, and every bit pattern of `T` is valid.
        unsafe { &*(self.base.wrapping_add(OFF) as *const T) }
    }
}
