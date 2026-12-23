// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{MASK_WORDS, NR_CPUS};

/// `W` words holding ids below `N` (all `W * 64` bits by default).
/// [`CpuMask`] also bounds ids by the configured CPU ceiling.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct CpuSet<const W: usize, const N: usize = { usize::MAX }>([u64; W]);

pub type CpuMask = CpuSet<MASK_WORDS, NR_CPUS>;

impl<const W: usize, const N: usize> CpuSet<W, N> {
    /// Number of ids the set can represent, excluding any padding bits.
    pub const CAPACITY: usize = if N == usize::MAX { W * 64 } else { N };
    const FITS: () = assert!(Self::CAPACITY <= W * 64, "N ids need N.div_ceil(64) words");

    pub const EMPTY: Self = {
        let () = Self::FITS;
        Self([0; W])
    };

    /// `n` is cut to the capacity of the set.
    pub const fn first_n(n: usize) -> Self {
        let () = Self::FITS;
        let n = if n > Self::CAPACITY { Self::CAPACITY } else { n };
        let mut w = [0u64; W];
        let mut i = 0;
        while i < W {
            let lo = i * 64;
            w[i] = if n >= lo + 64 {
                u64::MAX
            } else if n > lo {
                (1u64 << (n - lo)) - 1
            } else {
                0
            };
            i += 1;
        }
        Self(w)
    }

    /// Import words, discarding padding bits beyond the capacity.
    pub const fn from_words(mut words: [u64; W]) -> Self {
        let allowed = Self::first_n(Self::CAPACITY);
        let mut i = 0;
        while i < W {
            words[i] &= allowed.0[i];
            i += 1;
        }
        Self(words)
    }

    /// The set of `cpu` alone; empty past the capacity.
    pub const fn of(cpu: usize) -> Self {
        let mut m = Self::EMPTY;
        if cpu < Self::CAPACITY {
            m.0[cpu / 64] = 1 << (cpu % 64);
        }
        m
    }

    /// Bit `n` of `bits` is CPU `n`: a mask of an interface that names 64 CPUs. Ids past the capacity are dropped;
    /// [`low_word`](Self::low_word) tells the caller which were.
    pub const fn from_low(bits: u64) -> Self {
        let mut w = [0; W];
        w[0] = bits;
        Self::from_words(w)
    }

    /// CPUs 0 to 63, for an interface that names no others.
    pub const fn low_word(&self) -> u64 {
        self.0[0]
    }

    pub fn set(&mut self, cpu: usize) -> bool {
        if cpu >= Self::CAPACITY {
            return false;
        }
        self.0[cpu / 64] |= 1 << (cpu % 64);
        true
    }

    pub fn clear(&mut self, cpu: usize) {
        if cpu < Self::CAPACITY {
            self.0[cpu / 64] &= !(1 << (cpu % 64));
        }
    }

    #[inline]
    pub fn test(&self, cpu: usize) -> bool {
        cpu < Self::CAPACITY && self.0[cpu / 64] & (1 << (cpu % 64)) != 0
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }

    pub fn contains_all(&self, other: &Self) -> bool {
        self.0.iter().zip(other.0.iter()).all(|(a, b)| a & b == *b)
    }

    pub fn or_assign(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a |= *b;
        }
    }

    pub fn and_not(&self, other: &Self) -> Self {
        let mut result = *self;
        for (a, b) in result.0.iter_mut().zip(other.0.iter()) {
            *a &= !*b;
        }
        result
    }

    pub fn weight(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn first(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + w.trailing_zeros() as usize)
    }

    pub fn last(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .rev()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + 63 - w.leading_zeros() as usize)
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().copied().enumerate().flat_map(|(i, mut word)| {
            core::iter::from_fn(move || {
                if word == 0 {
                    return None;
                }
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                Some(i * 64 + bit)
            })
        })
    }

    pub fn words(&self) -> &[u64; W] {
        &self.0
    }
}

/// One hexadecimal number, the highest CPU first, a comma every 64 CPUs.
impl<const W: usize, const N: usize> core::fmt::Debug for CpuSet<W, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let top = self.0.iter().rposition(|w| *w != 0).unwrap_or(0);
        write!(f, "{:x}", self.0[top])?;
        self.0[..top].iter().rev().try_for_each(|w| write!(f, ",{w:016x}"))
    }
}

impl<const W: usize, const N: usize> Default for CpuSet<W, N> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<const W: usize, const N: usize> BitAndAssign for CpuSet<W, N> {
    #[inline]
    fn bitand_assign(&mut self, o: Self) {
        for (a, b) in self.0.iter_mut().zip(o.0) {
            *a &= b;
        }
    }
}

impl<const W: usize, const N: usize> BitOrAssign for CpuSet<W, N> {
    #[inline]
    fn bitor_assign(&mut self, o: Self) {
        self.or_assign(&o);
    }
}

impl<const W: usize, const N: usize> BitAnd for CpuSet<W, N> {
    type Output = Self;
    #[inline]
    fn bitand(mut self, o: Self) -> Self {
        self &= o;
        self
    }
}

impl<const W: usize, const N: usize> BitOr for CpuSet<W, N> {
    type Output = Self;
    #[inline]
    fn bitor(mut self, o: Self) -> Self {
        self |= o;
        self
    }
}

/// Every id of the set's capacity that is not in it.
impl<const W: usize, const N: usize> Not for CpuSet<W, N> {
    type Output = Self;
    #[inline]
    fn not(self) -> Self {
        Self::first_n(Self::CAPACITY).and_not(&self)
    }
}

#[repr(transparent)]
pub struct AtomicCpuSet<const W: usize, const N: usize = { usize::MAX }>([AtomicU64; W]);

pub type AtomicCpuMask = AtomicCpuSet<MASK_WORDS, NR_CPUS>;

impl<const W: usize, const N: usize> AtomicCpuSet<W, N> {
    pub const fn new() -> Self {
        let () = CpuSet::<W, N>::FITS;
        Self([const { AtomicU64::new(0) }; W])
    }

    pub fn set(&self, cpu: usize) -> bool {
        if cpu >= CpuSet::<W, N>::CAPACITY {
            return false;
        }
        self.0[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::AcqRel);
        true
    }

    pub fn clear(&self, cpu: usize) {
        if cpu < CpuSet::<W, N>::CAPACITY {
            self.0[cpu / 64].fetch_and(!(1 << (cpu % 64)), Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn test(&self, cpu: usize) -> bool {
        cpu < CpuSet::<W, N>::CAPACITY && self.0[cpu / 64].load(Ordering::Acquire) & (1 << (cpu % 64)) != 0
    }

    /// Word by word: not atomic across words.
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| w.load(Ordering::Acquire) == 0)
    }

    /// Word by word: not atomic across words.
    pub fn load(&self) -> CpuSet<W, N> {
        let mut m = CpuSet::<W, N>::EMPTY;
        for (d, s) in m.0.iter_mut().zip(self.0.iter()) {
            *d = s.load(Ordering::Acquire);
        }
        m
    }

    pub fn store(&self, m: &CpuSet<W, N>) {
        self.store_ordered(m, Ordering::Release);
    }

    /// Use when the caller provides ordering (or the set is diagnostic only).
    pub fn store_relaxed(&self, m: &CpuSet<W, N>) {
        self.store_ordered(m, Ordering::Relaxed);
    }

    fn store_ordered(&self, m: &CpuSet<W, N>, order: Ordering) {
        for (d, s) in self.0.iter().zip(m.0.iter()) {
            d.store(*s, order);
        }
    }
}

impl<const W: usize, const N: usize> Default for AtomicCpuSet<W, N> {
    fn default() -> Self {
        Self::new()
    }
}
