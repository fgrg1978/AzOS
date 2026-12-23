// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory ring 3 maps read-write and may rewrite while a pass runs: the data buffer and the registered buffers.

use super::*;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU8, AtomicUsize};

const WORD: usize = core::mem::size_of::<usize>();

/// Bytes the primitive has loaded from windows: a test counts what an entry reads.
#[cfg(test)]
pub(super) static LOADED: AtomicUsize = AtomicUsize::new(0);

/// A bounded run of shared bytes. No reference to them is ever made, which would promise that ring 3
/// does not write them: they enter and leave by copy, so what the kernel checked is what it uses.
///
/// `'p` is the pass whose claim, or the registration whose pin, keeps the memory mapped: a hook
/// cannot keep the window past its call.
#[derive(Clone, Copy)]
pub struct SharedWindow<'p> {
    base: *mut u8,
    len: usize,
    pass: PhantomData<&'p ()>,
}

impl<'p> SharedWindow<'p> {
    /// # Safety
    /// `base..base + len` is kernel-mapped memory, writable and mapped for all of `'p`, that nothing
    /// in the kernel holds a reference to.
    pub const unsafe fn new(base: *mut u8, len: usize) -> Self {
        Self { base, len, pass: PhantomData }
    }

    pub const fn len(self) -> usize {
        self.len
    }

    #[cfg(test)]
    pub(super) fn addr(self) -> usize {
        self.base as usize
    }

    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// `at..at + n` of the window, or `None` past its end. Ring 3 chose `at`: it is masked against
    /// Spectre v1 after the check, and `at == len` is a legal empty part.
    #[inline(always)]
    pub fn part(self, at: usize, n: usize) -> Option<Self> {
        match at.checked_add(n) {
            Some(end) if end <= self.len => {}
            _ => return None,
        }
        let at = azos_limits::nospec::array_index_nospec(at, self.len + 1);
        Some(Self { base: self.base.wrapping_add(at), len: n, pass: PhantomData })
    }

    /// The first bytes of the window into `dst`, as many as both hold; returns how many.
    pub fn copy_out(self, dst: &mut [u8]) -> usize {
        let n = self.len.min(dst.len());
        self.load(&mut dst[..n]);
        if cfg!(feature = "ioring-window-double-copy-canary") {
            self.load(&mut dst[..n]);
        }
        n
    }

    /// Unaligned head bytes, aligned words, tail bytes, each loaded once.
    fn load(self, dst: &mut [u8]) {
        let (src, n) = (self.base.cast_const(), dst.len());
        #[cfg(test)]
        LOADED.fetch_add(n, Ordering::Relaxed);
        let mut i = 0;
        // SAFETY: `copy_out` clamped `n` to the window, which `new`'s caller keeps mapped; the word
        // loads are aligned by the loop before them.
        unsafe {
            while i < n && (src as usize + i) % WORD != 0 {
                dst[i] = (*src.add(i).cast::<AtomicU8>()).load(Ordering::Relaxed);
                i += 1;
            }
            while n - i >= WORD {
                let w = (*src.add(i).cast::<AtomicUsize>()).load(Ordering::Relaxed);
                dst[i..i + WORD].copy_from_slice(&w.to_ne_bytes());
                i += WORD;
            }
            while i < n {
                dst[i] = (*src.add(i).cast::<AtomicU8>()).load(Ordering::Relaxed);
                i += 1;
            }
        }
    }

    /// `src` into the first bytes of the window, as many as both hold; returns how many.
    pub fn copy_in(self, src: &[u8]) -> usize {
        let (dst, n) = (self.base, self.len.min(src.len()));
        let mut i = 0;
        // SAFETY: as `load`, for stores.
        unsafe {
            while i < n && (dst as usize + i) % WORD != 0 {
                (*dst.add(i).cast::<AtomicU8>()).store(src[i], Ordering::Relaxed);
                i += 1;
            }
            while n - i >= WORD {
                let mut w = [0u8; WORD];
                w.copy_from_slice(&src[i..i + WORD]);
                (*dst.add(i).cast::<AtomicUsize>()).store(usize::from_ne_bytes(w), Ordering::Relaxed);
                i += WORD;
            }
            while i < n {
                (*dst.add(i).cast::<AtomicU8>()).store(src[i], Ordering::Relaxed);
                i += 1;
            }
        }
        n
    }
}

/// The caller's own buffer as a window, for a kernel caller of a hook that takes one.
impl<'p> From<&'p mut [u8]> for SharedWindow<'p> {
    fn from(buf: &'p mut [u8]) -> Self {
        Self { base: buf.as_mut_ptr(), len: buf.len(), pass: PhantomData }
    }
}

/// The data buffer of a ring's page.
///
/// # Safety
/// `ring` is the kernel address of the page of a ring claimed for all of `'p`.
#[inline(always)]
pub(super) unsafe fn data_window<'p>(ring: *mut IoRing) -> SharedWindow<'p> {
    SharedWindow::new(core::ptr::addr_of_mut!((*ring).data_buf).cast(), RING_DATA_BUF_SIZE)
}
