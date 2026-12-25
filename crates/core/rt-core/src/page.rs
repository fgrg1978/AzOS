// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The running kernel's page size, read once from the vDSO page at program start. No program carries a page size of its own, so one image runs on every granule.

use azos_abi::vdso::{page_word_ok, user_base, VDSO_LAYOUT, VDSO_LAYOUT_MINOR_PAGE_SIZE, VDSO_LAYOUT_VERSION_OFFSET, VDSO_PAGE_SIZE_OFFSET};
use azos_abi::version::Version;
use core::sync::atomic::{AtomicU32, Ordering};

/// Is the vDSO's page word one a program runs on: a layout that has the word (1.2, same major) and a page size in range?
pub fn page_word_valid(layout_word: u32, word: u32) -> bool {
    let required = Version::new(VDSO_LAYOUT.major, VDSO_LAYOUT_MINOR_PAGE_SIZE);
    Version::from_word(layout_word).serves(required).is_ok() && page_word_ok(word)
}

/// One process's page size; 0 until the first read.
pub struct PageSize(AtomicU32);

impl PageSize {
    #[allow(clippy::new_without_default, reason = "the one value is a static, which needs a const constructor")]
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// The size, taken from `read` (the layout word and the page word) the first time and kept. `None`, and nothing kept, when [`page_word_valid`] refuses them.
    #[inline]
    pub fn get(&self, read: impl FnOnce() -> (u32, u32)) -> Option<usize> {
        let kept = self.0.load(Ordering::Relaxed);
        if kept != 0 {
            return Some(kept as usize);
        }
        let (layout, word) = read();
        if !page_word_valid(layout, word) {
            return None;
        }
        let word = if cfg!(feature = "page-size-fixed-canary") { 4096 } else { word };
        // Threads that race here store the same word: the kernel writes it once, at boot.
        self.0.store(word, Ordering::Relaxed);
        Some(word as usize)
    }
}

static SIZE: PageSize = PageSize::new();

fn vdso_words() -> (u32, u32) {
    // SAFETY: both offsets are aligned words inside the vDSO page, which every user task has mapped: the syscall entries sit beside it.
    let word = |off: usize| unsafe { core::ptr::read_volatile((user_base() + off) as *const u32) };
    (word(VDSO_LAYOUT_VERSION_OFFSET), word(VDSO_PAGE_SIZE_OFFSET))
}

/// The page size every length and address a program rounds uses. The runtimes ask at start, before `main`, so a kernel that publishes no usable size stops the program there with a trap.
#[inline]
pub fn size() -> usize {
    match SIZE.get(vdso_words) {
        Some(n) => n,
        None => crate::trap::trap(),
    }
}
