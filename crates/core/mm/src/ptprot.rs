// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel-root page tables are write-protected (`pt-protection`). [`write`] opens a window, CAS, then closes it. A user root's kernel copy and device DMA are outside this. No key flips the word's page writable (`PT_PROTECTION_SOFT`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub trait Window {
    fn open(&self, va: usize) -> u64;
    fn close(&self, va: usize, saved: u64);
}

#[inline(always)]
pub fn write<W: Window>(w: &W, slot: &AtomicU64, expected: u64, new: u64) -> Result<u64, u64> {
    let va = slot as *const AtomicU64 as usize;
    let saved = w.open(if cfg!(feature = "ptprot-wrong-word-canary") { 0 } else { va });
    // Canary (`ptprot-store-outside-canary`): the store is made once the window is closed.
    if cfg!(feature = "ptprot-store-outside-canary") {
        w.close(va, saved);
        return slot.compare_exchange(expected, new, Ordering::AcqRel, Ordering::Acquire);
    }
    let r = slot.compare_exchange(expected, new, Ordering::AcqRel, Ordering::Acquire);
    w.close(va, saved);
    r
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Engaged {
    Locked { pages: usize },
    /// No key. `remote` flushes every CPU on close. Otherwise only the writing CPU is protected.
    SoftLocked { pages: usize, remote: bool },
    NoKey,
    /// Denying writes to the key did not take. The pool stays writable.
    LockFailed,
    /// A block mapping would not split, so nothing was locked.
    Untaggable,
}

static ENGAGED: AtomicBool = AtomicBool::new(false);
static KEYED: AtomicBool = AtomicBool::new(false);

pub fn engaged() -> bool {
    ENGAGED.load(Ordering::Acquire)
}

pub fn keyed() -> bool {
    KEYED.load(Ordering::Acquire)
}

pub(crate) fn mark_engaged(keyed: bool) {
    KEYED.store(keyed, Ordering::Release);
    ENGAGED.store(true, Ordering::Release);
}
