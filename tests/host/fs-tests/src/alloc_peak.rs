// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The largest single heap allocation each test thread has made since its last [`reset`]: what a test reads to show that a call never took a buffer the size of the file it works on. Also what the thread holds, the most it held, and one size of block to refuse.

#![cfg(test)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

std::thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    /// Bytes taken less bytes given back, and the most that was since the last [`reset`].
    static HELD: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
    static REFUSED: Cell<usize> = const { Cell::new(0) };
}

fn held_by(more: isize) {
    let _ = HELD.try_with(|h| {
        let now = h.get().0 + more;
        h.set((now, h.get().1.max(now)));
    });
}

fn refused(size: usize) -> bool {
    REFUSED.try_with(|r| r.get() == size).unwrap_or(false)
}

struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: every call is `System`'s; the counter is a thread-local `Cell`.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refused(layout.size()) { return std::ptr::null_mut(); }
        let _ = LARGEST.try_with(|l| l.set(l.get().max(layout.size())));
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() { held_by(layout.size() as isize); }
        block
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        held_by(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = LARGEST.try_with(|l| l.set(l.get().max(new_size)));
        let block = unsafe { System.realloc(ptr, layout, new_size) };
        if !block.is_null() { held_by(new_size as isize - layout.size() as isize); }
        block
    }
}

pub fn reset() {
    LARGEST.with(|l| l.set(0));
    HELD.with(|h| h.set((h.get().0, h.get().0)));
}

/// Bytes this thread holds.
pub fn held() -> isize {
    HELD.with(|h| h.get().0)
}

/// The most bytes this thread held since the last [`reset`].
pub fn most_held() -> isize {
    HELD.with(|h| h.get().1)
}

/// `f` with every allocation of exactly `size` bytes refused.
pub fn refusing<R>(size: usize, f: impl FnOnce() -> R) -> R {
    struct Again;
    impl Drop for Again {
        fn drop(&mut self) { REFUSED.with(|r| r.set(0)); }
    }
    let _again = Again;
    REFUSED.with(|r| r.set(size));
    f()
}

pub fn largest() -> usize {
    LARGEST.with(|l| l.get())
}
