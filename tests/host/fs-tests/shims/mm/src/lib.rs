// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Real page-backing module, exported as `pager` so the page cache resolves it.
#[path = "../../../../../../crates/core/mm/src/page_backing.rs"]
mod page_backing;

pub mod pager {
    pub use crate::page_backing::*;
}

/// What the kernel heap says is free: no limit, until the thread's test sets one.
pub mod kheap {
    use std::cell::Cell;

    std::thread_local!(static FREE: Cell<(usize, usize)> = const { Cell::new((usize::MAX, 0)) });

    pub fn free() -> usize {
        let (free, falls) = FREE.get();
        FREE.set((free - falls, falls));
        free
    }

    /// `falls`: bytes less at each question, as when somebody else takes them.
    pub fn set_free(bytes: usize, falls: usize) { FREE.set((bytes, falls)); }
}

pub mod cache {
    use core::marker::PhantomData;
    use core::sync::atomic::{AtomicBool, Ordering};

    pub struct Cache<T>(AtomicBool, PhantomData<fn() -> T>);

    impl<T> Cache<T> {
        pub const fn new() -> Self { Self(AtomicBool::new(false), PhantomData) }
        pub fn alloc(&self) -> *mut T { self.alloc_zeroed() }
        pub fn alloc_zeroed(&self) -> *mut T {
            // SAFETY: a non-zero-sized layout; the object is leaked on purpose.
            unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::new::<T>()).cast() }
        }
        pub fn preload(&self, _n: usize) -> bool { self.0.store(true, Ordering::Relaxed); true }
        pub fn is_sealed(&self) -> bool { self.0.load(Ordering::Relaxed) }
    }
}
