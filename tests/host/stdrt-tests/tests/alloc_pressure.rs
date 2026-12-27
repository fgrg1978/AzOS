// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The allocator behind `std`, over a system that counts what it maps.

#[expect(dead_code, reason = "the module is the real source file; the test drives part of it")]
#[path = "../../../../crates/core/stdrt/src/alloc.rs"]
mod alloc;

extern crate self as azos_rt_core;

pub mod page {
    pub fn size() -> usize {
        super::PAGE
    }
}

const PAGE: usize = 16384;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

mod config {
    pub const USER_ALLOC_BLOCK_KB: usize = 16;
    pub const USER_ALLOC_MAX_MAPS: usize = 16;
    pub const USER_ALLOC_POISON_FREED: bool = false;
    pub const USER_ALLOC_QUARANTINE_KB: usize = 1024;
    pub const USER_ALLOC_QUARANTINE_SLOTS: usize = 512;
    pub const USER_ALLOC_RANDOMIZE: bool = false;
    pub const USER_ALLOC_SEED_REQUIRED: bool = true;
    pub const USER_ALLOC_THREAD_CACHE_KB: usize = 0;
}

mod mem {
    use std::alloc::{alloc_zeroed, Layout};

    pub fn map(len: usize) -> Option<usize> {
        super::MAPS.fetch_add(1, super::Ordering::SeqCst);
        // SAFETY: the length is a block's, never zero.
        Some(unsafe { alloc_zeroed(Layout::from_size_align(len, super::PAGE).unwrap()) } as usize)
    }

    pub unsafe fn unmap(_: usize, _: usize) {}
}

mod rand {
    pub enum Error {
        Busy,
        Gone,
    }

    pub fn draw(out: &mut [u8], _: bool) -> Result<bool, Error> {
        match out.len() {
            0 => Err(Error::Gone),
            usize::MAX => Err(Error::Busy),
            _ => {
                out.fill(0x5a);
                Ok(true)
            }
        }
    }
}

mod futex {
    use std::sync::atomic::AtomicU32;

    pub fn wait(_: &AtomicU32, _: u32, _: Option<u64>) {
        std::thread::yield_now();
    }
}

mod native {
    /// The runtime's lock, as this test needs it: one holder at a time.
    pub struct Lock<T>(std::sync::Mutex<T>);

    impl<T> Lock<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }

        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}

mod thread {
    pub struct Me;

    impl Me {
        pub fn key_get(&self, _: usize) -> *mut u8 {
            core::ptr::null_mut()
        }

        pub fn key_set(&self, _: usize, _: *mut u8) -> bool {
            false
        }
    }

    pub fn me() -> Option<Me> {
        None
    }

    pub fn key_create(_: Option<unsafe extern "C" fn(*mut u8)>) -> Option<usize> {
        None
    }

    pub fn key_destroy(_: usize) {}
}

mod sys {
    pub fn trap() -> ! {
        panic!("the allocator reported a fault")
    }
}

mod start {
    pub enum Role {
        Log,
    }
}

mod console {
    pub fn write(_: super::start::Role, line: &[u8]) -> Result<usize, ()> {
        eprintln!("{}", String::from_utf8_lossy(line));
        Ok(line.len())
    }
}

static MAPS: AtomicUsize = AtomicUsize::new(0);
static SHORT: AtomicBool = AtomicBool::new(false);

/// Allocate until the class needs another block, free all of it, and say how many blocks the next allocation took.
fn blocks_after_free(size: usize) -> usize {
    let mut held = vec![alloc::malloc(size, 8)];
    let first = MAPS.load(Ordering::SeqCst);
    while MAPS.load(Ordering::SeqCst) == first {
        held.push(alloc::malloc(size, 8));
    }
    // Spend the block just taken as well, so that no chunk of the class is free.
    let per_block = held.len() - 1;
    held.extend((1..per_block).map(|_| alloc::malloc(size, 8)));
    let before = MAPS.load(Ordering::SeqCst);
    for p in held {
        // SAFETY: a block of `malloc(size, 8)`, given back once.
        unsafe { alloc::free(p, size) };
    }
    assert!(!alloc::malloc(size, 8).is_null());
    MAPS.load(Ordering::SeqCst) - before
}

/// **A `std` program short of memory reuses what it freed before it maps more.** Without a probe, or with one that says
/// no, the freed chunks stay in quarantine and a block is mapped.
#[test]
fn pressure_reuses_freed_chunks() {
    assert_eq!(blocks_after_free(1000), 1, "no probe");
    alloc::watch_pressure(|| SHORT.load(Ordering::SeqCst));
    assert_eq!(blocks_after_free(500), 1, "a probe that says no");
    SHORT.store(true, Ordering::SeqCst);
    assert_eq!(blocks_after_free(250), 0, "short of memory");
}
