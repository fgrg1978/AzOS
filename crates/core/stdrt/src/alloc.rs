// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `std::alloc::System` runs `azos_ualloc`'s engine over [`mem`](crate::mem) and the process generator, under a spin lock.
//! The `USER_ALLOC_*` knobs ([`config`](crate::config)) are the same ones `azos_ualloc::UserAlloc` uses.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use azos_ualloc::engine::{Config, Fault, Heap, SeedStatus, Sys};

use crate::{config, mem, rand, sys};

struct NativeSys;

impl Sys for NativeSys {
    const PAGE: usize = mem::PAGE_SIZE;

    fn map(&mut self, len: usize) -> Option<usize> {
        mem::map(len)
    }

    fn unmap(&mut self, base: usize, len: usize) {
        mem::unmap(base, len);
    }

    fn entropy(&mut self, out: &mut [u8]) -> SeedStatus {
        match rand::draw(out, CFG.seed_required) {
            Ok(true) => SeedStatus::Strong,
            Ok(false) => SeedStatus::Weak,
            Err(rand::Error::Busy) => SeedStatus::Busy,
            Err(_) => SeedStatus::None,
        }
    }

    fn note(&mut self, msg: &[u8]) {
        let _ = crate::console::write(crate::start::Role::Log, msg);
        let _ = crate::console::write(crate::start::Role::Log, b"\n");
    }

    fn fault(&mut self, kind: Fault, addr: usize) -> ! {
        let mut line = [0u8; 96];
        let mut n = 0;
        for part in [b"[ualloc] FAULT: ".as_slice(), kind.name().as_bytes(), b" at 0x".as_slice()] {
            line[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        for i in (0..16).rev() {
            let d = ((addr >> (4 * i)) & 0xf) as u8;
            line[n] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            n += 1;
        }
        self.note(&line[..n]);
        sys::trap()
    }
}

const CFG: Config = Config {
    quarantine_bytes: config::USER_ALLOC_QUARANTINE_KB * 1024,
    block_bytes: config::USER_ALLOC_BLOCK_KB * 1024,
    randomize: config::USER_ALLOC_RANDOMIZE,
    poison: config::USER_ALLOC_POISON_FREED,
    seed_required: config::USER_ALLOC_SEED_REQUIRED,
};

type NativeHeap = Heap<NativeSys, { config::USER_ALLOC_MAX_MAPS }, { config::USER_ALLOC_QUARANTINE_SLOTS }>;

struct Global {
    lock: AtomicBool,
    heap: UnsafeCell<NativeHeap>,
}

// SAFETY: every access to `heap` holds `lock`.
unsafe impl Sync for Global {}

static HEAP: Global = Global { lock: AtomicBool::new(false), heap: UnsafeCell::new(Heap::new(NativeSys, CFG)) };

fn with<R>(f: impl FnOnce(&mut NativeHeap) -> R) -> R {
    while HEAP.lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held. A fault never returns, so the lock is never left held for a thread that survives it.
    let r = f(unsafe { &mut *HEAP.heap.get() });
    HEAP.lock.store(false, Ordering::Release);
    r
}

/// `size` bytes at alignment `align`, not zeroed. Null on failure.
pub fn malloc(size: usize, align: usize) -> *mut u8 {
    with(|h| h.alloc(size, align))
}

/// Free a [`malloc`] block of the size it was given. Any other pointer or size is a recorded fault.
pub fn free(p: *mut u8, size: usize) {
    with(|h| h.free(p, Some(size)))
}
