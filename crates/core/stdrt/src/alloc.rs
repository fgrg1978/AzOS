// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `std::alloc::System` runs `azos_ualloc`'s engine over [`mem`](crate::mem) and the process generator, under `azos_ualloc`'s lock (a short spin, then a futex sleep).
//! The `USER_ALLOC_*` knobs ([`config`](crate::config)) are the same ones `azos_ualloc::UserAlloc` uses.

use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use azos_ualloc::engine::{Config, Fault, Heap, SeedStatus, Sys};
use azos_ualloc::lock::{Lock, Park};
use azos_ualloc::tcache::{Shared, TCache};

use crate::{config, futex, mem, rand, sys, thread};

struct Sleep;

impl Park for Sleep {
    fn wait(word: &AtomicU32, expected: u32) {
        futex::wait(word, expected, None);
    }

    fn wake(word: &AtomicU32) {
        futex::wake(word, 1);
    }
}

struct NativeSys {
    probe: Option<fn() -> bool>,
}

impl Sys for NativeSys {
    fn page(&self) -> usize {
        azos_rt_core::page::size()
    }

    fn map(&mut self, len: usize) -> Option<usize> {
        mem::map(len)
    }

    fn unmap(&mut self, base: usize, len: usize) {
        // SAFETY: the allocator returns an unused block.
        unsafe { mem::unmap(base, len) };
    }

    fn entropy(&mut self, out: &mut [u8]) -> SeedStatus {
        match rand::draw(out, CFG.seed_required) {
            Ok(true) => SeedStatus::Strong,
            Ok(false) => SeedStatus::Weak,
            Err(rand::Error::Busy) => SeedStatus::Busy,
            Err(_) => SeedStatus::None,
        }
    }

    fn nap(&mut self) {
        futex::wait(&AtomicU32::new(0), 0, Some(1_000_000));
    }

    fn note(&mut self, msg: &[u8]) {
        let _ = crate::console::write(crate::start::Role::Log, msg);
        let _ = crate::console::write(crate::start::Role::Log, b"\n");
    }

    fn pressure(&mut self) -> bool {
        self.probe.is_some_and(|probe| probe())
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
    lock: Lock<Sleep>,
    heap: UnsafeCell<NativeHeap>,
}

// SAFETY: every access to `heap` holds `lock`.
unsafe impl Sync for Global {}

static HEAP: Global = Global { lock: Lock::new(), heap: UnsafeCell::new(Heap::new(NativeSys { probe: None }, CFG)) };

impl Shared<NativeSys, { config::USER_ALLOC_MAX_MAPS }, { config::USER_ALLOC_QUARANTINE_SLOTS }> for Global {
    fn locked<R>(&self, f: impl FnOnce(&mut NativeHeap) -> R) -> R {
        with(f)
    }
}

fn with<R>(f: impl FnOnce(&mut NativeHeap) -> R) -> R {
    let _held = HEAP.lock.lock();
    // SAFETY: the lock is held. A fault never returns, so the lock is never left held for a thread that survives it.
    f(unsafe { &mut *HEAP.heap.get() })
}

/// `probe` says whether the program is short of memory. It runs under the heap's lock, where a new block is about to be
/// mapped, and must not allocate. True gives quarantined chunks back to their free lists first.
pub fn watch_pressure(probe: fn() -> bool) {
    with(|h| h.sys().probe = Some(probe));
}

const CACHE_BYTES: usize = config::USER_ALLOC_THREAD_CACHE_KB * 1024;

/// The thread-local key under which each thread keeps its cache; 0 until the first use.
static CACHE_KEY: AtomicUsize = AtomicUsize::new(0);

fn cache_key() -> Option<usize> {
    let k = CACHE_KEY.load(Ordering::Acquire);
    if k != 0 {
        return Some(k);
    }
    let fresh = thread::key_create(Some(cache_exit))?;
    match CACHE_KEY.compare_exchange(0, fresh, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(fresh),
        Err(won) => {
            thread::key_destroy(fresh);
            Some(won)
        }
    }
}

/// The calling thread's cache, made on first use. `None` when the cache is off or cannot be had, and for a thread this layer did not start: it takes the shared heap's lock like any other call.
fn cache() -> Option<*mut TCache> {
    if CACHE_BYTES == 0 {
        return None;
    }
    let me = thread::me()?;
    let key = cache_key()?;
    let have = me.key_get(key) as *mut TCache;
    if !have.is_null() {
        return Some(have);
    }
    let fresh = malloc_shared(size_of::<TCache>(), align_of::<TCache>()) as *mut TCache;
    if fresh.is_null() {
        return None;
    }
    // SAFETY: a block of the right size and alignment, owned by this thread from here.
    unsafe { fresh.write(TCache::new(CACHE_BYTES)) };
    if !me.key_set(key, fresh as *mut u8) {
        // SAFETY: the block made above; no slot names it.
        unsafe { free_shared(fresh as *mut u8, size_of::<TCache>()) };
        return None;
    }
    Some(fresh)
}

/// Run `f` on the calling thread's cache.
fn with_cache<R>(f: impl FnOnce(&mut TCache) -> R) -> Option<R> {
    let c = cache()?;
    // SAFETY: only this thread holds the pointer, and it lives until `cache_exit` runs at thread exit.
    Some(f(unsafe { &mut *c }))
}

/// Thread exit: the cache goes back to the heap.
unsafe extern "C" fn cache_exit(p: *mut u8) {
    // SAFETY: `p` is the cache `cache` stored for this thread; the registry cleared the slot before calling.
    let c = unsafe { &mut *(p as *mut TCache) };
    c.flush(&HEAP);
    // SAFETY: `cache` made the block with this size, and the slot that named it is clear.
    unsafe { free_shared(p, size_of::<TCache>()) };
}

/// `size` bytes at alignment `align`, not zeroed. Null on failure.
pub fn malloc(size: usize, align: usize) -> *mut u8 {
    with_cache(|c| c.alloc(&HEAP, size, align)).unwrap_or_else(|| malloc_shared(size, align))
}

/// Free a [`malloc`] block. A pointer or a size the heap can tell is wrong is a recorded fault.
///
/// # Safety
/// `p` came from [`malloc`] or [`malloc_shared`] of `size` bytes, is freed once, and nothing uses the block any more.
pub unsafe fn free(p: *mut u8, size: usize) {
    if with_cache(|c| c.free(&HEAP, p, Some(size))).is_none() {
        // SAFETY: the caller's contract.
        unsafe { free_shared(p, size) };
    }
}

/// [`malloc`] straight on the shared heap, for what the thread cache itself needs.
pub fn malloc_shared(size: usize, align: usize) -> *mut u8 {
    with(|h| h.alloc(size, align))
}

/// [`free`] straight on the shared heap.
///
/// # Safety
/// As [`free`].
pub unsafe fn free_shared(p: *mut u8, size: usize) {
    with(|h| h.free(p, Some(size)))
}
