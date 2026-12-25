// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A guard is `mmap` with `prot = 0`. The three calls of a block must come back adjacent, or the set is dropped.
//! A fault prints one line and takes a trap instruction, so the kernel kills the task.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::AtomicU32;

use azos_libsys as sys;

use crate::engine::{Config, Fault, Heap, SeedStatus, Stats, Sys};
use crate::lock::{Lock, Park};

pub struct NativeSys {
    /// None: never.
    probe: Option<fn() -> bool>,
}

const MAP_ATTEMPTS: usize = 4;
const NAP_NS: u64 = 1_000_000;

fn mmap(len: usize, prot: sys::mem::Prot) -> Option<usize> {
    sys::mem::map_anon(len, prot).ok().map(|p| p.as_ptr() as usize)
}

fn munmap(base: usize, len: usize) {
    if let Some(at) = core::ptr::NonNull::new(base as *mut u8) {
        // SAFETY: the heap returns an unused or newly mapped range.
        let _ = unsafe { sys::mem::unmap_anon(at, len) };
    }
}

impl Sys for NativeSys {
    fn page(&self) -> usize {
        sys::page_size()
    }

    fn map(&mut self, len: usize) -> Option<usize> {
        let page = self.page();
        for _ in 0..MAP_ATTEMPTS {
            let before = mmap(page, sys::mem::Prot::NONE);
            let body = mmap(len, sys::mem::Prot::READ_WRITE);
            let after = mmap(page, sys::mem::Prot::NONE);
            match (before, body, after) {
                (Some(g0), Some(b), Some(g1)) if b == g0 + page && g1 == b + len => return Some(b),
                (_, Some(b), _) => {
                    munmap(b, len);
                }
                _ => return None,
            }
        }
        None
    }

    fn unmap(&mut self, base: usize, len: usize) {
        // The guards hold no page; only the body is unmapped.
        munmap(base, len);
    }

    fn entropy(&mut self, out: &mut [u8]) -> SeedStatus {
        let draw = if CFG.seed_required {
            sys::rand::fill(out).map(|()| true)
        } else {
            sys::rand::fill_any(out)
        };
        match draw {
            Ok(true) => SeedStatus::Strong,
            Ok(false) => SeedStatus::Weak,
            Err(sys::rand::Error::Busy) => SeedStatus::Busy,
            Err(_) => SeedStatus::None,
        }
    }

    fn nap(&mut self) {
        // A futex nobody wakes: the lock's own call, so a program needs no other one for this.
        let _ = sys::futex::wait(&AtomicU32::new(0), 0, NAP_NS);
    }

    fn note(&mut self, msg: &[u8]) {
        sys::println(msg);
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
        sys::println(&line[..n]);
        trap()
    }
}

/// A trap instruction: the kernel kills the task and reports the fault.
#[cfg(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))]
fn trap() -> ! {
    // SAFETY: a trap instruction; the kernel ends the task.
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("ebreak", options(noreturn));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #0", options(noreturn));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("ud2", options(noreturn));
    }
}

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("ualloc: no trap instruction for this ISA (riscv64, aarch64, x86_64)");

const CFG: Config = Config {
    quarantine_bytes: azos_limits::USER_ALLOC_QUARANTINE_KB * 1024,
    block_bytes: azos_limits::USER_ALLOC_BLOCK_KB * 1024,
    randomize: azos_limits::USER_ALLOC_RANDOMIZE,
    poison: azos_limits::USER_ALLOC_POISON_FREED,
    seed_required: azos_limits::USER_ALLOC_SEED_REQUIRED,
};

type NativeHeap = Heap<NativeSys, { azos_limits::USER_ALLOC_MAX_MAPS }, { azos_limits::USER_ALLOC_QUARANTINE_SLOTS }>;

struct Futex;

impl Park for Futex {
    fn wait(word: &AtomicU32, expected: u32) {
        let _ = sys::futex::wait(word, expected, sys::futex::WAIT_FOREVER);
    }

    fn wake(word: &AtomicU32) {
        let _ = sys::futex::wake(word, 1);
    }
}

pub struct UserAlloc {
    lock: Lock<Futex>,
    heap: UnsafeCell<NativeHeap>,
}

// SAFETY: every access to `heap` holds `lock`.
unsafe impl Sync for UserAlloc {}

impl UserAlloc {
    pub const fn new() -> Self {
        UserAlloc { lock: Lock::new(), heap: UnsafeCell::new(Heap::new(NativeSys { probe: None }, CFG)) }
    }

    fn with<R>(&self, f: impl FnOnce(&mut NativeHeap) -> R) -> R {
        let _held = self.lock.lock();
        // SAFETY: the lock is held. A fault never returns, so a surviving thread never finds it locked.
        f(unsafe { &mut *self.heap.get() })
    }

    /// Null when the heap cannot satisfy the allocation.
    pub fn malloc(&self, size: usize, align: usize) -> *mut u8 {
        self.with(|h| h.alloc(size, align))
    }

    /// Anything but a chunk from [`malloc`](Self::malloc) is a fault.
    pub fn free(&self, p: *mut u8) {
        self.with(|h| h.free(p, None))
    }

    pub fn stats(&self) -> Stats {
        self.with(|h| h.stats())
    }

    /// Runs under the allocator lock, where a new block is about to be mapped, and must not allocate.
    pub fn watch_pressure(&self, probe: fn() -> bool) {
        self.with(|h| h.sys().probe = Some(probe));
    }
}

// SAFETY: blocks are at least `layout.size()` bytes, aligned to `layout.align()`, and distinct while live.
unsafe impl GlobalAlloc for UserAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.malloc(layout.size(), layout.align())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.with(|h| h.free(ptr, Some(layout.size())))
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = self.malloc(layout.size(), layout.align());
        if !p.is_null() {
            core::ptr::write_bytes(p, 0, layout.size());
        }
        p
    }
}
