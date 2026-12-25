// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

extern crate self as azos_libsys;
extern crate self as azos_limits;

use azos_abi::ushell::{StartSeedSlot, START_SEED_BYTES, START_SEED_STRONG};
use azos_abi::vdso::{VDSO_RNG_FLAGS_OFFSET, VDSO_RNG_GEN_OFFSET, VDSO_RNG_READY};
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::{Mutex, MutexGuard, OnceLock};
pub use azos_ualloc::{engine, lock};

#[expect(dead_code, reason = "the module is the real source file; the seed test drives part of it")]
#[path = "../../../../userspace/lib/ualloc/src/native.rs"]
mod native;
#[path = "../../../../crates/core/libsys/src/rand.rs"]
mod rand;
#[path = "../../../../crates/core/libsys/src/pure.rs"]
#[allow(dead_code, reason = "the test reads part of the shared file")]
mod pure;

/// The page below has this reader's layout.
fn vdso_layout_version() -> u32 {
    azos_abi::vdso::VDSO_LAYOUT_VERSION
}

const PAGE_SIZE: usize = 16384;
/// Another granule than the build host's, so a page size written in the source shows.
fn page_size() -> usize {
    PAGE_SIZE
}

const LARGE: usize = azos_ualloc::engine::MAX_SMALL + 1;
const USER_ALLOC_BLOCK_KB: usize = 16;
const USER_ALLOC_MAX_MAPS: usize = 16;
const USER_ALLOC_POISON_FREED: bool = false;
const USER_ALLOC_QUARANTINE_KB: usize = 0;
const USER_ALLOC_QUARANTINE_SLOTS: usize = 8;
const USER_ALLOC_RANDOMIZE: bool = true;
const USER_ALLOC_SEED_REQUIRED: bool = true;

#[repr(C)]
struct Page {
    prefix: [u8; VDSO_RNG_GEN_OFFSET],
    generation: AtomicU64,
    flags: AtomicU32,
}
const _: () = assert!(std::mem::offset_of!(Page, flags) == VDSO_RNG_FLAGS_OFFSET);

fn vdso_user_base() -> usize {
    static PAGE: Page = Page {
        prefix: [0; VDSO_RNG_GEN_OFFSET],
        generation: AtomicU64::new(1),
        flags: AtomicU32::new(VDSO_RNG_READY),
    };
    &PAGE as *const Page as usize
}

mod dev {
    pub mod key {
        pub const ENTROPY: u16 = 1;
    }
    pub mod outcome {
        pub const NOT_READY: u32 = 1;
    }
    pub fn lookup(_: u16, _: u32) -> Option<u32> {
        panic!("a strong startup seed must require no endpoint lookup")
    }
    pub fn entropy_read(_: u32, _: &mut [u8]) -> Result<(), u32> {
        panic!("a strong startup seed must require no IPC")
    }
}

mod mem {
    use std::ptr::NonNull;
    use std::sync::Mutex;

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct Prot(u8);
    impl Prot {
        pub const NONE: Self = Self(0);
        pub const READ_WRITE: Self = Self(3);
    }

    /// A bump arena: calls come back adjacent unless `gap` opens a page before the next body.
    pub struct Arena {
        base: usize,
        next: usize,
        pub gap: bool,
        pub maps: Vec<(usize, usize, Prot)>,
        pub unmaps: Vec<(usize, usize)>,
    }
    pub static ARENA: Mutex<Arena> = Mutex::new(Arena { base: 0, next: 0, gap: false, maps: Vec::new(), unmaps: Vec::new() });
    const BYTES: usize = 4 << 20;

    pub fn map_anon(len: usize, prot: Prot) -> Result<NonNull<u8>, ()> {
        let mut a = ARENA.lock().unwrap();
        if a.base == 0 {
            // SAFETY: non-zero size, power-of-two alignment.
            a.base = unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::from_size_align(BYTES, super::PAGE_SIZE).unwrap()) } as usize;
            a.next = a.base;
        }
        if prot == Prot::READ_WRITE && std::mem::take(&mut a.gap) {
            a.next += super::PAGE_SIZE;
        }
        let at = a.next;
        a.next += len;
        assert!(a.next <= a.base + BYTES, "arena exhausted");
        a.maps.push((at, len, prot));
        Ok(NonNull::new(at as *mut u8).unwrap())
    }

    pub unsafe fn unmap_anon(at: NonNull<u8>, len: usize) -> Result<(), ()> {
        ARENA.lock().unwrap().unmaps.push((at.as_ptr() as usize, len));
        Ok(())
    }
}

fn println(line: &[u8]) {
    panic!("{}", String::from_utf8_lossy(line))
}

mod futex {
    use std::sync::atomic::AtomicU32;
    use std::sync::Mutex;

    pub use azos_abi::invoke::WAIT_FOREVER;

    /// The timeout of every wait.
    pub static WAITS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

    pub fn wait(_: &AtomicU32, _: u32, timeout_ns: u64) -> Result<(), ()> {
        WAITS.lock().unwrap().push(timeout_ns);
        std::thread::yield_now();
        Ok(())
    }

    pub fn wake(_: &AtomicU32, _: u32) -> Result<u32, ()> {
        Ok(0)
    }
}

/// One heap per process, seeded once from a strong startup slot, as at native entry.
fn heap() -> (MutexGuard<'static, ()>, &'static native::UserAlloc) {
    static SERIAL: Mutex<()> = Mutex::new(());
    static HEAP: OnceLock<native::UserAlloc> = OnceLock::new();
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let heap = HEAP.get_or_init(|| {
        let mut slot = StartSeedSlot { bytes: [0x34; START_SEED_BYTES] };
        let word = &mut slot as *mut StartSeedSlot as usize | START_SEED_STRONG;
        // SAFETY: word tags this process's exclusively owned, aligned startup slot.
        unsafe { rand::init(word) };
        native::UserAlloc::new()
    });
    (serial, heap)
}

fn arena() -> MutexGuard<'static, mem::Arena> {
    mem::ARENA.lock().unwrap()
}

/// The last three maps are a guard, a body and a guard, back to back; returns the body.
fn guarded(maps: &[(usize, usize, mem::Prot)]) -> (usize, usize) {
    let [(g0, l0, p0), (b, len, pb), (g1, l1, p1)] = maps[maps.len() - 3..] else { unreachable!() };
    assert_eq!((p0, pb, p1), (mem::Prot::NONE, mem::Prot::READ_WRITE, mem::Prot::NONE), "{maps:x?}");
    assert_eq!((l0, l1), (PAGE_SIZE, PAGE_SIZE));
    assert_eq!((g0 + PAGE_SIZE, b + len), (b, g1), "the guards are not adjacent to the body");
    (b, len)
}

#[test]
fn spawn_seed_without_grant() {
    let (_serial, heap) = heap();
    assert!(!heap.malloc(48, 8).is_null());
    assert!(heap.stats().seeded);
}

static HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs under the heap's lock: keeps it until another thread waits for it.
fn hold_the_lock() -> bool {
    HELD.store(true, std::sync::atomic::Ordering::SeqCst);
    while futex::WAITS.lock().unwrap().is_empty() {
        std::thread::yield_now();
    }
    false
}

/// **A thread that waits for the heap's lock sleeps until the unlock wakes it.** The kernel takes a wait of 0 ns as one that does not wait.
/// Mutant `ualloc-lock-never-sleeps`: every waiter calls the kernel without end.
#[test]
fn lock_waiter_sleeps() {
    let (_serial, heap) = heap();
    futex::WAITS.lock().unwrap().clear();
    heap.watch_pressure(hold_the_lock);
    let waiter = std::thread::spawn(move || {
        while !HELD.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::yield_now();
        }
        heap.malloc(48, 8) as usize
    });
    // The first chunk of its class takes a block, which asks the pressure.
    assert!(!heap.malloc(2000, 8).is_null());
    heap.watch_pressure(|| false);
    assert_ne!(waiter.join().unwrap(), 0);
    let waits = futex::WAITS.lock().unwrap();
    assert!(waits.iter().all(|&t| t == futex::WAIT_FOREVER), "{waits:?}");
}

#[test]
fn large_maps_have_adjacent_guards() {
    let (_serial, heap) = heap();
    let p = heap.malloc(LARGE, 8) as usize;
    let (b, len) = guarded(&arena().maps);
    assert!(p >= b && p + LARGE <= b + len);

    // A set that comes back apart is dropped (its body unmapped) and mapped again.
    let (n, u) = {
        let mut a = arena();
        a.gap = true;
        (a.maps.len(), a.unmaps.len())
    };
    let q = heap.malloc(LARGE, 8) as usize;
    let a = arena();
    assert_eq!(a.maps.len() - n, 6, "{:x?}", &a.maps[n..]);
    let (apart, apart_len, _) = a.maps[n + 1];
    assert_eq!(a.unmaps[u..], [(apart, apart_len)]);
    let (b, len) = guarded(&a.maps);
    assert!(q >= b && q + LARGE <= b + len);
}
