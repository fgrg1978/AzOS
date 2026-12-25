// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `map`. `churn`: three threads map, write, protect, cut and unmap while the main thread has the kernel read the same
//! pages, so a walk meets every change. `late`: a thread stores through a page while another unmaps it, which must end it.
//! `file` is `filed.rs`. All run side by side: a frame given back while `late` still reaches it is a page `churn` finds written.
//!
//! Canary: the kernel feature `tlb-local-only` (an unmap invalidates its own CPU alone): `late` goes on storing.

use super::*;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize};
use sys::Prot;

/// Address space one worker takes in its life: an address comes back only after the quarantine, and each 2 MiB walked costs a table.
const REACH: usize = 4 << 20;
const MOST_PAGES: u64 = 24;
/// Words looked at in a page: enough to cross its cache lines, few enough to keep the race moving.
const LOOKS: usize = 8;

static SHOWN: [AtomicUsize; THREADS] = [const { AtomicUsize::new(0) }; THREADS];
static SEED: AtomicU64 = AtomicU64::new(0);
static OVER: AtomicU32 = AtomicU32::new(0);
static REFUSED: AtomicU32 = AtomicU32::new(0);
static MAPS: AtomicU32 = AtomicU32::new(0);

pub fn round(seeds: &mut Rng, ms: u64) -> bool {
    let ms = ms.min(1_000);
    let Ok(late) = start_timed(b"late", seeds.draw() >> 1, ms, None) else {
        say(b"FAIL no late child", &[]);
        return false;
    };
    let good = crowd([b"churn", b"churn", b"churn", b"file"], seeds, ms);
    let end = reap(&late, ms + PATIENCE_MS);
    let ended = end == Some(azos_abi::exit_note::code::FAULT_ACCESS);
    if !ended {
        say(b"FAIL a store went through an unmapped page", &[(b"exit", end.map_or(u64::MAX, |c| c as u32 as u64))]);
    }
    good && ended
}

fn word(page: usize, i: usize) -> *mut u64 {
    (page + i * (sys::page_size() / LOOKS)) as *mut u64
}

/// Never all ones in its low half, the value the probe waits on.
fn value(tag: u64, page: usize, i: usize) -> u64 {
    plan::mix(tag ^ page as u64 ^ (i as u64) << 56) & !1
}

/// # Safety
/// `page` is a writable mapping of this thread's.
unsafe fn write(tag: u64, page: usize) {
    for i in 0..LOOKS {
        // SAFETY: inside the page.
        unsafe { word(page, i).write_volatile(value(tag, page, i)) };
    }
}

/// # Safety
/// `page` is a readable mapping of this thread's.
unsafe fn check(what: &[u8], page: usize, want: impl Fn(usize) -> u64) {
    for i in 0..LOOKS {
        // SAFETY: inside the page.
        let got = unsafe { word(page, i).read_volatile() };
        if got != want(i) {
            bad(what, &[(b"page", page as u64), (b"word", i as u64), (b"got", got), (b"want", want(i))]);
        }
    }
}

// covers: DOMAIN_MPROTECT good
extern "C" fn worker(_z: u64, _top: u64, me: u64) -> ! {
    let mut rng = Rng::new(SEED.load(Ordering::Acquire), me);
    let page = sys::page_size();
    let mut reach = 0;
    while OVER.load(Ordering::Acquire) == 0 && reach < REACH {
        let n = 1 + rng.below(MOST_PAGES) as usize;
        let tag = rng.draw();
        let Ok(at) = sys::mem::map_anon(n * page, Prot::READ_WRITE) else {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            sys::yield_now();
            continue;
        };
        reach += n * page;
        MAPS.fetch_add(1, Ordering::Relaxed);
        let base = at.as_ptr() as usize;
        SHOWN[me as usize].store(base + rng.below(n as u64) as usize * page, Ordering::Release);
        for p in (0..n).map(|k| base + k * page) {
            // SAFETY: pages of the mapping just made.
            unsafe {
                check(b"FAIL a new page is not zero", p, |_| 0);
                write(tag, p);
            }
        }
        let one = base + rng.below(n as u64) as usize * page;
        let at_one = NonNull::new(one as *mut u8).unwrap_or(at);
        for prot in [Prot::READ, Prot::READ_WRITE] {
            // SAFETY: the worker owns the page and controls all accesses.
            if let Err(e) = unsafe { sys::mem::protect(at_one, page, prot) } {
                bad(b"FAIL protect", &[(b"rc", e.code() as u64), (b"page", one as u64)]);
            }
            // SAFETY: readable under both.
            unsafe { check(b"FAIL a page lost its bytes", one, |i| value(tag, one, i)) };
        }
        if rng.below(4) == 0 {
            sys::yield_now();
        }
        // Cut one page out; what is left keeps its bytes.
        let unmap = |from: usize, bytes: usize| {
            let Some(p) = NonNull::new(from as *mut u8).filter(|_| bytes != 0) else { return };
            // SAFETY: the worker returns its own unused range.
            if let Err(e) = unsafe { sys::mem::unmap_anon(p, bytes) } {
                bad(b"FAIL unmap", &[(b"rc", e.code() as u64), (b"at", from as u64), (b"bytes", bytes as u64)]);
            }
        };
        unmap(one, page);
        for p in (0..n).map(|k| base + k * page).filter(|p| *p != one) {
            // SAFETY: not the page cut out.
            unsafe { check(b"FAIL a cut took bytes beside it", p, |i| value(tag, p, i)) };
        }
        unmap(base, one - base);
        unmap(one + page, base + n * page - one - page);
    }
    sys::thread_exit(0)
}

pub fn churn(seed: u64, ms: u64) -> ! {
    SEED.store(seed, Ordering::Release);
    for i in 0..THREADS {
        thread(i, worker, i as u64);
    }
    let end = now_ms() + ms;
    let mut looks = 0u64;
    while now_ms() < end && ALIVE.iter().any(|a| a.load(Ordering::Acquire) != 0) {
        for at in SHOWN.iter().map(|s| s.load(Ordering::Acquire)).filter(|a| *a != 0) {
            // The kernel reads the word through the page tables the worker is changing. No word is all ones, so it either
            // differs or is not there; a wait that ends well was woken, and nobody wakes it.
            if sys::futex::wait(at, u32::MAX, 1_000).is_ok() {
                bad(b"FAIL the kernel read a word nobody wrote", &[(b"at", at as u64)]);
            }
            looks += 1;
        }
    }
    OVER.store(1, Ordering::Release);
    for i in 0..THREADS {
        if !joined(i, HANG_MS) {
            bad(b"FAIL a map worker hangs", &[(b"i", i as u64)]);
        }
    }
    let maps = MAPS.load(Ordering::Relaxed);
    if maps == 0 || looks == 0 {
        bad(b"FAIL nothing was mapped", &[(b"refused", u64::from(REFUSED.load(Ordering::Relaxed))), (b"looks", looks)]);
    }
    sys::exit(GOOD)
}

static STORES: AtomicU64 = AtomicU64::new(0);

extern "C" fn hammer(_z: u64, _top: u64, page: u64) -> ! {
    loop {
        for i in 0..LOOKS {
            // SAFETY: mapped until the main thread unmaps it, and the fault after that is what the phase looks for.
            unsafe { word(page as usize, i).write_volatile(u64::MAX) };
        }
        STORES.fetch_add(1, Ordering::Release);
    }
}

// covers: SYS_MO_UNMAP race
pub fn late(seed: u64, ms: u64) -> ! {
    let mut rng = Rng::new(seed, 0);
    let page = sys::page_size();
    let Ok(at) = sys::mem::map_anon(page, Prot::READ_WRITE) else { bad(b"FAIL late: no page", &[]) };
    thread(0, hammer, at.as_ptr() as u64);
    if !until(HANG_MS, || STORES.load(Ordering::Acquire) > 1_000) {
        bad(b"FAIL late: the store thread does not run", &[]);
    }
    sys::sleep(rng.below(ms));
    // SAFETY: the worker has finished with the page.
    if let Err(e) = unsafe { sys::mem::unmap_anon(at, page) } {
        bad(b"FAIL late: unmap", &[(b"rc", e.code() as u64)]);
    }
    let from = STORES.load(Ordering::Acquire);
    // One more store ends this process here.
    until(HANG_MS, || STORES.load(Ordering::Acquire) > from + 1_000);
    bad(b"FAIL late: alive after the unmap", &[(b"stores", STORES.load(Ordering::Acquire) - from)])
}
