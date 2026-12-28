// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `map`. `churn`: three threads map, write, protect, cut and unmap while the main thread has the kernel read the same
//! pages, so a walk meets every change. `late`: a thread stores through a page while another unmaps it, which must end it.
//! `file` is `filed.rs`. All run side by side: a frame given back while `late` still reaches it is a page `churn` finds written.
//!
//! Canary: the kernel feature `tlb-local-only` (an unmap invalidates its own CPU alone): `late` goes on storing.

use super::*;
use core::sync::atomic::{AtomicU64, AtomicUsize};
use sys::mem::Pages;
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

/// Never all ones in its low half, the value the probe waits on.
fn value(tag: u64, page: usize, i: usize) -> u64 {
    plan::mix(tag ^ page as u64 ^ (i as u64) << 56) & !1
}

/// The words looked at in page `k` of `map`, and the page's address.
fn words(map: &Pages, k: usize) -> (usize, impl Iterator<Item = &AtomicU64>) {
    let page = sys::page_size();
    let Some(all) = map.shared().and_then(|m| m.cells::<AtomicU64>(k * page, page / 8)) else {
        bad(b"FAIL no such page in the mapping", &[(b"at", map.base() as u64), (b"page", k as u64)])
    };
    (map.base() + k * page, all.iter().step_by(page / 8 / LOOKS))
}

fn write(tag: u64, map: &Pages, k: usize) {
    let (page, words) = words(map, k);
    for (i, w) in words.enumerate() {
        w.store(value(tag, page, i), Ordering::Relaxed);
    }
}

fn check(what: &[u8], map: &Pages, k: usize, want: impl Fn(usize, usize) -> u64) {
    let (page, words) = words(map, k);
    for (i, w) in words.enumerate() {
        let (got, want) = (w.load(Ordering::Relaxed), want(page, i));
        if got != want {
            bad(what, &[(b"page", page as u64), (b"word", i as u64), (b"got", got), (b"want", want)]);
        }
    }
}

/// `map` before page `k`, and from it on.
fn cut(mut map: Pages, k: usize) -> (Option<Pages>, Option<Pages>) {
    match map.split_off(k * sys::page_size()) {
        Some(rest) => (Some(map), Some(rest)),
        None if k == 0 => (None, Some(map)),
        None => (Some(map), None),
    }
}

fn unmap(map: Option<Pages>) {
    let Some(map) = map else { return };
    let (at, bytes) = (map.base() as u64, map.bytes() as u64);
    if let Err(e) = sys::mem::unmap_pages(map) {
        bad(b"FAIL unmap", &[(b"rc", e.code() as u64), (b"at", at), (b"bytes", bytes)]);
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
        let Ok(mut map) = sys::mem::pages(n * page, Prot::READ_WRITE) else {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            sys::yield_now();
            continue;
        };
        reach += n * page;
        MAPS.fetch_add(1, Ordering::Relaxed);
        SHOWN[me as usize].store(map.base() + rng.below(n as u64) as usize * page, Ordering::Release);
        for k in 0..n {
            check(b"FAIL a new page is not zero", &map, k, |_, _| 0);
            write(tag, &map, k);
        }
        let one = rng.below(n as u64) as usize;
        for prot in [Prot::READ, Prot::READ_WRITE] {
            if let Err(e) = sys::mem::protect_pages(&mut map, one * page, page, prot) {
                bad(b"FAIL protect", &[(b"rc", e.code() as u64), (b"page", (map.base() + one * page) as u64)]);
            }
            check(b"FAIL a page lost its bytes", &map, one, |page, i| value(tag, page, i));
        }
        if rng.below(4) == 0 {
            sys::yield_now();
        }
        // Cut one page out; what is left keeps its bytes.
        let (low, rest) = cut(map, one);
        let (one, high) = rest.map_or((None, None), |r| cut(r, 1));
        unmap(one);
        for left in [&low, &high].into_iter().flatten() {
            for k in 0..left.bytes() / page {
                check(b"FAIL a cut took bytes beside it", left, k, |page, i| value(tag, page, i));
            }
        }
        unmap(low);
        unmap(high);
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
    while now_ms() < end && STACKS.iter().any(|s| !s.is_free()) {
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
            unsafe { ((page as usize + i * (sys::page_size() / LOOKS)) as *mut u64).write_volatile(u64::MAX) };
        }
        STORES.fetch_add(1, Ordering::Release);
    }
}

// covers: SYS_MO_UNMAP race
pub fn late(seed: u64, ms: u64) -> ! {
    let mut rng = Rng::new(seed, 0);
    let Ok(map) = sys::mem::pages(sys::page_size(), Prot::READ_WRITE) else { bad(b"FAIL late: no page", &[]) };
    thread(0, hammer, map.base() as u64);
    if !until(HANG_MS, || STORES.load(Ordering::Acquire) > 1_000) {
        bad(b"FAIL late: the store thread does not run", &[]);
    }
    sys::sleep(rng.below(ms));
    if let Err(e) = sys::mem::unmap_pages(map) {
        bad(b"FAIL late: unmap", &[(b"rc", e.code() as u64)]);
    }
    let from = STORES.load(Ordering::Acquire);
    // One more store ends this process here.
    until(HANG_MS, || STORES.load(Ordering::Acquire) > from + 1_000);
    bad(b"FAIL late: alive after the unmap", &[(b"stores", STORES.load(Ordering::Acquire) - from)])
}
