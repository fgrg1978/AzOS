// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `map`, `file`: one thread maps two pages of a file side by side, writes them and gives both back at once, so the kernel
//! waits for the disk between the two; the other maps the same file meanwhile. When it is given an address the first
//! had, both stop, the main thread revokes the file, and that mapping must be gone.
//!
//! What must hold: a mapping shows the page of the file it was asked for, and none outlives the capability it was made through.

use super::*;
use azos_abi::invoke::NODE_MMAP;
use azos_abi::mem::{MapFlags, Prot};
use core::ptr::NonNull;
use core::sync::atomic::AtomicUsize;
use sys::caps::Revoked;

const NAME: &[u8] = sys::cstr!(b"STRESS.MAP");
const PAGES: u64 = 4;
/// Words looked at in a page.
const WORDS: usize = 8;

/// The capability the workers map through; 0 while they are to stop.
static FILE: AtomicUsize = AtomicUsize::new(0);
static OVER: AtomicU32 = AtomicU32::new(0);
/// Workers that have stopped, and the rounds they may start.
static PARKED: AtomicU32 = AtomicU32::new(0);
static ROUND: AtomicU32 = AtomicU32::new(0);
/// The upper address of the pair last given back, and the mapping that was made there since.
static UPPER: AtomicUsize = AtomicUsize::new(0);
static HELD: AtomicUsize = AtomicUsize::new(0);
static MAPS: AtomicU32 = AtomicU32::new(0);

/// Word `i` of page `p` of the file, the same in every run; never all ones in its low half, which the probe waits on.
fn mark(p: u64, i: usize) -> u64 {
    plan::mix(p << 8 | i as u64 | 1 << 32) & !1
}

/// Page `p` of the file, mapped, seen to be that page, and written with what it holds. `None`: refused, as a full table may.
fn map_page(file: usize, p: u64) -> Option<usize> {
    let page = sys::page_size();
    let at = sys::invoke_values::<NODE_MMAP>(file, [page as u64, p * page as u64, Prot::READ_WRITE.bits(), MapFlags::SHARED.bits()]).0;
    let at = usize::try_from(at).ok().filter(|a| *a != 0)?;
    MAPS.fetch_add(1, Ordering::Relaxed);
    for i in 0..WORDS {
        let word = (at + i * 8) as *mut u64;
        // SAFETY: inside the page just mapped, which this thread alone gives back.
        let got = unsafe { word.read_volatile() };
        if got != mark(p, i) {
            bad(b"FAIL file: another page is mapped", &[(b"at", at as u64), (b"page", p), (b"word", i as u64), (b"got", got), (b"want", mark(p, i))]);
        }
        // SAFETY: as above.
        unsafe { word.write_volatile(got) };
    }
    Some(at)
}

fn unmap(at: usize, bytes: usize) {
    let Some(p) = NonNull::new(at as *mut u8) else { return };
    // SAFETY: the worker returns its own unused buffer.
    if let Err(e) = unsafe { sys::mem::unmap_anon(p, bytes) } {
        bad(b"FAIL file: unmap", &[(b"rc", e.code() as u64), (b"at", at as u64)]);
    }
}

/// Stop until the main thread starts the round after `round`; `false` once there is none.
fn park(round: u32) -> bool {
    PARKED.fetch_add(1, Ordering::AcqRel);
    while ROUND.load(Ordering::Acquire) == round {
        sys::sleep(1);
    }
    OVER.load(Ordering::Acquire) == 0
}

extern "C" fn pairs(_z: u64, _top: u64, seed: u64) -> ! {
    let mut rng = Rng::new(seed, 1);
    let page = sys::page_size();
    loop {
        let round = ROUND.load(Ordering::Acquire);
        loop {
            let file = FILE.load(Ordering::Acquire);
            if file == 0 {
                break;
            }
            let two = [map_page(file, rng.below(PAGES)), map_page(file, rng.below(PAGES))];
            let (Some(a), Some(b)) = (two[0], two[1]) else {
                two.into_iter().flatten().for_each(|at| unmap(at, page));
                sys::yield_now();
                continue;
            };
            let (lower, upper) = (a.min(b), a.max(b));
            UPPER.store(upper, Ordering::Release);
            if lower + page == upper {
                unmap(lower, 2 * page);
            } else {
                unmap(lower, page);
                unmap(upper, page);
            }
        }
        if !park(round) {
            sys::thread_exit(0)
        }
    }
}

extern "C" fn singles(_z: u64, _top: u64, seed: u64) -> ! {
    let mut rng = Rng::new(seed, 2);
    let page = sys::page_size();
    loop {
        let round = ROUND.load(Ordering::Acquire);
        let mut kept = None;
        loop {
            let file = FILE.load(Ordering::Acquire);
            if file == 0 {
                break;
            }
            let Some(at) = map_page(file, rng.below(PAGES)) else {
                sys::yield_now();
                continue;
            };
            if at == UPPER.load(Ordering::Acquire) {
                HELD.store(at, Ordering::Release);
                FILE.store(0, Ordering::Release);
                kept = Some(at);
                break;
            }
            unmap(at, page);
        }
        let more = park(round);
        // The address is this process's until it gives it back, whether the capability still stands behind it or not.
        kept.into_iter().for_each(|at| unmap(at, page));
        if !more {
            sys::thread_exit(0)
        }
    }
}

/// The file with its marks: the same bytes in every run.
fn filled() -> Option<Cap<sys::targets::File>> {
    const CHUNK: usize = 512;
    let page = sys::page_size();
    let file = sys::fs::open_own(NAME, sys::OpenFlags::READ_WRITE | sys::OpenFlags::CREATE).ok()?;
    for p in 0..PAGES {
        for at in (0..page).step_by(CHUNK) {
            let mut bytes = [0u8; CHUNK];
            if at == 0 {
                for (i, w) in bytes.chunks_exact_mut(8).take(WORDS).enumerate() {
                    w.copy_from_slice(&mark(p, i).to_le_bytes());
                }
            }
            if sys::fs::write_at(file.as_ref(), p * page as u64 + at as u64, &bytes) != Ok(CHUNK) {
                return None;
            }
        }
    }
    Some(file)
}

pub fn file(seed: u64, ms: u64) -> ! {
    let Some(mut file) = filled() else { bad(b"FAIL file: no file to map", &[]) };
    FILE.store(file.raw(), Ordering::Release);
    thread(0, pairs, seed);
    thread(1, singles, seed);
    let end = now_ms() + ms;
    loop {
        // A round ends when an address was used again, or with the time.
        until(end.saturating_sub(now_ms()), || FILE.load(Ordering::Acquire) == 0);
        FILE.store(0, Ordering::Release);
        if !until(HANG_MS, || PARKED.load(Ordering::Acquire) == 2) {
            bad(b"FAIL file: a worker hangs", &[(b"parked", u64::from(PARKED.load(Ordering::Acquire)))]);
        }
        let held = HELD.swap(0, Ordering::AcqRel);
        if held != 0 {
            let mut said = sys::caps::revoke(&mut file);
            until(HANG_MS, || {
                if said == Ok(Revoked::Pending) {
                    said = sys::caps::revoke(&mut file);
                }
                said != Ok(Revoked::Pending)
            });
            if said != Ok(Revoked::Done) {
                bad(b"FAIL file: no revoke", &[]);
            }
            // The kernel reads the word for the wait: `Again` says it is there and holds something else.
            if sys::futex::wait(held, u32::MAX, 1_000) != Err(azos_abi::error::Status::Fault) {
                bad(b"FAIL file: a mapping outlives its capability", &[(b"at", held as u64)]);
            }
        }
        let over = now_ms() >= end;
        OVER.store(u32::from(over), Ordering::Release);
        PARKED.store(0, Ordering::Release);
        UPPER.store(0, Ordering::Release);
        FILE.store(if over { 0 } else { file.raw() }, Ordering::Release);
        ROUND.fetch_add(1, Ordering::AcqRel);
        if over {
            break;
        }
    }
    if !joined(0, HANG_MS) || !joined(1, HANG_MS) {
        bad(b"FAIL file: a worker does not end", &[]);
    }
    if MAPS.load(Ordering::Relaxed) == 0 {
        bad(b"FAIL file: nothing was mapped", &[]);
    }
    sys::exit(GOOD)
}
