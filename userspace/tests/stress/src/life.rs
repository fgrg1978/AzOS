// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `life`: three parents at once start children of this image, which is larger than one exec read buffer, and reap
//! them in an order of their own. A child checks its arguments and the image it was read from; another ends while its
//! threads run; another is stopped, which may meet it anywhere between its spawn and its sleep.
//!
//! Canary: the kernel feature `exit-stale-hart-canary` (an exit goes on with the CPU it began on): the kernel stops.

use super::*;
use azos_abi::exit_note::ExitNote;

/// More than `EXEC_BOUNCE_KB`, in read-only data no two pages of which are equal.
const BULK_WORDS: usize = 160 * 1024 / 8;
static BULK: [u64; BULK_WORDS] = bulk();

const fn bulk() -> [u64; BULK_WORDS] {
    let mut w = [0; BULK_WORDS];
    let mut i = 0;
    while i < BULK_WORDS {
        w[i] = bulk_word(i);
        i += 1;
    }
    w
}

const fn bulk_word(i: usize) -> u64 {
    (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

const BATCH: usize = 3;
const WORDS_MAX: usize = 200;
/// The exit of a leaf that found its arguments or its image wrong; its codes stay below.
const LEAF_BAD: i32 = 200;

pub fn round(seeds: &mut Rng, ms: u64) -> bool {
    crowd([b"nest", b"nest", b"nest"], seeds, ms)
}

/// A leaf that ends with `code` after `ms`, given `len` bytes of argument chosen by `rng` and their sum.
pub fn start_leaf(rng: &mut Rng, code: i32, ms: u64, len: usize) -> Started {
    let mut text = [0u8; WORDS_MAX];
    let text = &mut text[..len.clamp(1, WORDS_MAX)];
    text.fill_with(|| b'!' + rng.below(94) as u8);
    start(b"leaf", &[
        decimal(code as u64, &mut [0; 20]), decimal(ms, &mut [0; 20]), decimal(plan::sum(text), &mut [0; 20]), text,
    ], None)
}

pub fn leaf() -> ! {
    if plan::sum(arg(5)) != num(4) || sys::argc() != 6 {
        say(b"FAIL life: arguments", &[(b"argc", sys::argc() as u64), (b"len", arg(5).len() as u64)]);
        sys::exit(LEAF_BAD)
    }
    for i in 0..BULK_WORDS {
        // SAFETY: an element of the static. Volatile: the compiler knows what it holds.
        let got = unsafe { (&raw const BULK[i]).read_volatile() };
        if got != bulk_word(i) {
            say(b"FAIL life: image", &[(b"word", i as u64), (b"got", got)]);
            sys::exit(LEAF_BAD)
        }
    }
    sys::sleep(num(3));
    sys::exit(num(2) as i32)
}

extern "C" fn turn(_z: u64, _top: u64, i: u64) -> ! {
    loop {
        ALIVE[i as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// End with `code` while two threads run.
pub fn spin(code: u64) -> ! {
    thread(0, turn, 2);
    thread(1, turn, 2);
    sys::sleep(1);
    sys::exit(code as i32)
}

pub fn stay() -> ! {
    loop {
        sys::sleep(HANG_MS);
    }
}

// covers: SYS_SPAWN_EX good
// covers: SYS_STOP good race
// covers: DOMAIN_WAIT good race
pub fn nest(seed: u64, ms: u64) -> ! {
    let mut rng = Rng::new(seed, 0);
    let end = now_ms() + ms;
    let mut books = Books::open();
    let (mut started, mut refused) = (0u64, 0u64);
    let stopped = ExitNote::Stopped { forced: true, reason: sys::StopReason::TEST }.code();
    while now_ms() < end {
        let mut kids: [Option<(Kid, i32)>; BATCH] = [None, None, None];
        for kid in kids.iter_mut().take(1 + rng.below(BATCH as u64) as usize) {
            let code = rng.below(LEAF_BAD as u64) as i32;
            let (child, want) = match rng.below(4) {
                0 => (start(b"spin", &[decimal(code as u64, &mut [0; 20])], None), code),
                1 => (start(b"stay", &[], None), stopped),
                _ => {
                    let (nap, len) = (rng.below(4), 1 + rng.below(WORDS_MAX as u64) as usize);
                    (start_leaf(&mut rng, code, nap, len), code)
                }
            };
            match child {
                Ok(c) => {
                    started += 1;
                    *kid = Some((c, want));
                }
                // The row's places and its memory have a limit, and three parents run into it.
                Err(_) => refused += 1,
            }
        }
        let first = rng.below(BATCH as u64) as usize;
        for i in 0..BATCH {
            let Some((child, want)) = &kids[(first + i) % BATCH] else { continue };
            if *want == stopped {
                match rng.below(3) {
                    0 => sys::sleep(rng.below(3)),
                    // It lives, so the list must show it: the look after the reap can see one that stays.
                    1 if !until(HANG_MS, || books.lists(child.id)) => bad(b"FAIL life: a live child is not listed", &[(b"id", u64::from(child.id))]),
                    _ => {}
                }
                if let Err(e) = sys::domain::stop(&child.task, sys::domain::Stop::force(sys::StopReason::TEST)) {
                    bad(b"FAIL life: stop", &[(b"rc", e.code() as u64)]);
                }
            }
            let got = reap(child, HANG_MS);
            if got != Some(*want) {
                bad(b"FAIL life: exit", &[(b"got", got.map_or(u64::MAX, |c| c as u32 as u64)), (b"want", *want as u32 as u64)]);
            }
            // A reaped child is off the list, and is reaped once.
            if books.lists(child.id) {
                bad(b"FAIL life: a reaped child is still listed", &[(b"id", u64::from(child.id))]);
            }
            if sys::domain::wait(child.task.as_ref(), 0).is_ok() {
                bad(b"FAIL life: reaped twice", &[]);
            }
        }
    }
    if started == 0 {
        bad(b"FAIL life: no child ever started", &[(b"refused", refused)]);
    }
    sys::exit(GOOD)
}
