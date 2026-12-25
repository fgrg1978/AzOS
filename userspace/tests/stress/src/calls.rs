// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `calls`. `serve`: a server thread takes calls from two client threads and ends, often with a call in service or
//! queued; the next one serves a new endpoint. `words`: two pairs of threads hand a futex word back and forth.
//!
//! Canary: boot argument `canary=ipc-no-peer-died` (a call in service of a dead server is never completed): a client hangs.

use super::*;
use core::sync::atomic::{AtomicU64, AtomicUsize};
use sys::call_error::IpcError;
use sys::targets::Endpoint;

const SERVER: usize = 0;
const CLIENTS: core::ops::Range<usize> = 1..3;
/// The caller asks the server to end after it answers.
const QUIT: u64 = u64::MAX;

static EP: AtomicUsize = AtomicUsize::new(0);
static OVER: AtomicU32 = AtomicU32::new(0);
static ANSWERED: AtomicU64 = AtomicU64::new(0);
static LEFT: AtomicU64 = AtomicU64::new(0);

pub fn round(seeds: &mut Rng, ms: u64) -> bool {
    crowd([b"serve", b"words", b"serve"], seeds, ms.min(1_500))
}

fn endpoint() -> Option<CapRef<'static, Endpoint>> {
    CapRef::from_raw(EP.load(Ordering::Acquire) as azos_abi::cap::HandleWord)
}

/// Answer `count` calls, take one more and end with it.
extern "C" fn server(_z: u64, _top: u64, count: u64) -> ! {
    let Ok(ep) = sys::ipc::create_endpoint() else { bad(b"FAIL calls: no endpoint", &[]) };
    EP.store(ep.into_raw() as usize, Ordering::Release);
    let mut done = 0;
    loop {
        let Some(call) = sys::ipc::accept() else { continue };
        if done >= count && call.words[0] != QUIT {
            sys::thread_exit(0);
        }
        // The client is a thread of this process: it lives, so its reply reaches it.
        if let Err(e) = sys::ipc::reply(call.handle, [plan::mix(call.words[0]), call.words[1], 0, 0]) {
            bad(b"FAIL calls: reply", &[(b"rc", e.code() as u64)]);
        }
        if call.words[0] == QUIT {
            sys::thread_exit(0);
        }
        done += 1;
    }
}

extern "C" fn client(_z: u64, _top: u64, me: u64) -> ! {
    let mut n = 0u64;
    while OVER.load(Ordering::Acquire) == 0 {
        let Some(ep) = endpoint() else {
            sys::yield_now();
            continue;
        };
        n += 1;
        let ask = me << 32 | n;
        match sys::ipc::call(ep, [ask, !ask, 0, 0]) {
            Ok(w) if (w[0], w[1]) == (plan::mix(ask), !ask) => ANSWERED.fetch_add(1, Ordering::Relaxed),
            Ok(w) => bad(b"FAIL calls: another call's answer", &[(b"ask", ask), (b"got", w[0])]),
            // Its server ended, or it named an endpoint that had.
            Err(_) => LEFT.fetch_add(1, Ordering::Relaxed),
        };
    }
    sys::thread_exit(0)
}

// covers: SYS_IPC_CALL race death
pub fn serve(seed: u64, ms: u64) -> ! {
    let mut rng = Rng::new(seed, 0);
    for i in CLIENTS {
        thread(i, client, i as u64);
    }
    let end = now_ms() + ms;
    let mut servers = 0u64;
    while now_ms() < end {
        thread(SERVER, server, rng.below(200));
        servers += 1;
        if !joined(SERVER, HANG_MS) {
            bad(b"FAIL calls: a server hangs", &[(b"servers", servers), (b"answered", ANSWERED.load(Ordering::Relaxed))]);
        }
        let old = EP.swap(0, Ordering::AcqRel);
        let _ = sys::caps::close(old as azos_abi::cap::HandleWord);
    }
    // One server that outlives the clients, so that none of them waits for a server that will not come.
    thread(SERVER, server, u64::MAX);
    OVER.store(1, Ordering::Release);
    for i in CLIENTS {
        if !joined(i, HANG_MS) {
            bad(b"FAIL calls: a caller of a dead server hangs", &[(b"servers", servers), (b"i", i as u64)]);
        }
    }
    if !until(HANG_MS, || endpoint().is_some()) {
        bad(b"FAIL calls: no last server", &[]);
    }
    let last: Result<_, IpcError> = endpoint().map_or(Err(IpcError::Refused), |ep| sys::ipc::call(ep, [QUIT, 0, 0, 0]));
    if last.is_err() || !joined(SERVER, HANG_MS) {
        bad(b"FAIL calls: the last server does not answer", &[]);
    }
    let (answered, left) = (ANSWERED.load(Ordering::Relaxed), LEFT.load(Ordering::Relaxed));
    if answered == 0 || left == 0 {
        bad(b"FAIL calls: one side of the race never ran", &[(b"answered", answered), (b"left", left), (b"servers", servers)]);
    }
    sys::exit(GOOD)
}

/// A word each pair hands over: even is one side's turn, odd the other's.
static TURN: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
/// Set beside the last turn; a turn stays below it.
const LAST: u32 = 1 << 31;

/// Take side `side` of pair `pair` until told to stop.
fn hand_over(pair: usize, side: u32, stop: impl Fn() -> bool) {
    let word = &TURN[pair];
    loop {
        let seen = word.load(Ordering::Acquire);
        if seen & LAST != 0 {
            return;
        }
        if seen & 1 != side {
            // The other side changes the word and then wakes: a wait that times out on a word it had changed lost that wake.
            let timed_out = sys::futex::wait(word, seen, HANG_MS / 2 * 1_000_000) == Err(sys::Status::TimedOut);
            if timed_out {
                bad(b"FAIL calls: a wake was lost", &[(b"pair", pair as u64), (b"turn", u64::from(seen)), (b"now", u64::from(word.load(Ordering::Acquire)))]);
            }
            continue;
        }
        let next = if stop() { seen | LAST } else { (seen + 1) & !LAST };
        word.store(next, Ordering::Release);
        let _ = sys::futex::wake(word, 1);
    }
}

extern "C" fn partner(_z: u64, _top: u64, arg: u64) -> ! {
    hand_over((arg >> 1) as usize, (arg & 1) as u32, || OVER.load(Ordering::Acquire) != 0);
    sys::thread_exit(0)
}

// covers: SYS_FUTEX_WAIT race
// covers: SYS_FUTEX_WAKE race
pub fn words(ms: u64) -> ! {
    for (i, arg) in [0b01, 0b10, 0b11].into_iter().enumerate() {
        thread(i, partner, arg);
    }
    let end = now_ms() + ms;
    hand_over(0, 0, || now_ms() >= end);
    OVER.store(1, Ordering::Release);
    for i in 0..THREADS {
        if !joined(i, HANG_MS) {
            bad(b"FAIL calls: a partner hangs", &[(b"i", i as u64)]);
        }
    }
    sys::exit(GOOD)
}
