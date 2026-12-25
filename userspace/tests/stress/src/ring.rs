// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `ring`. A ring is restricted while another thread runs its passes: what is refused after the answer stays refused,
//! and each entry completes once. Then one ring waits for children as they end while some of the waits are withdrawn: each
//! child's end comes out once, on the ring or by its handle.
//!
//! Canary: boot argument `canary=ring-child-end-silent` (an exit tells no ring): a wait never completes.

use super::*;
use core::sync::atomic::AtomicPtr;
use sys::ring::{self, Cqe, Ring};

const BATCH: usize = 12;
const KIDS: usize = 3;
const KID_CODE: i32 = 40;
const WITHDRAW: u64 = 100;

static SHARED: AtomicPtr<Ring<'static>> = AtomicPtr::new(core::ptr::null_mut());
static OVER: AtomicU32 = AtomicU32::new(0);

pub fn round(seeds: &mut Rng, ms: u64) -> bool {
    crowd([b"rings", b"rings"], seeds, ms)
}

/// Runs passes on whatever ring the main thread shows.
extern "C" fn passes(_z: u64, _top: u64, _arg: u64) -> ! {
    while OVER.load(Ordering::Acquire) == 0 {
        // SAFETY: null, or a ring the main thread keeps until this thread has ended. An enter only names its handle.
        if let Some(r) = unsafe { SHARED.load(Ordering::Acquire).as_ref() } {
            let _ = ring::enter(r);
        }
        sys::yield_now();
    }
    sys::thread_exit(0)
}

/// Completions of `r` until `n` came or patience ran out. `enter`: run passes meanwhile.
fn take(r: &Ring, n: usize, enter: bool, mut each: impl FnMut(Cqe)) -> bool {
    let mut got = 0;
    until(HANG_MS, || {
        if enter {
            let _ = ring::enter(r);
        }
        while let Some(c) = r.pop() {
            got += 1;
            each(c);
        }
        got >= n
    }) && got == n
}

// covers: SYS_RING_ENTER good race
// covers: QUEUE_RING_RESTRICT good
fn restriction(rng: &mut Rng) {
    let region = || sys::mem::create(1, sys::SHM_RW);
    let (Ok(mut r), Ok(mine), Ok(other)) = (ring::setup(), region(), region()) else { bad(b"FAIL ring: no ring", &[]) };
    let list = [mine.raw()];
    if let Err(e) = ring::restrict_to(&mut r, u64::MAX, &list) {
        bad(b"FAIL ring: no list", &[(b"rc", e.code() as u64)]);
    }
    OVER.store(0, Ordering::Release);
    SHARED.store((&raw mut r).cast(), Ordering::Release);
    thread(0, passes, 0);
    let mut timers = true;
    let cut = rng.below(8);
    for batch in 0..8 {
        if batch == cut {
            // `Full` while a pass of the other thread runs.
            let mut said = ring::restrict(&r, !(1 << ring::OP_TIMER));
            if !until(HANG_MS, || {
                if said == Err(sys::call_error::RingError::Full) {
                    said = ring::restrict(&r, !(1 << ring::OP_TIMER));
                }
                said.is_ok()
            }) {
                bad(b"FAIL ring: no restriction", &[]);
            }
            timers = false;
        }
        // The word is 0, so a wait that expects 1 completes at once.
        let kinds: [u64; BATCH] = core::array::from_fn(|_| rng.below(3));
        for (i, k) in kinds.iter().enumerate() {
            let queued = match k {
                0 => r.wait_word(mine.as_ref(), 0, 1, i as u64),
                1 => r.wait_word(other.as_ref(), 0, 1, i as u64),
                _ => r.timer(0, i as u64),
            };
            if !queued {
                bad(b"FAIL ring: no room", &[(b"i", i as u64)]);
            }
        }
        let mut seen = 0u32;
        let all = take(&r, BATCH, true, |c| {
            let i = c.tag() as usize;
            let kind = kinds.get(i).copied().unwrap_or(u64::MAX);
            let refused = kind == 1 || (kind == 2 && !timers);
            if i >= BATCH || seen & 1 << i != 0 || c.refused() != refused {
                bad(b"FAIL ring: completion", &[
                    (b"tag", c.tag()), (b"kind", kind), (b"timers", u64::from(timers)), (b"refused", u64::from(c.refused())),
                    (b"seen", u64::from(seen)),
                ]);
            }
            seen |= 1 << i;
        });
        if !all {
            bad(b"FAIL ring: entries lost", &[(b"seen", u64::from(seen))]);
        }
    }
    OVER.store(1, Ordering::Release);
    if !joined(0, HANG_MS) {
        bad(b"FAIL ring: the pass thread hangs", &[]);
    }
    SHARED.store(core::ptr::null_mut(), Ordering::Release);
    let _ = (sys::mem::release(mine), sys::mem::release(other));
}

// covers: SYS_RING_ENTER death
fn children(rng: &mut Rng) {
    let Ok(r) = ring::setup() else { bad(b"FAIL ring: no ring", &[]) };
    let kids: [_; KIDS] = core::array::from_fn(|i| {
        let nap = rng.below(12);
        life::start_leaf(rng, KID_CODE + i as i32, nap, 8).unwrap_or_else(|e| bad(b"FAIL ring: no child", &[(b"rc", e.code() as u64)]))
    });
    for (i, k) in kids.iter().enumerate() {
        if !r.wait_child(k.task.as_ref(), i as u64) {
            bad(b"FAIL ring: no room", &[(b"i", i as u64)]);
        }
    }
    let _ = ring::enter(&r);
    let withdrawn = rng.below(KIDS as u64 + 1);
    let mut due = KIDS;
    if withdrawn < KIDS as u64 {
        sys::sleep(rng.below(10));
        due += usize::from(r.cancel(withdrawn, WITHDRAW));
        let _ = ring::enter(&r);
    }
    let mut ended = [0u32; KIDS];
    let mut refused = [0u32; KIDS];
    // With a worker no pass is ours: the exit itself completes the wait.
    let all = take(&r, due, !azos_limits::IORING_WORKER, |c| {
        let i = c.tag() as usize;
        match (c.tag(), c.result()) {
            (WITHDRAW, _) => {}
            (t, Ok(code)) if t < KIDS as u64 && code == (KID_CODE + i as i32) as u32 => ended[i] += 1,
            (t, Err(_)) if t == withdrawn => refused[i] += 1,
            (t, _) => bad(b"FAIL ring: a child's end", &[(b"tag", t), (b"refused", u64::from(c.refused()))]),
        }
    });
    if !all {
        bad(b"FAIL ring: a child's end never came", &[(b"due", due as u64), (b"ended", u64::from(ended.iter().sum::<u32>()))]);
    }
    for (i, k) in kids.iter().enumerate() {
        // The one whose wait was withdrawn is still to be reaped; every other has been.
        let left = match reap_left(k, refused[i] == 1) {
            Some(code) => u32::from(code == KID_CODE + i as i32),
            None => 0,
        };
        if ended[i] + left != 1 || ended[i] + refused[i] != 1 {
            bad(b"FAIL ring: a child reaped not once", &[
                (b"i", i as u64), (b"ring", u64::from(ended[i])), (b"handle", u64::from(left)), (b"withdrawn", u64::from(refused[i])),
            ]);
        }
    }
}

fn reap_left(k: &Kid, waits: bool) -> Option<i32> {
    if waits { reap(k, HANG_MS) } else { sys::domain::wait(k.task.as_ref(), 0).ok().map(|n| n.code()) }
}

pub fn rings(seed: u64, ms: u64) -> ! {
    let mut rng = Rng::new(seed, 0);
    let end = now_ms() + ms;
    while now_ms() < end {
        restriction(&mut rng);
        children(&mut rng);
    }
    sys::exit(GOOD)
}
