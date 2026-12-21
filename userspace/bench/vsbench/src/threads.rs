// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Thread lanes: create/join, ping-pong and a contended futex lock.
use crate::bench_core::{batch, Abi, Threads, N_THR};
use crate::{put_i, put_u, report, fail_line, SIDE};

#[repr(C, align(16))]
struct ThrStack([u8; 16 * 1024]);
/// Slots 0 and 1 are the thread lanes. `scale` uses slots 1..=3 (`SC_MAX - 1`).
static mut THR_STACKS: [ThrStack; 4] = [const { ThrStack([0; 16 * 1024]) }; 4];
pub(crate) static THR_CTID: [core::sync::atomic::AtomicU32; 4] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 4];
/// Main writes odds, the partner the next even. `u32::MAX` ends the partner.
static PP_WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub(crate) fn thr_stack_top(i: usize) -> usize {
    unsafe { (core::ptr::addr_of_mut!(THR_STACKS[i]) as usize) + 16 * 1024 }
}

extern "C" fn thr_exit_now<A: Threads>() -> ! {
    A::thread_exit()
}

extern "C" fn thr_partner<A: Threads>() -> ! {
    use core::sync::atomic::Ordering::{Acquire, Release};
    loop {
        let v = PP_WORD.load(Acquire);
        if v == u32::MAX {
            A::thread_exit();
        }
        if v & 1 == 1 {
            PP_WORD.store(v + 1, Release);
            A::futex_wake(&PP_WORD, 1);
        } else {
            A::futex_wait(&PP_WORD, v);
        }
    }
}

/// Wait until slot `i`'s exit cleared its word.
pub(crate) fn thr_join<A: Threads>(i: usize) {
    loop {
        let v = THR_CTID[i].load(core::sync::atomic::Ordering::Acquire);
        if v == 0 {
            return;
        }
        A::join_wait(&THR_CTID[i], v);
    }
}

/// `thread create+join`: an exit-at-once thread, joined on its cleared word (`pthread_create` + `pthread_join` without the C library's stack mapping). `futex wake+wait rt`: one futex round trip, two calls and two switches per side.
pub(crate) fn thread_lanes<A: Abi + Threads>(abi: &A, floor_ns: u64) {
    use core::sync::atomic::Ordering::{Acquire, Release};
    let mut err = 0i64;
    let t_cj = batch(N_THR, || {
        let r = A::thread_spawn(thr_exit_now::<A>, thr_stack_top(0), &THR_CTID[0]);
        if r <= 0 { err = r; return; }
        thr_join::<A>(0);
    });
    if err != 0 {
        abi.write(b"[VSBENCH] thread create+join: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"thread create+join", t_cj, N_THR, floor_ns);
    }
    PP_WORD.store(0, Release);
    let r = A::thread_spawn(thr_partner::<A>, thr_stack_top(1), &THR_CTID[1]);
    if r <= 0 {
        abi.write(b"[VSBENCH] futex wake+wait rt: FAIL rc=");
        put_i(abi, r);
        abi.write(b"\n");
        return;
    }
    let mut next = 1u32;
    let t_pp = batch(N_THR, || {
        PP_WORD.store(next, Release);
        A::futex_wake(&PP_WORD, 1);
        loop {
            let v = PP_WORD.load(Acquire);
            if v == next + 1 { break; }
            A::futex_wait(&PP_WORD, v);
        }
        next += 2;
    });
    PP_WORD.store(u32::MAX, Release);
    A::futex_wake(&PP_WORD, 1);
    thr_join::<A>(1);
    report(abi, b"futex wake+wait rt", t_pp, N_THR, floor_ns);
    lock_contended_lane::<A>(abi, floor_ns);
}

/// 0 free, 1 held, 2 held with waiters. Drepper's three-state futex mutex, what glibc and musl `pthread_mutex_lock` reduce to.
static LK_WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Critical section increments this by load, yield, store. A lost update means the lock did not exclude.
static LK_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Futex waits inside `lk_lock`, both threads. The contention counter.
static LK_WAITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LK_WAKES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// 0 until the main thread opens the window.
static LK_GO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn lk_lock<A: Threads>() {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    if LK_WORD.compare_exchange(0, 1, Acquire, Relaxed).is_ok() { return; }
    let mut c = LK_WORD.swap(2, Acquire);
    while c != 0 {
        A::futex_wait(&LK_WORD, 2);
        // The canary (`lock-canary`): the contention counter is never bumped, so the lane must refuse its number as "never contended".
        #[cfg(not(feature = "lock-canary"))]
        LK_WAITS.fetch_add(1, Relaxed);
        c = LK_WORD.swap(2, Acquire);
    }
}

fn lk_unlock<A: Threads>() {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    if LK_WORD.swap(0, Release) == 2 {
        LK_WAKES.fetch_add(1, Relaxed);
        A::futex_wake(&LK_WORD, 1);
    }
}

/// 1 while that thread (0 main, 1 partner) still has acquisitions.
static LK_ACTIVE: [core::sync::atomic::AtomicU32; 2] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 2];
/// Yields taken while holding the lock, both threads.
static LK_YIELDS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Yield while holding until the other thread has marked the word 2, or has no acquisitions left. Contends the lane on one hart without depending on `sched_yield` of a new thread.
fn lk_hold<A: Threads>(me: usize) {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    while LK_WORD.load(Acquire) != 2 && LK_ACTIVE[1 - me].load(Acquire) != 0 {
        LK_YIELDS.fetch_add(1, Relaxed);
        A::thread_yield();
    }
}

/// `n` acquisitions, each holding across a load and a store of [`LK_COUNT`] until the other thread is queued ([`lk_hold`]).
fn lk_work<A: Threads>(me: usize, n: u64) {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    for _ in 0..n {
        lk_lock::<A>();
        let v = LK_COUNT.load(Relaxed);
        lk_hold::<A>(me);
        LK_COUNT.store(v + 1, Relaxed);
        lk_unlock::<A>();
    }
    LK_ACTIVE[me].store(0, Release);
}

extern "C" fn lk_partner<A: Threads>() -> ! {
    use core::sync::atomic::Ordering::Acquire;
    while LK_GO.load(Acquire) == 0 {
        A::futex_wait(&LK_GO, 0);
    }
    lk_work::<A>(1, N_THR);
    A::thread_exit()
}

/// `lock-contended`: two threads, [`N_THR`] acquisitions each, holder waits until the other is queued ([`lk_hold`]). At `-smp 1` that is one contended round per two acquisitions (measured: 200 waits, 201 wakes over 399): the CAS fails and the thread sleeps, the release wakes it, and the woken thread takes the free lock. The number is the window over `2 * N_THR - 1` acquisitions (waits, wakes, yields, switches).
/// The first acquisition is outside the window. The main thread holds until the partner has run into the lock, so a new thread's first-run delay is excluded (Linux CFS places it a slice ahead, and `sched_yield` will not pick it until that slice is burnt). Refused when waits stay 0 or [`LK_COUNT`] lost an update. Waits, wakes, yields and switches are printed.
fn lock_contended_lane<A: Abi + Threads>(abi: &A, floor_ns: u64) {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    LK_WORD.store(0, Release);
    LK_COUNT.store(0, Release);
    LK_WAITS.store(0, Release);
    LK_WAKES.store(0, Release);
    LK_YIELDS.store(0, Release);
    LK_GO.store(0, Release);
    LK_ACTIVE[0].store(1, Release);
    LK_ACTIVE[1].store(1, Release);
    let r = A::thread_spawn(lk_partner::<A>, thr_stack_top(1), &THR_CTID[1]);
    if r <= 0 {
        fail_line(abi, b"lock-contended spawn", r);
        return;
    }
    // Outside the window: first-run delay of the new thread.
    lk_lock::<A>();
    LK_GO.store(1, Release);
    A::futex_wake(&LK_GO, 1);
    lk_hold::<A>(0);
    LK_COUNT.store(LK_COUNT.load(Relaxed) + 1, Relaxed);
    let (w0, k0, y0) = (LK_WAITS.load(Relaxed), LK_WAKES.load(Relaxed), LK_YIELDS.load(Relaxed));
    let sw0 = abi.ctx_switches();
    let t = batch(1, || {
        lk_unlock::<A>();
        lk_work::<A>(0, N_THR - 1);
        thr_join::<A>(1);
    });
    let sw1 = abi.ctx_switches();
    let n = 2 * N_THR - 1;
    let count = LK_COUNT.load(Relaxed);
    let waits = LK_WAITS.load(Relaxed) - w0;
    let wakes = LK_WAKES.load(Relaxed) - k0;
    let yields = LK_YIELDS.load(Relaxed) - y0;
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" lock-contended: waits=");
    put_u(abi, waits as u64);
    abi.write(b" wakes=");
    put_u(abi, wakes as u64);
    abi.write(b" yields=");
    put_u(abi, yields as u64);
    if let (Some((v0, i0)), Some((v1, i1))) = (sw0, sw1) {
        abi.write(b" switches=");
        put_u(abi, (v1 - v0) + (i1 - i0));
    }
    abi.write(b" over ");
    put_u(abi, n);
    abi.write(b" acquisitions (first-run yields outside: ");
    put_u(abi, y0 as u64);
    abi.write(b")\n");
    if count as u64 != 2 * N_THR {
        fail_line(abi, b"lock-contended lost an update (the lock did not exclude)", count as i64);
    } else if waits == 0 {
        fail_line(abi, b"lock-contended was never contended", 0);
    } else {
        report(abi, b"lock-contended", t, n, floor_ns);
    }
}
