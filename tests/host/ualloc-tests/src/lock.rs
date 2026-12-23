// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_ualloc::lock::{Lock, Park, SPIN};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// A futex over one gate and bell, and counters of what the lock asked of it.
macro_rules! park {
    ($m:ident) => {
        mod $m {
            use super::*;
            pub static WAITS: AtomicUsize = AtomicUsize::new(0);
            pub static WAKES: AtomicUsize = AtomicUsize::new(0);
            pub static SPINS: AtomicUsize = AtomicUsize::new(0);
            static GATE: Mutex<()> = Mutex::new(());
            static BELL: Condvar = Condvar::new();
            pub struct P;
            impl Park for P {
                fn wait(word: &AtomicU32, expected: u32) {
                    WAITS.fetch_add(1, SeqCst);
                    let gate = GATE.lock().unwrap();
                    if word.load(SeqCst) == expected {
                        drop(BELL.wait_timeout(gate, Duration::from_secs(2)).unwrap());
                    }
                }
                fn wake(_: &AtomicU32) {
                    WAKES.fetch_add(1, SeqCst);
                    let _gate = GATE.lock().unwrap();
                    BELL.notify_all();
                }
                fn relax() {
                    SPINS.fetch_add(1, SeqCst);
                    std::hint::spin_loop();
                }
            }
        }
    };
}

fn until(mut done: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

park!(sleepers);
park!(handoff);
park!(alone);
park!(crowd);

#[test]
fn waiters_sleep_not_spin() {
    use sleepers::*;
    const N: usize = 4;
    let lock: Lock<P> = Lock::new();
    let held = lock.lock();
    let (slept, spun) = thread::scope(|s| {
        for _ in 0..N {
            s.spawn(|| drop(lock.lock()));
        }
        let slept = until(|| WAITS.load(SeqCst) >= N);
        let spun = SPINS.load(SeqCst);
        drop(held);
        (slept, spun)
    });
    assert!(slept, "the waiters never went to sleep");
    assert!(spun <= N * SPIN as usize, "{spun} spin steps for {N} waiters");
}

#[test]
fn unlock_wakes_a_sleeper() {
    use handoff::*;
    let lock: Lock<P> = Lock::new();
    let held = lock.lock();
    let (slept, woke) = thread::scope(|s| {
        s.spawn(|| drop(lock.lock()));
        let slept = until(|| WAITS.load(SeqCst) >= 1);
        drop(held);
        (slept, until(|| WAKES.load(SeqCst) >= 1))
    });
    assert!(slept, "the waiter never went to sleep");
    assert!(woke, "an unlock that found a sleeper woke nobody");
}

#[test]
fn uncontended_makes_no_calls() {
    use alone::*;
    let lock: Lock<P> = Lock::new();
    for _ in 0..1000 {
        drop(lock.lock());
    }
    assert_eq!((WAITS.load(SeqCst), WAKES.load(SeqCst), SPINS.load(SeqCst)), (0, 0, 0));
}

#[test]
fn one_holder_at_a_time() {
    use crowd::*;
    const N: usize = 4;
    const EACH: usize = 20_000;
    let lock: Lock<P> = Lock::new();
    let count = AtomicUsize::new(0);
    thread::scope(|s| {
        for _ in 0..N {
            s.spawn(|| {
                for _ in 0..EACH {
                    let _held = lock.lock();
                    let v = count.load(SeqCst);
                    count.store(v + 1, SeqCst);
                }
            });
        }
    });
    assert_eq!(count.load(SeqCst), N * EACH, "an update was lost");
}
