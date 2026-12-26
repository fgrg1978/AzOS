// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lock of native programs, as shipped, over a model of the calls it makes.

#[path = "../../../../crates/core/libsys/src/lock.rs"]
pub mod lock;

/// Calls the lock of this thread made: waits, wakes, sleeps.
pub fn calls() -> [u32; 3] {
    CALLS.with(|c| c.take())
}

type Hook = std::cell::RefCell<Option<Box<dyn FnMut() -> Result<(), azos_abi::error::Status>>>>;
std::thread_local! {
    static CALLS: std::cell::Cell<[u32; 3]> = const { std::cell::Cell::new([0; 3]) };
    /// What runs while this thread sleeps on a word, and while it rests.
    static ASLEEP: Hook = const { std::cell::RefCell::new(None) };
    static RESTING: Hook = const { std::cell::RefCell::new(None) };
}

/// Calls after which a waiter that never gave the CPU to the holder is told so.
const LIVELOCK: u32 = 1_000;

fn count(which: usize) {
    let n = CALLS.with(|c| {
        let mut n = c.get();
        n[which] += 1;
        c.set(n);
        n
    });
    // Said once, by the wait: the guard a failed test leaves is dropped with the thread, and a panic there ends the whole run.
    assert!(which != 0 || n[0] < LIVELOCK, "livelock: the holder never ran");
}

/// The hook of this thread, if it set one.
fn hooked(at: &'static std::thread::LocalKey<Hook>) -> Option<Result<(), azos_abi::error::Status>> {
    let mut f = at.with(|h| h.borrow_mut().take())?;
    let r = f();
    at.with(|h| *h.borrow_mut() = Some(f));
    Some(r)
}

pub mod futex {
    use super::{count, hooked, ASLEEP};
    use azos_abi::error::Status;
    pub use azos_rt_core::futex::WAIT_FOREVER;
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
    use std::sync::{Condvar, Mutex};

    static GATE: Mutex<()> = Mutex::new(());
    static BELL: Condvar = Condvar::new();

    /// The kernel's rule: a wait of 0 ns does not sleep.
    pub fn wait(word: &AtomicU32, expected: u32, timeout_ns: u64) -> Result<(), Status> {
        count(0);
        if timeout_ns == 0 {
            return Err(Status::TimedOut);
        }
        if let Some(r) = hooked(&ASLEEP) {
            return r;
        }
        let gate = GATE.lock().unwrap();
        if word.load(SeqCst) != expected {
            return Err(Status::Again);
        }
        drop(BELL.wait_timeout(gate, std::time::Duration::from_secs(5)).unwrap());
        Ok(())
    }

    pub fn wake(_: &AtomicU32, n: u32) -> Result<u32, Status> {
        count(1);
        let _gate = GATE.lock().unwrap();
        BELL.notify_all();
        Ok(n)
    }
}

fn sleep(_ms: u64) {
    count(2);
    let _ = hooked(&RESTING);
}

#[cfg(test)]
mod tests {
    use super::lock::{Claim, Lock};
    use super::{calls, ASLEEP, RESTING};
    use azos_abi::error::Status;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Four threads doing a read, a yield and a write lose no update.
    #[test]
    fn one_holder_at_a_time() {
        static L: Lock<u64> = Lock::new(0);
        const ROUNDS: u64 = 200;
        let ts: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..ROUNDS {
                        let mut g = L.lock();
                        let v = *g;
                        std::thread::yield_now();
                        *g = v + 1;
                        drop(g);
                        calls();
                    }
                })
            })
            .collect();
        for t in ts {
            t.join().unwrap();
        }
        assert_eq!(*L.lock(), 4 * ROUNDS, "two holders at once lost an update");
    }

    /// The reference a leaked guard returns stays the only one, and a later `lock` does not get in.
    #[test]
    fn leaked_guard_keeps_the_lock() {
        static L: Lock<u32> = Lock::new(7);
        static GOT: AtomicBool = AtomicBool::new(false);
        let v: &'static mut u32 = L.lock().leak();
        *v += 1;
        // The contender never returns; the process ends with it parked.
        std::thread::spawn(|| {
            let _g = L.lock();
            GOT.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!GOT.load(Ordering::SeqCst), "a lock was taken after its guard was leaked");
        assert_eq!(*v, 8);
    }

    /// Strict priority on one CPU: a less urgent holder runs only while the waiter sleeps. The waiter sleeps once, the unlock wakes it, and its own unlock wakes whoever slept beside it.
    /// Mutant `user-lock-never-sleeps`.
    #[test]
    fn strict_priority_holder_runs() {
        static L: Lock<u32> = Lock::new(0);
        calls();
        let mut held = Some(L.lock());
        ASLEEP.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                drop(held.take());
                Ok(())
            }))
        });
        drop(L.lock());
        ASLEEP.with(|h| h.borrow_mut().take());
        assert_eq!(calls(), [1, 2, 0]);
    }

    /// A thread asked to stop gets every futex wait back at once: it rests between two tries, and the holder runs then.
    /// Mutant `user-lock-stopped-spins`.
    #[test]
    fn stopped_waiter_rests() {
        static L: Lock<u32> = Lock::new(0);
        calls();
        let mut held = Some(L.lock());
        ASLEEP.with(|h| *h.borrow_mut() = Some(Box::new(|| -> Result<(), Status> { Err(Status::Interrupted) })));
        RESTING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                drop(held.take());
                Ok(())
            }))
        });
        drop(L.lock());
        ASLEEP.with(|h| h.borrow_mut().take());
        RESTING.with(|h| h.borrow_mut().take());
        assert_eq!(calls(), [1, 2, 1]);
    }

    /// A thread that unwinds inside the critical section opens the lock: the others do not wait for it.
    #[test]
    fn unwind_opens_the_lock() {
        static L: Lock<u32> = Lock::new(0);
        let died = std::panic::catch_unwind(|| {
            let _held = L.lock();
            panic!("the holder died");
        });
        assert!(died.is_err());
        ASLEEP.with(|h| *h.borrow_mut() = Some(Box::new(|| -> Result<(), Status> { panic!("the lock is still held") })));
        assert_eq!(*L.lock(), 0);
    }

    /// Mutant `user-lock-free-wakes`: every unlock wakes.
    #[test]
    fn free_lock_makes_no_call() {
        static L: Lock<u32> = Lock::new(0);
        calls();
        for _ in 0..1_000 {
            *L.lock() += 1;
        }
        assert_eq!((*L.lock(), calls()), (1_000, [0; 3]));
    }

    #[test]
    fn claim_is_taken_once() {
        static C: Claim<u32> = Claim::new(3);
        calls();
        assert_eq!(C.take(), Some(&mut 3));
        assert_eq!(C.take(), None);
        assert_eq!(calls(), [0; 3]);
    }
}
