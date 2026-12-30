// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one clock of the test process, in the QEMU RISC-V timebase; drivers and tests both read it.
//! It never reads the host's clock. It moves by the sleeps, yields and timed-out waits below and
//! by a step per read, so a loop that waits on the clock alone still ends. A sleep moves it in
//! slices of at most [`SLICE`], from the value it reads at each slice: parallel sleepers do not
//! add up, and a busy host only slows it down.

use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Condvar, LockResult, MutexGuard, WaitTimeoutResult};
use std::time::Duration;

pub const TIMER_FREQ: u64 = 10_000_000;
const NS_PER_TICK: u64 = 1_000_000_000 / TIMER_FREQ;
const STEP_NS: u64 = 10;
const YIELD_NS: u64 = 1_000;
const SLICE: Duration = Duration::from_millis(1);

static NS: AtomicU64 = AtomicU64::new(1 << 40);

thread_local! {
    static VIRTUAL: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub fn get_time() -> u64 {
    if let Some(t) = VIRTUAL.with(|v| v.get()) {
        VIRTUAL.with(|v| v.set(Some(t + 1)));
        return t;
    }
    NS.fetch_add(STEP_NS, Ordering::SeqCst) / NS_PER_TICK
}

pub fn now_ns() -> u64 {
    match VIRTUAL.with(|v| v.get()) {
        Some(_) => get_time() * NS_PER_TICK,
        None => NS.fetch_add(STEP_NS, Ordering::SeqCst),
    }
}

fn advance_to_ns(t: u64) {
    if VIRTUAL.with(|v| v.get()).is_some() {
        VIRTUAL.with(|v| v.set(v.get().map(|now| now.max(t / NS_PER_TICK))));
    } else {
        NS.fetch_max(t, Ordering::SeqCst);
    }
}

fn span_ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// A point of this clock, with the parts of `std::time::Instant` the tests use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    pub fn now() -> Self {
        Instant(now_ns())
    }
    pub fn elapsed(&self) -> Duration {
        Instant::now().duration_since(*self)
    }
    pub fn duration_since(&self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
    pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
}

impl core::ops::Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, d: Duration) -> Instant {
        Instant(self.0.saturating_add(span_ns(d)))
    }
}

/// The host sleeps too, so other threads run; the clock gains `d`, slice by slice.
pub fn sleep(d: Duration) {
    let mut left = d;
    while !left.is_zero() {
        let slice = left.min(SLICE);
        let end = now_ns().saturating_add(span_ns(slice));
        std::thread::sleep(slice);
        advance_to_ns(end);
        left -= slice;
    }
}

/// A yield in a loop bounded by this clock: the bound ends however few reads the loop makes.
pub fn yield_now() {
    let end = now_ns().saturating_add(YIELD_NS);
    std::thread::yield_now();
    advance_to_ns(end);
}

/// `cv.wait_timeout`, waiting at most one slice: the caller loops on what is left. A slice
/// that runs out moves the clock by its length; a notify moves it by nothing.
pub fn wait_timeout<'a, T>(cv: &Condvar, g: MutexGuard<'a, T>, d: Duration) -> LockResult<(MutexGuard<'a, T>, WaitTimeoutResult)> {
    let slice = d.min(SLICE);
    let end = now_ns().saturating_add(span_ns(slice));
    let r = cv.wait_timeout(g, slice);
    if r.as_ref().is_ok_and(|(_, w)| w.timed_out()) {
        advance_to_ns(end);
    }
    r
}

/// `rx.recv_timeout` on this clock: a host too busy to run the sender slows the deadline too.
#[cfg(test)]
pub fn recv_timeout<T>(rx: &Receiver<T>, d: Duration) -> Result<T, RecvTimeoutError> {
    let deadline = Instant::now() + d;
    loop {
        let slice = deadline.saturating_duration_since(Instant::now()).min(SLICE);
        let end = now_ns().saturating_add(span_ns(slice));
        match rx.recv_timeout(slice) {
            Err(RecvTimeoutError::Timeout) if !slice.is_zero() => advance_to_ns(end),
            got => return got,
        }
    }
}

/// While alive, this thread's clock moves only by [`advance_us`], its own sleeps and a tick
/// per read: other threads' sleeps do not reach it.
#[cfg(test)]
pub struct VirtualTime;

#[cfg(test)]
impl VirtualTime {
    pub fn start() -> Self {
        let now = get_time();
        VIRTUAL.with(|v| v.set(Some(now)));
        VirtualTime
    }
}

#[cfg(test)]
impl Drop for VirtualTime {
    fn drop(&mut self) {
        VIRTUAL.with(|v| v.set(None));
    }
}

/// No effect unless a [`VirtualTime`] is alive on this thread.
#[cfg(test)]
pub fn advance_us(us: u64) {
    VIRTUAL.with(|v| v.set(v.get().map(|t| t + us * TIMER_FREQ / 1_000_000)));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canary `test-clock-sleep-still`: a sleep that does not move the clock leaves `took` near zero.
    #[test]
    fn a_sleep_moves_the_clock_by_its_span() {
        let t0 = Instant::now();
        sleep(Duration::from_millis(3));
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(3), "slept 3 ms, the clock moved {took:?}");
    }

    /// Canary `test-clock-sleeps-add-up`: sleepers that add their spans make 32 sleeps of 50 ms read 1.6 s.
    /// The clock never runs ahead of the host, so only a host 16 times slower than asked reads 800 ms.
    #[test]
    fn parallel_sleeps_do_not_add_up() {
        let t0 = Instant::now();
        let sleepers: Vec<_> = (0..32).map(|_| std::thread::spawn(|| sleep(Duration::from_millis(50)))).collect();
        for s in sleepers {
            s.join().unwrap();
        }
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(50), "{took:?}");
        assert!(took < Duration::from_millis(800), "32 sleeps of 50 ms at once read {took:?}");
    }

    /// Canary `test-clock-frozen-thread-shared`: a frozen thread that reads the shared clock sees the other sleepers.
    #[test]
    fn a_frozen_thread_sees_only_its_own_time() {
        let _virt = VirtualTime::start();
        let v0 = Instant::now();
        std::thread::spawn(|| sleep(Duration::from_millis(10))).join().unwrap();
        assert!(v0.elapsed() < Duration::from_micros(1), "another thread's sleep reached a frozen one: {:?}", v0.elapsed());
        sleep(Duration::from_millis(2));
        assert!(v0.elapsed() >= Duration::from_millis(2), "its own sleep did not move it");
    }

    /// Canary `test-clock-wait-still`: a wait that runs out without moving the clock takes 50 slices for nothing.
    #[test]
    fn a_timed_out_wait_moves_the_clock() {
        static M: std::sync::Mutex<()> = std::sync::Mutex::new(());
        static CV: Condvar = Condvar::new();
        let t0 = Instant::now();
        let end = t0 + Duration::from_millis(5);
        let mut g = M.lock().unwrap();
        for _ in 0..50 {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            g = wait_timeout(&CV, g, left).unwrap().0;
        }
        drop(g);
        assert!(t0.elapsed() >= Duration::from_millis(5), "50 slices of waiting moved the clock {:?}", t0.elapsed());
    }

    #[test]
    fn receive_waits_on_this_clock() {
        let _virt = VirtualTime::start();
        let (tx, rx) = std::sync::mpsc::channel();
        let t0 = Instant::now();
        assert_eq!(recv_timeout::<u8>(&rx, Duration::from_millis(5)), Err(RecvTimeoutError::Timeout));
        let took = t0.elapsed();
        assert!((Duration::from_millis(5)..Duration::from_millis(7)).contains(&took), "waited 5 ms, the clock moved {took:?}");
        tx.send(7).unwrap();
        assert_eq!(recv_timeout(&rx, Duration::ZERO), Ok(7), "a message that is there needs no time");
        drop(tx);
        assert_eq!(recv_timeout(&rx, Duration::from_secs(60)), Err(RecvTimeoutError::Disconnected));
    }

    /// The tests and fakes of this crate measure time only on this clock.
    #[test]
    fn no_test_reads_the_host_clock() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut seen = 0;
        let mut bad = Vec::new();
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension() != Some(std::ffi::OsStr::new("rs")) || p.file_name() == Some(std::ffi::OsStr::new("clint.rs")) {
                    continue;
                }
                seen += 1;
                let text = std::fs::read_to_string(&p).unwrap();
                for (n, line) in text.lines().enumerate() {
                    let host_clock = ["SystemTime", "std::time::Instant", "time::{Duration, Instant}", "thread::sleep(",
                                      ".recv_timeout(", ".wait_timeout(", ".wait_timeout_while(", "park_timeout("]
                        .iter()
                        .any(|w| line.contains(w));
                    if host_clock {
                        bad.push(format!("{}:{}: {}", p.display(), n + 1, line.trim()));
                    }
                }
            }
        }
        assert!(seen > 50, "scanned {seen} files");
        assert!(bad.is_empty(), "read the host clock:\n{}", bad.join("\n"));
    }
}
