// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A remote fence by IPI, the parts x86_64 and riscv64 share: one request in flight, a CPU that leaves, and how long to wait.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_percpu::CpuSet;

/// Take `slot`'s CPU out of the scan and return the root it published. When this returns, no request waits for that CPU and none will: a request in
/// flight ended before the lock was free, and a later one finds the 0 ([`request_in`]). `serve` answers for the calling CPU, which the holder may be waiting for.
pub fn leave_in(slot: &AtomicUsize, lock: &AtomicBool, mut serve: impl FnMut()) -> usize {
    let old = slot.swap(0, Ordering::SeqCst);
    while lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        serve();
        core::hint::spin_loop();
    }
    lock.store(false, Ordering::Release);
    old
}

/// One attempt at the request lock; `false` if another CPU has it. `mask` was chosen before the lock: a CPU that has left since publishes 0, answers
/// nothing, and is dropped. `run` posts to the rest and returns once they have answered.
pub fn request_in<const W: usize, const N: usize>(
    lock: &AtomicBool,
    mask: &CpuSet<W, N>,
    published: impl Fn(usize) -> usize,
    run: impl FnOnce(&CpuSet<W, N>),
) -> bool {
    if lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return false;
    }
    let mut there = CpuSet::EMPTY;
    for c in mask.iter().filter(|&c| published(c) != 0) {
        there.set(c);
    }
    if !there.is_empty() {
        run(&there);
    }
    lock.store(false, Ordering::Release);
    true
}

/// How long a request waits for its answers, in time this CPU ran. A look at the clock counts for at most a hundredth of the whole:
/// a virtual machine stopped and resumed between two looks has not given its other CPUs that time either.
pub struct Patience {
    left: u64,
    step: u64,
    last: u64,
}

impl Patience {
    pub const fn new(cycles: u64, now: u64) -> Self {
        Patience { left: cycles, step: cycles / 100 + 1, last: now }
    }

    /// The time is up. `now` is this CPU's own counter.
    pub fn over(&mut self, now: u64) -> bool {
        let spent = now.saturating_sub(self.last).min(self.step);
        self.last = now;
        self.left = self.left.saturating_sub(spent);
        self.left == 0
    }
}
