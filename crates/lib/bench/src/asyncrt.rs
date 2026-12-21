// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Not a `poll()` measurement. At `-O` the loop inlines to five RV64 instructions (`snez`, `sb` for the `black_box` store, `addi`, `sub`, `bnez`), with no `jalr`: a decrement, not a task resume.
//! Do not divide this by `sched.task_yield`. `poll_resume` runs only from `run_all_quiescent` (hart 0 alone, timer ISR off). `task_yield` is excluded there and runs only from `run_all` on a live SMP-4 system. Under TCG all harts share one host thread, so `rdcycle` advances through other harts' work. The "8.8× cheaper" figure is retracted.
//! `rdcycle` here quantises to multiples of 1000, so ~200 cycles for five instructions is resolution, not cost. Kept as the zero-work control for a later executor's per-resume count. Gated behind the `asyncrt` feature.

use crate::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

struct CountdownYield {
    n: u64,
}

impl Future for CountdownYield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.n == 0 {
            Poll::Ready(())
        } else {
            self.n -= 1;
            Poll::Pending
        }
    }
}

pub fn bench_poll_resume(iters: u64) -> BenchResult {
    // No executor and no wake list: the loop polls directly.
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = core::pin::pin!(CountdownYield { n: iters + 1 });

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(pinned.as_mut().poll(&mut cx));
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn run(iters: u64) -> u32 {
    report("asyncrt.poll_resume", &best_of(|| bench_poll_resume(iters)));
    1
}
