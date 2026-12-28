// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_records::kprintln;

use crate::ktest::wait;

// The bound counts acquisitions, not time: a host slice changes how long a hold lasts, not who went first.
// A waiter descheduled before its enqueue is passed by acquisitions it was not yet queued for.
// MCS re-reads where `order_mark` fixes the turn (pending bit or tail CAS). A fast path (word 0) passed nobody.
// TTAS keeps the arrival read. Zero marks under MCS means the test never observed a queued turn.
// Wait time is printed, not judged. Under `-icount shift=0` one ns is one guest instruction.

const FIFO_CONTENDERS: usize = 4;
const FIFO_ROUNDS: u64 = 2_000;
/// If the host never overlaps contenders, keep going until the hook fires, up to this many.
const FIFO_ROUNDS_MAX: u64 = 16 * FIFO_ROUNDS;

static FIFO_L: azos_sync::SpinLock<u64> = azos_sync::SpinLock::new(0);
static FIFO_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static FIFO_READY: AtomicUsize = AtomicUsize::new(0);
static FIFO_DONE: AtomicUsize = AtomicUsize::new(0);
static FIFO_ABORT: AtomicBool = AtomicBool::new(false);
/// How many contenders had arrived when one gave up.
static FIFO_ABORT_SEEN: AtomicUsize = AtomicUsize::new(0);
static FIFO_MAX_OVER: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_LATE: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_EXCESS: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_MAX_WAIT: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_SUM_WAIT: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_MARKED: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_ROUNDS_RUN: [core::sync::atomic::AtomicU64; FIFO_CONTENDERS] = [const { core::sync::atomic::AtomicU64::new(0) }; FIFO_CONTENDERS];
static FIFO_ANY_MARK: AtomicBool = AtomicBool::new(false);
/// Count at the queued lock's turn point, indexed by hart id as `qspinlock` keys its nodes.
const FIFO_NO_MARK: u64 = u64::MAX;
static FIFO_MARK: [core::sync::atomic::AtomicU64; azos_limits::NR_CPUS as usize] =
    [const { core::sync::atomic::AtomicU64::new(FIFO_NO_MARK) }; azos_limits::NR_CPUS as usize];

/// `qspinlock::order_mark`'s hook for `FIFO_L`.
fn fifo_order_mark() {
    use azos_arch::{Cpu as _, ARCH};
    if let Some(m) = FIFO_MARK.get(ARCH.hart_id()) {
        m.store(FIFO_COUNT.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

fn fifo_contender(c: usize) {
    use azos_arch::{Cpu as _, Interrupts as _, ARCH};
    let r = Ordering::Relaxed;
    // Yield until all have started: alone, the count is meaningless, and a missing sibling must not hold the CPU.
    FIFO_READY.fetch_add(1, Ordering::AcqRel);
    let start = ARCH.now_ticks();
    while FIFO_READY.load(Ordering::Acquire) < FIFO_CONTENDERS {
        let waited_us = azos_sync::lockdep::ticks_to_us(ARCH.now_ticks().wrapping_sub(start));
        if waited_us > azos_limits::KTEST_LATE_TIMEOUT_MS as u64 * 1000 / 2 {
            FIFO_ABORT_SEEN.store(FIFO_READY.load(Ordering::Acquire), Ordering::Relaxed);
            FIFO_ABORT.store(true, Ordering::Release);
            FIFO_DONE.fetch_add(1, Ordering::Release);
            return;
        }
        azos_sched::task_yield();
    }
    let (mut max_over, mut late, mut excess, mut max_wait, mut sum_wait, mut marked) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut rounds = 0u64;
    while rounds < FIFO_ROUNDS
        || (azos_sync::qspinlock::ON && rounds < FIFO_ROUNDS_MAX && !FIFO_ANY_MARK.load(r))
    {
        rounds += 1;
        let s = ARCH.disable_all();
        let mark = FIFO_MARK.get(ARCH.hart_id());
        if let Some(m) = mark {
            m.store(FIFO_NO_MARK, r);
        }
        let (mut c0, mut t0) = (0, 0);
        // Read the counter last: an aarch64 timer read can block on QEMU's lock and widen the arrival window.
        let mut g = FIFO_L.lock_marked(|| {
            t0 = ARCH.now_ticks();
            c0 = FIFO_COUNT.load(r);
        });
        let t1 = ARCH.now_ticks();
        let c1 = FIFO_COUNT.load(r);
        if azos_sync::qspinlock::ON {
            match mark.map_or(FIFO_NO_MARK, |m| m.load(r)) {
                FIFO_NO_MARK => c0 = c1,
                m => {
                    c0 = m;
                    marked += 1;
                    FIFO_ANY_MARK.store(true, r);
                }
            }
        }
        FIFO_COUNT.store(c1 + 1, r);
        *g += 1;
        core::hint::black_box(&mut *g);
        drop(g);
        ARCH.restore(s);
        let over = c1 - c0;
        max_over = max_over.max(over);
        if over > (FIFO_CONTENDERS - 1) as u64 {
            late += 1;
            excess += over - (FIFO_CONTENDERS - 1) as u64;
        }
        let w = t1.wrapping_sub(t0);
        max_wait = max_wait.max(w);
        sum_wait += w;
    }
    FIFO_MAX_OVER[c].store(max_over, r);
    FIFO_LATE[c].store(late, r);
    FIFO_EXCESS[c].store(excess, r);
    FIFO_MAX_WAIT[c].store(max_wait, r);
    FIFO_SUM_WAIT[c].store(sum_wait, r);
    FIFO_MARKED[c].store(marked, r);
    FIFO_ROUNDS_RUN[c].store(rounds, r);
    FIFO_DONE.fetch_add(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn spin_lock_fifo_bounded() {
        if azos_percpu::nr_cpu_ids() < FIFO_CONTENDERS {
            return azos_ktest::skip!("needs 4 CPUs (one contender per CPU)");
        }
        let r = Ordering::Relaxed;
        *FIFO_L.lock() = 0;
        FIFO_COUNT.store(0, r);
        FIFO_READY.store(0, r);
        FIFO_DONE.store(0, Ordering::Release);
        FIFO_ABORT.store(false, Ordering::Release);
        azos_sync::qspinlock::order_mark::set(FIFO_L.word_addr(), Some(fifo_order_mark));
        // Above the runner's priority so ordinary kernel tasks do not preempt the contenders.
        // CPU 0 is created last: it holds off the runner pinned there, and `task_yield` will not cede downward.
        let p = azos_sched::DEFAULT_PRIORITY;
        for c in (0..FIFO_CONTENDERS).rev() {
            azos_sched::task_create_affinity("spin-fifo", fifo_contender, c, p, c as i8);
        }
        let done = wait("the four SpinLock contenders did not finish", || FIFO_DONE.load(Ordering::Acquire) == FIFO_CONTENDERS);
        azos_sync::qspinlock::order_mark::set(0, None);
        done?;
        if FIFO_ABORT.load(Ordering::Acquire) {
            kprintln!("# spin_lock_fifo_bounded: start barrier gave up with {} of {} contenders arrived",
                FIFO_ABORT_SEEN.load(Ordering::Relaxed), FIFO_CONTENDERS);
            return Err("a contender did not start (the four never ran together)");
        }
        let n: u64 = FIFO_ROUNDS_RUN.iter().map(|a| a.load(r)).sum();
        if *FIFO_L.lock() != n {
            return Err("four CPUs lost an increment under the SpinLock");
        }
        let (mut over, mut late, mut excess, mut wmax, mut wsum, mut marked) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for c in 0..FIFO_CONTENDERS {
            over = over.max(FIFO_MAX_OVER[c].load(r));
            late += FIFO_LATE[c].load(r);
            excess += FIFO_EXCESS[c].load(r);
            wmax = wmax.max(FIFO_MAX_WAIT[c].load(r));
            wsum += FIFO_SUM_WAIT[c].load(r);
            marked += FIFO_MARKED[c].load(r);
        }
        let ns = |t: u64| azos_sync::lockdep::ticks_to_us(t.saturating_mul(1000));
        kprintln!("# spin_lock_fifo_bounded: impl={} contenders={} acquisitions={} marked={} passed-by max={} late={} excess={} wait ns max={} avg={}",
            if azos_sync::qspinlock::ON { "mcs" } else { "ttas" }, FIFO_CONTENDERS, n, marked, over, late, excess, ns(wmax), ns(wsum) / n);
        if azos_sync::qspinlock::ON && marked == 0 {
            return Err("the queued lock never fixed a waiter's turn (order_mark dead: the FIFO verdict would be vacuous)");
        }
        // An eighth of the acquisitions; a test parameter.
        if excess > n / 8 {
            return Err("waiters were passed over by more acquisitions than the CPUs ahead of them (not FIFO)");
        }
        Ok(())
    }
}
