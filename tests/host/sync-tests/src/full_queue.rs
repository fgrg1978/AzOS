// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A wait queue with every place taken. Part of the timed-sleep module of `lib.rs`.

/// With every place taken `wait_or_nap` sleeps a slice, listed nowhere, where `wait_if_for` comes back at once: whoever asks in a
/// loop does not spin. With a place free the two are one.
///
/// **Canary (mutant `full-queue-spins`).** It comes back at once.
#[test]
fn full_queue_naps_a_slice() {
    let _g = guard();
    super::waitqueue::wq_set_callbacks(count_block, plain_wake, test_tid);
    super::waitqueue::wq_set_timed_callbacks(timed_block, timed_wake);
    BLOCK_DOES.store(DOES_NOTHING, Ordering::SeqCst);
    BLOCK_ANSWERS.store(1, Ordering::SeqCst);
    let asleep = |full: bool, nap: bool, sleep: bool| {
        let q = WaitQueue::new();
        if full {
            let mut inner = q.inner.lock_irqsave();
            inner.waiters.fill(7);
            inner.count = inner.waiters.len();
        }
        BLOCK_SLICE_NS.store(0, Ordering::SeqCst);
        as_task(9, || if nap { q.wait_or_nap(Site::Claim, || sleep) } else { q.wait_if_for(Site::Claim, || sleep) });
        assert_eq!(q.len() != 0, full, "it is listed nowhere");
        BLOCK_SLICE_NS.load(Ordering::SeqCst)
    };
    assert_eq!(asleep(true, false, true), 0, "comes back at once");
    assert_eq!(asleep(true, true, true), waitstat::SLICE_NS);
    assert_eq!(asleep(true, true, false), 0, "what it waits for is there");
    assert_eq!(asleep(false, true, true), waitstat::SLICE_NS);
}

/// A sleep up to a far deadline is one sleep, not a slice again and again, and its end is no lost wake; one with a site is cut to a slice.
///
/// **Canary (mutant `far-deadline-in-slices`).** The task comes back every slice until then.
#[test]
fn far_deadline_is_one_sleep() {
    const HOUR: u64 = 3_600_000_000_000;
    let _g = guard();
    super::waitqueue::wq_set_callbacks(count_block, plain_wake, test_tid);
    super::waitqueue::wq_set_timed_callbacks(timed_block, timed_wake);
    BLOCK_DOES.store(DOES_EVENT, Ordering::SeqCst);
    BLOCK_ANSWERS.store(1, Ordering::SeqCst);
    let before = waitstat::stats(Site::Claim);
    for ns in [HOUR, waitstat::SLICE_NS] {
        COND_SLEEP.store(true, Ordering::SeqCst);
        as_task(9, || WQ_TIMED.wait_if_up_to(ns, || COND_SLEEP.load(Ordering::SeqCst)));
        assert_eq!((BLOCK_SLICE_NS.load(Ordering::SeqCst), WQ_TIMED.len()), (ns, 0));
    }
    assert_eq!(waitstat::stats(Site::Claim), before);
    BLOCK_DOES.store(DOES_NOTHING, Ordering::SeqCst);
    as_task(9, || WQ_TIMED.wait_if_for_ns(Site::Claim, HOUR, || true));
    assert_eq!(BLOCK_SLICE_NS.load(Ordering::SeqCst), waitstat::SLICE_NS);
}
