// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sender a signal is taken with (`signal_state.rs`, `si_pid`): the one
//! that posted that signal, whatever was posted to the task meanwhile.
//! Canary: `signal-sender-per-slot-canary` (one sender word per slot,
//! overwritten by every post) turns `later_post_keeps_other_senders`
//! red.

use crate::signal_host::{self as host, signal_state as sig, FIRST_TID};
use std::sync::Mutex;

const USR1: u32 = 10;
const USR2: u32 = 12;
const CHLD: u32 = 17;

static SERIAL: Mutex<()> = Mutex::new(());

/// Slot `idx` as a fresh Linux task.
fn task(idx: usize) -> u32 {
    let tid = FIRST_TID + idx as u32;
    host::reset_tid(idx);
    assert!(sig::attach(tid, 0, 0));
    crate::group::LEAD[idx].store(0, std::sync::atomic::Ordering::SeqCst);
    tid
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn drain() -> Vec<(u32, u32)> {
    let mut v = Vec::new();
    while let Some(taken) = sig::take_current() {
        v.push(taken);
    }
    v
}

#[test]
fn signal_keeps_its_poster() {
    let _g = lock();
    let tid = task(0);
    host::set_current(0);
    sig::post_thread(tid, USR1, 4242);
    assert_eq!(drain(), vec![(USR1, 4242)]);
}

#[test]
fn later_post_keeps_other_senders() {
    let _g = lock();
    let tid = task(1);
    host::set_current(1);
    sig::post_thread(tid, USR1, 4242);
    sig::post_thread(tid, CHLD, 0);
    sig::post_thread(tid, USR2, 777);
    let got = drain();
    assert!(got.contains(&(USR1, 4242)), "USR1 keeps its poster: {got:?}");
    assert!(got.contains(&(CHLD, 0)), "the kernel's signal has no sender: {got:?}");
    assert!(got.contains(&(USR2, 777)), "USR2 keeps its poster: {got:?}");
}

#[test]
fn pending_signal_keeps_first_poster() {
    let _g = lock();
    let tid = task(2);
    host::set_current(2);
    sig::post_thread(tid, USR1, 4242);
    sig::post_thread(tid, USR1, 9999);
    assert_eq!(drain(), vec![(USR1, 4242)], "coalesced, as Linux keeps the first siginfo");
    sig::post_thread(tid, USR1, 9999);
    assert_eq!(drain(), vec![(USR1, 9999)], "a signal taken starts afresh");
}

#[test]
fn exec_hands_senders_over() {
    let _g = lock();
    let from = task(3);
    let to = task(4);
    sig::post_thread(from, USR1, 4242);
    sig::post_thread(from, CHLD, 0);
    sig::hand_over(3, 4);
    host::swap_tids(3, 4);
    host::set_current(4);
    let got = drain();
    assert!(got.contains(&(USR1, 4242)) && got.contains(&(CHLD, 0)), "{got:?}");
    let _ = to;
}

#[test]
fn exit_reposts_each_sender() {
    let _g = lock();
    let lead = task(5);
    let thread = task(6);
    crate::group::LEAD[6].store(lead, std::sync::atomic::Ordering::SeqCst);
    sig::post(thread, USR1, 4242);
    sig::post(thread, USR2, 777);
    sig::detach(thread);
    host::set_current(5);
    let got = drain();
    assert!(got.contains(&(USR1, 4242)) && got.contains(&(USR2, 777)), "{got:?}");
}

/// The signals tried in order: the standard ones, then the real-time ones.
fn order() -> Vec<u32> {
    (1..=64).filter(|s| *s != 9).collect()
}

#[test]
fn full_table_refuses_realtime() {
    let _g = lock();
    let tid = task(7);
    host::set_current(7);
    let n = azos_limits::LINUX_SIGINFO_SLOTS;
    let sigs = order();
    for (i, s) in sigs.iter().take(n).enumerate() {
        assert_eq!(sig::post_thread(tid, *s, 100 + i as u32), sig::Posted::Pending);
    }
    let rest: Vec<u32> = sigs[n..].iter().copied().filter(|s| *s >= 32).collect();
    let Some(&rt) = rest.first() else { return };
    assert_eq!(sig::post_thread(tid, rt, 5), sig::Posted::Overflow, "a new real-time signal finds no entry");
    let first = sigs[0];
    assert_eq!(sig::post_thread(tid, first, 9999), sig::Posted::Pending);
    let got = drain();
    assert!(got.contains(&(first, 100)), "a pending signal keeps its first sender: {got:?}");
    assert!(!got.iter().any(|(s, _)| *s == rt), "the refused signal is not pending");
}

#[test]
fn full_table_delivers_standard_unsent() {
    let _g = lock();
    let tid = task(7);
    host::set_current(7);
    let n = azos_limits::LINUX_SIGINFO_SLOTS;
    // Fill with real-time signals, then post a standard one.
    let rts: Vec<u32> = (32..=64).collect();
    if n > rts.len() {
        return;
    }
    for (i, s) in rts.iter().take(n).enumerate() {
        assert_eq!(sig::post_thread(tid, *s, 100 + i as u32), sig::Posted::Pending);
    }
    assert_eq!(sig::post_thread(tid, 10, 4242), sig::Posted::Pending);
    let got = drain();
    assert!(got.contains(&(10, 0)), "delivered with no sender: {got:?}");
    assert!(got.contains(&(32, 100)), "the others keep theirs: {got:?}");
}
