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

/// The leader runs the image a thread execs: with the thread's mask and the signals sent to it alone, and its own. What the
/// thread held for the process goes back to it when the thread ends. Canary `exec-sig-handover-canary`.
#[test]
fn thread_signals_follow_exec() {
    const HUP: u64 = 1;
    let _g = lock();
    let lead = task(4);
    let thread = task(3);
    crate::group::LEAD[3].store(lead, std::sync::atomic::Ordering::SeqCst);
    host::set_current(3);
    sig::set_current_blocked(HUP);
    sig::post_thread(thread, USR1, 4242);
    sig::post_thread(lead, USR2, 777);
    host::set_current(4);
    sig::set_current_suspend_saved(!0);
    sig::set_current_restart(9);
    sig::carry(3, 4);
    assert_eq!(sig::current_blocked(), Some(HUP), "the new image has another mask than the thread that execs");
    assert_eq!((sig::take_current_suspend_saved(), sig::take_current_restart()), (None, None), "the call the leader was in outlives the old image");
    let got = drain();
    assert!(got.contains(&(USR1, 4242)), "a signal sent to the thread is lost: {got:?}");
    assert!(got.contains(&(USR2, 777)), "one of the process is lost: {got:?}");
    sig::detach(thread);
    assert_eq!(drain(), vec![], "a signal is delivered twice");
    crate::group::LEAD[3].store(0, std::sync::atomic::Ordering::SeqCst);
}

/// A signal is posted while its task blocks it. The count of the word every return reads must not fall for it: the task it
/// falls for goes back to user mode with its own work pending. Mutant `signal-counted-late`.
#[test]
fn racing_block_undercounts_nobody() {
    let _g = lock();
    let tid = task(6);
    host::set_current(6);
    let fell = host::return_work::fell_by(|| sig::set_current_blocked(!0), || {
        sig::post_thread(tid, USR1, 1);
    });
    assert_eq!(fell, 0, "another task's work was hidden");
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
    host_needs!(n < sigs.len(), "CONFIG_LINUX_SIGINFO_SLOTS=32");
    for (i, s) in sigs.iter().take(n).enumerate() {
        assert_eq!(sig::post_thread(tid, *s, 100 + i as u32), sig::Posted::Pending);
    }
    let rest: Vec<u32> = sigs[n..].iter().copied().filter(|s| *s >= 32).collect();
    let rt = *rest.first().expect("the last signal is a real-time one");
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
    host_needs!(n <= rts.len(), "CONFIG_LINUX_SIGINFO_SLOTS=32");
    for (i, s) in rts.iter().take(n).enumerate() {
        assert_eq!(sig::post_thread(tid, *s, 100 + i as u32), sig::Posted::Pending);
    }
    assert_eq!(sig::post_thread(tid, 10, 4242), sig::Posted::Pending);
    let got = drain();
    assert!(got.contains(&(10, 0)), "delivered with no sender: {got:?}");
    assert!(got.contains(&(32, 100)), "the others keep theirs: {got:?}");
}
