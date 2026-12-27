// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! a task waiting on the network is woken by the segment that
//! changes what it waits for, instead of sleeping 1 ms and looking again.
//!
//! The kernel's seam is replaced by a fake: "block until the deadline" is
//! where the receive path runs (the peer's ACK is delivered from inside it,
//! as `net_poll` would deliver it while the sender sleeps), and "wake" records
//! whom the receive path woke. A block that ends with no wake recorded is a
//! block that only its deadline would have ended.

use super::tcp_rx::*;
use super::{tcp, wait, wire};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

const ACK: u8 = 0x10;
const TID: u32 = 42;

static BLOCKS: AtomicU32 = AtomicU32::new(0);
static WOKEN_IN_BLOCK: AtomicU32 = AtomicU32::new(0);
static WAKES: AtomicU32 = AtomicU32::new(0);
/// (local port, peer port, peer's sequence) for the fake block's ACK.
static PEER: Mutex<Option<(u16, u16, u32)>> = Mutex::new(None);

fn current() -> u32 { TID }
fn wake(tid: u32) {
    assert_eq!(tid, TID, "only the registered waiter may be woken");
    WAKES.fetch_add(1, Ordering::SeqCst);
}
/// The peer acknowledges everything sent so far while the sender sleeps.
fn block(_deadline: u64) -> bool {
    BLOCKS.fetch_add(1, Ordering::SeqCst);
    let before = WAKES.load(Ordering::SeqCst);
    let (port, peer_port, theirs) = PEER.lock().unwrap().expect("peer set");
    if let Some(seg) = outbound().last() {
        let ack_for = seg.seq.wrapping_add(seg.payload_len as u32);
        deliver(&segment(peer_port, port, theirs, ack_for, ACK, 8192, &[]));
    }
    if WAKES.load(Ordering::SeqCst) > before {
        WOKEN_IN_BLOCK.fetch_add(1, Ordering::SeqCst);
    }
    true
}

/// The seam the receive path's waiters run against.
struct Fake;
impl azos_sync::wait_seam::WaitSeam for Fake {
    fn current() -> u32 { current() }
    fn block_until(deadline: u64) -> bool { block(deadline) }
    fn block_until_killable(deadline: u64) -> bool { block(deadline) }
    fn wake(tid: u32) { wake(tid) }
}

/// The seam off again even if an assertion fails, so no later test sees it.
struct Hooks;
impl Hooks {
    fn install() -> Self {
        for c in [&BLOCKS, &WOKEN_IN_BLOCK, &WAKES] { c.store(0, Ordering::SeqCst); }
        azos_sync::wait_seam::install::<Fake>();
        wait::enable();
        Hooks
    }
}
impl Drop for Hooks {
    fn drop(&mut self) {
        wait::disable();
        azos_sync::wait_seam::clear_for_tests();
    }
}

/// `send_all_until` (the companion link's sender) blocked on a closed window:
/// every block is ended by the window-opening ACK's wake, and the old
/// wait (the caller's `wait_fn`, a 1 ms sleep in the kernel) never runs.
/// Canary: without the notify in `tcp::handle_checked`, WOKEN_IN_BLOCK
/// stays 0.
#[test]
fn a_window_opening_ack_wakes_the_blocked_sender() {
    let _g = begin();
    let (idx, _ours, theirs) = establish(7301, 43001, 0x9a00_0000);
    *PEER.lock().unwrap() = Some((7301, 43001, theirs));
    let _h = Hooks::install();
    let data: Vec<u8> = (0..6000u32).map(|i| (i % 251) as u8).collect();
    let mut polls = 0u32;
    let sent = tcp::send_all_until(idx, &data, 10_000_000, || polls += 1);
    assert_eq!(sent, data.len(), "all 6000 bytes should have been accepted");
    let blocks = BLOCKS.load(Ordering::SeqCst);
    println!("[net-wait] send window: {blocks} blocks, {} ended by a wake, {polls} polls",
             WOKEN_IN_BLOCK.load(Ordering::SeqCst));
    assert!(blocks > 0, "6000 bytes exceed the initial cwnd: the sender must have waited");
    assert_eq!(WOKEN_IN_BLOCK.load(Ordering::SeqCst), blocks,
        "every wait must be ended by the ACK's wake, not by its deadline");
    assert_eq!(polls, 0, "with the hooks in place the 1 ms poll must not run");
    let _ = wire::sent_count();
}

/// No waiter armed: a segment costs no wake at all.
#[test]
fn a_segment_with_no_waiter_wakes_nobody() {
    let _g = begin();
    let (idx, _ours, theirs) = establish(7302, 43002, 0x9b00_0000);
    let _h = Hooks::install();
    assert!(tcp::send_data(idx, b"x") > 0);
    let seg = *outbound().last().unwrap();
    deliver(&segment(43002, 7302, theirs, seg.seq.wrapping_add(1), ACK, 8192, &[]));
    assert_eq!(WAKES.load(Ordering::SeqCst), 0, "nobody waits, nobody may be woken");
}

/// Every slot taken: the next waiter is not armed and its wait is the
/// caller's own fallback, exactly as before N7.
#[test]
fn a_waiter_beyond_the_slots_falls_back_to_its_own_wait() {
    let _g = begin();
    let _h = Hooks::install();
    let held: Vec<_> = (0..wait::NET_WAIT_SLOTS).map(|_| wait::TCP_WAITERS.arm()).collect();
    assert!(held.iter().all(|a| a.is_armed()));
    let extra = wait::TCP_WAITERS.arm();
    assert!(!extra.is_armed(), "no free slot: unarmed");
    let mut fell_back = 0;
    extra.wait(0, &mut || fell_back += 1);
    assert_eq!(fell_back, 1);
    drop(held);
    assert!(wait::TCP_WAITERS.arm().is_armed(), "slots are returned on drop");
}

static LITMUS_WOKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn litmus_wake(tid: u32) {
    assert_eq!(tid, TID, "only the registered waiter may be woken");
    LITMUS_WOKEN.store(true, Ordering::SeqCst);
}
fn litmus_block(_deadline: u64) -> bool { true }

/// The litmus's seam: a block that ends at once and a wake that is recorded.
struct Litmus;
impl azos_sync::wait_seam::WaitSeam for Litmus {
    fn current() -> u32 { current() }
    fn block_until(deadline: u64) -> bool { litmus_block(deadline) }
    fn block_until_killable(deadline: u64) -> bool { litmus_block(deadline) }
    fn wake(tid: u32) { litmus_wake(tid) }
}

/// The store-buffer (Dekker) pair of `arm` / `notify`, over many rounds.
/// The waiter arms and then reads its condition; the notifier stores the
/// event (a `Release` store, as releasing the stack's spinlock after
/// `tcp::handle` is) and then calls `notify`. A round is lost when the
/// waiter read no event AND the notifier woke nobody: the waiter would
/// sleep to its deadline. Each side is a store followed by a load of the
/// other side's store, so on every ISA (x86 TSO included) only a full
/// fence on each side forbids both loads reading the old value.
///
/// **Canary.** Remove the `fence(SeqCst)` in `WaitQueue::notify`: `lost`
/// becomes non-zero (measured: ~19,000 of 300,000 rounds on aarch64, and
/// the same store-load pair is what x86 TSO reorders). The fence in
/// `WaitQueue::arm` is not observable here: removing it leaves this
/// test green on the host CPUs measured (aarch64 Apple silicon; x86's
/// `lock xadd` and RISC-V's `amoadd.aqrl` are already full barriers for
/// this pair), but the language model gives `AcqRel` no store-load order,
/// and the fence-to-fence argument needs both halves, so it stays.
#[test]
fn an_armed_waiter_that_sees_no_event_is_always_woken() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    const ROUNDS: usize = 300_000;
    let _g = begin();
    let _h = Hooks::install();
    azos_sync::wait_seam::install::<Litmus>();
    let q = wait::WaitQueue::<1>::new();
    let event = AtomicBool::new(false);
    let saw = AtomicBool::new(false);
    // Lockstep: both threads wait for the round number, run, then report.
    let round = AtomicUsize::new(0);
    let release = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let mut lost = 0usize;
    std::thread::scope(|s| {
        s.spawn(|| {
            for r in 1..=ROUNDS {
                while round.load(Ordering::Acquire) != r { std::hint::spin_loop(); }
                let armed = q.arm();
                assert!(armed.is_armed());
                saw.store(event.load(Ordering::Acquire), Ordering::SeqCst);
                done.fetch_add(1, Ordering::AcqRel);
                // Stay listed until the round is judged: a notify must
                // not miss a waiter that left on its own.
                while release.load(Ordering::Acquire) != r { std::hint::spin_loop(); }
                drop(armed);
                done.fetch_add(1, Ordering::AcqRel);
            }
        });
        s.spawn(|| {
            for r in 1..=ROUNDS {
                while round.load(Ordering::Acquire) != r { std::hint::spin_loop(); }
                event.store(true, Ordering::Release);
                q.notify();
                done.fetch_add(1, Ordering::AcqRel);
            }
        });
        for r in 1..=ROUNDS {
            event.store(false, Ordering::SeqCst);
            saw.store(false, Ordering::SeqCst);
            LITMUS_WOKEN.store(false, Ordering::SeqCst);
            done.store(0, Ordering::SeqCst);
            round.store(r, Ordering::Release);
            while done.load(Ordering::Acquire) != 2 { std::hint::spin_loop(); }
            if !saw.load(Ordering::SeqCst) && !LITMUS_WOKEN.load(Ordering::SeqCst) {
                lost += 1;
            }
            release.store(r, Ordering::Release);
            while done.load(Ordering::Acquire) != 3 { std::hint::spin_loop(); }
        }
    });
    assert_eq!(lost, 0, "rounds in which the waiter saw no event and the notify woke nobody");
}
