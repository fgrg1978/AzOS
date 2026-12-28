// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A segment lost anywhere on the path inside the node, or refused by the NIC, is sent again: by the next ACK when the
//! sender knows it did not leave, by the retransmission timer when it does not. No byte `send` took is lost, and the
//! stream recovers in a bounded number of timer passes.

use super::tcp;
use super::tcp_rx::*;
use super::tcp_sender::{data_sent, in_flight, pattern, peer_ack, SEG, WIN};
use crate::ip::loopback_test::{close_delivery, drain, free_slots, held, hold, lose_every, on_hart, open_delivery, HARTS};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const PORT: u16 = 7333;
/// Timer passes a recovery may take. Each one jumps the clock to the next deadline, so this bounds the timeouts, not the wall time.
const TICKS_MAX: usize = 400;

/// No packet is lost, every hart is back to no delivery and nothing held, whatever the test left.
struct Quiet;
impl Drop for Quiet {
    fn drop(&mut self) {
        lose_every(0);
        for h in 0..HARTS {
            on_hart(h);
            drain(h, |_, _, _| {});
            close_delivery(h);
        }
        on_hart(0);
    }
}

fn pair() -> (tcp::TcpHandle, tcp::TcpHandle, tcp::TcpHandle) {
    let l = tcp::TcpHandle::listen(PORT).expect("listen");
    let c = tcp::TcpHandle::connect(OUR_IP, PORT, 0).expect("connect");
    assert!(c.state() == tcp::TcpState::Established, "the loopback handshake: {}", st(c.state()));
    let s = tcp::TcpHandle::accept(PORT).expect("accept");
    (l, c, s)
}

/// One timer pass at the stack's next deadline. False when nothing is armed.
fn tick() -> bool {
    let Some(d) = tcp::next_deadline() else { return false };
    azos_drv_irqchip::clint::set_test_time(d.max(azos_time::now()));
    tcp::tcp_tick();
    true
}

/// Reads `s` until `want` bytes came, ticking the timers when `quiet` says nothing more comes by itself. The bytes, in the order read.
fn read_all(s: tcp::TcpHandle, want: usize, mut quiet: impl FnMut() -> bool) -> Vec<u8> {
    let wall = Instant::now() + Duration::from_secs(20);
    let (mut out, mut buf, mut stalled) = (Vec::new(), [0u8; 2048], 0);
    while out.len() < want {
        assert!(Instant::now() < wall, "20 s and {} of {want} bytes", out.len());
        let n = s.recv(&mut buf);
        assert!(n >= 0, "the receiving end was cut after {} bytes: {}", out.len(), st(s.state()));
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
            stalled = 0;
            continue;
        }
        if !quiet() {
            std::thread::yield_now();
            continue;
        }
        stalled += 1;
        assert!(stalled <= TICKS_MAX, "{TICKS_MAX} timer passes with no byte and {} of {want} bytes: the hole is never filled", out.len());
        assert!(tick(), "{} of {want} bytes and no timer armed: nothing will send the rest", out.len());
    }
    out
}

fn quiet() -> Quiet {
    lose_every(0);
    on_hart(0);
    Quiet
}

/// The NIC refuses the resend that starts SACK recovery. The send said so, so the next ACK resends those bytes; the timer is not needed.
/// **Canary** `tcp-resend-refused-canary`: the refused resend counts as sent, and only the timeout would carry it.
#[test]
fn refused_resend_goes_next_ack() {
    for full in [false, true] {
        let _g = begin();
        let (s, una, theirs) = in_flight(7334, 46534, 0x6b00_0000, SEG as u16, true, 5);
        let off = s.next - 5 * SEG;
        let at = |k: u32| una.wrapping_add(k * 1000);
        peer_ack(7334, 46534, theirs, una, WIN, &[(at(1), at(3))]);
        crate::raw::FULL.store(full, Ordering::SeqCst);
        crate::raw::REFUSE.store(1, Ordering::SeqCst);
        peer_ack(7334, 46534, theirs, una, WIN, &[(at(1), at(4))]);
        assert!(data_sent().is_empty(), "precondition: the resend that starts recovery was refused");
        let before = tcp::retransmits();
        peer_ack(7334, 46534, theirs, una, WIN, &[(at(1), at(4))]);
        let out = data_sent();
        assert!(!out.is_empty(), "ring full {full}: the next ACK of the recovery did not resend the refused bytes");
        assert_eq!((out[0].seq, out[0].payload.len()), (at(0), SEG), "ring full {full}: SND.UNA first");
        assert_eq!(out[0].payload, pattern(off, SEG));
        assert_eq!(tcp::retransmits(), before + out.len() as u64, "every resend that left is counted, the refused one is not");
    }
}

/// A send that finds the node's shared hold full is told "not now": nothing of it is in the stream, and it goes once there is room.
/// **Canary** `tcp-full-ring-is-dead` (tools/test/mutants.tsv): the send answers -1, which a caller reads as a dead stream.
#[test]
fn full_hold_send_takes_nothing() {
    let _g = begin();
    let _q = quiet();
    let (l, c, s) = pair();
    on_hart(0);
    open_delivery(0);
    assert!(hold(0, b"x"), "precondition: hart 0's delivery holds a packet");
    on_hart(1);
    while hold(1, b"y") {}
    assert_eq!(free_slots(), 0, "precondition: hart 1 filled the hold");
    on_hart(0);
    let drops = crate::ip::loopback_drops();
    assert_eq!(c.send_data(b"abc"), 0, "a full hold is a passing refusal: nothing taken, the caller tries again");
    assert!(!tcp::is_unacked(c), "the refused bytes are not in the stream");
    assert_eq!(crate::ip::loopback_drops(), drops + 1, "the refusal is counted");
    on_hart(1);
    drain(1, |_, _, _| {});
    on_hart(0);
    close_delivery(0);
    assert_eq!(c.send_data(b"abc"), 3);
    assert_eq!(read_all(s, 3, || true), b"abc");
    for h in [c, s, l] { h.abort(); }
}

/// One hart's chain of answers cannot take the last free slot while another hart's delivery holds nothing yet.
/// **Canary** `loopback-hold-fair-canary`: hart 0 takes every slot, and hart 1's first answer is refused.
#[test]
fn busy_hart_leaves_one_slot() {
    let _g = begin();
    let _q = quiet();
    on_hart(1);
    open_delivery(1);
    on_hart(0);
    open_delivery(0);
    while hold(0, b"x") {}
    assert_eq!(free_slots(), 1, "hart 0 kept one slot back for hart 1, which holds nothing");
    on_hart(1);
    assert!(hold(1, b"y"), "hart 1's first packet fits");
    assert_eq!(held(1), 1);
    assert!(!hold(1, b"z"), "hart 1's second does not: no slot is left");
}

/// A segment lost after its send said it left (past a drain's budget) is carried by the retransmission timer, and the bytes arrive in order.
/// **Canary** `tcp-rto-off` (tools/test/mutants.tsv): the timer never resends, and the hole stays.
#[test]
fn timer_resends_silently_lost_segment() {
    let _g = begin();
    let _q = quiet();
    let (l, c, s) = pair();
    on_hart(0);
    open_delivery(0);
    assert_eq!(c.send_data(b"first"), 5, "held for the delivery in progress, so taken");
    drain(0, |_, _, _| {});
    close_delivery(0);
    assert_eq!(c.send_data(b"second"), 6);
    let before = tcp::retransmits();
    assert_eq!(read_all(s, 11, || true), b"firstsecond");
    assert!(tcp::retransmits() > before, "the hole was filled by a resend");
    for h in [c, s, l] { h.abort(); }
}

/// The receiver's duplicate ACK finds the hold full. It is held again, so the next poll pass sends it.
/// **Canary** `tcp-ack-refused-canary`: the refused ACK counts as sent, and the sender learns nothing until its timer.
#[test]
fn refused_ack_waits_next_pass() {
    let _g = begin();
    let _q = quiet();
    let (l, c, s) = pair();
    open_delivery(0);
    assert_eq!(c.send_data(b"first"), 5);
    drain(0, |_, _, _| {});
    close_delivery(0);
    tcp::flush_held_acks(false);
    on_hart(1);
    while hold(1, b"y") {}
    on_hart(0);
    assert_eq!(c.send_data(b"second"), 6, "delivered at once: no delivery is in progress on hart 0");
    assert!(tcp::flush_held_acks(false) >= 1, "the duplicate ACK the hold refused was not held again");
    on_hart(1);
    drain(1, |_, _, _| {});
    on_hart(0);
    assert_eq!(read_all(s, 11, || true), b"firstsecond");
    for h in [c, s, l] { h.abort(); }
}

/// The NIC refuses a held window update when its timer sends it. It is held again and leaves at the next delayed-ACK deadline, not with
/// the keep-alive tens of seconds later.
/// **Canary** `tcp-ack-refused-canary`; mutant `tcp-held-ack-refused-lost` (tools/test/mutants.tsv): the flush drops the refused ACK.
#[test]
fn held_ack_refused_is_kept() {
    use crate::tcp_window_sites::{established_with_full_buffer, HELD_READ_MAX, SMSS};
    host_needs!(azos_limits::TCP_DELACK_MS != 0, "CONFIG_TCP_DELACK_MS=40");
    host_needs!(HELD_READ_MAX > SMSS, "CONFIG_TCP_BUF_SIZE=131072+CONFIG_TCP_WINDOW_UPDATE_SHIFT=2");
    let _g = begin();
    let (idx, _ours, theirs) = established_with_full_buffer(7335, 46535);
    let mut buf = [0u8; 4096];
    let n = 4096.min(HELD_READ_MAX);
    assert_eq!(tcp::recv(idx, &mut buf[..n]), n as i32);
    assert_eq!(crate::wire::sent_count(), 0, "precondition: the window update is held");
    let d = tcp::next_deadline().expect("a held ACK has a deadline");
    crate::raw::REFUSE.store(1, Ordering::SeqCst);
    azos_drv_irqchip::clint::set_test_time(d);
    tcp::tcp_tick();
    assert_eq!(crate::raw::REFUSE.load(Ordering::SeqCst), 0, "precondition: the timer sent the held ACK and the NIC refused it");
    assert_eq!(crate::wire::sent_count(), 0);
    let delack = azos_limits::TCP_DELACK_MS as u64 * (azos_time::TIMER_FREQ / 1000);
    let again = tcp::next_deadline().expect("the refused ACK is still owed");
    assert!(again <= d + delack, "the refused ACK waits until {again}, past the delayed-ACK deadline {}", d + delack);
    azos_drv_irqchip::clint::set_test_time(again);
    tcp::tcp_tick();
    let out = outbound();
    assert_eq!(out.len(), 1, "the refused ACK left at its new deadline");
    assert_eq!((out[0].flags & 0x17, out[0].ack, out[0].payload_len), (0x10, theirs, 0), "a pure ACK of every byte received");
}

/// Two threads send on one stream at once while every seventh packet inside the node is lost, ACKs included. Each sender's bytes arrive
/// whole and in its order, within a bounded number of timer passes.
/// **Canary** `tcp-rto-off` (tools/test/mutants.tsv): a lost segment no ACK resends is never sent again.
#[test]
fn two_senders_recover_every_loss() {
    const EACH: u32 = 8 * 1024;
    let _g = begin();
    let _q = quiet();
    let (l, c, s) = pair();
    let (drops, resent) = (crate::ip::loopback_drops(), tcp::retransmits());
    lose_every(7);
    static DONE: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
    let senders: Vec<_> = (0..2u8).map(|id| {
        DONE[id as usize].store(false, Ordering::SeqCst);
        std::thread::spawn(move || {
            let wall = Instant::now() + Duration::from_secs(20);
            let mut j = 0u32;
            while j < EACH {
                assert!(Instant::now() < wall, "sender {id}: 20 s and {j} of {EACH} bytes taken");
                let want = ((j % 7 + 1) * 97).min(EACH - j);
                let part: Vec<u8> = (j..j + want).map(|k| (id << 7) | (k & 0x7F) as u8).collect();
                let n = c.send_data(&part);
                assert!(n >= 0, "sender {id}: the stream was cut after {j} bytes");
                j += n as u32;
                if n == 0 { std::thread::yield_now(); }
            }
            DONE[id as usize].store(true, Ordering::SeqCst);
        })
    }).collect();
    let mut idle = 0u32;
    let got = read_all(s, 2 * EACH as usize, || {
        idle += 1;
        let quiet = idle % 64 == 0 || DONE.iter().all(|d| d.load(Ordering::SeqCst));
        if quiet { idle = 0; }
        quiet
    });
    for t in senders { t.join().expect("a sender panicked"); }
    let mut next = [0u32; 2];
    for (at, &b) in got.iter().enumerate() {
        let id = usize::from(b >> 7);
        assert_eq!(b & 0x7F, (next[id] & 0x7F) as u8, "byte {at}: sender {id}'s byte {} lost, doubled or moved", next[id]);
        next[id] += 1;
    }
    assert_eq!(next, [EACH; 2], "each sender's bytes, whole");
    assert!(crate::ip::loopback_drops() > drops, "precondition: packets were lost");
    assert!(tcp::retransmits() > resent, "the losses were resent");
    lose_every(0);
    for h in [c, s, l] { h.abort(); }
}
