// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A segment in flight holds a slot and its generation, not a bare index: a slot reissued meanwhile is not written.
//! SYN admission and the half-open reaper decide and act in one lock hold.

use super::raw::ON_SEND;
use super::tcp_rx::*;
use super::{tcp, wire};
use azos_limits::TCP_MAX_CONNS;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Barrier, Mutex};

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PORT: u16 = 7840;
const PEER_PORT: u16 = 7841;
const OTHER_PORT: u16 = 7842;
const PEER_ISN: u32 = 0x6100_0000;
const HALF_OPEN_CAP: usize = TCP_MAX_CONNS / 2;
const ROUNDS: usize = 300;

static VICTIM: Mutex<Option<tcp::TcpHandle>> = Mutex::new(None);
static REUSED: Mutex<Option<tcp::TcpHandle>> = Mutex::new(None);

/// Inside a send: the connection is dropped and a new dial takes its slot.
fn recycle_victim() {
    let a = VICTIM.lock().unwrap().take().expect("a victim to drop");
    a.abort();
    *REUSED.lock().unwrap() = tcp::TcpHandle::connect(PEER_IP, OTHER_PORT, 0);
}

fn last_syn() -> (u16, u32) {
    let s = wire::sent().into_iter().rev().find(|s| s.payload[13] & SYN != 0).expect("a SYN left");
    let p = &s.payload;
    (u16::from_be_bytes([p[0], p[1]]), u32::from_be_bytes([p[4], p[5], p[6], p[7]]))
}

fn half_open() -> usize {
    count_in(tcp::TcpState::SynRcvd)
}

#[test]
fn recycled_slot_gets_no_payload() {
    let _g = begin();
    let (idx, _, peer_next) = establish(PORT, PEER_PORT, PEER_ISN);
    let a = tcp::TcpHandle::find(PORT, tcp::TcpState::Established).expect("the accepted connection");
    assert_eq!(a.slot(), idx);

    let seg = vec![0x5a; a.remote_mss() as usize];
    for _ in 0..4 {
        if a.send_data(&seg) <= 0 { break; }
    }
    let flight: Vec<_> = outbound().into_iter().filter(|o| o.payload_len > 0).collect();
    assert!(flight.len() >= 2, "two segments in flight, got {}", flight.len());
    azos_drv_irqchip::clint::set_test_time(tcp::next_deadline().expect("a retransmission is armed"));
    tcp::tcp_tick();

    *VICTIM.lock().unwrap() = Some(a);
    *ON_SEND.lock().unwrap() = Some(recycle_victim);
    let ack = flight[0].seq.wrapping_add(flight[0].payload_len as u32);
    deliver(&segment(PEER_PORT, PORT, peer_next, ack, ACK, u16::MAX, b"payload of the first owner"));

    let b = REUSED.lock().unwrap().take().expect("the ACK's retransmission ran the hook");
    assert_eq!(b.slot(), idx, "the new dial took the dropped connection's slot");
    let (sport, iss) = last_syn();
    deliver(&segment(OTHER_PORT, sport, PEER_ISN, iss.wrapping_add(1), SYN | ACK, u16::MAX, &[]));
    assert!(b.state() == tcp::TcpState::Established, "{}", st(b.state()));
    let mut buf = [0u8; 64];
    assert!(b.recv(&mut buf) <= 0, "the new connection read bytes the first owner's segment carried");
    b.abort();
}

#[test]
fn syn_admission_is_atomic() {
    let _g = begin();
    const RACERS: u16 = 4;
    for round in 0..ROUNDS {
        clean();
        assert!(tcp::TcpHandle::listen(PORT).is_some(), "round {round}: a listener");
        for i in 0..(HALF_OPEN_CAP - 1) as u16 {
            deliver(&segment(40_000 + i, PORT, PEER_ISN, 0, SYN, 4096, &[]));
        }
        assert_eq!(half_open(), HALF_OPEN_CAP - 1, "round {round}: one below the cap");
        let gate = Barrier::new(RACERS as usize);
        std::thread::scope(|s| {
            for t in 0..RACERS {
                let gate = &gate;
                s.spawn(move || {
                    gate.wait();
                    deliver(&segment(41_000 + t, PORT, PEER_ISN, 0, SYN, 4096, &[]));
                });
            }
        });
        assert!(half_open() <= HALF_OPEN_CAP,
            "round {round}: {} half-open connections, the cap is {HALF_OPEN_CAP}", half_open());
    }
    clean();
}

#[test]
fn reaper_skips_recycled_slot() {
    let _g = begin();
    assert!(tcp::TcpHandle::listen(PORT).is_some());
    for i in 0..HALF_OPEN_CAP as u16 {
        deliver(&segment(40_000 + i, PORT, PEER_ISN, 0, SYN, 4096, &[]));
    }
    let killed = AtomicUsize::new(0);
    let go = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            go.wait();
            for i in 0..(ROUNDS * 4) as u16 {
                deliver(&segment(42_000 + i, PORT, PEER_ISN, 0, SYN, 4096, &[]));
            }
        });
        s.spawn(|| {
            go.wait();
            for _ in 0..ROUNDS * 4 {
                let Some(h) = tcp::TcpHandle::connect(PEER_IP, OTHER_PORT, 0) else { continue };
                if h.state() != tcp::TcpState::SynSent {
                    killed.fetch_add(1, Relaxed);
                }
                h.abort();
            }
        });
    });
    assert_eq!(killed.load(Relaxed), 0, "the reaper closed a dial that took a reaped slot's index");
    clean();
}
