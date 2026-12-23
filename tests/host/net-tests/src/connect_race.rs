// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What another hart does while a segment is on its way out: `raw::ON_SEND` runs it inside the send, after the frame left.

use super::raw::ON_SEND;
use super::tcp_rx::*;
use super::{socket, tcp, wire};
use azos_abi::net::SocketKind;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::Relaxed};
use std::sync::Mutex;

mod udp;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const RST: u8 = 0x04;
const FIN: u8 = 0x01;
const PORT: u16 = 7830;
const PEER_PORT: u16 = 7831;
const PEER_ISN: u32 = 0x5100_0000;

static FD: AtomicI32 = AtomicI32::new(-1);
static SEQ: AtomicU32 = AtomicU32::new(0);
static TAKEN: Mutex<Option<tcp::TcpHandle>> = Mutex::new(None);

fn on_send(f: fn()) {
    *ON_SEND.lock().unwrap() = Some(f);
}

/// The last SYN on the wire: its source port and sequence number.
fn last_syn() -> (u16, u32) {
    let s = wire::sent().into_iter().rev().find(|s| s.payload[13] & SYN != 0).expect("a SYN left");
    let p = &s.payload;
    (u16::from_be_bytes([p[0], p[1]]), u32::from_be_bytes([p[4], p[5], p[6], p[7]]))
}

/// The peer accepts the last SYN.
fn syn_ack_last() {
    let (sport, iss) = last_syn();
    deliver(&segment(PEER_PORT, sport, PEER_ISN, iss.wrapping_add(1), SYN | ACK, u16::MAX, &[]));
}

/// The peer refuses the last SYN.
fn refuse_last() {
    let (sport, iss) = last_syn();
    deliver(&segment(PEER_PORT, sport, 0, iss.wrapping_add(1), RST | ACK, 0, &[]));
}

/// Full segments `h` sends before its window, which no ACK opens, refuses more.
fn first_flight(h: tcp::TcpHandle) -> usize {
    wire::clear_sent();
    let seg = vec![0x5a; h.remote_mss() as usize];
    for _ in 0..32 {
        if h.send_data(&seg) <= 0 { break; }
    }
    outbound().iter().filter(|o| o.payload_len > 0).count()
}

fn to_peer() -> socket::WireAddr {
    socket::WireAddr::V4(socket::SockAddr::v4(PEER_IP, PEER_PORT))
}

/// The socket is closed and another takes its index while its SYN leaves.
fn reuse_the_socket() {
    let fd = FD.load(Relaxed);
    socket::socket_close(fd);
    socket::reuse_index_for_test(fd);
    let new = socket::socket_create(SocketKind::TCP4);
    assert!(super::same_index(new, fd), "the new socket has the same index");
    FD.store(new, Relaxed);
}

fn fresh_socket() -> i32 {
    let fd = socket::socket_create(SocketKind::TCP4);
    assert!(fd >= 0, "no free socket");
    FD.store(fd, Relaxed);
    fd
}

fn nothing_handed_over(how: &str) {
    let fd = FD.load(Relaxed);
    assert!(socket::socket_tcp_conn(fd).is_none(), "{how}: the new socket holds a connection it never asked for");
    assert_eq!(count_in(tcp::TcpState::SynSent) + count_in(tcp::TcpState::Established), 0,
        "{how}: nobody holds the connection, and it was given up");
    socket::socket_close(fd);
}

#[test]
fn remade_socket_in_syn_nothing() {
    let _g = begin();

    let fd = fresh_socket();
    on_send(reuse_the_socket);
    assert_eq!(socket::socket_connect_start(fd, &to_peer()), -1, "the ring's connect lost its socket");
    nothing_handed_over("ring connect");

    let fd = fresh_socket();
    on_send(reuse_the_socket);
    assert_eq!(socket::socket_connect(fd, &socket::SockAddr::v4(PEER_IP, PEER_PORT), 0), -1);
    nothing_handed_over("kernel connect");

    let fd = fresh_socket();
    on_send(|| {
        reuse_the_socket();
        syn_ack_last();
    });
    let rc = socket::socket_connect_with_yield(fd, &socket::SockAddr::v4(PEER_IP, PEER_PORT), 0,
        socket::NO_DEADLINE, || panic!("the handshake ended inside the send"));
    assert_eq!(rc, -1, "the blocking connect lost its socket");
    nothing_handed_over("blocking connect");
}

#[test]
fn parked_connect_sees_own_attempt() {
    let _g = begin();
    let fd = socket::socket_create(SocketKind::TCP4);
    let start = || {
        let a = socket::socket_connect_start(fd, &to_peer());
        assert!(a > 0, "a running handshake answers its attempt, not {a}");
        a as u32
    };
    let first = start();
    refuse_last();
    let second = start();
    assert_ne!(first, second);

    socket::socket_connect_abort(fd, first);
    assert_eq!(count_in(tcp::TcpState::SynSent), 1, "the first entry's deadline gave up the second attempt");
    assert_eq!(socket::socket_connect_poll(fd, first), -1, "the first attempt was refused");
    assert_eq!(socket::socket_connect_poll(fd, second), socket::CONNECT_PENDING);

    syn_ack_last();
    assert_eq!(socket::socket_connect_poll(fd, first), -1, "the second attempt's success is not the first's");
    assert_eq!(socket::socket_connect_poll(fd, second), 0);
    socket::socket_close(fd);
}

#[test]
fn syn_retry_answered_in_send() {
    let _g = begin();
    let c = tcp::TcpHandle::connect(PEER_IP, PEER_PORT, 0).expect("connect");
    wire::clear_sent();
    azos_drv_irqchip::clint::set_test_time(tcp::next_deadline().expect("SYN retry armed"));
    on_send(syn_ack_last);
    tcp::tcp_tick();
    assert!(c.state() == tcp::TcpState::Established, "the retry's answer: {}", st(c.state()));
    assert_eq!(first_flight(c), 1, "RFC 5681 §3.1: one segment after a retransmitted SYN");
    c.abort();
}

#[test]
fn fin_retry_slot_taken() {
    let _g = begin();
    let (idx, _, theirs) = establish(PORT, PEER_PORT, PEER_ISN);
    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait1);
    SEQ.store(theirs, Relaxed);
    azos_drv_irqchip::clint::set_test_time(tcp::next_deadline().expect("FIN retry armed"));
    on_send(reset_and_take_the_slot);
    tcp::tcp_tick();
    let c = TAKEN.lock().unwrap().take().expect("a slot for the new dial");
    assert_eq!(c.slot(), idx, "the new dial took the reset connection's slot");
    let (sport, iss) = last_syn();
    deliver(&segment(PEER_PORT + 1, sport, PEER_ISN, iss.wrapping_add(1), SYN | ACK, u16::MAX, &[]));
    assert!(c.state() == tcp::TcpState::Established, "{}", st(c.state()));
    assert!(first_flight(c) > 1, "the new connection's SYN was never retried: its initial window is not one segment");
    c.abort();
}

/// On the FIN retry: the peer resets, and a new dial takes the freed slot.
fn reset_and_take_the_slot() {
    if outbound().last().is_none_or(|o| o.flags & FIN == 0) {
        on_send(reset_and_take_the_slot);
        return;
    }
    deliver(&segment(PEER_PORT, PORT, SEQ.load(Relaxed), 0, RST, 0, &[]));
    *TAKEN.lock().unwrap() = tcp::TcpHandle::connect(PEER_IP, PEER_PORT + 1, 0);
}

