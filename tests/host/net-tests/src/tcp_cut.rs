// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A send on a stream the stack cut says how: `PeerReset` after a reset it took, `PeerLost` after a peer that stopped
//! answering, and the bare refusal for anything else. Canary `tcp-end-unmarked-canary`: no cut is recorded.

use super::accept_owner::listening;
use super::socket;
use super::tcp_options::{handshake, mss};
use super::tcp_rx::*;
use super::tcp;
use azos_abi::error::Status;
use azos_abi::net::SocketKind;

const OWNER: u32 = 98;
const RST: u8 = 0x04;
const SECOND: u64 = 1_000 * 10_000;

fn word(s: Status) -> i32 {
    -(s as i32)
}

/// The accepted end of a client from `peer_port` on the listener `l`: its socket and the peer's next sequence number.
fn accepted(l: i32, port: u16, peer_port: u16, isn: u32) -> (i32, u32) {
    let (_, _, theirs, _) = handshake(port, peer_port, isn, &mss(1460), 4096);
    let fd = socket::socket_accept_owned(l, OWNER);
    assert!(fd >= 0, "the client was accepted");
    assert_eq!(socket::socket_send(fd, b"live"), 4, "a live stream takes the bytes");
    (fd, theirs)
}

fn conn(fd: i32) -> tcp::TcpHandle {
    socket::socket_tcp_conn(fd).expect("the socket holds its connection")
}

/// **Canary** `tcp-end-unmarked-canary`: the send answers the bare refusal.
#[test]
fn a_send_after_the_peers_reset_answers_peer_reset() {
    let _g = begin();
    let l = listening(OWNER, 7350);
    let (fd, theirs) = accepted(l, 7350, 43500, 0x5100_0000);
    deliver(&segment(43500, 7350, theirs, 0, RST, 4096, &[]));
    assert!(tcp::conn_state(conn(fd)) == tcp::TcpState::Closed, "precondition: the reset was taken");
    assert_eq!(socket::socket_send(fd, b"x"), word(Status::PeerReset));
    assert_eq!(socket::socket_send_with_yield(fd, b"x", || {}), word(Status::PeerReset));
}

/// **Canary** `tcp-end-unmarked-canary`: the send answers the bare refusal.
#[test]
fn a_send_after_the_retransmissions_ran_out_answers_peer_lost() {
    let _g = begin();
    let l = listening(OWNER, 7351);
    let (fd, _) = accepted(l, 7351, 43510, 0x5200_0000);
    let mut t = 10_000;
    for _ in 0..40 {
        if tcp::conn_state(conn(fd)) == tcp::TcpState::Closed { break; }
        t += 61 * SECOND;
        azos_drv_irqchip::clint::set_test_time(t);
        tcp::tcp_tick();
    }
    assert!(tcp::conn_state(conn(fd)) == tcp::TcpState::Closed, "precondition: the stack gave the connection up");
    assert_eq!(socket::socket_send(fd, b"x"), word(Status::PeerLost));
}

/// The cause is kept for the connection that was cut, not for its slot: a later connection on the slot that ends by our own
/// close was never cut, and the first one's socket still says how it was.
#[test]
fn the_cut_belongs_to_its_connection_not_to_its_slot() {
    let _g = begin();
    let l = listening(OWNER, 7352);
    let (a, theirs) = accepted(l, 7352, 43520, 0x5300_0000);
    let first = conn(a);
    deliver(&segment(43520, 7352, theirs, 0, RST, 4096, &[]));
    let (b, _) = accepted(l, 7352, 43521, 0x5400_0000);
    let second = conn(b);
    assert_eq!(first.slot(), second.slot(), "precondition: the second client took the first one's slot");
    assert_eq!(socket::socket_send(a, b"x"), word(Status::PeerReset), "the reused slot forgot the first cut");
    tcp::close(second);
    tcp::close(second);
    assert!(tcp::conn_state(second) == tcp::TcpState::Closed, "precondition: our close ended it");
    assert_eq!(tcp::end::of(second), None, "a connection this side closed was never cut");
}

#[test]
fn a_stream_with_no_connection_is_refused_bare() {
    let _g = begin();
    let fd = socket::socket_create_owned(SocketKind::TCP4, OWNER);
    assert!(fd >= 0, "no free socket");
    assert_eq!(socket::socket_send(fd, b"x"), -1);
}
