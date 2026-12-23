// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A connection belongs to the listener that received it, or to whoever dialled it. The port it uses gives nobody else a claim.

use super::socket::{self, SockAddr, ACCEPT_NO_SOCKET, MAX_SOCKETS_PER_TASK, SOCK_OWNER_KERNEL};
use super::tcp_options::{handshake, mss, open_active, seg, sent};
use super::tcp_rx::*;
use super::{tcp, wire};
use azos_abi::net::SocketKind;

const A: u32 = 81;
const B: u32 = 82;
const PORT: u16 = 7860;
const PEER_PORT: u16 = 42860;
const PEER_ISN: u32 = 0x6100_0000;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH_ACK: u8 = 0x18;
const WIN: u16 = 4096;

fn bound(owner: u32, port: u16) -> i32 {
    let fd = socket::socket_create_owned(SocketKind::TCP4, owner);
    assert!(fd >= 0, "no free socket");
    assert_eq!(socket::socket_bind(fd, &SockAddr::v4([0; 4], port)), 0);
    fd
}

pub(super) fn listening(owner: u32, port: u16) -> i32 {
    let fd = bound(owner, port);
    assert_eq!(socket::socket_listen_bound(fd), 0, "port {port} is free to listen on");
    fd
}

/// **Canary** `tcp-accept-by-port-canary`: B is handed A's connection.
#[test]
fn accept_ignores_outbound_connection() {
    let _g = begin();
    // A dialled out from PORT, and B then listens there.
    let (a, ours, theirs) = open_active(PORT, 443, PEER_ISN, &mss(1460), WIN);
    let b = listening(B, PORT);
    assert_eq!(socket::socket_accept_owned(b, B), -1, "B was handed the connection A opened");
    deliver(&seg(443, PORT, theirs, ours, PSH_ACK, WIN, &[], b"secret"));
    assert_eq!(socket::socket_accept_owned(b, B), -1);
    let mut buf = [0u8; 16];
    assert_eq!(tcp::recv(a, &mut buf), 6, "A still reads its own stream");

    handshake(PORT, PEER_PORT, PEER_ISN, &mss(1460), WIN);
    assert!(socket::socket_accept_owned(b, B) >= 0, "B accepts what B received");
    assert_eq!(socket::socket_accept_owned(b, B), -1);
}

#[test]
fn bound_socket_accepts_nothing() {
    let _g = begin();
    let a = listening(A, PORT);
    handshake(PORT, PEER_PORT, PEER_ISN, &mss(1460), WIN);
    let b = bound(B, PORT);
    assert_eq!(socket::socket_accept_owned(b, B), -1, "a socket that never listened took A's client");
    assert_eq!(socket::socket_listen_bound(b), -1, "A listens there");
    assert_eq!(socket::socket_accept_owned(b, B), -1);
    let conn = socket::socket_accept_owned(a, A);
    assert!(conn >= 0, "A accepts its client");
    assert_eq!(socket::socket_accept_owned(conn, A), -1, "a connection is not a listener");
}

/// **Canary** `tcp-orphan-children-canary`: the connections stay, for nobody.
#[test]
fn closed_listener_resets_its_children() {
    let _g = begin();
    let a = listening(A, PORT);
    let (_, ours, _, _) = handshake(PORT, PEER_PORT, PEER_ISN, &mss(1460), WIN);
    deliver(&seg(PEER_PORT + 1, PORT, PEER_ISN, 0, SYN, WIN, &mss(1460), &[]));
    let iss = sent().pop().expect("a SYN-ACK").seq;
    assert_eq!(count_in(tcp::TcpState::SynRcvd), 1);

    wire::clear_sent();
    socket::socket_release_all(A);
    assert_eq!(socket::socket_owner(a), None);
    let closed = count_in(tcp::TcpState::Closed);
    assert_eq!(closed, tcp::TCP_MAX_CONNS, "what nobody accepted still holds slots");
    let resets: Vec<u32> = sent().iter().filter(|s| s.flags & RST != 0).map(|s| s.seq).collect();
    assert_eq!(resets, [ours, iss.wrapping_add(1)], "each peer is told, at the sequence it waits for");

    let b = listening(B, PORT);
    assert_eq!(socket::socket_accept_owned(b, B), -1, "B received A's clients");
}

#[test]
fn accepted_connection_outlives_listener() {
    let _g = begin();
    let a = listening(A, PORT);
    let (_, ours, theirs, _) = handshake(PORT, PEER_PORT, PEER_ISN, &mss(1460), WIN);
    let conn = socket::socket_accept_owned(a, A);
    assert!(conn >= 0);
    socket::socket_close(a);
    deliver(&seg(PEER_PORT, PORT, theirs, ours, PSH_ACK, WIN, &[], b"still"));
    let mut buf = [0u8; 16];
    assert_eq!(socket::socket_recv(conn, &mut buf), 5);
    let b = listening(B, PORT);
    assert_eq!(socket::socket_accept_owned(b, B), -1, "an accepted connection is not accepted again");
}

/// **Canary** `tcp-accept-loses-canary`: the connection leaves the queue, held by nobody.
#[test]
fn full_share_keeps_connection_queued() {
    let _g = begin();
    let a = listening(A, PORT);
    handshake(PORT, PEER_PORT, PEER_ISN, &mss(1460), WIN);
    let mine: Vec<i32> = (1..MAX_SOCKETS_PER_TASK).map(|_| bound(A, 0)).collect();
    assert_eq!(socket::socket_accept_owned(a, A), ACCEPT_NO_SOCKET, "an accept past the owner's share");
    socket::socket_close(mine[0]);
    let conn = socket::socket_accept_owned(a, A);
    assert!(conn >= 0, "the connection waited for a socket, answer {conn}");
    assert_eq!(socket::socket_owner(conn), Some(A));
    socket::socket_close(conn);
    mine[1..].iter().for_each(|&fd| socket::socket_close(fd));

    handshake(PORT, PEER_PORT + 1, PEER_ISN, &mss(1460), WIN);
    let mut others = Vec::new();
    loop {
        let fd = socket::socket_create_owned(SocketKind::TCP4, SOCK_OWNER_KERNEL);
        if fd < 0 { break; }
        others.push(fd);
    }
    assert_eq!(socket::socket_accept_owned(a, A), ACCEPT_NO_SOCKET, "the table is full");
    socket::socket_close(others[0]);
    assert!(socket::socket_accept_owned(a, A) >= 0, "the connection waited for the table");
}
