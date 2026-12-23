// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A socket holds one port, and a closed one holds none: its table entry may already be somebody else's.

use super::socket::{self, SockAddr};
use super::tcp_rx::*;
use super::{tcp, udp};
use azos_abi::net::SocketKind;

const A: u32 = 91;
const B: u32 = 92;
const PEER: [u8; 4] = [10, 0, 0, 9];

pub(super) fn start() -> std::sync::MutexGuard<'static, ()> {
    let g = begin();
    for i in 0..udp::UDP_MAX_SOCKETS {
        udp::unbind(i);
    }
    g
}

pub(super) fn datagram(to: u16, payload: &[u8]) {
    let mut d = Vec::new();
    d.extend_from_slice(&5000u16.to_be_bytes());
    d.extend_from_slice(&to.to_be_bytes());
    d.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    let pseudo = super::wire::pseudo_checksum(&PEER, &OUR_IP, 17, d.len() as u16);
    let ck = tcp::tcp_checksum(pseudo, &d);
    d[6..8].copy_from_slice(&ck.to_be_bytes());
    udp::handle_checked(&PEER, &OUR_IP, &d);
}

fn udp_ports_taken() -> usize {
    (0..udp::UDP_MAX_SOCKETS).filter(|&i| udp::recv(i, &mut []) != -1).count()
}

/// What an operation of the closed socket holds when it goes on after the close. **Canary** `udp-handle-gen-canary`.
#[test]
fn closed_datagram_port_is_unreachable() {
    let _g = start();
    let old = udp::bind_handle(6300, false, false).expect("a free entry");
    udp::unbind(old);
    let new = udp::bind_handle(6301, false, false).expect("a free entry");
    assert_eq!(old.slot(), new.slot(), "the entry is used again");
    datagram(6301, b"for the new one");

    let mut buf = [0u8; 32];
    assert_eq!(udp::recv(old, &mut buf), -1, "the closed socket read the new one's datagram");
    assert_eq!(udp::sendto(old, &PEER, 53, b"x"), -1, "and sent from its port");
    udp::connect_peer(old, [10, 0, 0, 77], 1);
    udp::unbind(old);
    assert_eq!(udp::recv(new, &mut buf), 15, "the new socket keeps its port and what came to it");
    datagram(6301, b"more");
    assert_eq!(udp::recv(new, &mut buf), 4, "nobody else fixed its peer");
    udp::unbind(new);
}

/// **Canary** `udp-rebind-leak-canary`: the first entry stays bound for ever.
#[test]
fn second_bind_keeps_the_first() {
    let _g = start();
    let fd = socket::socket_create_owned(SocketKind::UDP4, A);
    assert_eq!(socket::socket_bind(fd, &SockAddr::v4([0; 4], 6310)), 0);
    assert_eq!(socket::socket_bind(fd, &SockAddr::v4([0; 4], 6311)), -1, "a socket has one port");
    assert_eq!(udp_ports_taken(), 1);
    datagram(6310, b"first");
    let mut buf = [0u8; 8];
    assert_eq!(socket::socket_recv(fd, &mut buf), 5, "the port it has still works");
    socket::socket_release_all(A);
    assert_eq!(udp_ports_taken(), 0, "a port outlived its owner");

    let b = socket::socket_create_owned(SocketKind::UDP4, B);
    assert_eq!(socket::socket_bind(b, &SockAddr::v4([0; 4], 6310)), 0, "the port is free again");
}

/// **Canary** `tcp-relisten-leak-canary`: the first listener stays for ever.
#[test]
fn second_listen_keeps_the_first() {
    let _g = start();
    let fd = socket::socket_create_owned(SocketKind::TCP4, A);
    assert_eq!(socket::socket_listen(fd, 7870), 0);
    assert_eq!(socket::socket_listen(fd, 7871), -1, "a listening socket listens again");
    assert_eq!(count_in(tcp::TcpState::Listen), 1);
    socket::socket_release_all(A);
    assert_eq!(count_in(tcp::TcpState::Listen), 0, "a listener outlived its owner");
}
