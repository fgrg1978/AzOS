// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A program that binds localhost means nobody else: from the wire the port is closed, and says so.
//! **Canaries**: `loopback-bind-open-canary` (the port is open to the network), `foreign-bind-canary`, `ipv6-loopback-src-canary`.

use super::socket::{self, SockAddr, SockAddr6};
use super::tcp_rx::*;
use super::{ip, ipv6, tcp, udp, wire};
use azos_abi::net::SocketKind;

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ANY6: [u8; 16] = [0; 16];
const PEER6: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];

fn bound(kind: SocketKind, v4: [u8; 4], v6: [u8; 16], port: u16) -> i32 {
    let fd = socket::socket_create(kind);
    let r = if kind.v6() { socket::socket_bind6(fd, &SockAddr6 { port, addr: v6 }) } else { socket::socket_bind(fd, &SockAddr::v4(v4, port)) };
    assert_eq!(r, 0, "bind {v4:?} {v6:02x?}");
    fd
}

/// Both ways to listen, with a backlog and without.
#[test]
fn loopback_listener_is_private() {
    let _g = begin();
    for (addr, port, backlog) in [([127, 0, 0, 1], 7340u16, 0usize), ([127, 9, 9, 9], 7341, 2), ([0; 4], 7342, 2)] {
        let private = addr != [0; 4];
        let fd = bound(SocketKind::TCP4, addr, ANY6, port);
        assert_eq!(socket::socket_listen_bound_backlog(fd, backlog), 0);
        wire::clear_sent();
        deliver(&segment(40340, port, 0x4000, 0, SYN, 4096, &[]));
        let answer = outbound().last().expect("an answer").flags;
        assert_eq!(answer & RST != 0, private, "{addr:?} answered {answer:#x}");
        assert_eq!(count_in(tcp::TcpState::SynRcvd), !private as usize);
        // The node itself, by its own address.
        let c = tcp::TcpHandle::connect(OUR_IP, port, 0).expect("connect");
        assert!(c.state() == tcp::TcpState::Established, "{addr:?} is closed to the node itself");
        c.abort();
        socket::socket_close(fd);
    }
}

#[test]
fn loopback_datagrams_are_private() {
    let _g = begin();
    let mut buf = [0u8; 4];
    for (addr, port) in [([127, 0, 0, 1], 7343u16), ([0; 4], 7344)] {
        let fd = bound(SocketKind::UDP4, addr, ANY6, port);
        let from_wire = [&40341u16.to_be_bytes()[..], &port.to_be_bytes(), &9u16.to_be_bytes(), &[0; 2], b"x"].concat();
        udp::handle_ingress(&PEER_IP, &OUR_IP, &from_wire, true);
        assert_eq!(socket::socket_recv(fd, &mut buf) == 1, addr == [0; 4], "{addr:?}: a datagram from the wire");
        udp::handle_ingress(&OUR_IP, &OUR_IP, &from_wire, false);
        assert_eq!(socket::socket_recv(fd, &mut buf), 1, "{addr:?}: a datagram of the node");
        socket::socket_close(fd);
    }
}

#[test]
fn ipv6_loopback_bind_is_private() {
    let _g = begin();
    ipv6::ipv6_init(&OUR_MAC);
    let me = ipv6::ipv6_link_local();
    let checked = |proto: u8, at: usize, mut body: Vec<u8>| {
        let sum = ipv6::pseudo_checksum(&PEER6, &me, proto, &body);
        body[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        body
    };
    let mut buf = [0u8; 4];
    for (addr, port) in [(ipv6::LOOPBACK, 7345u16), (ANY6, 7346)] {
        let private = addr == ipv6::LOOPBACK;
        let t = bound(SocketKind::TCP6, [0; 4], addr, port);
        assert_eq!(socket::socket_listen_bound_backlog(t, 2), 0);
        let mut syn = segment(40342, port, 0x5000, 0, SYN, 4096, &[]);
        syn[16..18].fill(0);
        tcp::handle_checked_v6(&PEER6, &me, &checked(ipv6::NEXTHDR_TCP, 16, syn), false);
        assert_eq!(count_in(tcp::TcpState::SynRcvd), !private as usize, "{addr:02x?}");
        socket::socket_close(t);

        let u = bound(SocketKind::UDP6, [0; 4], addr, port);
        let d = [&40343u16.to_be_bytes()[..], &port.to_be_bytes(), &9u16.to_be_bytes(), &[0; 2], b"x"].concat();
        udp::udpv6_rx(&PEER6, &me, &checked(ipv6::NEXTHDR_UDP, 6, d));
        assert_eq!(socket::socket_recv(u, &mut buf) == 1, !private, "{addr:02x?}");
        socket::socket_close(u);
    }
}

/// **Canary** `foreign-bind-canary`.
#[test]
fn foreign_address_is_not_bound() {
    let _g = begin();
    for (kind, port) in [(SocketKind::TCP4, 7347u16), (SocketKind::UDP4, 7348)] {
        let fd = socket::socket_create(kind);
        assert_eq!(socket::socket_bind(fd, &SockAddr::v4(PEER_IP, port)), -1, "another host's address");
        for ours in [OUR_IP, [0; 4], [224, 0, 0, 251], [255; 4]] { assert!(ip::may_bind(&ours), "{ours:?}"); }
        assert_eq!(socket::socket_bind(fd, &SockAddr::v4(OUR_IP, port)), 0, "a refused bind left something");
        socket::socket_close(fd);
    }
}

/// The wire says it is us, or speaks to localhost, also while the node has no address and takes any other destination.
/// **Canary** `ipv6-loopback-src-canary`.
#[test]
fn wire_cannot_speak_as_us() {
    let _g = begin();
    ipv6::ipv6_init(&OUR_MAC);
    let me = ipv6::ipv6_link_local();
    for (src, drops) in [(me, 1), (ipv6::LOOPBACK, 1), (PEER6, 0)] {
        let mut f = vec![0u8; 40];
        f[0] = 0x60;
        f[6] = 59;
        f[8..24].copy_from_slice(&src);
        f[24..40].copy_from_slice(&me);
        let before = ip::martian_drops();
        ipv6::ipv6_rx(&f, 40);
        assert_eq!(ip::martian_drops() - before, drops, "from {src:02x?}");
    }
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[9] = ip::IP_PROTO_UDP;
    p[12..16].copy_from_slice(&PEER_IP);
    p[16..20].copy_from_slice(&[127, 0, 0, 1]);
    for ours in [OUR_IP, [0; 4]] {
        let before = ip::martian_drops();
        ip::handle_wire(&p, &OUR_MAC, &ours, &OUR_MAC);
        assert_eq!(ip::martian_drops() - before, 1, "with address {ours:?}");
    }
}
