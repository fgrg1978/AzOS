// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frames from the wire whose source cannot be a peer, and TCP to a destination that is not unicast.
//!
//! Each case goes through the harness `net_poll`, which calls `ip::handle_wire` as the kernel's poll pass does.
//! A canary per test: remove the check it names and the test goes red.

use super::tcp;
use super::tcp_rx::*;
use super::{inbound, ip, ipv6, net_poll, udp, wire};

const PROTO_ICMP: u8 = 1;
const PROTO_UDP: u8 = 17;
const SYN: u8 = 0x02;
const PORT: u16 = 7321;
const UDP_PORT: u16 = 7322;
const OTHER_LINK_IP: [u8; 4] = [192, 168, 7, 2];

/// Every source a peer cannot have: ours, loopback, multicast, the limited broadcast, class E.
const MARTIAN: [[u8; 4]; 6] = [
    OUR_IP, [127, 0, 0, 1], [224, 0, 0, 1], [255, 255, 255, 255], [240, 0, 0, 1], [0, 0, 0, 0],
];

struct Links;
impl Drop for Links {
    fn drop(&mut self) { ip::ifaces_reset_for_test(); }
}

/// Our link at `OUR_MAC` and `OUR_IP`/24, and a second one.
fn links() -> Links {
    ip::ifaces_reset_for_test();
    assert_eq!(ip::iface_attach(0, OUR_MAC, 1500, [0; 16]), Some(1));
    assert!(ip::iface_configure(1, OUR_IP, [255, 255, 255, 0], [0; 4]));
    assert_eq!(ip::iface_attach(1, [0x02, 0xBB, 0, 0, 0, 2], 1500, [0; 16]), Some(2));
    assert!(ip::iface_configure(2, OTHER_LINK_IP, [255, 255, 255, 0], [0; 4]));
    Links
}

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let ck = ip::checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(body);
    p
}

fn echo_request() -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1];
    let ck = ip::checksum(&m);
    m[2..4].copy_from_slice(&ck.to_be_bytes());
    m
}

fn datagram(dst_port: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&45000u16.to_be_bytes());
    d.extend_from_slice(&dst_port.to_be_bytes());
    d.extend_from_slice(&12u16.to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(b"data");
    d
}

fn syn(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&45000u16.to_be_bytes());
    s.extend_from_slice(&PORT.to_be_bytes());
    s.extend_from_slice(&1000u32.to_be_bytes());
    s.extend_from_slice(&0u32.to_be_bytes());
    s.push(5 << 4);
    s.push(SYN);
    s.extend_from_slice(&1000u16.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    let ck = tcp::tcp_checksum(wire::pseudo_checksum(&src, &dst, wire::IP_PROTO_TCP, s.len() as u16), &s);
    s[16..18].copy_from_slice(&ck.to_be_bytes());
    s
}

/// A datagram from `PEER_IP` to `dst` with no checksum (RFC 768): admission is what a test of a broadcast destination asks, and TCP is not taken from one.
pub(crate) fn udp_to(dst: [u8; 4], port: u16) -> Vec<u8> {
    ipv4(PROTO_UDP, PEER_IP, dst, &datagram(port))
}

pub(crate) fn udp_arrived(sock: i32) -> bool {
    let mut buf = [0u8; 16];
    udp::recv(sock as usize, &mut buf) >= 0
}

fn poll_one(packet: Vec<u8>) {
    inbound::reset();
    inbound::push_ipv4(&packet);
    net_poll();
    if tcp::TCP_DELACK_PASS_FLUSH {
        tcp::flush_held_acks(false);
    }
}

fn every_martian_source_is_dropped() {
    let listener = tcp::TcpHandle::listen(PORT).expect("listen");
    let sock = udp::bind(UDP_PORT);
    assert!(sock >= 0);
    for src in MARTIAN {
        let before = ip::martian_drops();
        poll_one(ipv4(PROTO_ICMP, src, OUR_IP, &echo_request()));
        poll_one(ipv4(PROTO_UDP, src, OUR_IP, &datagram(UDP_PORT)));
        poll_one(ipv4(wire::IP_PROTO_TCP, src, OUR_IP, &syn(src, OUR_IP)));
        assert_eq!(ip::martian_drops() - before, 3, "{src:?}: ICMP, UDP and TCP each count a drop");
        let mut buf = [0u8; 16];
        assert_eq!(udp::recv(sock as usize, &mut buf), udp::RECV_EMPTY, "{src:?}: the datagram reached the socket");
        assert_eq!(count_in(tcp::TcpState::SynRcvd), 0, "{src:?}: the SYN took a half-open slot");
        assert_eq!(wire::sent_count(), 0, "{src:?}: something was answered");
    }
    udp::unbind(sock as usize);
    listener.close();
}

/// Canary: take the source test out of `ip::handle_wire`, and every source is accepted. Without an interface table our address is known only by the argument.
#[test]
fn martian_source_reaches_nothing() {
    let _g = begin();
    every_martian_source_is_dropped();
}

/// The same with two interfaces, where our address is also in the table.
#[test]
fn martian_source_on_two_links() {
    let _g = begin();
    let _l = links();
    every_martian_source_is_dropped();
}

/// Canary: take the subnet-broadcast or the other-link term out of `martian_source`.
#[test]
fn broadcast_and_own_source_dropped() {
    let _g = begin();
    let _l = links();
    let sock = udp::bind(UDP_PORT);
    assert!(sock >= 0);
    for src in [[10, 0, 0, 255], OTHER_LINK_IP] {
        let before = ip::martian_drops();
        poll_one(ipv4(PROTO_UDP, src, OUR_IP, &datagram(UDP_PORT)));
        assert_eq!(ip::martian_drops() - before, 1, "{src:?}");
        let mut buf = [0u8; 16];
        assert_eq!(udp::recv(sock as usize, &mut buf), udp::RECV_EMPTY, "{src:?}: delivered");
    }
    udp::unbind(sock as usize);
}

/// The control of the two above: a peer on the link is served. Canary: make `martian_source` always true.
#[test]
fn a_peer_source_is_served() {
    let _g = begin();
    let _l = links();
    let sock = udp::bind(UDP_PORT);
    assert!(sock >= 0);
    let before = ip::martian_drops();
    poll_one(ipv4(PROTO_UDP, PEER_IP, OUR_IP, &datagram(UDP_PORT)));
    poll_one(ipv4(PROTO_ICMP, PEER_IP, OUR_IP, &echo_request()));
    assert_eq!(ip::martian_drops(), before);
    let mut buf = [0u8; 16];
    assert_eq!(udp::recv(sock as usize, &mut buf), 4);
    assert_eq!(wire::sent().len(), 1, "the echo request is answered");
    udp::unbind(sock as usize);
}

/// A DHCP client asks from `0.0.0.0` to port 67. Canary: drop the port-67 exception.
#[test]
fn zero_source_reaches_dhcp_server() {
    let _g = begin();
    let _l = links();
    let sock = udp::bind(67);
    assert!(sock >= 0);
    let before = ip::martian_drops();
    poll_one(ipv4(PROTO_UDP, [0; 4], [255; 4], &datagram(67)));
    assert_eq!(ip::martian_drops(), before);
    let mut buf = [0u8; 16];
    assert_eq!(udp::recv(sock as usize, &mut buf), 4);
    udp::unbind(sock as usize);
}

/// A snooping switch's proxy query has source `0.0.0.0` (RFC 4541 §2.1.1) and our report keeps the membership alive. Canary: drop the IGMP exception.
#[test]
fn zero_source_igmp_query_passes() {
    let _g = begin();
    let _l = links();
    let group = [239, 8, 0, 1];
    crate::igmp::join(&group);
    wire::reset();
    let mut q = vec![0x11, 100, 0, 0, 0, 0, 0, 0];
    let ck = ip::checksum(&q);
    q[2..4].copy_from_slice(&ck.to_be_bytes());
    let before = ip::martian_drops();
    poll_one(ipv4(2, [0; 4], [224, 0, 0, 1], &q));
    assert_eq!(ip::martian_drops(), before);
    assert!(wire::sent_count() >= 1, "no membership report left");
    crate::igmp::clear();
}

/// RFC 1122 §4.2.3.10. Canary: take `non_unicast_dst` out of `ip::handle`, and a SYN-ACK leaves for each.
#[test]
fn syn_to_non_unicast_unanswered() {
    let _g = begin();
    let _l = links();
    let listener = tcp::TcpHandle::listen(PORT).expect("listen");
    for dst in [[255; 4], [10, 0, 0, 255], [224, 0, 0, 1]] {
        poll_one(ipv4(wire::IP_PROTO_TCP, PEER_IP, dst, &syn(PEER_IP, dst)));
        assert_eq!(count_in(tcp::TcpState::SynRcvd), 0, "{dst:?}: the SYN took a half-open slot");
        assert_eq!(wire::sent_count(), 0, "{dst:?}: a SYN-ACK left");
    }
    poll_one(ipv4(wire::IP_PROTO_TCP, PEER_IP, OUR_IP, &syn(PEER_IP, OUR_IP)));
    assert_eq!(count_in(tcp::TcpState::SynRcvd), 1, "the same SYN to our address is taken");
    listener.close();
}

/// Loopback re-enters `ip::handle` with our own address as source. Canary: move the source check from `handle_wire` into `handle`.
#[test]
fn loopback_delivers_from_own_address() {
    let _g = begin();
    let _l = links();
    let listener = tcp::TcpHandle::listen(PORT).expect("listen");
    let c = tcp::TcpHandle::connect(OUR_IP, PORT, 0).expect("connect");
    assert!(c.state() == tcp::TcpState::Established, "the handshake ended in {}", st(c.state()));
    let s = tcp::TcpHandle::accept(PORT).expect("accept");
    s.close();
    c.close();
    listener.close();
}

fn v6_frame(src: [u8; 16]) -> Vec<u8> {
    let mut f = vec![0u8; 40];
    f[0] = 0x60;
    f[6] = 59;
    f[7] = 64;
    f[8..24].copy_from_slice(&src);
    f[24..40].copy_from_slice(&ipv6::ipv6_link_local());
    f
}

/// RFC 4291 §2.5.3. Canary: take the `LOOPBACK` test out of `ipv6_rx`.
#[test]
fn ipv6_loopback_source_dropped() {
    let _g = begin();
    let mut lo = [0u8; 16];
    lo[15] = 1;
    let before = ip::martian_drops();
    ipv6::ipv6_rx(&v6_frame(lo), 40);
    assert_eq!(ip::martian_drops() - before, 1);
    let mut peer = [0u8; 16];
    peer[0] = 0xFE;
    peer[1] = 0x80;
    peer[15] = 9;
    ipv6::ipv6_rx(&v6_frame(peer), 40);
    assert_eq!(ip::martian_drops() - before, 1, "a link-local peer is no martian");
}

#[test]
fn ipv6_martian_source_dropped() {
    let _g = begin();
    let mut mapped = [0u8; 16];
    mapped[10] = 0xFF;
    mapped[11] = 0xFF;
    mapped[12..].copy_from_slice(&PEER_IP);
    let before = ip::martian_drops();
    ipv6::ipv6_rx(&v6_frame(mapped), 40);
    assert_eq!(ip::martian_drops() - before, 1);
    mapped[11] = 0xFE;
    ipv6::ipv6_rx(&v6_frame(mapped), 40);
    assert_eq!(ip::martian_drops() - before, 1, "only the ::ffff:0:0/96 prefix is a martian");
}

fn with_options(opts: &[u8], proto: u8, body: &[u8]) -> Vec<u8> {
    let mut p = ipv4(proto, PEER_IP, OUR_IP, body);
    p[0] = 0x40 | (5 + opts.len() / 4) as u8;
    p.splice(20..20, opts.iter().copied());
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[10..12].copy_from_slice(&[0, 0]);
    let ck = ip::checksum(&p[..20 + opts.len()]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p
}

#[test]
fn ip_options_refused_locally() {
    let _g = begin();
    let _l = links();
    let listener = tcp::TcpHandle::listen(PORT).expect("listen");
    let sock = udp::bind(UDP_PORT);
    assert!(sock >= 0);
    let option_sets: [&[u8]; 4] = [
        &[1, 1, 1, 1],
        &[0x94, 4, 0, 0],
        &[0x83, 7, 4, 10, 9, 9, 9, 0],
        &[0x07, 7, 4, 0, 0, 0, 0, 0],
    ];
    for opts in option_sets {
        poll_one(with_options(opts, PROTO_UDP, &datagram(UDP_PORT)));
        poll_one(with_options(opts, PROTO_ICMP, &echo_request()));
        poll_one(with_options(opts, wire::IP_PROTO_TCP, &syn(PEER_IP, OUR_IP)));
        let mut buf = [0u8; 16];
        assert_eq!(udp::recv(sock as usize, &mut buf), udp::RECV_EMPTY, "{opts:02x?}: the datagram arrived");
        assert_eq!(count_in(tcp::TcpState::SynRcvd), 0, "{opts:02x?}: the SYN took a slot");
        assert_eq!(wire::sent_count(), 0, "{opts:02x?}: something was answered");
    }
    poll_one(ipv4(PROTO_UDP, PEER_IP, OUR_IP, &datagram(UDP_PORT)));
    let mut buf = [0u8; 16];
    assert_eq!(udp::recv(sock as usize, &mut buf), 4, "the same datagram without options is served");
    udp::unbind(sock as usize);
    listener.close();
}
