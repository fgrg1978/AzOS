// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The UDP transport of the e-stop ingress (Kconfig `ESTOP_INGRESS_UDP`), through the harness `net_poll`.
//! Built only with the `estop-ingress-udp` feature and a configuration that has `ESTOP_INGRESS_UDP=y`.
//! A canary per test: remove the check it names and the test goes red.

use super::estop_tap;
use super::filter::{self, ConnState, Hook, PacketFilter, PacketView, Verdict};
use super::tcp_rx::*;
use super::{arp, dns, inbound, ip, net_poll, random_source, raw, tcp, udp, wire};
use std::sync::Mutex;

const PORT: u16 = udp::ESTOP_INGRESS_PORT;
const SOCK_PORT: u16 = 7322;
const SENDER_PORT: u16 = 45000;
const STOP: &[u8] = b"AZES-stop";

type Got = Vec<([u8; 4], u16, Vec<u8>)>;
static GOT: Mutex<Got> = Mutex::new(Vec::new());

fn udp_rx(src: &[u8; 4], port: u16, payload: &[u8]) {
    GOT.lock().unwrap().push((*src, port, payload.to_vec()));
}

fn eth_rx(_: ip::IfIndex, _: &[u8; 6], _: &[u8]) {}

fn got() -> Got {
    GOT.lock().unwrap().clone()
}

struct Tap;

impl Drop for Tap {
    fn drop(&mut self) {
        filter::reset_for_test();
    }
}

/// A fresh receiver, an empty wire, no filter.
fn tap() -> Tap {
    GOT.lock().unwrap().clear();
    estop_tap::set_receivers(eth_rx, udp_rx);
    filter::reset_for_test();
    inbound::reset();
    Tap
}

#[derive(Clone, Copy)]
enum Sum {
    Zero,
    Good,
    Bad,
}

fn segment(dst_port: u16, payload: &[u8], sum: Sum, declared_len: Option<u16>) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&SENDER_PORT.to_be_bytes());
    d.extend_from_slice(&dst_port.to_be_bytes());
    d.extend_from_slice(&declared_len.unwrap_or(8 + payload.len() as u16).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    if !matches!(sum, Sum::Zero) {
        let pseudo = wire::pseudo_checksum(&PEER_IP, &OUR_IP, ip::IP_PROTO_UDP, d.len() as u16);
        let mut ck = tcp::tcp_checksum(pseudo, &d);
        if ck == 0 {
            ck = 0xFFFF;
        }
        if matches!(sum, Sum::Bad) {
            ck ^= 0x0101;
        }
        d[6..8].copy_from_slice(&ck.to_be_bytes());
    }
    d
}

fn packet(seg: &[u8], flags_frag: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + seg.len()) as u16).to_be_bytes());
    p[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    p[8] = 64;
    p[9] = ip::IP_PROTO_UDP;
    p[12..16].copy_from_slice(&PEER_IP);
    p[16..20].copy_from_slice(&OUR_IP);
    let ck = ip::checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(seg);
    p
}

fn poll(p: Vec<u8>) {
    inbound::reset();
    inbound::push_ipv4(&p);
    net_poll();
}

fn stop_to(port: u16) -> Vec<u8> {
    packet(&segment(port, STOP, Sum::Good, None), 0)
}

fn recv_len(sock: i32) -> i32 {
    let mut buf = [0u8; 32];
    udp::recv(sock as usize, &mut buf)
}

/// Canary: delete the `ESTOP_INGRESS_PORT` branch of `udp::dispatch`, and the receiver gets nothing. Make the branch take every port, and the control datagram misses its socket.
#[test]
fn ingress_datagram_reaches_receiver_only() {
    let _g = begin();
    let _t = tap();
    let sock = udp::bind(SOCK_PORT);
    assert!(sock >= 0);
    poll(stop_to(PORT));
    assert_eq!(got(), vec![(PEER_IP, SENDER_PORT, STOP.to_vec())]);
    assert_eq!(recv_len(sock), udp::RECV_EMPTY, "the socket table saw the stop");
    poll(stop_to(SOCK_PORT));
    assert_eq!(got().len(), 1, "an ordinary port reached the receiver");
    assert_eq!(recv_len(sock), STOP.len() as i32, "an ordinary port missed its socket");
    udp::unbind(sock as usize);
}

/// RFC 768: over IPv4 a zero checksum means none was computed; the posture NET_UDP_ZERO_CSUM_V4 says whether it is taken. Canary: reject a zero checksum in `handle_checked`.
#[test]
fn datagram_without_checksum_is_taken() {
    let _g = begin();
    let _t = tap();
    poll(packet(&segment(PORT, STOP, Sum::Zero, None), 0));
    assert_eq!(got().len(), usize::from(azos_limits::NET_UDP_ZERO_CSUM_V4), "the posture NET_UDP_ZERO_CSUM_V4 decides");
}

/// Canary: delete the checksum comparison in `handle_checked`, and the corrupt datagram is taken.
#[test]
fn bad_checksum_never_reaches_receiver() {
    let _g = begin();
    let _t = tap();
    poll(packet(&segment(PORT, STOP, Sum::Bad, None), 0));
    assert!(got().is_empty(), "a corrupt stop was delivered");
    poll(packet(&segment(PORT, STOP, Sum::Good, None), 0));
    assert_eq!(got().len(), 1, "the same datagram with its checksum right is taken");
}

/// Canary: take the length test out of `udp_segment`, and a length past the bytes received is taken.
#[test]
fn lying_length_never_reaches_receiver() {
    let _g = begin();
    let _t = tap();
    for declared in [7u16, 8 + STOP.len() as u16 + 1, 4000] {
        poll(packet(&segment(PORT, STOP, Sum::Zero, Some(declared)), 0));
    }
    assert!(got().is_empty());
}

/// More-fragments and a fragment offset are both dropped; DF alone is not a fragment. Canary: take the `is_fragment` test out of `ip::handle`.
#[test]
fn ip_fragment_never_reaches_receiver() {
    let _g = begin();
    let _t = tap();
    let seg = segment(PORT, STOP, Sum::Good, None);
    poll(packet(&seg, 0x2000));
    poll(packet(&seg, 0x0001));
    assert!(got().is_empty(), "a fragment was delivered");
    poll(packet(&seg, 0x4000));
    assert_eq!(got().len(), 1, "a datagram with DF set is not a fragment");
}

struct DropPort(bool);

impl PacketFilter for DropPort {
    fn check(&self, hook: Hook, pkt: &PacketView, _: Option<&ConnState>) -> Verdict {
        if self.0 && hook == Hook::Ingress && pkt.dst_port() == Some(PORT) {
            Verdict::Drop
        } else {
            Verdict::Accept
        }
    }
}

static DROPPING: DropPort = DropPort(true);
static PASSING: DropPort = DropPort(false);

/// The filter runs before the port, so a rule can take the remote stop away, and the refusal is counted. Canary: dispatch to the tap before `filter::ingress` in `ip::handle`.
#[test]
fn filter_drop_stops_and_counts() {
    let _g = begin();
    let _t = tap();
    filter::set_filter(&DROPPING);
    let before = filter::stats().refused;
    poll(stop_to(PORT));
    assert!(got().is_empty(), "the filter did not stop the datagram");
    assert_eq!(filter::stats().refused, before + 1, "the refusal is not counted");
    filter::set_filter(&PASSING);
    poll(stop_to(PORT));
    assert_eq!(got().len(), 1, "a filter that accepts is no obstacle");
    assert_eq!(filter::stats().refused, before + 1);
}

/// Canary: delete the port clause of `bind_family`, and the bind succeeds. Delete the clause of `port_bound`, and it answers false for the unbound port.
#[test]
fn no_socket_binds_ingress_port() {
    let _g = begin();
    let _t = tap();
    assert_eq!(udp::bind(PORT), -1);
    assert_eq!(udp::bind6(PORT), -1);
    assert!(udp::port_bound(PORT), "the resolver would draw the ingress port");
    assert!(!udp::port_bound(SOCK_PORT));
    let sock = udp::bind(SOCK_PORT);
    assert!(sock >= 0, "an ordinary port binds");
    udp::unbind(sock as usize);
}

/// Canary: turn `<` or `>` into `<=` or `>=` in `port_outside_range`.
#[test]
fn ingress_port_outside_ephemeral_range() {
    let p = PORT as u32;
    assert!(!udp::port_outside_range(p, p, p + 10));
    assert!(!udp::port_outside_range(p, p - 10, p));
    assert!(!udp::port_outside_range(p, p - 1, p + 1));
    assert!(udp::port_outside_range(p, p + 1, p + 10));
    assert!(udp::port_outside_range(p, p - 10, p - 1));
    let (tcp_lo, tcp_hi) = (azos_limits::TCP_EPHEMERAL_PORT_MIN as u32, azos_limits::TCP_EPHEMERAL_PORT_MAX as u32);
    let (nat_lo, nat_hi) = (azos_limits::NAT_PORT_MIN as u32, azos_limits::NAT_PORT_MAX as u32);
    assert!(udp::port_outside_range(p, tcp_lo, tcp_hi), "the configured TCP ephemeral range holds the ingress port");
    assert!(udp::port_outside_range(p, nat_lo, nat_hi), "the configured NAT range holds the ingress port");
}

static FIRST_DRAW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
static FORCED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The first 32-bit draw is `FORCED`, every later one something else; shorter draws (the DNS id) are zeros.
fn forced_source(buf: &mut [u8]) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    if buf.len() == 4 {
        let v = if FIRST_DRAW.swap(false, Relaxed) { FORCED.load(Relaxed) } else { 0x8000_0000 };
        buf.copy_from_slice(&v.to_le_bytes());
    } else {
        buf.fill(0);
    }
    true
}

/// The resolver is offered the ingress port as its first source port. Canary: delete the clause of `port_bound`, and the query leaves from it.
#[test]
fn dns_query_avoids_ingress_port() {
    use std::sync::atomic::Ordering::Relaxed;
    let _g = begin();
    let _t = tap();
    let server = [10, 0, 0, 53];
    arp::insert(server, [0x02, 0x53, 0x53, 0x53, 0x53, 0x53]);
    dns::set_dns_server(server);
    let off = PORT as u64 - 1024;
    assert_eq!(dns::source_port_at(off), PORT, "the harness picked the wrong offset");
    FORCED.store(((off << 32).div_ceil(dns::DNS_SOURCE_PORT_SPAN)) as u32, Relaxed);
    FIRST_DRAW.store(true, Relaxed);
    let _r = random_source::install(forced_source, 0);
    raw::reset();
    assert_eq!(dns::resolve_with_yield("estop.test", core::hint::spin_loop), None);
    let ports: Vec<u16> = wire::sent()
        .iter()
        .filter(|s| s.proto == ip::IP_PROTO_UDP && s.payload.len() >= 8 && s.payload[2..4] == [0, 53])
        .map(|s| u16::from_be_bytes([s.payload[0], s.payload[1]]))
        .collect();
    assert!(!ports.is_empty(), "no query left");
    assert!(ports.iter().all(|&p| p != PORT), "a query left from the ingress port: {ports:?}");
}

fn last_udp() -> ([u8; 6], [u8; 4], u16, u16, Vec<u8>) {
    let frame = raw::all().last().cloned().expect("a frame left");
    let s = wire::sent().last().cloned().expect("an IPv4 frame left");
    let p = &s.payload;
    (
        frame[..6].try_into().unwrap(),
        s.dst_ip,
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
        p[8..].to_vec(),
    )
}

/// STATUS leaves from the ingress port: to the link broadcast first, to a peer's address once the caller names it. Canary: send from another source port, or ignore the destination.
#[test]
fn ingress_send_reaches_broadcast_peer() {
    let _g = begin();
    let _t = tap();
    arp::insert(PEER_IP, PEER_MAC);
    raw::reset();
    assert!(estop_tap::send_udp(PORT, &[255; 4], SENDER_PORT, b"status"));
    let (mac, dst_ip, sport, dport, body) = last_udp();
    assert_eq!((mac, dst_ip, sport, dport, body), ([0xFF; 6], [255; 4], PORT, SENDER_PORT, b"status".to_vec()));
    raw::reset();
    assert!(estop_tap::send_udp(PORT, &PEER_IP, SENDER_PORT + 1, b"status2"));
    let (mac, dst_ip, sport, dport, body) = last_udp();
    assert_eq!((mac, dst_ip, sport, dport, body), (PEER_MAC, PEER_IP, PORT, SENDER_PORT + 1, b"status2".to_vec()));
}
