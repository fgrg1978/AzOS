// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The egress gate (`net_egress` of the effect gate): a socket owned by a task
//! asks it at its first packet to a destination that is not this node, by
//! `connect`, or by an unconnected `sendto` once per destination. The hook
//! here records what it was asked and answers as told; the effect gate behind
//! it (the Domain's `egress` row, the receipt) is tested in `actuation-tests`.
//!
//! **Canary.** `--features envelope-egress-canary` (the gate is never asked):
//! the `*_is_refused` rows go red, and the datagram they assert never left is
//! on the wire.

#![cfg(test)]

use crate::socket::{self, SockAddr, EGRESS_REFUSED};
use crate::{arp, igmp, ip, tcp, udp, wire, NET_SERIAL};
use azos_common::envelope::DestClass;
use std::sync::Mutex;

const TASK: u32 = 61;
const PUBLIC: [u8; 4] = [93, 184, 216, 34];
const PRIVATE: [u8; 4] = [10, 0, 0, 9];
const LINK: [u8; 4] = [169, 254, 7, 7];
const MAC: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

/// (owner, class, dest word, port) of every question.
static ASKED: Mutex<Vec<(u32, u8, u32, u16)>> = Mutex::new(Vec::new());
/// The classes the model Domain's row lets out (`DestClass::permitted(level)`).
static LEVEL: Mutex<u8> = Mutex::new(0);

fn gate(owner: u32, class: DestClass, dest: u32, port: u16) -> bool {
    ASKED.lock().unwrap().push((owner, class as u8, dest, port));
    class.permitted(*LEVEL.lock().unwrap())
}

fn level_probe(_owner: u32) -> u8 {
    *LEVEL.lock().unwrap()
}

struct Session {
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        socket::clear_egress_gate_for_test();
        socket::clear_egress_level_probe_for_test();
        socket::clear_egress_exempt_probe_for_test();
        ip::arp_txq_reset_for_test();
    }
}

fn begin(level: u8) -> Session {
    let g = NET_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for fd in 0..socket::MAX_SOCKETS {
        socket::socket_close(fd as i32);
    }
    for i in 0..udp::UDP_MAX_SOCKETS {
        udp::unbind(i);
    }
    for idx in 0..azos_limits::TCP_MAX_CONNS {
        tcp::close(idx);
        tcp::close(idx);
    }
    igmp::clear();
    wire::reset();
    // A send to an off-link address waits for its gateway's MAC in the stack's
    // four-slot ARP queue, and nothing here answers: left over from earlier
    // tests it is full, and the next send answers -1.
    ip::arp_txq_reset_for_test();
    azos_drv_irqchip::clint::set_test_time(520_000);
    for ip in [PUBLIC, PRIVATE, LINK] {
        arp::insert(ip, MAC);
    }
    ASKED.lock().unwrap().clear();
    *LEVEL.lock().unwrap() = level;
    socket::set_egress_gate(gate);
    socket::set_egress_level_probe(level_probe);
    Session { _g: g }
}

fn asked() -> usize {
    ASKED.lock().unwrap().len()
}

fn to(addr: [u8; 4], port: u16) -> SockAddr {
    SockAddr::v4(addr, port)
}

/// A bound UDP socket (an unbound one cannot send).
fn bound(fd: i32) -> i32 {
    static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(41_000);
    assert!(fd >= 0);
    let port = PORT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(socket::socket_bind(fd, &SockAddr::v4([0; 4], port)), 0);
    fd
}

fn udp_sock(owner: u32) -> i32 {
    bound(socket::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner))
}

fn datagrams_to(dst: [u8; 4]) -> usize {
    wire::sent().iter().filter(|s| s.dst_ip == dst && s.proto == crate::ip::IP_PROTO_UDP).count()
}

/// An unconnected `sendto` to a destination the row does not reach answers
/// `Denied` and puts nothing on the wire; one it reaches goes out.
/// **Canary.** `envelope-egress-canary`: the datagram goes out, red.
#[test]
fn a_sendto_past_the_rows_reach_is_refused_and_nothing_leaves() {
    let _s = begin(1); // cautious: private networks, not the public internet
    let fd = udp_sock(TASK);
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PUBLIC, 53)), EGRESS_REFUSED, "sendto_is_refused");
    assert_eq!(datagrams_to(PUBLIC), 0, "a refused datagram reached the wire");
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), 1);
    assert_eq!(datagrams_to(PRIVATE), 1);
    let log = ASKED.lock().unwrap().clone();
    assert_eq!(log[0], (TASK, DestClass::Public as u8, u32::from_be_bytes(PUBLIC), 53));
    assert_eq!(log[1], (TASK, DestClass::Private as u8, u32::from_be_bytes(PRIVATE), 53));
}

/// The gate is asked at the first packet to a destination and not again: a
/// new destination asks, the old one does not, and a refused one asks every
/// time (nothing was cleared).
#[test]
fn the_first_packet_to_a_destination_asks_and_the_next_do_not() {
    // What the stack does with a datagram after the gate (an ARP rate limit
    // can refuse a repeat) is not this test's: it counts the questions.
    let _s = begin(0);
    let fd = udp_sock(TASK);
    for i in 0..3 {
        assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED, "send {i}");
    }
    assert_eq!(asked(), 1);
    for i in 0..2 {
        assert_ne!(socket::socket_sendto(fd, b"x", &to(LINK, 53)), EGRESS_REFUSED, "send {i}");
    }
    assert_eq!(asked(), 2);
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(asked(), 3, "back to the first destination: the cache holds the last cleared one");
    // A closed socket's slot, reused, has cleared nothing.
    socket::socket_close(fd);
    let again = udp_sock(TASK);
    assert_ne!(socket::socket_sendto(again, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(asked(), 4);
    // A refusal clears nothing: it asks again.
    *LEVEL.lock().unwrap() = 3;
    let c = udp_sock(TASK);
    assert_eq!(socket::socket_sendto(c, b"x", &to(LINK, 5353)), EGRESS_REFUSED);
    assert_eq!(socket::socket_sendto(c, b"x", &to(LINK, 5353)), EGRESS_REFUSED);
    assert_eq!(asked(), 6);
}

/// A connected UDP socket was cleared at the connect: its sends ask nothing.
/// A refused connect connects nothing.
#[test]
fn a_connect_asks_once_for_the_peer_and_a_refused_one_connects_nothing() {
    let _s = begin(1);
    let fd = udp_sock(TASK);
    assert_eq!(socket::socket_connect(fd, &to(PUBLIC, 9), 0), EGRESS_REFUSED, "connect_is_refused");
    assert_eq!(socket::socket_send(fd, b"x"), -1, "no peer was fixed");
    assert_eq!(datagrams_to(PUBLIC), 0);
    assert_eq!(socket::socket_connect(fd, &to(PRIVATE, 9), 0), 0);
    let before = asked();
    for _ in 0..4 {
        assert_eq!(socket::socket_send(fd, b"x"), 1);
    }
    assert_eq!(asked(), before, "the sends of a cleared peer ask nothing");
    assert_eq!(datagrams_to(PRIVATE), 4);
}

/// A TCP connect past the reach sends no SYN; inside it does. Through the
/// yielding connect the syscall layer uses, which would otherwise wait out the
/// handshake.
#[test]
fn a_tcp_connect_past_the_reach_sends_no_syn() {
    let _s = begin(1);
    let fd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP4, TASK);
    assert!(fd >= 0);
    let rc = socket::socket_connect_with_yield(fd, &to(PUBLIC, 443), 0, socket::NO_DEADLINE, || {});
    assert_eq!(rc, EGRESS_REFUSED, "tcp_connect_is_refused");
    assert!(wire::sent().iter().all(|s| s.dst_ip != PUBLIC), "a SYN left");
    let rc = socket::socket_connect(fd, &to(PRIVATE, 443), 0);
    assert_eq!(rc, 0);
    assert!(wire::sent().iter().any(|s| s.dst_ip == PRIVATE && s.proto == wire::IP_PROTO_TCP), "no SYN to the private peer");
}

/// An IPv6 stream connect is classed by its address; the word the gate records
/// is the address's last four bytes. (`::1` is classed as the node itself in
/// `azos_common::envelope`'s tests.)
#[test]
fn an_ipv6_connect_is_classed_by_its_address() {
    let _s = begin(1);
    let fd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP6, TASK);
    assert!(fd >= 0);
    let mut a = [0u8; 16];
    a[0] = 0x20;
    a[1] = 0x01;
    a[2] = 0x0d;
    a[3] = 0xb8;
    a[15] = 1;
    let dst = socket::SockAddr6 { port: 443, addr: a };
    assert_eq!(socket::socket_connect6_with_yield(fd, &dst, 0, socket::NO_DEADLINE, || {}), EGRESS_REFUSED, "ipv6_connect_is_refused");
    assert_eq!(ASKED.lock().unwrap()[0], (TASK, DestClass::Public as u8, 1, 443));
}

/// A task's IPv6 address, as `std` encodes it (the native `SockAddr`),
/// reaches the IPv6 connect, and an IPv4 one the IPv4 calls. **Canary.** Read
/// the IPv6 form as an IPv4 address in `WireAddr::from_native`: -1, red.
#[test]
fn a_ring3_ipv6_address_reaches_the_ipv6_connect() {
    let _s = begin(1);
    let fd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP6, TASK);
    assert!(fd >= 0);
    let mut ip = [0u8; 16];
    ip[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    ip[15] = 1;
    let mut raw = [0u8; crate::netpure::SOCKADDR_LEN];
    crate::netpure::Addr::V6 { ip, port: 443, flowinfo: 7, scope_id: 2 }.encode(&mut raw);
    let native = azos_abi::net::SockAddr::from_bytes(&raw).expect("a native address");
    let a = socket::WireAddr::from_native(&native);
    assert_eq!(socket::socket_connect_wire_with_yield(fd, &a, 0, socket::NO_DEADLINE, || {}), EGRESS_REFUSED, "the IPv6 connect asked the gate");
    assert_eq!(ASKED.lock().unwrap()[0], (TASK, DestClass::Public as u8, 1, 443));
    let mut raw4 = [0u8; crate::netpure::SOCKADDR_LEN];
    crate::netpure::Addr::V4 { ip: PRIVATE, port: 53 }.encode(&mut raw4);
    let native4 = azos_abi::net::SockAddr::from_bytes(&raw4).expect("a native address");
    assert!(matches!(socket::WireAddr::from_native(&native4), socket::WireAddr::V4(SockAddr { port: 53, addr: PRIVATE, .. })));
}

/// What is not gated: loopback, a kernel-owned socket (the companion link, OTA,
/// TFTP belong to no Domain), and a build with no gate installed.
#[test]
fn loopback_the_kernels_own_sockets_and_a_missing_gate_are_not_held() {
    let _s = begin(3); // contained: nothing off the node
    let fd = udp_sock(TASK);
    assert_eq!(socket::socket_connect(fd, &to([127, 0, 0, 1], 9), 0), 0);
    assert_eq!(asked(), 0, "loopback never leaves the node");
    let k = bound(socket::socket_create(azos_abi::net::SocketKind::UDP4));
    assert_eq!(socket::socket_sendto(k, b"x", &to(PUBLIC, 123)), 1);
    assert_eq!(asked(), 0, "a kernel socket belongs to no Domain");
    socket::clear_egress_gate_for_test();
    let o = udp_sock(TASK);
    assert_eq!(socket::socket_sendto(o, b"x", &to(PUBLIC, 123)), 1, "no gate, today's behaviour");
}


/// A destination cleared at one envelope level is asked about again once the
/// level is tighter; a looser one asks nothing new. A connected UDP socket
/// and a stream follow the same rule at their sends.
/// **Canary.** `egress-level-cache-canary`: the cleared destination stays
/// cleared for the socket's life, red.
#[test]
fn a_tighter_envelope_level_asks_the_gate_again() {
    let _s = begin(0);
    let fd = udp_sock(TASK);
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(asked(), 1, "the cleared destination is not asked again at the same level");
    *LEVEL.lock().unwrap() = 2;
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 80)), EGRESS_REFUSED, "level_tightened");
    assert_eq!(asked(), 2);
    let sent_so_far = datagrams_to(PRIVATE);
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 80)), EGRESS_REFUSED);
    assert_eq!(datagrams_to(PRIVATE), sent_so_far, "a refused datagram reached the wire");

    *LEVEL.lock().unwrap() = 0;
    let c = udp_sock(TASK);
    assert_eq!(socket::socket_connect(c, &to(PRIVATE, 9), 0), 0);
    assert_ne!(socket::socket_send(c, b"x"), EGRESS_REFUSED);
    *LEVEL.lock().unwrap() = 2;
    assert_eq!(socket::socket_send(c, b"x"), EGRESS_REFUSED, "a connected socket's send is held to the new level");
    *LEVEL.lock().unwrap() = 0;
    assert_ne!(socket::socket_send(c, b"x"), EGRESS_REFUSED, "and a looser one lets it through again");
}

/// A connection a peer opens is held to the owner's envelope at `accept`, by
/// the peer's class: refused, it is closed and `accept` answers `-EACCES`.
/// **Canary.** `accept-ungated-canary`: the connection is handed over, red.
#[test]
fn an_accepted_connection_is_held_to_the_owners_envelope() {
    use super::tcp_options::{handshake, mss};
    let _s = begin(0);
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [10, 0, 0, 2]);
    let lfd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP4, TASK);
    assert!(lfd >= 0);
    assert_eq!(socket::socket_bind(lfd, &SockAddr { family: socket::FAMILY_V4, port: 7740, addr: [0; 4] }), 0);
    assert_eq!(socket::socket_listen_bound(lfd), 0);
    handshake(7740, 41740, 0x4000_0000, &mss(1460), 4096);
    let fd = socket::socket_accept_owned(lfd, TASK);
    assert!(fd >= 0, "a level that reaches the peer accepts it");
    let asked_then = asked();
    assert_eq!(asked_then, 1, "the peer's class is asked once");
    assert_eq!(ASKED.lock().unwrap()[0].1, DestClass::Private as u8);
    socket::socket_close(fd);

    *LEVEL.lock().unwrap() = 2; // the local link only
    handshake(7740, 41741, 0x4000_1000, &mss(1460), 4096);
    assert_eq!(socket::socket_accept_owned(lfd, TASK), EGRESS_REFUSED, "accept_is_refused");
    assert!(tcp::TcpHandle::accept(7740).is_none(), "the refused connection is not left to be accepted");
}

/// An IPv6 datagram socket cleared at one level is asked again when the level
/// tightens, as an IPv4 one is. **Canary** `egress-level-cache-canary`.
#[test]
fn a_tighter_level_asks_again_for_an_ipv6_peer_too() {
    let _s = begin(0);
    let fd = socket::socket_create_owned(azos_abi::net::SocketKind::UDP6, TASK);
    assert!(fd >= 0);
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    a[15] = 1;
    let dst = socket::SockAddr6 { port: 443, addr: a };
    assert_eq!(socket::socket_connect6_with_yield(fd, &dst, 0, socket::NO_DEADLINE, || {}), 0);
    assert_ne!(socket::socket_send(fd, b"x"), EGRESS_REFUSED);
    let before = asked();
    assert_ne!(socket::socket_send(fd, b"x"), EGRESS_REFUSED);
    assert_eq!(asked(), before, "a cleared peer at the same level asks nothing");
    *LEVEL.lock().unwrap() = 1;
    assert_eq!(socket::socket_send(fd, b"x"), EGRESS_REFUSED, "v6_level_tightened");
}

/// A moved socket's clearance was its old owner's envelope: the new owner is
/// asked at its next packet, to a cleared IPv4 destination and to a connected
/// IPv6 peer alike. **Canary** `socket-move-keeps-egress-canary`.
#[test]
fn moved_socket_asks_new_owner() {
    const NEW: u32 = 62;
    let _s = begin(0);
    let last_owner = || ASKED.lock().unwrap().last().map(|q| q.0);
    let fd = udp_sock(TASK);
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(asked(), 1);
    assert_eq!(socket::socket_move_owner(fd, TASK, NEW), socket::OwnerMove::Moved);
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!((asked(), last_owner()), (2, Some(NEW)), "v4: the new owner was not asked");

    let fd6 = socket::socket_create_owned(azos_abi::net::SocketKind::UDP6, TASK);
    assert!(fd6 >= 0);
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    a[15] = 1;
    let dst = socket::SockAddr6 { port: 443, addr: a };
    assert_eq!(socket::socket_connect6_with_yield(fd6, &dst, 0, socket::NO_DEADLINE, || {}), 0);
    assert_ne!(socket::socket_send(fd6, b"x"), EGRESS_REFUSED);
    let before = asked();
    assert_eq!(socket::socket_move_owner(fd6, TASK, NEW), socket::OwnerMove::Moved);
    assert_ne!(socket::socket_send(fd6, b"x"), EGRESS_REFUSED);
    assert_eq!((asked(), last_owner()), (before + 1, Some(NEW)), "v6: the new owner was not asked");
    assert_ne!(socket::socket_send(fd6, b"x"), EGRESS_REFUSED);
    assert_eq!(asked(), before + 1, "the new owner's clearance holds");
}

fn exempt_everything(_fd: i32) -> bool {
    true
}

/// The companion link's send is not cut by a level that tightens mid-stream:
/// the probe the syscall layer installs says so. **Canary**
/// `egress-exempt-canary`: the probe is ignored, red.
#[test]
fn an_exempt_socket_keeps_sending_when_the_level_tightens() {
    let _s = begin(0);
    let fd = udp_sock(TASK);
    assert_eq!(socket::socket_connect(fd, &to(PRIVATE, 9), 0), 0);
    assert_ne!(socket::socket_send(fd, b"x"), EGRESS_REFUSED);
    *LEVEL.lock().unwrap() = 2;
    assert_eq!(socket::socket_send(fd, b"x"), EGRESS_REFUSED, "control: not exempt, refused");
    socket::set_egress_exempt_probe(exempt_everything);
    assert_ne!(socket::socket_send(fd, b"x"), EGRESS_REFUSED, "the exempt link was cut");
}

/// With no egress gate installed a Domain-owned socket's traffic is admitted
/// (today's behaviour), and an `EnvelopeEgress` admission says once that nothing
/// was asked: the owner, level `EGRESS_GATE_UNSET`. A second send writes none.
///
/// **Canary** `egress-gate-unset-silent-canary`: the admission is silent.
#[test]
fn a_domain_sending_with_no_gate_leaves_one_record_that_nothing_was_asked() {
    let _s = begin(0);
    socket::clear_egress_gate_for_test();
    let since = azos_decision::total();
    let fd = udp_sock(TASK);
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PUBLIC, 53)), 1);
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), 1);
    let mut got = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > since && r.rule == azos_decision::Rule::EnvelopeEgress as u8 {
            got.push((r.verdict, r.subject, r.n));
        }
    });
    assert_eq!(got, vec![(azos_decision::Verdict::Admit as u8, TASK, [0, 0, socket::EGRESS_GATE_UNSET])]);
}

/// The "gate unset" admission is once per socket, not once per boot: two Domains
/// each send and each leaves a record naming its owner.
///
/// **Canary** `egress-gate-unset-global-canary`: the flag is one for the boot, so
/// only the first Domain's send is recorded.
#[test]
fn two_domains_sending_with_no_gate_each_leave_a_record() {
    let _s = begin(0);
    socket::clear_egress_gate_for_test();
    let since = azos_decision::total();
    let (a, b) = (udp_sock(TASK), udp_sock(TASK + 1));
    for fd in [a, b] {
        assert_eq!(socket::socket_sendto(fd, b"x", &to(PUBLIC, 53)), 1);
        assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), 1);
    }
    let mut owners = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > since && r.rule == azos_decision::Rule::EnvelopeEgress as u8 {
            owners.push(r.subject);
        }
    });
    assert_eq!(owners, vec![TASK, TASK + 1]);
}
