// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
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

static ASKED: Mutex<Vec<(u32, u8, u32, u16)>> = Mutex::new(Vec::new());
static LEVEL: Mutex<u8> = Mutex::new(0);
/// A holder of TASK's sockets, with a level of its own.
const GUEST: u32 = 63;
const GUEST_DOMAIN: u64 = domain(5, 1);

/// A Domain's label: index and generation, below the times that generation wrapped.
const fn domain(index: u64, gen: u64) -> u64 {
    gen << 8 | index
}
static GUEST_LEVEL: Mutex<u8> = Mutex::new(0);

fn gate(owner: u32, class: DestClass, dest: u32, port: u16) -> bool {
    ASKED.lock().unwrap().push((owner, class as u8, dest, port));
    class.permitted(level_probe(owner))
}

fn level_probe(owner: u32) -> u8 {
    let level = if owner == GUEST { &GUEST_LEVEL } else { &LEVEL };
    *level.lock().unwrap()
}

struct Session {
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        socket::clear_egress_gate_for_test();
        socket::clear_egress_level_probe_for_test();
        socket::clear_egress_exempt_probe_for_test();
        socket::clear_owner_ended_probe_for_test();
        ip::arp_txq_reset_for_test();
    }
}

fn begin(level: u8) -> Session {
    let g = NET_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    socket::close_all_for_test();
    for i in 0..udp::UDP_MAX_SOCKETS {
        udp::unbind(i);
    }
    for idx in 0..azos_limits::TCP_MAX_CONNS {
        tcp::close(idx);
        tcp::close(idx);
    }
    igmp::clear();
    wire::reset();
    // An off-link send waits in the four-slot ARP queue. Nothing here answers, so a queue left full makes the next send return -1.
    ip::arp_txq_reset_for_test();
    azos_drv_irqchip::clint::set_test_time(520_000);
    for ip in [PUBLIC, PRIVATE, LINK] {
        arp::insert(ip, MAC);
    }
    ASKED.lock().unwrap().clear();
    *LEVEL.lock().unwrap() = level;
    *GUEST_LEVEL.lock().unwrap() = 0;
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

#[test]
fn the_first_packet_to_a_destination_asks_and_the_next_do_not() {
    // An ARP rate limit can refuse a repeat after the gate, so this counts questions.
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

/// The yielding connect the syscall layer uses. The plain one would wait out the handshake.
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

/// The word the gate records is the address's last four bytes.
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

/// **Canary.** Read the IPv6 form as an IPv4 address in `WireAddr::from_native`: -1, red.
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

/// A kernel-owned socket is the companion link, OTA and TFTP, which belong to no Domain.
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

/// **Canary** `sendto-stream-ungated-canary`: the stream goes on past the tighter level.
#[test]
fn sendto_on_stream_asks_envelope() {
    use super::tcp_options::{handshake, mss};
    let _s = begin(0);
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [10, 0, 0, 2]);
    let lfd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP4, TASK);
    assert_eq!(socket::socket_bind(lfd, &SockAddr::v4([0; 4], 7741)), 0);
    assert_eq!(socket::socket_listen_bound(lfd), 0);
    handshake(7741, 41742, 0x4000_2000, &mss(1460), 4096);
    let fd = socket::socket_accept_owned(lfd, TASK);
    assert!(fd >= 0);
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 1)), 1, "a level that reaches the peer lets it through");
    *LEVEL.lock().unwrap() = 2; // the local link only
    assert_eq!(socket::socket_send(fd, b"x"), EGRESS_REFUSED);
    wire::clear_sent();
    assert_eq!(socket::socket_sendto(fd, b"x", &to(LINK, 1)), EGRESS_REFUSED, "the address named is not the peer");
    assert_eq!(wire::sent_count(), 0, "a refused segment reached the wire");
}

/// **Canary** `egress-level-cache-canary`.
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

/// **Canary** `socket-move-keeps-egress-canary`.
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

/// **Canary** `egress-guest-unasked-canary`: a holder sends past its own envelope through the owner's.
#[test]
fn guest_needs_both_envelopes() {
    let _s = begin(1);
    let fd = udp_sock(TASK);
    let guest = socket::Use::by(fd, GUEST, GUEST_DOMAIN);
    let who = |from: usize| ASKED.lock().unwrap()[from..].iter().map(|q| q.0).collect::<Vec<_>>();
    assert_eq!(socket::socket_sendto(guest, b"x", &to(PUBLIC, 53)), EGRESS_REFUSED, "the guest reaches it, the owner does not");
    *LEVEL.lock().unwrap() = 0;
    *GUEST_LEVEL.lock().unwrap() = 1;
    assert_eq!(socket::socket_sendto(guest, b"x", &to(PUBLIC, 53)), EGRESS_REFUSED, "the owner reaches it, the guest does not");
    assert_eq!(datagrams_to(PUBLIC), 0);

    let from = asked();
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_ne!(socket::socket_sendto(guest, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(who(from), [TASK, GUEST], "the owner's clearance is not the guest's");
    for u in [guest, fd.into(), guest] {
        assert_ne!(socket::socket_sendto(u, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    }
    assert_eq!(asked(), from + 2, "cleared for both, asked no more");

    *GUEST_LEVEL.lock().unwrap() = 2;
    assert_eq!(socket::socket_sendto(guest, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED, "the guest's level tightened");
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED, "which is not the owner's");
}

/// A second thread of the owner's process works for an agent: it is held to its own envelope as well as its leader's, and the leader's clearance is not the thread's.
/// **Canary** `egress-thread-unasked-canary`: only the leader is asked.
#[test]
fn thread_needs_its_own_envelope() {
    let _s = begin(0);
    let fd = udp_sock(TASK);
    let thread = socket::Use::by(fd, TASK, 0).on_thread(GUEST);
    let who = |from: usize| ASKED.lock().unwrap()[from..].iter().map(|q| q.0).collect::<Vec<_>>();
    *GUEST_LEVEL.lock().unwrap() = 1;
    assert_eq!(socket::socket_sendto(thread, b"x", &to(PUBLIC, 53)), EGRESS_REFUSED, "the leader reaches it, the thread does not");
    assert_eq!(datagrams_to(PUBLIC), 0);

    let from = asked();
    assert_ne!(socket::socket_sendto(thread, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(who(from), [TASK, GUEST]);
    assert_ne!(socket::socket_sendto(thread, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(asked(), from + 2, "cleared for both, asked no more");

    *GUEST_LEVEL.lock().unwrap() = 2;
    assert_ne!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED, "the leader still reaches it");
    assert_eq!(socket::socket_sendto(thread, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED, "the leader's clearance does not carry the thread");
}

/// A join puts a report for the group on the wire: held to the owner's envelope and the caller's, as a datagram to the group is. A leave gives the membership back whatever the envelope, and says so on the wire only where it reaches.
/// **Canary** `mcast-ungated-canary`: a join past both envelopes.
#[test]
fn group_membership_asks_the_gate() {
    const GROUP: [u8; 4] = [239, 1, 2, 3];
    let igmp_out = || wire::sent().iter().filter(|s| s.proto == igmp::IP_PROTO_IGMP).count();
    let _s = begin(1);
    let fd = udp_sock(TASK);
    let guest = socket::Use::by(fd, GUEST, GUEST_DOMAIN);
    assert_eq!(socket::socket_mcast_join(fd, &GROUP), Err(socket::McastError::Refused), "the owner does not reach the group");
    *LEVEL.lock().unwrap() = 0;
    *GUEST_LEVEL.lock().unwrap() = 1;
    assert_eq!(socket::socket_mcast_join(guest, &GROUP), Err(socket::McastError::Refused), "the caller does not");
    assert_eq!(igmp_out(), 0);
    assert_eq!(socket::socket_mcast_leave(fd, &GROUP), Err(socket::McastError::NotJoined), "a refused join left a membership");

    *GUEST_LEVEL.lock().unwrap() = 0;
    assert_eq!(socket::socket_mcast_join(guest, &GROUP), Ok(()));
    assert_eq!(igmp_out(), 1, "the report");
    *LEVEL.lock().unwrap() = 1;
    assert_eq!(socket::socket_mcast_leave(fd, &GROUP), Ok(()), "a leave is never refused");
    assert_eq!(igmp_out(), 1, "no Leave past the envelope");
    assert_eq!(socket::socket_mcast_leave(fd, &GROUP), Err(socket::McastError::NotJoined), "the membership was given back");
    *LEVEL.lock().unwrap() = 0;
    assert_eq!(socket::socket_mcast_join(fd, &GROUP), Ok(()));
    assert_eq!(socket::socket_mcast_leave(fd, &GROUP), Ok(()));
    assert_eq!(igmp_out(), 3, "a report and a Leave inside it");
}

static MOVED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// [`gate`], which hands the socket in [`MOVED`] to [`GUEST`] while it is asked.
fn moving_gate(owner: u32, class: DestClass, dest: u32, port: u16) -> bool {
    let fd = MOVED.swap(-1, std::sync::atomic::Ordering::Relaxed);
    if fd >= 0 {
        assert_eq!(socket::socket_move_owner(fd, TASK, GUEST), socket::OwnerMove::Moved);
    }
    gate(owner, class, dest, port)
}

/// The gate runs with no lock held. A socket handed to another owner while its owner is asked does not join for the new one, who was never asked.
/// Mutant `mcast-join-moved-unchecked`: the join lands for the guest, red.
#[test]
fn join_holds_for_asked_owner() {
    const GROUP: [u8; 4] = [239, 1, 2, 4];
    let igmp_out = || wire::sent().iter().filter(|s| s.proto == igmp::IP_PROTO_IGMP).count();
    let _s = begin(0);
    *GUEST_LEVEL.lock().unwrap() = 1;
    socket::set_egress_gate(moving_gate);
    let fd = udp_sock(TASK);
    MOVED.store(fd, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(socket::socket_mcast_join(fd, &GROUP), Err(socket::McastError::Refused), "joined for an owner nobody asked");
    assert_eq!(socket::socket_owner(fd), Some(GUEST), "the gate did not move the socket");
    assert_eq!(igmp_out(), 0, "a report left for the group");
    assert_eq!(socket::socket_mcast_leave(fd, &GROUP), Err(socket::McastError::NotJoined), "the membership landed");
    assert_eq!(socket::socket_mcast_join(fd, &GROUP), Err(socket::McastError::Refused), "the new owner does not reach the group");
}

/// The gate as the kernel's: one record per question.
fn recording_gate(tid: u32, class: DestClass, dest: u32, _port: u16) -> bool {
    azos_decision::record(azos_decision::Rule::EnvelopeEgress, azos_decision::Verdict::Admit, tid, [dest as u64, class as u64, 0]);
    true
}

/// Two holders and the owner use one socket in turns, each with a destination of its own: each is recorded once, not on every send. A Domain that came later on the same index is another one.
/// **Canary** `egress-one-guest-canary`: two records on every round.
#[test]
fn holders_in_turns_record_once() {
    const OTHER: u32 = 64;
    let _s = begin(0);
    socket::set_egress_gate(recording_gate);
    let fd = udp_sock(TASK);
    let records = |since: u64| {
        let mut n = 0;
        azos_decision::for_each(|r| n += usize::from(r.seq > since && r.rule == azos_decision::Rule::EnvelopeEgress as u8));
        n
    };
    let since = azos_decision::total();
    let turns = [
        (fd.into(), PUBLIC),
        (socket::Use::by(fd, GUEST, GUEST_DOMAIN), PRIVATE),
        (socket::Use::by(fd, OTHER, domain(6, 1)), LINK),
    ];
    for _ in 0..6 {
        for (user, dst) in turns {
            assert_ne!(socket::socket_sendto(user, b"x", &to(dst, 53)), EGRESS_REFUSED);
        }
    }
    assert_eq!(records(since), 5, "the owner once per destination, each holder once");

    let since = azos_decision::total();
    assert_ne!(socket::socket_sendto(socket::Use::by(fd, GUEST, domain(5, 2)), b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert!(records(since) > 0, "a new Domain was let through on the old one's clearance");

    let since = azos_decision::total();
    assert_ne!(socket::socket_sendto(socket::Use::by(fd, GUEST, 1 << 32 | domain(5, 2)), b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert!(records(since) > 0, "the same key after a wrap was let through on the old one's clearance");
}

/// The task that has ended, 0 for none.
static ENDED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn end(tid: u32) {
    ENDED.store(tid, std::sync::atomic::Ordering::SeqCst);
    socket::set_owner_ended_probe(|t| t == ENDED.load(std::sync::atomic::Ordering::SeqCst));
}

fn sockets_of(tid: u32) -> usize {
    (0..socket::MAX_SOCKETS).filter_map(socket::socket_at_for_test).filter(|&fd| socket::socket_owner(fd) == Some(tid)).count()
}

/// The ring's owner ends while the kernel takes a connection for it from another task's listener. Its number is then given again: the new task owns nothing.
/// Mutant `socket-stamped-after-exit`: the connection is the new task's.
#[test]
fn ended_owner_gets_no_socket() {
    use super::tcp_options::{handshake, mss};
    let _s = begin(0);
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [10, 0, 0, 2]);
    let lfd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP4, TASK);
    assert_eq!(socket::socket_bind(lfd, &SockAddr::v4([0; 4], 7743)), 0);
    assert_eq!(socket::socket_listen_bound(lfd), 0);
    handshake(7743, 41745, 0x4000_5000, &mss(1460), 4096);

    end(GUEST);
    socket::socket_release_all(GUEST);
    assert_eq!(socket::socket_accept_owned(lfd, GUEST), socket::ACCEPT_NO_SOCKET);
    end(0);
    assert_eq!(sockets_of(GUEST), 0, "the next task with this number was born with a socket");
    assert!(socket::socket_accept_owned(lfd, TASK) >= 0, "the connection waited for its listener's owner");
}

/// What the kernel still sends for a task that is gone finds no envelope: nothing leaves, and the socket's owner goes on.
/// Mutant `egress-admits-ended-task`: it leaves as if it were unrestricted.
#[test]
fn ended_user_sends_nothing() {
    let _s = begin(0);
    let fd = udp_sock(TASK);
    end(GUEST);
    assert_eq!(socket::socket_sendto(socket::Use::by(fd, GUEST, 0), b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(datagrams_to(PRIVATE), 0);
    assert!(!socket::QueryPass::new(GUEST).admits(&PUBLIC), "nor does its name query");
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), 1, "the owner is alive");
}

/// What a task was cleared for ends with it: the level of a task that is gone reads as unrestricted, so the clearance would stand for ever.
/// Mutant `clearance-outlives-task`: both go on.
#[test]
fn ended_task_keeps_no_clearance() {
    let _s = begin(0);
    let fd = udp_sock(TASK);
    let guest = socket::Use::by(fd, GUEST, GUEST_DOMAIN);
    let mut query = socket::QueryPass::new(GUEST);
    assert_eq!(socket::socket_sendto(guest, b"x", &to(PRIVATE, 53)), 1);
    assert!(query.admits(&PUBLIC));
    let before = asked();
    assert_ne!(socket::socket_sendto(guest, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert!(query.admits(&PUBLIC));
    assert_eq!(asked(), before, "control: alive, neither is asked again");
    let left = datagrams_to(PRIVATE);

    end(GUEST);
    assert_eq!(socket::socket_sendto(guest, b"x", &to(PRIVATE, 53)), EGRESS_REFUSED);
    assert_eq!(datagrams_to(PRIVATE), left);
    assert!(!query.admits(&PUBLIC), "a retry of its name query");
}

/// A message that carries a socket is refused while its sender ends: the sender's sweep is past when the socket comes back. The next task with its number does
/// not get it, no number names it, and it is closed before another socket is made. A receiver that has ended takes none.
/// Mutants `socket-back-to-ended-owner`, `orphan-socket-stays-open`, `socket-moved-to-ended-task`.
#[test]
fn ended_sender_gets_no_socket_back() {
    const PORT: u16 = 7745;
    let _s = begin(0);
    let make = || {
        let fd = socket::socket_create_owned(azos_abi::net::SocketKind::UDP4, TASK);
        (fd, socket::socket_bind(fd, &SockAddr::v4([0; 4], PORT)))
    };
    let (fd, bound) = make();
    assert_eq!(bound, 0);
    end(GUEST);
    assert_eq!(socket::socket_move_owner(fd, TASK, GUEST), socket::OwnerMove::Ended);
    assert_eq!(socket::socket_owner(fd), Some(TASK), "a refused move took it");

    end(0);
    assert_eq!(socket::socket_move_owner(fd, TASK, GUEST), socket::OwnerMove::Moved);
    end(TASK);
    socket::socket_release_all(TASK);
    assert!(socket::socket_give_back(fd, GUEST, TASK));
    assert_eq!((sockets_of(TASK), sockets_of(GUEST), socket::socket_live(fd)), (0, 0, false));
    end(0);
    let (new, bound) = make();
    assert_eq!((sockets_of(TASK), bound), (1, 0), "the port is still the ended task's");
    socket::socket_close(new);
}

/// The gate runs with no lock held. The socket goes to another task and comes back while its owner is asked: what the gate said of the owner's number then is
/// no clearance for whoever has it now.
/// Mutant `clearance-kept-by-number`: nobody is asked again.
#[test]
fn moved_and_back_asks_again() {
    fn there_and_back(owner: u32, class: DestClass, dest: u32, port: u16) -> bool {
        let fd = MOVED.swap(-1, std::sync::atomic::Ordering::Relaxed);
        if fd >= 0 {
            assert_eq!(socket::socket_move_owner(fd, TASK, GUEST), socket::OwnerMove::Moved);
            assert_eq!(socket::socket_move_owner(fd, GUEST, TASK), socket::OwnerMove::Moved);
        }
        gate(owner, class, dest, port)
    }
    let _s = begin(0);
    socket::set_egress_gate(there_and_back);
    let fd = udp_sock(TASK);
    MOVED.store(fd, std::sync::atomic::Ordering::Relaxed);
    for turn in 1..=2 {
        assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), 1);
        assert_eq!(asked(), turn);
    }
    assert_eq!(socket::socket_sendto(fd, b"x", &to(PRIVATE, 53)), 1);
    assert_eq!(asked(), 2, "control: cleared, asked no more");
}

/// A task ends with a datagram waiting for ARP and a stream not acknowledged. Its number is given again. What was on its way leaves, and the new task is asked about none of it, holds none of it and cannot be named by the old numbers.
/// Mutant `socket-outlives-owner`: the sockets are the new task's.
#[test]
fn reissued_number_inherits_no_traffic() {
    use super::tcp_options::{handshake, mss};
    const SILENT: [u8; 4] = [10, 0, 0, 77];
    let _s = begin(0);
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [10, 0, 0, 2]);
    let lfd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP4, TASK);
    assert_eq!(socket::socket_bind(lfd, &SockAddr::v4([0; 4], 7744)), 0);
    assert_eq!(socket::socket_listen_bound(lfd), 0);
    handshake(7744, 41746, 0x4000_6000, &mss(1460), 4096);
    let stream = socket::socket_accept_owned(lfd, TASK);
    assert!(stream >= 0);
    assert_eq!(socket::socket_send(stream, b"unacknowledged"), 14);
    let fd = udp_sock(TASK);
    assert_eq!(socket::socket_sendto(fd, b"x", &to(SILENT, 53)), 1);
    assert_eq!(ip::arp_txq_stats().0, 1, "control: the datagram waits");

    end(TASK);
    socket::socket_release_all(TASK);
    end(0);
    // The new task under the old number reaches nothing off the node.
    *LEVEL.lock().unwrap() = 3;
    let before = asked();
    let mut reply = vec![0, 1, 8, 0, 6, 4, 0, 2];
    for part in [&MAC[..], &SILENT[..], &[0x02, 0, 0, 0, 0, 0x02][..], &[10, 0, 0, 2][..]] {
        reply.extend_from_slice(part);
    }
    arp::handle(&reply, &[0x02, 0, 0, 0, 0, 0x02], &[10, 0, 0, 2]);
    assert_eq!(ip::arp_txq_stats().1, 1, "the datagram admitted before the exit leaves");
    for s in 1..=8 {
        azos_drv_irqchip::clint::set_test_time(520_000 + s * 10_000_000);
        tcp::tcp_tick();
    }
    assert_eq!(asked(), before, "the new task was judged for the old one's traffic");
    assert_eq!(sockets_of(TASK), 0, "the new task was born with sockets");
    for old in [lfd, stream, fd] {
        assert_eq!(socket::socket_send(old, b"x"), -1, "{old:#x} still names a socket");
    }
}

/// The peer the owner connected to is shown to the guest's envelope before the guest's first send, over either family.
/// **Canary** `egress-guest-unasked-canary`.
#[test]
fn guest_asked_for_connected_peer() {
    let _s = begin(0);
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    let dst = socket::SockAddr6 { port: 443, addr: a };
    let v4 = udp_sock(TASK);
    let v6 = socket::socket_create_owned(azos_abi::net::SocketKind::UDP6, TASK);
    assert_eq!(socket::socket_connect(v4, &to(PUBLIC, 53), 0), 0);
    assert_eq!(socket::socket_connect6_with_yield(v6, &dst, 0, socket::NO_DEADLINE, || {}), 0);
    *GUEST_LEVEL.lock().unwrap() = 1;
    for fd in [v4, v6] {
        assert_ne!(socket::socket_send(fd, b"x"), EGRESS_REFUSED);
        assert_eq!(socket::socket_send(socket::Use::by(fd, GUEST, GUEST_DOMAIN), b"x"), EGRESS_REFUSED, "socket {fd:#x}");
    }
}

/// A connection taken from another task's listener is shown to that task's envelope too.
/// **Canary** `egress-guest-unasked-canary`.
#[test]
fn accept_asks_the_listeners_owner() {
    use super::tcp_options::{handshake, mss};
    let _s = begin(2); // the local link only
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [10, 0, 0, 2]);
    let lfd = socket::socket_create_owned(azos_abi::net::SocketKind::TCP4, TASK);
    assert_eq!(socket::socket_bind(lfd, &SockAddr::v4([0; 4], 7742)), 0);
    assert_eq!(socket::socket_listen_bound(lfd), 0);
    handshake(7742, 41743, 0x4000_3000, &mss(1460), 4096);
    assert_eq!(socket::socket_accept_owned(lfd, GUEST), EGRESS_REFUSED);
    *LEVEL.lock().unwrap() = 0;
    handshake(7742, 41744, 0x4000_4000, &mss(1460), 4096);
    assert!(socket::socket_accept_owned(lfd, GUEST) >= 0);
}

fn exempt_everything(_fd: i32) -> bool {
    true
}

/// **Canary**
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

/// A question to a name server is admitted by the levels that reach the server, once a level.
#[test]
fn query_reaches_as_a_datagram() {
    let _s = begin(0);
    let reach = [(PUBLIC, 0), (PRIVATE, 1), (LINK, 2)];
    for (server, last) in reach {
        for level in 0..azos_common::envelope::LEVELS {
            *LEVEL.lock().unwrap() = level;
            assert_eq!(socket::QueryPass::new(TASK).admits(&server), level <= last, "{server:?} at level {level}");
        }
    }
    *LEVEL.lock().unwrap() = 0;
    ASKED.lock().unwrap().clear();
    let mut pass = socket::QueryPass::new(TASK);
    assert!(pass.admits(&PUBLIC) && pass.admits(&PUBLIC));
    assert_eq!(*ASKED.lock().unwrap(), [(TASK, DestClass::Public as u8, u32::from_be_bytes(PUBLIC), 53)], "asked once");
    assert!(pass.admits(&PRIVATE), "another server");
    assert_eq!(ASKED.lock().unwrap().len(), 2);
    *LEVEL.lock().unwrap() = 3;
    assert!(!pass.admits(&PRIVATE), "a tighter level");
    assert!(!socket::QueryPass::new(0).admits(&PRIVATE), "nobody asks");
}

/// A question asked by a second thread is held to the thread's envelope as well as its leader's.
/// **Canary** `egress-thread-unasked-canary`: the thread's level is never read.
#[test]
fn query_holds_the_thread() {
    let _s = begin(0);
    *GUEST_LEVEL.lock().unwrap() = 1;
    let mut pass = socket::QueryPass::new(TASK).on_thread(GUEST);
    assert!(!pass.admits(&PUBLIC), "the leader reaches the server, the thread does not");
    assert!(pass.admits(&PRIVATE));
    let n = asked();
    assert!(pass.admits(&PRIVATE));
    assert_eq!(asked(), n, "asked once");
    *GUEST_LEVEL.lock().unwrap() = 2;
    assert!(!pass.admits(&PRIVATE), "the thread's level tightened");
    assert!(socket::QueryPass::new(TASK).on_thread(TASK).admits(&PUBLIC), "the leader asking alone");
}
