// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A datagram `connect` holds its socket while it draws a port with the socket table released. The egress gate runs in that stretch with
//! no lock held, so a hook there closes the socket and makes the index again at a fixed point.

use crate::socket::{self, SockAddr, SockAddr6, EGRESS_REFUSED, NO_DEADLINE};
use crate::{udp, NET_SERIAL};
use azos_abi::net::SocketKind;
use azos_common::envelope::DestClass;
use std::sync::atomic::{AtomicI32, Ordering::Relaxed};
use std::sync::Mutex;

const TASK: u32 = 71;
const OTHER: u32 = 72;
const PUBLIC: [u8; 4] = [93, 184, 216, 34];
const PUBLIC6: [u8; 16] = [0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88];

static HOOK: Mutex<Option<fn()>> = Mutex::new(None);
static REFUSE: Mutex<bool> = Mutex::new(false);
static FD: AtomicI32 = AtomicI32::new(-1);

fn gate(_owner: u32, _class: DestClass, _dest: u32, _port: u16) -> bool {
    let hook = HOOK.lock().unwrap().take();
    if let Some(f) = hook { f(); }
    !std::mem::take(&mut *REFUSE.lock().unwrap())
}

struct Session {
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        socket::clear_egress_gate_for_test();
        *HOOK.lock().unwrap() = None;
        *REFUSE.lock().unwrap() = false;
    }
}

fn begin() -> Session {
    let g = NET_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    socket::close_all_for_test();
    for i in 0..udp::UDP_MAX_SOCKETS {
        udp::unbind(i);
    }
    *HOOK.lock().unwrap() = None;
    *REFUSE.lock().unwrap() = false;
    socket::set_egress_gate(gate);
    Session { _g: g }
}

fn make(kind: SocketKind, owner: u32) -> i32 {
    let fd = socket::socket_create_owned(kind, owner);
    assert!(fd >= 0, "no free socket");
    fd
}

fn connect4(fd: i32) -> i32 {
    socket::socket_connect(fd, &SockAddr::v4(PUBLIC, 53), 0)
}

fn connect6(fd: i32) -> i32 {
    socket::socket_connect6_with_yield(fd, &SockAddr6 { port: 53, addr: PUBLIC6 }, 0, NO_DEADLINE, || {})
}

/// Datagram slots a fresh bind can still take.
fn free_udp_slots() -> usize {
    let taken: Vec<i32> = (0..=udp::UDP_MAX_SOCKETS as u16).map(|p| udp::bind(50_000 + p)).take_while(|s| *s >= 0).collect();
    taken.iter().for_each(|s| udp::unbind(*s as usize));
    taken.len()
}

fn made_again_as(kind: SocketKind) {
    let fd = FD.load(Relaxed);
    socket::socket_close(fd);
    socket::reuse_index_for_test(fd);
    let new = socket::socket_create_owned(kind, OTHER);
    assert!(crate::same_index(new, fd), "the new socket has the same index");
    FD.store(new, Relaxed);
}

fn nothing_handed_over(how: &str) {
    let fd = FD.load(Relaxed);
    assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS, "{how}: the new socket was given a datagram slot, or the connect left one bound");
    assert_eq!(socket::socket_send(fd, b"x"), -1, "{how}: the new socket has a peer it never asked for");
    socket::socket_close(fd);
}

#[test]
fn remade_socket_gate_no_peer() {
    let _s = begin();

    let fd = make(SocketKind::UDP4, TASK);
    FD.store(fd, Relaxed);
    *HOOK.lock().unwrap() = Some(|| made_again_as(SocketKind::UDP4));
    assert_eq!(connect4(fd), -1, "the connect lost its socket");
    nothing_handed_over("IPv4 datagram, made again as a datagram socket");

    let fd = make(SocketKind::UDP4, TASK);
    FD.store(fd, Relaxed);
    *HOOK.lock().unwrap() = Some(|| made_again_as(SocketKind::TCP4));
    assert_eq!(connect4(fd), -1);
    nothing_handed_over("IPv4 datagram, made again as a stream socket");

    let fd = make(SocketKind::UDP6, TASK);
    FD.store(fd, Relaxed);
    *HOOK.lock().unwrap() = Some(|| made_again_as(SocketKind::UDP6));
    assert_eq!(connect6(fd), -1);
    nothing_handed_over("IPv6 datagram");
}

#[test]
fn kept_socket_takes_one_port() {
    let _s = begin();
    for (kind, connect) in [(SocketKind::UDP4, connect4 as fn(i32) -> i32), (SocketKind::UDP6, connect6)] {
        let fd = make(kind, TASK);
        assert_eq!(connect(fd), 0);
        assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS - 1, "one ephemeral port");
        assert_eq!(connect(fd), 0, "a connected socket connects again");
        assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS - 1, "and keeps its port");
        socket::socket_close(fd);
        assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS);
    }
}

#[test]
fn unbound_send_keeps_one_port() {
    let _s = begin();
    let fd = make(SocketKind::UDP4, TASK);
    *REFUSE.lock().unwrap() = true;
    assert_eq!(socket::socket_sendto(fd, b"x", &SockAddr::v4(PUBLIC, 53)), EGRESS_REFUSED);
    assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS, "a refused send takes no port");
    for _ in 0..2 {
        assert_ne!(socket::socket_sendto(fd, b"x", &SockAddr::v4(PUBLIC, 53)), EGRESS_REFUSED);
        assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS - 1, "one port, kept by the next send");
    }
    assert_eq!(connect4(fd), 0, "a peer is fixed on the port the send took");
    assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS - 1);
    socket::socket_close(fd);
    assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS);
}

/// The group's member on this node hears a sender that never had a port, from the same port each time.
#[test]
fn unbound_group_send_is_heard() {
    let _s = begin();
    const GROUP: [u8; 4] = [239, 28, 0, 2];
    const PORT: u16 = 7723;
    let (rx, tx) = (make(SocketKind::UDP4, TASK), make(SocketKind::UDP4, TASK));
    assert_eq!(socket::socket_bind(rx, &SockAddr::v4([0; 4], PORT)), 0);
    assert!(socket::socket_mcast_join(rx, &GROUP).is_ok());
    let mut from = [0u16; 2];
    for port in &mut from {
        let (mut buf, mut src) = ([0u8; 16], SockAddr::new());
        let _ = socket::socket_sendto(tx, b"loop", &SockAddr::v4(GROUP, PORT));
        let n = socket::socket_recvfrom(rx, &mut buf, &mut src);
        assert_eq!(&buf[..n.max(0) as usize], b"loop", "a local member missed an unbound sender's datagram");
        *port = src.port;
    }
    assert!(from[0] != 0 && from[0] == from[1], "the sender kept one port: {from:?}");
    socket::socket_close(tx);
    socket::socket_close(rx);
}

#[test]
fn given_up_connect_frees_socket() {
    let _s = begin();
    let fd = make(SocketKind::UDP4, TASK);
    *REFUSE.lock().unwrap() = true;
    assert_eq!(connect4(fd), EGRESS_REFUSED);
    assert_eq!(connect4(fd), 0, "the refusal left the socket claimed");
    socket::socket_close(fd);

    let fd = make(SocketKind::UDP4, TASK);
    let held: Vec<i32> = (0..udp::UDP_MAX_SOCKETS as u16).map(|p| udp::bind(51_000 + p)).take_while(|s| *s >= 0).collect();
    assert_eq!(connect4(fd), -1, "no datagram slot is free");
    held.iter().for_each(|s| udp::unbind(*s as usize));
    assert_eq!(connect4(fd), 0, "the failed draw left the socket claimed");
    socket::socket_close(fd);
}

#[test]
fn second_connect_while_running_refused() {
    let _s = begin();
    let fd = make(SocketKind::UDP4, TASK);
    FD.store(fd, Relaxed);
    *HOOK.lock().unwrap() = Some(|| assert_eq!(connect4(FD.load(Relaxed)), -1, "the claim is held"));
    assert_eq!(connect4(fd), 0);
    assert_eq!(free_udp_slots(), udp::UDP_MAX_SOCKETS - 1, "one connect, one port");
    socket::socket_close(fd);
}
