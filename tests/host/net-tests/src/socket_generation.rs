// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A socket number names one socket for ever: once it closed, the number reaches nobody's, whoever has its table entry now.

use super::accept_owner::listening;
use super::bind_owner::{datagram, start};
use super::socket::{self, McastError, OwnerMove, SockAddr, SockAddr6, WireAddr, NO_DEADLINE, SOCK_OWNER_KERNEL};
use super::tcp_options::{handshake, mss};
use super::tcp_rx::*;
use super::{igmp, same_index, tcp, wire};
use azos_abi::net::SocketKind;
use std::sync::atomic::{AtomicI32, Ordering::Relaxed};
use std::sync::Mutex;

const A: u32 = 95;
const B: u32 = 96;
const PEER: [u8; 4] = [10, 0, 0, 9];
const PORT: u16 = 7890;
const GROUP: [u8; 4] = [239, 31, 0, 1];

/// The number of A's closed socket, and B's socket on its index.
fn taken_over(make: impl FnOnce() -> i32) -> (i32, i32) {
    let old = socket::socket_create_owned(SocketKind::UDP4, A);
    socket::socket_close(old);
    socket::reuse_index_for_test(old);
    let new = make();
    assert!(same_index(old, new), "B's socket has the index A's had");
    assert_ne!(old, new, "one number named two sockets");
    (old, new)
}

fn udp_of_b(port: u16) -> i32 {
    let fd = socket::socket_create_owned(SocketKind::UDP4, B);
    assert_eq!(socket::socket_bind(fd, &SockAddr::v4([0; 4], port)), 0);
    fd
}

/// **Canary** `socket-gen-ignored-canary`: A's number reads B's datagram.
#[test]
fn closed_number_reaches_no_datagrams() {
    let _g = start();
    igmp::clear();
    let (old, new) = taken_over(|| udp_of_b(PORT));
    assert_eq!(socket::socket_connect(new, &SockAddr::v4(PEER, 5000), 0), 0);
    assert_eq!(socket::socket_mcast_join(new, &GROUP), Ok(()));
    datagram(PORT, b"for B");
    wire::clear_sent();

    let to = SockAddr::v4(PEER, 5000);
    let to6 = SockAddr6 { port: 5000, addr: [0; 16] };
    let mut buf = [0u8; 16];
    let (mut src, mut src6) = (SockAddr::new(), to6);
    assert_eq!(socket::socket_recv(old, &mut buf), -1);
    assert_eq!(socket::socket_recvfrom(old, &mut buf, &mut src), -1);
    assert_eq!(socket::socket_recvfrom6(old, &mut buf, &mut src6), -1);
    assert_eq!(socket::socket_send(old, b"x"), -1);
    assert_eq!(socket::socket_send_with_yield(old, b"x", || {}), -1);
    assert_eq!(socket::socket_sendto(old, b"x", &to), -1);
    assert_eq!(socket::socket_connect(old, &to, 0), -1);
    assert_eq!(socket::socket_connect_with_yield(old, &to, 0, NO_DEADLINE, || {}), -1);
    assert_eq!(socket::socket_connect6_with_yield(old, &to6, 0, NO_DEADLINE, || {}), -1);
    assert_eq!(socket::socket_connect_start(old, &WireAddr::V4(to)), -1);
    assert_eq!(socket::socket_bind(old, &SockAddr::v4([0; 4], PORT + 1)), -1);
    assert_eq!(socket::socket_bind6(old, &to6), -1);
    assert_eq!(socket::socket_mcast_join(old, &GROUP), Err(McastError::BadSocket));
    assert_eq!(socket::socket_mcast_leave(old, &GROUP), Err(McastError::BadSocket));
    assert_eq!(socket::socket_owner(old), None);
    assert!(!socket::socket_is_datagram(old));
    assert_eq!(socket::socket_move_owner(old, B, A), OwnerMove::NotOwned, "A took B's socket");
    assert!(!socket::socket_give_back(old, B, A));
    socket::socket_close(old);

    assert!(wire::sent().is_empty(), "the closed socket spoke from B's port");
    assert_eq!(socket::socket_owner(new), Some(B), "B's socket went with A's number");
    assert_eq!(socket::socket_mcast_leave(new, &GROUP), Ok(()), "B's membership is B's");
    assert_eq!(socket::socket_recv(new, &mut buf), 5, "B's datagram was taken");
}

/// **Canary** `socket-gen-ignored-canary`: A's number accepts B's client.
#[test]
fn closed_number_reaches_no_listener() {
    let _g = start();
    let (old, new) = taken_over(|| listening(B, PORT));
    handshake(PORT, 42_890, 0x7100_0000, &mss(1460), 4096);

    assert_eq!(socket::socket_accept_owned(old, A), -1, "A was handed B's client");
    assert_eq!(socket::socket_listen_bound(old), -1);
    assert_eq!(socket::socket_listen(old, PORT + 1), -1);
    assert_eq!(socket::socket_connect_poll(old, 1), -1);
    socket::socket_connect_abort(old, 1);
    assert!(socket::socket_tcp_conn(old).is_none());
    assert!(socket::socket_peer_v4(old).is_none());
    assert!(!socket::socket_stream_ended(old));
    socket::socket_close(old);

    let conn = socket::socket_accept_owned(new, B);
    assert!(conn >= 0, "B's client is gone");
}

static LISTENING: AtomicI32 = AtomicI32::new(-1);

struct Gap;

impl Drop for Gap {
    fn drop(&mut self) {
        socket::GAP_SEAM.clear_for_tests();
        LISTENING.store(-1, Relaxed);
    }
}

/// A's port is taken and its socket not told yet: the socket closes, and B's stream socket takes the index. Both hold no connection, so only the number tells them apart.
/// **Canary** `socket-gen-ignored-canary`: B's socket gets A's listener.
#[test]
fn late_listener_lands_nowhere() {
    let _g = start();
    let _gap = Gap;
    socket::GAP_SEAM.set(|fd| {
        if LISTENING.compare_exchange(fd, -1, Relaxed, Relaxed).is_ok() {
            socket::socket_close(fd);
            socket::reuse_index_for_test(fd);
            assert!(same_index(socket::socket_create_owned(SocketKind::TCP4, B), fd));
        }
    });
    let bound_then_listen = |fd| {
        assert_eq!(socket::socket_bind(fd, &SockAddr::v4([0; 4], PORT)), 0);
        socket::socket_listen_bound(fd)
    };
    let calls: [(&str, fn(i32) -> i32); 2] = [("listen_bound", bound_then_listen), ("listen", |fd| socket::socket_listen(fd, PORT))];
    for (call, listen) in calls {
        socket::close_all_for_test();
        let a = socket::socket_create_owned(SocketKind::TCP4, A);
        LISTENING.store(a, Relaxed);
        assert_eq!(listen(a), -1, "{call}: A's socket is closed");
        assert_eq!(LISTENING.load(Relaxed), -1, "{call}: the gap was not reached");
        let b = socket::socket_at_for_test(socket::SOCKET_ID.idx(a as u32) as usize).expect("B's socket");
        assert_eq!(socket::socket_owner(b), Some(B));
        assert!(socket::socket_tcp_conn(b).is_none(), "{call}: B holds a listener it never asked for");
        assert_eq!(count_in(tcp::TcpState::Listen), 0, "{call}: the port stayed taken for nobody");
    }
}

#[test]
fn closed_number_reads_no_frames() {
    let _g = start();
    const TYPE: u16 = 0x88F7;
    let old = socket::socket_create_packet(TYPE as u32, SOCK_OWNER_KERNEL);
    socket::socket_close(old);
    socket::reuse_index_for_test(old);
    let new = socket::socket_create_packet(TYPE as u32, SOCK_OWNER_KERNEL);
    assert!(same_index(old, new));
    let mut frame = [0u8; 60];
    frame[12..14].copy_from_slice(&TYPE.to_be_bytes());
    socket::packet_rx(1, &frame);
    let mut buf = [0u8; 60];
    assert_eq!(socket::socket_recv(old, &mut buf), -1);
    socket::socket_close(old);
    assert_eq!(socket::socket_recv(new, &mut buf), 60, "the frame, or its ring, went with the closed number");
    socket::socket_close(new);
}

/// **Canary** `socket-lowest-index-canary`: one index takes every socket, and wears out alone.
#[test]
fn indexes_are_used_in_turn() {
    let _g = start();
    let turn = || {
        let fd = socket::socket_create_owned(SocketKind::UDP4, A);
        socket::socket_close(fd);
        socket::SOCKET_ID.idx(fd as u32)
    };
    let lap: Vec<u32> = (0..socket::MAX_SOCKETS).map(|_| turn()).collect();
    assert_eq!(lap, (0..socket::MAX_SOCKETS as u32).collect::<Vec<_>>());
    assert_eq!(turn(), 0, "and round again");
}

static SWEPT: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Puts the sweep hook and entry 0's generation back, panic or not.
struct Entry;

impl Drop for Entry {
    fn drop(&mut self) {
        socket::SWEEP_HOOK.clear_for_tests();
        socket::close_all_for_test();
        socket::set_generation_for_test(0, 1);
    }
}

/// **Canary** `socket-wrap-no-sweep-canary`: the first number is handed out again, and a capability from the first time around still holds it.
#[test]
fn last_generation_is_swept_first() {
    let _g = start();
    let _e = Entry;
    SWEPT.lock().unwrap().clear();
    socket::set_sweep_hook(|i| SWEPT.lock().unwrap().push(i));

    socket::set_generation_for_test(0, socket::SOCKET_GEN_MAX);
    let last = socket::socket_create_owned(SocketKind::UDP4, A);
    assert!(last >= 0, "the last number reads as a refusal: {last:#x}");
    assert_eq!(socket::SOCKET_ID.gen(last as u32), socket::SOCKET_GEN_MAX);
    assert!(SWEPT.lock().unwrap().is_empty());
    socket::socket_close(last);

    socket::reuse_index_for_test(last);
    let first = socket::socket_create_owned(SocketKind::UDP4, B);
    assert_eq!(*SWEPT.lock().unwrap(), [0], "the index was not swept before its numbers start again");
    assert!(same_index(first, last));
    assert_eq!(socket::SOCKET_ID.gen(first as u32), 1);
}

#[test]
fn unswept_index_is_retired() {
    let _g = start();
    let _e = Entry;
    socket::SWEEP_HOOK.clear_for_tests();
    socket::set_generation_for_test(0, socket::SOCKET_GEN_MAX);
    let last = socket::socket_create_owned(SocketKind::UDP4, A);
    socket::socket_close(last);
    for _ in 0..2 {
        socket::reuse_index_for_test(last);
        let next = socket::socket_create_owned(SocketKind::UDP4, A);
        assert!(next >= 0 && !same_index(next, last), "an index with no numbers left was used again");
    }
}
