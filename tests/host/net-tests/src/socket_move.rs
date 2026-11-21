// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `socket_move_owner`: the owner stamp half of a `Cap<Socket>` move. The
//! capability half and the hook that joins them are in
//! `tests/host/syscall-tests/src/socket_move.rs`.

use crate::socket::{self, OwnerMove, MAX_MCAST_GROUPS_PER_TASK, MAX_SOCKETS, MAX_SOCKETS_PER_TASK, SOCK_OWNER_KERNEL};
use crate::{igmp, udp, wire, NET_SERIAL};

const A: u32 = 71;
const B: u32 = 72;
const C: u32 = 73;

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = NET_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for fd in 0..MAX_SOCKETS {
        socket::socket_close(fd as i32);
    }
    for i in 0..udp::UDP_MAX_SOCKETS {
        udp::unbind(i);
    }
    igmp::clear();
    wire::reset();
    g
}

fn udp_of(owner: u32) -> i32 {
    let fd = socket::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner);
    assert!(fd >= 0, "no socket");
    fd
}

/// Only the owner's socket changes hands: a handle naming a socket its
/// sender does not own (the index was taken again) moves nothing, nor does
/// a free slot, and the kernel's stamp is never given or taken.
///
/// **Canary** `socket-move-any-owner-canary`: B hands A's socket to C.
#[test]
fn only_owners_hand_sockets_over() {
    let _g = begin();
    let fd = udp_of(A);
    assert_ne!(OwnerMove::Moved, socket::socket_move_owner(fd, B, C), "B moved a socket it does not own");
    assert_eq!(socket::socket_owner(fd), Some(A));
    assert_ne!(OwnerMove::Moved, socket::socket_move_owner(fd, A, SOCK_OWNER_KERNEL), "a socket became the kernel's");
    assert_eq!(OwnerMove::Moved, socket::socket_move_owner(fd, A, B));
    assert_eq!(socket::socket_owner(fd), Some(B));
    let kernel = udp_of(SOCK_OWNER_KERNEL);
    assert_ne!(OwnerMove::Moved, socket::socket_move_owner(kernel, SOCK_OWNER_KERNEL, B), "a kernel socket moved");
    socket::socket_close(fd);
    assert_ne!(OwnerMove::Moved, socket::socket_move_owner(fd, B, C), "a free slot moved");
}

/// The receiver's quotas hold as at create and join: a receiver holding its
/// share of sockets, or of groups, takes no more, and the socket stays the
/// sender's.
///
/// **Canary** `socket-move-over-quota-canary`: the full receiver takes it.
#[test]
fn full_receiver_takes_no_socket() {
    let _g = begin();
    let full: Vec<i32> = (0..MAX_SOCKETS_PER_TASK).map(|_| udp_of(B)).collect();
    let fd = udp_of(A);
    assert_eq!(OwnerMove::OverQuota, socket::socket_move_owner(fd, A, B), "past the receiver's socket quota");
    assert_eq!(socket::socket_owner(fd), Some(A));
    for &f in &full[1..] {
        socket::socket_close(f);
    }
    let groups = |base: u8, n: usize| (0..n as u8).map(move |i| [239, 31, base, i]);
    for (k, g) in groups(0, MAX_MCAST_GROUPS_PER_TASK).enumerate() {
        let on = if k < socket::MAX_MCAST_PER_SOCKET { full[0] } else { udp_of(B) };
        socket::socket_mcast_join(on, &g).expect("join");
    }
    socket::socket_mcast_join(fd, &[239, 31, 9, 0]).expect("join");
    assert_eq!(OwnerMove::OverQuota, socket::socket_move_owner(fd, A, B), "past the receiver's group quota");
    assert_eq!(socket::socket_owner(fd), Some(A));
    socket::socket_mcast_leave(fd, &[239, 31, 9, 0]).expect("leave");
    assert_eq!(OwnerMove::Moved, socket::socket_move_owner(fd, A, B), "within both quotas");
}

/// Giving a socket back asks no quota (it was the owner's) and only the
/// holder's socket goes back.
#[test]
fn give_back_asks_no_quota() {
    let _g = begin();
    let fd = udp_of(A);
    assert_eq!(OwnerMove::Moved, socket::socket_move_owner(fd, A, B));
    let _full: Vec<i32> = (0..MAX_SOCKETS_PER_TASK).map(|_| udp_of(A)).collect();
    assert!(!socket::socket_give_back(fd, C, A), "C gave back B's socket");
    assert!(socket::socket_give_back(fd, B, A), "a full owner could not take its socket back");
    assert_eq!(socket::socket_owner(fd), Some(A));
}
