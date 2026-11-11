// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The connection table is not for a peer to fill: a listener holds
//! `TCP_ACCEPT_BACKLOG` established, unaccepted connections and no more, and
//! the last `TCP_OUTBOUND_RESERVE` free slots stay for dials of our own.
//!
//! **Canaries**: `tcp-accept-backlog-canary` (the queue is unbounded) turns
//! `a_listener_holds_its_backlog_and_no_more` red;
//! `tcp-outbound-reserve-canary` (peers may take the last slots) turns
//! `a_flood_of_inbound_handshakes_leaves_a_slot_for_a_dial` red.

use super::tcp_options::{handshake, mss, seg, sent};
use super::tcp_rx::*;
use super::{tcp, wire};
use azos_limits::{TCP_ACCEPT_BACKLOG, TCP_MAX_CONNS, TCP_OUTBOUND_RESERVE};

const SYN: u8 = 0x02;
const WIN: u16 = 4096;

fn syn_answered(port: u16, peer_port: u16, isn: u32) -> bool {
    wire::clear_sent();
    deliver(&seg(peer_port, port, isn, 0, SYN, WIN, &mss(1460), &[]));
    sent().iter().any(|o| o.flags & (SYN | 0x10) == SYN | 0x10)
}

#[test]
fn a_listener_holds_its_backlog_and_no_more() {
    let _g = begin();
    let port = 7720;
    assert!(tcp::listen(port) >= 0);
    let backlog = TCP_ACCEPT_BACKLOG as usize;
    assert!(backlog + 1 < TCP_MAX_CONNS, "the config leaves room for the test");
    for i in 0..backlog {
        handshake(port, 41000 + i as u16, 0x1000_0000 + i as u32, &mss(1460), WIN);
    }
    assert_eq!(count_in(tcp::TcpState::Established), backlog);
    assert!(!syn_answered(port, 41500, 0x2000_0000), "a SYN past the backlog drew a SYN-ACK");
    assert_eq!(count_in(tcp::TcpState::SynRcvd), 0, "and took a slot");
    assert!(tcp::TcpHandle::accept(port).is_some(), "a queued connection");
    assert!(syn_answered(port, 41501, 0x2000_1000), "an accept frees a place in the queue");
}

#[test]
fn a_flood_of_inbound_handshakes_leaves_a_slot_for_a_dial() {
    let _g = begin();
    let reserve = TCP_OUTBOUND_RESERVE as usize;
    assert!(reserve >= 1 && TCP_MAX_CONNS > reserve + 2, "the config leaves room for the test");
    let first = 7730u16;
    assert!(tcp::listen(first) >= 0);
    // Listeners take the table down to one slot above the reserve.
    let mut p = first + 1;
    while count_in(tcp::TcpState::Closed) > reserve + 1 {
        assert!(tcp::listen(p) >= 0);
        p += 1;
    }
    assert!(syn_answered(first, 41600, 0x3000_0000), "the first peer still has a slot");
    assert_eq!(count_in(tcp::TcpState::Closed), reserve);
    // A cookie answer, if the key allows one, holds no slot either.
    syn_answered(first, 41601, 0x3000_1000);
    assert_eq!(count_in(tcp::TcpState::Closed), reserve, "a peer took a slot the reserve holds");
    wire::clear_sent();
    assert!(tcp::connect(PEER_IP, 9000, 0) >= 0, "a dial of our own found no slot");
}

/// A handshake dropped for a full accept queue or for want of a slot outside
/// the reserve is counted and recorded (rate-limited), and a listener cannot
/// take the reserve either. **Canary** `tcp-inbound-drop-silent-canary`.
#[test]
fn inbound_resource_drops_are_counted_and_recorded() {
    let _g = begin();
    let base = azos_decision::total();
    let (q0, s0) = tcp::inbound_drop_stats();
    let port = 7750;
    assert!(tcp::listen(port) >= 0);
    for i in 0..TCP_ACCEPT_BACKLOG as u16 {
        handshake(port, 41100 + i, 0x5000_0000 + i as u32, &mss(1460), WIN);
    }
    assert!(!syn_answered(port, 41700, 0x5100_0000));
    let (q1, _) = tcp::inbound_drop_stats();
    assert_eq!(q1, q0 + 1, "the full-queue drop is not counted");
    assert!(azos_decision::total() > base, "and not recorded");

    // Listeners stop at the reserve.
    let mut p = port + 1;
    while tcp::listen(p) >= 0 { p += 1; }
    assert_eq!(count_in(tcp::TcpState::Closed), TCP_OUTBOUND_RESERVE as usize, "a listener took a reserved slot");
    let _ = s0;
}
