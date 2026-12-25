// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! **Canaries**: `tcp-accept-backlog-canary` (the queue is unbounded) turns
//! `a_listener_holds_its_backlog_and_no_more` red;
//! `tcp-backlog-global-canary` (every listener takes the Kconfig default, not its own) turns
//! `listener_holds_the_asked_backlog` red;
//! `tcp-backlog-ceiling-canary` (no ceiling) turns
//! `backlog_is_lowered_to_ceiling` red;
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
fn listener_holds_the_asked_backlog() {
    let _g = begin();
    let port = 7760;
    assert!(TCP_ACCEPT_BACKLOG > 1, "the default must exceed the asked backlog of 1 for this test to tell them apart");
    assert!(tcp::TcpHandle::listen_with_backlog(port, false, false, 1).is_some());
    handshake(port, 41800, 0x6000_0000, &mss(1460), WIN);
    assert_eq!(count_in(tcp::TcpState::Established), 1);
    assert!(!syn_answered(port, 41801, 0x6000_1000), "a second connection fit a backlog of 1");
    assert!(tcp::TcpHandle::accept(port).is_some());
    assert!(syn_answered(port, 41802, 0x6000_2000), "an accept frees the one place");
}

#[test]
fn backlog_is_lowered_to_ceiling() {
    assert_eq!(tcp::clamp_backlog(1000, 4, 16, 500), 16, "asked above the ceiling");
    assert_eq!(tcp::clamp_backlog(10, 4, 16, 500), 10, "asked below the ceiling is kept");
    assert_eq!(tcp::clamp_backlog(0, 4, 16, 500), 4, "none asked is the default");
    assert_eq!(tcp::clamp_backlog(16, 4, 16, 7), 7, "no more than the table lets a peer take");
    assert_eq!(tcp::clamp_backlog(0, 4, 16, 0), 1, "never 0");
    assert_eq!(tcp::clamp_backlog(usize::MAX, 4, usize::MAX, usize::MAX), u16::MAX);
    let room = TCP_MAX_CONNS - TCP_OUTBOUND_RESERVE as usize;
    let ceiling = azos_limits::TCP_LISTEN_BACKLOG_MAX as usize;
    assert!(ceiling >= TCP_ACCEPT_BACKLOG as usize);
    assert_eq!(tcp::listen_backlog(usize::MAX) as usize, ceiling.min(room));
    assert_eq!(tcp::listen_backlog(0) as usize, (TCP_ACCEPT_BACKLOG as usize).min(room));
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

/// A dropped handshake is counted and recorded, and a listener cannot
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

    let mut p = port + 1;
    while tcp::listen(p) >= 0 { p += 1; }
    assert_eq!(count_in(tcp::TcpState::Closed), TCP_OUTBOUND_RESERVE as usize, "a listener took a reserved slot");
    let _ = s0;
}

/// Run each geometry in its own process: the production table is provisioned once.
#[test]
fn sized_table_refuses_extra_connection() {
    const CHILD: &str = "AZOS_TEST_TCP_CAPACITY";
    if let Ok(value) = std::env::var(CHILD) {
        let len: usize = value.parse().unwrap();
        static SOURCE_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
        fn allocate(len: usize) -> Option<azos_common::zeroed::Zeroed> {
            SOURCE_LEN.store(len, core::sync::atomic::Ordering::Relaxed);
            let layout = std::alloc::Layout::from_size_align(tcp::conn_table_bytes(len),
                core::mem::align_of::<tcp::TcpConn>()).unwrap();
            // SAFETY: this layout is nonempty and the zeroed allocation lives until process exit.
            unsafe { Some(azos_common::zeroed::Zeroed::new(core::ptr::NonNull::new(std::alloc::alloc_zeroed(layout))?, layout.size())) }
        }
        tcp::set_conn_source(|_| None);
        assert!(!tcp::provision(len), "a refused allocation must fail provisioning");
        assert_eq!(tcp::capacity(), 0);
        tcp::set_conn_source(allocate);
        assert!(tcp::provision(len));
        assert_eq!(tcp::capacity(), len);
        assert_eq!(SOURCE_LEN.load(core::sync::atomic::Ordering::Relaxed), len);
        let _g = begin();
        for i in 0..len {
            assert_eq!(tcp::connect(PEER_IP, 9000, 0), i as i32, "slot {i} of {len}");
        }
        assert_eq!(tcp::connect(PEER_IP, 9000, 0), -1);
        assert!(tcp::conn_peer(len).is_none());
        assert!(tcp::conn_peer(usize::MAX).is_none());
        tcp::close(len);
        tcp::tcp_tick();
        assert!(tcp::TcpHandle::find(0, tcp::TcpState::Listen).is_none());
        tcp::abort(len - 1);
        assert_eq!(tcp::connect(PEER_IP, 9000, 0), (len - 1) as i32);
        assert_eq!(tcp::connect(PEER_IP, 9000, 0), -1);

        clean();
        if len >= TCP_OUTBOUND_RESERVE as usize + 3 {
            let listener = tcp::TcpHandle::listen(7720).unwrap();
            let client = tcp::TcpHandle::connect(OUR_IP, 7720, 0).unwrap();
            assert!(client.state() == tcp::TcpState::Established);
            let peer = tcp::TcpHandle::accept(7720).unwrap();
            assert!(peer.state() == tcp::TcpState::Established);
            peer.abort();
            client.abort();
            listener.close();
        }
        clean();
        if len > TCP_OUTBOUND_RESERVE as usize + len / 2 {
            assert!(tcp::listen(7721) >= 0);
            for i in 0..=len / 2 {
                syn_answered(7721, 41000 + i as u16, 0x3000_0000 + i as u32);
            }
            assert_eq!(count_in(tcp::TcpState::SynRcvd), len / 2);
        }
        return;
    }
    for len in [3, 64, TCP_MAX_CONNS] {
        if len > TCP_MAX_CONNS { continue; }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tcp_backlog::sized_table_refuses_extra_connection"])
            .env(CHILD, len.to_string()).status().unwrap();
        assert!(status.success(), "capacity {len}");
    }
}
