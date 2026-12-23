// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A connection from this host to its own address: the whole exchange stays inside the stack.
//!
//! A segment sent while another is being delivered is held and delivered when
//! that one returns, so the handshake finishes inside `connect` with no timer
//! and no NIC. The SYN leaves with no lock of the connection table held.

use super::tcp;
use super::tcp_rx::*;
use std::sync::mpsc::{channel, RecvTimeoutError};

const PORT: u16 = 7316;

/// Runs `f`, and ends the process if it has not returned in 20 s: a stack that waits on its own lock never does.
fn bounded<R>(what: &str, f: impl FnOnce() -> R) -> R {
    let (_done, watch) = channel::<()>();
    let what = what.to_string();
    std::thread::spawn(move || {
        if watch.recv_timeout(std::time::Duration::from_secs(20)) == Err(RecvTimeoutError::Timeout) {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "{what}: no return after 20 s, the stack waits on a lock it holds");
            std::process::exit(101);
        }
    });
    f()
}

#[test]
fn own_address_connect_established() {
    let _g = begin();
    let l = tcp::TcpHandle::listen(PORT).expect("listen");
    let c = bounded("connect", || tcp::TcpHandle::connect_with_yield(OUR_IP, PORT, 0,
        || panic!("a local SYN waited for ARP"))).expect("connect");
    assert!(c.state() == tcp::TcpState::Established,
        "the client is {} after connect returned", st(c.state()));
    let s = tcp::TcpHandle::accept(PORT).expect("the listener has the connection to accept");
    assert!(s.state() == tcp::TcpState::Established, "the accepted side is {}", st(s.state()));
    s.close();
    c.close();
    l.close();
}

#[test]
fn own_address_byte_and_close() {
    let _g = begin();
    let l = tcp::TcpHandle::listen(PORT).expect("listen");
    let c = bounded("connect", || tcp::TcpHandle::connect(OUR_IP, PORT, 0)).expect("connect");
    let s = tcp::TcpHandle::accept(PORT).expect("accept");
    assert_eq!(c.send_data_with_yield(b"A", || panic!("local data waited for ARP")), 1);
    let mut buf = [0u8; 4];
    let mut remote = false;
    assert_eq!(tcp::recv_labeled(s, &mut buf, &mut remote), 1, "the byte is there when send returns");
    assert!(!remote, "an internal stream did not cross the wire");
    assert_eq!(buf[0], b'A');
    assert_eq!(s.send_data(b"BC"), 2);
    assert_eq!(c.recv(&mut buf), 2, "and the answer");
    assert_eq!(&buf[..2], b"BC");
    c.close();
    assert!(s.state() == tcp::TcpState::CloseWait, "the FIN reached the peer: {}", st(s.state()));
    assert!(c.state() == tcp::TcpState::FinWait2, "the FIN ACK reached the sender: {}", st(c.state()));
    s.close();
    assert!(s.state() == tcp::TcpState::Closed, "the last ACK reached the peer: {}", st(s.state()));
    l.close();
}

#[test]
fn closed_port_own_address_refused() {
    let _g = begin();
    // Start the ephemeral cursor at the very port being dialled.
    let source = crate::random::SOURCE.lock().unwrap().replace(|bytes| { bytes.fill(0); true });
    tcp::init(OUR_MAC, OUR_IP);
    *crate::random::SOURCE.lock().unwrap() = source;
    let c = bounded("connect", || tcp::TcpHandle::connect(OUR_IP, tcp::EPHEMERAL_MIN, 0));
    if tcp::EPHEMERAL_MIN == tcp::EPHEMERAL_MAX { assert!(c.is_none()); return; }
    let c = c.expect("connect");
    assert!(c.state() == tcp::TcpState::Closed,
        "the reset came back inside connect: {}", st(c.state()));
}

#[test]
fn own_address_connect_not_pending() {
    use crate::socket::{socket_close, socket_connect_start, socket_create, socket_listen, socket_tcp_conn, SockAddr, WireAddr};
    let _g = begin();
    let l = socket_create(azos_abi::net::SocketKind::TCP4);
    let c = socket_create(azos_abi::net::SocketKind::TCP4);
    let to = WireAddr::V4(SockAddr::v4(OUR_IP, PORT));
    assert_eq!(bounded("closed port", || socket_connect_start(c, &to)), -1,
        "the reset must complete the request in the same pass");
    assert_eq!(socket_listen(l, PORT), 0);
    assert_eq!(bounded("connect start", || socket_connect_start(c, &to)), 0,
        "the handshake ended inside the call: nothing for a ring entry to park on");
    assert!(socket_tcp_conn(c).is_some_and(|h| h.state() == tcp::TcpState::Established), "the socket holds the connection");
    socket_close(c);
    socket_close(l);
}

mod two_harts {
    use super::*;
    use crate::ip::loopback_test::{close_delivery, drain, held, hold, on_hart, open_delivery, DRAIN_MAX, HARTS};

    /// Back on hart 0 with nothing held, whatever the test left.
    struct Harts;
    impl Drop for Harts {
        fn drop(&mut self) {
            for h in 0..HARTS {
                on_hart(h);
                close_delivery(h);
            }
            on_hart(0);
        }
    }

    /// Hart 0 sends its SYN while a delivery is in progress there, so it is held for that delivery.
    fn held_syn_on_hart_0() -> tcp::TcpHandle {
        on_hart(0);
        open_delivery(0);
        let c = bounded("connect on hart 0", || tcp::TcpHandle::connect(OUR_IP, PORT, 0)).expect("connect");
        assert!(c.state() == tcp::TcpState::SynSent, "hart 0's SYN left its delivery: {}", st(c.state()));
        assert_eq!(held(0), 1, "hart 0 holds its SYN");
        c
    }

    #[test]
    fn hart_hands_up_own_only() {
        let _g = begin();
        let _h = Harts;
        let l = tcp::TcpHandle::listen(PORT).expect("listen");
        let c0 = held_syn_on_hart_0();
        on_hart(1);
        let c1 = bounded("connect on hart 1", || tcp::TcpHandle::connect(OUR_IP, PORT, 0)).expect("connect");
        assert!(c1.state() == tcp::TcpState::Established, "hart 1's own handshake: {}", st(c1.state()));
        assert!(c0.state() == tcp::TcpState::SynSent,
            "hart 1 handed up hart 0's held SYN: hart 0's client is {}", st(c0.state()));
        assert_eq!(held(0), 1, "hart 0's SYN waits for hart 0");
        on_hart(0);
        close_delivery(0);
        assert!(c0.state() == tcp::TcpState::Established, "hart 0's delivery returned: {}", st(c0.state()));
        for _ in 0..2 { tcp::TcpHandle::accept(PORT).expect("both connections to accept").abort(); }
        c0.abort();
        c1.abort();
        l.close();
    }

    #[test]
    fn hart_over_budget_drops_own() {
        let _g = begin();
        let _h = Harts;
        let l = tcp::TcpHandle::listen(PORT).expect("listen");
        let c0 = held_syn_on_hart_0();
        on_hart(1);
        assert!(hold(1, b"loop"), "hart 1 holds a packet");
        while hold(1, b"loop") {}
        on_hart(0);
        let retry = tcp::TcpHandle::connect(OUR_IP, PORT, 0).expect("connect with the queue full");
        assert_eq!(held(0), 1, "the second SYN did not fit");
        on_hart(1);
        let mut delivered = 0;
        drain(1, |p, _, _| {
            delivered += 1;
            assert!(hold(1, p), "each delivery on hart 1 holds another");
        });
        assert_eq!(delivered, DRAIN_MAX, "hart 1 stops at its budget");
        assert_eq!(held(1), 0, "hart 1's leftover is dropped");
        assert_eq!(held(0), 1, "hart 0's SYN survives hart 1's budget");
        on_hart(0);
        close_delivery(0);
        assert!(c0.state() == tcp::TcpState::Established, "hart 0's SYN was handed up: {}", st(c0.state()));
        tcp::TcpHandle::accept(PORT).expect("accept").abort();
        assert!(retry.state() == tcp::TcpState::SynSent);
        azos_drv_irqchip::clint::set_test_time(tcp::next_deadline().expect("SYN retry armed"));
        tcp::tcp_tick();
        assert!(retry.state() == tcp::TcpState::Established, "the dropped SYN was retransmitted");
        tcp::TcpHandle::accept(PORT).expect("accept after retransmission").abort();
        c0.abort();
        l.close();
    }
}

mod two_interfaces {
    use super::*;
    use crate::ip;

    const MAC_2: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x07, 0x02];
    const IP_2: [u8; 4] = [10, 0, 7, 2];
    const MASK: [u8; 4] = [255, 255, 255, 0];

    struct Ifaces;
    impl Drop for Ifaces {
        fn drop(&mut self) { ip::ifaces_reset_for_test(); }
    }

    fn up() -> Ifaces {
        ip::ifaces_reset_for_test();
        assert_eq!(ip::iface_attach(0, OUR_MAC, ip::ETH_MTU as u16, [0; 16]), Some(1));
        assert!(ip::iface_configure(1, OUR_IP, MASK, [0; 4]));
        assert_eq!(ip::iface_attach(1, MAC_2, ip::ETH_MTU as u16, [0; 16]), Some(2));
        assert!(ip::iface_configure(2, IP_2, MASK, [0; 4]));
        Ifaces
    }

    #[test]
    fn second_interface_answers_own_addr() {
        let _g = begin();
        let _i = up();
        let refused = bounded("closed secondary port", || tcp::TcpHandle::connect(IP_2, PORT, 0)).expect("connect");
        assert!(refused.state() == tcp::TcpState::Closed, "the client received the secondary address's reset");
        let l = tcp::TcpHandle::listen(PORT).expect("listen");
        let primary = bounded("primary", || tcp::TcpHandle::connect(OUR_IP, PORT, 0)).expect("connect");
        let first = tcp::TcpHandle::accept(PORT).expect("primary connection");
        let c = bounded("connect", || tcp::TcpHandle::connect(IP_2, PORT, primary.local_port())).expect("connect");
        assert!(c.state() == tcp::TcpState::Established,
            "the SYN-ACK did not come from {IP_2:?}: the client is {}", st(c.state()));
        let s = tcp::TcpHandle::accept(PORT).expect("accept");
        assert!(s.state() == tcp::TcpState::Established, "the accepted side is {}", st(s.state()));
        assert_eq!(s.send_data(b"S"), 1);
        let mut buf = [0u8; 4];
        assert_eq!(c.recv(&mut buf), 1, "the accepted connection sends from {IP_2:?}, the address the client knows");
        assert_eq!(buf[0], b'S');
        s.abort();
        c.abort();
        first.abort();
        primary.abort();
        if azos_limits::TCP_SYNCOOKIES {
            let half_open = azos_limits::TCP_MAX_CONNS / 2;
            for port in 1..=half_open as u16 {
                deliver(&segment(port, PORT, 1, 0, 0x02, u16::MAX, &[]));
            }
            let c = bounded("secondary cookie", || tcp::TcpHandle::connect(IP_2, PORT, 0)).expect("connect");
            let s = tcp::TcpHandle::accept(PORT).expect("secondary cookie acknowledged");
            assert!(c.state() == tcp::TcpState::Established);
            assert_eq!(count_in(tcp::TcpState::SynRcvd), half_open, "the cookie preserved every half-open slot");
            s.abort();
            c.abort();
        }
        l.close();
    }
}
