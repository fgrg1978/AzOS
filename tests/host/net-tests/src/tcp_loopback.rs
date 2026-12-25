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
    let mut label = 0;
    assert_eq!(tcp::recv_labeled(s, &mut buf, &mut label), 1, "the byte is there when send returns");
    assert_eq!(label, 0, "an internal stream did not cross the wire");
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

/// What an agent wrote, or what came over a wire, is still that after a trip through this node's own address. The other kinds stay out.
#[test]
fn localhost_keeps_data_labels() {
    use crate::socket::{self, SockAddr, Use, WireAddr};
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE, LABEL_USER};
    use azos_abi::net::SocketKind;
    let _g = begin();
    let mut buf = [0u8; 8];
    let mut from = SockAddr::v4([0; 4], 0);
    let to = |port| SockAddr::v4(OUR_IP, port);

    let server = socket::socket_create(SocketKind::UDP4);
    assert_eq!(socket::socket_bind(server, &to(7319)), 0);
    let client = socket::socket_create(SocketKind::UDP4);
    let said = |label| Use::by(client, 1, 0).carrying(label);
    assert_eq!(socket::socket_sendto(said(LABEL_AGENT | LABEL_USER), b"a", &to(7319)), 1);
    assert_eq!(socket::socket_sendto(said(LABEL_USER), b"u", &to(7319)), 1);
    assert_eq!(socket::socket_connect(client, &to(7319), 0), 0);
    assert_eq!(socket::socket_send(said(LABEL_REMOTE), b"r"), 1);
    for label in [LABEL_AGENT, 0, LABEL_REMOTE] {
        assert_eq!(socket::socket_recvfrom_labeled(server, &mut buf, &mut from), (1, label), "each datagram its own");
    }
    socket::socket_close(client);
    socket::socket_close(server);

    let l = socket::socket_create(SocketKind::TCP4);
    assert_eq!(socket::socket_listen(l, PORT), 0);
    let c = socket::socket_create(SocketKind::TCP4);
    assert_eq!(bounded("connect", || socket::socket_connect_start(c, &WireAddr::V4(to(PORT)))), 0);
    let s = socket::socket_accept(l);
    assert!(s >= 0, "accept");
    assert_eq!(socket::socket_send(c, b"1"), 1);
    assert_eq!(socket::socket_recv_labeled(s, &mut buf), (1, 0));
    assert_eq!(socket::socket_send(Use::by(c, 1, 0).carrying(LABEL_AGENT), b"2"), 1);
    assert_eq!(socket::socket_recv_labeled(s, &mut buf), (1, LABEL_AGENT));
    assert_eq!(socket::socket_send_with_yield(Use::by(c, 1, 0).carrying(LABEL_REMOTE), b"3", || {}), 1);
    assert_eq!(socket::socket_recv_labeled(s, &mut buf), (1, LABEL_AGENT | LABEL_REMOTE), "a stream keeps what it had");
    assert_eq!(socket::socket_send(s, b"4"), 1);
    assert_eq!(socket::socket_recv_labeled(c, &mut buf), (1, 0), "the other direction is another stream");
    for fd in [c, s, l] { socket::socket_close(fd); }
}

/// A connection in TIME-WAIT never answers for a new one on the same four numbers: the new connection takes the slot
/// out of TIME-WAIT first, so one slot holds the four numbers and the new stream has its own sender's labels.
#[test]
fn reused_tuple_has_one_sender() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use tcp::index::probe::holders;
    let _g = begin();
    let me = tcp::IpAddr::V4(OUR_IP);
    let l = tcp::TcpHandle::listen(PORT).expect("listen");
    let c = bounded("connect", || tcp::TcpHandle::connect(OUR_IP, PORT, 0)).expect("connect");
    let s = tcp::TcpHandle::accept(PORT).expect("accept");
    let port = c.local_port();
    let mut buf = [0u8; 4];
    let mut label = 0;
    tcp::label_sent(c, LABEL_AGENT);
    assert_eq!(c.send_data_with_yield(b"A", || {}), 1);
    assert_eq!(tcp::recv_labeled(s, &mut buf, &mut label), 1);
    assert_eq!(label, LABEL_AGENT);
    c.close();
    s.close();
    assert!(c.state() == tcp::TcpState::TimeWait, "precondition: {}", st(c.state()));

    let again = bounded("connect", || tcp::TcpHandle::connect(OUR_IP, PORT, port)).expect("TIME-WAIT holds the numbers");
    let fresh = tcp::TcpHandle::accept(PORT).expect("accept");
    assert_eq!(holders(me, port, me, PORT), 1, "the connection in TIME-WAIT still holds the four numbers");
    assert_eq!(holders(me, PORT, me, port), 1);
    assert_eq!(again.send_data_with_yield(b"B", || {}), 1);
    label = 0;
    assert_eq!(tcp::recv_labeled(fresh, &mut buf, &mut label), 1);
    assert_eq!(label, 0, "the connection in TIME-WAIT answered for the new one");
    for h in [again, fresh, l] { h.close(); }
}

/// The connection that sent the data is gone: nobody can say what it was.
#[test]
fn data_without_sender_is_suspect() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};
    let _g = begin();
    let (idx, ours, theirs) = establish(7320, 41320, 0x4000_0000);
    tcp::handle_ingress(&PEER_IP, &OUR_IP, &segment(41320, 7320, theirs, ours, 0x18, 4096, b"x"), false, false);
    let mut label = 0;
    assert_eq!(tcp::recv_labeled(idx, &mut [0u8; 4], &mut label), 1);
    assert_eq!(label, LABEL_AGENT | LABEL_REMOTE);
}

/// 127.0.0.0/8 is this node, whatever its address, and also while it has none.
/// **Canary** `loopback-net-canary`: the SYN goes to the router.
#[test]
fn localhost_reaches_a_listener() {
    let _g = begin();
    let l = tcp::TcpHandle::listen(PORT).expect("listen");
    for (host, ours) in [([127, 0, 0, 1], OUR_IP), ([127, 3, 2, 1], OUR_IP), ([127, 0, 0, 1], [0; 4])] {
        tcp::set_our_ip(ours);
        crate::raw::reset();
        let c = bounded("connect", || tcp::TcpHandle::connect(host, PORT, 0)).expect("connect");
        assert!(c.state() == tcp::TcpState::Established, "{host:?} from {ours:?}: {}", st(c.state()));
        let s = tcp::TcpHandle::accept(PORT).expect("accept");
        assert!(matches!(s.peer(), Some((tcp::IpAddr::V4(a), _)) if a == host), "seen from another address than {host:?}");
        assert_eq!(c.send_data(b"A"), 1);
        assert_eq!(s.recv(&mut [0u8; 4]), 1);
        assert!(crate::raw::all().is_empty(), "traffic to {host:?} left by the NIC");
        c.abort();
        s.abort();
    }
    tcp::set_our_ip(OUR_IP);
    l.close();
}

/// A socket connected to localhost hears the answer: it comes from the address it dialled.
#[test]
fn localhost_datagram_is_answered() {
    use crate::socket::{self, SockAddr};
    use azos_abi::net::SocketKind;
    let _g = begin();
    let to = SockAddr::v4([127, 0, 0, 1], 7317);
    let server = socket::socket_create(SocketKind::UDP4);
    assert_eq!(socket::socket_bind(server, &to), 0);
    let client = socket::socket_create(SocketKind::UDP4);
    assert_eq!(socket::socket_bind(client, &SockAddr::v4([0; 4], 7318)), 0);
    assert_eq!(socket::socket_connect(client, &to, 0), 0);
    crate::raw::reset();
    let mut buf = [0u8; 4];
    assert_eq!(socket::socket_send(client, b"q"), 1);
    assert_eq!(socket::socket_recv(server, &mut buf), 1, "the datagram stays in the node");
    assert_eq!(socket::socket_sendto(server, b"ok", &SockAddr::v4([127, 0, 0, 1], 7318)), 2);
    assert_eq!(socket::socket_recv(client, &mut buf), 2, "the answer is not from the address dialled");
    assert!(crate::raw::all().is_empty(), "local traffic left by the NIC");
    socket::socket_close(client);
    socket::socket_close(server);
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
