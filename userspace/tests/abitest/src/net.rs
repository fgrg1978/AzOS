// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! UDP and TCP sockets: loopback, ring accept, quotas and release.

use crate::*;

/// A listener bound at create, then one ring carries
/// a connect to it and an accept on it in one submission.
/// The accept's completion holds the new `Cap<Socket>` (`CQE_F_HANDLE`), and
/// the byte the client sent arrives on it.
pub(crate) fn check_tcp_accept_via_ring() {
    use sys::{targets::Socket, CapRef};
    let raw = sys::net_getip();
    if raw <= 0 { return; }
    let ip = (raw as u32).to_be_bytes();
    const PORT: u16 = 7316;
    let at = sys::SockAddr::v4(ip, PORT);
    let l = sys::socket_typed(sys::SocketKind::TCP4, Some(&at));
    expect_true(b"tcp: accept via ring: a listener bound at create", l >= 0);
    let c = sys::socket_typed(sys::SocketKind::TCP4, None);
    expect_true(b"tcp: accept via ring: a client socket", c >= 0);
    if l < 0 || c < 0 { return; }
    expect_eq(b"tcp: accept via ring: the listener listens", sys::listen_typed(l as u32), 0);
    let Ok(ring) = sys::ring::setup() else {
        expect_true(b"tcp: accept via ring: a ring", false);
        return;
    };
    let (Some(lr), Some(cr)) = (CapRef::<Socket>::from_raw(l as u32), CapRef::<Socket>::from_raw(c as u32)) else {
        expect_true(b"tcp: accept via ring: socket handles", false);
        return;
    };
    // Over loopback a segment sent from inside a delivery is held and
    // delivered when that one returns: the handshake ends inside the connect
    // entry, so both entries complete in the first enter, with no timer.
    let req = azos_abi::net::ConnectReq::new(at, sys::NO_DEADLINE).to_bytes();
    if req.len() > ring.data_len() {
        expect_true(b"tcp: accept via ring: the request fits the data buffer", false);
        return;
    }
    // SAFETY: the ring's data buffer is `data_len` bytes of this task's mapped
    // ring page, and the request fits it (checked above).
    unsafe { core::ptr::copy_nonoverlapping(req.as_ptr(), ring.data(), req.len()) };
    expect_true(b"tcp: accept via ring: both entries queued", ring.connect(cr, 0, 0xC0) && ring.accept(lr, 0xAC));
    expect_true(b"tcp: accept via ring: both entries complete in one enter",
                matches!(sys::ring::enter(&ring), Ok(2)));
    let (mut connected, mut new) = (None, None);
    while let Some(e) = ring.pop() {
        match e.tag() {
            0xC0 => connected = Some(e.result()),
            0xAC => new = e.accepted(),
            _ => {}
        }
    }
    expect_true(b"tcp: accept via ring: the connect completed", connected == Some(Ok(0)));
    let sent = connected == Some(Ok(0)) && sys::send_typed(c as u32, b"A") == 1;
    expect_true(b"tcp: accept via ring: the client sends a byte", sent);
    expect_true(b"tcp: accept via ring: the accept's completion carries a handle", new.is_some());
    if let Some(h) = new {
        let mut buf = [0u8; 4];
        let n = sys::recv_typed(h, &mut buf);
        expect_true(b"tcp: accept via ring: it arrives on the accepted handle", n == 1 && buf[0] == b'A');
        sys::close_typed(h);
    }
    let _ = sys::ring::destroy(ring);
    sys::close_typed(c as u32);
    sys::close_typed(l as u32);
}

/// A datagram socket tells an empty queue (`Again`) from an empty datagram
/// (`0`): an empty one and a non-empty one are sent, and both arrive, in order,
/// the empty one with its sender.
pub(crate) fn check_udp_empty_datagram() {
    let raw = sys::net_getip();
    if raw <= 0 { return; }
    let ip = (raw as u32).to_be_bytes();
    let rx = sys::socket_typed(sys::SocketKind::UDP4, None);
    let tx = sys::socket_typed(sys::SocketKind::UDP4, None);
    if rx < 0 || tx < 0 { return; }
    let rx_addr = sys::SockAddr::v4(ip, 7314);
    let tx_addr = sys::SockAddr::v4(ip, 7315);
    expect_eq(b"udp empty: bind the receiver", sys::bind_typed(rx as u32, &rx_addr), 0);
    expect_eq(b"udp empty: bind the sender", sys::bind_typed(tx as u32, &tx_addr), 0);

    let mut buf = [0u8; 32];
    let mut from = sys::SockAddr::v4([0; 4], 0);
    expect_eq(b"udp empty: an empty queue answers -EAGAIN",
              sys::recvfrom_typed(rx as u32, &mut buf, Some(&mut from)), -(sys::Status::Again as isize));
    expect_eq(b"udp empty: an empty datagram is sent",
              sys::sendto_typed(tx as u32, &[], Some(&rx_addr)), 0);
    expect_eq(b"udp empty: a non-empty datagram is sent behind it",
              sys::sendto_typed(tx as u32, b"after", Some(&rx_addr)), 5);

    let mut n = -11isize;
    let mut deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        n = sys::recvfrom_typed(rx as u32, &mut buf, Some(&mut from));
        if n != -(sys::Status::Again as isize) { break; }
        sys::yield_now();
    }
    expect_eq(b"udp empty: the empty datagram arrives as 0", n, 0);
    let port = from.port();
    expect_eq(b"udp empty: the empty datagram names its sender", port as isize, 7315);

    n = -(sys::Status::Again as isize);
    deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        n = sys::recv_typed(rx as u32, &mut buf);
        if n != -(sys::Status::Again as isize) { break; }
        sys::yield_now();
    }
    expect_eq(b"udp empty: the datagram behind it arrives", n, 5);
    expect_true(b"udp empty: its payload is intact", n == 5 && &buf[..5] == b"after");
    expect_eq(b"udp empty: drained, the queue answers -EAGAIN again",
              sys::recv_typed(rx as u32, &mut buf), -(sys::Status::Again as isize));
    sys::close_typed(tx as u32);
    sys::close_typed(rx as u32);
}

/// Connected UDP + local delivery, from ring 3.
///
/// **These three paths did not exist at first**, and each failed on
/// its own:
///
///   * `ip::send` sent a destination equal to our own IP to the wire, where it
///     died in ARP because nobody answers for itself.
///   * `socket_connect` refused anything that was not TCP.
///   * `socket_send` too — and `sendto` in this ABI **carried no address**, so
///     a UDP socket had no way at all to name a destination: it was
///     receive-only.
///
/// Checked here, from ring 3, because the kernel's boot smoke exercises the
/// internal path and **not** the syscall crossing: the first version of this
/// worked in the kernel and failed from userspace, on a second TCP-only gate
/// (`socket_connect_with_yield`) that the syscall path uses and the internal
/// one does not.
pub(crate) fn check_udp_loopback() {
    let raw = sys::net_getip();
    if raw <= 0 {
        // With no IP assigned, local delivery is deliberately off, so there is
        // nothing to assert. Say so rather than count a success.
        outln(b"[ABITEST] (no IP: UDP loopback not checked)");
        return;
    }
    let ip = (raw as u32).to_be_bytes();
    const PORT: u16 = 7311;

    let rx = sys::socket_typed(sys::SocketKind::UDP4, None);
    let tx = sys::socket_typed(sys::SocketKind::UDP4, None);
    // **`>= 0`, not `> 0`.** The first version used `expect_pos` and failed
    // with `rc=0`: descriptor 0 is a perfectly valid socket. It was the
    // assertion that was wrong, not the kernel — worth writing down, because
    // `expect_pos` is what the eye reaches for and here it is incorrect.
    expect_true(b"socket(AF_INET, SOCK_DGRAM) rx", rx >= 0);
    expect_true(b"socket(AF_INET, SOCK_DGRAM) tx", tx >= 0);
    if rx < 0 || tx < 0 { return; }

    let addr = sys::SockAddr::v4(ip, PORT);
    expect_eq(b"bind() a UDP socket", sys::bind_typed(rx as u32, &addr), 0);
    expect_eq(b"connect() over UDP (TCP-only before)", sys::connect_typed(tx as u32, &addr, sys::NO_DEADLINE), 0);

    const PAYLOAD: &[u8] = b"abitest-udp";
    expect_eq(
        b"send() over UDP returns BYTES, not 0",
        sys::send_typed(tx as u32, PAYLOAD),
        PAYLOAD.len() as isize,
    );

    // The datagram travels through the stack; polled with yield because
    // `recv` does not block on this kernel.
    let mut buf = [0u8; 32];
    let mut got = -1isize;
    let mut deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        got = sys::recv_typed(rx as u32, &mut buf);
        if got > 0 { break; }
        sys::yield_now();
    }
    expect_eq(b"recv() receives the local datagram", got, PAYLOAD.len() as isize);
    expect_true(
        b"payload survives local delivery",
        got > 0 && &buf[..got as usize] == PAYLOAD,
    );

    // ── UNCONNECTED UDP: sendto with destination, recvfrom with sender ──
    //
    // **This did not exist at first.** `NODE_SENDTO` dispatched to the
    // same place as `NODE_SEND` and lost the address; `NODE_RECVFROM` likewise
    // with the sender. The UDP machinery below already supported it —
    // `udp::sendto` and `udp::recvfrom` have taken that data all along — and
    // the syscall layer threw it away.
    //
    // Without this a UDP server cannot answer whoever speaks to it: it
    // receives the datagram and does not know where it came from.
    let srv = sys::socket_typed(sys::SocketKind::UDP4, None);
    expect_true(b"socket() for the unconnected server", srv >= 0);
    if srv >= 0 {
        const P_SRV: u16 = 7312;
        let srv_addr = sys::SockAddr::v4(ip, P_SRV);
        expect_eq(b"bind() the server", sys::bind_typed(srv as u32, &srv_addr), 0);

        // Sent WITHOUT connect, naming the destination in the call itself.
        let cli = sys::socket_typed(sys::SocketKind::UDP4, None);
        if cli >= 0 {
            let cli_addr = sys::SockAddr::v4(ip, 7313);
            expect_eq(b"bind() the client", sys::bind_typed(cli as u32, &cli_addr), 0);
            const M: &[u8] = b"no-connect";
            expect_eq(
                b"sendto() WITH destination, no prior connect",
                sys::sendto_typed(cli as u32, M, Some(&srv_addr)),
                M.len() as isize,
            );

            let mut b2 = [0u8; 32];
            let mut sender = sys::SockAddr::v4([0; 4], 0);
            let mut n = -1isize;
            let mut deadline = Deadline::in_ms(5_000);
            while !deadline.expired() {
                n = sys::recvfrom_typed(srv as u32, &mut b2, Some(&mut sender));
                if n > 0 { break; }
                sys::yield_now();
            }
            expect_eq(b"recvfrom() delivers the datagram", n, M.len() as isize);
            // The sender must be the client's port, in network order.
            let sender_port = sender.port();
            expect_eq(b"recvfrom() REPORTS the sender", sender_port as isize, 7313);
            expect_true(
                b"sender IP is the local one",
                sender.ipv4() == Some(ip),
            );
            sys::close_typed(cli as u32);
        }
        sys::close_typed(srv as u32);
    }

    // ── Cap<Socket>: the same loopback, through capabilities ────────────
    //
    // Every socket call, on a real datagram, through the capability that names
    // the socket.
    {
        const E_CAPSTALE: isize = -(sys::Status::CapStale as isize);
        const E_INVAL: isize = -(sys::Status::Invalid as isize);
        const P_TYPED: u16 = 7314;
        const TP: &[u8] = b"abitest-typed";

        let trx = sys::socket_typed(sys::SocketKind::UDP4, None);
        let ttx = sys::socket_typed(sys::SocketKind::UDP4, None);
        expect_true(b"socket_typed(AF_INET, SOCK_DGRAM) rx", trx >= 0);
        expect_true(b"socket_typed(AF_INET, SOCK_DGRAM) tx", ttx >= 0);
        if trx >= 0 && ttx >= 0 {
            let taddr = sys::SockAddr::v4(ip, P_TYPED);
            expect_eq(b"bind_typed() the socket behind a Cap<Socket>",
                      sys::bind_typed(trx as u32, &taddr), 0);
            expect_eq(b"connect_typed() over UDP", sys::connect_typed(ttx as u32, &taddr, sys::NO_DEADLINE), 0);
            expect_eq(b"send_typed() returns bytes",
                      sys::send_typed(ttx as u32, TP), TP.len() as isize);

            let mut tbuf = [0u8; 32];
            let mut tgot = -1isize;
            let mut deadline = Deadline::in_ms(5_000);
            while !deadline.expired() {
                tgot = sys::recv_typed(trx as u32, &mut tbuf);
                if tgot > 0 { break; }
                sys::yield_now();
            }
            expect_eq(b"recv_typed() receives it",
                      tgot, TP.len() as isize);
            expect_true(b"typed payload survives local delivery",
                        tgot > 0 && &tbuf[..tgot as usize] == TP);

            expect_eq(b"close_typed(rx)", sys::close_typed(trx as u32), 0);
            expect_eq(b"close_typed(tx)", sys::close_typed(ttx as u32), 0);
            expect_eq(b"recv_typed() after close_typed [stale]",
                      sys::recv_typed(trx as u32, &mut tbuf), E_CAPSTALE);
        }
        // A forged Socket handle: the kind bits of a socket (`CapHandle::KIND_SHIFT` = 26) over
        // a slot this image never granted. It reaches the table and is refused as stale. Handle
        // 0 is the Null kind: an op of another kind than its handle's is `Invalid`
        // (`azos_abi::invoke`), before any table is consulted.
        let forged_sock = (sys::ty::SOCKET.raw() as u32) << 26 | 0x1FF;
        expect_eq(b"send_typed(forged Socket handle) [forged cap]",
                  sys::send_typed(forged_sock, b"x"), E_CAPSTALE);
        expect_eq(b"send_typed(0) [null handle]", sys::send_typed(0, b"x"), E_INVAL);
    }

    // ── Cap<Socket> multicast: join, loop back, leave ───────────────────
    //
    // A group datagram sent by this task reaches this task's own member: the
    // kernel delivers multicast to a joined group locally (`ip::send`) and
    // then sends the wire copy. That copy has no NIC to leave by in the ABI
    // scenario, and `ip::send` answers for the wire, so the send may report -1
    // there while the local delivery still happens. The receive is the
    // assertion; the send only has to be one of its two honest answers.
    {
        const E_INVAL: isize = -(sys::Status::Invalid as isize);
        const GROUP: [u8; 4] = [239, 1, 2, 3];
        const P_MCAST: u16 = 7315;
        const MP: &[u8] = b"abitest-group";

        let mrx = sys::socket_typed(sys::SocketKind::UDP4, None);
        let mtx = sys::socket_typed(sys::SocketKind::UDP4, None);
        expect_true(b"socket_typed() multicast rx", mrx >= 0);
        expect_true(b"socket_typed() multicast tx", mtx >= 0);
        if mrx >= 0 && mtx >= 0 {
            expect_eq(b"bind() the multicast rx",
                      sys::bind_typed(mrx as u32, &sys::SockAddr::v4(ip, P_MCAST)), 0);
            expect_eq(b"mcast_join_typed(239.1.2.3)", sys::mcast_join_typed(mrx as u32, GROUP), 0);
            expect_eq(b"mcast_join_typed(own IP) [not a group]",
                      sys::mcast_join_typed(mrx as u32, ip), E_INVAL);
            let forged_sock = (sys::ty::SOCKET.raw() as u32) << 26 | 0x1FF;
            expect_eq(b"mcast_join_typed(forged Socket handle) [forged cap]",
                      sys::mcast_join_typed(forged_sock, GROUP), -(sys::Status::CapStale as isize));
            expect_eq(b"mcast_join_typed(0) [null handle]", sys::mcast_join_typed(0, GROUP), E_INVAL);

            expect_eq(b"connect_typed() to the group",
                      sys::connect_typed(mtx as u32, &sys::SockAddr::v4(GROUP, P_MCAST), sys::NO_DEADLINE), 0);
            let sent = sys::send_typed(mtx as u32, MP);
            expect_true(b"send_typed() to the group: bytes, or -1 for a wire copy with no NIC",
                        sent == MP.len() as isize || sent == -1);

            let mut mbuf = [0u8; 32];
            let mut mgot = -1isize;
            let mut deadline = Deadline::in_ms(5_000);
            while !deadline.expired() {
                mgot = sys::recv_typed(mrx as u32, &mut mbuf);
                if mgot > 0 { break; }
                sys::yield_now();
            }
            expect_eq(b"recv_typed() receives the group datagram (local loopback)",
                      mgot, MP.len() as isize);
            expect_true(b"group payload survives local delivery",
                        mgot > 0 && &mbuf[..mgot as usize] == MP);

            expect_eq(b"mcast_leave_typed()", sys::mcast_leave_typed(mrx as u32, GROUP), 0);
            expect_eq(b"mcast_leave_typed() again [not joined]",
                      sys::mcast_leave_typed(mrx as u32, GROUP), E_INVAL);

            expect_eq(b"close_typed(multicast rx)", sys::close_typed(mrx as u32), 0);
            expect_eq(b"close_typed(multicast tx)", sys::close_typed(mtx as u32), 0);
        }
    }

    sys::close_typed(rx as u32);
    sys::close_typed(tx as u32);
}

/// UDP client and server in **separate processes**.
///
/// **Why this is not the same as the previous test.** That one creates two
/// sockets in one process and sends a datagram to itself. This is the real
/// shape of a service: the server **does not know in advance who will speak to
/// it**, and answers using the return address `recvfrom` gives it.
///
/// If `recvfrom` did not report the sender — as was once the case
/// — this test could not be written: the server would receive the datagram and
/// have nowhere to answer.
pub(crate) fn check_udp_client_server() {
    let raw = sys::net_getip();
    if raw <= 0 {
        outln(b"[ABITEST] (no IP: client/server not checked)");
        return;
    }
    let ip = (raw as u32).to_be_bytes();
    const P_SRV: u16 = 7401;
    const P_CLI: u16 = 7402;
    const REQUEST: &[u8] = b"ping";
    const REPLY: &[u8] = b"pong";

    // ── SERVER ── (`abichild`'s `udp-server`: binds the port, answers whoever
    // wrote to it)
    let (mut ip_dec, mut port_dec) = ([0u8; 20], [0u8; 20]);
    let pid = spawn_child(&[b"udp-server", dec(raw as u32 as u64, &mut ip_dec), dec(P_SRV as u64, &mut port_dec)]);
    expect_true(b"spawn the UDP server", pid > 0);
    if pid <= 0 { return; }

    // ── CLIENT ──
    let c = sys::socket_typed(sys::SocketKind::UDP4, None);
    expect_true(b"socket() for the client", c >= 0);
    if c < 0 { return; }
    expect_eq(b"bind() the client", sys::bind_typed(c as u32, &sys::SockAddr::v4(ip, P_CLI)), 0);

    let srv_addr = sys::SockAddr::v4(ip, P_SRV);
    let mut buf = [0u8; 32];
    let mut from = sys::SockAddr::v4([0; 4], 0);
    let mut got = -1isize;

    // The send is retried: the server may not have reached its `bind` yet. A
    // datagram to an unbound port is dropped, which is correct for UDP — not a
    // failure, but the semantics.
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        let _ = sys::sendto_typed(c as u32, REQUEST, Some(&srv_addr));
        // Resend every 50 ms of clock (it was every 200 yields, a count).
        let mut resend = Deadline::in_ms(50);
        while !resend.expired() {
            got = sys::recvfrom_typed(c as u32, &mut buf, Some(&mut from));
            if got > 0 { break; }
            sys::yield_now();
        }
        if got > 0 { break; }
    }

    expect_eq(b"the server answers the client", got, REPLY.len() as isize);
    expect_true(
        b"the reply is the expected one",
        got > 0 && &buf[..got as usize] == REPLY,
    );
    // And it comes from the server's port, not just any.
    let port = from.port();
    expect_eq(b"the reply comes from the server port", port as isize, P_SRV as isize);

    sys::close_typed(c as u32);
    let _ = domain_wait(0, core::ptr::null_mut());

    check_socket_release();
    check_fd_quota();
    check_close_names_one_object();
}

/// Can one task take every descriptor on the machine?
///
/// It could. `MAX_FDS` is the size of the kernel's table for the WHOLE
/// machine — sixteen slots — and nothing capped what a single task took of
/// it, so a ring-3 program opening files in a loop denied descriptors to
/// everyone else, the flight recorder's rotation and the ELF loader included.
/// Kconfig `MAX_FDS` is the table length.
///
/// The ceiling is now `FDS_PER_TASK` = half the table, mirroring
/// `MAX_SOCKETS_PER_TASK`. This opens past it deliberately: the refusal is the
/// point, and a test that opened only up to the limit would pass against no
/// quota at all.
fn check_fd_quota() {
    const LIMIT: usize = 8;   // FDS_PER_TASK = MAX_FDS / 2 = 16 / 2
    let mut fds = [-1isize; LIMIT + 2];
    let mut held = 0usize;
    for i in 0..LIMIT + 2 {
        let fd = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
        fds[i] = fd;
        if fd < 0 { break; }
        held += 1;
    }
    expect_eq(b"one task cannot take more than its share of the fd table",
              held as isize, LIMIT as isize);

    // The negative half: the refusal must be the QUOTA, not a table that is
    // simply full or a path that stopped opening. Give one back and the next
    // open must succeed — otherwise this test would pass just as happily
    // against an `open` that had started failing for an unrelated reason.
    if held > 0 {
        expect_eq(b"closing a file returns its slot to the quota",
                  sys::close_typed(fds[0] as u32), 0);
        let again = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
        expect_true(b"after a close, the task may open once more", again >= 0);
        if again >= 0 { sys::close_typed(again as u32); }
        for i in 1..held { sys::close_typed(fds[i] as u32); }
    }
}

/// Does closing a socket actually give the slot back?
///
/// **Why this needed a runtime test and not a review.** A ring-3 program holds
/// two disjoint kinds of object behind one integer: `open` hands out an index
/// into the kernel's descriptor table, `socket` an index into the socket
/// table, and their ranges overlap. `close` routes to the descriptor table
/// only. So `close(a_socket)` used to find a slot that was not in use, return
/// success, and free nothing — and this very file did that five times, in the
/// gate, passing green, while documenting the identical hazard for pipes a few
/// hundred lines above without noticing its own.
///
/// The quota is `MAX_SOCKETS_PER_TASK` = 8. Looping past it is what makes the
/// test discriminate: a leak fails on the ninth iteration, and nothing else
/// about the program changes. Asserting only that the close call returns 0
/// would have passed against the broken version, which is exactly how this
/// survived.
fn check_socket_release() {
    const ROUNDS: usize = 12;   // past the per-task quota of 8
    let mut opened = 0usize;
    for _ in 0..ROUNDS {
        let s = sys::socket_typed(sys::SocketKind::UDP4, None);
        if s < 0 { break; }
        opened += 1;
        sys::close_typed(s as u32);
    }
    expect_eq(b"a closed socket returns its slot to the quota",
              opened as isize, ROUNDS as isize);

    // And the negative half: `close` is NOT the way to release a socket INDEX.
    // It takes a capability handle, and an index has no kind bits: the kernel
    // reads it as a forged handle and refuses it as stale. The close that
    // follows through the real handle is what tells a refusal from a close: it
    // succeeds only on a socket that is still open.
    let mut s = sys::socket_typed(sys::SocketKind::UDP4, None);
    let mut idx = if s >= 0 { index_of(sys::ty::SOCKET.raw(), s) } else { -1 };
    // The index is the kernel's, shared by every task, so it may land on 1 or
    // 2, which in this process are OPEN fds (the console, libsys's fd table):
    // `close` would then close the console descriptor and answer 0, and the
    // check below would fail on a collision, not on the property (seen once,
    // after a phase that left a kernel socket open meanwhile). Hold
    // such a socket and take the next one.
    let mut held = [-1isize; 2];
    let mut n_held = 0;
    while (idx == 1 || idx == 2) && n_held < held.len() {
        held[n_held] = s;
        n_held += 1;
        s = sys::socket_typed(sys::SocketKind::UDP4, None);
        idx = if s >= 0 { index_of(sys::ty::SOCKET.raw(), s) } else { -1 };
    }
    // `>= 0`, not `expect_pos`: the socket table allocates from index 0, so a
    // perfectly good socket index is 0.
    expect_true(b"socket() for the close-is-not-shutdown check", s >= 0 && idx >= 0);
    if s >= 0 && idx >= 0 {
        // A bare index reaches the kernel as a forged handle: refused,
        // which is what the close below proves.
        expect_eq(b"close(socket index) refused (bad fd or stale handle), not a close",
                  sys::close_typed(idx as u32), E_CAPSTALE);
        expect_eq(b"close_typed() still closes that socket afterwards",
                  sys::close_typed(s as u32), 0);
    } else if s >= 0 {
        sys::close_typed(s as u32);
    }
    for &h in &held[..n_held] {
        sys::close_typed(h as u32);
    }
}
