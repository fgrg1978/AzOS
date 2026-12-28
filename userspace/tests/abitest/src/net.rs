// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! UDP and TCP sockets: loopback, ring accept, quotas and release.

use crate::*;

/// A UDP port the stack chooses at the first send.
pub(crate) const ANY_PORT: sys::SockAddr = sys::SockAddr::v4([0; 4], 0);

/// The node's address, reported under `name`: every image has one, from its configuration, so a check that needs it fails without it.
fn own_address(name: &[u8]) -> Option<[u8; 4]> {
    let raw = sys::call_error::word_of(sys::net::address());
    report(name, raw > 0, raw as isize);
    (raw > 0).then_some((raw as u32).to_be_bytes())
}

/// A listener, a dial to it, and one ring that carries the accept. The accept's completion holds the new stream
/// (`CQE_F_HANDLE`), and the byte the client sent arrives on it.
pub(crate) fn check_tcp_accept_via_ring() {
    use azos_abi::cap::HandleWord;
    use sys::{targets::{NetListener, NetStream}, CapRef};
    let Some(ip) = own_address(b"tcp: accept via ring: the node has an address") else { return };
    let at = sys::SockAddr::v4(ip, 7316);
    let l = sys::call_error::word_of(sys::net::listen(&at, 0));
    expect_true(b"tcp: accept via ring: the listener listens", l >= 0);
    let Ok(ring) = sys::ring::setup() else {
        expect_true(b"tcp: accept via ring: a ring", false);
        return;
    };
    let Some(lr) = CapRef::<NetListener>::from_raw(l.max(0) as HandleWord) else {
        expect_true(b"tcp: accept via ring: the listener's handle", false);
        return;
    };
    let c = sys::call_error::word_of(sys::net::connect(&at, sys::NO_DEADLINE));
    expect_true(b"tcp: accept via ring: the connect completed", c >= 0);
    expect_true(b"tcp: accept via ring: the entry queued", ring.accept(lr, 0xAC));
    // The entry parks until the last segment of the handshake is delivered.
    let mut done = None;
    let mut deadline = Deadline::in_ms(5_000);
    while done.is_none() && !deadline.expired() {
        let _ = sys::ring::enter(&ring);
        done = ring.pop();
        sys::yield_now();
    }
    let new = done.filter(|e| e.tag() == 0xAC).and_then(|e| e.accepted());
    expect_true(b"tcp: accept via ring: the client sends a byte", c >= 0 && sys::call_error::word_of(sys::net::send(c as HandleWord, b"A")) == 1);
    expect_true(b"tcp: accept via ring: the accept's completion carries a handle", new.is_some());
    if let Some(h) = new {
        let mut buf = [0u8; 4];
        let n = sys::call_error::word_of(sys::net::recv(h, &mut buf));
        expect_true(b"tcp: accept via ring: it arrives on the accepted handle", n == 1 && buf[0] == b'A');
        if let Some(sr) = CapRef::<NetStream>::from_raw(h) {
            let sent = ring.send(sr, sys::ring::Buf::Data { off: 0, len: 1 }, 0x5E)
                && matches!(sys::ring::enter(&ring), Ok(1))
                && ring.pop().is_some_and(|e| e.tag() == 0x5E && e.result() == Ok(1));
            expect_true(b"tcp: accept via ring: a send on the accepted stream", sent);
        }
        let _ = sys::caps::close(h);
    }
    let _ = sys::ring::destroy(ring);
    if c >= 0 { let _ = sys::caps::close(c as HandleWord); }
    let _ = sys::caps::close(l as HandleWord);
}

/// The network by the row's grant: a listener, a dial and the connection it gives, a UDP port, and that no object takes an op of
/// another role.
pub(crate) fn check_net_grant() {
    use azos_abi::cap::HandleWord;
    use sys::net;
    const E_CAPKIND: isize = -(sys::Status::CapKind as isize);
    let Some(_) = net::authority() else {
        expect_true(b"net grant: the row's authority is found", false);
        return;
    };
    let raw = sys::call_error::word_of(net::address());
    report(b"net grant: the node's address", raw > 0, raw);
    if raw <= 0 { return; }
    let ip = (raw as u32).to_be_bytes();
    let at = sys::SockAddr::v4(ip, 7317);
    let l = sys::call_error::word_of(net::listen(&at, 0));
    expect_true(b"net grant: a listener", l >= 0);
    let c = sys::call_error::word_of(net::connect(&at, sys::NO_DEADLINE));
    expect_true(b"net grant: a dial gives a stream", c >= 0);
    if l < 0 || c < 0 { return; }
    let (l, c) = (l as HandleWord, c as HandleWord);
    let mut a = -(sys::Status::Again as isize);
    let mut deadline = Deadline::in_ms(5_000);
    while a == -(sys::Status::Again as isize) && !deadline.expired() {
        a = sys::call_error::word_of(net::accept(l));
        sys::yield_now();
    }
    expect_true(b"net grant: the listener gives the other end", a >= 0);
    let mut buf = [0u8; 4];
    if a >= 0 {
        let a = a as HandleWord;
        expect_eq(b"net grant: a byte is sent on the stream", sys::call_error::word_of(net::send(c, b"N")), 1);
        let mut n = 0;
        let mut deadline = Deadline::in_ms(5_000);
        while n == 0 && !deadline.expired() {
            n = sys::call_error::word_of(net::recv(a, &mut buf));
            sys::yield_now();
        }
        expect_true(b"net grant: it arrives on the accepted one", n == 1 && buf[0] == b'N');
        expect_eq(b"net grant: a stream accepts nothing", sys::call_error::word_of(net::accept(a)), E_CAPKIND);
        let _ = sys::caps::close(a);
    }
    expect_eq(b"net grant: a listener receives nothing", sys::call_error::word_of(net::recv(l, &mut buf)), E_CAPKIND);
    let port = sys::call_error::word_of(net::datagram(&sys::SockAddr::v4([0; 4], 0)));
    expect_true(b"net grant: a UDP port", port >= 0);
    if port >= 0 {
        expect_eq(b"net grant: a UDP port sends no stream", sys::call_error::word_of(net::send(port as HandleWord, b"N")), E_CAPKIND);
        let _ = sys::caps::close(port as HandleWord);
    }
    let _ = sys::caps::close(c);
    let _ = sys::caps::close(l);
}

/// A port bound to 127.0.0.1 is reached at 127.0.0.1, with no NIC and no route. `::1` is refused by name.
pub(crate) fn check_localhost() {
    use azos_abi::cap::HandleWord;
    use sys::net;
    let mut six = [0u8; 16];
    six[15] = 1;
    expect_eq(b"localhost: ::1 is not delivered", sys::call_error::word_of(net::connect(&sys::SockAddr::v6(six, 7319), sys::NO_DEADLINE)),
              -(sys::Status::Unsupported as isize));
    let at = sys::SockAddr::v4([127, 0, 0, 1], 7319);
    let l = sys::call_error::word_of(net::listen(&at, 0));
    expect_true(b"localhost: a listener", l >= 0);
    if l < 0 { return; }
    let c = sys::call_error::word_of(net::connect(&at, sys::NO_DEADLINE));
    expect_true(b"localhost: a dial reaches it", c >= 0);
    if c >= 0 {
        let again = -(sys::Status::Again as isize);
        let mut a = again;
        let mut deadline = Deadline::in_ms(5_000);
        while a == again && !deadline.expired() {
            a = sys::call_error::word_of(net::accept(l as HandleWord));
            sys::yield_now();
        }
        expect_true(b"localhost: the listener gives the other end", a >= 0);
        if a >= 0 {
            let sent = sys::call_error::word_of(net::send(c as HandleWord, b"L"));
            let mut buf = [0u8; 4];
            let mut n = again;
            deadline = Deadline::in_ms(5_000);
            while n == again && !deadline.expired() {
                n = sys::call_error::word_of(net::recv(a as HandleWord, &mut buf));
                sys::yield_now();
            }
            expect_true(b"localhost: a byte crosses", sent == 1 && n == 1 && buf[0] == b'L');
            let _ = sys::caps::close(a as HandleWord);
        }
        let _ = sys::caps::close(c as HandleWord);
    }
    let _ = sys::caps::close(l as HandleWord);
}

/// A datagram socket tells an empty queue (`Again`) from an empty datagram
/// (`0`): an empty one and a non-empty one are sent, and both arrive, in order,
/// the empty one with its sender.
pub(crate) fn check_udp_empty_datagram() {
    let Some(ip) = own_address(b"udp empty: the node has an address") else { return };
    let rx_addr = sys::SockAddr::v4(ip, 7314);
    let rx = sys::call_error::word_of(sys::net::datagram(&rx_addr));
    let tx = sys::call_error::word_of(sys::net::datagram(&sys::SockAddr::v4(ip, 7315)));
    expect_true(b"udp empty: two sockets", rx >= 0 && tx >= 0);
    if rx < 0 || tx < 0 { return; }

    let mut buf = [0u8; 32];
    let mut from = sys::SockAddr::v4([0; 4], 0);
    expect_eq(b"udp empty: an empty queue answers Again",
              sys::call_error::word_of(sys::net::recv_from(rx as azos_abi::cap::HandleWord, &mut buf, Some(&mut from))), -(sys::Status::Again as isize));
    expect_eq(b"udp empty: an empty datagram is sent",
              sys::call_error::word_of(sys::net::send_to(tx as azos_abi::cap::HandleWord, &[], &rx_addr)), 0);
    expect_eq(b"udp empty: a non-empty datagram is sent behind it",
              sys::call_error::word_of(sys::net::send_to(tx as azos_abi::cap::HandleWord, b"after", &rx_addr)), 5);

    let mut n = -11isize;
    let mut deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        n = sys::call_error::word_of(sys::net::recv_from(rx as azos_abi::cap::HandleWord, &mut buf, Some(&mut from)));
        if n != -(sys::Status::Again as isize) { break; }
        sys::yield_now();
    }
    expect_eq(b"udp empty: the empty datagram arrives as 0", n, 0);
    let port = from.port();
    expect_eq(b"udp empty: the empty datagram names its sender", port as isize, 7315);

    n = -(sys::Status::Again as isize);
    deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        n = sys::call_error::word_of(sys::net::recv_from(rx as azos_abi::cap::HandleWord, &mut buf, None));
        if n != -(sys::Status::Again as isize) { break; }
        sys::yield_now();
    }
    expect_eq(b"udp empty: the datagram behind it arrives", n, 5);
    expect_true(b"udp empty: its payload is intact", n == 5 && &buf[..5] == b"after");
    expect_eq(b"udp empty: drained, the queue answers Again again",
              sys::call_error::word_of(sys::net::recv_from(rx as azos_abi::cap::HandleWord, &mut buf, None)), -(sys::Status::Again as isize));
    let _ = sys::caps::close(tx as azos_abi::cap::HandleWord);
    let _ = sys::caps::close(rx as azos_abi::cap::HandleWord);
}

/// UDP and local delivery, from ring 3: a datagram to the node's own address, its sender told, and a group joined and left.
///
/// Checked here and not only by the kernel's boot smoke, which exercises the internal path and not the call.
pub(crate) fn check_udp_loopback() {
    let Some(ip) = own_address(b"udp loopback: the node has an address") else { return };
    const E_CAPSTALE: isize = -(sys::Status::CapStale as isize);
    const E_INVAL: isize = -(sys::Status::Invalid as isize);

    // A UDP server answers whoever speaks to it, so the receive names the sender.
    let srv_addr = sys::SockAddr::v4(ip, 7312);
    let srv = sys::call_error::word_of(sys::net::datagram(&srv_addr));
    expect_true(b"a UDP port for the server", srv >= 0);
    if srv >= 0 {
        let cli = sys::call_error::word_of(sys::net::datagram(&sys::SockAddr::v4(ip, 7313)));
        expect_true(b"a UDP port for the client", cli >= 0);
        if cli >= 0 {
            const M: &[u8] = b"no-connect";
            expect_eq(
                b"sendto() names its destination",
                sys::call_error::word_of(sys::net::send_to(cli as azos_abi::cap::HandleWord, M, &srv_addr)),
                M.len() as isize,
            );

            let mut b2 = [0u8; 32];
            let mut sender = sys::SockAddr::v4([0; 4], 0);
            let mut n = -1isize;
            let mut deadline = Deadline::in_ms(5_000);
            while !deadline.expired() {
                n = sys::call_error::word_of(sys::net::recv_from(srv as azos_abi::cap::HandleWord, &mut b2, Some(&mut sender)));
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
            let _ = sys::caps::close(cli as azos_abi::cap::HandleWord);
        }
        let _ = sys::caps::close(srv as azos_abi::cap::HandleWord);
    }

    // A closed port's handle is stale, a forged one names a slot this image was never granted, and handle 0 is the Null kind: an op
    // of another kind than its handle's is `Invalid` before any table is read.
    let mut small = [0u8; 4];
    if srv >= 0 {
        expect_eq(b"a receive on a closed port [stale]", sys::call_error::word_of(sys::net::recv_from(srv as azos_abi::cap::HandleWord, &mut small, None)), E_CAPSTALE);
    }
    let forged = azos_abi::cap::CapHandle::pack_checked(sys::ty::NET_DATAGRAM, 0, 0x1FF).expect("a slot that fits").to_word();
    expect_eq(b"a send on a forged port [forged cap]", sys::call_error::word_of(sys::net::send_to(forged, b"x", &srv_addr)), E_CAPSTALE);
    expect_eq(b"a send on handle 0 [null handle]", sys::call_error::word_of(sys::net::send_to(0, b"x", &srv_addr)), E_INVAL);

    // ── Multicast: join, loop back, leave ──────────────────────────────
    //
    // A group datagram sent by this task reaches this task's own member: the
    // kernel delivers multicast to a joined group locally (`ip::send`) and
    // then sends the wire copy. That copy has no NIC to leave by in the ABI
    // scenario, and `ip::send` answers for the wire, so the send may report -1
    // there while the local delivery still happens. The receive is the
    // assertion; the send only has to be one of its two honest answers.
    {
        const GROUP: [u8; 4] = [239, 1, 2, 3];
        const P_MCAST: u16 = 7315;
        const MP: &[u8] = b"abitest-group";

        let mrx = sys::call_error::word_of(sys::net::datagram(&sys::SockAddr::v4(ip, P_MCAST)));
        let mtx = sys::call_error::word_of(sys::net::datagram(&sys::SockAddr::v4([0; 4], 0)));
        expect_true(b"a UDP port for the group", mrx >= 0);
        expect_true(b"a UDP port that sends to it", mtx >= 0);
        if mrx >= 0 && mtx >= 0 {
            expect_eq(b"join(239.1.2.3)", sys::call_error::word_of(sys::net::join(mrx as azos_abi::cap::HandleWord, GROUP)), 0);
            expect_eq(b"join(own IP) [not a group]",
                      sys::call_error::word_of(sys::net::join(mrx as azos_abi::cap::HandleWord, ip)), E_INVAL);
            expect_eq(b"join(forged port) [forged cap]",
                      sys::call_error::word_of(sys::net::join(forged, GROUP)), -(sys::Status::CapStale as isize));
            expect_eq(b"join(0) [null handle]", sys::call_error::word_of(sys::net::join(0, GROUP)), E_INVAL);

            let sent = sys::call_error::word_of(sys::net::send_to(mtx as azos_abi::cap::HandleWord, MP, &sys::SockAddr::v4(GROUP, P_MCAST)));
            expect_true(b"send_to() to the group: bytes, or -1 for a wire copy with no NIC",
                        sent == MP.len() as isize || sent == -1);

            let mut mbuf = [0u8; 32];
            let mut mgot = -1isize;
            let mut deadline = Deadline::in_ms(5_000);
            while !deadline.expired() {
                mgot = sys::call_error::word_of(sys::net::recv_from(mrx as azos_abi::cap::HandleWord, &mut mbuf, None));
                if mgot > 0 { break; }
                sys::yield_now();
            }
            expect_eq(b"recv_from() receives the group datagram (local loopback)",
                      mgot, MP.len() as isize);
            expect_true(b"group payload survives local delivery",
                        mgot > 0 && &mbuf[..mgot as usize] == MP);

            expect_eq(b"leave()", sys::call_error::word_of(sys::net::leave(mrx as azos_abi::cap::HandleWord, GROUP)), 0);
            expect_eq(b"leave() again [not joined]",
                      sys::call_error::word_of(sys::net::leave(mrx as azos_abi::cap::HandleWord, GROUP)), E_INVAL);

            expect_eq(b"close_typed(multicast rx)", sys::call_error::word_of(sys::caps::close(mrx as azos_abi::cap::HandleWord)), 0);
            expect_eq(b"close_typed(multicast tx)", sys::call_error::word_of(sys::caps::close(mtx as azos_abi::cap::HandleWord)), 0);
        }
    }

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
    let Some(ip) = own_address(b"udp client/server: the node has an address") else { return };
    const P_SRV: u16 = 7401;
    const P_CLI: u16 = 7402;
    const REQUEST: &[u8] = b"ping";
    const REPLY: &[u8] = b"pong";

    // ── SERVER ── (`abichild`'s `udp-server`: binds the port, answers whoever
    // wrote to it)
    let (mut ip_dec, mut port_dec) = ([0u8; 20], [0u8; 20]);
    let pid = spawn_child(&[b"udp-server", dec(u64::from(u32::from_be_bytes(ip)), &mut ip_dec), dec(P_SRV as u64, &mut port_dec)]);
    expect_true(b"spawn the UDP server", pid > 0);
    if pid <= 0 { return; }

    // ── CLIENT ──
    let c = sys::call_error::word_of(sys::net::datagram(&sys::SockAddr::v4(ip, P_CLI)));
    expect_true(b"a UDP port for the client", c >= 0);
    if c < 0 { return; }

    let srv_addr = sys::SockAddr::v4(ip, P_SRV);
    let mut buf = [0u8; 32];
    let mut from = sys::SockAddr::v4([0; 4], 0);
    let mut got = -1isize;

    // The send is retried: the server may not have reached its `bind` yet. A
    // datagram to an unbound port is dropped, which is correct for UDP — not a
    // failure, but the semantics.
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() {
        let _ = sys::call_error::word_of(sys::net::send_to(c as azos_abi::cap::HandleWord, REQUEST, &srv_addr));
        // Resend every 50 ms of clock (it was every 200 yields, a count).
        let mut resend = Deadline::in_ms(50);
        while !resend.expired() {
            got = sys::call_error::word_of(sys::net::recv_from(c as azos_abi::cap::HandleWord, &mut buf, Some(&mut from)));
            if got > 0 { break; }
            // The server runs one priority below: a yield would not let it in.
            sys::sleep(1);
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

    let _ = sys::caps::close(c as azos_abi::cap::HandleWord);
    // By its id, not one look at any child: it may still be ending, and its note would be left for a later wait.
    let (reaped, code) = reap_by_tid(pid);
    report(b"the UDP server ends 0: it had its port", reaped == pid && code == 0, code as isize);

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
                  sys::call_error::word_of(sys::caps::close(fds[0] as azos_abi::cap::HandleWord)), 0);
        let again = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
        expect_true(b"after a close, the task may open once more", again >= 0);
        if again >= 0 { let _ = sys::caps::close(again as azos_abi::cap::HandleWord); }
        for i in 1..held { let _ = sys::caps::close(fds[i] as azos_abi::cap::HandleWord); }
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
        let s = sys::call_error::word_of(sys::net::datagram(&ANY_PORT));
        if s < 0 { break; }
        opened += 1;
        let _ = sys::caps::close(s as azos_abi::cap::HandleWord);
    }
    expect_eq(b"a closed socket returns its slot to the quota",
              opened as isize, ROUNDS as isize);

    // And the negative half: `close` is NOT the way to release a socket INDEX.
    // It takes a capability handle, and an index has no kind bits: the kernel
    // reads it as a forged handle and refuses it as stale. The close that
    // follows through the real handle is what tells a refusal from a close: it
    // succeeds only on a socket that is still open.
    let mut s = sys::call_error::word_of(sys::net::datagram(&ANY_PORT));
    let mut idx = if s >= 0 { index_of(sys::ty::NET_DATAGRAM.raw(), s) } else { -1 };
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
        s = sys::call_error::word_of(sys::net::datagram(&ANY_PORT));
        idx = if s >= 0 { index_of(sys::ty::NET_DATAGRAM.raw(), s) } else { -1 };
    }
    // `>= 0`, not `expect_pos`: 0 is a perfectly good socket index.
    expect_true(b"socket() for the close-is-not-shutdown check", s >= 0 && idx >= 0);
    if s >= 0 && idx >= 0 {
        // A bare index reaches the kernel as a forged handle: refused,
        // which is what the close below proves.
        expect_eq(b"close(socket index) refused (bad fd or stale handle), not a close",
                  sys::call_error::word_of(sys::caps::close(idx as azos_abi::cap::HandleWord)), E_CAPSTALE);
        expect_eq(b"close_typed() still closes that socket afterwards",
                  sys::call_error::word_of(sys::caps::close(s as azos_abi::cap::HandleWord)), 0);
    } else if s >= 0 {
        let _ = sys::caps::close(s as azos_abi::cap::HandleWord);
    }
    for &h in &held[..n_held] {
        let _ = sys::caps::close(h as azos_abi::cap::HandleWord);
    }
}
