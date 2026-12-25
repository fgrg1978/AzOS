// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Address layout, conversions, error kinds and blocking back-off for `std::net` on `*-unknown-azos`. These issue no trap.
//! Conversions are `sdk/std/sys/net/connection/azos/addr.rs`, built against the host `std` (`crate::net` and `crate::io` stand in for `std`).

mod net {
    pub use std::net::*;
}
mod io {
    pub use std::io::*;
}
#[path = "../../../../sdk/std/sys/net/connection/azos/addr.rs"]
mod addr;

use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use azos_abi::error::Status;
use azos_stdrt::netpure::{
    deadline, ephemeral_port, is_eof, is_from, kind_of, recv_step, timeout_ns, Addr, Backoff, Kind, Op, RecvStep,
    EPHEMERAL_FIRST, RECV_MAX, SOCKADDR_LEN,
};

const KERNEL_HANDLERS: &str = include_str!("../../../../crates/core/syscall/src/handlers.rs");
const KERNEL_SOCKET: &str = include_str!("../../../../crates/net/stack/src/socket.rs");
const LIBSYS: &str = include_str!("../../../../crates/core/libsys/src/lib.rs");
const LIBSYS_NET: &str = include_str!("../../../../crates/core/libsys/src/net.rs");
const STDRT_NET: &str = include_str!("../../../../crates/core/stdrt/src/net.rs");
const STD_NET: &str = include_str!("../../../../sdk/std/sys/net/connection/azos.rs");

fn encoded(a: &Addr) -> Vec<u8> {
    let mut raw = [0u8; SOCKADDR_LEN];
    let n = a.encode(&mut raw);
    raw[..n].to_vec()
}

/// Native address bytes (`azos_abi::net`); the kernel reads them back unchanged.
/// **Canary:** an encoder that wrote the port little endian fails the bytes.
#[test]
fn v4_encodes_as_the_native_address() {
    let a = Addr::V4 { ip: [10, 0, 2, 15], port: 0x1F90 };
    let raw = encoded(&a);
    assert_eq!(raw.len(), SOCKADDR_LEN);
    assert_eq!(&raw[..12], &[4, 0, 0x1F, 0x90, 0, 0, 0, 0, 10, 0, 2, 15]);
    assert!(raw[12..].iter().all(|&b| b == 0));
    let b: [u8; SOCKADDR_LEN] = raw.as_slice().try_into().unwrap();
    assert_eq!(azos_abi::net::SockAddr::from_bytes(&b), Ok(azos_abi::net::SockAddr::v4([10, 0, 2, 15], 0x1F90)));
}

/// `[fe80::1%3]:443` is family, port big endian, scope id, then the address. Flow information is not on the wire.
#[test]
fn v6_encodes_as_the_native_address() {
    let mut ip = [0u8; 16];
    ip[0] = 0xfe;
    ip[1] = 0x80;
    ip[15] = 1;
    let a = Addr::V6 { ip, port: 443, flowinfo: 7, scope_id: 3 };
    let raw = encoded(&a);
    assert_eq!(raw.len(), SOCKADDR_LEN);
    assert_eq!(&raw[0..8], &[6, 0, 0x01, 0xBB, 3, 0, 0, 0]);
    assert_eq!(&raw[8..24], &ip);
}

#[test]
fn addresses_survive_the_wire() {
    let v4 = Addr::V4 { ip: [192, 168, 1, 77], port: 65535 };
    let v6 = Addr::V6 { ip: [0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xAB, 0xCD], port: 1, flowinfo: 0, scope_id: 9 };
    for a in [v4, v6] {
        assert_eq!(Addr::decode(&encoded(&a)), Some(a));
    }
}

#[test]
fn what_is_not_an_address_does_not_decode() {
    // Zero family.
    assert_eq!(Addr::decode(&[0u8; SOCKADDR_LEN]), None);
    // A Linux family word.
    let mut other = encoded(&Addr::V4 { ip: [1; 4], port: 2 });
    other[0] = 2;
    assert_eq!(Addr::decode(&other), None);
    let v4 = encoded(&Addr::V4 { ip: [1; 4], port: 2 });
    assert_eq!(Addr::decode(&v4[..SOCKADDR_LEN - 1]), None);
    assert_eq!(Addr::decode(&[]), None);
}

/// A connected datagram reader takes its peer's datagrams alone: address and port. Mutant `udp-peer-any`.
#[test]
fn connected_reader_takes_its_peer() {
    let peer = Addr::V4 { ip: [10, 0, 0, 1], port: 53 };
    let other = [Addr::V4 { ip: [10, 0, 0, 2], port: 53 }, Addr::V4 { ip: [10, 0, 0, 1], port: 54 }];
    assert!(is_from(Some(&peer), Some(&peer)));
    assert!(is_from(None, Some(&peer)) && is_from(None, None), "no peer: any sender");
    assert!(other.iter().all(|o| !is_from(Some(&peer), Some(o))));
    assert!(!is_from(Some(&peer), None), "a sender the kernel did not name");
}

#[test]
fn std_addresses_convert_both_ways() {
    let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 5));
    let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1234), 443, 0x55, 6));
    assert_eq!(addr::to_addr(&v4), Addr::V4 { ip: [1, 2, 3, 4], port: 5 });
    match addr::to_addr(&v6) {
        Addr::V6 { ip, port, flowinfo, scope_id } => {
            assert_eq!(ip, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1234).octets());
            assert_eq!((port, flowinfo, scope_id), (443, 0x55, 6));
        }
        other => panic!("{other:?}"),
    }
    for a in [v4, v6] {
        assert_eq!(addr::from_addr(addr::to_addr(&a)), a);
    }
    // The wire has the scope id and no flow information, so a read-back has flow 0.
    let v6_on_wire = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x1234), 443, 0, 6));
    for (a, back) in [(v4, v4), (v6, v6_on_wire)] {
        assert_eq!(addr::from_addr(Addr::decode(&encoded(&addr::to_addr(&a))).unwrap()), back);
    }
    assert_eq!(Addr::V4 { ip: [1; 4], port: 80 }.with_port(8080), Addr::V4 { ip: [1; 4], port: 8080 });
    assert_eq!(Addr::V4 { ip: [1; 4], port: 80 }.port(), 80);
}

/// **Canary:** mapping `WouldBlock` to `TimedOut` fails the first assertion.
#[test]
fn kinds_map_to_io_error_kinds() {
    let k = |k: Kind| addr::io_err(k).kind();
    assert_eq!(k(Kind::WouldBlock), ErrorKind::WouldBlock);
    assert_eq!(k(Kind::TimedOut), ErrorKind::TimedOut);
    assert_eq!(k(Kind::Interrupted), ErrorKind::Interrupted);
    assert_eq!(k(Kind::ConnectionRefused), ErrorKind::ConnectionRefused);
    assert_eq!(k(Kind::BrokenPipe), ErrorKind::BrokenPipe);
    assert_eq!(k(Kind::NotConnected), ErrorKind::NotConnected);
    assert_eq!(k(Kind::InvalidInput), ErrorKind::InvalidInput);
    assert_eq!(k(Kind::PermissionDenied), ErrorKind::PermissionDenied);
    assert_eq!(k(Kind::AddrNotAvailable), ErrorKind::AddrNotAvailable);
    assert_eq!(k(Kind::AddrInUse), ErrorKind::AddrInUse);
    assert_eq!(k(Kind::HostUnreachable), ErrorKind::HostUnreachable);
    assert_eq!(k(Kind::OutOfMemory), ErrorKind::OutOfMemory);
    assert_eq!(k(Kind::QuotaExceeded), ErrorKind::QuotaExceeded);
    assert_eq!(k(Kind::Unsupported), ErrorKind::Unsupported);
    assert_eq!(k(Kind::Other), ErrorKind::Other);
}

/// Bare `-1` is read per call.
/// **Canary:** reading `-1` the way the pal's generic mapping does (permission denied) fails the connect row.
#[test]
fn native_results_map_per_call() {
    let ret = |e: Status| e.to_syscall_ret() as isize;
    assert_eq!(kind_of(-1, Op::Connect), Kind::ConnectionRefused);
    assert_eq!(kind_of(-1, Op::Bind), Kind::AddrInUse);
    assert_eq!(kind_of(-1, Op::SendStream), Kind::BrokenPipe);
    assert_eq!(kind_of(-1, Op::SendDgram), Kind::HostUnreachable);
    assert_eq!(kind_of(-1, Op::RecvDgram), Kind::InvalidInput);
    assert_eq!(kind_of(-1, Op::RecvStream), Kind::NotConnected);
    assert_eq!(kind_of(-1, Op::Listen), Kind::AddrInUse);
    assert_eq!(kind_of(-1, Op::Accept), Kind::InvalidInput);
    // A coded result does not depend on which call answered.
    for op in [Op::Bind, Op::Connect, Op::SendStream, Op::SendDgram, Op::RecvDgram, Op::RecvStream, Op::Listen, Op::Accept] {
        assert_eq!(kind_of(ret(Status::Again), op), Kind::WouldBlock);
        assert_eq!(kind_of(ret(Status::Interrupted), op), Kind::Interrupted);
        assert_eq!(kind_of(ret(Status::Invalid), op), Kind::InvalidInput);
        assert_eq!(kind_of(ret(Status::BadHandle), op), Kind::InvalidInput);
        assert_eq!(kind_of(ret(Status::CapStale), op), Kind::InvalidInput);
        assert_eq!(kind_of(ret(Status::CapKind), op), Kind::InvalidInput);
        assert_eq!(kind_of(ret(Status::CapPerms), op), Kind::PermissionDenied);
        assert_eq!(kind_of(ret(Status::NotOwner), op), Kind::PermissionDenied);
        assert_eq!(kind_of(ret(Status::Denied), op), Kind::PermissionDenied);
        assert_eq!(kind_of(ret(Status::Topology), op), Kind::PermissionDenied);
        assert_eq!(kind_of(ret(Status::TableFull), op), Kind::QuotaExceeded);
        assert_eq!(kind_of(ret(Status::Quota), op), Kind::QuotaExceeded);
        assert_eq!(kind_of(ret(Status::NoSpace), op), Kind::QuotaExceeded);
        assert_eq!(kind_of(ret(Status::NoMemory), op), Kind::OutOfMemory);
        assert_eq!(kind_of(ret(Status::BrokenPipe), op), Kind::BrokenPipe);
        assert_eq!(kind_of(ret(Status::Unsupported), op), Kind::Unsupported);
        assert_eq!(kind_of(-(azos_abi::error::Status::TimedOut as isize), op), Kind::TimedOut);
        assert_eq!(kind_of(-4242, op), Kind::Other);
    }
}

/// Only `Eof` ends a stream. Both receive handlers turn `-1` into `Eof` only for a connection that has ended.
/// **Canary:** `is_eof(-1)` (the old reading) fails the first row.
#[test]
fn only_the_eof_code_ends_a_stream() {
    assert!(!is_eof(-1));
    assert!(!is_eof(Status::CapStale.to_syscall_ret() as isize));
    assert!(!is_eof(Status::BrokenPipe.to_syscall_ret() as isize));
    assert!(!is_eof(0));
    assert!(!is_eof(1));
    assert!(is_eof(Status::Eof.to_syscall_ret() as isize));
    assert_eq!(kind_of(-1, Op::RecvStream), Kind::NotConnected);
    assert_eq!(KERNEL_HANDLERS.matches("socket_stream_ended(fd as i32)").count(), 2);
    assert!(KERNEL_HANDLERS.contains("Status::Eof.to_syscall_ret()"));
    assert!(KERNEL_SOCKET.contains("pub fn socket_stream_ended(fd: i32) -> bool"));
}

/// Native listener: `NET_LISTEN`, then `NET_ACCEPT` (`Again` when nobody is waiting). A taken port is `AddrInUse`.
/// **Canary:** the old `TcpListener(!)`, whose `bind` answered `Unsupported`, fails the first two rows.
#[test]
fn the_std_listener_listens_and_accepts_through_the_native_ops() {
    assert!(STD_NET.contains("let (sock, port) = rt::Socket::listener(&to_addr(a)).map_err(io_err)?;"));
    assert!(STD_NET.contains("let sock = self.sock.accept().map_err(io_err)?;"));
    assert!(!STD_NET.contains("TcpListener(!)"));
    assert!(STDRT_NET.contains("make_at::<{ inv::NET_LISTEN }>(addr, Op::Listen)"));
    assert!(STDRT_NET.contains("invoke_values::<{ inv::NET_ACCEPT }>(held.h(), [0; 4])"));
    assert!(!STDRT_NET.contains("DOMAIN_SOCKET"), "the std port makes no socket without a grant");
    assert_eq!(kind_of(Status::Again.to_syscall_ret() as isize, Op::Accept), Kind::WouldBlock);
    assert_eq!(kind_of(-1, Op::Listen), Kind::AddrInUse);
    // A failed accept goes through `accept_failure`: EAGAIN when nobody is waiting, EACCES only when the egress gate refused.
    assert!(KERNEL_HANDLERS.contains("    if conn < 0 {\n        return Err(accept_failure(conn));"));
    assert!(KERNEL_HANDLERS.contains("azos_abi::error::Status::Again.to_syscall_ret()\n    }\n}"));
    assert!(KERNEL_HANDLERS.contains("azos_net::socket_listen_bound_backlog(fd as i32, backlog as usize) as i64"));
    assert!(LIBSYS_NET.contains("minted(make::<NET_LISTEN>(at, backlog as u64))"));
    assert!(LIBSYS_NET.contains("invoke_values::<NET_ACCEPT>(listener.name(), [0; 4]).0"));
}

#[test]
fn the_backoff_doubles_to_its_cap() {
    let mut b = Backoff::new();
    let mut now = 1_000_000u64;
    let mut steps = Vec::new();
    for _ in 0..8 {
        let wake = b.next_wake(now, None).unwrap();
        steps.push(wake - now);
        now = wake;
    }
    assert_eq!(steps[0], Backoff::FIRST_NS);
    assert_eq!(steps[1], 2 * Backoff::FIRST_NS);
    assert_eq!(steps[2], 4 * Backoff::FIRST_NS);
    assert!(steps.windows(2).all(|w| w[1] >= w[0]));
    assert_eq!(*steps.last().unwrap(), Backoff::CAP_NS);
}

/// **Canary:** a back-off that ignored the deadline sleeps the full step.
#[test]
fn the_backoff_stops_at_the_deadline() {
    let mut b = Backoff::new();
    assert_eq!(b.next_wake(1_000, Some(1_050)), Some(1_050));
    assert_eq!(b.next_wake(1_050, Some(1_050)), None);
    assert_eq!(b.next_wake(2_000, Some(1_050)), None);
    // Saturating at the end of time.
    assert_eq!(Backoff::new().next_wake(u64::MAX - 1, None), Some(u64::MAX));
}

#[test]
fn timeouts_are_zero_for_none_and_refused_at_zero() {
    assert_eq!(deadline(100, 0), None);
    assert_eq!(deadline(100, 50), Some(150));
    assert_eq!(deadline(u64::MAX - 1, 50), Some(u64::MAX));
    assert_eq!(timeout_ns(0, 0), None);
    assert_eq!(timeout_ns(0, 1), Some(1));
    assert_eq!(timeout_ns(2, 500), Some(2_000_000_500));
    assert_eq!(timeout_ns(u64::MAX, 999_999_999), Some(u64::MAX));
}

/// The range the stack's TCP side uses by default.
#[test]
fn ephemeral_ports_stay_in_the_dynamic_range() {
    for r in 0..=u16::MAX {
        let p = ephemeral_port(r);
        assert!(p >= EPHEMERAL_FIRST, "{r} -> {p}");
    }
    assert_eq!(ephemeral_port(0), EPHEMERAL_FIRST);
    assert_eq!(ephemeral_port(u16::MAX - EPHEMERAL_FIRST), u16::MAX);
}

/// libsys's limit. The kernel clamps a receive to it; a send is never clamped.
#[test]
fn the_buffer_limits_are_the_kernels() {
    assert!(LIBSYS_NET.contains(&format!("pub const SOCK_RECV_MAX: usize = {RECV_MAX};")));
    assert!(!LIBSYS.contains("SOCK_SEND_MAX") && !LIBSYS_NET.contains("SOCK_SEND_MAX"));
    assert!(KERNEL_HANDLERS.contains("(len as usize).min(4096)"));
    assert!(!KERNEL_HANDLERS.contains("(len as usize).min(1460)"));
}

/// A datagram the stack cannot carry whole is refused, not cut: the caller sees a bad parameter.
#[test]
fn long_datagram_invalid() {
    let code = azos_abi::error::Status::MessageTooLong.to_syscall_ret() as isize;
    assert_eq!(kind_of(code, Op::SendDgram), Kind::InvalidInput);
}

/// A datagram's `0` is an empty datagram. A stream's `0` means nothing yet.
/// **Canary.** Make `recv_step` read `0` as `Wait` on a datagram socket: an empty datagram is waited for forever and the first assertion fails.
#[test]
fn a_datagram_receive_waits_on_eagain_and_returns_an_empty_datagram() {
    assert_eq!(recv_step(false, 0), RecvStep::Data(0));
    assert_eq!(recv_step(false, 7), RecvStep::Data(7));
    assert_eq!(recv_step(false, -(azos_abi::error::Status::Again as isize)), RecvStep::Wait);
    assert_eq!(recv_step(false, -1), RecvStep::Refused(Kind::InvalidInput));
    assert_eq!(recv_step(true, 0), RecvStep::Wait);
    assert_eq!(recv_step(true, -(azos_abi::error::Status::Eof as isize)), RecvStep::Eof);
    assert_eq!(recv_step(true, -(azos_abi::error::Status::Again as isize)), RecvStep::Refused(Kind::WouldBlock));
}
