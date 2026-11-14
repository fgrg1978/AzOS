// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The parts of `std::net` that need no trap, so a host test can pin them: the
//! socket address wire layout, the native result code to error kind mapping and
//! the blocking wait's back-off. `crate::net` (the calls) and
//! `sdk/std/sys/net/connection/azos.rs` (the `std` types) are thin around them.
//!
//! **Wire layout.** `NODE_BIND`, `NODE_CONNECT` and `NODE_SENDTO` take the
//! native `azos_abi::net::SockAddr` in a user buffer, `NODE_RECVFROM` writes
//! one: 24 bytes, the same shape for both families. An IPv6 address carries
//! its scope id; the flow information is not carried, so a decoded one has
//! it 0. `NODE_SENDTO` and `NODE_RECVFROM`
//! speak IPv4 only: the stack has no UDP over IPv6 sockets.

use azos_abi::net::{SockAddr, SocketKind};

/// Bytes of the address the socket calls read and write.
pub const SOCKADDR_LEN: usize = azos_abi::net::SOCKADDR_LEN;

/// The kind of socket `Socket::new(v6, stream)` asks for; `None` for UDP over
/// IPv6, which the stack does not offer.
pub const fn socket_kind(v6: bool, stream: bool) -> Option<SocketKind> {
    match (v6, stream) {
        (false, true) => Some(SocketKind::TCP4),
        (true, true) => Some(SocketKind::TCP6),
        (false, false) => Some(SocketKind::UDP4),
        (true, false) => None,
    }
}

/// A socket address, in host byte order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Addr {
    V4 { ip: [u8; 4], port: u16 },
    V6 { ip: [u8; 16], port: u16, flowinfo: u32, scope_id: u32 },
}

impl Addr {
    /// The port.
    pub const fn port(&self) -> u16 {
        match *self {
            Addr::V4 { port, .. } | Addr::V6 { port, .. } => port,
        }
    }

    /// The same address with another port.
    pub const fn with_port(self, port: u16) -> Addr {
        match self {
            Addr::V4 { ip, .. } => Addr::V4 { ip, port },
            Addr::V6 { ip, flowinfo, scope_id, .. } => Addr::V6 { ip, port, flowinfo, scope_id },
        }
    }

    /// The native address.
    pub const fn native(&self) -> SockAddr {
        match *self {
            Addr::V4 { ip, port } => SockAddr::v4(ip, port),
            Addr::V6 { ip, port, scope_id, .. } => SockAddr::v6_scoped(ip, port, scope_id),
        }
    }

    /// Write the native address's bytes into `out`; their count is returned.
    pub fn encode(&self, out: &mut [u8; SOCKADDR_LEN]) -> usize {
        *out = self.native().to_bytes();
        SOCKADDR_LEN
    }

    /// Read an address the kernel wrote. `None` for a buffer shorter than the
    /// address or bytes that are no address (an all-zero buffer, which a
    /// kernel that had nothing to say leaves, is `None` too).
    pub fn decode(raw: &[u8]) -> Option<Addr> {
        let b: &[u8; SOCKADDR_LEN] = raw.get(..SOCKADDR_LEN)?.try_into().ok()?;
        let a = SockAddr::from_bytes(b).ok()?;
        Some(match a.ipv4() {
            Some(ip) => Addr::V4 { ip, port: a.port() },
            None => Addr::V6 { ip: a.addr, port: a.port(), flowinfo: 0, scope_id: a.scope() },
        })
    }
}

/// The call a result code came back from: the kernel's plain `-1` means a
/// different thing for each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// `DOMAIN_SOCKET`: `-1` is "no socket could be created" (the per-task quota
    /// or the table).
    Socket,
    /// `NODE_BIND`: `-1` is a socket the stack cannot bind (no UDP slot, a
    /// family the socket does not have).
    Bind,
    /// `NODE_CONNECT`: `-1` is a handshake that did not finish within the
    /// kernel's budget, or a refused address.
    Connect,
    /// `NODE_SEND` / `NODE_SENDTO` on a stream: `-1` is a connection that is
    /// closed.
    SendStream,
    /// `NODE_SEND` / `NODE_SENDTO` on a datagram socket: `-1` is no route (an
    /// ARP miss) or an unconnected socket.
    SendDgram,
    /// `NODE_RECV` / `NODE_RECVFROM` on a datagram socket: `-1` is an unbound
    /// socket.
    RecvDgram,
    /// `NODE_RECV` on a stream: the end of the stream is its own code
    /// ([`is_eof`]), so `-1` is a refusal: a socket that holds no connection or
    /// a buffer the kernel cannot write.
    RecvStream,
    /// `NODE_LISTEN`: `-1` is the port taken by another listener, or no
    /// listener slot left (the stack does not tell them apart).
    Listen,
    /// `NODE_ACCEPT`: `-1` is a socket that is not listening (`Again`, no
    /// connection waiting, is its own code).
    Accept,
}

/// Whether `code`, the result of `NODE_RECV` on a stream, is the end of the
/// stream: the connection has ended and nothing is left to read. That is not
/// an error; every other negative result is.
pub fn is_eof(code: isize) -> bool {
    code as i64 == azos_abi::error::Status::Eof.to_syscall_ret()
}

/// What one `NODE_RECV` / `NODE_RECVFROM` result tells the blocking loop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecvStep {
    /// A read of that many bytes; on a datagram socket, `0` is an empty datagram.
    Data(usize),
    /// Nothing queued yet: sleep a step and look again.
    Wait,
    /// A stream that has ended.
    Eof,
    Refused(Kind),
}

/// Reads `r`, the result of a receive on a stream (`stream`) or a datagram
/// socket. A stream answers `0` while it has nothing yet; a datagram socket
/// answers `Again` for that and keeps `0` for an empty datagram.
pub fn recv_step(stream: bool, r: isize) -> RecvStep {
    if r > 0 || (r == 0 && !stream) {
        return RecvStep::Data(r as usize);
    }
    if r == 0 {
        return RecvStep::Wait;
    }
    if stream && is_eof(r) {
        return RecvStep::Eof;
    }
    let op = if stream { Op::RecvStream } else { Op::RecvDgram };
    match kind_of(r, op) {
        Kind::WouldBlock if !stream => RecvStep::Wait,
        kind => RecvStep::Refused(kind),
    }
}

/// What a failed call means, in terms `std::io::ErrorKind` names. This crate is
/// `no_std` and cannot name that type; the port maps one to the other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    WouldBlock,
    TimedOut,
    Interrupted,
    ConnectionRefused,
    BrokenPipe,
    NotConnected,
    InvalidInput,
    PermissionDenied,
    AddrNotAvailable,
    AddrInUse,
    HostUnreachable,
    OutOfMemory,
    QuotaExceeded,
    Unsupported,
    Other,
}

/// The kind of the negative result `code` of `op`.
///
/// The native results are `-status` (`azos_abi::error::Status`) and, from the
/// socket calls, a bare `-1` the kernel answers for every refusal that has no
/// code of its own; the `-1` is read per `op`. A socket call refused for a
/// capability reason carries `CapStale`, `CapKind` or `CapPerms`: the handle
/// is not (or no longer) a socket this task may use, which the caller sees as
/// an invalid argument or a missing permission, never as a network failure.
pub fn kind_of(code: isize, op: Op) -> Kind {
    match code {
        -1 => match op {
            Op::Socket => Kind::QuotaExceeded,
            Op::Bind => Kind::AddrNotAvailable,
            Op::Connect => Kind::ConnectionRefused,
            Op::SendStream => Kind::BrokenPipe,
            Op::SendDgram => Kind::HostUnreachable,
            Op::RecvDgram => Kind::InvalidInput,
            Op::RecvStream => Kind::NotConnected,
            Op::Listen => Kind::AddrInUse,
            Op::Accept => Kind::InvalidInput,
        },
        _ => {
            use azos_abi::error::Status as S;
            match S::from_syscall_ret(code as i64) {
                Some(S::Interrupted) => Kind::Interrupted,
                Some(S::BadHandle | S::Invalid | S::CapKind | S::CapStale) => Kind::InvalidInput,
                Some(S::Again) => Kind::WouldBlock,
                Some(S::NoMemory) => Kind::OutOfMemory,
                Some(S::Denied | S::NotOwner | S::CapPerms) => Kind::PermissionDenied,
                Some(S::TableFull | S::NoSpace | S::Quota) => Kind::QuotaExceeded,
                Some(S::BrokenPipe) => Kind::BrokenPipe,
                Some(S::Unsupported) => Kind::Unsupported,
                Some(S::TimedOut) => Kind::TimedOut,
                _ => Kind::Other,
            }
        }
    }
}

/// A blocking wait's back-off: the receive and the send of a socket are polls
/// (`NODE_RECV` does not block, and the only way to sleep is the absolute
/// sleep), so the wait sleeps a short time that doubles up to a cap, and never
/// past the caller's deadline.
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    next_ns: u64,
}

impl Backoff {
    /// First sleep, ns: short enough that a reply already on its way is not
    /// held back for a scheduler tick.
    pub const FIRST_NS: u64 = 100_000;
    /// Longest single sleep, ns: how late a datagram or a segment that arrives
    /// during it can be noticed, and the wake-ups an idle socket costs.
    pub const CAP_NS: u64 = 2_000_000;

    pub const fn new() -> Backoff {
        Backoff { next_ns: Self::FIRST_NS }
    }

    /// The absolute time (monotonic ns) to sleep until after a poll that found
    /// nothing at `now_ns`, given the call's `deadline_ns` (`None`: no
    /// limit). `None` when the deadline has passed: the wait is over. The step
    /// doubles for the next call.
    pub fn next_wake(&mut self, now_ns: u64, deadline_ns: Option<u64>) -> Option<u64> {
        if let Some(d) = deadline_ns {
            if now_ns >= d {
                return None;
            }
        }
        let step = self.next_ns;
        self.next_ns = (step * 2).min(Self::CAP_NS);
        let wake = now_ns.saturating_add(step);
        Some(match deadline_ns {
            Some(d) => wake.min(d),
            None => wake,
        })
    }
}

/// The deadline of a call that started at `now_ns` under timeout `timeout_ns`
/// (0: none).
pub const fn deadline(now_ns: u64, timeout_ns: u64) -> Option<u64> {
    if timeout_ns == 0 {
        None
    } else {
        Some(now_ns.saturating_add(timeout_ns))
    }
}

/// `std` refuses a zero timeout (`set_read_timeout(Some(0))` is an error), and
/// this layer keeps "none" as 0, so a duration becomes nanoseconds here:
/// `None` for zero (to be refused), at least 1 otherwise, saturating.
pub const fn timeout_ns(secs: u64, subsec_nanos: u32) -> Option<u64> {
    let ns = secs.saturating_mul(1_000_000_000).saturating_add(subsec_nanos as u64);
    if ns == 0 {
        None
    } else {
        Some(ns)
    }
}

/// First port of the range `crate::net` draws a bind-to-port-0 from. The
/// stack's UDP bind takes the port it is given and has no ephemeral choice of
/// its own, so a socket bound to port 0 gets one here (IANA's dynamic range,
/// the one the TCP side of the stack uses by default).
pub const EPHEMERAL_FIRST: u16 = 49152;

/// A port in the ephemeral range from 16 random bits.
pub const fn ephemeral_port(random: u16) -> u16 {
    EPHEMERAL_FIRST + random % (u16::MAX - EPHEMERAL_FIRST + 1)
}

/// A datagram or segment the native calls move in one piece: the longest
/// buffer one `NODE_SEND` takes (longer is clamped, not refused) and one
/// `NODE_RECV` returns (`libsys::SOCK_SEND_MAX` and `SOCK_RECV_MAX`).
pub const SEND_MAX: usize = 1460;
pub const RECV_MAX: usize = 4096;
