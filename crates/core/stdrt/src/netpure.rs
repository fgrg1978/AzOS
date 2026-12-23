// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No trap, so a host test can pin the address layout, the error map, and the wait back-off. One 24-byte `SockAddr` covers both families. Sendto and recvfrom are IPv4 only.

use azos_abi::net::SockAddr;

/// Address bytes the socket calls read and write.
pub const SOCKADDR_LEN: usize = azos_abi::net::SOCKADDR_LEN;

/// Socket address, in host byte order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Addr {
    V4 { ip: [u8; 4], port: u16 },
    V6 { ip: [u8; 16], port: u16, flowinfo: u32, scope_id: u32 },
}

impl Addr {
    pub const fn port(&self) -> u16 {
        match *self {
            Addr::V4 { port, .. } | Addr::V6 { port, .. } => port,
        }
    }

    pub const fn with_port(self, port: u16) -> Addr {
        match self {
            Addr::V4 { ip, .. } => Addr::V4 { ip, port },
            Addr::V6 { ip, flowinfo, scope_id, .. } => Addr::V6 { ip, port, flowinfo, scope_id },
        }
    }

    pub const fn native(&self) -> SockAddr {
        match *self {
            Addr::V4 { ip, port } => SockAddr::v4(ip, port),
            Addr::V6 { ip, port, scope_id, .. } => SockAddr::v6_scoped(ip, port, scope_id),
        }
    }

    pub fn encode(&self, out: &mut [u8; SOCKADDR_LEN]) -> usize {
        *out = self.native().to_bytes();
        SOCKADDR_LEN
    }

    /// Address the kernel wrote. `None` when `raw` is short, not an address, or all zeros (the kernel had nothing to report). Decoded V6 flow info is 0.
    pub fn decode(raw: &[u8]) -> Option<Addr> {
        let b: &[u8; SOCKADDR_LEN] = raw.get(..SOCKADDR_LEN)?.try_into().ok()?;
        let a = SockAddr::from_bytes(b).ok()?;
        Some(match a.ipv4() {
            Some(ip) => Addr::V4 { ip, port: a.port() },
            None => Addr::V6 { ip: a.addr, port: a.port(), flowinfo: 0, scope_id: a.scope() },
        })
    }
}

/// Which call a result came from. A bare `-1` means something different for each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// `NET_DGRAM`: `-1` is the port taken, or no UDP slot left. The stack does not say which.
    Bind,
    /// `NET_CONNECT`: `-1` is a handshake that missed the kernel's budget, or a refused address.
    Connect,
    /// `NET_SEND`: `-1` is a closed connection.
    SendStream,
    /// `NET_SENDTO`: `-1` is no route (an ARP miss).
    SendDgram,
    /// `NET_RECVFROM`: `-1` is an unbound socket.
    RecvDgram,
    /// `NET_RECV`: end of stream is [`is_eof`], so `-1` is no connection, or a buffer the kernel cannot write.
    RecvStream,
    /// `NET_LISTEN`: `-1` is the port taken, or no listener slot left. The stack does not say which.
    Listen,
    /// `NET_ACCEPT`: `-1` is a socket that is not listening. `Again` (nothing waiting) is a separate code.
    Accept,
}

/// Whether `code` from `NET_RECV` is end of stream: the connection is done and nothing is left. Not an error. Every other negative result is.
pub fn is_eof(code: isize) -> bool {
    code as i64 == azos_abi::error::Status::Eof.to_syscall_ret()
}

/// What one recv result tells the blocking loop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecvStep {
    /// That many bytes. On a datagram socket, `0` is an empty datagram.
    Data(usize),
    /// Nothing queued yet. Sleep a step and look again.
    Wait,
    Eof,
    Refused(Kind),
}

/// Interpret `r` for a stream or a datagram. A stream's `0` means nothing queued yet. A datagram's `Again` means that, and its `0` is an empty datagram.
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

/// Is a datagram from `from` for a reader that listens to `only`? A reader with no peer takes any.
pub fn is_from(only: Option<&Addr>, from: Option<&Addr>) -> bool {
    only.is_none() || only == from
}

/// A failed call, in `std::io::ErrorKind` terms. This crate is `no_std` and cannot name that type. The port maps one to the other.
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

/// Kind of negative `code` from `op`.
/// Results are `-status` (`azos_abi::error::Status`), or a bare `-1` when the kernel has no code of its own (see `op`). `CapStale`, `CapKind`, and `CapPerms` mean the handle is not a socket this task may use: an invalid argument or a missing permission, never a network failure.
pub fn kind_of(code: isize, op: Op) -> Kind {
    match code {
        -1 => match op {
            Op::Bind => Kind::AddrInUse,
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
                Some(S::BadHandle | S::Invalid | S::CapKind | S::CapStale | S::MessageTooLong) => Kind::InvalidInput,
                Some(S::Again) => Kind::WouldBlock,
                Some(S::NoMemory) => Kind::OutOfMemory,
                Some(S::Denied | S::NotOwner | S::CapPerms | S::Contained | S::Topology) => Kind::PermissionDenied,
                Some(S::TableFull | S::NoSpace | S::Quota) => Kind::QuotaExceeded,
                Some(S::BrokenPipe) => Kind::BrokenPipe,
                Some(S::Unsupported) => Kind::Unsupported,
                Some(S::TimedOut) => Kind::TimedOut,
                _ => Kind::Other,
            }
        }
    }
}

/// Back-off for a blocking wait. Recv and send poll (`NET_RECV` does not block; the only sleep is the absolute one), so the wait starts short, doubles up to a cap, and stops at the caller's deadline.
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    next_ns: u64,
}

impl Backoff {
    /// First sleep, in ns. Short enough that a reply already in flight is not held for a scheduler tick.
    pub const FIRST_NS: u64 = 100_000;
    /// Longest single sleep, in ns. Bounds how late an arrival is noticed, and how often an idle socket wakes.
    pub const CAP_NS: u64 = 2_000_000;

    pub const fn new() -> Backoff {
        Backoff { next_ns: Self::FIRST_NS }
    }

    /// Monotonic ns to sleep until, after a poll that found nothing at `now_ns`. `deadline_ns` of `None` means no limit.
    /// `None` once the deadline has passed. The step doubles on the next call.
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

/// Deadline for a call that started at `now_ns` with timeout `timeout_ns`. 0 means none.
pub const fn deadline(now_ns: u64, timeout_ns: u64) -> Option<u64> {
    if timeout_ns == 0 {
        None
    } else {
        Some(now_ns.saturating_add(timeout_ns))
    }
}

/// `std` rejects a zero timeout (`set_read_timeout(Some(0))` is an error), while this layer stores "none" as 0. `None` for zero, so the caller can refuse it; otherwise at least 1, saturating.
pub const fn timeout_ns(secs: u64, subsec_nanos: u32) -> Option<u64> {
    let ns = secs.saturating_mul(1_000_000_000).saturating_add(subsec_nanos as u64);
    if ns == 0 {
        None
    } else {
        Some(ns)
    }
}

/// First port drawn for a bind to port 0. UDP bind takes the port it is given and has no ephemeral choice, so port 0 comes from IANA's dynamic range (the TCP default).
pub const EPHEMERAL_FIRST: u16 = 49152;

/// A port in the ephemeral range, from 16 random bits.
pub const fn ephemeral_port(random: u16) -> u16 {
    EPHEMERAL_FIRST + random % (u16::MAX - EPHEMERAL_FIRST + 1)
}

/// Longest buffer one `NET_RECV` returns. Matches `libsys::SOCK_RECV_MAX`.
pub const RECV_MAX: usize = 4096;
