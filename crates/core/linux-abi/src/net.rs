// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `socket(2)`'s words and `sockaddr_in`/`sockaddr_in6`, translated to the
//! native socket kind and address (`azos_abi::net`).
//!
//! The address families, socket types and protocol numbers live here and in
//! relibc only: the native ABI has none of them.
//!
//! No call reaches these yet: the Linux personality's `socket(2)` family
//! (`socket`, `bind`, `connect`, `accept4`, `sendto`, `recvfrom`) is not in
//! its table ([`crate::TABLE`]). They are the translation those entries
//! make once the personality contract (F23) adds them.

use crate::errno;
use azos_abi::net::{SockAddr, SocketKind, FAMILY_V4, FAMILY_V6};

/// `AF_INET`.
pub const AF_INET: u64 = 2;
/// `AF_INET6`.
pub const AF_INET6: u64 = 10;
/// `AF_PACKET`.
pub const AF_PACKET: u64 = 17;
/// `SOCK_STREAM`.
pub const SOCK_STREAM: u64 = 1;
/// `SOCK_DGRAM`.
pub const SOCK_DGRAM: u64 = 2;
/// `SOCK_RAW`.
pub const SOCK_RAW: u64 = 3;
/// `SOCK_NONBLOCK`: a flag of the descriptor, kept by the personality.
pub const SOCK_NONBLOCK: u64 = 0o4000;
/// `SOCK_CLOEXEC`: a flag of the descriptor, kept by the personality.
pub const SOCK_CLOEXEC: u64 = 0o2000000;
/// `IPPROTO_IP`: the type's own protocol.
pub const IPPROTO_IP: u64 = 0;
/// `IPPROTO_TCP`.
pub const IPPROTO_TCP: u64 = 6;
/// `IPPROTO_UDP`.
pub const IPPROTO_UDP: u64 = 17;

/// Bytes of a `sockaddr_in`.
pub const SOCKADDR_IN_LEN: usize = 16;
/// Bytes of a `sockaddr_in6`.
pub const SOCKADDR_IN6_LEN: usize = 28;

/// The native kind `socket(domain, ty, proto)` asks for, or the errno Linux
/// answers: `EAFNOSUPPORT` for a family the stack does not carry, `EINVAL` for
/// a type it has no kind for or an unknown type flag, `EPROTONOSUPPORT` for a
/// protocol that is not the type's. The descriptor flags
/// (`SOCK_NONBLOCK`, `SOCK_CLOEXEC`) are the personality's and are not part
/// of the kind.
pub fn socket_kind(domain: u64, ty: u64, proto: u64) -> Result<SocketKind, i64> {
    let base = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if base > 0xF {
        return Err(errno::EINVAL);
    }
    let proto_ok = |want: u64| cfg!(feature = "socket-proto-ignored-canary") || proto == IPPROTO_IP || proto == want;
    match (domain, base) {
        (AF_INET | AF_INET6, SOCK_STREAM) if proto_ok(IPPROTO_TCP) => {
            Ok(if domain == AF_INET6 { SocketKind::TCP6 } else { SocketKind::TCP4 })
        }
        (AF_INET | AF_INET6, SOCK_DGRAM) if proto_ok(IPPROTO_UDP) => {
            Ok(if domain == AF_INET6 { SocketKind::UDP6 } else { SocketKind::UDP4 })
        }
        (AF_INET | AF_INET6, SOCK_STREAM | SOCK_DGRAM) => Err(errno::EPROTONOSUPPORT),
        (AF_INET | AF_INET6, _) => Err(errno::EINVAL),
        (AF_PACKET, SOCK_RAW) => Ok(SocketKind::RAW),
        (AF_PACKET, _) => Err(errno::EINVAL),
        _ => Err(errno::EAFNOSUPPORT),
    }
}

/// A `sockaddr_in` or `sockaddr_in6` as the native address: `EINVAL` when
/// `raw` is short of its family's form or names flow information (the native
/// address has none), `EAFNOSUPPORT` for another family. `sin6_scope_id`
/// becomes the address's scope id.
pub fn sockaddr_from_linux(raw: &[u8]) -> Result<SockAddr, i64> {
    if raw.len() < 2 {
        return Err(errno::EINVAL);
    }
    let port = |r: &[u8]| u16::from_be_bytes([r[2], r[3]]);
    match u16::from_le_bytes([raw[0], raw[1]]) as u64 {
        AF_INET if raw.len() >= SOCKADDR_IN_LEN => Ok(SockAddr::v4([raw[4], raw[5], raw[6], raw[7]], port(raw))),
        AF_INET6 if raw.len() >= SOCKADDR_IN6_LEN => {
            let flowinfo = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            if flowinfo != 0 && !cfg!(feature = "sockaddr-flowinfo-ignored-canary") {
                return Err(errno::EINVAL);
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&raw[8..24]);
            let scope = u32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]]);
            Ok(SockAddr::v6_scoped(ip, port(raw), scope))
        }
        AF_INET | AF_INET6 => Err(errno::EINVAL),
        _ => Err(errno::EAFNOSUPPORT),
    }
}

/// The native address as the `sockaddr_in` or `sockaddr_in6` a Linux
/// program reads: the bytes written into `out` and their count.
pub fn sockaddr_to_linux(a: &SockAddr, out: &mut [u8; SOCKADDR_IN6_LEN]) -> usize {
    *out = [0; SOCKADDR_IN6_LEN];
    out[2..4].copy_from_slice(&a.port);
    match a.family {
        FAMILY_V6 => {
            out[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
            out[8..24].copy_from_slice(&a.addr);
            out[24..28].copy_from_slice(&a.scope().to_ne_bytes());
            SOCKADDR_IN6_LEN
        }
        _ => {
            debug_assert_eq!(a.family, FAMILY_V4);
            out[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            out[4..8].copy_from_slice(&a.addr[..4]);
            SOCKADDR_IN_LEN
        }
    }
}
