// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The network by capability: the row's grant and the distinct objects it makes, answering `NetError`.

use azos_abi::call_error::{is_error_word, NetError};
use azos_abi::cap::{ty, targets::{Net, NetDatagram, NetListener, NetStream}, Cap, CapRef, CapTarget, HandleWord, CAP_NULL};
use azos_abi::invoke::{
    NET_ACCEPT, NET_CONNECT, NET_DGRAM, NET_GETIP, NET_LISTEN, NET_MCAST_JOIN, NET_MCAST_LEAVE, NET_RECV, NET_RECVFROM, NET_SEND, NET_SENDTO,
};

use super::{caps::{self, Names}, invoke_args, invoke_reads, invoke_values, invoke_writes};

pub use azos_abi::net::{SockAddr, SocketKind, SOCKADDR_LEN};
pub const NO_DEADLINE: u64 = u64::MAX;
pub const SOCK_RECV_MAX: usize = 4096;

/// This program's network authority; `None` when its row grants none.
pub fn authority() -> Option<CapRef<'static, Net>> {
    caps::lookup_kind(ty::NET.raw(), 0).ok().and_then(CapRef::from_raw)
}

/// The authority's handle. Without one it is the null handle, refused as any that names nothing.
fn grant() -> HandleWord {
    authority().map_or(CAP_NULL.to_word(), |cap| cap.raw())
}

/// The object `OP` makes at `at` with the authority; `w2` is its deadline or its backlog.
fn make<const OP: u16>(at: &SockAddr, w2: u64) -> isize {
    invoke_reads::<OP>(grant(), &at.to_bytes(), w2, 0).0
}

/// Dial `to` by `deadline_ns` (absolute; [`NO_DEADLINE`](crate::NO_DEADLINE): the stack's own budget): a stream or an error.
pub fn connect(to: &SockAddr, deadline_ns: u64) -> Result<Cap<NetStream>, NetError> {
    minted(make::<NET_CONNECT>(to, deadline_ns))
}

/// Listen on `at`, whose port is not 0, holding `backlog` unaccepted connections (0: the default): a listener or an error.
pub fn listen(at: &SockAddr, backlog: usize) -> Result<Cap<NetListener>, NetError> {
    minted(make::<NET_LISTEN>(at, backlog as u64))
}

/// A UDP port at `at`; the unspecified address with port 0 takes one at its first send.
pub fn datagram(at: &SockAddr) -> Result<Cap<NetDatagram>, NetError> {
    minted(make::<NET_DGRAM>(at, 0))
}

/// The node's IPv4 address as `u32::from_be_bytes(addr)`; needs the authority.
pub fn address() -> Result<u32, NetError> {
    count(invoke_values::<NET_GETIP>(grant(), [0; 4]).0).map(|ip| ip as u32)
}

/// Take one connection a listener received, without blocking: a stream, or `Again`.
pub fn accept(listener: impl Names<NetListener>) -> Result<Cap<NetStream>, NetError> {
    minted(invoke_values::<NET_ACCEPT>(listener.name(), [0; 4]).0)
}

/// [`accept`], with the tag of the peer's network that [`NET_ACCEPT`] replies.
pub fn accept_from(listener: impl Names<NetListener>) -> Result<(Cap<NetStream>, u64), NetError> {
    let (r, [network, ..]) = invoke_values::<NET_ACCEPT>(listener.name(), [0; 4]);
    minted(r).map(|stream| (stream, network))
}

/// Send on a stream: the bytes taken, 0 while its window is closed. `Contained` while the system is contained.
pub fn send(stream: impl Names<NetStream>, buf: &[u8]) -> Result<usize, NetError> {
    count(invoke_reads::<NET_SEND>(stream.name(), buf, 0, 0).0)
}

/// Receive from a stream without blocking: 0 is nothing yet, `Eof` its end.
pub fn recv(stream: impl Names<NetStream>, buf: &mut [u8]) -> Result<usize, NetError> {
    count(invoke_writes::<NET_RECV>(stream.name(), buf, 0, 0).0)
}

/// Send one datagram to `to`, whole or not at all; `Again` when the NIC has no room for it.
pub fn send_to(port: impl Names<NetDatagram>, buf: &[u8], to: &SockAddr) -> Result<usize, NetError> {
    count(invoke_args::<NET_SENDTO, _>(port.name(), (buf, to)).0)
}

/// Receive one datagram without blocking, its sender into `from`; `Again` when none is queued.
pub fn recv_from(port: impl Names<NetDatagram>, buf: &mut [u8], from: Option<&mut SockAddr>) -> Result<usize, NetError> {
    count(invoke_args::<NET_RECVFROM, _>(port.name(), (buf, from)).0)
}

/// Join the IPv4 multicast `group` on a UDP port; its close leaves it.
pub fn join(port: impl Names<NetDatagram>, group: [u8; 4]) -> Result<(), NetError> {
    done(invoke_values::<NET_MCAST_JOIN>(port.name(), [u32::from_be_bytes(group) as u64, 0, 0, 0]).0)
}

/// Leave a group joined with [`join`].
pub fn leave(port: impl Names<NetDatagram>, group: [u8; 4]) -> Result<(), NetError> {
    done(invoke_values::<NET_MCAST_LEAVE>(port.name(), [u32::from_be_bytes(group) as u64, 0, 0, 0]).0)
}

fn count(r: isize) -> Result<usize, NetError> {
    if is_error_word(r) { Err(NetError::from_word(r)) } else { Ok(r as usize) }
}

fn done(r: isize) -> Result<(), NetError> {
    count(r).map(|_| ())
}

fn minted<T: CapTarget>(r: isize) -> Result<Cap<T>, NetError> {
    if is_error_word(r) {
        return Err(NetError::from_word(r));
    }
    Cap::from_raw(r as usize).ok_or(NetError::Invalid)
}
