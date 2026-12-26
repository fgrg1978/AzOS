// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The network by capability: what a row's `ty::NET` makes, and the one resolve behind every op on a socket.
//!
//! An object keeps the role of the op that made it. Its resource is a socket number, checked again where each op acts.

use azos_abi::cap::{ty, CapHandle, CapKind, CapPerms, CapTarget, CapType};
use azos_abi::error::Status;
use azos_abi::invoke::{
    net_op_type, op_kind, NET_ACCEPT, NET_CONNECT, NET_DGRAM, NET_GETIP, NET_LISTEN, NET_MCAST_JOIN, NET_MCAST_LEAVE, NET_RECV, NET_RECVFROM,
    NET_SEND, NET_SENDTO, NODE_ACCEPT, NODE_RECV, NODE_SEND,
};
use azos_abi::net::{SockAddr, SocketKind};
use azos_caps::cap::{targets, Cap, CapError, CapTable};
use azos_caps::cap_store::net_scope::Under;
use azos_net::socket::WireAddr;

use crate::denial_record::running_tid;
use crate::handlers as h;
use crate::invoke::{Call, UNKNOWN_OP};

/// The type socket op `op` is served on.
pub(crate) fn type_of_op(op: u16) -> CapType {
    if op_kind(op) == CapKind::Net as u8 {
        net_op_type(op).unwrap_or(CapType::NULL)
    } else {
        ty::SOCKET
    }
}

/// `$body` with `$cap` the handle `$h` as a capability of the type op `$op` is served on.
macro_rules! as_target {
    ($op:expr, $h:expr, |$cap:ident| $body:expr) => {
        match type_of_op($op) {
            ty::NET => { let $cap = Cap::<targets::Net>::from_raw($h); $body }
            ty::NET_LISTENER => { let $cap = Cap::<targets::NetListener>::from_raw($h); $body }
            ty::NET_STREAM => { let $cap = Cap::<targets::NetStream>::from_raw($h); $body }
            ty::NET_DATAGRAM => { let $cap = Cap::<targets::NetDatagram>::from_raw($h); $body }
            _ => { let $cap = Cap::<targets::Socket>::from_raw($h); $body }
        }
    };
}

/// What `handle` names for op `op`, without the table's lock when the slot has nothing to charge.
pub(crate) fn resolve(tid: u32, handle: CapHandle, need: CapPerms, op: u16) -> Option<Result<u32, CapError>> {
    as_target!(op, handle, |cap| azos_caps::cap_store::get_op_read(tid, cap, need, op))
}

/// [`resolve`] for an op that names an address or a port, and what the caller must hold it to.
pub(crate) fn resolve_scoped(tid: u32, handle: CapHandle, need: CapPerms, op: u16) -> Option<Result<(u32, Under), CapError>> {
    as_target!(op, handle, |cap| azos_caps::cap_store::get_op_scoped(tid, cap, need, op))
}

/// [`resolve_scoped`] in a table already locked.
pub(crate) fn resolve_in(t: &CapTable, handle: CapHandle, need: CapPerms, op: u16) -> Result<(u32, Under), CapError> {
    as_target!(op, handle, |cap| t.get_op_scoped(cap, need, op, true))
}

/// [`resolve_in`] without the containment step.
pub(crate) fn resolve_uncontained(t: &CapTable, handle: CapHandle, need: CapPerms, op: u16) -> Result<u32, CapError> {
    as_target!(op, handle, |cap| t.get_op_uncontained(cap, need, op))
}

/// Does `handle` still carry a call that began with op `op` on `resource`?
pub(crate) fn continues(t: &CapTable, handle: CapHandle, resource: u32, need: CapPerms, op: u16) -> bool {
    as_target!(op, handle, |cap| t.continues_op(cap, resource, need, op))
}

/// The op a ring entry stands for on `handle`: the entry names an op of a `ty::SOCKET`, and a role object has its own.
/// `None`: the object has no such op (a dial, which only the authority makes).
pub(crate) fn ring_op(handle: CapHandle, op: u16) -> Option<u16> {
    match CapType::from_raw(handle.kind()) {
        Some(ty::NET_DATAGRAM) if op == NODE_RECV => Some(NET_RECVFROM),
        Some(t) if t.kind() == CapKind::Net => object_op(op),
        _ => Some(op),
    }
}

/// The op of a network object that a ring entry named by the socket op `op` may be.
pub(crate) fn object_op(op: u16) -> Option<u16> {
    match op {
        NODE_SEND => Some(NET_SEND),
        NODE_RECV => Some(NET_RECV),
        NODE_ACCEPT => Some(NET_ACCEPT),
        _ => None,
    }
}

/// The answer to a socket or an address asked of the caller's own Domain, which no capability stands behind; `None` when it is served.
/// With `required` (Kconfig `NET_CAP_REQUIRED`) the network comes from the row alone. Mutant `domain-socket-ambient`.
pub(crate) fn ambient_refused(required: bool) -> Option<i64> {
    if !required {
        return None;
    }
    h::note_typed_denial(ty::NET, CapError::MissingPerms);
    Some(Status::Topology.to_syscall_ret())
}

/// What an object made with op `op` keeps of the caller's authority, when that is good for it. The holder of the companion link still dials while the system
/// is contained.
fn authority(word: u64, need: CapPerms, op: u16) -> Result<Under, i64> {
    let tid = running_tid();
    let handle = crate::caps::open_handle(azos_sched::current_task_tid(), word)?;
    azos_caps::cap_store::uses(tid, handle);
    let resolved = match resolve_scoped(tid, handle, need, op) {
        Some(Err(CapError::Contained)) if op == NET_CONNECT => azos_caps::cap_store::with_table(tid, |t| {
            if h::link_grant_in(t) { t.get_op_scoped(Cap::<targets::Net>::from_raw(handle), need, op, false) } else { Err(CapError::Contained) }
        }),
        r => r,
    };
    match resolved {
        Some(Ok((_, under))) => Ok(under),
        Some(Err(e)) => Err(h::errno_for_socket_err(ty::NET, e)),
        None => Err(Status::CapStale.to_syscall_ret()),
    }
}

/// May `tid`, the holder of a listener `under` a capability, take connection `conn`? One whose peer is gone already has no address to
/// judge. A listener made while somebody had a key takes nobody in once the last one is gone.
pub(crate) fn accepts(tid: u32, conn: i32, under: &Under) -> bool {
    let in_scope = under.reaches_all() || azos_net::socket::socket_peer(conn).is_some_and(|peer| under.accepts(&native(&peer)));
    in_scope && !crate::login_proof::port_shut(tid)
}

/// `CapPerms`, recorded, for an address or a port the capability's scope does not reach.
pub(crate) fn out_of_scope() -> i64 {
    h::errno_for_socket_err(ty::NET, CapError::MissingPerms)
}

/// `a` in the form a scope is judged on.
pub(crate) fn native(a: &WireAddr) -> SockAddr {
    match a {
        WireAddr::V4(a) => SockAddr::v4(a.addr, a.port),
        WireAddr::V6(a) => SockAddr::v6_scoped(a.addr, a.port, 0),
    }
}

/// The address at `ptr`, read once: what is checked is what is used.
fn address(ptr: u64, len: u64) -> Result<WireAddr, i64> {
    h::read_native_addr(ptr, len).map_err(|e| match e {
        -1 => Status::Invalid.to_syscall_ret(),
        e => e,
    })
}

const fn port_of(a: &WireAddr) -> u16 {
    match a {
        WireAddr::V4(a) => a.port,
        WireAddr::V6(a) => a.port,
    }
}

fn unspecified(a: &WireAddr) -> bool {
    match a {
        WireAddr::V4(a) => a.addr == [0; 4],
        WireAddr::V6(a) => a.addr == [0; 16],
    }
}

/// Name socket `fd` with a capability of type `T` in `tid`'s table; the socket closes when the table is full. A made object may be
/// given away: whoever holds it has that one object and no more, `under` the capability it was made through and with its limits. The
/// socket closes too when that capability went meanwhile.
pub(crate) fn name_socket<T: CapTarget>(tid: u32, fd: i32, under: &Under) -> Result<CapHandle, i64> {
    match azos_caps::cap_store::grant_under::<T>(tid, CapPerms::RW_DELEGATE, fd as u32, under) {
        Ok(cap) => Ok(cap.raw()),
        Err(e) => {
            azos_net::socket::socket_close(fd);
            Err(crate::ending::not_made(e))
        }
    }
}

/// Name connection `fd` as the accept of op `op` answers it: a stream from a listener object, a socket from a socket.
pub(crate) fn name_accepted(tid: u32, fd: i32, op: u16, under: &Under) -> Result<CapHandle, i64> {
    if op == NET_ACCEPT {
        name_socket::<targets::NetStream>(tid, fd, &under.of_stream())
    } else {
        name_socket::<targets::Socket>(tid, fd, &under.of_stream())
    }
}

fn name_for_caller<T: CapTarget>(fd: i64, under: &Under) -> i64 {
    let tid = running_tid();
    match name_socket::<T>(tid, fd as i32, under) {
        Ok(handle) => crate::caps::seal_ret(tid, handle),
        Err(e) => e,
    }
}

/// A socket of `kind` for the caller, named `under` the maker's limits when `make` takes it into its role and closed again otherwise.
fn made<T: CapTarget>(kind: SocketKind, bind: Option<&WireAddr>, under: &Under, make: impl FnOnce(u64) -> i64) -> i64 {
    let fd = h::sys_socket_bound(kind.word(), bind);
    if fd < 0 {
        return fd;
    }
    match make(fd as u64) {
        0 => name_for_caller::<T>(fd, under),
        e => {
            azos_net::socket::socket_close(fd as i32);
            e
        }
    }
}

const fn stream_kind(a: &WireAddr) -> SocketKind {
    match a {
        WireAddr::V4(_) => SocketKind::TCP4,
        WireAddr::V6(_) => SocketKind::TCP6,
    }
}

fn connect(word: u64, w: &[u64]) -> i64 {
    let under = match authority(word, CapPerms::WRITE, NET_CONNECT) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let to = match address(w[0], w[1]) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !under.dials(&native(&to)) {
        return out_of_scope();
    }
    made::<targets::NetStream>(stream_kind(&to), None, &under.of_stream(), |fd| h::connect_to(fd, || Ok(to), w[2]))
}

fn listen(word: u64, w: &[u64]) -> i64 {
    let under = match authority(word, CapPerms::WRITE, NET_LISTEN) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let at = match address(w[0], w[1]) {
        Ok(a) if port_of(&a) != 0 => a,
        Ok(_) => return Status::Invalid.to_syscall_ret(),
        Err(e) => return e,
    };
    if !under.listens(port_of(&at)) || crate::login_proof::port_shut(running_tid()) {
        return out_of_scope();
    }
    let backlog = usize::try_from(w[2]).unwrap_or(usize::MAX);
    made::<targets::NetListener>(stream_kind(&at), Some(&at), &under, |fd| i64::from(azos_net::socket_listen_bound_backlog(fd as i32, backlog)))
}

fn datagram(word: u64, w: &[u64]) -> i64 {
    let under = match authority(word, CapPerms::WRITE, NET_DGRAM) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let at = match address(w[0], w[1]) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let bind = match port_of(&at) {
        0 if unspecified(&at) => None,
        0 => return Status::Invalid.to_syscall_ret(),
        _ => Some(&at),
    };
    if !under.opens(port_of(&at)) {
        return out_of_scope();
    }
    let kind = if matches!(at, WireAddr::V4(_)) { SocketKind::UDP4 } else { SocketKind::UDP6 };
    made::<targets::NetDatagram>(kind, bind, &under, |_| 0)
}

/// Ops of kind `Net`. Each resolves its handle as the one type it is served on ([`type_of_op`]), so no op tells an object to take
/// another role.
pub(crate) fn net_op(c: &mut Call) -> i64 {
    let (word, w) = (c.word, c.w);
    // What is being made leaves nothing behind once the network was taken back.
    let _call = matches!(c.op, NET_CONNECT | NET_LISTEN | NET_DGRAM).then(azos_caps::cap_store::Call::begin);
    match c.op {
        NET_CONNECT => connect(word, &w),
        NET_LISTEN => listen(word, &w),
        NET_DGRAM => datagram(word, &w),
        NET_GETIP => match authority(word, CapPerms::READ, NET_GETIP) {
            Ok(_) => h::sys_net_getip(),
            Err(e) => e,
        },
        NET_ACCEPT => h::accept_typed(word, NET_ACCEPT, |peer| {
            let program = azos_sched::tid_domain(running_tid()).map_or(azos_sched::domain::NONE, azos_sched::domain::root_of);
            c.rep[0] = peer.filter(|p| !unspecified(p)).map_or(0, |p| azos_net::socket::network_tag(program, p));
            c.nrep = 1;
        }),
        NET_SEND => h::send_typed(word, w[0], w[1], 0, NET_SEND),
        // The peer is not optional: a datagram object has none of its own.
        NET_SENDTO if w[2] == 0 => Status::Invalid.to_syscall_ret(),
        NET_SENDTO => h::send_scoped(word, w[0], w[1], w[2], NET_SENDTO),
        NET_RECV => h::recv_typed(word, w[0], w[1], 0, NET_RECV),
        NET_RECVFROM => h::recv_typed(word, w[0], w[1], w[2], NET_RECVFROM),
        NET_MCAST_JOIN => h::mcast_typed(word, w[0], NET_MCAST_JOIN),
        NET_MCAST_LEAVE => h::mcast_typed(word, w[0], NET_MCAST_LEAVE),
        _ => UNKNOWN_OP,
    }
}
