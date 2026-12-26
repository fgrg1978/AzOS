// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The network by capability: what the authority of a row makes, and what each object answers. The socket table is the real one; no
// frame leaves the host, so a dial ends at the route and an accept at an empty queue.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::cap::{ty, CapHandle, CapPerms, CapType};
use azos_abi::error::Status;
use azos_abi::invoke::*;
use azos_abi::net::{grant, SockAddr, SocketKind, SOCKADDR_LEN};
use azos_arch_api::PagePerms;
use azos_caps::cap::targets::NetStream;
use azos_caps::cap_store::net_scope;

const SLOT: usize = 54;
const BASE: usize = 0x0900_0000;

pub(super) struct Scene {
    tid: u32,
}

impl Drop for Scene {
    fn drop(&mut self) {
        azos_net::socket::socket_release_all(self.tid);
        azos_net::shim_fwd::disarm();
        azos_net::shim_arm_net_poll(false);
        azos_caps::cap::degraded_set(false);
    }
}

/// A ring-3 caller with one mapped page.
pub(super) fn caller(tid: u32) -> Scene {
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_net::socket::socket_release_all(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let page = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, BASE, page, PagePerms::USER_RW).expect("map");
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    Scene { tid }
}

fn err(e: Status) -> i64 {
    e.to_syscall_ret()
}

impl Scene {
    /// The authority a row with `target` holds.
    pub(super) fn authority(&self, target: &str) -> u64 {
        let (makes, scope) = grant::parse(target.as_bytes()).expect("a target");
        let number = (scope != grant::Scope::ANY).then(|| net_scope::number_of(&scope).expect("room for a scope"));
        azos_caps::cap_store::grant_network(self.tid, makes | 1 << CLASS_READ, number).expect("minted").raw().user_word(self.tid)
    }

    pub(super) fn call(&self, on: u64, op: u16, w: [u64; 3]) -> i64 {
        let mut out = crate::dispatch::SyscallOut::new();
        crate::invoke::sys_invoke(on, INVOKE_REGS | u64::from(op), w[0], w[1], w[2], 0, &mut out)
    }

    /// `op` with the address `ip:port` in the caller's memory, `w2` as given.
    pub(super) fn at(&self, on: u64, op: u16, ip: [u8; 4], port: u16, w2: u64) -> i64 {
        azos_sched::UserSlice::new(BASE as u64, SOCKADDR_LEN).write_from(&SockAddr::v4(ip, port).to_bytes()).expect("user page");
        self.call(on, op, [BASE as u64, SOCKADDR_LEN as u64, w2])
    }

    fn type_of(&self, handle: i64) -> CapType {
        assert!(handle > 0, "no handle: {handle}");
        CapType::from_raw(table_handle(self.tid, handle as u64).kind()).expect("a type")
    }

    fn sockets(&self) -> usize {
        (0..azos_net::MAX_SOCKETS)
            .filter_map(azos_net::socket::socket_at_for_test)
            .filter(|&fd| azos_net::socket_owner(fd) == Some(self.tid))
            .count()
    }
}

/// The right of a constructor opens it and no other, and what it makes has the role the constructor names.
#[test]
fn authority_makes_what_it_names() {
    let _g = serial();
    let s = caller(6901);
    let (listen, dgram) = (s.authority("listen"), s.authority("dgram"));
    assert_eq!(s.at(dgram, NET_LISTEN, [0; 4], 7601, 0), err(Status::CapPerms), "a listener from a datagram right");
    assert_eq!(s.at(listen, NET_DGRAM, [0; 4], 7602, 0), err(Status::CapPerms), "a port from a listen right");
    assert_eq!(s.at(listen, NET_CONNECT, [10, 0, 0, 9], 80, u64::MAX), err(Status::CapPerms), "a dial from a listen right");
    assert_eq!(s.sockets(), 0, "a refused constructor made a socket");
    assert_eq!(s.type_of(s.at(listen, NET_LISTEN, [0; 4], 7601, 0)), ty::NET_LISTENER);
    assert_eq!(s.type_of(s.at(dgram, NET_DGRAM, [0; 4], 7602, 0)), ty::NET_DATAGRAM);
    assert_eq!(s.type_of(s.at(dgram, NET_DGRAM, [0; 4], 0, 0)), ty::NET_DATAGRAM, "a port chosen at the first send");
    assert_eq!(s.sockets(), 3);
}

/// A constructor that fails leaves no socket behind, and says why. Mutant `net-failed-make-leaks`.
#[test]
fn failed_make_leaves_nothing() {
    let _g = serial();
    let s = caller(6902);
    let net = s.authority("connect+listen+dgram");
    assert_eq!(s.type_of(s.at(net, NET_LISTEN, [0; 4], 7603, 0)), ty::NET_LISTENER);
    assert_eq!(s.at(net, NET_LISTEN, [0; 4], 7603, 0), err(Status::Refused), "the port is taken");
    assert_eq!(s.at(net, NET_LISTEN, [0; 4], 0, 0), err(Status::Invalid), "a listener has a port");
    assert_eq!(s.at(net, NET_DGRAM, [10, 0, 0, 1], 0, 0), err(Status::Invalid), "an address with no port");
    assert_eq!(s.at(net, NET_CONNECT, [10, 0, 0, 9], 80, 0), err(Status::Deadline), "a deadline already past");
    assert_eq!(s.call(net, NET_DGRAM, [0, 0, 0]), err(Status::Invalid), "no address");
    assert_eq!(s.call(net, NET_DGRAM, [0x7000_0000, SOCKADDR_LEN as u64, 0]), err(Status::Fault));
    assert_eq!(s.sockets(), 1, "a failed constructor kept its socket");
}

/// An object answers the ops of its role and refuses every other, and the ops of a `ty::SOCKET` do not reach it.
/// Mutant `net-op-other-role`.
#[test]
fn object_keeps_its_role() {
    let _g = serial();
    let s = caller(6903);
    let net = s.authority("listen+dgram");
    let listener = s.at(net, NET_LISTEN, [0; 4], 7604, 0) as u64;
    let port = s.at(net, NET_DGRAM, [0; 4], 7605, 0) as u64;
    let kind = err(Status::CapKind);
    let b = BASE as u64;
    assert_eq!(s.call(listener, NET_ACCEPT, [0; 3]), err(Status::Again), "nobody dialled");
    assert_eq!(s.call(port, NET_ACCEPT, [0; 3]), kind, "a port accepts no connection");
    for op in [NET_SEND, NET_RECV] {
        assert_eq!(s.call(listener, op, [b, 4, 0]), kind, "op {op:#x} on a listener");
        assert_eq!(s.call(port, op, [b, 4, 0]), kind, "op {op:#x} on a port");
    }
    for op in [NET_CONNECT, NET_LISTEN] {
        assert_eq!(s.at(port, op, [0; 4], 7606, u64::from(op == NET_CONNECT) * u64::MAX), kind, "op {op:#x} gives a port another role");
    }
    assert_eq!(s.call(listener, NODE_LISTEN, [0; 3]), err(Status::Invalid), "an op of another kind");
    assert_eq!(s.call(net, NET_ACCEPT, [0; 3]), kind, "the authority is no object");
    assert_eq!(s.call(port, NET_SENDTO, [b, 4, 0]), err(Status::Invalid), "a port has no peer of its own");
    assert_eq!(s.call(port, op(azos_abi::cap::CapKind::Net, CLASS_NET, 99), [0; 3]), err(Status::Unsupported));
}

/// What a listener object accepts is a stream. Mutant `net-accept-gives-socket`.
#[test]
fn accepted_is_a_stream() {
    let _g = serial();
    let s = caller(6904);
    let from = |op| {
        let conn = azos_net::socket_create_owned(SocketKind::TCP4, s.tid);
        crate::net_cap::name_accepted(s.tid, conn, op, &net_scope::Under::NONE).expect("named").kind()
    };
    assert_eq!(from(NET_ACCEPT), ty::NET_STREAM.raw());
    assert_eq!(from(NODE_ACCEPT), ty::SOCKET.raw());
}

/// An accept tells one network from another, so a server can share its places among those who dial, and does not tell the address. One host
/// may have all of the last 64 bits of an IPv6 address. Two programs get two tags, and all of one program the same.
/// Mutants `net-accept-peer-untold`, `net-tag-of-nothing`, `net-tag-unkeyed`, `net-tag-whole-address`, `net-tag-of-any-program`,
/// `net-tag-of-one-domain`.
#[test]
fn accept_tells_the_network() {
    use azos_net::socket::{self, network_tag, SockAddr6, WireAddr};
    use azos_sched::domain;
    const ME: [u8; 4] = [10, 0, 2, 15];
    let _g = serial();
    let s = caller(6913);
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: ME, mask: [255, 255, 255, 0], ..Default::default() });
    azos_net::shim_tcp_init([2, 0, 0, 0, 0, 1], ME);
    let listener = s.at(s.authority("listen"), NET_LISTEN, [0; 4], 7615, 0) as u64;
    let accept = || {
        let mut out = crate::dispatch::SyscallOut::new();
        let r = crate::invoke::sys_invoke(listener, INVOKE_REGS | u64::from(NET_ACCEPT), 0, 0, 0, 0, &mut out);
        (r, out.regs[0])
    };
    assert_eq!(accept(), (err(Status::Again), 0), "nobody dialled");
    let programs = [(); 2].map(|()| domain::create().expect("a free Domain slot"));
    let child = domain::create_child(programs[1]).expect("a free Domain slot");
    let accept_in = |dom| {
        azos_sched::shim_bind_domain(s.tid, dom);
        let dialler = azos_net::socket_create_owned(SocketKind::TCP4, s.tid);
        assert!(socket::socket_connect_start(dialler, &WireAddr::V4(socket::SockAddr::v4(ME, 7615))) >= 0);
        let (stream, network) = accept();
        assert_eq!(s.type_of(stream), ty::NET_STREAM);
        network
    };
    let tag_v4 = |program, addr| network_tag(program, &WireAddr::V4(socket::SockAddr::v4(addr, 22)));
    let v4 = |addr| tag_v4(programs[0], addr);
    let network = accept_in(programs[0]);
    let theirs = accept_in(child);
    assert_ne!(theirs, network, "two programs can compare their clients");
    assert_eq!(theirs, tag_v4(programs[1], ME), "a child is of its parent's program");
    assert_ne!(network, 0, "nothing told");
    assert_eq!(network, v4(ME), "the port is not the network's");
    assert_ne!(network, v4([10, 0, 2, 16]), "another network has the same tag");
    // A new start of the stack draws a new secret, as a boot does.
    azos_net::shim_tcp_init([0; 6], [0; 4]);
    assert_ne!(network, v4(ME), "the tag follows from the address alone");

    let v6 = |net: u8, low: u8| {
        let mut addr = [0; 16];
        addr[..8].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 1, 0, net]);
        addr[15] = low;
        network_tag(programs[0], &WireAddr::V6(SockAddr6 { port: 22, addr }))
    };
    assert_eq!(v6(2, 1), v6(2, 9), "two addresses of one network");
    assert_ne!(v6(2, 1), v6(3, 1));
    azos_sched::shim_unbind_domain(s.tid);
    for dom in [child, programs[0], programs[1]] {
        domain::leave(dom);
    }
}

/// The node's address needs the read of the authority, and with the option on nothing but the row opens the network.
/// Mutant `domain-socket-ambient`.
#[test]
fn network_is_not_ambient() {
    let _g = serial();
    let s = caller(6905);
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: [192, 0, 2, 1], ..Default::default() });
    assert_eq!(s.call(s.authority("dgram"), NET_GETIP, [0; 3]), super::sys_net_getip());
    let port = s.at(s.authority("dgram"), NET_DGRAM, [0; 4], 7610, 0) as u64;
    assert_eq!(s.call(port, NET_GETIP, [0; 3]), err(Status::CapKind), "an object tells no address of the node");
    assert_eq!(crate::net_cap::ambient_refused(true), Some(err(Status::Topology)));
    assert_eq!(crate::net_cap::ambient_refused(false), None);
    let ambient = s.call(DOMAIN_SELF.to_wire(), DOMAIN_SOCKET, [SocketKind::UDP4.word(), 0, 0]);
    assert_eq!(ambient == err(Status::Topology), azos_limits::NET_CAP_REQUIRED);
}

/// Containment refuses every constructor and an accept, and the address stays readable.
#[test]
fn containment_makes_no_object() {
    let _g = serial();
    let s = caller(6906);
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: [192, 0, 2, 1], ..Default::default() });
    let net = s.authority("connect+listen+dgram");
    let listener = s.at(net, NET_LISTEN, [0; 4], 7607, 0) as u64;
    azos_caps::cap::degraded_set(true);
    for (op, w2) in [(NET_CONNECT, u64::MAX), (NET_LISTEN, 0), (NET_DGRAM, 0)] {
        assert_eq!(s.at(net, op, [0; 4], 7608, w2), err(Status::Contained), "op {op:#x}");
    }
    assert_eq!(s.call(listener, NET_ACCEPT, [0; 3]), err(Status::Contained));
    assert_eq!(s.call(net, NET_GETIP, [0; 3]), super::sys_net_getip());
}

/// Closing an object closes its socket; the same handle is then stale.
#[test]
fn close_ends_the_object() {
    let _g = serial();
    let s = caller(6907);
    let port = s.at(s.authority("dgram"), NET_DGRAM, [0; 4], 7609, 0) as u64;
    assert_eq!(s.sockets(), 1);
    assert_eq!(super::sys_close_typed(port), 0);
    assert_eq!(s.sockets(), 0);
    assert_eq!(super::sys_close_typed(port), err(Status::CapStale));
    assert_eq!(s.call(port, NET_RECVFROM, [BASE as u64, 4, 0]), err(Status::CapStale));
}

/// A ring entry on a network object is the object's own op: a send on a stream, and no dial, which only the authority makes.
#[test]
fn ring_entry_takes_object_op() {
    let of = |t: CapType| CapHandle::pack_checked(t, 1, 0).expect("fits");
    for (entry, own) in [(NODE_SEND, Some(NET_SEND)), (NODE_RECV, Some(NET_RECV)), (NODE_ACCEPT, Some(NET_ACCEPT)), (NODE_CONNECT, None)] {
        assert_eq!(crate::net_cap::ring_op(of(ty::NET_STREAM), entry), own);
        assert_eq!(crate::net_cap::ring_op(of(ty::SOCKET), entry), Some(entry));
    }
    assert_eq!(crate::net_cap::ring_op(of(ty::NET_DATAGRAM), NODE_RECV), Some(NET_RECVFROM), "a port's receive, its sender untold");
    let _g = serial();
    let s = caller(6908);
    let fd = azos_net::socket_create_owned(SocketKind::TCP4, s.tid);
    let stream = azos_caps::cap_store::grant::<NetStream>(s.tid, CapPerms::RW, fd as u32).expect("minted").raw().user_word(s.tid);
    let kind = err(Status::CapKind) as i32;
    assert_eq!((crate::ioring_ops::KERNEL_IORING_OPS.net_accept)(s.tid, stream), Some(Err(kind)), "a stream accepts nothing");
    assert_eq!((crate::ioring_ops::KERNEL_IORING_OPS.net_connect_poll)(s.tid, stream, u64::MAX, 1), Some(Err(kind)));
}

/// A ring entry on a socket is admitted by a profile that lists the op in either form, and then runs only as the form its handle is.
/// Mutant `net-ring-any-profile`.
#[test]
fn ring_asks_the_handles_form() {
    use azos_ipc::io_ring::IO_ERR_SECCOMP;
    use azos_sched::filter::SyscallFilter;
    let _g = serial();
    let s = caller(6909);
    azos_net::shim_arm_net_poll(true);
    let owned = |kind| azos_net::socket_create_owned(kind, s.tid) as u32;
    let stream = azos_caps::cap_store::grant::<NetStream>(s.tid, CapPerms::RW, owned(SocketKind::TCP4)).expect("minted").raw().user_word(s.tid);
    let socket = azos_caps::cap_store::grant::<azos_caps::cap::targets::Socket>(s.tid, CapPerms::RW, owned(SocketKind::TCP4));
    let socket = socket.expect("minted").raw().user_word(s.tid);
    let accept = crate::ioring_ops::KERNEL_IORING_OPS.net_accept;
    let admitted = crate::ioring_ops::KERNEL_IORING_OPS.op_allowed;
    // The poller runs the pass, so the owner's profile is the one asked.
    azos_sched::set_current_task_tid(s.tid + 1000);
    for (listed, passes, refused) in [(NET_ACCEPT, stream, socket), (NODE_ACCEPT, socket, stream)] {
        let mut f = SyscallFilter::disabled();
        f.enabled = true;
        f.allow_op(listed);
        azos_sched::scheduler::shim_set_task_filter(s.tid, Some(f));
        assert!(admitted(s.tid, NODE_ACCEPT), "op {listed:#x}");
        assert_eq!(accept(s.tid, refused), Some(Err(IO_ERR_SECCOMP)), "op {listed:#x} on the other form");
        assert_ne!(accept(s.tid, passes), Some(Err(IO_ERR_SECCOMP)), "op {listed:#x} on its own form");
    }
    azos_sched::scheduler::shim_set_task_filter(s.tid, None);
}

/// A limited authority makes only what its scope reaches.
#[test]
fn constructors_keep_to_the_scope() {
    let _g = serial();
    let s = caller(6910);
    let net = s.authority("listen:7611-7612+dgram:7613+connect>10.0.0.0/8:443");
    let refused = err(Status::CapPerms);
    assert_eq!(s.at(net, NET_LISTEN, [0; 4], 7613, 0), refused, "a port of another object");
    assert_eq!(s.at(net, NET_DGRAM, [0; 4], 7611, 0), refused);
    assert_eq!(s.at(net, NET_DGRAM, [0; 4], 0, 0), refused, "a port the stack picks is no port of the scope");
    assert_eq!(s.at(net, NET_CONNECT, [11, 0, 0, 1], 443, 0), refused, "another network");
    assert_eq!(s.at(net, NET_CONNECT, [10, 0, 0, 1], 80, 0), refused, "another port");
    assert_eq!(s.at(net, NET_CONNECT, [10, 0, 0, 1], 443, 0), err(Status::Deadline), "in scope: the deadline word decides");
    assert_eq!(s.sockets(), 0, "a refused constructor made a socket");
    assert_eq!(s.type_of(s.at(net, NET_LISTEN, [0; 4], 7612, 0)), ty::NET_LISTENER);
    assert_eq!(s.type_of(s.at(net, NET_DGRAM, [0; 4], 7613, 0)), ty::NET_DATAGRAM);
}

/// The scope goes with the object: each datagram and each join is held to it, also from a copy in another task, whatever the maker's
/// authority became. Mutants `net-caveat-sendto-skip`, `net-scope-not-inherited`.
#[test]
fn object_keeps_the_scope() {
    let _g = serial();
    let s = caller(6911);
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: [192, 0, 2, 1], ..Default::default() });
    azos_net::shim_arm_net_poll(true);
    let net = s.authority("dgram:7614>224.0.1.129:319");
    let port = s.at(net, NET_DGRAM, [0; 4], 7614, 0) as u64;
    let refused = err(Status::CapPerms);
    let send = |on, ip, p| {
        azos_sched::UserSlice::new(BASE as u64 + 64, SOCKADDR_LEN).write_from(&SockAddr::v4(ip, p).to_bytes()).expect("user page");
        s.call(on, NET_SENDTO, [BASE as u64, 4, BASE as u64 + 64])
    };
    assert_eq!(send(port, [10, 0, 0, 9], 319), refused, "another peer");
    assert_eq!(send(port, [224, 0, 1, 129], 320), refused, "another port of the peer");
    assert_ne!(send(port, [224, 0, 1, 129], 319), refused, "the peer of the scope");
    let group = |a: [u8; 4]| u64::from(u32::from_be_bytes(a));
    assert_eq!(s.call(port, NET_MCAST_JOIN, [group([239, 1, 2, 3]), 0, 0]), refused, "another group");
    assert_ne!(s.call(port, NET_MCAST_JOIN, [group([224, 0, 1, 129]), 0, 0]), refused);
    let h = table_handle(s.tid, port);
    let copy = azos_caps::cap_store::derive_copy(s.tid, h, CapPerms::WRITE, 0, &azos_caps::cap::Caveats::NONE, None).expect("a copy").user_word(s.tid);
    assert_eq!(send(copy, [10, 0, 0, 9], 319), refused, "a copy keeps the scope");
    assert_ne!(send(copy, [224, 0, 1, 129], 319), refused);
    assert_eq!(s.call(copy, NET_RECVFROM, [BASE as u64, 4, 0]), refused, "it only writes");
    let dup = azos_caps::cap_store::CapXfer::new(h, true);
    assert_eq!(azos_caps::cap_store::check_message_caps(s.tid, &[dup], false),
               Err(azos_caps::cap::CapError::MissingPerms), "a socket has one owner");
    assert_eq!(send(port, [10, 0, 0, 9], 319), refused, "a refused copy leaves the original scope intact");
    assert_eq!(s.call(port, NET_RECVFROM, [BASE as u64, 4, 0]), err(Status::Again), "a receive names no address");
}

/// A listener takes connections from the peers of its scope alone. Mutant `net-accept-any-peer`.
#[test]
fn listener_takes_its_peers() {
    let _g = serial();
    let s = caller(6912);
    let under = |target: &str| {
        let h = table_handle(s.tid, s.authority(target));
        let of = azos_caps::cap_store::get_op_scoped(s.tid, azos_caps::cap::Cap::<azos_caps::cap::targets::Net>::from_raw(h), CapPerms::WRITE, NET_LISTEN);
        of.expect("a table").expect("scoped").1
    };
    // A socket nobody connected has the unspecified peer.
    let conn = azos_net::socket_create_owned(SocketKind::TCP4, s.tid);
    assert!(crate::net_cap::accepts(s.tid, conn, &under("listen")));
    assert!(crate::net_cap::accepts(s.tid, conn, &under("listen:22>0.0.0.0/8")));
    assert!(!crate::net_cap::accepts(s.tid, conn, &under("listen:22>10.0.0.0/8")));
}
