// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `Cap<Socket>` (567-570): a socket as a capability.
//
// The socket table here is the real one (`shims/net` pulls
// `crates/net/stack/src/socket.rs` whole), so ownership, the per-task quota and
// index reuse are the shipping behaviour. What a host cannot do is put a
// datagram on a wire — `net_poll` and the NIC are `todo!()` — so these tests
// stop at the capability check, at the untyped handler's own first refusal, or
// at a close. The send and receive paths themselves are driven from ring 3 by
// `abitest`.
//
// "Got past the capability check" is observed as the untyped handler's `-1`
// for a null buffer or address: both handlers test that before touching the
// network, and it is a different answer from any capability errno.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::cap::{ty, CapType};
use azos_abi::error::Status;
use azos_caps::cap::targets::{Port, Socket};
use azos_caps::cap::{Cap, CapError, CapPerms};
use std::sync::Mutex;

// ── The typed flight-recorder hook ────────────────────────────────────────

static SEEN: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());

fn recorder(kind_code: u8, reason_code: u32) {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((kind_code, reason_code));
}

fn seen() -> Vec<(u8, u32)> {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn denial(e: CapError) -> (u8, u32) {
    (ty::SOCKET.denial_code(), e.code())
}

fn err(e: Status) -> i64 {
    e.to_syscall_ret()
}

// ── The caller ────────────────────────────────────────────────────────────

/// The cap-store pool slot the caller is bound to.
const SLOT: usize = 52;

/// Releases every socket the task holds and clears degraded mode on the way
/// out, panic or not: the socket table and the degraded flag are process
/// statics the next test would inherit.
struct Scene {
    tid: u32,
}

impl Drop for Scene {
    fn drop(&mut self) {
        release_sockets_of(self.tid);
        azos_caps::cap::degraded_set(false);
    }
}

/// Close every socket `tid` owns, as its exit does.
fn release_sockets_of(tid: u32) {
    azos_net::socket::socket_release_all(tid);
}

fn ring3_caller(tid: u32) -> Scene {
    // Two task tables: `cap_store` resolves TIDs through `ipc_task_pool`, the
    // handlers ask this crate's `shims/sched`. See `gpio_typed_lock.rs`.
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    release_sockets_of(tid);
    // A non-zero page table makes the caller ring 3. Nothing below copies
    // through it: every buffer passed is null on purpose.
    azos_sched::set_current_user_pt(0x1000);
    azos_sched::set_current_task_tid(tid);
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_cap_deny_typed_recorder(recorder);
    Scene { tid }
}

fn udp_typed() -> i64 {
    super::sys_socket_typed(azos_abi::net::SocketKind::UDP4.word(), 0, 0)
}

fn udp_plain() -> i64 {
    super::sys_socket(azos_abi::net::SocketKind::UDP4.word())
}

fn socket_cap(tid: u32, raw: i64) -> Cap<Socket> {
    Cap::from_raw(table_handle(tid, raw as u64))
}

/// The socket number a live `Cap<Socket>` names.
fn socket_of(tid: u32, raw: i64) -> i32 {
    azos_caps::cap_store::with_table(tid, |t| t.get(socket_cap(tid, raw), CapPerms::NONE))
        .expect("tid does not resolve")
        .expect("not a live Cap<Socket>") as i32
}

fn owned_by(tid: u32) -> usize {
    (0..azos_net::MAX_SOCKETS)
        .filter_map(azos_net::socket::socket_at_for_test)
        .filter(|&fd| azos_net::socket_owner(fd) == Some(tid))
        .count()
}

// ── Tests ─────────────────────────────────────────────────────────────────

/// A create mints a readable, writable capability for a socket the caller
/// owns.
#[test]
fn a_create_mints_both_permissions_for_a_socket_the_caller_owns() {
    const TID: u32 = 6501;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = udp_typed();
    assert!(raw >= 0, "socket_typed returned {raw}");
    let cap = socket_cap(TID, raw);
    let (r, w) = azos_caps::cap_store::with_table(TID, |t| {
        (t.get(cap, CapPerms::READ).is_ok(), t.get(cap, CapPerms::WRITE).is_ok())
    })
    .unwrap();
    assert_eq!((r, w), (true, true), "minted read={r} write={w}");
    assert_eq!(azos_net::socket_owner(socket_of(TID, raw)), Some(TID));
}

/// A close revokes and frees the socket, and repeating it cannot close the
/// next socket the task creates.
#[test]
fn close_typed_revokes_then_frees_and_a_second_close_is_stale() {
    const TID: u32 = 6502;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = udp_typed();
    let fd = socket_of(TID, raw);
    assert_eq!(super::sys_close_typed(raw as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), None, "close_typed returned 0 and socket {fd} is still held");

    let again = udp_typed();
    let fd2 = socket_of(TID, again);
    assert_eq!(super::sys_close_typed(raw as u64), err(Status::CapStale));
    assert_eq!(super::sys_recv_typed(raw as u64, 0, 4), err(Status::CapStale));
    assert_eq!(azos_net::socket_owner(fd2), Some(TID),
               "a second close of a revoked handle closed the task's next socket");
    assert_eq!(seen(), vec![denial(CapError::Stale); 2]);
}

/// A full capability table refuses the grant, and the socket created for it
/// does not stay behind holding one of the task's slots.
#[test]
fn a_refused_grant_closes_the_socket_it_just_created() {
    const TID: u32 = 6504;
    let _g = serial();
    let _s = ring3_caller(TID);

    let mut n = 0u32;
    while azos_caps::cap_store::grant::<Port>(TID, CapPerms::RW, 9000 + n).is_some() {
        n += 1;
        assert!(n as usize <= azos_caps::cap::MAX_CAPS_PER_TASK, "the cap table never filled");
    }
    assert_eq!(udp_typed(), err(Status::TableFull));
    assert_eq!(owned_by(TID), 0, "the socket created for an ungranted capability was left open");
}

/// Send and connect need WRITE, receive needs READ — both directions, so a
/// check that became stricter fails as surely as one that was dropped.
#[test]
fn send_and_connect_need_write_and_recv_needs_read() {
    const TID: u32 = 6505;
    let _g = serial();
    let _s = ring3_caller(TID);

    let fd = udp_plain();
    assert!(fd >= 0);
    let ro = azos_caps::cap_store::grant::<Socket>(TID, CapPerms::READ, fd as u32).unwrap();
    let wo = azos_caps::cap_store::grant::<Socket>(TID, CapPerms::WRITE, fd as u32).unwrap();
    let ro = ro.raw().user_word(TID);
    let wo = wo.raw().user_word(TID);

    assert_eq!(super::sys_send_typed(ro, 0, 4), err(Status::CapPerms));
    assert_eq!(super::sys_connect_typed(ro, 0, 24, u64::MAX), err(Status::CapPerms));
    assert_eq!(super::sys_recv_typed(ro, 0, 4), Status::Invalid.to_syscall_ret(), "READ did not reach the receive handler");

    assert_eq!(super::sys_recv_typed(wo, 0, 4), err(Status::CapPerms));
    assert_eq!(super::sys_send_typed(wo, 0, 4), Status::Invalid.to_syscall_ret(), "WRITE did not reach the send handler");
    assert_eq!(super::sys_connect_typed(wo, 0, 24, u64::MAX), Status::Invalid.to_syscall_ret(), "WRITE did not reach the connect handler");

    assert_eq!(seen(), vec![denial(CapError::MissingPerms); 3]);
}

/// Containment refuses the two writes, leaves the receive and the close live,
/// and records nothing: the task holds the capability.
#[test]
fn containment_refuses_send_and_connect_and_leaves_recv_and_close() {
    const TID: u32 = 6506;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = udp_typed();
    assert!(raw >= 0);
    azos_caps::cap::degraded_set(true);
    assert_eq!(super::sys_send_typed(raw as u64, 0, 4), err(Status::Contained));
    assert_eq!(super::sys_connect_typed(raw as u64, 0, 24, u64::MAX), err(Status::Contained));
    assert_eq!(super::sys_recv_typed(raw as u64, 0, 4), Status::Invalid.to_syscall_ret(), "containment reached the receive, which is READ");
    assert!(seen().is_empty(), "containment recorded as a denial: {:?}", seen());
    assert_eq!(super::sys_close_typed(raw as u64), 0, "containment blocked the close");
}

/// `DOMAIN_SOCKET` takes a native kind word: a malformed one is `Invalid`, a
/// shared port and UDP over IPv6 `Unsupported`, a raw socket `Denied` (the
/// kernel's own), and an address that is not one `SockAddr` `Invalid`.
#[test]
fn a_socket_is_made_from_a_kind_word() {
    use azos_abi::net::SocketKind;
    const TID: u32 = 6520;
    let _g = serial();
    let _s = ring3_caller(TID);
    for k in [SocketKind::TCP4, SocketKind::TCP6, SocketKind::UDP4] {
        let raw = super::sys_socket_typed(k.word(), 0, 0);
        assert!(raw >= 0, "{k:?}: {raw}");
        assert_eq!(super::sys_close_typed(raw as u64), 0);
    }
    assert_eq!(super::sys_socket_typed(1 << 10 | 1, 0, 0), err(Status::Invalid), "a reserved bit");
    assert_eq!(super::sys_socket_typed(SocketKind::UDP6.word(), 0, 0), err(Status::Unsupported));
    assert_eq!(super::sys_socket_typed(SocketKind::TCP4.word() | SocketKind::REUSE_PORT as u64, 0, 0), err(Status::Unsupported));
    assert_eq!(super::sys_socket_typed(SocketKind::RAW.word(), 0, 0), err(Status::Denied));
    assert_eq!(super::sys_socket_typed(SocketKind::UDP4.word(), 0x2000, 16), err(Status::Invalid), "a sockaddr_in's length");
    release_sockets_of(TID);
}

/// A bind at create, read as a kernel caller reads it (the pointer as it is):
/// the socket comes back bound, a taken port is the stack's `-1` with no
/// socket left, a Linux family word `Invalid`. `NODE_CONNECT` with a deadline
/// already past is `Deadline`.
#[test]
fn a_socket_binds_at_create_and_a_past_deadline_is_refused() {
    use azos_abi::net::{SocketKind, SOCKADDR_LEN};
    const TID: u32 = 6521;
    let _g = serial();
    let _s = ring3_caller(TID);
    azos_sched::set_current_user_pt(0);
    let at = any_addr(7530);
    let a = super::sys_socket_typed(SocketKind::UDP4.word(), at.as_ptr() as u64, SOCKADDR_LEN as u64);
    assert!(a >= 0, "bind at create: {a}");
    assert_eq!(super::sys_socket_typed(SocketKind::UDP4.word(), at.as_ptr() as u64, SOCKADDR_LEN as u64), -1, "the port is taken");
    let mut linux = at;
    linux[0] = 2;
    assert_eq!(super::sys_socket_typed(SocketKind::UDP4.word(), linux.as_ptr() as u64, SOCKADDR_LEN as u64), err(Status::Invalid));
    let peer = azos_abi::net::SockAddr::v4([10, 0, 0, 9], 9000).to_bytes();
    assert_eq!(super::sys_connect_typed(a as u64, peer.as_ptr() as u64, SOCKADDR_LEN as u64, 0), err(Status::Deadline));
    assert_eq!(super::sys_connect_typed(a as u64, peer.as_ptr() as u64, SOCKADDR_LEN as u64, u64::MAX), 0, "a datagram socket fixes its peer");
    assert_eq!(super::sys_close_typed(a as u64), 0);
    azos_sched::set_current_user_pt(0x1000);
    release_sockets_of(TID);
}

/// Handle 0 is stale on every call of the family and recorded as a Socket
/// denial.
#[test]
fn a_forged_handle_is_stale_on_every_call_and_recorded() {
    const TID: u32 = 6507;
    let _g = serial();
    let _s = ring3_caller(TID);

    assert_eq!(super::sys_send_typed(0, 0, 4), err(Status::CapStale));
    assert_eq!(super::sys_recv_typed(0, 0, 4), err(Status::CapStale));
    assert_eq!(super::sys_connect_typed(0, 0, 24, u64::MAX), err(Status::CapStale));
    assert_eq!(seen(), vec![denial(CapError::Stale); 3]);
}

/// **OVSwrap review F2: a moved or stale `Cap<Socket>` closes only the
/// holder's handle, never someone else's socket.** A handle can name a socket
/// its holder does not own (granted here directly, as a stale or foreign
/// handle). B holds such a handle on A's socket:
///
/// 1. while A is alive, B's `close_typed` releases B's handle (0) and A's
///    socket stays open and A's;
/// 2. after A exits and C's new socket takes the same index, B's `close_typed`
///    on a second such handle releases it (0) and C's socket stays open and
///    C's.
///
/// The second close of a released handle is stale, as for any handle.
///
/// **Canary** `socket-guest-closes-canary`: step 1 fails on "B's close of a
/// moved handle closed A's socket".
#[test]
fn a_moved_or_stale_socket_handle_closes_only_the_holders_handle() {
    const A: u32 = 6511;
    const B: u32 = 6512;
    const C: u32 = 6513;
    let _g = serial();
    let bind = |tid: u32, slot: usize| {
        ipc_task_pool::shim_bind(tid, slot);
        azos_caps::cap_store::reset(tid);
        release_sockets_of(tid);
    };
    let gift = |to: u32, fd: i32| -> u64 {
        azos_caps::cap_store::grant::<Socket>(to, CapPerms::RW, fd as u32)
            .expect("cap table full")
            .raw()
            .user_word(to)
    };
    bind(B, 53);
    bind(C, 54);
    let _s = ring3_caller(A);
    let raw = udp_typed();
    assert!(raw >= 0, "socket_typed returned {raw}");
    let fd = socket_of(A, raw);

    // 1. A is alive.
    let moved = gift(B, fd);
    azos_sched::set_current_task_tid(B);
    assert_eq!(super::sys_close_typed(moved), 0, "the holder could not release its handle");
    assert_eq!(azos_net::socket_owner(fd), Some(A), "B's close of a moved handle closed A's socket");
    assert_eq!(super::sys_close_typed(moved), err(Status::CapStale), "a released handle still resolved");

    // 2. A exits; C's socket takes the index.
    let stale = gift(B, fd);
    release_sockets_of(A);
    azos_net::socket::reuse_index_for_test(fd);
    azos_sched::set_current_task_tid(C);
    let raw_c = udp_typed();
    assert!(raw_c >= 0, "socket_typed returned {raw_c}");
    let fd_c = socket_of(C, raw_c);
    let index = |fd: i32| azos_net::socket::SOCKET_ID.idx(fd as u32);
    assert_eq!(index(fd_c), index(fd), "precondition: C's socket reuses A's index");
    azos_sched::set_current_task_tid(B);
    assert_eq!(super::sys_close_typed(stale), 0);
    assert_eq!(azos_net::socket_owner(fd_c), Some(C), "a stale handle closed C's socket");

    release_sockets_of(C);
    azos_caps::cap_store::reset(B);
    azos_caps::cap_store::reset(C);
    azos_sched::set_current_task_tid(A);
}

// ── Listening (NODE_LISTEN, NODE_ACCEPT) ──────────────────────────────────

fn tcp_typed() -> i64 {
    super::sys_socket_typed(azos_abi::net::SocketKind::TCP4.word(), 0, 0)
}

/// The native address `0.0.0.0:port`.
fn any_addr(port: u16) -> [u8; azos_abi::net::SOCKADDR_LEN] {
    azos_abi::net::SockAddr::v4([0; 4], port).to_bytes()
}

/// Bind `raw` to `0.0.0.0:port`. The address is read through the caller's
/// page table, which this host has no mapping behind, so the bind is issued as
/// a kernel caller (page table 0, which reads the pointer as it is and skips
/// the ownership gate); the ring-3 caller is put back after.
fn bind_port(raw: i64, port: u16) -> i64 {
    let addr = any_addr(port);
    azos_sched::set_current_user_pt(0);
    let r = super::sys_bind_typed(raw as u64, addr.as_ptr() as u64, addr.len() as u64);
    azos_sched::set_current_user_pt(0x1000);
    r
}

/// A listener needs a bound TCP port, and `WRITE`: bind, then listen, and the
/// same call on a UDP socket or an unbound one is the untyped refusal.
#[test]
fn listen_takes_a_bound_tcp_port_and_write() {
    const TID: u32 = 6510;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = tcp_typed();
    assert!(raw >= 0);
    assert_eq!(super::sys_listen_typed(raw as u64), -1, "listen with no port bound");
    assert_eq!(bind_port(raw, 22022), 0);
    // A read-only handle on the same socket may not listen.
    let fd = socket_of(TID, raw);
    let ro = azos_caps::cap_store::grant::<Socket>(TID, CapPerms::READ, fd as u32).unwrap();
    assert_eq!(super::sys_listen_typed(ro.raw().user_word(TID)), err(Status::CapPerms));
    assert_eq!(super::sys_listen_typed(raw as u64), 0);

    let udp = udp_typed();
    assert_eq!(bind_port(udp, 22023), 0);
    assert_eq!(super::sys_listen_typed(udp as u64), -1, "UDP has no listen");
    assert_eq!(super::sys_listen_typed(0), err(Status::CapStale));
}

/// Containment refuses a new listener, as it refuses a connect.
#[test]
fn containment_refuses_listen_and_accept() {
    const TID: u32 = 6511;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = tcp_typed();
    assert_eq!(bind_port(raw, 22024), 0);
    assert_eq!(super::sys_listen_typed(raw as u64), 0);
    azos_caps::cap::degraded_set(true);
    assert_eq!(super::sys_listen_typed(raw as u64), err(Status::Contained));
    assert_eq!(super::sys_accept_typed(raw as u64), err(Status::Contained));
    assert!(seen().is_empty(), "containment recorded as a denial: {:?}", seen());
}

/// Accept does not block: with no connection waiting it answers `Again`, and
/// it needs `READ` on the listener.
#[test]
fn accept_with_nothing_waiting_is_eagain_and_needs_read() {
    const TID: u32 = 6512;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = tcp_typed();
    assert_eq!(bind_port(raw, 22025), 0);
    assert_eq!(super::sys_listen_typed(raw as u64), 0);
    assert_eq!(super::sys_accept_typed(raw as u64), err(Status::Again));
    let fd = socket_of(TID, raw);
    let wo = azos_caps::cap_store::grant::<Socket>(TID, CapPerms::WRITE, fd as u32).unwrap();
    assert_eq!(super::sys_accept_typed(wo.raw().user_word(TID)), err(Status::CapPerms));
    assert_eq!(super::sys_accept_typed(0), err(Status::CapStale));
    assert_eq!(owned_by(TID), 1, "an accept that found nothing made a socket");
}

/// Listen and accept go by the capability, whoever owns the socket: the holder
/// of a handle to another task's bound socket opens it, and takes no more than
/// the handle's rights.
#[test]
fn listen_accept_by_capability() {
    const TID: u32 = 6513;
    let _g = serial();
    let _s = ring3_caller(TID);

    let other = azos_net::socket_create_owned(azos_abi::net::SocketKind::TCP4, TID + 1);
    assert!(other >= 0);
    assert_eq!(azos_net::socket_bind(other, &azos_net::SockAddr::v4([0; 4], 22026)), 0);
    let hold = |perms| azos_caps::cap_store::grant::<Socket>(TID, perms, other as u32).unwrap().raw().user_word(TID);
    let (ro, wo) = (hold(CapPerms::READ), hold(CapPerms::WRITE));
    assert_eq!(super::sys_listen_typed(ro), err(Status::CapPerms));
    assert_eq!(super::sys_listen_typed(wo), 0);
    assert_eq!(super::sys_accept_typed(wo), err(Status::CapPerms));
    assert_eq!(super::sys_accept_typed(ro), err(Status::Again), "nobody has dialled");
    assert_eq!(azos_net::socket_owner(other), Some(TID + 1), "using a socket took it");
    azos_net::socket_close(other);
    assert_eq!(super::sys_accept_typed(ro), err(Status::CapStale), "a closed listener is not one with nobody waiting");
}

// ── Op masks ──────────────────────────────────────────────────────────────

/// **A socket capability answers each `NODE_*` op through a mask that lists
/// the op's class and refuses the others with `CapPerms`: the sends and
/// `NODE_CONNECT`, `NODE_BIND` and the multicast ops are `NET`, `SYS_CAP_CLOSE`
/// is `CTL`.** A refused close leaves the socket with its owner.
///
/// **Canary.** Resolve `socket_fd_for` with `get` (no op): the `NET` copy's
/// calls read `CapPerms` instead of the handler's own answer. Name `CTL`
/// for the receive: the `CTL` copy is admitted, the `NET` one refused.
#[test]
fn an_op_mask_gates_each_socket_op_by_its_class() {
    use azos_abi::invoke::{CLASS_CTL, CLASS_NET, CLASS_READ};
    use super::harness::{classes, op_masked};
    const TID: u32 = 6514;
    let _g = serial();
    let _s = ring3_caller(TID);
    let denied = err(Status::CapPerms);

    let raw = udp_typed();
    assert!(raw >= 0);
    let fd = socket_of(TID, raw);
    let (net, ctl, rd) = (
        op_masked(TID, raw as u64, classes(&[CLASS_NET])),
        op_masked(TID, raw as u64, classes(&[CLASS_CTL])),
        op_masked(TID, raw as u64, classes(&[CLASS_READ])),
    );
    // The handlers' own answers for a call with no buffer (`Invalid`, as in
    // `send_and_connect_need_write_and_recv_needs_read`): the op ran.
    assert_eq!(super::sys_send_typed(net, 0, 4), Status::Invalid.to_syscall_ret());
    assert_eq!(super::sys_connect_typed(net, 0, 24, u64::MAX), Status::Invalid.to_syscall_ret());
    assert_eq!(super::sys_recv_typed(net, 0, 4), Status::Invalid.to_syscall_ret());
    for h in [ctl, rd] {
        assert_eq!(super::sys_send_typed(h, 0, 4), denied);
        assert_eq!(super::sys_connect_typed(h, 0, 24, u64::MAX), denied);
        assert_eq!(super::sys_recv_typed(h, 0, 4), denied);
        assert_eq!(super::sys_bind_typed(h, 0, 24), denied);
        assert_eq!(super::sys_mcast_join_typed(h, 0), denied);
        assert_eq!(super::sys_mcast_leave_typed(h, 0), denied);
    }
    assert_ne!(super::sys_bind_typed(net, 0, 24), denied);
    // A close asks no class.
    for h in [net, rd, ctl] {
        assert_eq!(super::sys_close_typed(h), 0);
        assert_eq!(azos_net::socket_owner(fd), Some(TID), "other handles name it");
    }
    assert_eq!(super::sys_close_typed(raw as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), None, "the last handle left the socket held");
}

/// A copy of a socket that only reads sends nothing, and the socket lives as long as one of the two.
#[test]
fn socket_copy_only_reads() {
    const TID: u32 = 6515;
    let _g = serial();
    let _s = ring3_caller(TID);
    let copy = |h: i64| crate::caps::sys_cap_derive(h as u64, u64::from(CapPerms::READ.bits()), 0, 0, 0);

    let raw = udp_typed();
    let fd = socket_of(TID, raw);
    let (a, b) = (copy(raw), copy(raw));
    assert!(a > 0 && b > 0 && socket_of(TID, a) == fd);
    assert_eq!(super::sys_send_typed(a as u64, 0, 4), err(Status::CapPerms));
    assert_eq!(super::sys_recv_typed(a as u64, 0, 4), Status::Invalid.to_syscall_ret(), "the receive's own answer for no buffer");
    assert_eq!(super::sys_close_typed(b as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), Some(TID), "a copy closed");
    assert_eq!(super::sys_close_typed(raw as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), Some(TID), "the copy still names it");
    assert_eq!(super::sys_close_typed(a as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), None);
}

/// **A copy past its deadline closes**, and the socket with it when it is the last handle: a socket nobody can use nor close would take a
/// place for good. So does the close a drop makes.
///
/// **Canary (mutants `lapsed-handle-keeps-the-socket`, `close-asks-a-class`).** The socket stays open.
#[test]
fn lapsed_socket_copy_closes() {
    const TID: u32 = 6523;
    let _g = serial();
    let _s = ring3_caller(TID);
    for dropped in [false, true] {
        azos_caps::cap::set_clock(|| 1);
        let raw = udp_typed();
        let fd = socket_of(TID, raw);
        let own = table_handle(TID, raw as u64);
        let copy = azos_caps::cap_store::derive_copy(TID, own, CapPerms::READ, 100, &azos_caps::cap::Caveats::NONE, None);
        let copy = copy.expect("a copy").user_word(TID);
        assert_eq!(super::sys_close_typed(raw as u64), 0);
        assert_eq!(azos_net::socket_owner(fd), Some(TID), "the copy still reads it");
        azos_caps::cap::set_clock(|| 200);
        assert_eq!(super::sys_recv_typed(copy, 0, 4), err(Status::CapStale));
        if dropped {
            crate::caps::close_unnamed(copy);
        } else {
            assert_eq!(super::sys_close_typed(copy), 0);
        }
        assert_eq!(azos_net::socket_owner(fd), None);
        assert_eq!(super::sys_close_typed(copy), err(Status::CapStale));
    }
    azos_caps::cap::set_clock(|| 1);
}

// ── Real-time callers ─────────────────────────────────────────────────────

/// Clears the real-time mark, the guarantee and the denial bound on the way out.
struct Realtime(u32);

impl Realtime {
    fn on(tid: u32) -> Self {
        super::__cap_deny_limiter_clear_for_tests();
        azos_sched::shim_set_realtime(tid, true);
        Realtime(tid)
    }

    fn guaranteed(tid: u32) -> Self {
        azos_sched::shim_set_guarantee(tid, true);
        Self::on(tid)
    }
}

impl Drop for Realtime {
    fn drop(&mut self) {
        azos_sched::shim_set_realtime(self.0, false);
        azos_sched::shim_set_guarantee(self.0, false);
        super::__cap_deny_limiter_clear_for_tests();
    }
}

/// `cap-denial` records of a real-time socket wait written for `tid`.
fn rt_socket_records(tid: u32) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::CapDenial as u8 && r.subject == tid && r.n[1] == azos_decision::numbers::DenialWhy::RealtimeSocketWait.code() {
            v.push(*r);
        }
    });
    v
}

/// **A real-time task, with or without a guarantee, creates sockets and runs
/// every op of the table to the handler's own answer; none leaves a record.**
///
/// **Mutations.** Refuse a real-time caller in `sys_socket_bound` or
/// `socket_fd_for` (`rt-socket-open-canary`): the first create or the `NODE_*`
/// rows read `RtProxy`. Record at every op instead of at a wait: the count goes
/// red.
#[test]
fn rt_socket_ops_are_open() {
    const TID: u32 = 6520;
    let _g = serial();
    let _s = ring3_caller(TID);
    let raw = udp_typed();
    assert!(raw >= 0, "a task that is not real-time creates a socket");
    let h = raw as u64;
    let fd = socket_of(TID, raw);
    let before = rt_socket_records(TID).len();
    for guaranteed in [false, true] {
        let _rt = if guaranteed { Realtime::guaranteed(TID) } else { Realtime::on(TID) };
        let refused = err(Status::RtProxy);
        let second = udp_typed();
        assert!(second >= 0, "create, guaranteed={guaranteed}");
        assert!(udp_plain() >= 0, "create plain, guaranteed={guaranteed}");
        let answers = [
            ("bind", super::sys_bind_typed(h, 0, 24)),
            ("connect", super::sys_connect_typed(h, 0, 24, u64::MAX)),
            ("send", super::sys_send_typed(h, 0, 4)),
            ("sendto", super::sys_sendto_typed(h, 0, 4, 0)),
            ("recv", super::sys_recv_typed(h, 0, 4)),
            ("recvfrom", super::sys_recvfrom_typed(h, 0, 4, 0)),
            ("listen", super::sys_listen_typed(h)),
            ("accept", super::sys_accept_typed(h)),
            ("mcast join", super::sys_mcast_join_typed(h, 0)),
            ("mcast leave", super::sys_mcast_leave_typed(h, 0)),
        ];
        for (op, got) in answers {
            assert_ne!(got, refused, "{op}, guaranteed={guaranteed}");
        }
        assert_eq!(super::sys_send_typed(h, 0, 4), Status::Invalid.to_syscall_ret(), "the send's own answer for no buffer");
        assert_eq!(super::sys_recv_typed(h, 0, 4), Status::Invalid.to_syscall_ret(), "the receive's own answer for no buffer");
    }
    assert_eq!(rt_socket_records(TID).len(), before, "an op that did not wait left a record");
    let _rt = Realtime::on(TID);
    assert_eq!(super::sys_close_typed(h), 0, "a real-time task may close its socket");
    assert_eq!(azos_net::socket_owner(fd), None);
}

/// **A task with a guarantee that waits on a socket leaves one `cap-denial`
/// record naming the wait, whatever the number of waits in the call; the wait
/// itself runs every time. A real-time task with no guarantee, and a task with
/// neither, leave none.**
///
/// **Mutations.** Return early from `note_socket_wait` for every task
/// (`rt-socket-wait-unrecorded-canary`): the guaranteed row goes red. Drop the
/// guarantee test: the two control rows go red. Note on every wait instead of
/// the first: the count of three goes red. Skip the wait in `noting_wait`: the
/// wait count goes red.
#[test]
fn guaranteed_socket_wait_recorded_once() {
    const TID: u32 = 6522;
    let _g = serial();
    let _s = ring3_caller(TID);
    let before = rt_socket_records(TID).len();
    let mut waits = 0;
    {
        let _rt = Realtime::guaranteed(TID);
        let mut wait = crate::rt_socket::noting_wait(|| waits += 1);
        for _ in 0..3 {
            wait();
        }
        drop(wait);
        let recs = rt_socket_records(TID);
        assert_eq!(recs.len() - before, 1, "one record for the call");
        let r = recs.last().unwrap();
        assert_eq!((r.verdict, r.n[0]), (azos_decision::Verdict::Deny as u8, u64::from(ty::SOCKET.denial_code())));
    }
    assert_eq!(waits, 3, "the wait ran every time");
    let after = rt_socket_records(TID).len();
    crate::rt_socket::noting_wait(|| ())();
    {
        let _rt = Realtime::on(TID);
        crate::rt_socket::noting_wait(|| ())();
    }
    assert_eq!(rt_socket_records(TID).len(), after, "a task without a guarantee left a record");
}

/// **A guaranteed task's wait records are bounded per window like its other
/// socket denials: every wait still runs, the records stop at the bound.**
///
/// **Mutation.** Record without asking `admit_denial_record_for`: the count
/// goes past the bound.
#[test]
fn rt_waits_recorded_per_window() {
    const TID: u32 = 6521;
    let _g = serial();
    let _s = ring3_caller(TID);
    let _rt = Realtime::guaranteed(TID);
    super::set_cap_deny_limiter(|| 0, u64::MAX, |_, _| {});
    let bound = azos_limits::CAP_DENIAL_RECORDS_PER_WINDOW as usize;
    let before = rt_socket_records(TID).len();
    let mut waits = 0;
    for _ in 0..bound + 5 {
        crate::rt_socket::noting_wait(|| waits += 1)();
    }
    assert_eq!(waits, bound + 5);
    assert_eq!(rt_socket_records(TID).len() - before, bound);
}
