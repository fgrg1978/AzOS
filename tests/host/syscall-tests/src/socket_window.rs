// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A handle resolves to a live socket and the operation acts with the table unlocked in between. `GAP_SEAM` runs in that gap: the caller's socket closes and another task's takes its index.
// Accept's gap is the same call as listen's. A waiting connection needs a wire: `tests/host/net-tests/src/socket_generation.rs`.
// Canary `socket-gen-ignored-canary`: every test here acts on the other task's socket.

use super::harness::{serial, UserHandle};
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::net::SocketKind;
use azos_arch_api::PagePerms;
use azos_net::socket::{self, McastError, SockAddr, SOCKET_ID};
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
use std::sync::Mutex;

const A: u32 = 6541;
const B: u32 = 6542;
const C: u32 = 6543;
const SLOT: usize = 52;
const SCRATCH: usize = 0x0075_0000;
const ADDR: u64 = SCRATCH as u64 + 0x100;
const OFF_NODE: u64 = SCRATCH as u64 + 0x200;
const ADDR_LEN: u64 = azos_abi::net::SOCKADDR_LEN as u64;
const ME: [u8; 4] = [10, 0, 2, 15];
const GROUP: [u8; 4] = [239, 1, 2, 3];
const STALE: i64 = Status::CapStale.to_syscall_ret();
const NOTHING_QUEUED: i32 = -(Status::Again as i32);

static OLD: AtomicI32 = AtomicI32::new(-1);
static NEW: AtomicI32 = AtomicI32::new(-1);
static SINK: AtomicI32 = AtomicI32::new(-1);
static MAKE: Mutex<Option<fn() -> i32>> = Mutex::new(None);

fn index(fd: i32) -> u32 {
    SOCKET_ID.idx(fd as u32)
}

fn take_over(fd: i32) {
    if OLD.compare_exchange(fd, -1, SeqCst, SeqCst).is_err() {
        return;
    }
    let make = MAKE.lock().unwrap().take().expect("no maker armed");
    socket::socket_close(fd);
    socket::reuse_index_for_test(fd);
    let new = make();
    assert_eq!(index(new), index(fd), "the other task's socket took the index");
    NEW.store(new, SeqCst);
}

/// One socket of C's bound at [`SINK_PORT`], and the seam in place. Undone on the way out, panic or not.
pub struct Window;

pub const SINK_PORT: u16 = 7820;

impl Window {
    pub fn open() -> Window {
        socket::close_all_for_test();
        azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: ME, mask: [255, 255, 255, 0], ..Default::default() });
        azos_net::shim_arm_net_poll(true);
        socket::GAP_SEAM.set(take_over);
        Window
    }

    /// The next look at whether `old` is open is followed by its close, and by `make` on its index.
    pub fn arm(&self, old: i32, make: fn() -> i32) {
        assert!(old >= 0, "no socket");
        SINK.store(udp(C, SINK_PORT), SeqCst);
        *MAKE.lock().unwrap() = Some(make);
        OLD.store(old, SeqCst);
    }

    /// The socket that took the index.
    pub fn taken(&self) -> i32 {
        assert_eq!(OLD.load(SeqCst), -1, "nobody looked at the socket");
        NEW.load(SeqCst)
    }

    pub fn nothing_reached_the_sink(&self) {
        assert_eq!(socket::socket_recv(SINK.load(SeqCst), &mut [0; 8]), NOTHING_QUEUED, "sent from the other task's socket");
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        socket::GAP_SEAM.clear_for_tests();
        socket::close_all_for_test();
        azos_net::shim_arm_net_poll(false);
        OLD.store(-1, SeqCst);
    }
}

fn made(owner: u32, kind: SocketKind) -> i32 {
    let fd = azos_net::socket_create_owned(kind, owner);
    assert!(fd >= 0, "socket table full");
    fd
}

fn udp(owner: u32, port: u16) -> i32 {
    let fd = made(owner, SocketKind::UDP4);
    assert_eq!(azos_net::socket_bind(fd, &SockAddr::v4([0; 4], port)), 0);
    fd
}

/// B's datagram socket, never bound.
pub fn bare() -> i32 {
    made(B, SocketKind::UDP4)
}

/// B's datagram socket, connected to C's.
pub fn connected() -> i32 {
    let fd = udp(B, 7821);
    assert_eq!(socket::socket_connect(fd, &SockAddr::v4(ME, SINK_PORT), 0), 0);
    fd
}

/// B's datagram socket with C's datagram waiting in it.
pub fn holding() -> i32 {
    let fd = udp(B, 7822);
    assert_eq!(socket::socket_sendto(SINK.load(SeqCst), b"for B", &SockAddr::v4(ME, 7822)), 5);
    fd
}

pub fn still_holding(fd: i32) {
    assert_eq!(azos_net::socket_recv(fd, &mut [0; 8]), 5, "the other task's datagram was taken");
}

fn stream() -> i32 {
    made(B, SocketKind::TCP4)
}

fn bound_stream() -> i32 {
    let fd = stream();
    assert_eq!(azos_net::socket_bind(fd, &SockAddr::v4([0; 4], 7823)), 0);
    fd
}

fn joined() -> i32 {
    let fd = bare();
    assert_eq!(socket::socket_mcast_join(fd, &GROUP), Ok(()));
    fd
}

/// `op` through A's handle to the socket `make` makes, with A in ring 3 and two addresses in its memory.
fn race_on(make: impl FnOnce() -> i32, op: impl FnOnce(u64) -> i64) -> i64 {
    socket::close_all_for_test();
    ipc_task_pool::shim_bind(A, SLOT);
    azos_caps::cap_store::reset(A);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let page = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, page, PagePerms::USER_RW).expect("map");
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(A);
    for (at, ip, port) in [(ADDR, ME, SINK_PORT), (OFF_NODE, [10, 0, 2, 9], 9000)] {
        let to = azos_abi::net::SockAddr::v4(ip, port).to_bytes();
        azos_sched::UserSlice::<u8>::new(at, to.len()).write_from(&to).expect("write");
    }
    let fd = make();
    let cap = azos_caps::cap_store::grant::<azos_caps::cap::targets::Socket>(A, CapPerms::RW, fd as u32).expect("grant");
    op(cap.raw().user_word(A))
}

/// `op` on A's socket of `kind`, while `make`'s takes its index: the answer, and that socket.
fn race(w: &Window, kind: SocketKind, make: fn() -> i32, op: impl FnOnce(u64) -> i64) -> (i64, i32) {
    let answer = race_on(|| {
        let old = made(A, kind);
        w.arm(old, make);
        old
    }, op);
    (answer, w.taken())
}

#[test]
fn window_binds_nothing_else() {
    let _g = serial();
    let w = Window::open();

    let (r, new) = race(&w, SocketKind::TCP4, stream, |h| super::sys_bind_typed(h, ADDR, ADDR_LEN));
    assert_eq!(r, STALE, "bind");
    assert_eq!(azos_net::socket_listen_bound(new), -1, "bind gave the other task's socket a port");

    let (r, new) = race(&w, SocketKind::TCP4, bound_stream, super::sys_listen_typed);
    assert_eq!(r, STALE, "listen");
    assert_eq!(azos_net::socket_listen_bound(new), 0, "listen opened the other task's socket already");

    let (r, new) = race(&w, SocketKind::UDP4, bare, |h| super::sys_connect_typed(h, ADDR, ADDR_LEN, u64::MAX));
    assert_eq!(r, STALE, "connect");
    assert_eq!(azos_net::socket_send(new, b"x"), -1, "connect gave the other task's socket a peer");
}

#[test]
fn window_sends_nothing() {
    let _g = serial();
    let w = Window::open();
    let (r, _) = race(&w, SocketKind::UDP4, connected, |h| super::sys_send_typed(h, SCRATCH as u64, 4));
    assert_eq!(r, STALE, "send");
    w.nothing_reached_the_sink();
    let (r, _) = race(&w, SocketKind::UDP4, connected, |h| super::sys_sendto_typed(h, SCRATCH as u64, 4, ADDR));
    assert_eq!(r, STALE, "sendto");
    w.nothing_reached_the_sink();
}

#[test]
fn window_reads_nothing() {
    let _g = serial();
    let w = Window::open();
    let (r, new) = race(&w, SocketKind::UDP4, holding, |h| super::sys_recv_typed(h, SCRATCH as u64, 64));
    assert_eq!(r, STALE, "recv");
    still_holding(new);
    let (r, new) = race(&w, SocketKind::UDP4, holding, |h| super::sys_recvfrom_typed(h, SCRATCH as u64, 64, ADDR));
    assert_eq!(r, STALE, "recvfrom");
    still_holding(new);
}

#[test]
fn window_keeps_memberships() {
    let _g = serial();
    let w = Window::open();
    let group = u64::from(u32::from_be_bytes(GROUP));
    let (r, new) = race(&w, SocketKind::UDP4, bare, |h| super::sys_mcast_join_typed(h, group));
    assert_eq!(r, STALE, "join");
    assert_eq!(socket::socket_mcast_leave(new, &GROUP), Err(McastError::NotJoined), "the other task's socket joined");
    let (r, new) = race(&w, SocketKind::UDP4, joined, |h| super::sys_mcast_leave_typed(h, group));
    assert_eq!(r, STALE, "leave");
    assert_eq!(socket::socket_mcast_leave(new, &GROUP), Ok(()), "the other task's membership was given back");
}

#[test]
fn window_closes_nothing_else() {
    let _g = serial();
    let w = Window::open();
    let (r, new) = race(&w, SocketKind::UDP4, bare, super::sys_close_typed);
    assert_eq!(r, 0, "the handle is released");
    assert_eq!(azos_net::socket_owner(new), Some(B), "the close took the other task's socket");
}

static ASKED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// A may reach nothing off the node, B everything.
fn gate(tid: u32, _: azos_common::envelope::DestClass, _: u32, _: u16) -> bool {
    ASKED.lock().unwrap().push(tid);
    tid == B
}

/// Between the resolution of the handle and the copy from ring 3, another thread of A's moves the socket to B.
fn move_away(fd: i32) {
    if OLD.compare_exchange(fd, -1, SeqCst, SeqCst).is_ok() {
        assert_eq!(socket::socket_move_owner(fd, A, B), azos_net::OwnerMove::Moved);
    }
}

struct Gate;

impl Drop for Gate {
    fn drop(&mut self) {
        socket::clear_egress_gate_for_test();
    }
}

/// A call may finish on the socket its caller gave away, but never past the caller's own envelope: A does not reach through B what only B may.
/// **Canary** `egress-guest-unasked-canary`: only B is asked, and admits it.
#[test]
fn moved_socket_keeps_callers_envelope() {
    let _g = serial();
    let _w = Window::open();
    let _gate = Gate;
    fn unbound() -> i32 { udp(A, 7824) }
    fn peered() -> i32 {
        let fd = udp(A, 7825);
        assert_eq!(socket::socket_connect(fd, &SockAddr::v4([10, 0, 2, 9], 9000), 0), 0);
        fd
    }
    let calls: [(&str, fn() -> i32, fn(u64) -> i64); 3] = [
        ("sendto", unbound, |h| super::sys_sendto_typed(h, SCRATCH as u64, 4, OFF_NODE)),
        ("send", peered, |h| super::sys_send_typed(h, SCRATCH as u64, 4)),
        ("connect", unbound, |h| super::sys_connect_typed(h, OFF_NODE, ADDR_LEN, u64::MAX)),
    ];
    for (name, make, call) in calls {
        socket::clear_egress_gate_for_test();
        let mut fd = -1;
        let r = race_on(|| {
            fd = make();
            socket::GAP_SEAM.set(move_away);
            socket::set_egress_gate(gate);
            ASKED.lock().unwrap().clear();
            OLD.store(fd, SeqCst);
            fd
        }, call);
        assert_eq!(OLD.load(SeqCst), -1, "{name}: nobody looked at the socket");
        assert_eq!(azos_net::socket_owner(fd), Some(B), "{name}: the move holds");
        assert_eq!(r, i64::from(socket::EGRESS_REFUSED), "{name}");
        assert!(ASKED.lock().unwrap().contains(&A), "{name}: the caller's envelope was not asked");
    }
}
