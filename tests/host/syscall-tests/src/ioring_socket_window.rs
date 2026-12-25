// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The gap of `socket_window.rs`, for a ring's entries: they resolve the handle themselves.

use crate::handlers::socket_window::{bare, connected, holding, still_holding, Window};

const STALE: i32 = Status::CapStale.to_syscall_ret() as i32;

/// Submit `op` on a socket of the owner's while `make`'s takes its index: the answer, and that socket.
fn race(w: &Window, op: u16, make: fn() -> i32, len: u32) -> (i32, i32) {
    azos_net::socket::close_all_for_test();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let old = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    let h = grant::<azos_caps::cap::targets::Socket>(s.tid, CapPerms::RW, old as u32);
    let (param0, param3) = SqEntry::handle_halves(h);
    let to = azos_abi::net::SockAddr::v4([10, 0, 2, 15], crate::handlers::socket_window::SINK_PORT);
    let req = azos_abi::net::ConnectReq::new(to, u64::MAX).to_bytes();
    unsafe { (&mut (*ring).data_buf)[..req.len()].copy_from_slice(&req) };
    w.arm(old, make);
    let (_, c) = unsafe { submit(cap, ring, SqEntry { param3, ..sqe(op, param0.into(), 0, len) }) };
    (done(c).0, w.taken())
}

static ASKED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn gate(tid: u32, _: azos_common::envelope::DestClass, _: u32, _: u16) -> bool {
    ASKED.lock().unwrap().push(tid);
    true
}

struct Gate;

impl Drop for Gate {
    fn drop(&mut self) {
        azos_net::socket::clear_egress_gate_for_test();
    }
}

/// An entry on another task's socket is shown to the envelopes of the socket's owner and of the ring's owner, not to that of the task that runs the pass.
/// **Canary** `ring-caller-unasked-canary`: the ring's owner is not asked.
#[test]
fn ring_entry_asks_ring_owner() {
    const SOCKET_OWNER: u32 = 6561;
    const RUNNER: u32 = 6562;
    let _g = serial();
    let _w = Window::open();
    let _gate = Gate;
    azos_net::socket::set_egress_gate(gate);
    let (s, _pt) = ring3();
    let fd = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, SOCKET_OWNER);
    let h = grant::<azos_caps::cap::targets::Socket>(s.tid, CapPerms::RW, fd as u32);
    let both = [SOCKET_OWNER, s.tid];

    azos_sched::scheduler::shim_set_task_filter(s.tid, Some(SyscallFilter::disabled()));
    azos_sched::set_current_task_tid(RUNNER);
    ASKED.lock().unwrap().clear();
    let peer = azos_abi::net::SockAddr::v4([10, 0, 2, 9], 9000);
    let _ = (KERNEL_IORING_OPS.net_connect)(s.tid, h, &azos_abi::net::ConnectReq::new(peer, u64::MAX));
    assert_eq!(*ASKED.lock().unwrap(), both, "connect");

    // The owner points its socket elsewhere: the next send is news to the ring's owner.
    assert_eq!(azos_net::socket::socket_connect(fd, &azos_net::SockAddr::v4([10, 0, 2, 8], 9000), 0), 0);
    ASKED.lock().unwrap().clear();
    let _ = (KERNEL_IORING_OPS.net_send)(s.tid, h.into(), [b'x'].as_mut_slice().into());
    assert_eq!(*ASKED.lock().unwrap(), [s.tid], "send");
    azos_sched::set_current_task_tid(s.tid);
}

/// **Canary** `socket-gen-ignored-canary`: each entry acts on the other task's socket.
#[test]
fn ring_window_reaches_nothing() {
    let _g = serial();
    let w = Window::open();
    let (r, _) = race(&w, OP_NET_SEND, connected, 4);
    assert_eq!(r, STALE, "send");
    w.nothing_reached_the_sink();

    let (r, new) = race(&w, OP_NET_RECV, holding, 64);
    assert_eq!(r, STALE, "receive");
    still_holding(new);

    let (r, new) = race(&w, OP_NET_CONNECT, bare, azos_abi::net::CONNECT_REQ_LEN as u32);
    assert_eq!(r, STALE, "connect");
    assert_eq!(azos_net::socket_send(new, b"x"), -1, "the other task's socket was given a peer");
}
