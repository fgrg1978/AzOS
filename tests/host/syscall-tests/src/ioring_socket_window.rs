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
    let _ = (KERNEL_IORING_OPS.net_connect)(s.tid, h, &azos_abi::net::ConnectReq::new(peer, u64::MAX), 0);
    assert_eq!(*ASKED.lock().unwrap(), both, "connect");

    // The owner points its socket elsewhere: the next send is news to the ring's owner.
    assert_eq!(azos_net::socket::socket_connect(fd, &azos_net::SockAddr::v4([10, 0, 2, 8], 9000), 0), 0);
    ASKED.lock().unwrap().clear();
    let _ = (KERNEL_IORING_OPS.net_send)(s.tid, h.into(), [b'x'].as_mut_slice().into(), &|| 0);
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

/// A send carries what its owner had read when it published it, also when the poller comes after the owner went on to other work. A send published once the queue ran empty carries only what the owner works on then.
#[test]
fn polled_send_keeps_published_label() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    use azos_net::socket::{self, SockAddr};
    host_needs!(azos_limits::IORING_SQPOLL && label::ENABLED, "CONFIG_IORING_SQPOLL=y+CONFIG_IPC_LABELS=y");
    let _g = serial();
    let _w = Window::open();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    let at = SockAddr::v4([127, 0, 0, 1], 7841);
    let server = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner);
    assert_eq!(azos_net::socket_bind(server, &at), 0);
    let client = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner);
    assert_eq!(socket::socket_connect(client, &at, 0), 0);
    let send = sqe(OP_NET_SEND, grant::<azos_caps::cap::targets::Socket>(owner, CapPerms::RW, client as u32), 0, 4);
    let publish = || unsafe {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = send;
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
    };
    let poll = || {
        azos_sched::set_current_task_tid(POLLER_TID);
        let _ = azos_ipc::io_ring::io_ring_sqpoll_pass(r);
        azos_sched::set_current_task_tid(owner);
    };
    let read = || socket::socket_recv_labeled(server, &mut [0u8; 8]);

    label::enter(owner, LABEL_AGENT);
    publish();
    label::enter(owner, 0);
    publish();
    poll();
    assert_eq!(read(), (4, LABEL_AGENT), "the owner went on to other work and its send came out clean");
    assert_eq!(read(), (4, LABEL_AGENT), "one that may have been published before is not told apart");
    publish();
    poll();
    assert_eq!(read(), (4, 0), "the queue ran empty, and the label stayed");
}

/// A poller receives an agent's datagram for a program that keeps its requests apart, whose other thread is `thread`. What the
/// program's leader, which owns the ring, and that thread hold a request later, and once the leader has read the completion.
fn held_after_poll(thread: u32) -> [(u32, u32); 2] {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    use azos_net::socket::{self, SockAddr};
    let _w = Window::open();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    if thread != 0 {
        azos_sched::group::shim_join_group(thread, owner);
    }
    label::__reset_for_tests();
    label::set_apart(owner, true);
    let at = SockAddr::v4([127, 0, 0, 1], 7845);
    let server = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner);
    assert_eq!(azos_net::socket_bind(server, &at), 0);
    let client = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner);
    assert_eq!(socket::socket_connect(client, &at, 0), 0);
    let to = grant::<azos_caps::cap::targets::Socket>(owner, CapPerms::RW, client as u32);
    let from = grant::<azos_caps::cap::targets::Socket>(owner, CapPerms::RW, server as u32);
    let mut data = *b"ring";
    assert_eq!((KERNEL_IORING_OPS.net_send)(owner, to, data.as_mut_slice().into(), &|| LABEL_AGENT), Ok(4));
    assert_eq!(label::effective(owner), 0, "nothing received yet");
    unsafe {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = sqe(OP_NET_RECV, from, 0, 4);
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
    }
    azos_sched::set_current_task_tid(POLLER_TID);
    let _ = azos_ipc::io_ring::io_ring_sqpoll_pass(r);
    azos_sched::set_current_task_tid(owner);
    let held = || (label::effective(owner), label::effective(thread));
    label::enter(owner, 0);
    label::leave(owner);
    let seen = held();
    unsafe { (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire), Ordering::Release) };
    label::leave(owner);
    let after = held();
    label::__reset_for_tests();
    azos_sched::group::shim_join_group(thread, 0);
    [seen, after]
}

/// The other way: what a poller receives for a program that keeps its requests apart is on the program through the
/// requests that follow, until it has read the completion. Mutant `ring-receive-unlabelled`.
#[test]
fn polled_receive_labelled_until_read() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    host_needs!(azos_limits::IORING_SQPOLL && azos_ipc::endpoint::label::ENABLED, "CONFIG_IORING_SQPOLL=y+CONFIG_IPC_LABELS=y");
    let _g = serial();
    assert_eq!(held_after_poll(0), [(LABEL_AGENT, 0), (0, 0)], "held until read, and no longer");
}

/// Any thread of the program may read the window: each holds the label, and keeps it when the ring's owner lets go.
/// Mutant `ring-receive-marks-owner-alone`.
#[test]
fn polled_receive_marks_every_thread() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    host_needs!(azos_limits::IORING_SQPOLL && azos_ipc::endpoint::label::ENABLED && !azos_limits::IPC_LABELS_PER_THREAD, "CONFIG_IORING_SQPOLL=y+CONFIG_IPC_LABELS=y+CONFIG_IPC_LABELS_PER_THREAD=n");
    const THREAD: u32 = 0x7c1f_0004;
    let _g = serial();
    let _thread = call_label::bound(THREAD, SLOT + 2);
    assert_eq!(held_after_poll(THREAD), [(LABEL_AGENT, LABEL_AGENT), (0, LABEL_AGENT)]);
}

/// `(label, level)` the egress gate finds behind each destination it is asked about.
static BEHIND: Mutex<Vec<(u32, u8)>> = Mutex::new(Vec::new());

fn label_gate(tid: u32, _: azos_common::envelope::DestClass, _: u32, _: u16) -> bool {
    let p = azos_ipc::endpoint::label::provenance_of(tid);
    BEHIND.lock().unwrap().push(p);
    p.1 == 0
}

fn label_level(tid: u32) -> u8 {
    azos_ipc::endpoint::label::provenance_of(tid).1
}

struct LabelGate;

impl Drop for LabelGate {
    fn drop(&mut self) {
        azos_net::socket::clear_egress_gate_for_test();
        azos_net::socket::clear_egress_level_probe_for_test();
        azos_ipc::endpoint::label::__reset_for_tests();
    }
}

/// A connect and a send ordered while the owner served an agent leave only where the agent's envelope lets them, also when
/// the poller comes after the owner went on to other work.
/// **Mutants** `ring-connect-label-late`, `ring-connect-unlabelled`, `ring-send-envelope-now`.
#[test]
fn polled_traffic_keeps_agent_envelope() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    host_needs!(azos_limits::IORING_SQPOLL && label::ENABLED, "CONFIG_IORING_SQPOLL=y+CONFIG_IPC_LABELS=y");
    const DENIED: i32 = Status::Denied.to_syscall_ret() as i32;
    let _g = serial();
    let _w = Window::open();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    let _poller = super::call_label::bound(POLLER_TID, SLOT + 1);
    label::__reset_for_tests();
    label::set_envelope(3, label::LEVEL_MAX);
    azos_net::socket::set_egress_gate(label_gate);
    azos_net::socket::set_egress_level_probe(label_level);
    let _gate = LabelGate;
    let fd = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, owner);
    let h = grant::<azos_caps::cap::targets::Socket>(owner, CapPerms::RW, fd as u32);
    let peer = azos_abi::net::SockAddr::v4([10, 0, 2, 9], 9000);
    let req = azos_abi::net::ConnectReq::new(peer, u64::MAX).to_bytes();
    unsafe { (&mut (*ring).data_buf)[..req.len()].copy_from_slice(&req) };
    let connect = sqe(OP_NET_CONNECT, h, 0, req.len() as u32);
    let ordered = |served: u32, e: SqEntry| unsafe {
        BEHIND.lock().unwrap().clear();
        label::enter(owner, served);
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = e;
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        label::enter(owner, 0);
        let cq = (*ring).cq_tail.load(Ordering::Acquire);
        azos_sched::set_current_task_tid(POLLER_TID);
        let _ = azos_ipc::io_ring::io_ring_sqpoll_pass(r);
        azos_sched::set_current_task_tid(owner);
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), cq.wrapping_add(1), "the entry did not end");
        (*ring).cq_head.store(cq.wrapping_add(1), Ordering::Release);
        ((*ring).cq_entries[cq as usize % RING_CQ_SIZE].result, BEHIND.lock().unwrap().clone())
    };
    let agent = vec![(LABEL_AGENT, label::LEVEL_MAX)];

    assert_eq!(ordered(LABEL_AGENT, connect), (DENIED, agent.clone()), "connect");
    assert_eq!(ordered(0, connect), (0, vec![(0, 0)]), "the owner's own connect");
    assert_eq!(ordered(LABEL_AGENT, sqe(OP_NET_SEND, h, 0, 4)), (DENIED, agent), "send");
}
