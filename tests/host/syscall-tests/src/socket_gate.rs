// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Who may use a socket: whoever holds its capability, while the socket is open. The egress envelopes of its owner and of its user both hold.
use super::harness::{serial, UserHandle};
use azos_abi::cap::{ty, CapPerms};
use azos_abi::error::Status;
use azos_abi::net::SocketKind;
use azos_arch_api::PagePerms;
use azos_caps::cap::CapError;
use azos_common::envelope::DestClass;
use azos_net::socket::{self, SockAddr};
use std::sync::Mutex;

const OWNER: u32 = 6551;
const HOLDER: u32 = 6552;
const SCRATCH: usize = 0x0076_0000;
const DATA: u64 = SCRATCH as u64;
const ADDR: u64 = SCRATCH as u64 + 0x100;
const ADDR_LEN: u64 = azos_abi::net::SOCKADDR_LEN as u64;
const ME: [u8; 4] = [10, 0, 2, 15];
const PEER: [u8; 4] = [10, 0, 2, 9];

static SEEN: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());
static ASKED: Mutex<Vec<u32>> = Mutex::new(Vec::new());
static REFUSED: Mutex<u32> = Mutex::new(0);

fn recorder(kind: u8, reason: u32) {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((kind, reason));
}

fn gate(tid: u32, _class: DestClass, _dest: u32, _port: u16) -> bool {
    ASKED.lock().unwrap().push(tid);
    tid != *REFUSED.lock().unwrap()
}

struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        socket::clear_egress_gate_for_test();
        socket::close_all_for_test();
        azos_net::shim_arm_net_poll(false);
    }
}

/// HOLDER in ring 3, with one readable and writable page and [`PEER`]'s address in it.
fn scene() -> Scene {
    socket::close_all_for_test();
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: ME, mask: [255, 255, 255, 0], ..Default::default() });
    azos_net::shim_arm_net_poll(true);
    ipc_task_pool::shim_bind(HOLDER, 52);
    azos_caps::cap_store::reset(HOLDER);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let page = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, page, PagePerms::USER_RW).expect("map");
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(HOLDER);
    let to = azos_abi::net::SockAddr::v4(PEER, 9000).to_bytes();
    azos_sched::UserSlice::<u8>::new(ADDR, to.len()).write_from(&to).expect("write");
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    ASKED.lock().unwrap().clear();
    *REFUSED.lock().unwrap() = 0;
    super::__cap_deny_limiter_clear_for_tests();
    super::set_cap_deny_typed_recorder(recorder);
    Scene
}

fn made(owner: u32, kind: SocketKind) -> i32 {
    let fd = azos_net::socket_create_owned(kind, owner);
    assert!(fd >= 0, "socket table full");
    fd
}

/// `tid`'s handle to socket `fd`.
fn hold_as(tid: u32, perms: CapPerms, fd: i32) -> u64 {
    azos_caps::cap_store::grant::<azos_caps::cap::targets::Socket>(tid, perms, fd as u32)
        .expect("grant")
        .raw()
        .user_word(tid)
}

/// HOLDER's handle to socket `fd`.
fn hold(fd: i32) -> u64 {
    hold_as(HOLDER, CapPerms::RW, fd)
}

/// **Canary** `socket-closed-unnamed-canary`: each op gives its own refusal.
#[test]
fn closed_socket_is_stale_everywhere() {
    let _g = serial();
    let _s = scene();
    let fd = made(HOLDER, SocketKind::TCP4);
    let h = hold(fd);
    azos_net::socket_close(fd);
    let ops: [(&str, fn(u64) -> i64); 10] = [
        ("bind", |h| super::sys_bind_typed(h, ADDR, ADDR_LEN)),
        ("connect", |h| super::sys_connect_typed(h, ADDR, ADDR_LEN, u64::MAX)),
        ("listen", super::sys_listen_typed),
        ("accept", super::sys_accept_typed),
        ("send", |h| super::sys_send_typed(h, DATA, 4)),
        ("sendto", |h| super::sys_sendto_typed(h, DATA, 4, ADDR)),
        ("recv", |h| super::sys_recv_typed(h, DATA, 4)),
        ("recvfrom", |h| super::sys_recvfrom_typed(h, DATA, 4, ADDR)),
        ("join", |h| super::sys_mcast_join_typed(h, 0xEF01_0203)),
        ("leave", |h| super::sys_mcast_leave_typed(h, 0xEF01_0203)),
    ];
    for (op, call) in ops {
        SEEN.lock().unwrap().clear();
        assert_eq!(call(h), Status::CapStale.to_syscall_ret(), "{op}");
        assert_eq!(*SEEN.lock().unwrap(), [(ty::SOCKET.denial_code(), CapError::Stale.code())], "{op} left no record");
    }
    assert_eq!(super::sys_close_typed(h), 0, "the handle itself is still released");
}

/// **Canary** `socket-guest-closes-canary`: the holder's close ends the owner's socket.
#[test]
fn holder_uses_but_never_closes() {
    let _g = serial();
    let _s = scene();
    let fd = made(OWNER, SocketKind::UDP4);
    let h = hold(fd);
    assert_eq!(super::sys_bind_typed(h, 0, ADDR_LEN), Status::Invalid.to_syscall_ret(), "the call's own refusal, not the handle's");
    assert_eq!(azos_net::socket_bind(fd, &SockAddr::v4([0; 4], 7830)), 0);
    assert_eq!(super::sys_recv_typed(h, DATA, 4), Status::Again.to_syscall_ret(), "nothing queued: the socket was reached");
    assert_eq!(super::sys_close_typed(h), 0);
    assert_eq!(azos_net::socket_owner(fd), Some(OWNER), "the holder's close ended the owner's socket");
    assert_eq!(super::sys_recv_typed(h, DATA, 4), Status::CapStale.to_syscall_ret(), "the handle is gone");
}

/// **Canary** `egress-guest-unasked-canary`: only OWNER is asked, and HOLDER sends past its own envelope.
#[test]
fn both_envelopes_hold() {
    let _g = serial();
    let _s = scene();
    socket::set_egress_gate(gate);
    let fd = made(OWNER, SocketKind::UDP4);
    let h = hold(fd);
    for (refused, who) in [(HOLDER, "the caller"), (OWNER, "the owner")] {
        *REFUSED.lock().unwrap() = refused;
        assert_eq!(super::sys_connect_typed(h, ADDR, ADDR_LEN, u64::MAX), Status::Denied.to_syscall_ret(), "{who}'s envelope was passed by");
    }
    assert_eq!(azos_net::socket_bind(fd, &SockAddr::v4([0; 4], 7831)), 0);
    *REFUSED.lock().unwrap() = HOLDER;
    assert_eq!(super::sys_sendto_typed(h, DATA, 4, ADDR), Status::Denied.to_syscall_ret(), "sendto");
    *REFUSED.lock().unwrap() = 0;
    ASKED.lock().unwrap().clear();
    assert_eq!(super::sys_connect_typed(h, ADDR, ADDR_LEN, u64::MAX), 0);
    assert_eq!(*ASKED.lock().unwrap(), [OWNER, HOLDER]);
}

/// HOLDER is a second thread of OWNER's process: what it sends on the process's socket is held to its own envelope too.
/// **Canary** `egress-thread-unasked-canary`: only the process is asked.
#[test]
fn calling_thread_is_asked() {
    let _g = serial();
    let _s = scene();
    socket::set_egress_gate(gate);
    azos_sched::set_current_proc_tid(OWNER);
    let fd = made(OWNER, SocketKind::UDP4) as u64;
    *REFUSED.lock().unwrap() = HOLDER;
    assert_eq!(super::sys_connect_syscall(fd, ADDR, ADDR_LEN, u64::MAX), Status::Denied.to_syscall_ret(), "the thread's envelope was passed by");
    *REFUSED.lock().unwrap() = 0;
    ASKED.lock().unwrap().clear();
    assert_eq!(super::sys_connect_syscall(fd, ADDR, ADDR_LEN, u64::MAX), 0);
    assert_eq!(*ASKED.lock().unwrap(), [OWNER, HOLDER]);
}

/// A join is refused with `Denied`, before any report, by the caller's envelope or the owner's.
/// **Canary** `mcast-ungated-canary`: nothing is asked, and the join reaches the wire.
#[test]
fn join_asks_both_envelopes() {
    const GROUP: u64 = 0xEF01_0203;
    let _g = serial();
    let _s = scene();
    socket::set_egress_gate(gate);
    let fd = made(OWNER, SocketKind::UDP4);
    let h = hold(fd);
    for (refused, who) in [(HOLDER, "the caller"), (OWNER, "the owner")] {
        *REFUSED.lock().unwrap() = refused;
        ASKED.lock().unwrap().clear();
        assert_eq!(super::sys_mcast_join_typed(h, GROUP), Status::Denied.to_syscall_ret(), "{who}'s envelope was passed by");
        assert!(ASKED.lock().unwrap().contains(&refused), "{who} was not asked");
    }
}

/// A ring 3 caller with no task id is nobody: it owns nothing and uses nothing.
#[test]
fn nameless_task_uses_nothing() {
    let _g = serial();
    let _s = scene();
    let fd = made(OWNER, SocketKind::UDP4) as u64;
    assert!(super::socket_use(fd).is_some());
    assert!(super::socket_use(fd + (1 << 32)).is_none(), "a number cut to 32 bits");
    azos_sched::set_current_task_tid(0);
    assert!(super::socket_use(fd).is_none());
    assert_eq!(super::sys_connect_syscall(fd, ADDR, ADDR_LEN, u64::MAX), -1);
}

struct LabelScene;

impl Drop for LabelScene {
    fn drop(&mut self) {
        azos_ipc::endpoint::label::__reset_for_tests();
        azos_sched::shim_unbind_domains();
    }
}

const READER: u32 = 43;

/// [`scene`] with READER as the caller, in ring 3 and in a Domain, so it has a scope.
fn label_scene() -> (Scene, LabelScene) {
    let s = scene();
    azos_sched::shim_bind_domain(READER, 7);
    ipc_task_pool::shim_bind(READER, 53);
    azos_caps::cap_store::reset(READER);
    azos_sched::set_current_task_tid(READER);
    azos_sched::set_current_proc_tid(0);
    (s, LabelScene)
}

/// A socket READER bound to `port` of this node, and another task's socket that sends to it.
fn bound_pair(port: u16) -> (i32, i32) {
    let fd = made(READER, SocketKind::UDP4);
    assert_eq!(azos_net::socket_bind(fd, &SockAddr::v4(ME, port)), 0);
    (fd, made(OWNER, SocketKind::UDP4))
}

/// A socket read adds its label to the reader's scope. A reader whose row keeps its requests apart starts again from a
/// datagram read off a socket with no peer, but never inside an IPC request, and a connected socket's datagram is an
/// answer to the reader's own question, so it adds.
#[test]
fn socket_read_scopes_reader() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};
    use azos_ipc::endpoint::label;
    let _g = serial();
    let _s = label_scene();
    let (fd, sender) = bound_pair(7840);
    let read = || {
        assert_eq!(socket::socket_sendto(sender, b"data", &SockAddr::v4(ME, 7840)), 4, "a datagram to its own address");
        assert_eq!(super::sys_recv_syscall(fd as u64, DATA, 4, 0), 4);
        label::effective(READER)
    };
    label::enter(READER, LABEL_AGENT);
    assert_eq!(read(), LABEL_AGENT, "a clean datagram lowered the scope of the IPC request being served");
    label::set_apart(READER, true);
    assert_eq!(read(), LABEL_AGENT, "a reader that keeps requests apart lowered an IPC request's scope");
    label::leave(READER);
    label::absorb(READER, LABEL_AGENT);
    assert_eq!(read(), 0, "a reader that keeps requests apart carried one into the next");

    label::absorb(READER, LABEL_AGENT);
    super::socket_read_label(READER, fd, Status::Again.to_syscall_ret() as i32, 0);
    assert_eq!(label::effective(READER), LABEL_AGENT, "an empty queue was taken for a request");
    let asked = made(READER, SocketKind::UDP4);
    assert_eq!(azos_net::socket_bind(asked, &SockAddr::v4(ME, 7841)), 0);
    assert_eq!(socket::socket_connect(asked, &SockAddr::v4(ME, 7841), 0), 0);
    super::socket_read_label(READER, asked, 4, 0);
    assert_eq!(label::effective(READER), LABEL_AGENT, "an answer on a connected socket was taken for a request");
    let stream = made(READER, SocketKind::TCP4);
    super::socket_read_label(READER, stream, 3, LABEL_REMOTE);
    assert_eq!(label::effective(READER), LABEL_AGENT | LABEL_REMOTE, "bytes of a stream replaced the scope");

    label::__reset_for_tests();
    super::socket_read_label(READER, fd, 4, LABEL_REMOTE);
    label::enter(READER, 0);
    label::leave(READER);
    assert_eq!(label::effective(READER), LABEL_REMOTE, "an IPC request washed what the reader took off a socket");
}

/// This node's TCP up at [`ME`]: a connect to it completes before the call returns. Made before [`scene`], so the
/// sockets are closed while it stands.
struct OwnTcp;

impl OwnTcp {
    fn up() -> OwnTcp {
        azos_net::shim_tcp_init([2, 0, 0, 0, 0, 1], ME);
        OwnTcp
    }
}

impl Drop for OwnTcp {
    fn drop(&mut self) {
        azos_net::shim_tcp_init([0; 6], [0; 4]);
    }
}

/// A connection or a datagram a call takes is a request of its own for a reader that keeps them apart. One a ring entry
/// takes is not: a pass may take several before the reader looks at the first.
#[test]
fn ring_entry_never_a_request() {
    use crate::ioring_ops::KERNEL_IORING_OPS;
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    let _g = serial();
    let _tcp = OwnTcp::up();
    let _s = label_scene();
    azos_sched::scheduler::shim_set_task_filter(READER, Some(azos_sched::filter::SyscallFilter::disabled()));
    let hold = |fd: i32| hold_as(READER, CapPerms::READ, fd);
    label::set_apart(READER, true);
    label::absorb(READER, LABEL_AGENT);

    let (fd, sender) = bound_pair(7842);
    assert_eq!(socket::socket_sendto(sender, b"data", &SockAddr::v4(ME, 7842)), 4);
    let mut got = [0u8; 4];
    assert_eq!((KERNEL_IORING_OPS.net_recv)(READER, hold(fd), got.as_mut_slice().into(), &|_| {}), Ok(4));
    assert_eq!(label::effective(READER), LABEL_AGENT, "a ring entry's datagram was taken for a request");

    let listener = made(READER, SocketKind::TCP4);
    assert_eq!(azos_net::socket_bind(listener, &SockAddr::v4(ME, 7843)), 0);
    assert_eq!(azos_net::socket_listen_bound(listener), 0);
    let listener = hold(listener);
    let dial = || {
        let to = socket::WireAddr::V4(SockAddr::v4(ME, 7843));
        let code = socket::socket_connect_start(made(OWNER, SocketKind::TCP4), &to);
        assert!(code >= 0, "a connect to its own address: {code}");
    };
    dial();
    assert!(matches!((KERNEL_IORING_OPS.net_accept)(READER, listener), Some(Ok(_))), "nobody had dialled");
    assert_eq!(label::effective(READER), LABEL_AGENT, "a ring entry's connection was taken for a request");
    dial();
    assert!(super::sys_accept_typed(listener) >= 0, "nobody had dialled");
    assert_eq!(label::effective(READER), 0, "the connection before it was carried into this one");
}

/// A server that takes connections in one thread and serves each in one of its own says `threads_apart`: taking a connection reads
/// nothing, so the listener stays clean, and what one connection's thread reads is on neither the listener nor the next thread.
/// Mutant `accept-reads-label`.
#[test]
fn clean_listener_makes_clean_threads() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    const SERVES: [u32; 2] = [45, 46];
    let _g = serial();
    let _tcp = OwnTcp::up();
    let _s = label_scene();
    for (i, tid) in SERVES.into_iter().enumerate() {
        ipc_task_pool::shim_bind(tid, 55 + i);
        azos_sched::group::shim_join_group(tid, READER);
    }
    label::set_threads_apart(READER, true);
    let listener = made(READER, SocketKind::TCP4);
    assert_eq!(azos_net::socket_bind(listener, &SockAddr::v4(ME, 7844)), 0);
    assert_eq!(azos_net::socket_listen_bound(listener), 0);
    let listener = hold_as(READER, CapPerms::READ, listener);
    for tid in SERVES {
        let to = socket::WireAddr::V4(SockAddr::v4(ME, 7844));
        let code = socket::socket_connect_start(made(OWNER, SocketKind::TCP4), &to);
        assert!(code >= 0, "a connect to its own address: {code}");
        assert!(super::sys_accept_typed(listener) >= 0, "nobody had dialled");
        label::descend(READER, tid);
        assert_eq!((label::effective(READER), label::effective(tid)), (0, 0), "a connection taken marked who took it");
        label::read(tid, LABEL_AGENT);
        assert_eq!((label::effective(READER), label::effective(tid)), (0, LABEL_AGENT));
    }
    for tid in SERVES {
        azos_sched::group::shim_join_group(tid, 0);
        ipc_task_pool::shim_kill(tid);
    }
}

const SIBLING: u32 = 47;
const NEWCOMER: u32 = 50;

/// SIBLING and NEWCOMER are threads of READER's process.
struct Threads;

impl Threads {
    fn join() -> Threads {
        for (tid, slot) in [(SIBLING, 57), (NEWCOMER, 59)] {
            ipc_task_pool::shim_bind(tid, slot);
            azos_caps::cap_store::reset(tid);
            azos_sched::shim_bind_domain(tid, 7);
            azos_sched::group::shim_join_group(tid, READER);
        }
        azos_sched::set_current_proc_tid(READER);
        Threads
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        azos_sched::set_current_proc_tid(0);
        for tid in [SIBLING, NEWCOMER] {
            azos_sched::group::shim_join_group(tid, 0);
            ipc_task_pool::shim_kill(tid);
        }
    }
}

/// `reader` takes a datagram an agent sent. What SIBLING and READER then send is labelled as answered, in that order.
fn sent_after_read(reader: u32, port: u16) -> [u32; 2] {
    use crate::ioring_ops::KERNEL_IORING_OPS;
    use azos_abi::ipc_msg::LABEL_AGENT;
    azos_sched::scheduler::shim_set_task_filter(READER, Some(azos_sched::filter::SyscallFilter::disabled()));
    let at = SockAddr::v4(ME, port);
    let (inbound, sink) = bound_pair(port);
    assert_eq!(azos_net::socket_bind(sink, &SockAddr::v4(ME, port + 1)), 0);
    let agent = made(READER, SocketKind::UDP4);
    assert_eq!(socket::socket_connect(agent, &at, 0), 0);
    let agent = hold_as(READER, CapPerms::WRITE, agent);
    let mut data = *b"data";
    assert_eq!((KERNEL_IORING_OPS.net_send)(READER, agent, data.as_mut_slice().into(), &|| LABEL_AGENT), Ok(4));
    let inbound = hold_as(reader, CapPerms::READ, inbound);
    azos_sched::set_current_task_tid(reader);
    assert_eq!(super::sys_recv_typed(inbound, DATA, 4), 4);

    let out = made(READER, SocketKind::UDP4);
    let to = azos_abi::net::SockAddr::v4(ME, port + 1).to_bytes();
    azos_sched::UserSlice::<u8>::new(ADDR, to.len()).write_from(&to).expect("write");
    [SIBLING, READER].map(|tid| {
        let out = hold_as(tid, CapPerms::WRITE, out);
        azos_sched::set_current_task_tid(tid);
        assert_eq!(super::sys_sendto_typed(out, DATA, 4, ADDR), 4);
        let (n, label) = socket::socket_recv_labeled(sink, &mut [0u8; 8]);
        assert_eq!(n, 4, "sent by thread {tid}");
        label
    })
}

/// The row keeps the threads apart: what one thread reads is on what it sends itself, and not on what another thread of the
/// process sends after it. That stays so through the leader's requests and calls.
/// Mutants `thread-sends-as-process`, `threads-apart-unread`, `threads-apart-dropped-by-reply`, `threads-apart-hidden-by-guard`.
#[test]
fn read_stays_on_its_thread() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};
    use azos_ipc::endpoint::label;
    let _g = serial();
    let _s = label_scene();
    let _t = Threads::join();
    label::set_threads_apart(READER, true);
    assert_eq!(sent_after_read(READER, 7846), [0, LABEL_AGENT]);

    label::__reset_for_tests();
    label::set_threads_apart(READER, true);
    label::enter(READER, 0);
    label::leave(READER);
    label::read(SIBLING, LABEL_AGENT);
    assert_eq!(label::effective(READER), 0, "a reply took what the row says out");
    let call = label::scope(READER, 0);
    label::read(SIBLING, LABEL_REMOTE);
    drop(call);
    assert_eq!(label::effective(READER), 0, "the leader's call hid what the row says");
}

/// Threads share their memory, so what one reads is on what any of them sends from then on, whichever of them read it, and
/// no accept or reply takes it out. Not when the label is `system`, nor to a program of one thread, and with
/// `CONFIG_IPC_LABELS_PER_THREAD` never. Mutants `read-marks-one-thread`, `system-marks-threads`.
#[test]
fn read_marks_every_thread() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE, LABEL_SYSTEM};
    use azos_ipc::endpoint::label;
    const ALONE: u32 = 44;
    let _g = serial();
    let _s = label_scene();
    let _t = Threads::join();
    if azos_limits::IPC_LABELS_PER_THREAD {
        assert_eq!(sent_after_read(READER, 7846), [0, LABEL_AGENT]);
        return;
    }
    ipc_task_pool::shim_bind(ALONE, 54);
    for (reader, port) in [(READER, 7846), (SIBLING, 7848)] {
        label::__reset_for_tests();
        assert_eq!(sent_after_read(reader, port), [LABEL_AGENT; 2], "read by thread {reader}");
    }
    label::enter(NEWCOMER, 0);
    label::leave(NEWCOMER);
    assert_eq!(label::effective(NEWCOMER), LABEL_AGENT, "a request of its own washed what another thread read");
    label::read(SIBLING, LABEL_REMOTE);
    assert_eq!(label::effective(NEWCOMER), LABEL_AGENT | LABEL_REMOTE, "a second kind of label was taken for told");
    label::absorb(SIBLING, LABEL_SYSTEM);
    let alone = label::effective(ALONE);
    ipc_task_pool::shim_kill(ALONE);
    assert_eq!((label::effective(READER), alone), (LABEL_AGENT | LABEL_REMOTE, 0));
}

/// While it lives, SIBLING takes an agent's data each time a page of the caller is copied.
struct ReadsMeanwhile;

impl ReadsMeanwhile {
    fn begin() -> ReadsMeanwhile {
        azos_mm::uaccess::shim_set_hook(Some(|_| azos_ipc::endpoint::label::read(SIBLING, azos_abi::ipc_msg::LABEL_AGENT)));
        ReadsMeanwhile
    }
}

impl Drop for ReadsMeanwhile {
    fn drop(&mut self) {
        azos_mm::uaccess::shim_set_hook(None);
    }
}

/// What another thread reads while a send copies its bytes may be among them, so the send has its label: a datagram, and a step
/// of a stream. Mutants `send-labelled-before-copy`, `stream-labelled-before-copy`.
#[test]
fn send_labelled_after_its_copy() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    host_needs!(!azos_limits::IPC_LABELS_PER_THREAD, "CONFIG_IPC_LABELS_PER_THREAD=n");
    let _g = serial();
    let _tcp = OwnTcp::up();
    let _s = label_scene();
    let _t = Threads::join();
    let (sink, _) = bound_pair(7850);
    let datagram = made(READER, SocketKind::UDP4);
    assert_eq!(socket::socket_connect(datagram, &SockAddr::v4(ME, 7850), 0), 0);
    let listener = made(READER, SocketKind::TCP4);
    assert_eq!(azos_net::socket_bind(listener, &SockAddr::v4(ME, 7851)), 0);
    assert_eq!(azos_net::socket_listen_bound(listener), 0);
    let stream = made(READER, SocketKind::TCP4);
    let code = socket::socket_connect_start(stream, &socket::WireAddr::V4(SockAddr::v4(ME, 7851)));
    assert!(code >= 0, "a connect to its own address: {code}");
    let accepted = socket::socket_accept(listener);
    assert!(accepted >= 0, "nobody had dialled");
    for (from, to) in [(datagram, sink), (stream, accepted)] {
        label::__reset_for_tests();
        let from = hold_as(READER, CapPerms::WRITE, from);
        let sent = {
            let _reads = ReadsMeanwhile::begin();
            super::sys_send_typed(from, DATA, 4)
        };
        assert_eq!(sent, 4);
        assert_eq!(socket::socket_recv_labeled(to, &mut [0u8; 8]), (4, LABEL_AGENT));
    }
}

/// A ring entry's label is asked once its bytes are out of the window: what lands there later is not sent.
/// Mutant `ring-send-labelled-before-copy`.
#[test]
fn ring_send_copies_then_asks() {
    use crate::ioring_ops::KERNEL_IORING_OPS;
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::io_ring::SharedWindow;
    let _g = serial();
    let _s = label_scene();
    azos_sched::scheduler::shim_set_task_filter(READER, Some(azos_sched::filter::SyscallFilter::disabled()));
    let (sink, _) = bound_pair(7852);
    let out = made(READER, SocketKind::UDP4);
    assert_eq!(socket::socket_connect(out, &SockAddr::v4(ME, 7852), 0), 0);
    let out = hold_as(READER, CapPerms::WRITE, out);
    let mut data = *b"then";
    let at = data.as_mut_ptr();
    // SAFETY: `data` outlives both windows, and is reached through them alone while they live.
    let window = || unsafe { SharedWindow::new(at, 4) };
    let label = || {
        window().copy_in(b"late");
        LABEL_AGENT
    };
    assert_eq!((KERNEL_IORING_OPS.net_send)(READER, out, window(), &label), Ok(4));
    let mut got = [0u8; 4];
    assert_eq!(socket::socket_recv_labeled(sink, &mut got), (4, LABEL_AGENT));
    assert_eq!(&got, b"then");
}

/// The fast path asks before it wakes a caller with an answer: yes until the caller's other threads have been told of that kind.
/// Mutant `share-never-settles`.
#[test]
fn answer_is_told_once() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE, LABEL_SYSTEM};
    use azos_ipc::endpoint::label;
    host_needs!(!azos_limits::IPC_LABELS_PER_THREAD, "CONFIG_IPC_LABELS_PER_THREAD=n");
    const ALONE: (u32, usize) = (44, 54);
    let _g = serial();
    let _s = label_scene();
    let _t = Threads::join();
    ipc_task_pool::shim_bind(ALONE.0, ALONE.1);
    let slot = ipc_task_pool::idx_for_tid(SIBLING).expect("bound");
    let asked = [label::untold(slot, LABEL_AGENT), label::untold(slot, LABEL_SYSTEM), label::untold(ALONE.1, LABEL_AGENT)];
    ipc_task_pool::shim_kill(ALONE.0);
    assert_eq!(asked, [true, false, false]);
    label::absorb(SIBLING, LABEL_AGENT);
    assert_eq!((label::untold(slot, LABEL_AGENT), label::untold(slot, LABEL_AGENT | LABEL_REMOTE)), (false, true));
    label::__reset_for_tests();
    label::set_threads_apart(READER, true);
    assert!(!label::untold(slot, LABEL_AGENT), "there is nobody to tell");
}

/// A program that keeps its requests apart, and not its threads: the thread that read lets go at its next request, and the others
/// do not. A second thread that reads the same marks the first, which may have let go of it.
/// Mutant `share-settled-by-apart-reader`.
#[test]
fn request_frees_own_thread() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    host_needs!(!azos_limits::IPC_LABELS_PER_THREAD, "CONFIG_IPC_LABELS_PER_THREAD=n");
    let _g = serial();
    let _s = label_scene();
    let _t = Threads::join();
    let held = || (label::effective(READER), label::effective(SIBLING));
    label::set_apart(READER, true);
    label::request(READER, LABEL_AGENT);
    assert_eq!(held(), (LABEL_AGENT, LABEL_AGENT));
    label::request(READER, 0);
    label::request(SIBLING, 0);
    assert_eq!(held(), (0, LABEL_AGENT), "a request takes out what its own thread read");
    label::request(SIBLING, LABEL_AGENT);
    label::request(READER, 0);
    assert_eq!(held(), (LABEL_AGENT, LABEL_AGENT), "the first thread was taken for one that holds it");
}

/// A thread is in the group before its first label is written, so a read of another thread that lands in between is written over.
/// It starts with it all the same, though its creator holds nothing. Mutant `new-thread-misses-shared`.
#[test]
fn read_reaches_new_thread() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    host_needs!(!azos_limits::IPC_LABELS_PER_THREAD, "CONFIG_IPC_LABELS_PER_THREAD=n");
    let _g = serial();
    let _s = label_scene();
    let _t = Threads::join();
    label::set_apart(READER, true);
    label::request(READER, LABEL_AGENT);
    label::request(READER, 0);
    label::descend(READER, NEWCOMER);
    assert_eq!((label::effective(READER), label::effective(NEWCOMER)), (0, LABEL_AGENT));
}

/// What the row says of threads goes with a fork, whose threads run the same program, and not with an exec.
/// Mutants `threads-apart-fork-drops`, `threads-apart-execs`.
#[test]
fn threads_apart_never_execs() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    host_needs!(!azos_limits::IPC_LABELS_PER_THREAD, "CONFIG_IPC_LABELS_PER_THREAD=n");
    const PARENT: u32 = 44;
    let _g = serial();
    let _s = label_scene();
    let _t = Threads::join();
    ipc_task_pool::shim_bind(PARENT, 54);
    label::set_threads_apart(PARENT, true);
    azos_ipc::endpoint::endpoint_inherit_at_fork(PARENT, READER);
    ipc_task_pool::shim_kill(PARENT);
    label::read(SIBLING, LABEL_AGENT);
    assert_eq!(label::effective(READER), 0, "the copy forgot what the row says");
    let leader = ipc_task_pool::idx_for_tid(READER).expect("bound");
    label::carry(leader, leader);
    label::read(NEWCOMER, LABEL_AGENT);
    assert_eq!(label::effective(READER), LABEL_AGENT, "the new image has a row the old one had");
}

/// A Domain ends and another one's program gets the task slot: it holds nothing of what the first had read, and when a
/// program starts it, only what that program holds.
/// Mutants `dead-domain-labels-stay`, `spawn-adds-to-slot`.
#[test]
fn dead_domains_labels_end() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    const DEAD: u32 = 48;
    const NEXT: u32 = 49;
    let _g = serial();
    let _s = label_scene();
    ipc_task_pool::shim_bind(DEAD, 58);
    azos_sched::shim_bind_domain(DEAD, 8);
    label::read(DEAD, LABEL_AGENT);
    label::set_apart(DEAD, true);
    label::read(DEAD, LABEL_AGENT);
    assert_eq!(label::effective(DEAD), LABEL_AGENT);
    azos_ipc::endpoint::endpoint_release_all(DEAD);
    ipc_task_pool::shim_kill(DEAD);
    ipc_task_pool::shim_bind(NEXT, 58);
    azos_sched::shim_bind_domain(NEXT, 9);
    let left = (label::effective(NEXT), label::apart(NEXT));
    label::read(NEXT, LABEL_AGENT);
    label::descend(READER, NEXT);
    let started = label::effective(NEXT);
    ipc_task_pool::shim_kill(NEXT);
    assert_eq!(left, (0, false), "a new Domain works on what a dead one had read");
    assert_eq!(started, 0, "a started program has what its slot had, not what its starter has");
}

/// Two programs and a datagram inside the node, each program through its own capability: who reads what WRITER sent has
/// read what WRITER had read, sent by a call or by a ring entry. A clean sender marks nobody.
#[test]
fn localhost_carries_thread_label() {
    use crate::ioring_ops::KERNEL_IORING_OPS;
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_ipc::endpoint::label;
    const WRITER: u32 = 44;
    let _g = serial();
    let _s = label_scene();
    azos_sched::shim_bind_domain(WRITER, 8);
    ipc_task_pool::shim_bind(WRITER, 54);
    azos_caps::cap_store::reset(WRITER);
    azos_sched::scheduler::shim_set_task_filter(WRITER, Some(azos_sched::filter::SyscallFilter::disabled()));
    let server = made(READER, SocketKind::UDP4);
    assert_eq!(azos_net::socket_bind(server, &SockAddr::v4(ME, 7844)), 0);
    let server = hold_as(READER, CapPerms::READ, server);
    let client = made(WRITER, SocketKind::UDP4);
    let client = hold_as(WRITER, CapPerms::WRITE, client);
    let to = azos_abi::net::SockAddr::v4(ME, 7844).to_bytes();
    azos_sched::UserSlice::<u8>::new(ADDR, to.len()).write_from(&to).expect("write");
    let read = || {
        azos_sched::set_current_task_tid(READER);
        assert_eq!(super::sys_recv_typed(server, DATA, 4), 4);
        label::effective(READER)
    };
    let send = || {
        azos_sched::set_current_task_tid(WRITER);
        assert_eq!(super::sys_sendto_typed(client, DATA, 4, ADDR), 4);
    };
    send();
    assert_eq!(read(), 0, "a clean datagram marked its reader");
    label::enter(WRITER, LABEL_AGENT);
    send();
    assert_eq!(read(), LABEL_AGENT, "a trip through this node washed the label");

    label::__reset_for_tests();
    label::enter(WRITER, LABEL_AGENT);
    azos_sched::set_current_task_tid(WRITER);
    assert_eq!(super::sys_connect_typed(client, ADDR, ADDR_LEN, u64::MAX), 0);
    azos_sched::set_current_task_tid(READER);
    let mut data = *b"ring";
    assert_eq!((KERNEL_IORING_OPS.net_send)(WRITER, client, data.as_mut_slice().into(), &|| label::effective(WRITER)), Ok(4));
    assert_eq!(read(), LABEL_AGENT, "a ring entry sent its owner's data without the label");
}
