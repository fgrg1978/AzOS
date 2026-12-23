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

/// HOLDER's handle to socket `fd`.
fn hold(fd: i32) -> u64 {
    azos_caps::cap_store::grant::<azos_caps::cap::targets::Socket>(HOLDER, CapPerms::RW, fd as u32)
        .expect("grant")
        .raw()
        .user_word(HOLDER)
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
    assert_eq!(super::sys_bind_typed(h, 0, ADDR_LEN), -1, "the call's own refusal, not the handle's");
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
