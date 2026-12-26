// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A socket is bound by whoever holds its capability, and by nobody else. A refusal leaves the socket unbound: `socket_listen_bound` refuses a TCP socket whose stored port is 0.

use super::harness::serial;
use azos_arch_api::PagePerms;

const A: u32 = 31;
const B: u32 = 32;
/// Where the ring-3 `sockaddr_in` lives. Clear of the other guard files.
const ADDR_VA: usize = 0x0073_0000;
/// Never mapped by this file.
const UNMAPPED_VA: usize = 0x0074_0000;

/// Closes every socket A and B own on the way out, panic or not: the socket
/// and TCP tables are process statics the next test would inherit.
struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        for tid in [A, B] {
            azos_net::socket::socket_release_all(tid);
        }
    }
}

/// Ring 3, one user page table for both tasks (the handlers under test read
/// only the address through it), native address for 0.0.0.0:`port` at
/// [`ADDR_VA`].
fn scene(port: u16) -> Scene {
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, ADDR_VA, phys, PagePerms::USER_RW).expect("map");
    let sa = azos_abi::net::SockAddr::v4([0; 4], port).to_bytes();
    unsafe { core::ptr::copy_nonoverlapping(sa.as_ptr(), phys as *mut u8, sa.len()) };
    azos_sched::set_current_user_pt(pt);
    for (tid, slot) in [(A, 52), (B, 53)] {
        ipc_task_pool::shim_bind(tid, slot);
        azos_caps::cap_store::reset(tid);
    }
    Scene
}

/// `tid`'s stream socket: its handle and its number.
fn typed_socket_of(tid: u32) -> (u64, i32) {
    as_task(tid);
    let raw = super::sys_socket_typed(azos_abi::net::SocketKind::TCP4.word(), 0, 0);
    assert!(raw >= 0, "socket_typed for tid {tid} failed: {raw}");
    let fd = super::socket_fd_for(raw as u64, azos_abi::cap::CapPerms::NONE, azos_abi::invoke::NODE_BIND).expect("live");
    (raw as u64, fd as i32)
}

fn as_task(tid: u32) {
    azos_sched::set_current_task_tid(tid);
}

fn tcp_socket_of(tid: u32) -> u64 {
    as_task(tid);
    let fd = super::sys_socket(azos_abi::net::SocketKind::TCP4.word());
    assert!(fd >= 0, "socket() for tid {tid} failed: {fd}");
    assert_eq!(azos_net::socket_owner(fd as i32), Some(tid));
    fd as u64
}

#[test]
fn unheld_socket_is_not_bound() {
    let _g = serial();
    let _s = scene(7101);
    let (word, b_fd) = typed_socket_of(B);
    let stale = azos_abi::error::Status::CapStale.to_syscall_ret();

    for tid in [A, 0] {
        as_task(tid);
        assert!(super::sys_bind_typed(word, ADDR_VA as u64, 24) < 0, "task {tid} bound B's socket with B's own handle word");
    }
    as_task(A);
    assert_eq!(super::sys_bind_typed(word, ADDR_VA as u64, 24), stale);

    as_task(B);
    assert_eq!(azos_net::socket_listen_bound(b_fd), -1, "a refused bind still set the port");
    assert_eq!(super::sys_bind_typed(word, ADDR_VA as u64, 24), 0, "the holder could not bind");
    assert_eq!(azos_net::socket_listen_bound(b_fd), 0, "the holder could not listen once bound");
}

#[test]
fn bind_refuses_a_null_or_unmapped_address_and_stores_nothing() {
    let _g = serial();
    let _s = scene(7102);
    let fd = tcp_socket_of(A);
    assert_eq!(super::sys_bind(fd, 0, 24), azos_abi::error::Status::Invalid.to_syscall_ret(), "null sockaddr");
    assert_eq!(super::sys_bind(fd, UNMAPPED_VA as u64, 24), azos_abi::error::Status::Fault.to_syscall_ret(), "unmapped sockaddr");
    assert_eq!(azos_net::socket_listen_bound(fd as i32), -1, "a refused bind stored a port");
}

#[test]
fn bind_refuses_out_of_range_descriptors() {
    let _g = serial();
    let _s = scene(7103);
    as_task(A);
    let mine = tcp_socket_of(A);
    // The first is another generation of its index.
    for fd in [mine + (1 << azos_net::socket::SOCKET_ID.idx_bits()), u64::MAX] {
        assert_eq!(super::sys_bind(fd, ADDR_VA as u64, 24), -1, "bind fd={fd:#x}");
        assert_eq!(azos_net::socket_listen_bound(fd as i32), -1, "listen fd={fd:#x}");
    }
}
