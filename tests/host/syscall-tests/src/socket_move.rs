// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The claim hook moves the owner with the capability. Stamp rules live in `tests/host/net-tests`.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::error::Status;
use azos_caps::cap::targets::Socket;
use azos_caps::cap::{CapError, CapPerms};
use azos_caps::cap_store::{self, CapXfer};

const A: u32 = 6531;
const B: u32 = 6532;
const C: u32 = 6533;

struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        cap_store::__clear_move_claim_hook_for_tests();
        cap_store::__clear_end_hook_for_tests();
        for tid in [A, B, C] {
            release_sockets_of(tid);
            cap_store::reset(tid);
            azos_sched::shim_set_exiting(tid, false);
            azos_sched::shim_unbind_domain(tid);
        }
        azos_sched::set_current_user_pt(0);
    }
}

fn release_sockets_of(tid: u32) {
    azos_net::socket::socket_release_all(tid);
}

fn scene() -> Scene {
    for (tid, slot) in [(A, 52), (B, 53), (C, 54)] {
        ipc_task_pool::shim_bind(tid, slot);
        cap_store::reset(tid);
        release_sockets_of(tid);
    }
    azos_sched::set_current_proc_tid(0);
    azos_sched::set_current_user_pt(0x1000);
    cap_store::set_move_claim_hook(super::socket_move_claim);
    Scene
}

fn as_task(tid: u32) {
    azos_sched::set_current_task_tid(tid);
}

/// A UDP socket `tid` creates: its handle and its index.
fn socket_of(tid: u32) -> (azos_abi::cap::HandleWord, i32) {
    as_task(tid);
    let raw = super::sys_socket_typed(azos_abi::net::SocketKind::UDP4.word(), 0, 0);
    assert!(raw >= 0, "socket_typed returned {raw}");
    let cap = azos_caps::cap::Cap::<Socket>::from_raw(table_handle(tid, raw as u64));
    let fd = cap_store::with_table(tid, |t| t.get(cap, CapPerms::NONE)).expect("no table").expect("not live");
    (raw as azos_abi::cap::HandleWord, fd as i32)
}

/// Send `raw` from `from` to `to` as a message does; the receiver's handle.
fn send(from: u32, to: u32, raw: azos_abi::cap::HandleWord, dup: bool) -> Result<azos_abi::cap::HandleWord, CapError> {
    let x = [CapXfer::new(table_handle(from, raw as u64), dup)];
    cap_store::check_message_caps(from, &x, false)?;
    let mut out = [azos_abi::cap::CAP_NULL];
    cap_store::move_caps(from, to, &x, false, &mut out)?;
    Ok(out[0].user_word(to) as usize)
}

fn grant(tid: u32, perms: CapPerms, fd: i32) -> azos_abi::cap::HandleWord {
    cap_store::grant::<Socket>(tid, perms, fd as u32).expect("cap table full").raw().user_word(tid) as usize
}

/// **Canary** `socket-move-no-restamp-canary`: the stamp stays A's.
#[test]
fn moved_socket_serves_its_receiver() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    let got = send(A, B, raw, false).expect("move");
    assert_eq!(azos_net::socket_owner(fd), Some(B), "the stamp did not follow the move");
    as_task(B);
    assert_eq!(super::sys_close_typed(got as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), None, "the receiver's close left the socket open");
}

/// A sweep asks whose the socket is: its new holder's Domain, and no longer the sender's.
///
/// **Canary (mutant `any-domain-owns-a-socket`).** The sender's sweep closes it.
#[test]
fn moved_socket_is_its_receivers() {
    let _g = serial();
    let _s = scene();
    azos_sched::shim_bind_domain(A, 0x6531);
    azos_sched::shim_bind_domain(B, 0x6532);
    let (raw, fd) = socket_of(A);
    let owns = |tid| (crate::ending::END.owns)(fd as u32, azos_sched::domain_of_tid(tid));
    assert_eq!((owns(A), owns(B)), (true, false));
    send(A, B, raw, false).expect("move");
    assert_eq!((owns(A), owns(B)), (false, true));
}

/// **Canary** `socket-move-no-restamp-canary`: A's exit closes B's socket.
#[test]
fn moved_socket_leaves_its_sender() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    send(A, B, raw, false).expect("move");
    let leftover = grant(A, CapPerms::RW, fd);
    as_task(A);
    assert_eq!(super::sys_close_typed(raw as u64), Status::CapStale.to_syscall_ret());
    assert_eq!(super::sys_close_typed(leftover as u64), 0, "the leftover handle is released");
    release_sockets_of(A);
    assert_eq!(azos_net::socket_owner(fd), Some(B), "the sender closed the receiver's socket");
}

#[test]
fn undone_move_returns_the_socket() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    let x = [CapXfer::new(table_handle(A, raw as u64), false)];
    let got = send(A, B, raw, false).expect("move");
    assert_eq!(cap_store::undo_move_caps(A, B, &x, &[table_handle(B, got as u64)], &mut [azos_abi::cap::CAP_NULL]), 0, "the sender lost it");
    assert_eq!(azos_net::socket_owner(fd), Some(A), "the stamp did not come back");
    let back = azos_caps::cap_store::with_table(A, |t| t.lookup(azos_abi::cap::ty::SOCKET, azos_net::socket::SOCKET_ID.idx(fd as u32))).flatten();
    let back = back.expect("no handle came back").user_word(A) as usize;
    as_task(A);
    assert_eq!(super::sys_close_typed((back) as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), None, "the sender's close left the socket open");
}

/// A socket whose sender has no room for its handle again is closed, not left open with a task that has no name for it.
///
/// **Mutant** `lost-socket-stays-open`.
#[test]
fn lost_socket_is_closed() {
    let _g = serial();
    let _s = scene();
    cap_store::set_end_hook(&crate::ending::END);
    azos_sched::shim_bind_domain(B, cap_store::domain_key_of(B));
    let (raw, fd) = socket_of(A);
    let x = [CapXfer::new(table_handle(A, raw as u64), false)];
    let got = send(A, B, raw, false).expect("move");
    let free = cap_store::with_table(A, |t| t.free_slots()).unwrap();
    for i in 0..free {
        cap_store::grant::<azos_caps::cap::targets::File>(A, CapPerms::RW, 5000 + i as u32).unwrap();
    }
    let lost = cap_store::undo_move_caps(A, B, &x, &[table_handle(B, got as u64)], &mut [azos_abi::cap::CAP_NULL]);
    assert_eq!((lost, azos_net::socket_owner(fd), cap_store::occupied(B)), (1, None, 0));
}

#[test]
fn moved_stale_handle_takes_nothing() {
    let _g = serial();
    let _s = scene();
    let (_, fd) = socket_of(A);
    let stale = grant(B, CapPerms::RW_DELEGATE, fd);
    let got = send(B, C, stale, false).expect("move");
    assert_eq!(azos_net::socket_owner(fd), Some(A), "a handle alone took A's socket");
    as_task(C);
    assert_eq!(super::sys_close_typed(got as u64), 0);
    assert_eq!(azos_net::socket_owner(fd), Some(A));
}

#[test]
fn socket_copy_is_refused() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    assert_eq!(send(A, B, raw, true), Err(CapError::MissingPerms), "a socket was copied");
    let low = grant(A, CapPerms::RW.union(CapPerms::DUP), fd);
    assert_eq!(send(A, B, low, false), Err(CapError::MissingPerms), "moved without TRANSFER");
    assert_eq!(azos_net::socket_owner(fd), Some(A));
    assert!(held(A, low), "the refusal consumed the sender's handle");
    assert_eq!(cap_store::occupied(B), 0, "the receiver got a handle");
}

/// **Canary** `socket-move-dead-receiver-canary`: the exiting B takes it.
#[test]
fn exiting_receiver_refuses_the_move() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    azos_sched::shim_set_exiting(B, true);
    assert_eq!(send(A, B, raw, false), Err(CapError::Stale), "an exiting receiver took the socket");
    assert_eq!(azos_net::socket_owner(fd), Some(A));
    assert!(held(A, raw), "the sender lost its handle");
    assert_eq!(cap_store::occupied(B), 0, "a handle reached the receiver");
}

/// **Canary** `socket-move-no-recheck-canary`: B takes it.
#[test]
fn receiver_exiting_midway_refuses() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    azos_sched::shim_exit_after_looks(B, 1);
    assert_eq!(send(A, B, raw, false), Err(CapError::Stale), "a receiver that began exiting took the socket");
    assert_eq!(azos_net::socket_owner(fd), Some(A));
    assert!(held(A, raw), "the sender lost its handle");
    assert_eq!(cap_store::occupied(B), 0);
}

/// **Canary** `socket-move-quota-lands-canary`: B gets a handle to A's socket.
#[test]
fn full_receiver_refuses_the_move() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    for _ in 0..azos_net::socket::MAX_SOCKETS_PER_TASK {
        assert!(azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, B) >= 0);
    }
    assert_eq!(send(A, B, raw, false), Err(CapError::NoSpace), "a full receiver took the socket");
    assert_eq!(azos_net::socket_owner(fd), Some(A));
    assert!(held(A, raw), "the sender lost its handle");
    assert_eq!(cap_store::occupied(B), 0, "a handle reached the receiver");
}

fn held(tid: u32, raw: azos_abi::cap::HandleWord) -> bool {
    let cap = azos_caps::cap::Cap::<Socket>::from_raw(table_handle(tid, raw as u64));
    cap_store::with_table(tid, |t| t.get(cap, CapPerms::NONE).is_ok()).unwrap_or(false)
}
