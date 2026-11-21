// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A `Cap<Socket>` moved in a message: the transfer `ipc_v2` makes
// (`check_message_caps`, then `move_caps`) with the kernel's claim hook
// (`socket_move_claim`) installed, so the owner moves with the capability. The
// stamp's own rules (only the owner's socket, the receiver's quotas, the
// egress clearance) are pinned in `tests/host/net-tests`.

use super::harness::serial;
use azos_abi::error::Status;
use azos_caps::cap::targets::Socket;
use azos_caps::cap::{CapError, CapHandle, CapPerms};
use azos_caps::cap_store::{self, CapXfer};

const A: u32 = 6531;
const B: u32 = 6532;
const C: u32 = 6533;

/// The move hook installed and three ring-3 tasks with empty tables; every
/// socket they own is closed and the hook removed on the way out.
struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        cap_store::__clear_move_claim_hook_for_tests();
        for tid in [A, B, C] {
            release_sockets_of(tid);
            cap_store::reset(tid);
            azos_sched::shim_set_exiting(tid, false);
        }
        azos_sched::set_current_user_pt(0);
    }
}

fn release_sockets_of(tid: u32) {
    for fd in 0..azos_net::MAX_SOCKETS as i32 {
        if azos_net::socket_owner(fd) == Some(tid) {
            azos_net::socket_close(fd);
        }
    }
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
fn socket_of(tid: u32) -> (u32, i32) {
    as_task(tid);
    let raw = super::sys_socket_typed(azos_abi::net::SocketKind::UDP4.word(), 0, 0);
    assert!(raw >= 0, "socket_typed returned {raw}");
    let cap = azos_caps::cap::Cap::<Socket>::from_raw(CapHandle::from_raw(raw as u32));
    let fd = cap_store::with_table(tid, |t| t.get(cap, CapPerms::NONE)).expect("no table").expect("not live");
    (raw as u32, fd as i32)
}

/// Send `raw` from `from` to `to` as a message does; the receiver's handle.
fn send(from: u32, to: u32, raw: u32, dup: bool) -> Result<u32, CapError> {
    let x = [CapXfer::new(CapHandle::from_raw(raw), dup)];
    cap_store::check_message_caps(from, &x)?;
    let mut out = [CapHandle::from_raw(0)];
    cap_store::move_caps(from, to, &x, false, &mut out)?;
    Ok(out[0].as_raw())
}

fn grant(tid: u32, perms: CapPerms, fd: i32) -> u32 {
    cap_store::grant::<Socket>(tid, perms, fd as u32).expect("cap table full").raw().as_raw()
}

/// The receiver of a moved socket owns it: its access is admitted and its
/// close frees the socket.
///
/// **Canary** `socket-move-no-restamp-canary`: the stamp stays A's.
#[test]
fn moved_socket_serves_its_receiver() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    let got = send(A, B, raw, false).expect("move");
    assert_eq!(azos_net::socket_owner(fd), Some(B), "the stamp did not follow the move");
    as_task(B);
    assert!(super::socket_access_ok(fd as u64), "the receiver was refused its socket");
    assert_eq!(super::sys_close_typed(u64::from(got)), 0);
    assert_eq!(azos_net::socket_owner(fd), None, "the receiver's close left the socket open");
}

/// The sender of a moved socket keeps nothing: its handle is gone, a
/// leftover copy in its table reaches no socket, and its exit sweep leaves
/// the receiver's socket alone.
///
/// **Canary** `socket-move-no-restamp-canary`: A's access is admitted.
#[test]
fn moved_socket_leaves_its_sender() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    let leftover = grant(A, CapPerms::RW, fd);
    send(A, B, raw, false).expect("move");
    as_task(A);
    assert!(!super::socket_access_ok(fd as u64), "the sender still reaches the socket");
    assert_eq!(super::sys_close_typed(u64::from(raw)), Status::CapStale.to_syscall_ret());
    assert_eq!(super::sys_close_typed(u64::from(leftover)), 0, "the leftover handle is released");
    release_sockets_of(A);
    assert_eq!(azos_net::socket_owner(fd), Some(B), "the sender closed the receiver's socket");
}

/// A call that goes nowhere gives a moved socket back (`undo_move_caps`):
/// the stamp returns to the sender with the handle, and the sender's close
/// frees the socket.
#[test]
fn undone_move_returns_the_socket() {
    let _g = serial();
    let _s = scene();
    let (raw, fd) = socket_of(A);
    let x = [CapXfer::new(CapHandle::from_raw(raw), false)];
    let got = send(A, B, raw, false).expect("move");
    assert_eq!(cap_store::undo_move_caps(A, B, &x, &[CapHandle::from_raw(got)]), 0, "the sender lost it");
    assert_eq!(azos_net::socket_owner(fd), Some(A), "the stamp did not come back");
    let back = azos_caps::cap_store::with_table(A, |t| t.lookup(azos_abi::cap::ty::SOCKET, fd as u32)).flatten();
    let back = back.expect("no handle came back").as_raw();
    as_task(A);
    assert_eq!(super::sys_close_typed(u64::from(back)), 0);
    assert_eq!(azos_net::socket_owner(fd), None, "the sender's close left the socket open");
}

/// A handle naming a socket its sender does not own (the index was taken
/// again) moves the handle and nothing else.
#[test]
fn moved_stale_handle_takes_nothing() {
    let _g = serial();
    let _s = scene();
    let (_, fd) = socket_of(A);
    let stale = grant(B, CapPerms::RW_DELEGATE, fd);
    let got = send(B, C, stale, false).expect("move");
    assert_eq!(azos_net::socket_owner(fd), Some(A), "a stale handle took A's socket");
    as_task(C);
    assert!(!super::socket_access_ok(fd as u64));
    assert_eq!(super::sys_close_typed(u64::from(got)), 0);
    assert_eq!(azos_net::socket_owner(fd), Some(A));
}

/// A copy is refused (a socket has one owner), and so is a handle without
/// `TRANSFER`: neither changes the owner, and the refusal leaves the sender
/// its handle.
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

/// A receiver that is exiting refuses the move before anything changes: the
/// sender keeps its handle and its socket, and no handle reaches the receiver.
///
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

/// A receiver that starts exiting while the owner moves (after the first
/// look, before the second) gets nothing: the owner goes back to the sender
/// with its handle.
///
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

/// A receiver at its socket quota refuses the move before anything changes,
/// with `TableFull`'s refusal: the sender keeps its handle and its socket.
///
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

fn held(tid: u32, raw: u32) -> bool {
    let cap = azos_caps::cap::Cap::<Socket>::from_raw(CapHandle::from_raw(raw));
    cap_store::with_table(tid, |t| t.get(cap, CapPerms::NONE).is_ok()).unwrap_or(false)
}
