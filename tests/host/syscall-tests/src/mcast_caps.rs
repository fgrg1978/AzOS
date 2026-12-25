// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Every call is refused before the IGMP table: the first join transmits a Membership Report, and the net shim's send is `todo!()`.

use super::harness::{serial, UserHandle};
use azos_abi::cap::{ty, CapType};
use azos_abi::error::Status;
use azos_caps::cap::targets::{Port, Socket};
use azos_caps::cap::{CapError, CapPerms};
use azos_net::socket::McastError;
use std::sync::Mutex;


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


/// The cap-store pool slot the caller is bound to.
const SLOT: usize = 53;

/// `239.1.2.3` as `a1` carries it: a group the socket layer accepts.
const GROUP: u64 = 0xEF01_0203;
/// `10.0.0.1`: not a group. Refused by the socket layer, after the capability.
const UNICAST: u64 = 0x0A00_0001;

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
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    release_sockets_of(tid);
    azos_sched::set_current_user_pt(0x1000);
    azos_sched::set_current_task_tid(tid);
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_cap_deny_typed_recorder(recorder);
    Scene { tid }
}

fn typed_socket(kind: azos_abi::net::SocketKind) -> i64 {
    super::sys_socket_typed(kind.word(), 0, 0)
}

fn plain_udp() -> i64 {
    super::sys_socket(azos_abi::net::SocketKind::UDP4.word())
}

fn grant(tid: u32, perms: CapPerms, fd: u32) -> u64 {
    azos_caps::cap_store::grant::<Socket>(tid, perms, fd)
        .expect("grant refused")
        .raw()
        .user_word(tid)
}


/// Handle 0 is stale on both calls and recorded as a Socket denial.
#[test]
fn a_forged_handle_is_stale_on_join_and_leave_and_recorded() {
    const TID: u32 = 6601;
    let _g = serial();
    let _s = ring3_caller(TID);

    assert_eq!(super::sys_mcast_join_typed(0, GROUP), err(Status::CapStale));
    assert_eq!(super::sys_mcast_leave_typed(0, GROUP), err(Status::CapStale));
    assert_eq!(seen(), vec![denial(CapError::Stale); 2]);
}

/// A live capability of another kind is refused on both calls, and recorded.
#[test]
fn a_handle_of_another_kind_is_refused_on_both_calls_and_recorded() {
    const TID: u32 = 6602;
    let _g = serial();
    let _s = ring3_caller(TID);

    let port = azos_caps::cap_store::grant::<Port>(TID, CapPerms::RW, 9100).unwrap();
    let port = port.raw().user_word(TID);
    assert_eq!(super::sys_mcast_join_typed(port, GROUP), err(Status::CapKind));
    assert_eq!(super::sys_mcast_leave_typed(port, GROUP), err(Status::CapKind));
    assert_eq!(seen(), vec![denial(CapError::WrongKind); 2]);
}

/// Join needs WRITE; leave needs neither WRITE nor READ. Both directions of
/// both, so a check that became stricter fails as surely as one dropped.
#[test]
fn join_needs_write_and_leave_needs_no_permission() {
    const TID: u32 = 6603;
    let _g = serial();
    let _s = ring3_caller(TID);

    let fd = plain_udp();
    assert!(fd >= 0, "socket failed: {fd}");
    let ro = grant(TID, CapPerms::READ, fd as u32);
    let wo = grant(TID, CapPerms::WRITE, fd as u32);

    assert_eq!(super::sys_mcast_join_typed(ro, UNICAST), err(Status::CapPerms));
    assert_eq!(super::sys_mcast_join_typed(wo, UNICAST), err(Status::Invalid),
               "WRITE did not reach the socket layer");
    assert_eq!(super::sys_mcast_leave_typed(ro, GROUP), err(Status::Invalid),
               "a READ-only capability did not reach the leave");
    assert_eq!(super::sys_mcast_leave_typed(wo, GROUP), err(Status::Invalid),
               "a WRITE-only capability did not reach the leave");
    assert_eq!(seen(), vec![denial(CapError::MissingPerms)]);
}

/// Containment refuses the join and leaves the leave live — giving a
/// membership back is cleanup — and records nothing: the task holds the
/// capability.
#[test]
fn containment_refuses_the_join_and_leaves_the_leave_live() {
    const TID: u32 = 6604;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = typed_socket(azos_abi::net::SocketKind::UDP4);
    assert!(raw >= 0, "socket_typed failed: {raw}");
    azos_caps::cap::degraded_set(true);
    assert_eq!(super::sys_mcast_join_typed(raw as u64, UNICAST), err(Status::Contained));
    assert_eq!(super::sys_mcast_leave_typed(raw as u64, GROUP), err(Status::Invalid),
               "containment reached the leave");
    assert!(seen().is_empty(), "containment recorded as a denial: {:?}", seen());
}

/// A group outside `224.0.0.0/4`, inside `224.0.0.0/24`, or wider than 32
/// bits is refused before the socket is looked at.
///
/// **The socket is the caller's own UDP socket on purpose**, past every check
/// in front of the group's: a group check that were skipped goes on to a
/// join, whose Membership Report transmits through this crate's `todo!()`
/// stand-ins and fails the test with a panic instead of joining.
#[test]
fn groups_outside_the_joinable_range_are_refused_before_the_socket() {
    const TID: u32 = 6605;
    let _g = serial();
    let _s = ring3_caller(TID);

    let fd = plain_udp();
    assert!(fd >= 0, "socket failed: {fd}");
    let cap = grant(TID, CapPerms::RW, fd as u32);
    for (group, what) in [
        (UNICAST, "unicast"),
        (0xFFFF_FFFF, "limited broadcast"),
        (0xDFFF_FFFF, "223.255.255.255"),
        (0xF000_0000, "240.0.0.0"),
        (0xE000_0000, "224.0.0.0"),
        (0xE000_0001, "224.0.0.1, joined implicitly"),
        (0xE000_00FB, "224.0.0.251, link-local control"),
        (0xE000_00FF, "224.0.0.255"),
        ((1u64 << 32) | GROUP, "a group with a 33rd bit"),
    ] {
        assert_eq!(super::sys_mcast_join_typed(cap, group), err(Status::Invalid), "join {what}");
    }
    assert_eq!(super::sys_mcast_leave_typed(cap, (1u64 << 32) | GROUP), err(Status::Invalid),
               "leave of a group with a 33rd bit");
    assert!(seen().is_empty(), "a group refusal recorded as a denial: {:?}", seen());
}

/// The capability is the authority: another task's live socket reaches the socket
/// layer, and a handle whose socket closed is stale before the group is read.
///
/// **Canary** `socket-closed-unnamed-canary`: the closed socket answers the
/// group's own refusal.
#[test]
fn multicast_goes_by_capability() {
    const TID: u32 = 6607;
    const OTHER: u32 = 6608;
    let _g = serial();
    let _other = ring3_caller(OTHER);
    let theirs = plain_udp();
    assert!(theirs >= 0, "socket failed: {theirs}");
    let _s = ring3_caller(TID);

    let held = grant(TID, CapPerms::RW, theirs as u32);
    assert_eq!(super::sys_mcast_join_typed(held, UNICAST), err(Status::Invalid), "join did not reach the socket layer");
    assert_eq!(super::sys_mcast_leave_typed(held, GROUP), err(Status::Invalid), "leave did not reach the socket layer");
    assert!(seen().is_empty(), "{:?}", seen());

    let closed = plain_udp();
    azos_net::socket_close(closed as i32);
    let dangling = grant(TID, CapPerms::RW, closed as u32);
    assert_eq!(super::sys_mcast_join_typed(dangling, UNICAST), err(Status::CapStale), "join on a closed socket");
    assert_eq!(super::sys_mcast_leave_typed(dangling, GROUP), err(Status::CapStale), "leave on a closed socket");
    assert_eq!(seen(), vec![denial(CapError::Stale); 2]);
}

/// A socket that is not UDP is refused with `Invalid` on both calls.
///
/// The refusal happens under the socket lock before IGMP; the test that shows
/// it is not skipped is in `tests/host/net-tests`. What this one pins is the errno
/// the syscall hands back for it.
#[test]
fn a_socket_that_is_not_udp_is_refused_on_both_calls() {
    const TID: u32 = 6606;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = typed_socket(azos_abi::net::SocketKind::TCP4);
    assert!(raw >= 0, "socket_typed(TCP4) failed: {raw}");
    assert_eq!(super::sys_mcast_join_typed(raw as u64, GROUP), err(Status::Invalid));
    assert_eq!(super::sys_mcast_leave_typed(raw as u64, GROUP), err(Status::Invalid));
    assert!(seen().is_empty());
}

/// Every socket-layer refusal maps to the errno `syscall_nr.rs` documents.
/// Exhaustive by construction: the `match` below stops compiling when a
/// variant is added.
#[test]
fn every_multicast_refusal_maps_to_its_documented_errno() {
    let _g = serial();
    for e in [
        McastError::BadSocket,
        McastError::NotUdp,
        McastError::BadGroup,
        McastError::SocketFull,
        McastError::TableFull,
        McastError::NotJoined,
        McastError::Refused,
    ] {
        let want = match e {
            McastError::BadSocket => Status::CapStale,
            McastError::NotUdp | McastError::BadGroup | McastError::NotJoined => Status::Invalid,
            McastError::SocketFull => Status::Quota,
            McastError::TableFull => Status::NoSpace,
            McastError::Refused => Status::Denied,
        };
        assert_eq!(super::errno_for_mcast_err(e), err(want), "{e:?}");
    }
}
