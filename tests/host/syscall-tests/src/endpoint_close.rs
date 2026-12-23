// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A close deletes the slot. The last `READ` of a server ends the role. A close is not a revoke.

use super::harness::{serial, UserHandle};
use azos_abi::cap::{ty, CapPerms};
use azos_abi::error::Status;
use azos_caps::cap::{targets::Endpoint, Cap, CapError};
use azos_ipc::endpoint::{
    endpoint_create_cap, endpoint_dest_for, endpoint_named_cap, endpoint_owner_ref, endpoint_release_all,
    senders_of, EndpointCapError, UNCLAIMED,
};
use std::sync::Mutex;

const SLOT_CLIENT: usize = 40;
const SLOT_SERVER: usize = 41;
const SLOT_HEIR: usize = 42;
const CLIENT: u32 = 6501;
const SERVER: u32 = 6502;
const HEIR: u32 = 6503;

static SEEN: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());

fn recorder(kind_code: u8, reason_code: u32) {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((kind_code, reason_code));
}

/// Only this file's kind. The recorder hook is global.
fn seen() -> Vec<(u8, u32)> {
    let all = SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    all.into_iter().filter(|(kind, _)| *kind == ty::ENDPOINT.denial_code()).collect()
}

fn stale_denial() -> (u8, u32) {
    (ty::ENDPOINT.denial_code(), CapError::Stale.code())
}

fn scene() {
    ipc_task_pool::shim_bind(CLIENT, SLOT_CLIENT);
    ipc_task_pool::shim_bind(SERVER, SLOT_SERVER);
    azos_caps::cap_store::reset(CLIENT);
    azos_caps::cap_store::reset(SERVER);
    azos_caps::cap::senders::set_hooks(azos_ipc::endpoint::sender_delta, azos_ipc::endpoint::flush_notices);
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_cap_deny_typed_recorder(recorder);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    act_as(CLIENT);
}

fn act_as(tid: u32) {
    azos_sched::set_current_task_tid(tid);
}

fn teardown() {
    endpoint_release_all(SERVER);
    azos_caps::cap_store::reset(SERVER);
    azos_caps::cap_store::reset(CLIENT);
}

fn err(e: Status) -> i64 {
    e.to_syscall_ret()
}

fn raw(c: Cap<Endpoint>) -> u64 {
    c.raw().to_wire()
}

fn live(tid: u32, handle: u64) -> bool {
    azos_caps::cap_store::read_table(tid, |t| t.peek_raw(azos_abi::cap::CapHandle::from_wire(handle as u64).expect("a handle")).is_some())
        .unwrap_or(false)
}

fn served(name: &[u8]) -> (u32, Cap<Endpoint>) {
    let server: Cap<Endpoint> = endpoint_named_cap(SERVER, CapPerms::READ, name).expect("server grant");
    let r = azos_caps::cap_store::read_table(SERVER, |t| t.peek_raw(server.raw()).map(|(_, _, r)| r)).flatten().unwrap();
    let call = endpoint_named_cap(CLIENT, CapPerms::WRITE.union(CapPerms::DUP), name).expect("client grant");
    (r, call)
}

/// Canaries. Route the `Endpoint` arm around the delete: the handle stays live. Skip the sender count in `CapTable::clear_at`: the count stays 2.
#[test]
fn closing_a_call_right_deletes_it_and_a_second_close_is_stale() {
    let _g = serial();
    scene();
    let (r, call) = served(b"ec.call");
    let other = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"ec.call").unwrap();
    assert_eq!(senders_of(r), Some(2));

    assert_eq!(sys_close_typed(call.raw().user_word(CLIENT)), 0);
    assert!(!live(CLIENT, raw(call)), "the closed handle is still in the table");
    assert_eq!(senders_of(r), Some(1), "the closed call right is still counted");
    assert_eq!(endpoint_dest_for(CLIENT, call.raw().to_word()), Err(EndpointCapError::Cap(CapError::Stale)));
    assert_eq!(endpoint_dest_for(CLIENT, other.raw().to_word()), Ok(SERVER), "another holder lost its right");
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "closing a call right touched the server");
    assert_eq!(seen(), vec![], "a close was recorded as a denial");

    assert_eq!(sys_close_typed(call.raw().user_word(CLIENT)), err(Status::CapStale));
    assert_eq!(seen(), vec![stale_denial()]);
    assert_eq!(senders_of(r), Some(1), "a second close counted out again");
    teardown();
}

/// Canaries. Close with `revoke_raw`, or build with `delete-revokes-canary`: the sibling copy goes stale.
#[test]
fn closing_a_derived_badged_copy_leaves_its_source_and_its_children() {
    let _g = serial();
    scene();
    let (r, source) = served(b"ec.derive");
    let rights = CapPerms::WRITE.union(CapPerms::DUP);
    let copy = azos_ipc::endpoint::mint_badged(CLIENT, source.raw(), 7, rights).expect("derive");
    let sibling = azos_ipc::endpoint::mint_badged(CLIENT, source.raw(), 9, CapPerms::WRITE).expect("second copy");
    assert_eq!(senders_of(r), Some(3));

    assert_eq!(sys_close_typed(crate::caps::seal_handle(CLIENT, copy)), 0);
    assert!(!live(CLIENT, copy.to_wire()), "the copy is still in the table");
    assert_eq!(senders_of(r), Some(2));
    assert_eq!(endpoint_dest_for(CLIENT, copy.to_word()), Err(EndpointCapError::Cap(CapError::Stale)));
    assert_eq!(endpoint_dest_for(CLIENT, source.raw().to_word()), Ok(SERVER), "the source went with its copy");
    assert_eq!(endpoint_dest_for(CLIENT, sibling.to_word()), Ok(SERVER), "a sibling copy went with it");

    assert_eq!(sys_close_typed(crate::caps::seal_handle(CLIENT, source.raw())), 0);
    assert_eq!(endpoint_dest_for(CLIENT, sibling.to_word()), Ok(SERVER), "a close of the source revoked its copy");
    assert_eq!(sys_close_typed(crate::caps::seal_handle(CLIENT, sibling)), 0);
    assert_eq!(senders_of(r), Some(0));
    assert_eq!(sys_close_typed(crate::caps::seal_handle(CLIENT, copy)), err(Status::CapStale));
    teardown();
}

#[test]
fn a_capability_to_a_dead_servers_endpoint_closes() {
    let _g = serial();
    scene();
    let (_r, call) = served(b"ec.dead");
    endpoint_release_all(SERVER);
    assert_eq!(endpoint_dest_for(CLIENT, call.raw().to_word()), Err(EndpointCapError::Cap(CapError::Stale)));
    assert_eq!(sys_close_typed(call.raw().user_word(CLIENT)), 0);
    assert!(!live(CLIENT, raw(call)));
    teardown();
}

/// Canaries. Delete the slot without `endpoint_orphan_ref`: the owner stays `SERVER`. `RW` is one slot, so the call right goes with the close.
#[test]
fn closing_the_last_serving_grant_of_a_named_endpoint_leaves_it_unclaimed() {
    let _g = serial();
    scene();
    let server: Cap<Endpoint> = endpoint_named_cap(SERVER, CapPerms::RW, b"ec.named").expect("server grant");
    let call = endpoint_named_cap(CLIENT, CapPerms::WRITE, b"ec.named").expect("client grant");
    let r = azos_ipc::endpoint::endpoint_ref_by_name(b"ec.named").unwrap();
    assert_eq!(endpoint_dest_for(CLIENT, call.raw().to_word()), Ok(SERVER));

    act_as(SERVER);
    assert_eq!(sys_close_typed(server.raw().user_word(SERVER)), 0);

    assert!(!live(SERVER, raw(server)));
    assert_eq!(endpoint_owner_ref(r), Ok(UNCLAIMED), "the closed server still serves");
    assert_eq!(endpoint_dest_for(CLIENT, call.raw().to_word()), Err(EndpointCapError::Unserved));
    assert_eq!(seen(), vec![]);
    assert!(endpoint_named_cap(SERVER, CapPerms::READ, b"ec.named").is_some());
    assert_eq!(endpoint_dest_for(CLIENT, call.raw().to_word()), Ok(SERVER));
    teardown();
}

#[test]
fn closing_the_last_serving_grant_of_an_anonymous_endpoint_frees_it() {
    let _g = serial();
    scene();
    let server = endpoint_create_cap(SERVER, CapPerms::RW).expect("create");
    let r = azos_caps::cap_store::read_table(SERVER, |t| t.peek_raw(server.raw()).map(|(_, _, r)| r)).flatten().unwrap();
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER));

    act_as(SERVER);
    assert_eq!(sys_close_typed(server.raw().user_word(SERVER)), 0);

    assert_eq!(endpoint_owner_ref(r), Err(EndpointCapError::Cap(CapError::Stale)), "the endpoint outlived its server's close");
    assert_eq!(sys_close_typed(server.raw().user_word(SERVER)), err(Status::CapStale));
    teardown();
}

/// Canary. Drop the `holds_packed_ref` test in `close_endpoint`: the first close orphans the endpoint.
#[test]
fn a_second_serving_capability_keeps_the_role_until_it_is_the_last() {
    let _g = serial();
    scene();
    let all = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::DUP);
    let first: Cap<Endpoint> = endpoint_named_cap(SERVER, all, b"ec.two").expect("server grant");
    let r = azos_ipc::endpoint::endpoint_ref_by_name(b"ec.two").unwrap();
    let second = azos_ipc::endpoint::mint_badged(SERVER, first.raw(), 5, CapPerms::READ).expect("a serving copy");

    act_as(SERVER);
    assert_eq!(sys_close_typed(first.raw().user_word(SERVER)), 0);
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "the role ended with a serving copy still held");
    assert!(live(SERVER, second.to_wire()), "the copy went with its source");

    assert_eq!(sys_close_typed(second.user_word(SERVER)), 0);
    assert_eq!(endpoint_owner_ref(r), Ok(UNCLAIMED), "the last serving capability closed and the role stayed");
    teardown();
}

/// Canary. Drop the owner test in `endpoint_orphan_ref`: the old server's endpoint is unclaimed by a close it did not make.
#[test]
fn a_read_capability_of_an_endpoint_the_caller_does_not_serve_only_goes() {
    let _g = serial();
    scene();
    ipc_task_pool::shim_bind(HEIR, SLOT_HEIR);
    azos_caps::cap_store::reset(HEIR);
    let _server: Cap<Endpoint> = endpoint_named_cap(SERVER, CapPerms::READ, b"ec.swap").expect("server grant");
    let r = azos_ipc::endpoint::endpoint_ref_by_name(b"ec.swap").unwrap();
    assert_eq!(azos_ipc::endpoint::endpoint_swap_open(SERVER), 1);
    let heir: Cap<Endpoint> = endpoint_named_cap(HEIR, CapPerms::READ, b"ec.swap").expect("successor grant");
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "precondition: the grant claims nothing");

    act_as(HEIR);
    assert_eq!(sys_close_typed(heir.raw().user_word(HEIR)), 0);
    assert!(!live(HEIR, raw(heir)));
    assert_eq!(endpoint_owner_ref(r), Ok(SERVER), "the successor's close unclaimed the old server's endpoint");
    assert_eq!(azos_ipc::endpoint::endpoint_swap_cancel(SERVER), 1);

    let hosted = azos_ipc::endpoint::kernel_endpoint_cap(CLIENT, CapPerms::READ, azos_devif::key::GPIO, 12).expect("grant");
    let host_r = azos_caps::cap_store::read_table(CLIENT, |t| t.peek_raw(hosted.raw()).map(|(_, _, r)| r)).flatten().unwrap();
    act_as(CLIENT);
    assert_eq!(sys_close_typed(hosted.raw().user_word(CLIENT)), 0);
    assert!(!live(CLIENT, raw(hosted)));
    assert!(azos_ipc::endpoint::host_key_of_ref(host_r).is_some(), "the kernel's endpoint went with a close");
    azos_caps::cap_store::reset(HEIR);
    teardown();
}
