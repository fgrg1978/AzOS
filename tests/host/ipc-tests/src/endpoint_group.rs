// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Who may join and leave the server group of an endpoint. The member table is `ep_queue`'s, tested in `ipc-fast-tests`; the host stands in a small one here.

use crate::cap::{caveat, CapExt, CapPerms, Caveat, Caveats, Warrant};
use crate::cap_store;
use crate::endpoint::{self, GroupError};
use azos_abi::cap::{ty, CapKind};
use azos_abi::invoke::op;

const FOUNDER: u32 = 58;
const WORKER: u32 = 59;
const OUTSIDER: u32 = 60;

const SERVE_CLASS: u8 = 11;
const JOIN: u16 = op(CapKind::Endpoint, SERVE_CLASS, 1);
const LEAVE: u16 = op(CapKind::Endpoint, SERVE_CLASS, 2);

fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    crate::cap::serving::set_hooks(endpoint::serve_gone, endpoint::flush_serve);
    endpoint::__endpoint_reset_for_tests();
    endpoint::__drained_served_for_tests();
    for t in [FOUNDER, WORKER, OUTSIDER] {
        cap_store::reset(t);
    }
    azos_sched::shim_join_domain(WORKER, FOUNDER);
    g
}

fn cap_for(tid: u32, perms: CapPerms, r: u32, mask: Option<u64>) -> usize {
    let caveats = match mask {
        Some(m) => Caveats::NONE.with(Caveat::new(caveat::OP_MASK, m)).unwrap(),
        None => Caveats::NONE,
    };
    cap_store::with_table(tid, |t| t.grant_warranted(ty::ENDPOINT, perms, r, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT }))
        .unwrap()
        .unwrap()
        .to_word()
}

/// The mask a grant gives a server: the serve class beside the shared ones.
const SERVE_MASK: u64 = 0b111_1111 | (1 << SERVE_CLASS);

fn served() -> u32 {
    endpoint::endpoint_create(FOUNDER).unwrap()
}

#[test]
fn join_leave_by_receiving_cap() {
    let _g = setup();
    let r = served();
    let w = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Ok(2));
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Err(GroupError::Member));
    assert_eq!(endpoint::endpoint_leave(WORKER, w, LEAVE), Ok(1));
    assert_eq!(endpoint::endpoint_leave(WORKER, w, LEAVE), Err(GroupError::NotMember));
}

#[test]
fn sending_cap_does_not_join() {
    let _g = setup();
    let r = served();
    let w = cap_for(WORKER, CapPerms::WRITE, r, Some(SERVE_MASK));
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Err(GroupError::Cap(crate::cap::CapError::MissingPerms)));
}

#[test]
fn op_mask_decides_serve_class() {
    let _g = setup();
    let r = served();
    let without = cap_for(WORKER, CapPerms::READ, r, Some(1 << 1));
    assert_eq!(endpoint::endpoint_join(WORKER, without, JOIN), Err(GroupError::Cap(crate::cap::CapError::MissingPerms)));
    let with = cap_for(WORKER, CapPerms::READ, r, Some((1 << 1) | (1 << SERVE_CLASS)));
    assert_eq!(endpoint::endpoint_join(WORKER, with, JOIN), Ok(2));
}

#[test]
fn unmasked_cap_does_not_join() {
    let _g = setup();
    let r = served();
    let w = cap_for(WORKER, CapPerms::RW, r, None);
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Err(GroupError::Cap(crate::cap::CapError::MissingPerms)));
}

#[test]
fn only_the_owners_domain_joins() {
    let _g = setup();
    let r = served();
    let o = cap_for(OUTSIDER, CapPerms::READ, r, Some(SERVE_MASK));
    assert_eq!(endpoint::endpoint_join(OUTSIDER, o, JOIN), Err(GroupError::Domain));
}

#[test]
fn unserved_endpoint_has_no_group() {
    let _g = setup();
    assert!(endpoint::endpoint_declare(b"svc"));
    let r = endpoint::endpoint_ref_by_name(b"svc").unwrap();
    let w = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Err(GroupError::Unserved));
}

#[test]
fn destroyed_endpoint_is_not_joined() {
    let _g = setup();
    let r = served();
    let w = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    endpoint::destroy_ref(r).unwrap();
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Err(GroupError::Cap(crate::cap::CapError::Stale)));
}

#[test]
fn group_is_bounded_by_queue() {
    let _g = setup();
    let r = served();
    let w = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    let o = cap_for(OUTSIDER, CapPerms::READ, r, Some(SERVE_MASK));
    azos_sched::shim_join_domain(OUTSIDER, FOUNDER);
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Ok(2));
    assert_eq!(endpoint::endpoint_join(OUTSIDER, o, JOIN), Ok(3));
    let third = 57;
    cap_store::reset(third);
    azos_sched::shim_join_domain(third, FOUNDER);
    let t = cap_for(third, CapPerms::READ, r, Some(SERVE_MASK));
    assert_eq!(endpoint::endpoint_join(third, t, JOIN), Err(GroupError::Full));
}

#[test]
fn caller_sees_the_group() {
    let _g = setup();
    let r = served();
    let c = cap_for(OUTSIDER, CapPerms::WRITE, r, None);
    assert_eq!(endpoint::endpoint_resolve(OUTSIDER, c).map(|d| d.grouped), Ok(false));
    let w = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    endpoint::endpoint_join(WORKER, w, JOIN).unwrap();
    assert_eq!(endpoint::endpoint_resolve(OUTSIDER, c).map(|d| d.grouped), Ok(true));
    endpoint::endpoint_leave(WORKER, w, LEAVE).unwrap();
    assert_eq!(endpoint::endpoint_resolve(OUTSIDER, c).map(|d| d.grouped), Ok(false));
}

fn joined_group() -> (u32, usize) {
    let r = served();
    let w = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    endpoint::endpoint_join(WORKER, w, JOIN).unwrap();
    (r, w)
}

#[test]
fn founder_exit_keeps_the_endpoint() {
    let _g = setup();
    let (r, _) = joined_group();
    endpoint::endpoint_release_all(FOUNDER);
    assert_eq!(endpoint::endpoint_owner_ref(r), Ok(WORKER));
}

#[test]
fn founder_orphan_keeps_the_endpoint() {
    let _g = setup();
    let (r, _) = joined_group();
    assert_eq!(endpoint::endpoint_orphan_all(FOUNDER), 1);
    assert_eq!(endpoint::endpoint_owner_ref(r), Ok(WORKER));
}

#[test]
fn promoted_alone_no_group() {
    let _g = setup();
    let (r, _) = joined_group();
    let c = cap_for(OUTSIDER, CapPerms::WRITE, r, None);
    endpoint::endpoint_release_all(FOUNDER);
    assert_eq!(endpoint::endpoint_resolve(OUTSIDER, c).map(|d| (d.owner, d.grouped)), Ok((WORKER, false)));
}

#[test]
fn lone_founder_exit_ends() {
    let _g = setup();
    let r = served();
    endpoint::endpoint_release_all(FOUNDER);
    assert!(endpoint::endpoint_owner_ref(r).is_err());
}

#[test]
fn closing_the_founders_read_promotes() {
    let _g = setup();
    let (r, _) = joined_group();
    assert!(endpoint::endpoint_orphan_ref(r, FOUNDER));
    assert_eq!(endpoint::endpoint_owner_ref(r), Ok(WORKER));
}

fn drop_cap(tid: u32, w: usize) {
    let h = azos_abi::cap::CapHandle::from_word(w).expect("a handle word");
    cap_store::with_table(tid, |t| t.delete(crate::cap::Cap::<crate::cap::targets::Endpoint>::from_raw(h)));
}

const REVOKED: i32 = -(azos_abi::error::Status::Revoked as i32);

fn grouped(r: u32) -> bool {
    let c = cap_for(OUTSIDER, CapPerms::WRITE, r, None);
    endpoint::endpoint_resolve(OUTSIDER, c).map(|d| d.grouped).unwrap()
}

#[test]
fn revoked_cap_removes_members() {
    let _g = setup();
    let (r, w) = joined_group();
    assert!(grouped(r));
    drop_cap(WORKER, w);
    assert!(!grouped(r), "the endpoint is no longer grouped");
    assert_eq!(endpoint::__drained_served_for_tests().iter().map(|d| (d.1, d.2)).collect::<Vec<_>>(), [(REVOKED, WORKER)], "what it held ends Revoked");
    assert_eq!(endpoint::endpoint_owner_ref(r), Ok(FOUNDER), "the founder still serves");
}

static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn at(ns: u64) {
    NOW.store(ns, std::sync::atomic::Ordering::SeqCst);
    crate::cap::serving::end_due();
}

fn cap_until(tid: u32, r: u32, end: u64) -> usize {
    let caveats = Caveats::NONE.with(Caveat::new(caveat::OP_MASK, SERVE_MASK)).unwrap();
    let w = Warrant { caveats, expiry_ns: end, ..Warrant::ROOT };
    cap_store::with_table(tid, |t| t.grant_warranted(ty::ENDPOINT, CapPerms::READ, r, CapExt::NONE, w)).unwrap().unwrap().to_word()
}

/// The clock of these tests, before every end; no end of another test is watched.
fn timed() {
    crate::cap::set_clock(|| NOW.load(std::sync::atomic::Ordering::SeqCst));
    at(u64::MAX - 1);
    NOW.store(1, std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn deadline_ends_an_idle_group() {
    use crate::cap::serving::{next_end, time_left, NEVER};
    let _g = setup();
    timed();
    let r = served();
    let w = cap_until(WORKER, r, 1000);
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Ok(2));
    assert_eq!((next_end(), time_left(next_end())), (1000, 999), "the sweeping task sleeps no longer");
    at(999);
    assert!(grouped(r), "one tick to go");
    at(1000);
    assert!(!grouped(r), "nothing used the capability and the member is out");
    assert_eq!(endpoint::__drained_served_for_tests().iter().map(|d| (d.1, d.2)).collect::<Vec<_>>(), [(REVOKED, WORKER)]);
    assert_eq!(next_end(), NEVER);
}

#[test]
fn longer_cap_moves_the_end() {
    use crate::cap::serving::next_end;
    let _g = setup();
    timed();
    let r = served();
    let w = cap_until(WORKER, r, 1000);
    assert_eq!(endpoint::endpoint_join(WORKER, w, JOIN), Ok(2));
    let longer = cap_until(WORKER, r, 5000);
    at(1000);
    assert!(grouped(r), "the Domain holds one that lasts longer");
    assert_eq!(next_end(), 5000);
    let _short = cap_until(WORKER, r, 2000);
    drop_cap(WORKER, longer);
    assert_eq!(next_end(), 2000, "what is left ends before");
    at(2000);
    assert!(!grouped(r));
}

#[test]
fn another_serve_cap_keeps_members() {
    let _g = setup();
    let (r, w) = joined_group();
    let second = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    drop_cap(WORKER, w);
    assert!(grouped(r), "the Domain still holds one");
    assert!(endpoint::__drained_served_for_tests().is_empty());
    drop_cap(WORKER, second);
    assert!(!grouped(r));
}

#[test]
fn other_clears_keep_members() {
    let _g = setup();
    let (r, _) = joined_group();
    let foreign = cap_for(OUTSIDER, CapPerms::READ, r, Some(SERVE_MASK));
    drop_cap(OUTSIDER, foreign);
    assert!(grouped(r), "another Domain's capability is not the group's");
    let sender = cap_for(WORKER, CapPerms::WRITE, r, None);
    drop_cap(WORKER, sender);
    assert!(grouped(r), "a sender is not a serve capability");
    assert!(endpoint::__drained_served_for_tests().is_empty());
}

#[test]
fn revoked_group_can_join_again() {
    let _g = setup();
    let (r, w) = joined_group();
    drop_cap(WORKER, w);
    let again = cap_for(WORKER, CapPerms::READ, r, Some(SERVE_MASK));
    assert_eq!(endpoint::endpoint_join(WORKER, again, JOIN), Ok(2));
    assert!(grouped(r));
}
