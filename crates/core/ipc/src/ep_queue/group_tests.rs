// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `ep_queue::tests`: the serving group of an endpoint, its members and their calls.

const MEMBER: u32 = 21;
const MEMBER_IDX: usize = 9;

fn member(k: usize) -> (u32, usize) {
    (30 + k as u32, 10 + k)
}

#[test]
fn join_and_leave_the_group() {
    let _e = env();
    assert_eq!(group_size(EP, GEN), 1);
    assert_eq!(join(EP, GEN, MEMBER, MEMBER_IDX), Ok(2));
    assert_eq!(group_size(EP, GEN), 2);
    assert_eq!(join(EP, GEN, MEMBER, MEMBER_IDX), Err(GroupError::Member), "joined once");
    assert_eq!(join(EP, GEN, SERVER, SERVER_IDX), Err(GroupError::Member), "the owner is in it");
    assert_eq!(leave(EP, GEN, SERVER), Err(GroupError::Owner));
    assert_eq!(leave(EP, GEN, MEMBER), Ok(1));
    assert_eq!(leave(EP, GEN, MEMBER), Err(GroupError::NotMember));
    assert_eq!(group_size(EP, GEN), 1);
}

#[test]
fn the_group_is_bounded() {
    let _e = env();
    for k in 0..GROUP_MAX - 1 {
        let (tid, idx) = member(k);
        assert_eq!(join(EP, GEN, tid, idx), Ok(k + 2));
    }
    let (tid, idx) = member(GROUP_MAX);
    assert_eq!(join(EP, GEN, tid, idx), Err(GroupError::Full));
    assert_eq!(leave(EP, GEN, member(0).0), Ok(GROUP_MAX - 1));
    assert_eq!(join(EP, GEN, tid, idx), Ok(GROUP_MAX), "a leave frees its place");
}

#[test]
fn leave_keeps_member_order() {
    let _e = env();
    for k in 0..GROUP_MAX - 1 {
        join(EP, GEN, member(k).0, member(k).1).unwrap();
    }
    assert_eq!(leave(EP, GEN, member(0).0), Ok(GROUP_MAX - 1));
    let l = QUEUES[EP].lock_irqsave();
    assert_eq!(l.joined[0].tid, member(1).0);
    assert_eq!(l.joined[0].idx, member(1).1 as u32);
    assert_eq!(l.n_joined as usize, GROUP_MAX - 2);
}

#[test]
fn no_group_without_a_server() {
    let _e = env();
    assert_eq!(join(EP, GEN + 1, MEMBER, MEMBER_IDX), Err(GroupError::Stale));
    assert_eq!(join(EP, 0, MEMBER, MEMBER_IDX), Err(GroupError::Stale));
    assert_eq!(leave(EP, GEN + 1, MEMBER), Err(GroupError::Stale));
    set_owner(EP, GEN, UNCLAIMED);
    assert_eq!(join(EP, GEN, MEMBER, MEMBER_IDX), Err(GroupError::Unserved));
    assert_eq!(group_size(EP, GEN), 0);
}

#[test]
fn group_ends_with_its_owner() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    set_owner(EP, GEN, SERVER);
    assert_eq!(group_size(EP, GEN), 2, "the same owner keeps its group");
    set_owner(EP, GEN, SERVER + 1);
    assert_eq!(group_size(EP, GEN), 1, "a new owner starts alone");
    assert_eq!(JOINED_TOTAL.load(Ordering::Relaxed), 0);
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    close(EP);
    assert_eq!(JOINED_TOTAL.load(Ordering::Relaxed), 0, "a closed endpoint has no group");
}

#[test]
fn exit_leaves_every_group() {
    let _e = env();
    open(EP + 1, GEN, SERVER + 5);
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP + 1, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP, GEN, member(0).0, member(0).1).unwrap();
    leave_all(MEMBER);
    assert_eq!(group_size(EP, GEN), 2);
    assert_eq!(group_size(EP + 1, GEN), 1);
    assert_eq!(join(EP, GEN, MEMBER, MEMBER_IDX), Ok(3), "its place is free, and the others kept theirs");
    assert_eq!(JOINED_TOTAL.load(Ordering::Relaxed), 2);
}

#[test]
fn group_is_not_handed_over() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    assert_eq!(begin_handover(EP, GEN, SERVER, SERVER + 1), Err(HandoverError::Busy));
    leave(EP, GEN, MEMBER).unwrap();
    assert_eq!(begin_handover(EP, GEN, SERVER, SERVER + 1), Ok(()));
    assert_eq!(join(EP, GEN, MEMBER, MEMBER_IDX), Err(GroupError::Handover));
}

const OUTSIDER: u32 = 41;
const OUTSIDER_IDX: usize = 11;

#[test]
fn member_takes_and_answers() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let h = call_from(0).unwrap();
    ready_set(MEMBER_IDX, EP);
    let (got, caller, words, _, _) = accept_v2(MEMBER_IDX, MEMBER).expect("a member takes it");
    assert_eq!((got, caller, words), (h, client(0).1, [0, 0, 0, 0]));
    assert!(matches!(reply(h, SERVER, false, RSP), Reply::Refused), "the owner does not answer what a member took");
    assert!(matches!(reply(h, MEMBER, false, RSP), Reply::Woke { .. }));
}

#[test]
fn outsider_takes_nothing() {
    let _e = env();
    let _ = call_from(0).unwrap();
    ready_set(OUTSIDER_IDX, EP);
    assert!(accept_v2(OUTSIDER_IDX, OUTSIDER).is_none());
    assert!(!ready_any(OUTSIDER_IDX), "its ready bit is cleared, as a refused server's is");
    assert!(accept_v2(SERVER_IDX, SERVER).is_some(), "the call is still queued for the owner");
}

#[test]
fn left_member_takes_nothing() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    leave(EP, GEN, MEMBER).unwrap();
    let _ = call_from(0).unwrap();
    ready_set(MEMBER_IDX, EP);
    assert!(accept_v2(MEMBER_IDX, MEMBER).is_none());
}

#[test]
fn in_service_call_keeps_member() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let h = call_from(0).unwrap();
    ready_set(MEMBER_IDX, EP);
    accept_v2(MEMBER_IDX, MEMBER).unwrap();
    assert_eq!(leave(EP, GEN, MEMBER), Err(GroupError::InService(1)));
    assert!(matches!(reply(h, MEMBER, false, RSP), Reply::Woke { .. }));
    assert_eq!(leave(EP, GEN, MEMBER), Ok(1));
}

#[test]
fn member_exit_completes_calls() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let _ = call_from(0).unwrap();
    ready_set(MEMBER_IDX, EP);
    accept_v2(MEMBER_IDX, MEMBER).unwrap();
    let mut done = Vec::new();
    assert_eq!(release_holder(MEMBER, |c| done.push(c.caller)), 1);
    assert_eq!(done, [client(0).1]);
    assert_eq!(DELEGATED.load(Ordering::Relaxed), 0, "a member's call was never counted as delegated");
    leave_all(MEMBER);
    assert_eq!(group_size(EP, GEN), 1);
}

#[test]
fn delegate_inside_group_is_free() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let h = call_from(0).unwrap();
    accept_v2(SERVER_IDX, SERVER).unwrap();
    assert_eq!(delegate(h, SERVER, MEMBER, |_| true, |_| {}), Delegated::Moved);
    assert_eq!(DELEGATED.load(Ordering::Relaxed), 0, "both serve the endpoint");
    assert!(matches!(reply_warrant(h, MEMBER, RSP), Reply::Woke { .. }));
    assert_eq!(DELEGATED.load(Ordering::Relaxed), 0);
    let h = call_from(1).unwrap();
    accept_v2(SERVER_IDX, SERVER).unwrap();
    assert_eq!(delegate(h, SERVER, OUTSIDER, |_| true, |_| {}), Delegated::Moved);
    assert_eq!(DELEGATED.load(Ordering::Relaxed), 1, "a task outside the group holds it");
}

fn call_for(i: usize, to: Server) -> Option<u64> {
    let (idx, tid) = client(i);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, to, [i as u64, 0, 0, 0], 0, NO_DONEE).map(|(h, _)| h)
}

#[test]
fn group_call_readies_members() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let h = call_for(0, (MEMBER, MEMBER_IDX)).unwrap();
    assert!(ready_any(SERVER_IDX) && ready_any(MEMBER_IDX));
    assert_eq!(named_pending(client(0).0), Some(MEMBER), "the call names the member it is for");
    let (got, ..) = accept_v2(SERVER_IDX, SERVER).expect("the owner may run first");
    assert_eq!(got, h);
    assert_eq!(named_pending(client(0).0), None, "taken, so no one is named any more");
    assert!(accept_v2(MEMBER_IDX, MEMBER).is_none(), "and the other finds nothing left");
    assert!(!ready_any(MEMBER_IDX), "its stale bit is cleared");
}

#[test]
fn gone_member_call_refused() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    leave(EP, GEN, MEMBER).unwrap();
    assert!(call_for(0, (MEMBER, MEMBER_IDX)).is_none());
    assert!(call_for(0, (SERVER, SERVER_IDX)).is_some(), "the owner is always a member");
}

fn states(list: &'static [(u32, MemberState)]) -> impl Fn(Server) -> MemberState {
    move |(tid, _)| list.iter().find(|(t, _)| *t == tid).map_or(MemberState::Gone, |(_, s)| *s)
}

const TRIO: [Server; 3] = [(SERVER, SERVER_IDX), (MEMBER, MEMBER_IDX), (31, 10)];

#[test]
fn pick_most_urgent_parked() {
    static S: [(u32, MemberState); 3] =
        [(SERVER, MemberState::Parked(20)), (MEMBER, MemberState::Parked(5)), (31, MemberState::Parked(9))];
    for caller_idx in 0..6 {
        assert_eq!(pick_member(&TRIO, caller_idx, 1000, states(&S)), Some((MEMBER, MEMBER_IDX)));
    }
}

#[test]
fn pick_prefers_parked_to_running() {
    static S: [(u32, MemberState); 3] =
        [(SERVER, MemberState::Running), (MEMBER, MemberState::Running), (31, MemberState::Parked(99))];
    assert_eq!(pick_member(&TRIO, 0, 1000, states(&S)), Some((31, 10)));
}

#[test]
fn pick_rotates_equal_members() {
    static S: [(u32, MemberState); 3] =
        [(SERVER, MemberState::Parked(7)), (MEMBER, MemberState::Parked(7)), (31, MemberState::Parked(7))];
    let got: Vec<u32> = (0..3).map(|c| pick_member(&TRIO, c, 1000, states(&S)).unwrap().0).collect();
    assert_eq!(got, [SERVER, MEMBER, 31], "each caller slot starts the scan at its own member");
}

#[test]
fn pick_skips_gone_and_self() {
    static S: [(u32, MemberState); 2] = [(SERVER, MemberState::Gone), (MEMBER, MemberState::Running)];
    assert_eq!(pick_member(&TRIO, 0, 1000, states(&S)), Some((MEMBER, MEMBER_IDX)));
    assert_eq!(pick_member(&TRIO, 0, MEMBER, states(&S)), None, "the only live member is the caller");
    assert_eq!(pick_member(&[], 0, 1000, states(&S)), None);
}

#[test]
fn taker_inherits_the_donation() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), [0; WORDS], 0, MEMBER).unwrap();
    assert_eq!(rec(idx).donee.load(Ordering::Relaxed), MEMBER);
    accept_v2(SERVER_IDX, SERVER).unwrap();
    assert_eq!(rec(idx).donee.load(Ordering::Relaxed), SERVER, "lent to the member that serves it");
}

#[test]
fn named_member_takes_without_moving() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), [0; WORDS], 0, MEMBER).unwrap();
    accept_v2(MEMBER_IDX, MEMBER).unwrap();
    assert_eq!(rec(idx).donee.load(Ordering::Relaxed), MEMBER);
}

#[test]
fn taker_cycle_answers_deadlock() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), [0; WORDS], 0, MEMBER).unwrap();
    BREAK[BREAK_TAKER_CYCLE].store(true, Ordering::Relaxed);
    let mut got = None;
    assert!(super::accept::<false>(SERVER_IDX, SERVER, |c| got = Some(c)).is_none());
    assert_eq!(got.map(|c| (c.caller, c.donee)), Some((tid, NO_DONEE)), "refused, with no donation to return");
    assert!(!ready_any(SERVER_IDX));
}

#[test]
fn canary_taker_keeps_old_edge() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), [0; WORDS], 0, MEMBER).unwrap();
    BREAK[BREAK_TAKER_EDGE].store(true, Ordering::Relaxed);
    accept_v2(SERVER_IDX, SERVER).unwrap();
    assert_eq!(rec(idx).donee.load(Ordering::Relaxed), MEMBER, "still lent to the member that did not serve it");
}

#[test]
fn queued_call_lists_its_group() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let mut out = [0; GROUP_MAX];
    assert_eq!(group_of_call(client(0).0, &mut out), 0, "no call yet");
    call_for(0, (MEMBER, MEMBER_IDX)).unwrap();
    assert_eq!(group_of_call(client(0).0, &mut out), 2);
    assert_eq!(out[..2], [SERVER, MEMBER]);
    accept_v2(MEMBER_IDX, MEMBER).unwrap();
    assert_eq!(group_of_call(client(0).0, &mut out), 0, "taken");
}

fn woken() -> Vec<u32> {
    core::mem::take(&mut *WOKEN.lock().unwrap_or_else(|e| e.into_inner()))
}

#[test]
fn leaver_passes_calls_on() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), [0; WORDS], 0, MEMBER).unwrap();
    assert_eq!(leave(EP, GEN, MEMBER), Ok(1));
    assert_eq!(named_pending(idx), Some(SERVER), "the owner's now");
    assert_eq!(rec(idx).donee.load(Ordering::Relaxed), SERVER, "with its donation");
    assert_eq!(woken(), [SERVER], "and the group is told a call is waiting");
    assert!(accept_v2(SERVER_IDX, SERVER).is_some());
}

#[test]
fn idle_leave_wakes_nobody() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    leave(EP, GEN, MEMBER).unwrap();
    assert!(woken().is_empty());
}

#[test]
fn leaver_cycle_refuses_call() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), [0; WORDS], 0, MEMBER).unwrap();
    BREAK[BREAK_TAKER_CYCLE].store(true, Ordering::Relaxed);
    leave(EP, GEN, MEMBER).unwrap();
    let mut got = None;
    assert!(super::accept::<false>(SERVER_IDX, SERVER, |c| got = Some(c)).is_none());
    assert_eq!(got.map(|c| c.caller), Some(tid), "answered as a refusal, not served");
}

#[test]
fn revoke_removes_every_member() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP, GEN, member(0).0, member(0).1).unwrap();
    let r = revoke_members(EP, GEN).unwrap();
    assert_eq!(r.gone[..r.n], [MEMBER, member(0).0]);
    assert_eq!(group_size(EP, GEN), 1);
    assert_eq!(r.woke, 0, "no call is waiting");
    assert!(revoke_members(EP, GEN).is_none(), "nobody is left to remove");
    assert!(revoke_members(EP, GEN + 1).is_none(), "a stale reference removes nobody");
}

#[test]
fn revoked_in_accept_takes_nothing() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    ready_set(MEMBER_IDX, EP);
    revoke_members(EP, GEN).unwrap();
    let _ = call_from(0).unwrap();
    assert!(accept_v2(MEMBER_IDX, MEMBER).is_none(), "its accept finds no call for it");
    assert!(accept_v2(SERVER_IDX, SERVER).is_some());
}

#[test]
fn revoked_in_service_ends_calls() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let held = call_for(0, (MEMBER, MEMBER_IDX)).unwrap();
    assert_eq!(accept_v2(MEMBER_IDX, MEMBER).map(|a| a.0), Some(held));
    call_for(1, (MEMBER, MEMBER_IDX)).unwrap();
    let r = revoke_members(EP, GEN).unwrap();
    assert_eq!(r.woke, 1, "the owner is told a call waits");
    assert_eq!(r.tids[0], SERVER);
    let mut done = Vec::new();
    assert_eq!(drain_served(EP, REVOKED, MEMBER, |c| done.push(c.caller)), 1);
    assert_eq!(done, [client(0).1], "only the call it held ends");
    assert!(matches!(collect(held, client(0).1), Collected::Done(REVOKED, _)), "its caller reads Revoked");
    assert_eq!(named_pending(client(1).0), Some(SERVER), "the queued one is the owner's");
    assert!(accept_v2(SERVER_IDX, SERVER).is_some());
}

#[test]
fn revoked_parked_calls_pass_on() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let (idx, tid) = client(0);
    call_group(idx, tid, EP, GEN, SERVER, SERVER_IDX, (MEMBER, MEMBER_IDX), REQ, 0, MEMBER).unwrap();
    revoke_members(EP, GEN).unwrap();
    assert_eq!(named_pending(idx), Some(SERVER));
    assert_eq!(rec(idx).donee.load(Ordering::Relaxed), SERVER, "with its donation");
    assert!(accept_v2(MEMBER_IDX, MEMBER).is_none());
    assert!(accept_v2(SERVER_IDX, SERVER).is_some());
}

#[test]
fn revoked_member_is_told_once() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    assert!(!serve_lost(MEMBER_IDX, MEMBER), "nothing has happened to it");
    revoke_members(EP, GEN).unwrap();
    assert!(serve_lost(MEMBER_IDX, MEMBER));
    assert!(!serve_lost(MEMBER_IDX, MEMBER + 1), "another task in its slot is not told");
    assert!(!serve_lost(SERVER_IDX, SERVER), "the owner was not taken out");
    assert!(take_serve_lost(MEMBER_IDX, MEMBER));
    assert!(!take_serve_lost(MEMBER_IDX, MEMBER), "one accept answers it");
}

#[test]
fn leaving_is_not_a_revoke() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    leave(EP, GEN, MEMBER).unwrap();
    assert!(!serve_lost(MEMBER_IDX, MEMBER));
}

#[test]
fn rejoining_forgets_the_notice() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    revoke_members(EP, GEN).unwrap();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    assert!(!serve_lost(MEMBER_IDX, MEMBER));
}

#[test]
fn exit_tells_an_emptied_group() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP, GEN, member(0).0, member(0).1).unwrap();
    leave_all(MEMBER);
    assert!(EMPTIED.lock().unwrap().is_empty(), "one member is left");
    leave_all(member(0).0);
    assert_eq!(core::mem::take(&mut *EMPTIED.lock().unwrap()), [(EP, GEN)]);
}

#[test]
fn exit_wakes_group_for_calls() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP, GEN, member(0).0, member(0).1).unwrap();
    call_for(0, (MEMBER, MEMBER_IDX)).unwrap();
    leave_all(MEMBER);
    assert_eq!(woken(), [SERVER, member(0).0]);
    assert_eq!(named_pending(client(0).0), Some(SERVER));
}

#[test]
fn founder_exit_promotes_first_member() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP, GEN, member(0).0, member(0).1).unwrap();
    let h = call_for(0, (SERVER, SERVER_IDX)).unwrap();
    let p = promote_owner(EP, GEN, SERVER).expect("members remain");
    assert_eq!((p.tid, p.left, p.woke), (MEMBER, 1, 2));
    assert_eq!(p.tids[..2], [MEMBER, member(0).0]);
    assert_eq!(named_pending(client(0).0), Some(MEMBER), "the queued call is the new owner's");
    assert_eq!(group_size(EP, GEN), 2);
    assert_eq!(accept_v2(SERVER_IDX, SERVER).map(|a| a.0), None, "the old owner takes nothing");
    assert_eq!(accept_v2(MEMBER_IDX, MEMBER).map(|a| a.0), Some(h), "the queued call survived");
}

#[test]
fn promote_needs_a_member() {
    let _e = env();
    assert!(promote_owner(EP, GEN, SERVER).is_none());
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    assert!(promote_owner(EP, GEN, MEMBER).is_none(), "only the owner's exit promotes");
    assert!(promote_owner(EP, GEN + 1, SERVER).is_none(), "a stale reference");
}

#[test]
fn founder_in_service_ends() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    let h = call_for(0, (SERVER, SERVER_IDX)).unwrap();
    assert_eq!(accept_v2(SERVER_IDX, SERVER).map(|a| a.0), Some(h));
    call_for(1, (SERVER, SERVER_IDX)).unwrap();
    promote_owner(EP, GEN, SERVER).unwrap();
    let mut done = Vec::new();
    assert_eq!(drain_served(EP, PEER_DIED, SERVER, |c| done.push(c.caller)), 1);
    assert_eq!(done, [client(0).1], "only the call in service ends");
    assert!(named_pending(client(1).0).is_some(), "the queued one stays");
}

#[test]
fn promote_renames_queued_calls() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    call_for(0, (SERVER, SERVER_IDX)).unwrap();
    promote_owner(EP, GEN, SERVER).unwrap();
    assert_ne!(named_pending(client(0).0), Some(SERVER), "no call is named for a task that is gone");
}

#[test]
fn single_call_names_no_member() {
    let _e = env();
    let _ = call_from(0).unwrap();
    assert_eq!(named_pending(client(0).0), None);
}

#[test]
fn servers_lists_owner_then_members() {
    let _e = env();
    join(EP, GEN, MEMBER, MEMBER_IDX).unwrap();
    join(EP, GEN, member(0).0, member(0).1).unwrap();
    let mut out = [(0, 0); GROUP_MAX];
    assert_eq!(servers(EP, GEN, SERVER_IDX, &mut out), 3);
    assert_eq!(out[..3], [(SERVER, SERVER_IDX), (MEMBER, MEMBER_IDX), member(0)]);
    assert_eq!(servers(EP, GEN + 1, SERVER_IDX, &mut out), 0);
}
