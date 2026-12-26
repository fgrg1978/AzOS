// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who has a place when more connections come than there are places, with the server behind the door.

use crate::harness::*;
use crate::policy::{Arrival, Door, WAITING_MAX};
use crate::server::{Server, Verdict, DISCONNECT_BY_APPLICATION, SESSION_OPEN};
use crate::t_auth::at_service;
use crate::wire::*;
use std::cell::RefCell;
use std::rc::Rc;

const OWNER: u64 = 0x0a00_0002;
const STRANGER: u64 = 0xc0a8_0001;

type Shared = Rc<RefCell<Door>>;

fn door() -> Shared {
    Rc::new(RefCell::new(Door::new()))
}

fn dial(door: &Shared, from: u64, now: u64) -> Option<u32> {
    match door.borrow_mut().arrive(from, now) {
        Arrival::In(id) => Some(id),
        Arrival::Out => None,
    }
}

fn through(door: &Shared, id: u32) -> TestEnv {
    TestEnv { place: Some((door.clone(), id)), ..TestEnv::default() }
}

/// The stranger dials ten times a second for two seconds, and says nothing.
fn flood(door: &Shared, now: &mut u64) {
    for _ in 0..20 {
        *now += 100;
        let _ = dial(door, STRANGER, *now);
    }
}

/// The owner is slow: every step of the login takes two seconds of the flood.
#[test]
fn owner_passes_a_stranger() {
    let (cfg, door, mut now) = (config(), door(), 0);
    flood(&door, &mut now);
    let id = dial(&door, OWNER, now).expect("the owner finds a place at once");
    let mut env = through(&door, id);
    let (mut srv, mut cl) = connected(&cfg, &mut env, true);
    flood(&door, &mut now);
    cl.service_request();
    exchange(&mut cl, &mut srv, &mut env);
    flood(&door, &mut now);
    cl.auth_none(b"root");
    exchange(&mut cl, &mut srv, &mut env);
    flood(&door, &mut now);
    assert!(door.borrow().holds(id), "the stranger took the owner's place");
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(srv.is_authenticated());
    flood(&door, &mut now);
    assert!(door.borrow().holds(id), "the session outlives the flood");
}

/// Two good logins at once: the first has the session, the other and whoever comes later have nothing.
#[test]
fn one_session_at_a_time() {
    let (cfg, door) = (config(), door());
    let [first, second] = [0, 1].map(|now| dial(&door, OWNER, now).unwrap());
    let (mut one, mut two) = (through(&door, first), through(&door, second));
    let (mut srv, mut cl) = at_service(&cfg, &mut one);
    let (mut late, mut late_cl) = at_service(&cfg, &mut two);
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut one);
    assert!(srv.is_authenticated());
    assert!(!door.borrow().holds(second), "still waiting beside a session");
    assert_eq!(dial(&door, OWNER, 60_000), None);

    late_cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut late_cl, &mut late, &mut two);
    assert!(late.is_closed() && !late.is_authenticated());
    let last = two.decisions.last().unwrap();
    assert_eq!((last.verdict, last.why, &last.report), (Verdict::Refuse, SESSION_OPEN, &None));
    assert!(late_cl.got.iter().all(|p| p[0] != MSG_USERAUTH_SUCCESS));

    door.borrow_mut().leave(second, &mut two);
    assert_eq!(dial(&door, OWNER, 60_000), None, "the end of the other one is not the end of the session");
    door.borrow_mut().leave(first, &mut one);
    assert!(dial(&door, OWNER, 60_000).is_some());
    assert_eq!((one.logins_ended, two.logins_ended), (1, 0));
}

/// Three wait and one of them logs in. The others end after it, one with a good key too late: the login they would drop is not theirs.
#[test]
fn session_alone_ends_its_login() {
    let door = door();
    let ids: Vec<u32> = (0..WAITING_MAX as u64).map(|now| dial(&door, OWNER, now).unwrap()).collect();
    let ends = |id| {
        let mut env = TestEnv::default();
        door.borrow_mut().leave(id, &mut env);
        env.logins_ended
    };
    assert_eq!(ends(ids[2]), 0, "nobody logged in yet");
    assert!(door.borrow_mut().enter(ids[0]));
    assert!(!door.borrow_mut().enter(ids[1]));
    assert_eq!(ends(ids[1]), 0, "the login of another connection");
    assert_eq!(ends(ids[0]), 1);
    assert_eq!(ends(ids[0]), 0, "it ended already");
}

/// One that has said nothing gets the reason in clear: it has no keys to read another.
#[test]
fn silent_client_is_told_why() {
    let (cfg, mut env) = (config(), TestEnv::default());
    let mut srv = Server::new(&cfg, &mut env);
    exchange(&mut Client::silent(true), &mut srv, &mut env);
    srv.disconnect(DISCONNECT_BY_APPLICATION, SESSION_OPEN);
    let why = SESSION_OPEN.as_bytes();
    assert!(srv.pending().windows(why.len()).any(|w| w == why));
}

/// The login comes after the place went to someone else, and nobody has the session.
#[test]
fn lost_place_logs_nobody_in() {
    let (cfg, door) = (config(), door());
    let ids: Vec<u32> = (0..WAITING_MAX as u64).map(|now| dial(&door, OWNER, now).unwrap()).collect();
    let mut env = through(&door, ids[0]);
    let (mut srv, mut cl) = at_service(&cfg, &mut env);
    assert!(dial(&door, OWNER, Door::STAY_MS).is_some());
    assert!(!door.borrow().holds(ids[0]), "the oldest went");
    cl.auth_publickey(b"root", &user_seed(), true);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(srv.is_closed() && !srv.is_authenticated());
}

/// Every place has a network of its own: each has its three seconds, and then the oldest goes.
#[test]
fn newcomers_wait_for_a_place() {
    let door = door();
    let ids: Vec<u32> = (0..WAITING_MAX as u64).map(|n| dial(&door, n + 1, n * 10).unwrap()).collect();
    assert_eq!(dial(&door, OWNER, Door::STAY_MS - 1), None);
    assert!(ids.iter().all(|&id| door.borrow().holds(id)));
    assert!(dial(&door, OWNER, Door::STAY_MS).is_some());
    assert_eq!(ids.iter().map(|&id| door.borrow().holds(id)).collect::<Vec<_>>(), [false, true, true]);
}

/// Every place is free, and one whose network the kernel does not tell gets none: the next one does.
#[test]
fn unknown_network_gets_no_place() {
    let door = door();
    assert_eq!(dial(&door, 0, 0), None);
    assert!((0..WAITING_MAX as u64).all(|now| dial(&door, OWNER, now).is_some()));
}

/// A place is free again once its connection is over.
#[test]
fn ended_connection_frees_its_place() {
    let door = door();
    let ids: Vec<u32> = (0..WAITING_MAX as u64).map(|now| dial(&door, OWNER, now).unwrap()).collect();
    assert_eq!(dial(&door, OWNER, 10), None);
    door.borrow_mut().leave(ids[1], &mut TestEnv::default());
    assert!(dial(&door, OWNER, 10).is_some());
}
