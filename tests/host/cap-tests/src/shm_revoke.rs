// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A revoke of a shared-memory capability returns only after the unmap of every share derived from it.

use super::*;
use crate::cap::targets::Shm;
use crate::cap::CapHandle;
use crate::cap_store::{CapXfer, RevokeError};
use std::sync::mpsc;

static UNMAPPED: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());

fn record_unmap(resource: u32, owner: u32, _rights: CapPerms) {
    UNMAPPED.lock().unwrap_or_else(|e| e.into_inner()).push((resource, owner));
}

fn unmapped() -> Vec<(u32, u32)> {
    UNMAPPED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn arm() {
    cap_store::set_swept_hook(record_unmap);
    UNMAPPED.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn shm(tid: u32, resource: u32) -> CapHandle {
    cap_store::grant::<Shm>(tid, CapPerms::RW_DELEGATE, resource).expect("a free slot").raw()
}

fn held(tid: u32, h: CapHandle) -> bool {
    cap_store::with_table(tid, |t| t.peek_stored(h).is_some()).unwrap()
}

fn share(from: &Task, to: &Task, h: CapHandle) -> CapHandle {
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    assert_eq!(cap_store::move_caps(from.tid, to.tid, &[CapXfer::new(h, true)], false, &mut out), Ok(1));
    out[0]
}

/// The next swept-hook call blocks until the sender is used; the receiver says it entered.
fn blocking_hook() -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
    fn blocking(resource: u32, owner: u32, rights: CapPerms) {
        let hold = HOLD.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
        record_unmap(resource, owner, rights);
    }
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered_tx, release_rx));
    cap_store::set_swept_hook(blocking);
    (entered_rx, release_tx)
}

#[test]
fn revoke_ends_the_share() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    arm();
    let fa = shm(a.tid, 71);
    let fb = share(&a, &b, fa);
    cap_store::revoke_confirmed(a.tid, fa).expect("confirmed");
    cap_store::__clear_swept_hook_for_tests();
    assert_eq!(unmapped(), vec![(71, cap_store::domain_key_of(b.tid))]);
    assert!(!held(b.tid, fb), "the share went with the subtree");
}

#[test]
fn revoke_ends_share_of_share() {
    let _g = wguard();
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    arm();
    let fa = shm(a.tid, 72);
    let fb = share(&a, &b, fa);
    let fc = share(&b, &c, fb);
    cap_store::revoke_confirmed(a.tid, fa).expect("confirmed");
    cap_store::__clear_swept_hook_for_tests();
    let mut got = unmapped();
    got.sort();
    let mut want = vec![(72, cap_store::domain_key_of(b.tid)), (72, cap_store::domain_key_of(c.tid))];
    want.sort();
    assert_eq!(got, want);
    assert!(!held(b.tid, fb) && !held(c.tid, fc));
}

#[test]
fn sharer_exit_leaves_no_unmap() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    arm();
    let fa = shm(a.tid, 73);
    share(&a, &b, fa);
    cap_store::reset(b.tid);
    cap_store::revoke_confirmed(a.tid, fa).expect("confirmed");
    cap_store::__clear_swept_hook_for_tests();
    assert!(unmapped().is_empty(), "a Domain that exited has no table left to sweep; the exit unmaps its own");
}

/// Canary `sweep-mapped-deferred-canary`: with another hart's unmap running the revoke is not held back.
#[test]
fn unconfirmed_while_unmap_runs() {
    let _g = wguard();
    let (a, b, c, d) = (wtask(44), wtask(45), wtask(46), wtask(47));
    let (entered, release) = blocking_hook();
    UNMAPPED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let fa = shm(a.tid, 74);
    let fb = share(&a, &b, fa);
    let fc = shm(c.tid, 75);
    let fd = share(&c, &d, fc);
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(a.tid, fa));
    entered.recv().unwrap();
    let Err(RevokeError::Unconfirmed(kept)) = cap_store::revoke_confirmed(c.tid, fc) else {
        panic!("a share's unmap is still running on another hart")
    };
    assert!(held(c.tid, kept), "the replacement is in the table");
    assert!(!held(d.tid, fd), "the revoked share is gone from its table");
    assert!(unmapped().contains(&(75, cap_store::domain_key_of(d.tid))), "this revoke's own unmap ran");
    assert!(!unmapped().contains(&(74, cap_store::domain_key_of(b.tid))), "the first unmap is still held");
    release.send(()).unwrap();
    assert!(first.join().unwrap().is_ok());
    assert!(!held(b.tid, fb));
    assert!(cap_store::revoke_confirmed(c.tid, kept).is_ok(), "asked again with nothing in flight");
    cap_store::__clear_swept_hook_for_tests();
}

#[test]
fn revoke_waits_for_slow_unmap() {
    let _g = wguard();
    let (a, b, c, d) = (wtask(44), wtask(45), wtask(46), wtask(47));
    crate::cap::set_clock(super::lease::real_clock);
    let (entered, release) = blocking_hook();
    let fa = shm(a.tid, 76);
    share(&a, &b, fa);
    let fc = shm(c.tid, 77);
    share(&c, &d, fc);
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(a.tid, fa));
    entered.recv().unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(2));
        release.send(()).unwrap();
    });
    let second = cap_store::revoke_confirmed(c.tid, fc);
    releaser.join().unwrap();
    assert!(first.join().unwrap().is_ok());
    cap_store::__clear_swept_hook_for_tests();
    assert!(second.is_ok(), "an unmap that finishes within the wait is confirmed");
}
