// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The lease of a shared file mapping: a kernel-only child of the file capability that the sweep, the delete and the move treat as part of the tree.

use super::*;
use crate::cap::targets::File;
use crate::cap::CapHandle;
use crate::cap::{caveat, Caveat, Caveats, CapError, CapExt, Warrant, MAX_CAPS_PER_TASK};
use crate::cap_store::{CapXfer, RevokeError};
use std::sync::mpsc;

static LEASED: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());

fn record_lease(group: u32, owner: u32) {
    LEASED.lock().unwrap_or_else(|e| e.into_inner()).push((group, owner));
}

fn leased() -> Vec<(u32, u32)> {
    LEASED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn arm() {
    cap_store::set_lease_hook(record_lease);
    LEASED.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn file(tid: u32, fd: u32) -> CapHandle {
    cap_store::grant::<File>(tid, CapPerms::RW_DELEGATE, fd).expect("a free slot").raw()
}

fn held(tid: u32, h: CapHandle) -> bool {
    cap_store::with_table(tid, |t| t.peek_stored(h).is_some()).unwrap()
}

// Each domain owns its descriptor. Construct the warrant chain directly:
// duplicating a descriptor in an IPC message would alias its close authority.
fn child_file(from: &Task, to: &Task, h: CapHandle, fd: u32) -> CapHandle {
    let owner = cap_store::domain_key_of(from.tid);
    let parent = azos_decision::warrant_ref(owner, h.slot().try_into().unwrap(), h.generation().try_into().unwrap());
    let (rights, warrant) = cap_store::with_table(from.tid, |t| {
        let (_, rights, _) = t.peek_raw(h).unwrap();
        let source = t.warrant_of(h).unwrap();
        let child = crate::cap::derive_warrant(parent, rights, &source, &crate::cap::DeriveSpec::SAME).unwrap();
        t.note_child(h);
        child
    }).unwrap();
    cap_store::with_table(to.tid, |t| t.grant_warranted(crate::cap::ty::FILE, rights, fd, CapExt::NONE, warrant).unwrap()).unwrap()
}

/// Canary `file-lease-not-swept-canary`: the sweep ignores the lease kind.
#[test]
fn revoke_runs_the_lease_hook() {
    let _g = wguard();
    let a = wtask(44);
    arm();
    let f = file(a.tid, 5);
    let (l, _) = cap_store::derive_lease(a.tid, f, 9).expect("a lease");
    assert!(held(a.tid, l));
    cap_store::revoke_confirmed(a.tid, f).expect("confirmed");
    cap_store::__clear_lease_hook_for_tests();
    assert_eq!(leased(), vec![(9, cap_store::domain_key_of(a.tid))]);
    assert!(!held(a.tid, l), "the lease went with the subtree");
}

/// Canary `file-lease-parent-lost-canary`: the lease hangs under the root, not under the cap it came from.
#[test]
fn ancestor_revoke_ends_copy_lease() {
    let _g = wguard();
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    arm();
    let fa = file(a.tid, 5);
    let fb = child_file(&a, &b, fa, 6);
    let fc = child_file(&b, &c, fb, 7);
    let (l, _) = cap_store::derive_lease(c.tid, fc, 3).expect("a lease");
    cap_store::revoke_confirmed(b.tid, fb).expect("B revokes what it lent");
    assert_eq!(leased(), vec![(3, cap_store::domain_key_of(c.tid))], "revoking the middle copy ends the mapping");
    assert!(!held(c.tid, l));
    cap_store::__clear_lease_hook_for_tests();
}

/// A quota or receipt refuses a lease. A lease keeps the earliest deadline.
/// Canary `file-lease-bounded-cap-canary`: the lease is minted for a bounded capability, which its mapping then outlives.
#[test]
fn bounded_cap_gets_no_lease() {
    let _g = wguard();
    let a = wtask(44);
    arm();
    let f = file(a.tid, 5);
    let with = |expiry_ns: u64, caveats: Caveats| {
        cap_store::with_table(a.tid, |t| {
            let (ty, perms, resource) = t.peek_raw(f).expect("a live file");
            let w = Warrant { expiry_ns, caveats, ..Warrant::ROOT };
            CapHandle::from_wire((t.grant_warranted(ty, perms, resource, CapExt::NONE, w).expect("a free slot").to_word()) as u64).unwrap_or(azos_abi::cap::CAP_NULL)
        })
        .unwrap()
    };
    let one = |kind, arg| Caveats::NONE.with(Caveat::new(kind, arg)).expect("a known caveat");
    let bounded = [
        with(0, one(caveat::QUOTA, 1)),
        with(0, one(caveat::RECEIPT, 0)),
    ];
    for (own, caveat, end) in [(0, 5, 5), (3, 5, 3), (7, 5, 5)] {
        let h = with(own, one(caveat::EXPIRY, caveat));
        let (lease, deadline) = cap_store::derive_lease(a.tid, h, 8).unwrap();
        assert_eq!(deadline, end);
        cap_store::close_lease(a.tid, lease);
        cap_store::with_table(a.tid, |t| t.delete(Cap::<File>::from_raw(h)));
    }
    for (i, h) in bounded.into_iter().enumerate() {
        assert_eq!(cap_store::derive_lease(a.tid, h, 10 + i as u32), Err(CapError::MissingPerms), "bounded cap {i}");
    }
    assert!(cap_store::derive_lease(a.tid, with(0, one(caveat::OP_MASK, 1)), 20).is_ok(), "a static caveat still maps");
    assert!(cap_store::derive_lease(a.tid, f, 30).is_ok(), "a plain file still maps");
    cap_store::__clear_lease_hook_for_tests();
}

/// Canary `file-lease-reparent-eager-canary`: the delete leaves the lease under the deleted slot.
#[test]
fn close_keeps_lease_under_parent() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    arm();
    let fa = file(a.tid, 5);
    let fb = child_file(&a, &b, fa, 6);
    let (l, _) = cap_store::derive_lease(b.tid, fb, 4).expect("a lease");
    cap_store::with_table(b.tid, |t| t.delete(Cap::<File>::from_raw(fb)));
    crate::cap::sweep_owed();
    cap_store::sweep();
    assert!(leased().is_empty() && held(b.tid, l), "close(fd) alone ends nothing, not even a sweep after it");
    cap_store::revoke_confirmed(a.tid, fa).expect("the ancestor revokes");
    assert_eq!(leased(), vec![(4, cap_store::domain_key_of(b.tid))], "the ancestor's revoke still reaches it");
    cap_store::__clear_lease_hook_for_tests();
}

#[test]
fn closed_root_leaves_unrevokable_lease() {
    let _g = wguard();
    let a = wtask(44);
    arm();
    let f = file(a.tid, 5);
    let (l, _) = cap_store::derive_lease(a.tid, f, 6).expect("a lease");
    cap_store::with_table(a.tid, |t| t.delete(Cap::<File>::from_raw(f)));
    let other = file(a.tid, 7);
    cap_store::revoke_confirmed(a.tid, other).expect("an unrelated revoke");
    cap_store::__clear_lease_hook_for_tests();
    assert!(leased().is_empty() && held(a.tid, l));
    cap_store::close_lease(a.tid, l);
    assert!(!held(a.tid, l));
    assert!(leased().is_empty(), "giving a lease up is the caller's own unmap, no hook");
}

#[test]
fn lease_handle_is_no_capability() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    let f = file(a.tid, 5);
    let (l, _) = cap_store::derive_lease(a.tid, f, 2).expect("a lease");
    assert_eq!(cap_store::revoke_confirmed(a.tid, l), Err(RevokeError::Cap(CapError::WrongKind)));
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    assert!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(l, true)], false, &mut out).is_err(), "no DUP of a lease");
    assert_eq!(
        cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(f, false)], false, &mut out),
        Err(CapError::MissingPerms),
        "a file capability with a live lease does not move away from its mapping"
    );
    assert!(held(a.tid, f) && held(a.tid, l), "the refusal consumed nothing");
    assert_eq!(cap_store::move_cap(a.tid, b.tid, f, None), Err(CapError::MissingPerms), "the single move refuses as well");
    assert!(held(a.tid, f) && held(a.tid, l), "the refusal consumed nothing");
    assert!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(l, false)], false, &mut out).is_err(), "no MOVE of a lease");
    assert_eq!(cap_store::occupied(b.tid), 0);
}

#[test]
fn lease_needs_descriptor_file_cap() {
    let _g = wguard();
    let a = wtask(44);
    let port: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW, 1).unwrap();
    assert_eq!(cap_store::derive_lease(a.tid, port.raw(), 1), Err(CapError::WrongKind));
    let tree = cap_store::grant::<File>(a.tid, CapPerms::READ, crate::file_cap::TREE_RESOURCE_BASE).unwrap().raw();
    assert_eq!(cap_store::derive_lease(a.tid, tree, 1), Err(CapError::WrongKind));
    let plain = cap_store::grant::<File>(a.tid, CapPerms::READ, 8).unwrap().raw();
    assert!(cap_store::derive_lease(a.tid, plain, 1).is_ok(), "a READ-only file capability maps");
}

/// Canary `hooks-inflight-ignored-canary`: the sweep confirms while another hart's hook is still running.
#[test]
fn revoke_unconfirmed_while_sweeper_runs() {
    static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
    fn blocking(_group: u32, _owner: u32) {
        let Some((entered, release)) = HOLD.lock().unwrap().take() else { return };
        entered.send(()).unwrap();
        release.recv().unwrap();
    }
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    cap_store::set_lease_hook(blocking);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered_tx, release_rx));
    let fa = file(a.tid, 5);
    cap_store::derive_lease(a.tid, fa, 1).expect("a lease");
    let fb = file(b.tid, 6);
    cap_store::derive_lease(b.tid, fb, 2).expect("a lease");
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(a.tid, fa));
    entered_rx.recv().unwrap();
    let Err(RevokeError::Unconfirmed(kept)) = cap_store::revoke_confirmed(b.tid, fb) else { panic!("the lease's unmap is still running") };
    assert!(held(b.tid, kept), "the replacement is in the table");
    assert!(!held(b.tid, fb), "the old handle is gone");
    release_tx.send(()).unwrap();
    assert!(first.join().unwrap().is_ok());
    let fc = file(b.tid, 7);
    assert!(cap_store::revoke_confirmed(b.tid, fc).is_ok(), "nothing is in flight now");
    cap_store::__clear_lease_hook_for_tests();
}

/// A clock that never moves still ends the wait: the pass bound, not the time bound, stops it.
#[test]
fn revoke_ends_on_frozen_clock() {
    static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
    fn blocking(_group: u32, _owner: u32) {
        let Some((entered, release)) = HOLD.lock().unwrap().take() else { return };
        entered.send(()).unwrap();
        release.recv().unwrap();
    }
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(|| 5);
    cap_store::set_lease_hook(blocking);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered_tx, release_rx));
    let fa = file(a.tid, 5);
    cap_store::derive_lease(a.tid, fa, 1).expect("a lease");
    let fb = file(b.tid, 6);
    cap_store::derive_lease(b.tid, fb, 2).expect("a lease");
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(a.tid, fa));
    entered_rx.recv().unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || done_tx.send(cap_store::revoke_confirmed(b.tid, fb)).unwrap());
    let second = done_rx.recv_timeout(std::time::Duration::from_secs(60));
    release_tx.send(()).unwrap();
    assert!(first.join().unwrap().is_ok());
    cap_store::__clear_lease_hook_for_tests();
    crate::cap::set_clock(real_clock);
    assert!(matches!(second, Ok(Err(RevokeError::Unconfirmed(_)))), "the wait ends unconfirmed: {second:?}");
}

#[test]
fn skipping_sweeper_does_not_confirm() {
    static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
    fn between_clear_and_hook(e: cap_store::CapEvent) {
        let cap_store::CapEvent::Revoked { kind, .. } = e else { return };
        if kind != crate::cap::ty::FILE_MAP {
            return;
        }
        let Some((entered, release)) = HOLD.lock().unwrap().take() else { return };
        entered.send(()).unwrap();
        release.recv().unwrap();
    }
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    arm();
    cap_store::set_cap_event_hook(between_clear_and_hook);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered_tx, release_rx));
    let fa = file(a.tid, 5);
    cap_store::derive_lease(a.tid, fa, 1).expect("a lease");
    let fb = file(b.tid, 6);
    cap_store::derive_lease(b.tid, fb, 2).expect("a lease");
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(a.tid, fa));
    entered_rx.recv().unwrap();
    let second = cap_store::revoke_confirmed(b.tid, fb);
    let ran_before_release = leased().contains(&(1, cap_store::domain_key_of(a.tid)));
    release_tx.send(()).unwrap();
    first.join().unwrap().expect("confirmed");
    cap_store::set_cap_event_hook(|_| {});
    cap_store::__clear_lease_hook_for_tests();
    assert!(!ran_before_release, "the first sweeper's hook cannot have run while it is held");
    assert!(matches!(second, Err(RevokeError::Unconfirmed(_))), "the lease of the first sweeper is cleared and its unmap has not run");
}

pub(super) fn real_clock() -> u64 {
    static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    T0.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64 + 1
}

#[test]
fn last_lease_closed_file_moves() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    let f = file(a.tid, 5);
    let (l1, _) = cap_store::derive_lease(a.tid, f, 1).expect("a lease");
    let (l2, _) = cap_store::derive_lease(a.tid, f, 2).expect("a second lease");
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::close_lease(a.tid, l1);
    assert_eq!(cap_store::move_cap(a.tid, b.tid, f, None), Err(CapError::MissingPerms), "one lease is still live");
    cap_store::close_lease(a.tid, l2);
    assert!(!cap_store::with_table(a.tid, |t| t.has_leases(f)).unwrap());
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(f, false)], false, &mut out), Ok(1), "no lease left");
}

#[test]
fn revoke_waits_for_slow_hook() {
    static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
    fn blocking(_group: u32, _owner: u32) {
        let Some((entered, release)) = HOLD.lock().unwrap().take() else { return };
        entered.send(()).unwrap();
        release.recv().unwrap();
    }
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(real_clock);
    cap_store::set_lease_hook(blocking);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered_tx, release_rx));
    let fa = file(a.tid, 5);
    cap_store::derive_lease(a.tid, fa, 1).expect("a lease");
    let fb = file(b.tid, 6);
    cap_store::derive_lease(b.tid, fb, 2).expect("a lease");
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(a.tid, fa));
    entered_rx.recv().unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(2));
        release_tx.send(()).unwrap();
    });
    let second = cap_store::revoke_confirmed(b.tid, fb);
    releaser.join().unwrap();
    assert!(first.join().unwrap().is_ok());
    cap_store::__clear_lease_hook_for_tests();
    assert!(second.is_ok(), "a hook that finishes within the wait is confirmed, not Busy");
}

/// As many capabilities of its own as `t`'s table still takes.
fn fill_own(t: &Task) -> usize {
    std::iter::from_fn(|| cap_store::grant::<Port>(t.tid, CapPerms::RW, 1)).take(crate::cap::TABLE_SLOTS + 1).count()
}

/// A program that holds every capability it may still maps files, and the leases in the slots past its own are in the tree like any
/// other: the close of the file capability leaves them under its parent, and the revoke of that one reaches each.
/// Mutants `lease-in-own-slots`, `lease-window-short`, `lease-slots-unswept`.
#[test]
fn full_table_takes_leases() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    arm();
    let fa = file(a.tid, 5);
    let fb = child_file(&a, &b, fa, 6);
    assert_eq!(fill_own(&b) + 1, MAX_CAPS_PER_TASK);
    let room = azos_limits::FILE_LEASE_DOMAIN_GROUPS as u32;
    let leases: Vec<_> = (0..room).map(|g| cap_store::derive_lease(b.tid, fb, g).expect("a lease beside a full table").0).collect();
    assert!(leases.iter().any(|l| l.slot() as usize >= MAX_CAPS_PER_TASK), "none is past the program's slots");
    assert_eq!(cap_store::derive_lease(b.tid, fb, room), Err(CapError::NoSpace));
    assert_eq!(fill_own(&b), 0, "the leases gave the program no slot");

    cap_store::with_table(b.tid, |t| t.delete(Cap::<File>::from_raw(fb)));
    crate::cap::sweep_owed();
    cap_store::sweep();
    assert!(leased().is_empty() && leases.iter().all(|&l| held(b.tid, l)), "a close ends no mapping");
    cap_store::revoke_confirmed(a.tid, fa).expect("confirmed");
    let mut ended = leased();
    ended.sort_unstable();
    let key = cap_store::domain_key_of(b.tid);
    assert_eq!(ended, (0..room).map(|g| (g, key)).collect::<Vec<_>>());
    assert!(!leases.iter().any(|&l| held(b.tid, l)));
    cap_store::__clear_lease_hook_for_tests();
}

/// Leases take nothing from what a program may hold, before it fills its table or after they are gone. One past their room is in a
/// slot of the program's until it goes. Mutants `lease-counted-as-own`, `lease-end-uncounted`, `lease-past-room-free`.
#[test]
fn leases_leave_own_slots() {
    let _g = wguard();
    let t = wtask(44);
    let f = file(t.tid, 5);
    let room = azos_limits::FILE_LEASE_DOMAIN_GROUPS as u32;
    let mut leases: Vec<_> = (0..=room).map(|g| cap_store::derive_lease(t.tid, f, g).expect("a lease").0).collect();
    let free = || cap_store::with_table(t.tid, |tb| tb.free_slots()).unwrap();
    assert_eq!(free(), MAX_CAPS_PER_TASK - 2, "the file, and the lease past the room");
    assert_eq!(fill_own(&t), MAX_CAPS_PER_TASK - 2);
    cap_store::close_lease(t.tid, leases.pop().unwrap());
    assert_eq!((fill_own(&t), free()), (1, 0));
    leases.into_iter().for_each(|l| cap_store::close_lease(t.tid, l));
    assert_eq!((fill_own(&t), free()), (0, 0), "a slot a lease left is no slot of the program's");
    assert!(cap_store::derive_lease(t.tid, f, 7).is_ok(), "the room of the leases is free again");
}
