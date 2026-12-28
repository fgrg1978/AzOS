// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The sweep stopped between two tables, which is where another hart's revoke, move or delete comes in, and who makes it.

use super::*;
use crate::cap_store::{last_sweep, Sweep};

static WOKEN: AtomicU32 = AtomicU32::new(0);

/// While it lives, sweeping is another task's: it is woken, and sweeps when the test says so.
struct SweepingTask;

impl SweepingTask {
    fn new() -> Self {
        WOKEN.store(0, Ordering::SeqCst);
        cap_store::set_sweeper_hook(|| {
            WOKEN.fetch_add(1, Ordering::SeqCst);
        });
        SweepingTask
    }
}

impl Drop for SweepingTask {
    fn drop(&mut self) {
        cap_store::__clear_sweeper_hook_for_tests();
        sweep_now();
    }
}

/// Free `h` and what was derived from it, and leave the sweep to whoever owes it.
fn revoke_only(t: &Task, h: CapHandle) {
    assert!(cap_store::with_table(t.tid, |tb| tb.revoke_raw(h)).unwrap());
}

/// An owed sweep that has passed the table of `t` and not the ones after it.
fn paused_after(t: &Task) -> Sweep {
    crate::cap::sweep_owed();
    let mut s = Sweep::begin().expect("owed");
    while s.position().0 <= t.slot {
        assert!(s.step(1), "the sweep ended first");
    }
    assert_eq!(s.position().1, 0);
    s
}

fn finish(mut s: Sweep) {
    while s.step(1) {}
}

/// After a revoke no other task's call looks at a slot for it: the sweeping task is woken, and until it is done the copies are refused
/// and stay in their tables. The task that parked a slot sweeps for itself. Mutants `sweep-inline`, `sweep-park-left`.
#[test]
fn others_pay_for_no_revoke() {
    let _g = wguard();
    let task = SweepingTask::new();
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    let r = root(&a, CapPerms::RW_DELEGATE, 5);
    let copies: Vec<_> = (0..20).map(|_| dup(&a, &b, r).unwrap()).collect();
    sweep_now();
    let before = last_sweep();
    revoke_only(&a, r);
    let own = root(&c, CapPerms::RW, 9);
    assert!(live(&c, own));
    close(&c, own);
    assert_eq!(last_sweep(), before, "a call that revoked nothing swept");
    assert!(WOKEN.load(Ordering::SeqCst) >= 1, "nobody was told");
    assert!(copies.iter().all(|h| !live(&b, *h)));
    assert_eq!(cap_store::occupied(b.tid), 20);
    cap_store::sweep();
    assert_eq!((cap_store::occupied(b.tid), last_sweep().revoked), (0, 20));

    let r2 = root(&a, CapPerms::RW_DELEGATE, 5);
    dup(&a, &b, r2).unwrap();
    cap_store::revoke(a.tid, ch(r2));
    assert_eq!(cap_store::occupied(b.tid), 0, "who revokes sweeps");

    let one = cap_store::with_table(c.tid, |t| t.free_slots()).unwrap() - 1;
    (0..one).for_each(|i| drop(root(&c, CapPerms::RW, i as u32)));
    for i in 0..=u32::from(u16::MAX) {
        let h = cap_store::grant::<Port>(c.tid, CapPerms::RW, i).unwrap_or_else(|| panic!("open {i} waited for the sweeping task"));
        close(&c, h.raw());
    }
    drop(task);
}

/// A sweep that stops goes on from where it was: in steps of one slot it looks at as many as in one go.
#[test]
fn stopped_sweep_goes_on() {
    let _g = wguard();
    let run = |budget: u32| {
        let (a, b, c) = (wtask(44), wtask(45), wtask(50));
        let r = root(&a, CapPerms::RW_DELEGATE, 5);
        for _ in 0..10 {
            let m = dup(&a, &b, r).unwrap();
            dup(&b, &c, m).unwrap();
        }
        crate::cap::sweep_owed();
        cap_store::sweep();
        let task = SweepingTask::new();
        revoke_only(&a, r);
        let mut s = Sweep::begin().expect("owed");
        let mut steps = 1;
        while s.step(budget) {
            steps += 1;
        }
        let st = last_sweep();
        assert_eq!((cap_store::occupied(b.tid), cap_store::occupied(c.tid)), (0, 0));
        assert!(!crate::cap::revocation_in_flight());
        drop(task);
        (st, steps)
    };
    let (whole, one) = run(u32::MAX);
    let (stepped, many) = run(1);
    assert_eq!((stepped, one), (whole, 1));
    assert!(many > 50, "{many} steps");
}

/// A sweep given up half way is owed again.
#[test]
fn dropped_sweep_is_owed() {
    let _g = wguard();
    let _task = SweepingTask::new();
    let a = wtask(44);
    root(&a, CapPerms::RW, 1);
    drop(paused_after(&a));
    assert!(crate::cap::sweep_pending());
}

/// A revoke that comes while a pass is under way is not confirmed by it: its copies in a table already passed stay refused until a
/// later sweep frees them. Mutant `sweep-epoch-late`.
#[test]
fn pass_confirms_no_later_revoke() {
    let _g = wguard();
    let _task = SweepingTask::new();
    let (a, b) = (wtask(44), wtask(45));
    let r = root(&a, CapPerms::RW_DELEGATE, 5);
    let copy = dup(&a, &b, r).unwrap();
    let s = paused_after(&b);
    revoke_only(&a, r);
    finish(s);
    assert_eq!(last_sweep().revoked, 0, "the pass had been through the copy's table");
    assert!(crate::cap::revocation_in_flight(), "confirmed a revoke it did not see");
    assert!(!live(&b, copy), "a revoked copy resolves");
    assert!(crate::cap::sweep_pending());
    cap_store::sweep();
    assert_eq!((cap_store::occupied(b.tid), crate::cap::revocation_in_flight()), (0, false));
}

/// A copy of a revoked capability does not get behind the sweep: neither a move nor a copy takes it into a table already passed.
/// Mutant `sweep-move-escape`.
#[test]
fn revoked_copy_escapes_no_sweep() {
    let _g = wguard();
    let _task = SweepingTask::new();
    let (a, b, c) = (wtask(44), wtask(45), wtask(50));
    let r = root(&a, CapPerms::RW_DELEGATE, 5);
    let copy = dup(&a, &c, r).unwrap();
    root(&b, CapPerms::RW, 1);
    let s = paused_after(&b);
    revoke_only(&a, r);
    for dup in [false, true] {
        assert_eq!(dup_x(&c, &b, CapXfer::new(copy, dup)), Err(CapError::Revoked), "dup: {dup}");
    }
    assert_eq!(cap_store::move_cap(c.tid, b.tid, copy, None).map(|_| ()), Err(CapError::Revoked));
    finish(s);
    cap_store::sweep();
    assert_eq!((cap_store::occupied(b.tid), cap_store::occupied(c.tid)), (1, 0));
}

/// A copy whose parent was closed moves behind the sweep with a live parent: the pass that sees no child of the closed slot takes its
/// row away, and the copy does not need it.
#[test]
fn orphan_moves_behind_the_sweep() {
    let _g = wguard();
    let _task = SweepingTask::new();
    let (a, b, c) = (wtask(44), wtask(45), wtask(50));
    let r = root(&a, CapPerms::RW_DELEGATE, 5);
    let mid = dup(&a, &c, r).unwrap();
    let d = wtask(51);
    let leaf = dup(&c, &d, mid).unwrap();
    root(&b, CapPerms::RW, 1);
    close(&c, mid);
    let s = paused_after(&b);
    let moved = dup_x(&d, &b, CapXfer::new(leaf, false)).unwrap();
    finish(s);
    cap_store::sweep();
    assert!(!crate::cap::forwards_standing());
    assert!(live(&b, moved));
    assert!(anchored(&c, warrant(&b, moved).parent));
    revoke_only(&a, r);
    cap_store::sweep();
    assert!(!live(&b, moved), "it is still under its grandparent");
}

/// A revoke whose copies have no more than their slots stops at its budget: the copies are refused, and the sweeping task frees them.
/// The next revoke of the same Domain first pays for the rest. Mutants `revoke-no-budget`, `revoke-credit-off`.
#[test]
fn revoke_stops_at_its_budget() {
    let _g = wguard();
    let _task = SweepingTask::new();
    let a = wtask(44);
    let r = root(&a, CapPerms::RW_DELEGATE, 5);
    let holders: Vec<_> = (45..49).map(wtask).collect();
    let width = crate::cap::chunk::SLOTS.min(crate::cap::MAX_CAPS_PER_TASK);
    let copies: Vec<Vec<_>> = holders.iter().map(|t| (0..width).map(|_| dup(&a, t, r).unwrap()).collect()).collect();
    let left = || holders.iter().map(|t| cap_store::occupied(t.tid)).sum::<usize>();
    sweep_now();

    let budget = 48 + width as u32;
    let r = cap_store::revoke_within(a.tid, r, budget).expect("done");
    assert!(last_sweep().examined as usize <= budget as usize + width, "{:?}", last_sweep());
    assert!(left() >= 2 * width, "{} left", left());
    assert!(copies.iter().zip(&holders).all(|(hs, t)| hs.iter().all(|h| !live(t, *h))), "a copy resolves after the revoke");
    assert!(live(&a, r) && WOKEN.load(Ordering::SeqCst) >= 1);

    let more = dup(&a, &holders[0], r).unwrap();
    assert!(live(&holders[0], more), "a copy made after the revoke");
    let r = cap_store::revoke_within(a.tid, r, 1).expect("done");
    assert_eq!(left(), 1, "the rest of the first revoke was paid before the second");
    assert!(!live(&holders[0], more));
    cap_store::sweep();
    assert_eq!((left(), crate::cap::revocation_in_flight()), (0, false));
    assert!(live(&a, r));
}

/// A revoke of a type whose copies can have a mapping or a binding does not stop: nothing of a copy is left when it returns. An
/// endpoint capability without `READ` binds nothing. Mutant `revoke-mapped-bounded`.
#[test]
fn revoke_finishes_what_outlives_it() {
    let _g = wguard();
    let _task = SweepingTask::new();
    for (kind, perms, whole) in [
        (ty::SHM, CapPerms::RW_DELEGATE, true),
        (ty::MMIO, CapPerms::RW_DELEGATE, true),
        (ty::IOPORT, CapPerms::RW_DELEGATE, true),
        (ty::ENDPOINT, CapPerms::RW_DELEGATE, true),
        (ty::ENDPOINT, CapPerms::WRITE.union(CapPerms::DELEGATE), false),
        (ty::CONSOLE, CapPerms::WRITE.union(CapPerms::DELEGATE), false),
    ] {
        let (a, b) = (wtask(44), wtask(45));
        let r = cap_store::with_table(a.tid, |t| t.grant_raw(kind, perms, 3)).unwrap().unwrap();
        dup(&a, &b, r).unwrap();
        cap_store::revoke_within(a.tid, r, 1).expect("done");
        assert_eq!(cap_store::occupied(b.tid) == 0, whole, "{kind:?} {perms:?}");
        sweep_now();
    }
}
