// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How long a program goes on trying for a frame, who is ended for it, and that nobody else pays while the machine has frames.

use super::budget::{PageBudget, Pressure, OVER_MARGIN};
use super::shortage_rule::{note_starved, starved, tries_in, Call, Holder, Holders, Lack, Relief, Rules, Shortage, Turn, Waiter, Waits, Who};

/// Sleeps of 150 ms, and looks 300 ms apart.
const TRY: u64 = 150;
const WINDOW: u64 = 300;
const RULES: Rules = Rules { tries: 12, fresh: 2000 };
const PAGE: u64 = 0x5000;

type W = Waits<4>;

/// Slot 0 is the component manager's.
fn who(slot: usize) -> Who {
    Who { slot, tid: 100 + slot as u32, rt: false, manager: slot == 0 }
}

fn dry(w: &mut W, slot: usize, now: u64) -> Turn {
    w.failed(who(slot), PAGE, Lack::Machine, now, &RULES)
}

fn look(w: &mut W, now: u64) -> Option<Call> {
    w.look(now, &RULES, |_, _| true)
}

fn waiter(slot: usize) -> Waiter {
    Waiter { slot, tid: 100 + slot as u32 }
}

#[test]
fn wait_fits_in_its_time() {
    assert_eq!(tries_in(2000, 100, 150), 12);
    assert!(12 * 150 + 2 * 100 <= 2000, "with the two looks that follow");
    assert_eq!(tries_in(500, 60_000, 60_050), 1, "a poll longer than the wait is still one wait");
}

/// Mutants `wait-never-due`, `wait-ends-before-look`.
#[test]
fn dry_machine_waits_for_look() {
    let mut w = W::new();
    assert_eq!(dry(&mut w, 1, 0), Turn::First);
    for t in 1..12 {
        assert_eq!(dry(&mut w, 1, t * TRY), Turn::Again);
        assert_eq!(look(&mut w, t * TRY), Some(Call { due: false, longest: waiter(1), manager: false }));
    }
    assert_eq!(dry(&mut w, 1, 12 * TRY), Turn::Again, "who ends is the look's to say");
    assert!(look(&mut w, 12 * TRY).is_some_and(|c| c.due));
    assert!(w.pick(waiter(1)));
    assert_eq!(dry(&mut w, 1, 13 * TRY), Turn::End);
    assert_eq!((w.waiting(), look(&mut w, 14 * TRY)), (0, None));
    assert!(!w.pick(waiter(1)), "it does not wait any more");
}

/// Frames are free, or the page would not stay: the program that waits is the one that ends, and no look is asked for anything.
/// Mutants `own-lack-waits-for-ever`, `own-lack-calls-the-look`.
#[test]
fn free_frames_end_waiter_alone() {
    let mut w = W::new();
    let fail = |w: &mut W, now| w.failed(who(2), PAGE, Lack::Own, now, &RULES);
    assert_eq!(fail(&mut w, 0), Turn::First);
    for t in 1..12 {
        assert_eq!(fail(&mut w, t * TRY), Turn::Again);
        assert_eq!(look(&mut w, t * TRY), None, "nobody else is asked to pay");
    }
    assert_eq!(fail(&mut w, 12 * TRY), Turn::End);
}

/// Mutant `rt-waits-on`.
#[test]
fn rt_task_has_one_retry() {
    let mut w = W::new();
    let mut fail = |now| w.failed(Who { rt: true, ..who(3) }, PAGE, Lack::Machine, now, &RULES);
    assert_eq!((fail(0), fail(TRY)), (Turn::First, Turn::End));
}

/// No pick comes, with looks or without: the reclaim task is held, or waits for a program that ignores its request. The waits end
/// one after another, each with a whole wait more for what the one before gave back, and the component manager's last.
/// Mutants `cap-waits-for-ever`, `cap-ends-all`, `cap-ends-the-manager`.
#[test]
fn unanswered_waits_end_in_order() {
    for looked in [false, true] {
        let mut w = W::new();
        let mut ends = Vec::new();
        for t in 0..100 {
            for slot in 0..3 {
                if ends.iter().all(|&(s, _)| s != slot) && dry(&mut w, slot, t * TRY) == Turn::End {
                    ends.push((slot, t));
                }
            }
            if looked {
                look(&mut w, t * TRY);
            }
        }
        assert_eq!(ends, [(1, 48), (2, 59), (0, 71)]);
    }
}

/// A program that was stopped while it waited does not keep the next one waiting. Mutant `cap-waits-for-the-gone`.
#[test]
fn gone_waiter_holds_nobody_up() {
    let mut w = W::new();
    dry(&mut w, 1, 0);
    let end = (0..60).find(|&t| dry(&mut w, 2, t * TRY) == Turn::End);
    assert_eq!(end, Some(48));
}

/// A program is due by its waits for a frame the machine does not have. Those for another reason do not count.
/// Mutant `due-counts-own-lack`.
#[test]
fn due_counts_dry_waits() {
    let mut w = W::new();
    let mut now = 0;
    let mut fail = |w: &mut W, lack| {
        now += TRY;
        assert_ne!(w.failed(who(1), PAGE, lack, now, &RULES), Turn::End);
        look(w, now).map(|c| c.due)
    };
    fail(&mut w, Lack::Machine);
    for _ in 0..11 {
        assert_eq!(fail(&mut w, Lack::Own), None);
    }
    for _ in 0..11 {
        assert_eq!(fail(&mut w, Lack::Machine), Some(false));
    }
    assert_eq!(fail(&mut w, Lack::Machine), Some(true));
}

/// A page that was had, another page or a long gap begins another wait.
/// Mutants `settled-wait-kept`, `gap-counts-as-wait`.
#[test]
fn served_program_starts_over() {
    let mut w = W::new();
    let restarts = |w: &mut W, now| assert_eq!(dry(w, 1, now), Turn::First);
    restarts(&mut w, 0);
    assert_eq!(dry(&mut w, 1, TRY), Turn::Again);
    assert!(!w.settled(1) && w.waiting() == 0);
    restarts(&mut w, 2 * TRY);
    let other = Who { tid: 201, ..who(1) };
    assert_eq!(w.failed(who(1), PAGE + 0x1000, Lack::Machine, 3 * TRY, &RULES), Turn::First, "another page");
    assert_eq!(w.failed(other, PAGE + 0x1000, Lack::Machine, 3 * TRY, &RULES), Turn::First, "another task");
    assert_eq!(w.waiting(), 1);
    assert_eq!(look(&mut w, 3 * TRY + 2000), None, "it has not failed for as long as a wait lasts");
    assert_eq!(w.failed(other, PAGE + 0x1000, Lack::Machine, 9000, &RULES), Turn::First, "the machine slept");
    assert!(w.pick(Waiter { slot: 1, tid: 201 }));
    assert!(w.settled(1), "it was told to end, and has its page");
}

/// Mutant `manager-ends-first`.
#[test]
fn manager_ends_last() {
    let mut w = W::new();
    dry(&mut w, 0, 0);
    dry(&mut w, 2, 10);
    dry(&mut w, 1, 20);
    assert_eq!(look(&mut w, 30), Some(Call { due: false, longest: waiter(2), manager: false }), "the longest but the manager");
    w.settled(2);
    let gone = w.look(40, &RULES, |slot, _| slot != 1);
    assert_eq!(gone, Some(Call { due: false, longest: waiter(0), manager: true }), "the only one left");
    assert_eq!(w.waiting(), 1, "the wait of a task that is gone goes with it");
}

const DUE: Call = Call { due: true, longest: Waiter { slot: 1, tid: 101 }, manager: false };
const NOBODY: Holder = Holder { key: 0, pages: 0 };
const PAYS: Holder = Holder { key: 7, pages: 50 };
const OTHER: Holder = Holder { key: 9, pages: 90 };

/// First the furthest past its base, then the list, then the longest waiting, one a window, and before each the CPUs' caches.
/// Mutants `relief-list-first`, `relief-no-window`, `relief-skips-the-waiter`, `relief-caches-not-asked`, `relief-caches-asked-once`.
#[test]
fn relief_goes_in_order() {
    let mut s = Shortage::new();
    let mut see = |now, worst, listed| s.look(now, WINDOW, &DUE, false, worst, || listed);
    assert_eq!(see(0, PAYS, Some(4)), Relief::Caches, "free frames first");
    assert_eq!(see(100, PAYS, Some(4)), Relief::Over(PAYS), "the look after found none");
    assert_eq!(see(200, NOBODY, Some(4)), Relief::Nothing);
    assert_eq!(see(399, NOBODY, Some(4)), Relief::Nothing, "its memory has the window to come back");
    assert_eq!(see(400, NOBODY, Some(4)), Relief::Caches, "and may lie in a cache now");
    assert_eq!(see(500, NOBODY, Some(4)), Relief::Listed(4));
    assert_eq!(see(800, NOBODY, None), Relief::Caches);
    assert_eq!(see(900, NOBODY, None), Relief::Waiter(DUE.longest));
}

/// Mutants `relief-before-due`, `relief-while-ending`.
#[test]
fn relief_waits_its_turn() {
    let mut s = Shortage::new();
    let early = Call { due: false, ..DUE };
    for t in 0..10 {
        assert_eq!(s.look(t * 100, WINDOW, &early, false, PAYS, || Some(4)), Relief::Nothing, "the wait is not over");
        assert_eq!(s.look(t * 100, WINDOW, &DUE, true, PAYS, || Some(4)), Relief::Nothing, "one is still ending");
    }
    assert_eq!(s.look(1000, WINDOW, &DUE, false, PAYS, || None), Relief::Caches);
    assert_eq!(s.look(1100, WINDOW, &DUE, false, PAYS, || None), Relief::Over(PAYS));
}

/// Mutants `relief-one-look`, `relief-unsure-for-ever`.
#[test]
fn two_looks_must_agree() {
    let mut s = Shortage::new();
    let mut see = |now, worst| s.look(now, WINDOW, &DUE, false, worst, || None);
    assert_eq!(see(0, PAYS), Relief::Caches);
    assert_eq!(see(100, OTHER), Relief::Nothing, "a page may count twice on its way");
    assert_eq!(see(200, PAYS), Relief::Over(PAYS), "and looks that never agree are no reason to wait for ever");
}

/// Mutant `relief-hold-forgotten`.
#[test]
fn free_frames_end_the_shortage() {
    let mut s = Shortage::new();
    assert_eq!(s.look(0, WINDOW, &DUE, false, PAYS, || None), Relief::Caches);
    s.hold();
    assert_eq!(s.look(100, WINDOW, &DUE, false, PAYS, || None), Relief::Caches, "a new shortage has its own two looks");
}

/// Mutants `spared-domain-pays`, `ended-domain-pays`, `largest-hides-the-spared`.
#[test]
fn spared_holder_is_named() {
    let mut h = Holders::default();
    h.offer(1, 500, [0, 400], true, false);
    h.offer(2, 300, [0, 200], false, true);
    h.offer(3, 200, [0, 60], false, false);
    h.offer(4, 90, [0, 70], false, false);
    assert_eq!(h, Holders { worst: Holder { key: 4, pages: 70 }, resident: false, largest: Holder { key: 1, pages: 500 }, spared: true });
}

/// Who is past its base with pages in memory alone goes before one that is so only with its stored pages, however many.
/// Mutant `resident-excess-no-rank`.
#[test]
fn resident_excess_goes_first() {
    let mut h = Holders::default();
    h.offer(1, 900, [0, 800], false, false);
    h.offer(2, 200, [20, 90], false, false);
    h.offer(3, 300, [30, 40], false, false);
    h.offer(4, 950, [0, 850], false, false);
    assert_eq!((h.worst, h.resident), (Holder { key: 3, pages: 30 }, true));
}

/// Mutants `promise-counts-tables`, `over-base-no-margin`, `over-base-reads-stored-first`, `over-base-is-the-limit`.
#[test]
fn base_counts_what_is_stored() {
    let b = PageBudget::new();
    b.charge_restore(60);
    assert_eq!(b.over_base(|| 30, 2), [60, 90], "no limit: nothing was promised");
    b.set_limit(80);
    assert_eq!(b.over_base(|| 20, 0), [0, 0]);
    assert_eq!(b.over_base(|| 20 + OVER_MARGIN - 1, 0), [0, 0], "a few pages are nobody's fault");
    assert_eq!(b.over_base(|| 20 + OVER_MARGIN, 0), [0, OVER_MARGIN]);
    assert_eq!(b.over_base(|| 60, 10), [0, 30], "a table a promised page brings is not held against it");
    let comes_back = || {
        b.charge_restore(20);
        20
    };
    assert_eq!(b.over_base(comes_back, 0), [0, 0], "a page that comes back meanwhile counts once");

    let big = PageBudget::new();
    big.set_limit(6400);
    big.charge_restore(6400);
    assert_eq!((big.over_base(|| 99, 0), big.over_base(|| 100, 0)), ([0, 0], [0, 100]), "1/64 of the base");

    let _pool = super::budget_tests::pool(100);
    let grown = PageBudget::new();
    grown.set_limit(100);
    grown.set_ceiling(200);
    assert!(grown.charge_request(200, true).is_ok());
    assert_eq!(grown.over_base(|| 0, 0), [100, 100], "what it grew by was not promised");
}

/// Mutant `short-restore-counted-twice`.
#[test]
fn short_restore_counts_once() {
    let b = PageBudget::new();
    b.set_limit(8);
    b.charge_restore(6);
    b.note_short(2);
    assert!(b.charge_request(1, false).is_err(), "8 pages are promised, and 8 are its own already");
    b.charge_restore(1);
    b.discharge(1);
    assert!(b.charge_request(1, false).is_ok(), "one of the stored pages is back, and gone");
    b.note_short(0);
    assert!(b.charge_request(1, false).is_ok());
}

/// Mutant `pressure-stored-uncounted`.
#[test]
fn refused_while_short_is_critical() {
    let b = PageBudget::new();
    b.set_limit(100);
    b.set_watermarks(60, 80);
    assert!(b.charge(90));
    assert_eq!(b.pressure_change().map(|(_, to)| to), Some(Pressure::Warning));
    b.note_short(10);
    assert!(b.charge_request(1, false).is_err(), "90 pages are its own and 10 more are stored");
    assert_eq!(b.pressure_change().map(|(_, to)| to), Some(Pressure::Critical), "the refusal and the level count the same pages");
    b.note_short(0);
    b.discharge(50);
    assert_eq!(b.pressure_change().map(|(_, to)| to), Some(Pressure::Normal));
}

#[test]
fn starved_access_is_counted() {
    let before = starved();
    note_starved();
    assert!(starved() > before);
}
