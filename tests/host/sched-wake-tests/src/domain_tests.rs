// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The domain table is one process-wide static. Every test takes `serial` and leaves the table as it found it.

use crate::domain::{self, Key, DOMAINS_MAX, NONE};
use std::sync::{Mutex, MutexGuard};

static SERIAL: Mutex<()> = Mutex::new(());

pub(crate) fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn free_all(key: Key) {
    while domain::live(key) != 0 {
        domain::leave(key);
    }
}

#[test]
fn a_domain_is_created_joined_and_freed_by_its_last_member() {
    let _s = serial();
    let base = domain::count();
    let k = domain::create().expect("a free domain");
    assert_ne!(k, NONE, "a domain's key is never the null key");
    assert_eq!(domain::live(k), 1, "the creator's task is the first member");
    assert!(!domain::shared(k), "one member shares nothing");
    assert_eq!(domain::count(), base + 1);

    assert!(domain::join(k), "a thread joins a live domain");
    assert_eq!(domain::live(k), 2);
    assert!(domain::shared(k), "two members share the table: a thread's exit must not wipe it");

    assert!(!domain::leave(k), "the first to go is not the last");
    assert_eq!(domain::live(k), 1);
    assert!(!domain::shared(k), "the survivor owns the table alone");
    assert_eq!(domain::count(), base + 1, "the domain stays while a member lives");

    assert!(domain::leave(k), "the last member frees the domain");
    assert_eq!(domain::live(k), 0);
    assert_eq!(domain::count(), base, "the slot is free again");
    assert!(domain::info(k).is_none(), "a freed domain has no state to read");
}

#[test]
fn a_key_that_names_no_domain_changes_nothing() {
    let _s = serial();
    let k = domain::create().unwrap();
    assert!(domain::leave(k));
    let base = domain::count();
    assert!(!domain::join(k), "nobody joins an ended domain");
    assert!(!domain::leave(k), "an ended domain has no last member");
    assert!(!domain::join(NONE) && !domain::leave(NONE), "the null key names none");
    assert_eq!(domain::count(), base);
}

#[test]
fn a_reused_slot_gets_a_new_generation_and_the_old_key_stays_dead() {
    let _s = serial();
    let a = domain::create().unwrap();
    domain::set_limit(a, 100);
    assert_eq!(domain::charge(a, 7), Some(7));
    assert!(domain::leave(a));

    let b = domain::create().unwrap();
    assert_eq!(domain::index(a), domain::index(b), "the freed slot is the first free one");
    assert_ne!(a, b, "same slot, new generation");
    assert_eq!(domain::live(b), 1);

    // The old key must not reach the successor, whatever it asks.
    assert_eq!(domain::live(a), 0);
    assert_eq!(domain::charge(a, 1), None, "a charge through a dead key is refused");
    domain::discharge(a, 1);
    domain::discharge(a, 5);
    domain::set_limit(a, 3);
    assert!(!domain::join(a), "a dead key cannot join the successor");
    assert!(!domain::leave(a), "a dead key cannot free the successor");
    assert_eq!(domain::live(b), 1, "the successor kept its member");
    assert_eq!(domain::used_limit(b), (0, 0), "and its budget: nothing leaked across the generations");
    assert_eq!(domain::charge(b, 2), Some(2), "the successor's own charge is not disturbed by a discharge through the dead key");
    free_all(b);
}

/// What other tables keep for a slot is cleared before anyone can find the new Domain there, and only when there is one.
///
/// Mutant `domain-live-before-fresh`.
#[test]
fn slot_is_cleared_before_live() {
    let _s = serial();
    let a = domain::create().unwrap();
    let slot = domain::index(a);
    assert!(domain::leave(a));
    let cleared = std::cell::Cell::new(None);
    let b = domain::create_child_with(domain::NONE, |i| {
        assert_eq!(domain::slot_wakes(i), None, "a reader found the Domain before its slot was cleared");
        cleared.set(Some(i));
    })
    .unwrap();
    assert_eq!((domain::index(b), cleared.get()), (slot, Some(slot)));
    assert_eq!(domain::slot_wakes(slot), Some((b, [0])));
    assert_eq!(domain::create_child_with(a, |_| panic!("no Domain was made")), None, "a dead parent");
    free_all(b);
}

#[test]
fn a_new_domain_starts_from_nothing() {
    let _s = serial();
    let a = domain::create().unwrap();
    domain::set_limit(a, 50);
    domain::set_mem_locked(a, true);
    domain::begin_login(a, 7, domain::LoginOrigin::Console);
    domain::set_partition(a, 3);
    domain::set_measurement(a, [0xAB; 32]);
    assert_eq!(domain::charge(a, 10), Some(10));
    domain::discharge(a, 4);
    assert!(domain::leave(a));

    let b = domain::create().unwrap();
    assert_eq!(domain::used_limit(b), (0, 0), "no budget inherited");
    assert_eq!(domain::peak(b), 0);
    assert!(!domain::mem_locked(b), "no memory policy inherited");
    let i = domain::info(b).unwrap();
    assert_eq!(
        (i.live, i.owner_root, i.console_login, i.partition_id, i.measurement),
        (1, 0, false, 0, [0; 32]),
        "no identity inherited"
    );
    assert_eq!(domain::charge(b, 1), Some(1), "nothing of the old domain is carried into the new one");
    free_all(b);
}

#[test]
fn the_hook_fields_are_kept() {
    let _s = serial();
    let k = domain::create().unwrap();
    domain::begin_login(k, 0xD10, domain::LoginOrigin::Console);
    domain::set_partition(k, 9);
    domain::set_measurement(k, [7; 32]);
    let i = domain::info(k).unwrap();
    assert_eq!((i.owner_root, i.partition_id), (0xD10, 9));
    assert_eq!(i.measurement, [7; 32]);
    free_all(k);
}

/// Console login: the session of a user is a subtree. A Domain created beneath
/// one is the same user's, a root is the system's, and a slot that is reused
/// by a Domain of another lineage starts from 0 again.
///
/// The root of a subtree is what its spawned children (and theirs) name as
/// their root: one key per application, however many it spawns; a key that
/// names no live Domain has none.
#[test]
fn a_subtree_names_its_root() {
    let _s = serial();
    let app = domain::create().unwrap();
    let child = domain::create_child(app).unwrap();
    let grandchild = domain::create_child(child).unwrap();
    let other = domain::create().unwrap();
    assert_eq!((domain::root_of(app), domain::root_of(child), domain::root_of(grandchild)), (app, app, app));
    assert_eq!(domain::root_of(other), other);
    assert_eq!(domain::root_of(NONE), NONE);
    for k in [grandchild, child, app, other] {
        free_all(k);
    }
}

/// A sibling reads the measurement while exec writes it: never half of each.
#[test]
fn a_measurement_is_never_torn() {
    let _s = serial();
    let k = domain::create().unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut b = 0u8;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                b = b.wrapping_add(1);
                domain::set_measurement(k, [b; 32]);
            }
        })
    };
    for _ in 0..200_000 {
        let m = domain::measurement(k).unwrap();
        assert!(m.iter().all(|&x| x == m[0]), "a torn measurement: {m:?}");
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    free_all(k);
}

static SWEPT: Mutex<Vec<u32>> = Mutex::new(Vec::new());

pub(crate) fn note_sweep(slot: u32) {
    SWEPT.lock().unwrap_or_else(|e| e.into_inner()).push(slot);
}

fn swept() -> Vec<u32> {
    std::mem::take(&mut *SWEPT.lock().unwrap_or_else(|e| e.into_inner()))
}

/// A slot's last generation, then the wrap: the old handles are revoked before the
/// first generation is handed out again, and only for that slot.
#[test]
fn the_wrap_sweeps_the_slot() {
    let _s = serial();
    domain::set_sweep_hook(note_sweep);
    let first = domain::create().unwrap();
    let slot = domain::index(first);
    assert!(domain::leave(first));
    assert!(domain::seed_gen(slot, domain::LAYOUT.gen_max() - 1));
    swept();

    let last = domain::create().unwrap();
    assert_eq!((domain::index(last), domain::LAYOUT.gen(last)), (slot, domain::LAYOUT.gen_max()), "the last generation");
    assert_eq!(swept(), Vec::<u32>::new(), "nothing to sweep before the wrap");
    assert!(domain::leave(last));

    let again = domain::create().unwrap();
    assert_eq!(swept(), vec![slot as u32], "the wrap sweeps the slot once");
    assert_eq!((domain::index(again), domain::LAYOUT.gen(again)), (slot, 1), "and starts it again");
    assert_ne!(again, last);
    assert_eq!(domain::live(last), 0, "the last key stays dead");
    free_all(again);
}

/// A key comes back after its slot's generation wraps; the label does not.
///
/// Mutant: `vdso-domain-label-reused`.
#[test]
fn label_survives_a_wrap() {
    let _s = serial();
    domain::set_sweep_hook(note_sweep);
    let probe = domain::create().unwrap();
    let slot = domain::index(probe);
    assert!(domain::leave(probe));
    assert!(domain::seed_gen(slot, 0));
    let first = domain::create().unwrap();
    let label = domain::launch_id(first);
    assert!(domain::leave(first));
    assert!(domain::seed_gen(slot, domain::LAYOUT.gen_max()));
    let again = domain::create().unwrap();
    assert_eq!(again, first, "the key is given a second time");
    assert_ne!(domain::launch_id(again), label);
    assert_eq!(domain::launch_id(again) as u32, again, "the low half is the key");
    free_all(again);
}

/// The launches of two boots have two ids, though the keys come back, and a slot whose ids are all spent is used no more.
///
/// **Canary (mutants `launch-id-without-boot`, `launch-id-wraps-over`).** A record of today names a program of yesterday.
#[test]
fn launch_ids_never_repeat() {
    let _s = serial();
    domain::set_sweep_hook(note_sweep);
    let d = domain::create().unwrap();
    let of = |boot: u32| {
        domain::set_boot(boot);
        domain::launch_id(d)
    };
    let (one, two, last) = (of(1), of(2), of((1 << 24) - 1));
    assert!(one != two && two != last && [one, two, last].iter().all(|id| *id as u32 == d));
    assert_eq!(domain::launch_id(domain::NONE), 0);
    domain::set_boot(0);
    let slot = domain::index(d);
    assert!(domain::leave(d));
    assert!(domain::seed_wraps(slot, 255) && domain::seed_gen(slot, domain::LAYOUT.gen_max()));
    let other = domain::create().unwrap();
    assert_ne!(domain::index(other), slot, "its ids would come back");
    assert!(domain::seed_wraps(slot, 0) && domain::seed_gen(slot, 0));
    free_all(other);
}

/// **A record's subject has the launch of its key's own Domain, or none**: once the slot was taken again nothing says how often it wrapped
/// since.
///
/// **Canary (mutant `recorded-launch-of-the-heir`).** The old key gets the id a later Domain will have.
#[test]
fn old_key_names_no_heir() {
    let _s = serial();
    domain::set_sweep_hook(note_sweep);
    let probe = domain::create().unwrap();
    let slot = domain::index(probe);
    assert!(domain::leave(probe));
    assert!(domain::seed_gen(slot, 4));
    let old = domain::create().unwrap();
    let id = domain::launch_id(old);
    assert_eq!(domain::recorded_launch(old), id);
    assert!(domain::leave(old));
    assert_eq!(domain::recorded_launch(old), id, "it ended, and nobody has its place");
    assert!(domain::seed_gen(slot, domain::LAYOUT.gen_max()));
    let heir = domain::create().unwrap();
    assert_eq!(domain::index(heir), slot);
    assert_ne!(domain::launch_id(old), id, "the slot wrapped");
    assert_eq!(domain::recorded_launch(old), 0);
    assert_eq!((domain::recorded_launch(heir), domain::recorded_launch(domain::NONE)), (domain::launch_id(heir), 0));
    free_all(heir);
}

/// Canary: reuse the slot when no sweep is installed (`create_child`); the last key comes back.
#[test]
fn unswept_wraps_retire_the_slot() {
    let _s = serial();
    domain::SWEEP_HOOK.clear_for_tests();
    let first = domain::create().unwrap();
    let slot = domain::index(first);
    assert!(domain::leave(first));
    assert!(domain::seed_gen(slot, domain::LAYOUT.gen_max()));
    let next = domain::create().unwrap();
    let again = domain::create().unwrap();
    assert!(domain::index(next) != slot && domain::index(again) != slot, "the unswept slot is never handed out");
    assert!(domain::seed_gen(slot, 0), "a retired slot holds no member");
    free_all(next);
    free_all(again);
    domain::set_sweep_hook(note_sweep);
}

/// Canary `domain-orphan-root-canary`: the child of a dead Domain becomes an unbound root.
#[test]
fn dead_parents_have_no_children() {
    let _s = serial();
    let parent = domain::create().unwrap();
    free_all(parent);
    let base = domain::count();
    assert_eq!(domain::create_child(parent), None, "no unbound root in its place");
    assert_eq!(domain::count(), base, "and no slot taken");
}

#[test]
fn the_generation_fills_spare_bits() {
    let l = domain::LAYOUT;
    assert!(DOMAINS_MAX <= 1 << l.idx_bits() && DOMAINS_MAX > 1 << (l.idx_bits() - 1));
    assert_eq!(l.idx_bits() + l.gen_bits(), 32);
    assert!(l.gen_bits() >= 16);
}

/// **Canary.** Delete the inheritance in `create_child`: the child reads 0 and
/// the first assertion fails.
#[test]
fn the_user_root_is_inherited_down_a_subtree_and_nowhere_else() {
    let _s = serial();
    let session = domain::create().unwrap();
    assert!(domain::begin_login(session, 4242, domain::LoginOrigin::Console));
    let job = domain::create_child(session).unwrap();
    let grandjob = domain::create_child(job).unwrap();
    assert_eq!(domain::info(job).unwrap().owner_root, 4242, "a job of the session is the user's");
    assert_eq!(domain::info(grandjob).unwrap().owner_root, 4242, "so is what the job starts");
    let other = domain::create().unwrap();
    assert_eq!(domain::info(other).unwrap().owner_root, 0, "a root Domain is the system's");
    assert_eq!(domain::info(session).unwrap().owner_root, 4242);
    // Narrowing the root of a Domain does not reach back to its parent.
    assert!(domain::begin_login(grandjob, 7, domain::LoginOrigin::Console));
    assert_eq!(domain::info(job).unwrap().owner_root, 4242);
    free_all(grandjob);
    free_all(job);
    free_all(session);
    assert!(!domain::begin_login(session, 1, domain::LoginOrigin::Console), "a dead key names no domain");
    let reused = domain::create().unwrap();
    assert_eq!(domain::info(reused).unwrap().owner_root, 0, "a reused slot is not the old user's");
    free_all(reused);
    free_all(other);
}

const ME: u32 = 11;

/// `task` arms a grant for `root` in `key` at second 0.
fn arm(key: domain::Key, task: u32, root: u64, until_s: u64) -> bool {
    domain::arm_login_grant(key, domain::LoginGrant { task, root, origin: domain::LoginOrigin::Console, until_s }, 0)
}

fn take(key: domain::Key, task: u32, now_s: u64) -> Option<u64> {
    domain::take_login_grant(key, task, now_s).map(|g| g.root)
}

/// Console login: the grant `login` arms is spent by one spawn and by nobody
/// else, lapses with time, is replaced by its own task and not stacked, and a
/// reused slot does not inherit the old Domain's.
///
/// **Canary.** Delete the expiry filter in `take_login_grant`: the lapsed
/// grant is honoured and the third assertion fails. Delete the `take()`: the
/// grant is spent twice and the second assertion fails.
#[test]
fn a_login_grant_is_spent_once_lapses_and_is_not_inherited() {
    let _s = serial();
    let d = domain::create().unwrap();
    assert_eq!(take(d, ME, 0), None, "nothing armed, nothing to spend");
    assert!(arm(d, ME, 7, 100));
    assert_eq!(take(d, ME, 50), Some(7));
    assert_eq!(take(d, ME, 50), None, "one credential, one session");
    assert!(arm(d, ME, 7, 100));
    assert_eq!(take(d, ME, 101), None, "a lapsed grant admits nobody");
    assert_eq!(take(d, ME, 50), None, "and is not kept for a later look");
    assert!(arm(d, ME, 1, 100));
    assert!(arm(d, ME, 2, 100));
    assert!(!arm(d, ME + 1, 3, 100), "another task's credential does not");
    assert_eq!(take(d, ME + 1, 0), None, "nor may it spend this one");
    assert_eq!(take(d, ME, 0), Some(2), "the last credential replaces the first");
    assert_eq!(take(d, ME, 0), None);
    // The system's own session is root 0 and is a grant like any other.
    assert!(arm(d, ME, 0, 10));
    assert_eq!(take(d, ME, 0), Some(0));
    // A child Domain starts without the parent's grant.
    assert!(arm(d, ME, 9, 100));
    let child = domain::create_child(d).unwrap();
    assert_eq!(take(child, ME, 0), None);
    free_all(child);
    free_all(d);
    assert!(!arm(d, ME, 1, 1), "a dead key names no domain");
    let reused = domain::create().unwrap();
    assert_eq!(take(reused, ME, 0), None, "a reused slot is not the old Domain's");
    free_all(reused);
}

/// The resource partition (Ssqosid RCID and peers): the switch path reads it
/// by key, a child Domain starts in its creator's, a root and a reused slot in
/// partition 0, and the null key is partition 0.
#[test]
fn the_partition_is_read_by_key_and_inherited_by_a_child() {
    let _s = serial();
    assert_eq!(domain::partition_of(NONE), 0, "the null key is the default partition");
    let root = domain::create().unwrap();
    assert_eq!(domain::partition_of(root), 0, "a root starts in the default partition");
    domain::set_partition(root, 7);
    assert_eq!(domain::partition_of(root), 7);
    assert_eq!(domain::info(root).unwrap().partition_id, 7, "introspection reports the same value");

    let child = domain::create_child(root).unwrap();
    assert_eq!(domain::partition_of(child), 7, "a child runs where its creator does");
    domain::set_partition(child, 9);
    assert_eq!((domain::partition_of(root), domain::partition_of(child)), (7, 9), "the row moves the child only");
    let grandchild = domain::create_child(child).unwrap();
    assert_eq!(domain::partition_of(grandchild), 9);

    // A key that names no live Domain changes nothing.
    free_all(grandchild);
    domain::set_partition(grandchild, 5);
    free_all(child);
    free_all(root);
    // The freed slots come back clean, whoever held them.
    let again = domain::create().unwrap();
    assert_eq!(domain::partition_of(again), 0, "a reused slot is not in the old occupant's partition");
    free_all(again);
}

#[test]
fn charges_are_all_or_nothing_and_shared_by_every_member() {
    let _s = serial();
    let k = domain::create().unwrap();
    assert!(domain::join(k), "a second thread");
    domain::set_limit(k, 10);

    // Either member charges the one budget: the key is the whole identity.
    assert_eq!(domain::charge(k, 4), Some(4));
    assert_eq!(domain::charge(k, 3), Some(7));
    assert_eq!(domain::charge(k, 4), None, "7 + 4 would pass the limit of 10");
    assert_eq!(domain::used_limit(k), (7, 10), "a refused charge takes nothing");
    assert_eq!(domain::charge(k, 3), Some(10), "exactly the limit fits");
    assert_eq!(domain::peak(k), 10);

    domain::discharge(k, 6);
    assert_eq!(domain::used_limit(k), (4, 10));
    assert_eq!(domain::peak(k), 10, "the high-water mark survives a discharge");
    domain::discharge(k, 99);
    assert_eq!(domain::used_limit(k), (0, 10), "an over-discharge floors at zero");

    assert_eq!(domain::charge(k, 8), Some(8));
    domain::reset_budget(k);
    assert_eq!(domain::used_limit(k), (0, 10), "a new address space starts empty, keeps the limit");
    assert_eq!(domain::peak(k), 0);

    // 0 = unlimited.
    domain::set_limit(k, 0);
    assert_eq!(domain::charge(k, 100_000), Some(100_000));

    // A thread's exit leaves the budget with the domain.
    assert!(!domain::leave(k));
    assert_eq!(domain::used_limit(k).0, 100_000);
    free_all(k);
}

#[test]
fn frames_freed_by_another_task_come_off_at_once() {
    let _s = serial();
    let k = domain::create().unwrap();
    domain::set_limit(k, 10);
    assert_eq!(domain::charge(k, 10), Some(10));
    assert_eq!(domain::charge(k, 1), None, "full");
    domain::discharge(k, 4);
    assert_eq!(domain::used_limit(k).0, 6, "applied at once, from any context");
    assert_eq!(domain::charge(k, 3), Some(9), "10 - 4 + 3");
    assert_eq!(domain::charge(k, 2), None, "refused on what the domain holds now (9 + 2 > 10)");
    free_all(k);
}

/// **Charges from several harts, and across Domains, are race-free.** Eight
/// threads charge one Domain one page at a time against a limit of 1000: the
/// grants are exactly the limit and `used` equals them. Then four threads each
/// charge and give back across two Domains, as a MOVE does from one Domain's
/// thread to the other's: neither count is ever lost or doubled and both end
/// where they began.
///
/// **Canary** `budget-racy-charge-canary` (the pulled `budget.rs` the mm shim
/// declares, run through `tests/host/mm-tests`' twin of the first half): the
/// limit test and the store are two steps and the totals disagree.
#[test]
fn charges_from_many_harts_and_across_domains_never_race() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let _s = serial();
    const LIMIT: u32 = 1000;
    let k = domain::create().unwrap();
    domain::set_limit(k, LIMIT);
    let granted = AtomicU32::new(0);
    std::thread::scope(|sc| {
        for _ in 0..8 {
            sc.spawn(|| {
                for _ in 0..50_000 {
                    if domain::charge(k, 1).is_some() {
                        granted.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(granted.load(Ordering::Relaxed), LIMIT, "the grants passed the limit or fell short");
    assert_eq!(domain::used_limit(k).0, LIMIT, "a charge was lost");
    assert!(domain::peak(k) <= LIMIT);
    free_all(k);

    let (a, b) = (domain::create().unwrap(), domain::create().unwrap());
    assert_eq!(domain::charge(a, 400), Some(400));
    std::thread::scope(|sc| {
        for t in 0..4 {
            sc.spawn(move || {
                // What a MOVE does from one Domain's thread to the other's:
                // charge the receiver, give the sender's back. Every give-back
                // matches a charge of its own, so no discharge saturates.
                let (x, y) = if t % 2 == 0 { (a, b) } else { (b, a) };
                for _ in 0..20_000 {
                    assert!(domain::charge(y, 10).is_some());
                    assert!(domain::charge(x, 10).is_some());
                    domain::discharge(y, 10);
                    domain::discharge(x, 10);
                }
            });
        }
    });
    let (ua, ub) = (domain::used_limit(a).0, domain::used_limit(b).0);
    assert_eq!((ua, ub), (400, 0), "a charge was lost or doubled across the Domains");
    free_all(a);
    free_all(b);
}

#[test]
fn the_memory_policy_is_the_domains() {
    let _s = serial();
    let k = domain::create().unwrap();
    assert!(!domain::mem_locked(k));
    domain::set_mem_locked(k, true);
    assert!(domain::mem_locked(k));
    domain::set_mem_locked(k, false);
    assert!(!domain::mem_locked(k));
    domain::set_mem_locked(k, true);
    assert!(domain::leave(k));
    assert!(!domain::mem_locked(k), "an ended domain is locked against nothing");
}

#[test]
fn there_is_a_domain_for_every_task_slot_and_no_more() {
    let _s = serial();
    let base = domain::count();
    let mut keys = Vec::new();
    while let Some(k) = domain::create() {
        keys.push(k);
        assert!(keys.len() <= DOMAINS_MAX, "created more domains than slots");
    }
    assert_eq!(base + keys.len(), DOMAINS_MAX, "the table filled exactly");
    assert!(domain::create().is_none(), "full is refused, not overwritten");

    let gone = keys.pop().unwrap();
    assert!(domain::leave(gone));
    let again = domain::create().expect("a freed slot is usable");
    assert_eq!(domain::index(again), domain::index(gone));
    keys.push(again);
    for k in keys {
        free_all(k);
    }
    assert_eq!(domain::count(), base);
}

// ── KMEM-CHARGE: the kernel-memory ledger of a domain ──────────────────────

use crate::domain::{KmemClass, kmem_charge, kmem_charge_atomic, kmem_discharge, kmem_limit_kib, kmem_used_limit, set_kmem_limit_kib};

/// The `kmem-charge` records written for `key` since `after` (a
/// `azos_decision::total()`): `(verdict, [bytes, used, limit])`.
fn kmem_records(key: Key, after: u64) -> Vec<(u8, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > after && r.rule == azos_decision::Rule::KmemCharge as u8 && r.subject == key {
            v.push((r.verdict, r.n));
        }
    });
    v
}

#[test]
fn a_kmem_charge_past_the_limit_is_refused_and_leaves_a_record() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    set_kmem_limit_kib(k, 1);
    let before = azos_decision::total();
    assert!(kmem_charge(k, KmemClass::EpQueue, 600));
    assert!(kmem_records(k, before).is_empty(), "a granted charge writes no record");
    assert!(!domain::kmem_try_charge(k, KmemClass::PathSpill, 600));
    assert!(kmem_records(k, before).is_empty(), "nor does one the caller can do without");
    assert_eq!(kmem_used_limit(k, KmemClass::PathSpill), (600, 1024, 0));
    assert!(!kmem_charge(k, KmemClass::MemObjMeta, 600), "600 + 600 passes 1 KiB");
    assert_eq!(kmem_used_limit(k, KmemClass::MemObjMeta), (600, 1024, 0), "a refusal charges nothing");
    assert_eq!(
        kmem_records(k, before),
        vec![(azos_decision::Verdict::Refuse as u8, [600, 600, 1024])],
        "one Refuse record: bytes asked, bytes held, the ceiling",
    );
    free_all(k);
}

/// A context that may hold a spinlock records its refusal as `Deny`: the ring
/// only, never the durable sink (which flushes to the medium).
#[test]
fn a_kmem_charge_from_an_atomic_context_is_recorded_as_a_deny() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    set_kmem_limit_kib(k, 1);
    let before = azos_decision::total();
    assert!(!kmem_charge_atomic(k, KmemClass::PageTable, 4096));
    assert_eq!(
        kmem_records(k, before),
        vec![(azos_decision::Verdict::Deny as u8, [4096, 0, 1024])],
    );
    free_all(k);
}

#[test]
fn freeing_returns_the_kmem_charge_and_the_refused_allocation_then_fits() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    set_kmem_limit_kib(k, 1);
    assert!(kmem_charge(k, KmemClass::CapTable, 700));
    assert!(!kmem_charge(k, KmemClass::CapTable, 700));
    kmem_discharge(k, KmemClass::CapTable, 700);
    assert_eq!(kmem_used_limit(k, KmemClass::CapTable), (0, 1024, 0));
    assert!(kmem_charge(k, KmemClass::CapTable, 700), "the freed bytes can be taken again");
    free_all(k);
}

#[test]
fn a_domain_without_kmem_kib_has_no_kmem_ceiling() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    assert_eq!(kmem_limit_kib(k), 0);
    assert!(kmem_charge(k, KmemClass::CapTable, 1 << 30));
    set_kmem_limit_kib(k, 7);
    assert_eq!(kmem_limit_kib(k), 7, "the limit a fork inherits");
    free_all(k);
}

/// A key that names no domain has nothing to bill: the kernel's own objects
/// charge key 0, and a domain whose last member just went is not charged for
/// what is still being torn down.
#[test]
fn a_key_that_names_no_domain_is_not_billed_and_its_discharge_is_a_no_op() {
    let _s = serial();
    assert!(kmem_charge(NONE, KmemClass::EpQueue, 1 << 20));
    kmem_discharge(NONE, KmemClass::EpQueue, 1 << 20);
    let k = domain::create().expect("a free domain");
    assert!(domain::leave(k));
    assert!(kmem_charge(k, KmemClass::EpQueue, 1 << 20), "an ended domain is not billed");
    kmem_discharge(k, KmemClass::EpQueue, 1 << 20);
}

/// A slot reused by a new domain starts with an empty ledger and no limit,
/// and a discharge aimed at the old occupant cannot reach the new one.
#[test]
fn a_reused_slot_starts_with_an_empty_kmem_ledger() {
    let _s = serial();
    let old = domain::create().expect("a free domain");
    set_kmem_limit_kib(old, 4);
    assert!(kmem_charge(old, KmemClass::CapTable, 2048));
    assert!(domain::leave(old));
    let mut held = Vec::new();
    let new = loop {
        let k = domain::create().expect("a free domain");
        if domain::index(k) == domain::index(old) {
            break k;
        }
        held.push(k);
    };
    assert_eq!(kmem_used_limit(new, KmemClass::CapTable), (0, 0, 0), "nothing inherited");
    assert!(kmem_charge(new, KmemClass::CapTable, 100));
    kmem_discharge(old, KmemClass::CapTable, 100);
    assert_eq!(kmem_used_limit(new, KmemClass::CapTable), (100, 0, 100), "a stale key reaches nobody");
    for k in held.into_iter().chain([new]) {
        free_all(k);
    }
}

/// An exec or a spawn installs a new address space: the page tables the old one
/// grew go with it, and what the kernel keeps for the Domain itself does not.
#[test]
fn a_new_address_space_drops_the_page_table_charge_and_keeps_the_rest() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    assert!(kmem_charge(k, KmemClass::PageTable, 3 * 4096));
    assert!(kmem_charge(k, KmemClass::CapTable, 2048));
    domain::reset_budget(k);
    assert_eq!(kmem_used_limit(k, KmemClass::PageTable), (2048, 0, 0));
    assert_eq!(kmem_used_limit(k, KmemClass::CapTable), (2048, 0, 2048));
    free_all(k);
}

/// **The bytes of block writes belong to the Domain they were made for, stay in
/// the device total when it ends, and a late completion is never charged to
/// the Domain that took its slot.** The kernel's own writes (`OWNER_KERNEL`, a
/// key that names no Domain) are unowned from the start.
#[test]
fn written_bytes_follow_their_domain_and_stay_in_the_total() {
    let _s = serial();
    let (t0, u0) = domain::written_totals();
    let delta = |(t, u): (u64, u64)| (t - t0, u - u0);
    let k = domain::create().expect("a free domain");
    domain::add_written(k, 4096);
    domain::add_written(k, 512);
    domain::add_written(u32::MAX, 1024);
    domain::add_written(NONE, 2048);
    assert_eq!(domain::slot_written(domain::index(k)), Some((k, [4608])));
    assert_eq!(delta(domain::written_totals()), (4608 + 3072, 3072), "the live Domain's bytes are not unowned");

    // It ends: its bytes are unowned now, and the total did not move.
    free_all(k);
    assert_eq!(domain::slot_written(domain::index(k)), None, "an ended Domain is not listed");
    assert_eq!(delta(domain::written_totals()), (4608 + 3072, 4608 + 3072));

    // The slot is taken again: the successor starts from zero, the old bytes
    // are still counted once, and the old key charges nobody but the unowned.
    let k2 = domain::create().expect("a free domain");
    domain::add_written(k, 100);
    domain::add_written(k2, 7);
    assert_eq!(domain::slot_written(domain::index(k2)), Some((k2, [7])));
    assert_eq!(delta(domain::written_totals()), (4608 + 3072 + 100 + 7, 4608 + 3072 + 100));
    free_all(k2);
}

/// **A wake counts in the Domain of the task it woke, a Domain that took the
/// slot starts from zero, and a key that names no Domain (a kernel task's)
/// counts nothing** (`WAKE_RING_ENTRIES`; the introspection tree's
/// `metrics/wake/dN`).
#[test]
fn wakes_follow_their_domain_and_a_new_occupant_starts_from_zero() {
    let _s = serial();
    let t0 = domain::wakes_total();
    let k = domain::create().expect("a free domain");
    // The answer is the wakes counted before this one.
    assert_eq!((domain::count_wake(k), domain::count_wake(k), domain::count_wake(k)), (0, 1, 2));
    // A kernel task's wake belongs to no Domain: counted apart, and it counts on.
    let n0 = domain::count_wake(NONE);
    assert_eq!((domain::count_wake(NONE), domain::count_wake(NONE)), (n0 + 1, n0 + 2));
    assert_eq!(domain::slot_wakes(domain::index(k)), Some((k, [3])));
    assert_eq!(domain::wakes_total() - t0, 3 + 3, "the Domain's three and the kernel tasks' three");
    // The other Domains' counts are theirs: a second Domain counts apart.
    let other = domain::create().expect("a free domain");
    assert_eq!(domain::count_wake(other), 0);
    assert_eq!(domain::slot_wakes(domain::index(other)), Some((other, [1])));
    assert_eq!(domain::slot_wakes(domain::index(k)), Some((k, [3])));
    free_all(other);

    free_all(k);
    assert_eq!(domain::slot_wakes(domain::index(k)), None, "an ended Domain is not listed");
    assert_eq!(domain::wakes_total() - t0, 3 + 3 + 1, "an ended Domain's wakes stay in the total");
    let k2 = domain::create().expect("a free domain");
    assert_eq!(domain::slot_wakes(domain::index(k2)), Some((k2, [0])), "the new occupant inherits no wakes");
    assert_eq!(domain::wakes_total() - t0, 3 + 3 + 1, "and are counted once when the slot is taken again");
    free_all(k2);
}

/// The login grant is one-shot even when several members of the Domain spend
/// it at once: every grant armed admits exactly one session. Three members
/// poll `take_login_grant` in a tight loop while the armer arms a grant and
/// waits for its session. **Canary.** Keep the grant in the unlocked `State`
/// again (`Option::take` on the shared cell): two takers read it before
/// either clears it, and more sessions start than grants were armed.
#[test]
fn a_login_grant_is_spent_once_under_concurrent_takers() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    let _s = serial();
    let k = domain::create().expect("a free domain");
    const ARMS: u32 = 20_000;
    let sessions = AtomicU32::new(0);
    let done = AtomicBool::new(false);
    std::thread::scope(|sc| {
        for _ in 0..3 {
            sc.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if take(k, ME, 50) == Some(7) {
                        sessions.fetch_add(1, Ordering::SeqCst);
                    }
                    std::thread::yield_now();
                }
            });
        }
        let t0 = std::time::Instant::now();
        for n in 1..=ARMS {
            assert!(arm(k, ME, 7, 100));
            while sessions.load(Ordering::SeqCst) < n && t0.elapsed().as_secs() < 20 {
                std::thread::yield_now();
            }
        }
        done.store(true, Ordering::Relaxed);
    });
    assert_eq!(sessions.load(Ordering::SeqCst), ARMS, "every grant admits one session, no more");
    assert_eq!(take(k, ME, 50), None, "spent");
    assert!(arm(k, ME, 7, 10));
    assert_eq!(take(k, ME, 11), None, "a lapsed grant admits nobody");
    assert_eq!(take(k, ME, 5), None, "and is gone either way");
    free_all(k);
}

// ── Budget growth: the ceiling's receipts ─────────────────────────────────

/// The `budget-grow` records written for `key` since `after`.
fn grow_records(key: Key, after: u64) -> Vec<(u8, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > after && r.rule == azos_decision::Rule::BudgetGrow as u8 && r.subject == key {
            v.push((r.verdict, r.n));
        }
    });
    v
}

/// A request that grows the budget past its base leaves an admitted
/// `budget-grow` record, and one refused at the ceiling or for want of growth
/// pool a refused one: pages asked for, the limit after, the ceiling. A
/// request within the limit writes none.
/// **Canary** (by hand): drop the record in `domain::charge_request`: red.
#[test]
fn a_growth_and_a_refusal_at_the_ceiling_leave_a_record() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 8);
    domain::set_ceiling(k, 12);
    azos_mm::budget::set_growth_pool(2);
    let before = azos_decision::total();
    assert!(matches!(domain::charge_request(k, 8, true), Some(Ok(_))));
    assert!(grow_records(k, before).is_empty(), "within the limit: no record");
    assert!(matches!(domain::charge_request(k, 2, true), Some(Ok((azos_mm::budget::Granted::Grew(2), 10)))));
    assert!(matches!(domain::charge_request(k, 1, true), Some(Err(azos_mm::budget::RequestRefused::Pool))));
    assert!(matches!(domain::charge_request(k, 4, true), Some(Err(azos_mm::budget::RequestRefused::Ceiling))));
    let (a, r) = (azos_decision::Verdict::Admit as u8, azos_decision::Verdict::Refuse as u8);
    assert_eq!(grow_records(k, before), vec![(a, [2, 10, 12]), (r, [1, 10, 12]), (r, [4, 10, 12])]);
    free_all(k);
}

/// A grant within the limit that takes the Domain past its base with its stored pages counted leaves one record, not one a request.
/// Mutant `stored-crossing-unrecorded`.
#[test]
fn crossing_the_base_is_recorded() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 100);
    let before = azos_decision::total();
    let grant = |pages: u32, stored: u32| {
        let Some(Ok((_, used))) = domain::charge_request(k, pages, false) else { panic!("within the limit") };
        domain::note_grant(k, pages, used, stored);
    };
    grant(40, 0);
    grant(20, 40);
    assert!(grow_records(k, before).is_empty(), "60 and 40 stored are its base");
    grant(10, 40);
    grant(10, 40);
    assert_eq!(grow_records(k, before), vec![(azos_decision::Verdict::Admit as u8, [40 << 32 | 10, 100, 0])]);
    free_all(k);
}

/// **A Domain's death gives its growth back to the pool.** The pool is what
/// admission left free after the admitted bases; a Domain that grew past its
/// base and then died must not keep the frames out of it until its slot is
/// declared again by another Domain (`create_child` does that, much later).
/// A member leaving that is not the last gives nothing back.
/// **Canary** `budget-death-keeps-growth-canary`: the growth stays out of the
/// pool until the slot is reused.
#[test]
fn a_domains_death_gives_its_growth_back_to_the_pool() {
    let _s = serial();
    azos_mm::budget::set_growth_pool(10);
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 8);
    domain::set_ceiling(k, 16);
    assert!(matches!(domain::charge_request(k, 8, true), Some(Ok((azos_mm::budget::Granted::Within, 8)))));
    assert!(matches!(domain::charge_request(k, 6, true), Some(Ok((azos_mm::budget::Granted::Grew(6), 14)))));
    assert_eq!(azos_mm::budget::growth_pool(), 4);
    assert!(domain::join(k));
    assert!(!domain::leave(k), "a member that is not the last");
    assert_eq!(azos_mm::budget::growth_pool(), 4, "the Domain still lives, and so does its growth");
    assert!(domain::leave(k), "the last member");
    assert_eq!(azos_mm::budget::growth_pool(), 10, "a dead Domain holds no growth");
    assert!(domain::charge_request(k, 1, true).is_none(), "and its key names nothing");
}

/// **An exec keeps what the Domain's objects hold.** The exec's budget reset
/// forgets the old address space and keeps the frames of the objects whose
/// references outlive the image (the retained hook answers them), so the
/// release that comes later lands on the objects' share and not on the new
/// image's: the Domain never holds more than its limit. 8 pages of an object
/// and 2 of image, an exec to a 4-page image, then the object's release: 4
/// pages (the new image), not 0 and a room of 8 past the limit.
/// **Canary** `budget-exec-zeroes-canary`: the reset keeps nothing.
#[test]
fn an_exec_keeps_the_object_pages_and_the_release_then_leaves_the_new_image() {
    use std::sync::atomic::Ordering;
    retained_hook_once();
    let _s = serial();
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 12);
    assert!(domain::charge(k, 2).is_some(), "the old image");
    assert!(domain::charge(k, 8).is_some(), "an object of 8 pages");
    OBJECTS.store(8, Ordering::SeqCst);
    domain::reset_budget(k);
    assert_eq!(domain::used_limit(k).0, 8, "the exec forgot the image and kept the object");
    assert!(domain::charge(k, 4).is_some(), "the new image");
    assert_eq!(domain::used_limit(k).0, 12);
    assert!(domain::charge(k, 1).is_none(), "the Domain is at its limit, not 8 under it");
    OBJECTS.store(0, Ordering::SeqCst);
    domain::discharge(k, 8);
    assert_eq!(domain::used_limit(k).0, 4, "the release leaves the new image's pages");
    domain::reset_budget(k);
    assert_eq!(domain::used_limit(k).0, 0, "with nothing held, a reset is the old one");
    free_all(k);
}

/// **A promised page table is never refused by the kernel-memory ledger.** The
/// first touch of a reserved page builds a table the reservation did not count
/// and has nowhere to report a refusal (`pager.rs`): the frame goes through
/// `charge_unrefused`, and so must the ledger's page-table bytes. At the limit
/// a plain page-table charge is refused; the promised one lands, passing the
/// limit, a plain charge stays refused until it is given back, and the table
/// going back returns the bytes (the mapping paths discharge them as they do
/// for any table).
/// **Canary** `kmem-promised-refused-canary`: past the limit it is dropped.
#[test]
fn a_promised_page_table_is_charged_to_the_kmem_ledger_past_its_limit() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    set_kmem_limit_kib(k, 8);
    assert!(kmem_charge_atomic(k, KmemClass::PageTable, 4096));
    assert!(kmem_charge_atomic(k, KmemClass::PageTable, 4096));
    assert!(!kmem_charge_atomic(k, KmemClass::PageTable, 4096), "a plain table is refused at the limit");
    domain::kmem_charge_unrefused(k, KmemClass::PageTable, 4096);
    assert_eq!(kmem_used_limit(k, KmemClass::PageTable).0, 3 * 4096, "the promised table was charged past the limit");
    assert!(!kmem_charge_atomic(k, KmemClass::PageTable, 1), "and a plain charge stays refused");
    kmem_discharge(k, KmemClass::PageTable, 4096);
    assert!(!kmem_charge_atomic(k, KmemClass::PageTable, 4096), "still over the limit by one table");
    kmem_discharge(k, KmemClass::PageTable, 4096);
    assert!(kmem_charge_atomic(k, KmemClass::PageTable, 4096), "back under it, a table fits");
    free_all(k);
}

/// **An exec is admitted beside what the Domain's objects keep.** The reset keeps
/// the objects' pages in the count, so an image that fits the limit alone but
/// not with them (limit 12, objects 8, image 6) is refused at admission, before
/// the exec is certain, and never installed uncharged after it. One that fits
/// beside them (4) is admitted, and installing it takes the count to the limit
/// without a refusal.
/// **Canary** `exec-admit-ignores-objects-canary`: only the image is counted.
#[test]
fn an_image_that_does_not_fit_beside_the_objects_is_refused_at_admission() {
    use std::sync::atomic::Ordering;
    retained_hook_once();
    let _s = serial();
    OBJECTS.store(8, Ordering::SeqCst);
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 12);
    assert_eq!(domain::retained_pages(k), 8);
    assert!(!domain::exec_fits(k, 12, 6), "6 + 8 held is past 12: refused, not run uncharged");
    assert!(domain::exec_fits(k, 12, 4), "4 + 8 is exactly the limit");
    assert!(domain::exec_fits(k, 0, 1_000_000), "no limit: anything");
    domain::reset_budget(k);
    assert_eq!(domain::charge_unrefused(k, 4), Some(12), "the admitted image is installed in full");
    assert_eq!(domain::used_limit(k).0, 12);
    OBJECTS.store(0, Ordering::SeqCst);
    free_all(k);
}

static OBJECTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A Domain a live update joins, while it holds the objects' lock, just before the exec's hook gets it.
static JOINED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn retained(_: Key, sink: &mut dyn FnMut(u32)) {
    let peer = JOINED.swap(0, std::sync::atomic::Ordering::SeqCst);
    if peer != 0 {
        assert!(domain::join(peer) && domain::charge(peer, 5).is_some());
        assert!(kmem_charge_atomic(peer, KmemClass::PageTable, 4096));
    }
    sink(OBJECTS.load(std::sync::atomic::Ordering::SeqCst))
}

/// The one stand-in for what the Domain's objects hold, installed once.
fn retained_hook_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| domain::set_retained_hook(retained));
}

/// An exec that began alone in its Domain finds the successor a live update joined meanwhile, and leaves its charge.
#[test]
fn exec_sees_late_peer() {
    retained_hook_once();
    let _s = serial();
    let k = domain::create().expect("a free domain");
    assert!(domain::charge(k, 4).is_some());
    assert!(kmem_charge_atomic(k, KmemClass::PageTable, 8192));
    JOINED.store(k, std::sync::atomic::Ordering::SeqCst);
    domain::leave_image(k, 4, 8192);
    assert_eq!((domain::used_limit(k).0, kmem_used_limit(k, KmemClass::PageTable).2), (5, 4096));
    free_all(k);
}

/// **A fresh task's reset does not walk the objects.** A fork's or spawn's
/// child starts in a Domain of its own that holds no object: its reset is the
/// plain one, with no hook call (an exec's keeps what the hook counts). With 8
/// pages "held" the exec's reset keeps them and the fresh one does not.
/// **Canary** `fresh-reset-walks-hook-canary`.
#[test]
fn a_fresh_tasks_reset_is_the_plain_one_and_an_execs_keeps_the_objects() {
    retained_hook_once();
    let _s = serial();
    OBJECTS.store(8, std::sync::atomic::Ordering::SeqCst);
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 20);
    assert!(domain::charge(k, 10).is_some());
    domain::reset_budget_fresh(k);
    assert_eq!(domain::used_limit(k).0, 0, "no hook walk: the plain reset");
    assert!(domain::charge(k, 10).is_some());
    domain::reset_budget(k);
    assert_eq!(domain::used_limit(k).0, 8, "an exec keeps what the objects hold");
    OBJECTS.store(0, std::sync::atomic::Ordering::SeqCst);
    free_all(k);
}

/// **A row that declares no `kmem_kib` gets the preset's default** (Kconfig
/// `KMEM_DEFAULT_KIB` plus one KiB per `KMEM_DEFAULT_PAGES_DIV` pages of its
/// frame base), and one that declares it keeps what it declared. The default is
/// a limit: a charge past it is refused.
/// **Canary** `kmem-default-off-canary`: a row that declares none is unbounded.
#[test]
fn a_row_with_no_kmem_kib_gets_the_preset_default_and_a_declared_one_is_kept() {
    let _s = serial();
    let base = azos_limits::KMEM_DEFAULT_KIB as u32;
    assert!(base != 0, "the build under test has the default on");
    let div = azos_limits::KMEM_DEFAULT_PAGES_DIV as u32;
    let k = domain::create().expect("a free domain");
    domain::set_limit(k, 640);
    set_kmem_limit_kib(k, 0);
    assert_eq!(kmem_limit_kib(k), base + 640 / div, "the preset's base and a KiB per mem_pages / div");
    assert!(kmem_charge(k, KmemClass::CapTable, u64::from(base) * 1024));
    assert!(!kmem_charge(k, KmemClass::PageTable, u64::from(640 / div) * 1024 + 1), "the default is a limit");
    set_kmem_limit_kib(k, 7);
    assert_eq!(kmem_limit_kib(k), 7, "a declared limit is kept");
    let unlimited = domain::create().expect("a free domain");
    set_kmem_limit_kib(unlimited, 0);
    assert_eq!(kmem_limit_kib(unlimited), base, "no frame limit: the base alone");
    free_all(k);
    free_all(unlimited);
}

/// Leave `a` and take its slot again: the Domain that ends between a claim's
/// look-up and its lock, and the one that takes its place.
fn reuse(a: Key) -> Key {
    assert!(domain::leave(a));
    let b = domain::create().expect("a free domain");
    assert_eq!(domain::index(b), domain::index(a), "the freed slot is the first free one");
    b
}

/// **A claim through a key whose Domain ends before the claim takes the lock
/// marks nothing:** the slot's next Domain keeps the one handle it may mint.
/// **Canary** `domain-claim-unlocked-canary`: the key is not checked again under
/// the lock, the new Domain is marked, and its own claim is refused.
#[test]
fn stale_claim_spares_new_domain() {
    let _s = serial();
    let a = domain::create().expect("a free domain");
    let mut b = NONE;
    assert!(!domain::claim_handle_in(a, || b = reuse(a)), "a Domain that ended is not claimed");
    assert!(domain::claim_handle(b), "the slot's new Domain still mints its handle");
    assert!(!domain::claim_handle(b), "once");
    free_all(b);
}

/// **A give-back through a key whose Domain ends before it takes the lock
/// clears nothing:** the slot's next Domain, already claimed, stays claimed, so
/// no second handle is minted for it.
/// **Canary** `domain-claim-unlocked-canary`: the new Domain's claim is cleared.
#[test]
fn stale_unclaim_spares_new_domain() {
    let _s = serial();
    let a = domain::create().expect("a free domain");
    assert!(domain::claim_handle(a));
    let mut b = NONE;
    domain::unclaim_handle_in(a, || {
        b = reuse(a);
        assert!(domain::claim_handle(b), "the new Domain mints its handle");
    });
    assert!(!domain::claim_handle(b), "a stale give-back left its claim in place");
    free_all(b);
}

/// Interrupt time is the live Domain's; a key that has ended counts nowhere here, and the next Domain of the slot starts from zero.
///
/// Mutation: leave `irq_ticks` out of the reset in `create_child`, or count by slot whatever the generation.
#[test]
fn irq_ticks_follow_their_domain() {
    let _s = serial();
    let k = domain::create().expect("a free domain");
    assert!(domain::add_irq_ticks(k, 40) && domain::add_irq_ticks(k, 2));
    assert_eq!(domain::slot_irq_ticks(domain::index(k)), Some((k, [42])));
    free_all(k);
    assert!(!domain::add_irq_ticks(k, 1), "it has ended");
    let mut held = Vec::new();
    let next = loop {
        let d = domain::create().expect("a free domain");
        if domain::index(d) == domain::index(k) {
            break d;
        }
        held.push(d);
    };
    assert_eq!(domain::slot_irq_ticks(domain::index(next)), Some((next, [0])));
    held.into_iter().chain([next]).for_each(free_all);
}

fn how(top: Key) -> Option<domain::Withdrawal> {
    domain::withdrawal(top).map(|(how, _)| how)
}

/// **A Domain keeps no table once its last member closed it**, though it still has that member; the next one in its place does.
///
/// **Canary (mutant `closed-domain-keeps-table`).** A capability is handed to a task that already gave back all it held.
#[test]
fn closed_domain_keeps_no_table() {
    let _s = serial();
    let key = domain::create().unwrap();
    assert!(domain::keeps_table(key) && !domain::keeps_table(NONE));
    domain::close_out(key);
    assert_eq!((domain::live(key), domain::keeps_table(key)), (1, false));
    free_all(key);
    assert!(!domain::keeps_table(key));
    let taken: Vec<Key> = std::iter::from_fn(domain::create).collect();
    let heir = taken.iter().copied().find(|&k| domain::index(k) == domain::index(key)).expect("every place is taken again");
    assert!(domain::keeps_table(heir) && !domain::keeps_table(key));
    taken.into_iter().for_each(free_all);
}

/// Give the order, and the names of orders that are no more with the ones they go by.
fn order(top: Key, subtree: bool) -> Vec<(Key, Key)> {
    let mut met = Vec::new();
    domain::order_withdrawal(top, subtree, &mut |old, new| met.push((old, new)));
    met
}

/// **An order to take back what was lent is over when nobody it reached is left**: not when its top ended and a child lives on under
/// another parent, nor while one lives that was started later. A stop of the top reaches those too, and an ordinary end is no order.
///
/// **Canary (mutants `order-asks-top-only`, `late-child-without-order`, `stop-loses-the-moved`).** The caller hears that all ended while a
/// child runs with all it lent.
#[test]
fn order_outlives_its_top() {
    use domain::Withdrawal::{Ended, LoansLeft, Open};
    let _s = serial();
    let up = domain::create().unwrap();
    let top = domain::create_child(up).unwrap();
    let child = domain::create_child(top).unwrap();
    let beside = domain::create_child(up).unwrap();
    assert_eq!(how(top), None, "nobody ordered it");
    assert!(order(top, true).is_empty());
    assert_eq!((how(top), how(child)), (Some(Open), Some(Open)));
    assert!(domain::close_out(top));
    assert!(domain::leave(top));
    assert_eq!(how(top), Some(Open), "the child lives");
    assert!(!domain::within(child, top) && domain::stop_reaches(child, top, true) && !domain::stop_reaches(child, top, false));
    assert!(!domain::stop_reaches(beside, top, true) && !domain::stop_reaches(up, top, true));
    let late = domain::create_child(child).unwrap();
    assert!(domain::close_out(child) && domain::leave(child));
    assert_eq!(how(top), Some(Open), "one it started later");
    assert!(domain::close_out(late));
    domain::left_loans(late);
    assert!(domain::leave(late));
    assert_eq!(how(top), Some(LoansLeft));
    let taken: Vec<Key> = std::iter::from_fn(domain::create).collect();
    assert!(taken.iter().any(|&k| domain::index(k) == domain::index(late)), "every place is taken again");
    assert_ne!(how(top), Some(Ended), "it is not forgotten with the place of the one that left them");
    taken.into_iter().for_each(free_all);
    assert!(!domain::close_out(beside), "an end nobody asked");
    let _ = order(beside, true);
    assert_eq!(how(beside), None, "too late");
    free_all(beside);
    let next = domain::create_child(up).unwrap();
    let _ = order(next, false);
    let kid = domain::create_child(next).unwrap();
    assert!(domain::close_out(next) && domain::leave(next) && domain::close_out(kid));
    free_all(kid);
    assert_eq!(how(next), Some(Ended));
    free_all(up);
}

/// **A subtree is over when nobody started beneath its top is left**, whatever parent the last one hangs under and whoever has the top's
/// place by then.
///
/// **Canary (mutants `subtree-forgets-the-moved`, `subtree-asks-top-only`, `told-end-still-counts`).** A wait answers with a child running.
#[test]
fn subtree_ends_with_its_last() {
    use domain::Beneath::{Ended, Live};
    let _s = serial();
    let up = domain::create().unwrap();
    let top = domain::create_child(up).unwrap();
    let child = domain::create_child(top).unwrap();
    let beside = domain::create_child(up).unwrap();
    assert!(domain::leave(top));
    assert!(!domain::within(child, top));
    assert_eq!((domain::beneath(top), domain::beneath(beside)), (Live, Live));
    let taken: Vec<Key> = std::iter::from_fn(domain::create).collect();
    assert!(taken.iter().any(|&k| domain::index(k) == domain::index(top)), "its place is taken");
    assert_eq!(domain::beneath(top), Live);
    taken.into_iter().for_each(free_all);
    let late = domain::create_child(child).unwrap();
    assert!(domain::leave(child));
    assert_eq!(domain::beneath(top), Live, "one it started later");
    assert!(domain::depart(late));
    domain::end_member(late, true, 0);
    assert_eq!((domain::beneath(top), domain::beneath(up)), (Ended, Live), "told, and not yet reaped");
    domain::leave_departed(late);
    assert_eq!(domain::beneath(top), Ended);
    free_all(beside);
    free_all(up);
}

/// A Domain keeps so many of those above it. Once one that ended had to go, nobody says of it that all beneath it ended while a Domain
/// lives that may be; the newer ones are still known.
///
/// **Canary (mutant `dropped-line-untold`).** The wait on it answers with one beneath it alive.
#[test]
fn long_line_says_so() {
    use domain::Beneath::{Ended, Live, Untold};
    let _s = serial();
    let top = domain::create().unwrap();
    let (mut last, mut before) = (top, top);
    for n in 0..=domain::LINE_KEPT {
        assert_eq!(domain::beneath(top), Live, "generation {n}");
        before = last;
        last = domain::create_child(before).unwrap();
        assert!(domain::leave(before));
    }
    assert_eq!((domain::beneath(top), domain::beneath(before)), (Untold, Live));
    let taken: Vec<Key> = std::iter::from_fn(domain::create).collect();
    assert_eq!(domain::beneath(top), Untold, "with its place taken");
    taken.into_iter().for_each(free_all);
    free_all(last);
    assert_eq!((domain::beneath(top), domain::beneath(before)), (Ended, Ended));
}

/// **A stop of a subtree reaches all its top started, whatever parent each hangs under now**, as a wait on the top looks: after the
/// top ended and with its place taken; never one beside or above it, nor the next Domain of its place. Past what a line keeps only an
/// order given before reaches.
///
/// **Canary (mutants `stop-misses-the-orphan`, `stop-loses-the-moved`).** A child of the ended top runs on after the stop.
#[test]
fn subtree_stop_takes_orphans() {
    let _s = serial();
    let up = domain::create().unwrap();
    let top = domain::create_child(up).unwrap();
    let child = domain::create_child(top).unwrap();
    let beside = domain::create_child(up).unwrap();
    assert!(domain::leave(top));
    let again = domain::create().unwrap();
    assert_eq!(domain::index(again), domain::index(top), "its place is another's");
    let late = domain::create_child(child).unwrap();
    assert!(!domain::within(child, top), "it hangs elsewhere");
    for k in [child, late] {
        assert!(domain::stop_reaches(k, top, true) && !domain::stop_reaches(k, top, false), "{k:#x}");
    }
    assert!(!domain::stop_reaches(beside, top, true) && !domain::stop_reaches(up, top, true));
    assert!(!domain::stop_reaches(again, top, true), "the next Domain of its place");
    for k in [late, again, child, beside, up] {
        free_all(k);
    }
    let first = domain::create().unwrap();
    let _ = order(first, true);
    let (mut last, mut before) = (first, first);
    for _ in 0..=domain::LINE_KEPT {
        before = last;
        last = domain::create_child(before).unwrap();
        assert!(domain::leave(before));
    }
    assert_eq!(domain::beneath(first), domain::Beneath::Untold, "its line lost it");
    assert!(domain::stop_reaches(last, first, true), "the order reaches past the line");
    domain::close_out(last);
    free_all(last);
}

/// A program that starts one Domain through another without end loses those far above it, and says nothing of anybody else's.
///
/// **Canary (mutant `short-line-spoils-all`).** Every wait answers that it cannot tell while that program runs.
#[test]
fn long_line_spoils_no_other() {
    let _s = serial();
    let other = domain::create().unwrap();
    assert!(domain::leave(other));
    let taker = domain::create().unwrap();
    assert_eq!(domain::index(taker), domain::index(other), "its place is another's");
    let mut last = domain::create().unwrap();
    for _ in 0..600 {
        let next = domain::create_child(last).unwrap();
        assert!(domain::leave(last));
        last = next;
    }
    assert_eq!(domain::beneath(other), domain::Beneath::Ended);
    free_all(last);
    free_all(taker);
}

/// A key comes back when its place starts its generations over. Its new Domain did not start what the first one did.
///
/// **Canary (mutant `line-keeps-old-keys`).** The wait for the new one lasts as long as a stranger's child.
#[test]
fn wrapped_key_has_no_line() {
    use domain::Beneath::{Ended, Live};
    let _s = serial();
    domain::set_sweep_hook(note_sweep);
    let probe = domain::create().unwrap();
    let slot = domain::index(probe);
    assert!(domain::leave(probe) && domain::seed_gen(slot, 0));
    let top = domain::create().unwrap();
    let child = domain::create_child(top).unwrap();
    let below = domain::create_child(child).unwrap();
    assert!(domain::leave(top) && domain::seed_gen(slot, domain::LAYOUT.gen_max()));
    let again = domain::create().unwrap();
    assert_eq!(again, top, "the key is given a second time");
    let own = domain::create_child(again).unwrap();
    assert!(domain::leave(again));
    assert_eq!(domain::beneath(again), Live, "its own child");
    free_all(own);
    assert_eq!((domain::beneath(again), domain::beneath(child)), (Ended, Live));
    let late = domain::create_child(child).unwrap();
    assert!(domain::leave(child));
    assert_eq!(domain::beneath(child), Live, "the rest of the line is kept");
    free_all(below);
    free_all(late);
    assert_eq!(domain::beneath(child), Ended);
}

/// No lock is held for the look at every place: a child born where it already looked, whose parent ends before it gets there, is found.
///
/// **Canary (mutant `birth-behind-the-look`).** The wait answers with that child alive.
#[test]
fn birth_behind_the_look() {
    use domain::Beneath::{Ended, Live};
    let _s = serial();
    let low = domain::create().unwrap();
    let top = domain::create().unwrap();
    let parent = domain::create_child(top).unwrap();
    assert!(domain::leave(top) && domain::leave(low));
    assert!(domain::index(low) < domain::index(parent), "a place it looks at first");
    let mut born = None;
    let found = domain::beneath_at(top, |i| {
        if i == domain::index(parent) && born.is_none() {
            born = domain::create_child(parent);
            assert!(domain::leave(parent));
        }
    });
    let born = born.expect("a place");
    assert!(domain::index(born) < domain::index(parent));
    assert_eq!(found, Live);
    free_all(born);
    assert_eq!(domain::beneath(top), Ended);
}

/// Orders on a Domain and on one above it are one from then on: each is over when both are, and a stop of the lower reaches no more.
///
/// **Canary (mutant `meeting-orders-forget-one`).** The first caller hears that all ended with a child of its Domain alive.
#[test]
fn orders_that_meet_are_one() {
    use domain::Withdrawal::{Ended, Open};
    let _s = serial();
    for lower_first in [true, false] {
        let up = domain::create().unwrap();
        let low = domain::create_child(up).unwrap();
        let kid = domain::create_child(low).unwrap();
        let _ = order(if lower_first { low } else { up }, true);
        if !lower_first {
            assert!(order(low, true).is_empty(), "it has the higher one");
        }
        domain::close_out(low);
        assert!(domain::leave(low));
        if lower_first {
            assert_eq!(order(up, true), [(low, up)]);
        }
        assert_eq!((how(low), how(up)), (Some(Open), Some(Open)));
        assert!(!domain::stop_reaches(up, low, true), "no wider for the lower one");
        assert!(domain::stop_reaches(kid, up, true));
        for k in [up, kid] {
            domain::close_out(k);
            free_all(k);
        }
        assert_eq!((how(low), how(up)), (Some(Ended), Some(Ended)));
    }
}
