// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a live update leaves in the ledgers of the Domain that lives through it: the kernel's adoption, give-back and Domain table.

use crate::cap_store::{kmem_fake, KMEM_IO_RING};
use crate::io_ring::{io_ring_create, io_ring_rekey, io_ring_release_all};
use azos_sched::real_domain::{self as domain, KmemClass};
use azos_sched::swap::{self, task_adopt_domain, Domains};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Barrier;

const A: u32 = 41;
const B: u32 = 42;
/// Pages of the Domain's memory objects, some lent to a device: no space's, so no exit gives them back.
const LENT: u32 = 5;

/// A server in its Domain, which also holds objects. Its Domain's key.
fn serve() -> (Domains, u32) {
    let domains = Domains::new(&[]);
    swap::spawn(A, 40, 3);
    let key = key_of(A);
    assert!(domain::charge(key, LENT).is_some());
    (domains, key)
}

fn key_of(tid: u32) -> u32 {
    azos_sched::task_domain(tid as usize)
}

/// Frames and page-table bytes the Domain is charged.
fn ledger(key: u32) -> (u32, u64) {
    (domain::used_limit(key).0, domain::kmem_used_limit(key, KmemClass::PageTable).2)
}

/// `tid` sets a ring up: one page, and an entry of kernel memory.
fn ring(tid: u32) {
    azos_sched::shim_set_current(tid, 0);
    assert!(io_ring_create(tid as usize).is_some());
}

fn ring_entries(key: u32) -> u64 {
    kmem_fake::used(key, KMEM_IO_RING)
}

/// Each server has a ring, which its exit closes.
/// Mutants `rekey-ring-keeps-key`, `rekey-ring-entry-dropped`.
#[test]
fn hundred_swaps_keep_used() {
    let _g = crate::harness::serial();
    crate::io_ring::__io_ring_reset_for_tests();
    kmem_fake::install();
    let (_domains, key) = serve();
    ring(A);
    let (before, entry) = (ledger(key), ring_entries(key));
    assert_eq!(before, (40 + 3 + 1 + LENT, 3 * 4096));
    assert!(entry != 0);
    let (mut old, mut new) = (A, B);
    for n in 0..100 {
        swap::spawn(new, 40, 3);
        ring(new);
        let left = key_of(new);
        let rings = io_ring_rekey(new, left, key).expect("room");
        assert!(task_adopt_domain(new, old).is_some(), "swap {n}");
        drop(rings);
        assert_eq!(ledger(key), (2 * 44 + LENT, 6 * 4096), "both servers are paid for");
        assert_eq!((ring_entries(key), ring_entries(left)), (2 * entry, 0));
        io_ring_release_all(old);
        swap::exit(old);
        assert_eq!((ledger(key), ring_entries(key)), (before, entry), "after swap {n}");
        (old, new) = (new, old);
    }
    io_ring_release_all(old);
}

/// A ring the successor makes on its way in is the joined Domain's too, and goes back there when the join is given up. With no
/// room for its rings nothing changes.
/// Mutants `joining-ring-pays-in-left`, `rekey-ring-room-ignored`.
#[test]
fn joining_ring_pays_there() {
    let _g = crate::harness::serial();
    crate::io_ring::__io_ring_reset_for_tests();
    kmem_fake::install();
    let (_domains, key) = serve();
    let before = ledger(key);
    swap::spawn(B, 9, 2);
    let left = key_of(B);
    ring(B);
    let entry = ring_entries(left);
    ring(B);
    domain::set_limit(key, before.0);
    assert!(io_ring_rekey(B, left, key).is_none());
    assert_eq!((ledger(key), ledger(left).0, ring_entries(left)), (before, 13, 2 * entry), "refused: each pays for its own");
    domain::set_limit(key, 0);
    let rings = io_ring_rekey(B, left, key).expect("room");
    ring(B);
    assert_eq!((ledger(key).0, ledger(left).0), (before.0 + 3, 11));
    assert_eq!((ring_entries(key), ring_entries(left)), (3 * entry, 0));
    drop(rings);
    io_ring_release_all(B);
    assert_eq!((ledger(key), ring_entries(key), ring_entries(left)), (before, 0, 0));
    swap::exit(B);
}

/// The successor is refused by either ledger, or ends after it joined: the old server's Domain is as it was.
#[test]
fn failed_swap_keeps_used() {
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    let before = ledger(key);
    let refused = |why: &str| {
        swap::spawn(B, 40, 3);
        assert!(task_adopt_domain(B, A).is_none(), "{why}");
        assert_eq!((ledger(key), domain::live(key)), (before, 1), "{why}");
        assert_eq!(ledger(key_of(B)), (43, 3 * 4096), "{why}: the successor pays for itself");
        swap::exit(B);
        assert_eq!(ledger(key), before, "{why}, and it ended");
    };
    domain::set_limit(key, before.0 + 42);
    refused("no frame budget");
    domain::set_limit(key, 0);
    domain::set_kmem_limit_kib(key, 23);
    refused("no room for its page tables");
    domain::set_kmem_limit_kib(key, 0);

    swap::spawn(B, 40, 3);
    assert!(task_adopt_domain(B, A).is_some());
    swap::grow(B, 7, 1);
    swap::exit(B);
    assert_eq!((ledger(key), domain::live(key)), (before, 1), "it joined, then it was stopped");
}

/// The frames of a space whose teardown was refused stay, and the Domain pays on: for the one a server exits from and for the one
/// an exec left. Mutants `refused-exit-returns-bill`, `refused-exec-frames-free`, `refused-exec-tables-free`.
#[test]
fn refused_teardown_keeps_bill() {
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    let before = ledger(key);
    swap::spawn(B, 9, 2);
    assert!(task_adopt_domain(B, A).is_some());
    let both = ledger(key);
    assert_eq!(both, (before.0 + 11, before.1 + 2 * 4096));
    swap::exec_from(B, true);
    assert_eq!(ledger(key), both, "the old image's frames are still there");
    swap::exit(B);
    assert_eq!(ledger(key), both, "the new image had none");
    swap::spawn(B, 9, 2);
    assert!(task_adopt_domain(B, A).is_some());
    swap::exit_from(B, true);
    assert_eq!(ledger(key), (both.0 + 11, both.1 + 2 * 4096));
}

/// Both servers are killed at once, on two CPUs: each gives its own part back, once.
#[test]
fn killed_pair_gives_bill_once() {
    let _g = crate::harness::serial();
    for _ in 0..200 {
        let (_domains, key) = serve();
        swap::spawn(B, 9, 2);
        assert!(task_adopt_domain(B, A).is_some());
        // Keeps the ledgers readable once both are gone.
        assert!(domain::join(key));
        let start = Barrier::new(2);
        std::thread::scope(|s| {
            for tid in [A, B] {
                let start = &start;
                s.spawn(move || {
                    start.wait();
                    swap::exit(tid);
                });
            }
        });
        assert_eq!((ledger(key), domain::live(key)), ((LENT, 0), 1));
        domain::leave(key);
    }
}

/// The successor runs on another CPU while it is moved, and that CPU still names the Domain it leaves.
#[test]
fn move_carries_late_charges() {
    static LEFT: AtomicU32 = AtomicU32::new(0);
    fn late_charge() {
        let key = LEFT.load(Ordering::Relaxed);
        assert!(domain::charge(key, 4).is_some());
        assert!(domain::kmem_charge(key, KmemClass::PageTable, 4096));
    }
    fn late_give_back() {
        let key = LEFT.load(Ordering::Relaxed);
        domain::discharge(key, 4);
        domain::kmem_discharge(key, KmemClass::PageTable, 4096);
    }
    let _g = crate::harness::serial();
    for (at_move, frames, bytes) in [(late_charge as fn(), 47, 4 * 4096), (late_give_back as fn(), 39, 2 * 4096)] {
        let (_domains, key) = serve();
        let before = ledger(key);
        swap::spawn(B, 40, 3);
        LEFT.store(key_of(B), Ordering::Relaxed);
        *swap::AT_MOVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(at_move);
        assert!(task_adopt_domain(B, A).is_some());
        assert_eq!(ledger(key), (before.0 + frames, before.1 + bytes));
    }
}

/// A charge that began before the move ends after it, on the Domain that is gone: the exit gives back no more than the joined one was
/// charged.
#[test]
fn late_charge_never_overpays() {
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    let before = ledger(key);
    swap::spawn(B, 40, 3);
    let left = key_of(B);
    assert!(task_adopt_domain(B, A).is_some());
    swap::grow_from(B, left, 6, 1);
    assert_eq!(ledger(key), (before.0 + 43 + 7, before.1 + 4 * 4096));
    swap::exit(B);
    assert_eq!(ledger(key), before);
}

/// A successor that is exiting stays where it is: its exit was told it is the last of its Domain, and would end the joined one.
/// Mutant `exiting-successor-moved`.
#[test]
fn exiting_successor_stays() {
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    let before = ledger(key);
    swap::spawn(B, 9, 2);
    let left = key_of(B);
    assert!(domain::depart(left), "its exit began");
    assert!(task_adopt_domain(B, A).is_none());
    assert_eq!((key_of(B), ledger(key), domain::live(key)), (left, before, 1));
}

/// The successor's named thread ends once its Domain was read, and another thread of it is alone there: that one stays in it, and
/// nobody is moved.
/// Mutant `lone-thread-taken-for-successor`.
#[test]
fn ended_successor_moves_nobody() {
    fn ends() {
        swap::exit(B);
    }
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    let before = ledger(key);
    swap::spawn(B, 9, 2);
    let left = key_of(B);
    assert!(domain::join(left), "its other thread");
    *swap::AFTER_LOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(ends);
    assert!(task_adopt_domain(B, A).is_none());
    assert_eq!((key_of(B), ledger(key), domain::live(key)), (0, before, 1));
    assert_eq!(domain::live(left), 1);
    assert!(domain::join(left), "the Domain stayed closed");
    domain::leave(left);
    domain::leave(left);
}

/// Nobody joins the Domain the successor is leaving, as a thread it makes at that moment would. After a refusal they do again.
/// Mutants `left-domain-joinable`, `refused-move-stays-closed`.
#[test]
fn left_domain_takes_nobody() {
    static LEFT: AtomicU32 = AtomicU32::new(0);
    static JOINED: AtomicU32 = AtomicU32::new(0);
    fn thread_made() {
        JOINED.store(1 + u32::from(domain::join(LEFT.load(Ordering::Relaxed))), Ordering::Relaxed);
    }
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    swap::spawn(B, 9, 2);
    let left = key_of(B);
    LEFT.store(left, Ordering::Relaxed);
    domain::set_limit(key, ledger(key).0);
    assert!(task_adopt_domain(B, A).is_none(), "no room");
    assert!(domain::join(left), "refused: it is as it was");
    domain::leave(left);
    domain::set_limit(key, 0);
    *swap::AT_MOVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread_made);
    assert!(task_adopt_domain(B, A).is_some());
    assert_eq!((JOINED.load(Ordering::Relaxed), domain::live(left)), (1, 0));
}

/// An exit that begins while the task is moved waits, and is of the joined Domain, where the old server remains.
/// Mutant `exit-departs-moving`.
#[test]
fn exit_waits_for_move() {
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    swap::spawn(B, 9, 2);
    let left = key_of(B);
    assert!(domain::close_alone(left) && domain::join(key));
    let looks = AtomicU32::new(0);
    let last = domain::depart_from(|| if looks.fetch_add(1, Ordering::Relaxed) < 3 { left } else { key });
    assert_eq!((last, looks.load(Ordering::Relaxed)), (false, 4), "the last of the Domain it left");
    domain::leave_departed(key);
    domain::reopen(left);
}

/// Stored pages name the slot of the Domain the successor left: no new Domain gets it before they name the joined one.
/// Mutants `left-slot-given-early`, `left-pages-not-taken`.
#[test]
fn left_slot_waits_for_pages() {
    let _g = crate::harness::serial();
    let (_domains, _) = serve();
    swap::spawn(B, 9, 2);
    let left = domain::index(key_of(B));
    let adopted = task_adopt_domain(B, A).expect("the join");
    assert!(swap::pages_owed());
    let mut taken = Vec::new();
    while let Some(key) = domain::create() {
        assert_ne!(domain::index(key), left, "a stranger would pay for the pages stored");
        taken.push(key);
    }
    drop(adopted);
    assert!(!swap::pages_owed());
    let next = domain::create().expect("the slot is free again");
    assert_eq!(domain::index(next), left);
    taken.push(next);
    for key in taken {
        domain::leave(key);
    }
}

/// An exec forgets the space it leaves, never the pages of the other server of the Domain.
#[test]
fn exec_keeps_peer_pages() {
    let _g = crate::harness::serial();
    let (_domains, key) = serve();
    swap::spawn(B, 9, 2);
    assert!(task_adopt_domain(B, A).is_some());
    swap::exec(A);
    assert_eq!(ledger(key), (11 + LENT, 2 * 4096));
    swap::exit(A);
    swap::exit(B);
}
