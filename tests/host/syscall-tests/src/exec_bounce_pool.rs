// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The exec bounce pool: EXEC_BOUNCE_SLOTS buffers, billed to the Domain that execs, zeroed before another Domain takes one.

use super::harness::serial;
use crate::exec_bounce::{exec_bounce, exec_bounce_probe, exec_bounce_try, times_freed, ExecBuf, Probe, LOOKING, NO_BUFFER, WAITS};
use azos_sched::domain::{self, KmemClass};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const SLOTS: usize = azos_limits::EXEC_BOUNCE_SLOTS;
const ALL: u64 = u64::MAX >> (64 - SLOTS);

fn in_domain(tid: u32) -> domain::Key {
    let key = domain::create().unwrap();
    azos_sched::set_current_task_tid(tid);
    azos_sched::shim_bind_domain(tid, key);
    key
}

fn billed(key: domain::Key) -> u64 {
    domain::kmem_used_limit(key, KmemClass::Bounce).2
}

fn take_all() -> Vec<ExecBuf> {
    (0..SLOTS).map(|_| exec_bounce_try().expect("a free slot")).collect()
}

/// Every slot: the last one by `last`, the others by `most`.
fn take_all_by(most: u32, last: u32) -> Vec<ExecBuf> {
    (0..SLOTS)
        .map(|i| {
            azos_sched::set_current_task_tid(if i > 0 && i + 1 == SLOTS { last } else { most });
            exec_bounce_try().expect("a free slot")
        })
        .collect()
}

/// One Domain's threads exec at once: they take every slot but one, and another Domain's exec finds that one free.
#[test]
fn domain_leaves_last_slot() {
    let _g = serial();
    let (greedy, other) = (in_domain(6606), in_domain(6607));
    azos_sched::set_current_task_tid(6606);
    let mut held: Vec<ExecBuf> = core::iter::from_fn(exec_bounce_try).take(SLOTS).collect();
    assert_eq!(held.len(), (SLOTS - 1).max(1));
    azos_sched::set_current_task_tid(6607);
    let one = exec_bounce_try();
    assert_eq!(one.is_some(), SLOTS >= 2, "the other Domain is starved");
    drop(one);
    azos_sched::set_current_task_tid(6606);
    assert_eq!(exec_bounce_probe(), Probe::Busy, "a slot given back is not the greedy Domain's");
    held.pop();
    assert_eq!(exec_bounce_probe(), Probe::Got, "one of its own is");
    drop(held);
    azos_sched::shim_unbind_domains();
    assert!(domain::leave(greedy) && domain::leave(other));
}

#[test]
fn two_execs_overlap() {
    let _g = serial();
    let first = exec_bounce_try().expect("a free slot");
    let second = exec_bounce_try();
    assert_eq!(second.is_some(), SLOTS >= 2, "the second exec finds a slot exactly when the pool has two");
    drop((first, second));
}

#[test]
fn full_pool_waits() {
    let _g = serial();
    let held = take_all();
    assert!(exec_bounce_try().is_none());
    let before = WAITS.load(Ordering::SeqCst);
    azos_sched::shim_arm_yield();
    azos_sched::shim_serial_share(true);
    let waiter = std::thread::spawn(|| exec_bounce().map(|b| b.len()));
    let start = Instant::now();
    while WAITS.load(Ordering::SeqCst) == before {
        assert!(start.elapsed() < Duration::from_secs(10), "the waiter never slept");
        std::thread::yield_now();
    }
    assert!(!waiter.is_finished());
    drop(held);
    assert_eq!(waiter.join().unwrap(), Some(EXEC_MAX_BYTES));
    azos_sched::shim_serial_share(false);
    assert_eq!(WAITS.load(Ordering::SeqCst) - before, 1);
    azos_sched::shim_disarm_yield();
}

#[test]
fn free_slot_no_wait() {
    let _g = serial();
    let before = WAITS.load(Ordering::SeqCst);
    let held = take_all();
    drop(held);
    let again = exec_bounce().expect("a free slot");
    assert_eq!(WAITS.load(Ordering::SeqCst), before);
    drop(again);
}

#[test]
fn slot_returns_zeroed() {
    let _g = serial();
    let (a, b) = (in_domain(6601), in_domain(6602));
    let mut held = take_all_by(6601, 6602);
    for (i, b) in held.iter_mut().enumerate() {
        b.fill(0xA5 ^ i as u8);
        let last = EXEC_MAX_BYTES - 1;
        b[last] = 0xFF;
    }
    drop(held);
    for slot in take_all_by(6602, 6601) {
        assert!(slot.iter().all(|&x| x == 0), "a slot kept the previous Domain's bytes");
    }
    azos_sched::shim_unbind_domains();
    assert!(domain::leave(a) && domain::leave(b));
}

#[test]
fn slot_billed_to_domain() {
    let _g = serial();
    let owner = in_domain(6603);
    let mut slot = exec_bounce().expect("a free slot");
    assert_eq!(billed(owner), 0, "an unread slot costs the Domain nothing");
    slot.bill(8 * 1024);
    assert_eq!(billed(owner), 8 * 1024);
    slot.bill(4096);
    assert_eq!(billed(owner), 4096, "billing again replaces the earlier charge");
    drop(slot);
    assert_eq!(billed(owner), 0);
    azos_sched::shim_unbind_domains();
    assert!(domain::leave(owner));
}

/// A whole slot is larger than the default ledger of a row on a small board.
#[test]
fn slot_outside_the_limit() {
    let _g = serial();
    let owner = in_domain(6605);
    domain::set_kmem_limit_kib(owner, 8);
    assert!(domain::kmem_charge(owner, KmemClass::Port, 6 * 1024));
    let mut slot = exec_bounce().expect("a free slot");
    slot.bill(EXEC_MAX_BYTES);
    assert_eq!(billed(owner), EXEC_MAX_BYTES as u64, "the ledger shows what the Domain holds");
    assert!(domain::kmem_charge(owner, KmemClass::Port, 2 * 1024), "a thread beside the exec keeps its headroom");
    assert!(!domain::kmem_charge(owner, KmemClass::Port, 1), "and the limit still binds");
    drop(slot);
    assert!(!domain::kmem_charge(owner, KmemClass::Port, 1), "the slot's return gives no headroom");
    assert_eq!(domain::kmem_used_limit(owner, KmemClass::Port), (8 * 1024, 8 * 1024, 8 * 1024));
    azos_sched::shim_unbind_domains();
    assert!(domain::leave(owner));
}

fn exec_that_fails() -> Option<usize> {
    let mut slot = exec_bounce()?;
    slot.bill(4096);
    None
}

#[test]
fn failed_exec_returns_slot() {
    let _g = serial();
    let owner = in_domain(6604);
    assert_eq!(exec_that_fails(), None);
    assert_eq!(billed(owner), 0);
    azos_sched::shim_unbind_domains();
    drop(take_all());
    assert!(domain::leave(owner));
}

struct Starved;

impl Starved {
    fn slots(mask: u64) -> Self {
        NO_BUFFER.store(mask, Ordering::SeqCst);
        Starved
    }
}

impl Drop for Starved {
    fn drop(&mut self) {
        NO_BUFFER.store(0, Ordering::SeqCst);
    }
}

/// Canary `exec-bounce-first-nomem-canary`: the first slot without a buffer ends the search.
#[test]
fn starved_slot_passed_over() {
    let _g = serial();
    let _s = Starved::slots(1);
    let want = if SLOTS >= 2 { Probe::Got } else { Probe::NoMemory };
    assert_eq!(exec_bounce_probe(), want);
}

#[test]
fn all_starved_is_no_memory() {
    let _g = serial();
    let _s = Starved::slots(ALL);
    assert_eq!(exec_bounce_probe(), Probe::NoMemory);
    assert!(exec_bounce().is_none());
}

#[test]
fn taken_slot_beats_no_memory() {
    let _g = serial();
    let held = exec_bounce_try().expect("a free slot");
    let _s = Starved::slots(ALL & !1);
    assert_eq!(exec_bounce_probe(), Probe::Busy, "a slot that will be free again was given up on");
    drop(held);
}

/// Canary `exec-bounce-spin-canary`: a wait that returns with nothing freed asks again at once.
#[test]
fn unfreed_wait_yields() {
    let _g = serial();
    let held = take_all();
    azos_sched::shim_arm_yield();
    let before = WAITS.load(Ordering::SeqCst);
    azos_sched::shim_serial_share(true);
    let waiter = std::thread::spawn(|| exec_bounce().map(|b| b.len()));
    let start = Instant::now();
    while azos_sched::shim_yields().unwrap_or(0) == 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "a waiter that was not woken never gave up the CPU");
        std::thread::yield_now();
    }
    assert!(WAITS.load(Ordering::SeqCst) > before);
    drop(held);
    assert_eq!(waiter.join().unwrap(), Some(EXEC_MAX_BYTES));
    azos_sched::shim_serial_share(false);
    azos_sched::shim_disarm_yield();
}

/// One slot is taken and the others have no buffer: an exec that looked at them all has told nobody, itself included, so it sleeps until
/// the taken one is free. Mutant `exec-pass-over-tells`: every look wakes the sleepers, and the exec asks again for ever.
#[test]
fn starved_look_lets_sleep() {
    let _g = serial();
    host_needs!(SLOTS >= 2, "CONFIG_EXEC_BOUNCE_SLOTS=2");
    let held = exec_bounce_try().expect("a free slot");
    let _s = Starved::slots(ALL & !1);
    let told = times_freed();
    assert_eq!(exec_bounce_probe(), Probe::Busy);
    assert_eq!(times_freed(), told, "a look at a slot with no buffer passed for a slot set free");
    azos_sched::shim_arm_yield();
    azos_sched::shim_serial_share(true);
    let waiter = std::thread::spawn(|| exec_bounce().map(|b| b.len()));
    let start = Instant::now();
    while azos_sched::shim_yields().unwrap_or(0) == 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "the exec neither slept nor gave up the CPU");
        std::thread::yield_now();
    }
    drop(held);
    assert_eq!(waiter.join().unwrap(), Some(EXEC_MAX_BYTES), "the slot that was taken serves it");
    azos_sched::shim_serial_share(false);
    azos_sched::shim_disarm_yield();
}

/// An exec turned away while another looked at the slot is told when that one passes it over: it may have been about to sleep on it.
/// Mutant `exec-turned-away-untold`: nobody notes it.
#[test]
fn turned_away_is_told() {
    let _g = serial();
    host_needs!(SLOTS >= 2, "CONFIG_EXEC_BOUNCE_SLOTS=2");
    let held = exec_bounce_try().expect("a free slot");
    let _s = Starved::slots(ALL & !1);
    *LOOKING.lock() = Some(|| assert_eq!(exec_bounce_probe(), Probe::Busy));
    let told = times_freed();
    assert_eq!(exec_bounce_probe(), Probe::Busy);
    assert_eq!(times_freed(), told + 1);
    drop(held);
}
