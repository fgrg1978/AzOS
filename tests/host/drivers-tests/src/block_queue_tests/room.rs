// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sleep of a submitter that may not wait inside the submit: until a queue that refused it has a slot.
//! No deadline ends these sleeps, only a wake: a lost one shows as `GIVE_UP_MS`.

use super::*;
use crate::clint::Instant;
use std::time::Duration;

const PROMPT: Duration = Duration::from_millis(sleep_model::GIVE_UP_MS / 2);

/// A queue filled until it refuses, and its tickets, oldest first.
fn full(hw: &Fake) -> (&'static ReqQueue, Vec<Ticket>) {
    let q = queue();
    let mut tickets = Vec::new();
    while let Some(t) = one_more(q, hw) {
        tickets.push(t);
    }
    (q, tickets)
}

fn one_more(q: &ReqQueue, hw: &Fake) -> Option<Ticket> {
    let buf = Box::leak(Box::new([0u8; SECTOR]));
    // SAFETY: the buffer is leaked: it outlives the ticket.
    match unsafe { q.enqueue_only(hw, &BlockRequest::rw(false, 8, 1, 7), buf.as_mut_ptr(), u64::MAX) } {
        Ok(t) => Some(t),
        Err(why) => {
            assert_eq!(why, Failure::Full);
            None
        }
    }
}

/// The hint agrees with the submit, the slot kept for the real-time class included, and its "no" is slept on as a refusal is.
#[test]
fn room_hint_agrees_with_submit() {
    let _one = sleep_model::begin();
    sleep_model::IGNORE_DEADLINE.store(true, Ordering::SeqCst);
    for sched in ALL_SCHEDS {
        let (q, hw) = (queue_with(sched), Fake::new(256, 8, 4));
        let mut tickets = Vec::new();
        while q.has_room(&hw) {
            tickets.push(one_more(q, &hw).expect("a slot the hint promised"));
        }
        assert!(one_more(q, &hw).is_none(), "{sched:?}: the hint hid a slot");
        assert!(q.take_refusal().is_some());
        assert!(!q.has_room(&hw));
        assert_eq!(q.wait(&hw, tickets.remove(0)), Outcome::Ok);
        azos_sync::waitqueue::set_caller_tid(204);
        let t0 = Instant::now();
        assert!(sleep_for_room([q]));
        azos_sync::waitqueue::set_caller_tid(u32::MAX);
        assert!(t0.elapsed() < PROMPT, "{sched:?}: slept over a slot freed since the hint");
        assert!(q.has_room(&hw));
    }
}

/// Two disks refused: a slot of either wakes the sleeper, which then leaves the list of both.
#[test]
fn slot_of_any_disk_wakes() {
    let _one = sleep_model::begin();
    sleep_model::IGNORE_DEADLINE.store(true, Ordering::SeqCst);
    for which in 0..2 {
        let hw: [Fake; 2] = std::array::from_fn(|_| Fake::new(256, 8, 4));
        let mut disks = [full(&hw[0]), full(&hw[1])];
        let queues = [disks[0].0, disks[1].0];
        let before = sleep_model::BLOCKS.load(Ordering::SeqCst);
        let sleeper = std::thread::spawn(move || {
            azos_sync::waitqueue::set_caller_tid(201);
            let t0 = Instant::now();
            (sleep_for_room(queues), t0.elapsed())
        });
        while sleep_model::BLOCKS.load(Ordering::SeqCst) == before {
            std::thread::yield_now();
        }
        let t = disks[which].1.remove(0);
        assert_eq!(queues[which].wait(&hw[which], t), Outcome::Ok);
        let (slept, took) = sleeper.join().unwrap();
        assert!(slept && took < PROMPT, "disk {which}: asleep for {took:?} past the free slot");
        assert!(one_more(queues[which], &hw[which]).is_some(), "disk {which}: woken for no slot");
        assert_eq!(queues.map(ReqQueue::asleep_for_room), [0, 0], "disk {which}: awake and still listed");
    }
}

/// A slot given back between the refusal and the sleep is not lost, though a later submitter was refused too.
#[test]
fn slot_freed_before_sleep_counts() {
    let _one = sleep_model::begin();
    sleep_model::IGNORE_DEADLINE.store(true, Ordering::SeqCst);
    azos_sync::waitqueue::set_caller_tid(202);
    let hw = Fake::new(256, 8, 4);
    let (q, mut tickets) = full(&hw);
    assert_eq!(q.wait(&hw, tickets.remove(0)), Outcome::Ok);
    tickets.extend(one_more(q, &hw));
    assert!(one_more(q, &hw).is_none(), "the premise: the queue is full again");
    let t0 = Instant::now();
    assert!(sleep_for_room([q]));
    let took = t0.elapsed();
    azos_sync::waitqueue::set_caller_tid(u32::MAX);
    assert!(took < PROMPT, "slept {took:?} over a slot freed since the refusal");
}

/// Each refusal is slept on once, so a stale one cannot make its caller spin; with none left the sleep is a slice.
#[test]
fn stale_refusal_ends_one_sleep() {
    let _one = sleep_model::begin();
    azos_sync::waitqueue::set_caller_tid(203);
    let hw = Fake::new(256, 8, 4);
    let (q, mut tickets) = full(&hw);
    assert_eq!(q.wait(&hw, tickets.remove(0)), Outcome::Ok);
    assert!(sleep_for_room([q]));
    let before = sleep_model::BLOCKS.load(Ordering::SeqCst);
    assert!(sleep_for_room([q]));
    azos_sync::waitqueue::set_caller_tid(u32::MAX);
    assert!(sleep_model::BLOCKS.load(Ordering::SeqCst) > before, "it did not sleep");
    let asked = sleep_model::LONGEST_ASK_NS.load(Ordering::SeqCst) as u64;
    assert!(asked <= azos_sync::waitstat::SLICE_NS, "asked for {asked} ns");
}

/// A sleep that ends at its deadline is counted, and as a lost wake when a slot came meanwhile.
#[test]
fn room_sleep_books_its_expiry() {
    use azos_sync::waitstat::{stats, Site};
    let _one = sleep_model::begin();
    sleep_model::WAKES.store(false, Ordering::SeqCst);
    let hw: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 4)));
    let (q, mut tickets) = full(hw);
    let asleep = move || {
        azos_sync::waitqueue::set_caller_tid(205);
        sleep_for_room([q])
    };
    let before = stats(Site::BlockSpace);
    assert!(std::thread::spawn(asleep).join().unwrap());
    assert!(stats(Site::BlockSpace).0 > before.0, "nobody freed a slot");
    // The slot has to come before the slice ends, which a busy host may miss.
    let lost = (0..200).any(|_| {
        while let Some(t) = one_more(q, hw) {
            tickets.push(t);
        }
        let blocks = sleep_model::BLOCKS.load(Ordering::SeqCst);
        let sleeper = std::thread::spawn(asleep);
        while sleep_model::BLOCKS.load(Ordering::SeqCst) == blocks {
            std::thread::yield_now();
        }
        assert_eq!(q.wait(hw, tickets.remove(0)), Outcome::Ok);
        assert!(sleeper.join().unwrap());
        stats(Site::BlockSpace).1 > before.1
    });
    assert!(lost, "a slot came, no wake did, and the sleep counts as an idle one");
}

/// Part of the facade's test, for its disks. A data disk's own queue answers for its room, and a slot of it wakes the sleeper.
/// Mutants `blk-data-room-unasked`, `blk-data-room-not-slept-on`.
pub(super) fn data_disk_slot_wakes(disk: crate::registry::Disk, other: crate::registry::Disk) {
    use crate::blkdev::{raw_has_room, sleep_for_room, submit_raw, wait_raw, Unqueued};
    let _one = sleep_model::begin();
    let submit = || {
        let buf = Box::leak(Box::new([0u8; SECTOR]));
        // SAFETY: the buffer is leaked: it outlives the ticket.
        unsafe { submit_raw(disk, 7, false, 40, 1, buf.as_mut_ptr(), 0) }
    };
    // Whatever was refused before this test.
    sleep_for_room();
    let mut tickets = Vec::new();
    while raw_has_room(disk) {
        tickets.push(submit().map_err(|_| "refused").expect("a slot the hint promised"));
    }
    assert!(matches!(submit(), Err(Unqueued::Full)));
    assert!(raw_has_room(other), "one disk's queue is full for another");
    sleep_model::IGNORE_DEADLINE.store(true, Ordering::SeqCst);
    let before = sleep_model::BLOCKS.load(Ordering::SeqCst);
    let sleeper = std::thread::spawn(|| {
        azos_sync::waitqueue::set_caller_tid(206);
        let t0 = Instant::now();
        (sleep_for_room(), t0.elapsed())
    });
    while sleep_model::BLOCKS.load(Ordering::SeqCst) == before {
        std::thread::yield_now();
    }
    wait_raw(tickets.remove(0)).unwrap();
    let (slept, took) = sleeper.join().unwrap();
    // The facade's test goes on.
    sleep_model::IGNORE_DEADLINE.store(false, Ordering::SeqCst);
    assert!(slept && took < PROMPT, "asleep for {took:?} past the free slot");
    assert!(raw_has_room(disk));
    for t in tickets {
        wait_raw(t).unwrap();
    }
}
