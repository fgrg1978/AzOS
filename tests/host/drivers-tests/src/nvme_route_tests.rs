// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each test names its canary: the one-line change to `nvme_route.rs` that must turn it red.

use super::nvme_route::*;
use std::cell::RefCell;
use std::rc::Rc;

/// Distinct per (cpu, local), so a vector on the wrong route cannot pass.
fn addr(cpu: usize) -> u64 {
    0xFEE0_0000 + cpu as u64 * 0x1000
}
fn data(cpu: usize, local: u16) -> u32 {
    100 + cpu as u32 * 10 + local as u32
}
fn token(cpu: usize, local: u16) -> u32 {
    1000 + cpu as u32 * 10 + local as u32
}

/// One CPU's route, and it can be made to refuse.
struct Fake {
    cpu: usize,
    ok: bool,
    asked: Asked,
}

impl CpuVectors for Fake {
    fn prepare(&mut self, n: u16) -> bool {
        self.asked.borrow_mut().push((self.cpu, n));
        self.ok
    }
    fn target(&self, vec: u16) -> (u64, u32) {
        (addr(self.cpu), data(self.cpu, vec))
    }
    fn isr_token(&self, vec: u16) -> u32 {
        token(self.cpu, vec)
    }
}

type Asked = Rc<RefCell<Vec<(usize, u16)>>>;

/// CPUs from `fail_from` on refuse. The log is what each CPU was asked for.
fn route(fail_from: usize) -> (PerCpuRoute<Fake, impl FnMut(usize) -> Fake>, Asked) {
    let asked: Asked = Rc::default();
    let log = asked.clone();
    (PerCpuRoute::new(move |cpu| Fake { cpu, ok: cpu < fail_from, asked: log.clone() }), asked)
}

fn owner(vec: u16) -> (usize, u16) {
    match vec {
        0 => (0, 0),
        1 => (0, 1),
        v => (v as usize - 1, 0),
    }
}

type Locate = PerCpuRoute<Fake, fn(usize) -> Fake>;

#[test]
fn the_admin_vector_and_queue_ones_share_cpu_zeros_route() {
    assert_eq!(Locate::locate(0), (0, 0));
    assert_eq!(Locate::locate(1), (0, 1));
    assert_eq!(Locate::locate(2), (1, 0));
    assert_eq!(Locate::locate(5), (4, 0));
}

/// Canary: delete the `1 => (0, 1)` arm of `locate`. Vector 1 reads route 0's vector 0 (the admin pair).
#[test]
fn each_vector_reaches_the_cpu_that_owns_its_queue() {
    assert!(MAXQ >= 3, "needs NVME_QUEUES >= 3 (default 4)");
    let (mut r, _) = route(usize::MAX);
    assert_eq!(r.prepare(MAXQ as u16), MAXQ as u16);
    for vec in 0..=MAXQ as u16 {
        let (cpu, local) = owner(vec);
        // I/O queue `q` has vector `q`; vector 0 is the admin queue's.
        assert_eq!(r.target(vec), (addr(cpu), data(cpu, local)), "vector {vec}");
        assert_eq!(r.isr_token(vec), token(cpu, local), "vector {vec}");
    }
    assert_ne!(r.target(0), r.target(1), "the admin vector is not queue 1's");
    assert_ne!(r.isr_token(0), r.isr_token(1));
}

/// Canary: ask CPU 0 for 1, and the admin vector has no route.
#[test]
fn cpu_zero_is_asked_for_two_vectors_the_others_for_one() {
    assert!(MAXQ >= 3);
    let (mut r, asked) = route(usize::MAX);
    r.prepare(3);
    assert_eq!(*asked.borrow(), vec![(0, 2), (1, 1), (2, 1)]);
}

/// A failed CPU answers "no route" (address 0, token `u32::MAX`), never another CPU's pair.
/// Canary: `continue` for `break` in `prepare`. CPU 2 is routed past the hole and the count is 2.
#[test]
fn the_run_ends_at_the_first_cpu_whose_route_cannot_be_made() {
    assert!(MAXQ >= 3);
    let (mut r, asked) = route(1);
    assert_eq!(r.prepare(3), 1);
    assert_eq!(*asked.borrow(), vec![(0, 2), (1, 1)], "CPU 2 is not asked after CPU 1 refused");
    assert_eq!(r.target(1), (addr(0), data(0, 1)), "queue 1 is routed");
    for vec in [2, 3] {
        assert_eq!(r.target(vec), (0, 0), "vector {vec}");
        assert_eq!(r.isr_token(vec), u32::MAX, "vector {vec}");
    }
}

/// Canary: count the refused CPU in `routed`.
#[test]
fn no_route_on_the_boot_cpu_is_no_route() {
    let (mut r, _) = route(0);
    assert_eq!(r.prepare(MAXQ as u16), 0);
    assert_eq!(r.target(0), (0, 0));
    assert_eq!(r.target(1), (0, 0));
    assert_eq!(r.isr_token(0), u32::MAX);
}

/// Canary: index `routes` with `[]` instead of `.get` in `target`.
#[test]
fn a_vector_nobody_prepared_answers_no_route() {
    let (mut r, _) = route(usize::MAX);
    assert_eq!(r.prepare(1), 1);
    assert_eq!(r.target(2), (0, 0));
    assert_eq!(r.isr_token(u16::MAX), u32::MAX);
    assert_eq!(r.target(u16::MAX), (0, 0));
}

/// Canary: drop the `.min(MAXQ)` of the loop bound. `routes[MAXQ]` panics.
#[test]
fn no_more_routes_than_queue_pairs() {
    let (mut r, asked) = route(usize::MAX);
    assert_eq!(r.prepare(u16::MAX), MAXQ as u16);
    assert_eq!(asked.borrow().len(), MAXQ);
}

/// Canary: return false from `per_cpu`.
#[test]
fn a_per_cpu_route_says_so() {
    let (r, _) = route(usize::MAX);
    assert!(r.per_cpu());
}

/// Canary: drop the `.min(cpus)`, and a four-queue driver lands on a one-CPU machine.
#[test]
fn queues_are_capped_by_kconfig_slots_and_cpus_and_never_none() {
    assert_eq!(queues_wanted(4, 4, 8), 4);
    assert_eq!(queues_wanted(8, 4, 8), 4, "slots");
    assert_eq!(queues_wanted(4, 32, 2), 2, "cpus");
    assert_eq!(queues_wanted(4, 32, 1), 1);
    assert_eq!(queues_wanted(4, 32, 0), 1, "a machine reporting no CPUs still has the boot one");
}

/// Canary: `table_size` for `table_size - 1`.
#[test]
fn the_vector_table_holds_the_admin_vector_too() {
    assert_eq!(vectors_wanted(4, 2), 1);
    assert_eq!(vectors_wanted(4, 4), 3);
    assert_eq!(vectors_wanted(4, 5), 4);
    assert_eq!(vectors_wanted(4, 2048), 4);
}

/// A queue with no vector would only ever be polled.
/// Canary: ignore `irq` (always cap), and a polled controller loses its queues to the route's 0.
#[test]
fn a_short_route_caps_the_queues_only_when_interrupts_are_on() {
    assert_eq!(queues_routed(4, 2, true), 2);
    assert_eq!(queues_routed(4, 4, true), 4);
    assert_eq!(queues_routed(4, 0, false), 4);
}

/// Canary: leave out `.min(ncq)`.
#[test]
fn the_controller_grants_submission_and_completion_queues_separately() {
    assert_eq!(queues_granted(4, 8, 8), 4);
    assert_eq!(queues_granted(4, 2, 8), 2);
    assert_eq!(queues_granted(4, 8, 1), 1);
    assert_eq!(queues_granted(4, 0, 8), 0, "the caller refuses 0");
}

/// Canary: `!taken(qi)` for `taken(qi)`.
#[test]
fn a_queue_is_served_when_its_cpu_runs_or_nothing_depends_on_that() {
    let up = |q: usize| q < 2;
    assert_eq!(served_queues(4, true, up), 0b0011, "queues 2 and 3 have no CPU to take their interrupt");
    assert_eq!(served_queues(4, false, up), 0b1111, "polled: no queue is better than another");
    assert_eq!(served_queues(4, true, |_| true), 0b1111);
}

/// Mutation: leave the admin token out of `armed`, or name a queue without a token.
#[test]
fn armed_tokens_are_listed() {
    let t = QueueTokens::new();
    assert_eq!(t.io_token(0), u32::MAX);
    t.arm_admin(9);
    t.arm_io(0, 10);
    let mut seen = Vec::new();
    t.armed(|v| seen.push(v));
    assert_eq!(seen, [9, 10]);
    assert_eq!((t.io_token(0), t.io_token(MAXQ)), (10, u32::MAX));
}

/// Canary: swap the `2` and the `0` returns of `slot_rank`.
#[test]
fn slots_of_the_own_queue_come_first_then_served_queues_then_polled_ones() {
    let served = 0b0111;
    // 4 queues: slot t is on queue t mod 4.
    assert_eq!(slot_rank(1, 4, 1, served), 0);
    assert_eq!(slot_rank(5, 4, 1, served), 0);
    assert_eq!(slot_rank(0, 4, 1, served), 1);
    assert_eq!(slot_rank(2, 4, 1, served), 1);
    assert_eq!(slot_rank(3, 4, 1, served), 2);
    assert_eq!(slot_rank(7, 4, 1, served), 2);
    // A CPU whose own queue is the unserved one still prefers a served one.
    assert_eq!(slot_rank(3, 4, 3, served), 2);
    assert_eq!(slot_rank(0, 4, 3, served), 1);
}

/// `slot_take` only visits ranks 0, 1 and 2.
/// Canary: return 3 for an unserved queue.
#[test]
fn every_slot_has_a_rank_the_three_passes_visit() {
    for queues in 1..=8usize {
        for served in [0u32, 1, 0b101, 0xff] {
            for pref in 0..queues {
                for t in 0..32 {
                    assert!(slot_rank(t, queues, pref, served) < 3, "queues {queues} served {served:#x} pref {pref} slot {t}");
                }
            }
        }
    }
}

/// Under weighted arbitration the last queue is the urgent commands' alone, and theirs first. Every other slot is still anybody's.
#[test]
fn urgent_commands_have_a_queue() {
    assert_eq!([(true, 4), (true, 1), (false, 4)].map(|(w, n)| urgent_queue(w, n)), [Some(3), None, None], "never the only queue");
    let rank = |urgent, lane, t| slot_rank_for(urgent, lane, t, 4, 1, 0b1111);
    assert_eq!([3, 7].map(|t| (rank(false, Some(3), t), rank(true, Some(3), t))), [(None, Some(0)); 2]);
    assert_eq!([0, 1].map(|t| (rank(false, Some(3), t), rank(true, Some(3), t))), [(Some(1), Some(1)), (Some(0), Some(1))]);
    assert_eq!([0, 1, 3].map(|t| (rank(false, None, t), rank(true, None, t))), [(Some(1), Some(1)), (Some(0), Some(0)), (Some(1), Some(1))]);
    assert_eq!(slot_rank_for(true, Some(3), 3, 4, 1, 0b0111), Some(2), "nobody takes its completions");
}

const SLOTS: usize = 8;

/// Canary: `queue_of(slot, queues) != qi` for `==`. The good completion is refused.
#[test]
fn a_completion_naming_its_own_queue_and_a_slot_on_it_is_taken() {
    for qi in 0..4 {
        for slot in (qi..SLOTS).step_by(4) {
            assert_eq!(completion_slot(qi, 4, qid_of(qi), slot as u16, SLOTS), Some(slot));
        }
    }
}

/// Canary: drop the `sq_id == qid_of(qi)` test (the first assert), the `queue_of` test (the second) or turn `slot < slots` into `slot <= slots` (the sixth).
#[test]
fn a_completion_that_is_not_this_queues_is_refused() {
    // Queue 1 of 4: slots 1 and 5. It says it came from queue 2 (id 3).
    assert_eq!(completion_slot(1, 4, qid_of(2), 1, SLOTS), None, "id of another queue");
    // Right id, slot 2 is on queue 2.
    assert_eq!(completion_slot(1, 4, qid_of(1), 2, SLOTS), None, "slot of another queue");
    assert_eq!(completion_slot(1, 4, 0, 1, SLOTS), None, "the admin queue's id");
    // Slot 9 is on queue 1 (9 mod 4) but there are 8 slots.
    assert_eq!(completion_slot(1, 4, qid_of(1), 9, SLOTS), None, "no such slot");
    assert_eq!(completion_slot(1, 4, qid_of(1), SLOTS as u16 + 1, SLOTS), None);
    // The first slot past the end is on queue 0 (8 mod 4): only the bound refuses it.
    assert_eq!(completion_slot(0, 4, qid_of(0), SLOTS as u16, SLOTS), None, "one past the last slot");
    assert_eq!(completion_slot(1, 4, qid_of(1), u16::MAX, SLOTS), None);
}

/// Mutation: `free > 0` whatever was found (the boot disk, behind the last controller, has no place left).
#[test]
fn a_data_disk_leaves_the_last_place_to_the_boot_disk() {
    assert!(may_be_data(2, false) && !may_be_data(1, false));
    assert!(may_be_data(1, true) && !may_be_data(0, true));
}

/// The id carries the generation, so an answer to the slot's last command is not taken for this one's.
/// Mutation: `cid_of` without the generation.
/// The queue is as deep as the controller takes, and the slots fit in one queue less its empty entry.
/// Mutation: answer `want` whatever the controller takes.
#[test]
fn depth_follows_the_controller() {
    assert_eq!([depth_of(64, 65536), depth_of(64, 64), depth_of(64, 16), depth_of(64, 2)], [Some(64), Some(64), Some(16), Some(2)]);
    assert_eq!(depth_of(64, 1), None, "a queue of one entry holds nothing");
    assert_eq!([slots_for(32, 64), slots_for(32, 33), slots_for(32, 16), slots_for(32, 2)], [32, 32, 15, 1]);
}

/// A slot without memory is never handed out: its bit is held from the start.
#[test]
fn absent_slots_are_held() {
    assert_eq!(slots_absent(32), 0);
    assert_eq!(slots_absent(1), !1);
    for n in 1..=32 {
        assert_eq!((slots_absent(n).trailing_zeros().min(32), slots_absent(n).count_ones()), (n as u32, 32 - n as u32));
    }
}

#[test]
fn a_command_id_names_one_command_of_the_slot() {
    for slot in 0..SLOTS {
        for gen in [0, 1, 2046, 2047, u32::MAX] {
            let cid = cid_of(slot, gen);
            assert_eq!(completion_slot(slot % 4, 4, qid_of(slot % 4), cid, SLOTS), Some(slot));
            assert_ne!(cid, cid_of(slot, gen.wrapping_add(1)), "slot {slot}, generation {gen}");
        }
    }
    assert!((0..5000).all(|gen| cid_of(31, gen) != u16::MAX), "the id the error log uses for no command");
}

/// Canary `nvme-reset-first-canary`. Mutation: `late & aborted != late` (a mixed set never resets).
#[test]
fn a_late_command_is_aborted_once_before_the_reset() {
    assert!(abort_first(0b0110, 0));
    assert!(abort_first(0b0110, 0b1000), "another slot's Abort says nothing of these");
    assert!(!abort_first(0b0110, 0b0100), "one outlived its Abort");
    assert!(!abort_first(0b0110, 0b0110));
}

/// With one queue every slot is on it, yet the queue id still has to match.
/// Canary: skip the `sq_id` test.
#[test]
fn one_queue_still_checks_who_sent_the_completion() {
    assert_eq!(completion_slot(0, 1, qid_of(0), 5, SLOTS), Some(5));
    assert_eq!(completion_slot(0, 1, qid_of(1), 5, SLOTS), None);
}

/// A command that reused the slot is not the one that ran out.
/// Canary: drop the generation compare in `Late::names`.
#[test]
fn late_set_names_command() {
    let mut late = Late::<8>::new();
    assert!(late.is_empty());
    late.add(3, 7);
    assert_eq!(late.first(), 3);
    assert!(late.names(3, 7));
    assert!(!late.names(3, 8));
    assert!(!late.names(2, 7));
}

/// Canary: make `unanswered_ends` ignore `claimed`.
#[test]
fn timed_out_command_not_ended() {
    assert!(!unanswered_ends(true, true));
    assert!(unanswered_ends(true, false));
    assert!(!unanswered_ends(false, false));
    assert!(!unanswered_ends(false, true));
}

/// A late slot is claimed or ended `Timeout` only while its own command is still unanswered and unreported.
/// Canary: drop any one term of `Late::waits`.
#[test]
fn late_slot_waits_while_unanswered() {
    let mut late = Late::<8>::new();
    late.add(2, 5);
    let live = SlotNow { gen: 5, inflight: true, done: false, reported: false };
    assert!(late.waits(2, &live));
    assert!(!late.waits(1, &live), "a slot the set does not hold");
    assert!(!late.waits(2, &SlotNow { gen: 6, ..live }), "the slot starts another command");
    assert!(!late.waits(2, &SlotNow { inflight: false, ..live }), "the slot was released");
    assert!(!late.waits(2, &SlotNow { done: true, ..live }), "the device answered meanwhile");
    assert!(!late.waits(2, &SlotNow { reported: true, ..live }), "a reap already reported it");
}

/// A controller that gave its vectors back answers for none of them, and `u32::MAX` is never a match.
/// Canary: skip the I/O loop in `QueueTokens::disarm`, or the admin store.
#[test]
fn disarmed_tokens_match_nothing() {
    let t = QueueTokens::new();
    assert_eq!(t.matches(5), None);
    t.arm_admin(5);
    t.arm_io(0, 6);
    t.arm_io(MAXQ - 1, 7);
    assert_eq!((t.matches(5), t.matches(6), t.matches(7), t.matches(8)), (Some(false), Some(true), Some(true), None));
    t.disarm();
    for token in [5, 6, 7, u32::MAX] {
        assert_eq!(t.matches(token), None, "token {token}");
    }
}

#[path = "../../../../crates/drivers/block/src/list_read.rs"]
mod list_read;
#[path = "list_read_tests.rs"]
mod list_read_tests;
