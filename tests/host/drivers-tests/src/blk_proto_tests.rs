// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::virtio::blk_proto::*;
use azos_drv_api::block::HwStatus;

#[test]
fn a_discard_segment_is_sector_and_count_little_endian_with_no_flags() {
    let s = discard_segment(0x0102_0304_0506_0708, 0x0A0B_0C0D);
    assert_eq!(&s[0..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(&s[8..12], &[0x0D, 0x0C, 0x0B, 0x0A]);
    // virtio 1.2 section 5.2.6.2: a DISCARD with `unmap` set is answered S_UNSUPP; the flag belongs to WRITE_ZEROES.
    assert_eq!(&s[12..16], &[0, 0, 0, 0], "a discard sets no flag (unmap would be refused)");
    assert_eq!(s.len(), DISCARD_SEG_BYTES);
}

#[test]
fn the_request_types_and_feature_bits_are_the_spec_values() {
    assert_eq!((T_IN, T_OUT, T_FLUSH, T_DISCARD), (0, 1, 4, 11));
    assert_eq!((F_RO, F_BLK_SIZE, F_FLUSH, F_MQ, F_DISCARD), (1 << 5, 1 << 6, 1 << 9, 1 << 12, 1 << 13));
    assert_eq!(CFG_BLK_SIZE, 20);
    // num_queues is the le16 at byte 34: the upper half of the word at 32.
    assert_eq!(CFG_NUM_QUEUES_WORD + 2, 34);
    assert_eq!(num_queues_of(0x0007_0001), 7);
}

#[test]
fn queues_follow_the_device_the_configuration_and_the_cpus() {
    // No F_MQ: queue 0 alone, whatever the config word says.
    assert_eq!(queues_used(false, 8, 4, 4), 1);
    // F_MQ: the smallest of what the device offers, wants and the CPUs.
    assert_eq!(queues_used(true, 8, 4, 16), 4);
    assert_eq!(queues_used(true, 2, 4, 16), 2);
    assert_eq!(queues_used(true, 8, 4, 3), 3);
    // A device that offers F_MQ and says zero still has queue 0.
    assert_eq!(queues_used(true, 0, 4, 4), 1);
    assert_eq!(queues_used(true, 8, 1, 4), 1);
}

#[test]
fn slots_are_bounded_by_the_descriptors_of_the_queues() {
    // A 16-entry queue holds five three-descriptor requests.
    // One queue has room for every slot, and never fewer than the 16 entries of before.
    assert_eq!([1, 5, 6, 8, 16, 32].map(queue_entries), [16, 16, 32, 32, 64, 128]);
    for slots in 1..=32 {
        assert_eq!(slots_usable(slots, 1, queue_entries(slots)), Some(slots));
    }
    // A device that grants less.
    assert_eq!(slots_usable(32, 1, 64), Some(21));
    assert_eq!(slots_usable(8, 1, 16), Some(5));
    assert_eq!(slots_usable(4, 1, 16), Some(4));
    assert_eq!(slots_usable(8, 2, 16), Some(8));
    assert_eq!(slots_usable(1, 4, 16), Some(1));
    assert_eq!(slots_usable(8, 1, 64), Some(8));
    assert_eq!((slots_usable(8, 1, 4), slots_usable(8, 1, 2)), (Some(1), None), "a queue too short for one request holds none");
}

#[test]
fn a_queue_never_holds_more_slots_than_its_descriptors() {
    for queues in 1..=4usize {
        for configured in 1..=8usize {
            let slots = slots_usable(configured, queues, 16).unwrap();
            for q in 0..queues {
                let mine = (0..slots).filter(|&t| queue_of(t, queues) == q).count();
                assert!(mine * DESCS_PER_REQUEST <= 16, "queues={queues} slots={slots}: queue {q} has {mine}");
            }
        }
    }
}

#[test]
fn a_task_is_offered_the_slots_of_its_own_queue_first() {
    let (queues, slots) = (2usize, 6usize);
    for pref in 0..queues {
        let own: Vec<usize> = (0..slots).filter(|&t| tag_preferred(t, queues, pref)).collect();
        assert!(own.iter().all(|&t| queue_of(t, queues) == pref));
        assert_eq!(own.len(), 3);
    }
    assert!((0..5).all(|t| tag_preferred(t, 1, 0)));
}

#[test]
fn discard_needs_the_feature_and_at_least_one_segment() {
    assert_eq!(max_discard(true, 4096, 1), 4096);
    assert_eq!(max_discard(true, 4096, 0), 0, "a device that takes no segment has no discard");
    assert_eq!(max_discard(false, 4096, 1), 0);
}

/// Mutation: answer 9 whatever the device names (a cut block then reaches a device that refuses it).
#[test]
fn the_logical_block_is_the_one_the_device_names() {
    assert_eq!(block_shift(false, 4096), Some(9), "not negotiated: the field means nothing");
    assert_eq!((block_shift(true, 512), block_shift(true, 1024), block_shift(true, 4096)), (Some(9), Some(10), Some(12)));
    for odd in [0, 1, 256, 520, 4097, 8192, u32::MAX] {
        assert_eq!(block_shift(true, odd), None, "{odd}");
    }
}

#[test]
fn the_status_byte_of_a_command_maps_to_what_the_layer_is_told() {
    assert_eq!(status_of(true, S_OK), HwStatus::Ok);
    assert_eq!(status_of(false, S_OK), HwStatus::Ok);
    // "I have no such command" is a flush or a discard the device lacks, never a read or a write that failed.
    assert_eq!(status_of(false, S_UNSUPP), HwStatus::Unsupported);
    assert_eq!(status_of(true, S_UNSUPP), HwStatus::Io);
    assert_eq!(status_of(true, 1), HwStatus::Io);
    assert_eq!(status_of(false, S_PENDING), HwStatus::Io, "the sentinel is never a success");
    // After a timeout: S_TIMEOUT is the command whose budget ran out, S_RESET the ones its reset abandoned. Typed, never a success.
    assert_eq!(status_of(true, S_TIMEOUT), HwStatus::Timeout);
    assert_eq!(status_of(false, S_RESET), HwStatus::Reset);
    assert!(![S_OK, 1, S_UNSUPP, S_PENDING].contains(&S_TIMEOUT) && ![S_OK, 1, S_UNSUPP, S_PENDING, S_TIMEOUT].contains(&S_RESET));
}

#[test]
fn a_discard_and_a_flush_get_the_long_budget_and_data_the_short_one() {
    assert_eq!(budget_us(OP_DATA), BLK_TIMEOUT_US);
    // A slow discard on real flash must not latch the driver dead (a hint would then disable swap and FAT32 until reboot).
    assert_eq!(budget_us(OP_DISCARD), BLK_LONG_TIMEOUT_US);
    assert_eq!(budget_us(OP_FLUSH), BLK_LONG_TIMEOUT_US);
    assert!(budget_us(OP_DISCARD) > budget_us(OP_DATA));
}

mod stall {
    use azos_drv_api::block::{StallClock, StallNote};

    /// Units are arbitrary ticks: a command has `BUDGET` of them. Looks further apart than `GAP` are a guest that did not run.
    const BUDGET: u64 = 500;
    const GAP: u64 = 50;

    fn submit(c: &StallClock, at: u64) -> (u64, u64) {
        c.observe(at, GAP);
        (at + BUDGET, c.credit())
    }

    #[test]
    fn a_dead_device_is_found_at_the_budget_when_the_guest_kept_running() {
        let c = StallClock::new();
        let (deadline, base) = submit(&c, 1_000);
        // The reaper looks every tick of 10.
        for now in (1_010..1_500).step_by(10) {
            c.observe(now, GAP);
            assert!(!c.expired(now, deadline, base), "expired early at {now}");
        }
        c.observe(1_500, GAP);
        assert!(c.expired(1_500, deadline, base));
    }

    #[test]
    fn a_stopped_guest_does_not_spend_the_budget() {
        let c = StallClock::new();
        let (deadline, base) = submit(&c, 1_000);
        c.observe(1_010, GAP);
        // Stopped by the host: the clock is 2000 ahead at the next look.
        let now = 3_010;
        assert_eq!(c.observe(now, GAP), 2_000);
        assert!(now >= deadline);
        assert!(!c.expired(now, deadline, base));
        // The rest of the budget is the 490 ticks the guest had not run before the stop.
        let mut at = now;
        while !c.expired(at, deadline, base) {
            at += 10;
            c.observe(at, GAP);
            assert!(at < now + 1_000, "never expired");
        }
        assert_eq!(at, now + 490, "the device gets exactly the budget the guest ran");
    }

    #[test]
    fn two_stops_during_one_command_are_both_forgiven() {
        let c = StallClock::new();
        let (deadline, base) = submit(&c, 0);
        c.observe(10, GAP);
        c.observe(1_010, GAP);
        c.observe(1_020, GAP);
        let now = 5_020;
        c.observe(now, GAP);
        assert!(!c.expired(now, deadline, base));
    }

    #[test]
    fn idle_time_before_a_submit_is_not_credited_to_it() {
        let c = StallClock::new();
        c.observe(10, GAP);
        let (deadline, base) = submit(&c, 100_000);
        assert!(c.expired(100_000 + BUDGET, deadline, base));
        assert!(!c.expired(100_000 + BUDGET - 1, deadline, base));
    }

    #[test]
    fn only_a_gap_above_the_threshold_is_credited() {
        let c = StallClock::new();
        assert_eq!(c.observe(1_000, GAP), 0, "the first look has nothing before it");
        assert_eq!(c.observe(1_000 + GAP, GAP), 0);
        assert_eq!(c.observe(1_000 + 2 * GAP + 1, GAP), GAP + 1);
        assert_eq!(c.credit(), GAP + 1);
    }

    #[test]
    fn a_look_that_goes_back_in_time_credits_nothing() {
        let c = StallClock::new();
        c.observe(1_000, GAP);
        assert_eq!(c.observe(900, GAP), 0);
        // Does not move the last look back: the next gap is from 1000.
        assert_eq!(c.observe(1_040, GAP), 0);
    }

    const SAY: u64 = 10_000;

    /// Nothing waiting is not credited, said, or held, and the next look measures from that idle one. Canary: `look` must see whether a command is waiting (logd: one stall line per write, each write the next look).
    #[test]
    fn an_idle_disk_looked_at_seconds_apart_is_no_stall() {
        let c = StallClock::new();
        assert_eq!(c.look(1_000, GAP, SAY, false), None);
        assert_eq!(c.look(5_000, GAP, SAY, false), None, "an idle gap was said");
        assert_eq!(c.credit(), 0, "an idle gap was credited");
        assert_eq!(c.look(5_010, GAP, SAY, true), None, "the idle gap leaked into the busy look");
        assert_eq!(c.credit(), 0);
    }

    /// Canary: `look` ignoring `busy` never credits, so a stopped guest times its disk out.
    #[test]
    fn the_same_gap_with_a_command_waiting_is_credited_and_said() {
        let c = StallClock::new();
        c.look(1_000, GAP, SAY, true);
        assert_eq!(c.look(3_000, GAP, SAY, true), Some(StallNote { ticks: 2_000, held: 0 }));
        assert_eq!(c.credit(), 2_000);
    }

    /// Stalls inside `SAY` of the last line are counted, not said. The credit is never held back. Canary: say every credit.
    #[test]
    fn a_stall_line_is_said_at_most_once_per_period() {
        let c = StallClock::new();
        c.look(1_000, GAP, SAY, true);
        let first = c.look(2_000, GAP, SAY, true);
        assert_eq!(first, Some(StallNote { ticks: 1_000, held: 0 }));
        assert_eq!(c.look(3_000, GAP, SAY, true), None);
        assert_eq!(c.look(4_000, GAP, SAY, true), None);
        assert_eq!(c.credit(), 3_000, "a held line lost its credit");
        // A look that credits nothing says nothing and holds nothing.
        assert_eq!(c.look(4_010, GAP, SAY, true), None);
        // The period over: the next stall is said, with the two held.
        assert_eq!(c.look(20_000, GAP, SAY, true), Some(StallNote { ticks: 15_990, held: 2 }));
    }
}

#[test]
fn a_read_the_device_finished_short_is_an_io_error_not_the_old_staging_bytes() {
    let read = 4096;
    assert_eq!(status_for_written(S_OK, read, read + 1), S_OK);
    assert_eq!(status_for_written(S_OK, read, 1), azos_virtio_proto::blk::S_IOERR, "status byte only");
    assert_eq!(status_for_written(S_OK, read, read), azos_virtio_proto::blk::S_IOERR, "data without the status byte");
    assert_eq!(status_for_written(S_OK, read, 0), azos_virtio_proto::blk::S_IOERR);
    // A write or a flush owes the status byte alone.
    assert_eq!(status_for_written(S_OK, 0, 1), S_OK);
    assert_eq!(status_for_written(S_OK, 0, 0), azos_virtio_proto::blk::S_IOERR);
    // A status the device already failed is not turned into another one.
    assert_eq!(status_for_written(S_UNSUPP, 0, 1), S_UNSUPP);
}

#[test]
fn failed_irq_install_line_unknown() {
    use crate::virtio::blk;
    fn block(_: u64) -> bool { false }
    fn wake(_: u32) {}
    assert!(!blk::set_irq_mode(7, block, wake), "no initialised device: the caller must not enable the line");
    assert!(!blk::irq_mode());
    assert_eq!(blk::irq(7), None, "a refused line must not be claimed or acknowledged");
}

/// A staging buffer is the CPU's to fill only for the slot's holder with nothing of it in the device, and to read back only
/// once the device returned it. Mutants `blk-staging-open-inflight`, `blk-staging-open-unclaimed`, `blk-staging-read-early`.
#[test]
fn staging_belongs_to_the_slot_holder() {
    let (slots, t) = (8, 3);
    let busy = 1u32 << t;
    assert!(staging_open(busy, false, t, slots));
    assert!(!staging_open(busy, true, t, slots), "the device holds it");
    assert!(!staging_open(busy & !(1 << t), false, t, slots), "nobody claimed it");
    assert!(!staging_open(u32::MAX, false, slots, slots), "past the slots");
    assert!(!staging_open(u32::MAX, false, 40, 64), "past the claim word");
    assert!(staging_returned(busy, true, true, t, slots));
    assert!(!staging_returned(busy, true, false, t, slots), "the device may still write it");
    assert!(!staging_returned(busy, false, true, t, slots), "no command was sent");
    assert!(!staging_returned(0, true, true, t, slots), "released");
}
