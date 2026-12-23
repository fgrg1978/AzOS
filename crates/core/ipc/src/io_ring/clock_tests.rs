// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use azos_abi::io_ring::{CQE_F_MORE, TIMER_F_CANCEL_ON_STEP};
use azos_abi::time::{ClockId, ClockOffsets};

const MS: u64 = 1_000_000;

fn timer(deadline: u64, param2: u32, interval_us: u32, tag: u64) -> SqEntry {
    SqEntry {
        param0: deadline as u32,
        param1: (deadline >> 32) as u32,
        param3: interval_us,
        user_data: tag,
        ..sqe(OP_TIMER, 0, 0, param2, 0, 0)
    }
}

fn clocks(o: ClockOffsets) {
    *OFFSETS.lock().unwrap_or_else(|e| e.into_inner()) = o;
}

fn real(ns: u64, step_gen: u64) -> ClockOffsets {
    ClockOffsets { real: ns, step_gen, ..ClockOffsets::ZERO }
}

/// **A periodic ring timer posts one completion per look, counting the periods it stands for,** each with
/// `CQE_F_MORE`, keeps its grid, and stays parked. A cancel by its tag ends it with `Canceled`, without the flag.
///
/// **Canary** `ioring-timer-once-canary`: the entry ends after its first completion, without the flag.
#[test]
fn periodic_ring_timer_counts_periods() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    clocks(ClockOffsets::ZERO);
    NOW_NS.store(0, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, timer(5 * MS, 0, 1000, 0x71));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(__io_ring_parked_for_tests(id as usize), 1);
        NOW_NS.store(5 * MS, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[0]), (1, CQE_F_MORE));
        assert_eq!(__io_ring_parked_for_tests(id as usize), 1, "a periodic timer stays parked");
        NOW_NS.store(8 * MS + MS / 2, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[1]), (3, CQE_F_MORE), "6, 7 and 8 ms");
        NOW_NS.store(9 * MS - 1, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 0, "the grid is first + k * interval");
        NOW_NS.store(9 * MS, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[2]), (1, CQE_F_MORE));
        queue(phys, tagged(sqe(OP_CANCEL, 0x71, 0, 0, 0, 0), 0xCA));
        assert_eq!(io_ring_submit(id), 2);
        assert_eq!(done((*ring).cq_entries[3]), (IO_ERR_CANCELED, CQE_F_REFUSED));
        assert_eq!(__io_ring_parked_for_tests(id as usize), 0);
    }
}

/// **A `REAL` ring timer follows a step of the wall clock** and a `BOOT` one the time the machine slept: the
/// deadline is converted again at every look.
#[test]
fn real_ring_timer_follows_steps() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    clocks(ClockOffsets::ZERO);
    NOW_NS.store(4 * MS, AOrd::SeqCst);
    // SAFETY: as in `periodic_ring_timer_counts_periods`.
    unsafe {
        queue(phys, timer(10 * MS, ClockId::KIND_REAL as u32, 0, 0x81));
        queue(phys, timer(10 * MS, ClockId::KIND_BOOT as u32, 0, 0x82));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(__io_ring_parked_for_tests(id as usize), 2);
        clocks(ClockOffsets { real: 3 * MS, boot: 2 * MS, step_gen: 1, ..ClockOffsets::ZERO });
        NOW_NS.store(7 * MS, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1, "REAL 10 ms is 7 ms monotonic now");
        assert_eq!(((*ring).cq_entries[0].user_data, done((*ring).cq_entries[0])), (0x81, (0, 0)));
        NOW_NS.store(8 * MS, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1, "BOOT 10 ms is 8 ms monotonic");
        assert_eq!(((*ring).cq_entries[1].user_data, done((*ring).cq_entries[1])), (0x82, (0, 0)));
    }
}

/// **Cancel on a step ends a `REAL` timer with `Canceled`** when the step generation moved since it parked;
/// a timer without the flag, and one on `BOOT`, goes on.
///
/// **Canary** `ioring-timer-gen-canary`: the generation is ignored and the flagged timer waits for its deadline.
#[test]
fn ring_timer_cancels_on_step() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    clocks(real(0, 5));
    NOW_NS.store(MS, AOrd::SeqCst);
    // SAFETY: as in `periodic_ring_timer_counts_periods`.
    unsafe {
        queue(phys, timer(50 * MS, ClockId::KIND_REAL as u32 | TIMER_F_CANCEL_ON_STEP, 0, 0x91));
        queue(phys, timer(50 * MS, ClockId::KIND_REAL as u32, 0, 0x92));
        queue(phys, timer(50 * MS, ClockId::KIND_BOOT as u32 | TIMER_F_CANCEL_ON_STEP, 0, 0x93));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(__io_ring_parked_for_tests(id as usize), 3);
        assert_eq!(io_ring_submit(id), 0, "no step yet");
        clocks(real(0, 6));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(((*ring).cq_entries[0].user_data, done((*ring).cq_entries[0])), (0x91, (IO_ERR_CANCELED, CQE_F_REFUSED)));
        assert_eq!(__io_ring_parked_for_tests(id as usize), 2);
    }
}

/// **Shapes the ring refuses:** an interval on a linked entry or below the floor, a flag the entry does not
/// name, a clock nothing serves.
#[test]
fn ring_timer_refuses_bad_shapes() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    clocks(ClockOffsets::ZERO);
    NOW_NS.store(0, AOrd::SeqCst);
    let inval = (IO_ERR_INVALID_PARAM, CQE_F_REFUSED);
    // SAFETY: as in `periodic_ring_timer_counts_periods`.
    unsafe {
        queue(phys, timer(MS, 1 << 9, 0, 2));
        queue(phys, timer(MS, 200, 0, 3));
        assert_eq!(io_ring_submit(id), 2);
        assert_eq!(done((*ring).cq_entries[0]), inval);
        assert_eq!(done((*ring).cq_entries[1]), (IO_ERR_NO_OPS, CQE_F_REFUSED));
        let floor = azos_limits::PORT_TIMER_MIN_INTERVAL_US as u32;
        if floor > 1 {
            queue(phys, timer(MS, 0, floor - 1, 4));
            assert_eq!(io_ring_submit(id), 1);
            assert_eq!(done((*ring).cq_entries[2]), inval);
        }
        queue(phys, SqEntry { flags: SQE_F_LINK, ..timer(MS, 0, 1000, 1) });
        assert_eq!(io_ring_submit(id), 1, "a linked periodic entry would be a barrier that never ends");
        assert_eq!(done((*ring).cq_entries[2 + usize::from(floor > 1)]), inval);
        assert_eq!(__io_ring_parked_for_tests(id as usize), 0);
    }
}
