// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::stall::{Stall, STUCK_POLLS};

/// A record still unfinished, with the ring barely past it, waits [`STUCK_POLLS`] polls and is then given up.
#[test]
fn a_record_is_waited_for_a_few_polls_then_given_up() {
    let mut s = Stall::new();
    for _ in 1..STUCK_POLLS {
        assert!(!s.give_up(1, 40, 2, 256, false));
    }
    assert!(s.give_up(1, 40, 2, 256, false), "the last poll gives up");
    assert!(!s.give_up(1, 40, 2, 256, false), "and the count starts again");
}

/// Half a lap past, the producer is gone: give up on the first poll so other rings are not held for seconds.
/// **Canary** `canary-logd-stall-polls-only`: only the polls count, red.
#[test]
fn a_record_the_ring_left_behind_is_given_up_at_once() {
    let mut s = Stall::new();
    assert!(!s.give_up(0, 7, 128, 256, false), "exactly half a lap is still waited for");
    let mut s = Stall::new();
    assert!(s.give_up(0, 7, 129, 256, false), "past half a lap is not");
}

#[test]
fn a_different_record_restarts_the_wait() {
    let mut s = Stall::new();
    for _ in 1..STUCK_POLLS {
        assert!(!s.give_up(1, 40, 2, 256, false));
    }
    assert!(!s.give_up(1, 41, 2, 256, false), "the cursor moved");
    assert!(!s.give_up(0, 41, 2, 256, false), "another ring");
    s.clear();
    for _ in 1..STUCK_POLLS {
        assert!(!s.give_up(0, 41, 2, 256, false));
    }
}

/// A quiet ring's stalled record is not waited out while another ring is more than half a lap ahead, whatever its own lap.
/// **Canary** `canary-logd-stall-polls-only` (red).
#[test]
fn a_quiet_rings_stalled_record_does_not_hold_a_busy_ring_to_be_lapped() {
    let mut s = Stall::new();
    assert!(!s.give_up(2, 5, 1, 256, false));
    let mut s = Stall::new();
    assert!(s.give_up(2, 5, 1, 256, true), "the busy ring is about to lap the reader");
}
