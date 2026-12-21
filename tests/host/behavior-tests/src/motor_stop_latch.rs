// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[path]` pulls the kernel `motor_cmd`. A stop is a timestamp so two writers cannot tear a command.

#[path = "../../../../crates/domains/robot/robot/src/motor_cmd.rs"]
mod motor_cmd;

use motor_cmd::{age, resolve, zero_floor};

const STOP: (i32, i32) = (0, 0);
const GO: (i32, i32) = (60, -60);

#[test]
fn no_stop_requested_keeps_the_command() {
    assert_eq!(resolve(GO, 100, 0, STOP), GO);
}

#[test]
fn a_stop_after_the_command_wins() {
    assert_eq!(resolve(GO, 100, 101, STOP), STOP);
}

#[test]
fn a_stop_in_the_same_tick_wins() {
    // Fail safe: equal timestamps cannot be ordered, so the stop is applied.
    assert_eq!(resolve(GO, 100, 100, STOP), STOP);
}

#[test]
fn a_command_after_the_stop_overrides_it() {
    assert_eq!(resolve(GO, 102, 101, STOP), GO);
}

#[test]
fn a_stop_with_nothing_published_is_a_stop() {
    // Channel never published: value is its initial (0, 0), timestamp 0.
    assert_eq!(resolve(STOP, 0, 5, STOP), STOP);
}

#[test]
fn age_without_a_stop_is_the_channel_age() {
    assert_eq!(age(u64::MAX, 1_000, 0), u64::MAX);
    assert_eq!(age(40, 1_000, 0), 40);
}

#[test]
fn a_stop_refreshes_the_age_like_the_publish_it_replaces() {
    // Never published, stop at 900: age 100, not "never".
    assert_eq!(age(u64::MAX, 1_000, 900), 100);
    assert_eq!(age(40, 1_000, 900), 40);
    assert_eq!(age(300, 1_000, 900), 100);
}

#[test]
fn a_stop_stamped_after_now_reads_as_age_zero() {
    // Another hart's timebase may run a tick ahead.
    assert_eq!(age(u64::MAX, 1_000, 1_001), 0);
}

/// Canary `cleared-at-canary`: the release is not a stop request, and the
/// stale command is applied.
#[test]
fn a_standing_command_from_before_the_clear_is_not_reapplied() {
    assert_eq!(resolve(60, 100, zero_floor(0, 150), 0), 0);
    assert_eq!(resolve(60, 200, zero_floor(0, 150), 0), 60);
    assert_eq!(resolve(60, 100, zero_floor(120, 0), 0), 0, "a plain stop request still wins");
}
