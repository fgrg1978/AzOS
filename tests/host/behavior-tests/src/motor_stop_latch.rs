// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[path]` pulls the kernel `motor_cmd`. A stop is a timestamp so two writers cannot tear a command.

#[path = "../../../../crates/domains/robot/robot/src/motor_cmd.rs"]
mod motor_cmd;

use motor_cmd::{age, rc_after_release, read_command, resolve, resolve_arming, zero_floor, RC_NEUTRAL_PCT};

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

/// Canary `stale-arming-canary`: a command granted at an earlier arming is applied.
#[test]
fn old_arming_reads_as_stop() {
    assert_eq!(resolve_arming(GO, 6, 7, STOP), STOP, "granted before a stop that has since been released");
    assert_eq!(resolve_arming(GO, 7, 7, STOP), GO, "granted at the current arming");
}

/// A per-wheel stop zeroes that wheel's half and leaves the other, under the same tie rule as the whole command.
#[test]
fn wheel_stop_keeps_other_half() {
    let (l, r) = GO;
    assert_eq!((resolve(l, 100, 101, 0), resolve(r, 100, 0, 0)), (0, r));
    assert_eq!((resolve(l, 100, 100, 0), resolve(r, 100, 0, 0)), (0, r), "a tie is the stop's");
    assert_eq!(resolve(l, 102, 101, 0), l, "a command after the stop stands");
}

/// What the control loop reads, over every stop it honours. Canary `stale-arming-canary` (arming) and `cleared-at-canary` (release floor) redden it.
#[test]
fn loop_reads_every_stop() {
    let go = |zero, granted, now, wheels| read_command(GO, 100, zero, granted, now, wheels);
    assert_eq!(go(0, 7, 7, [0, 0]), GO, "nothing stopped");
    assert_eq!(go(100, 7, 7, [0, 0]), STOP, "a whole stop at the command's tick");
    assert_eq!(go(zero_floor(0, 150), 7, 7, [0, 0]), STOP, "a release after the command");
    assert_eq!(go(0, 6, 7, [0, 0]), STOP, "granted before a stop and its release");
    assert_eq!(go(0, 7, 7, [101, 0]), (0, GO.1), "left wheel stopped");
    assert_eq!(go(0, 7, 7, [0, 100]), (GO.0, 0), "right wheel stopped");
    assert_eq!(read_command(GO, 102, 0, 7, 7, [101, 101]), GO, "a command after every stop stands");
}

/// Canary `rc-stop-ignored-canary`: sticks held off centre through a stop and its release drive at once.
#[test]
fn sticks_wait_for_neutral() {
    let (cmd, held) = rc_after_release((60, 60), true);
    assert_eq!((cmd, held), ((0, 0), true), "the sticks drove at the release");
    let (cmd, held) = rc_after_release((0, 60), held);
    assert_eq!((cmd, held), ((0, 0), true), "one neutral stick freed both wheels");
    let (cmd, held) = rc_after_release((RC_NEUTRAL_PCT, -RC_NEUTRAL_PCT), held);
    assert_eq!((cmd, held), ((RC_NEUTRAL_PCT, -RC_NEUTRAL_PCT), false), "two neutral sticks did not hand the wheels back");
    assert_eq!(rc_after_release((60, 60), held), ((60, 60), false), "the hold took itself again");
    assert_eq!(rc_after_release((60, -60), false), ((60, -60), false), "no stop, no hold");
}

/// Nobody renews a command while the machine sleeps: it is a stop during the sleep and after it, and the sleep is no silence of the commander.
///
/// Mutants `motor-cmd-outlives-sleep`, `motor-silence-counts-sleep`.
#[test]
fn a_sleep_ends_the_command() {
    let read = |ts, slept_until| read_command(GO, ts, zero_floor(slept_until, 0), 1, 1, [0, 0]);
    assert_eq!((read(100, u64::MAX), age(900, 1_000, u64::MAX)), (STOP, 0), "asleep");
    assert_eq!((read(100, 500), age(900, 1_000, 500)), (STOP, 500), "woken at 500");
    assert_eq!((read(501, 500), age(499, 1_000, 500)), (GO, 499), "a command given since");
    let src: String = include_str!("../../../../crates/domains/robot/robot/src/lib.rs").split_whitespace().collect();
    for wired in [
        "MOTOR_ZERO_AT.load(Ordering::Acquire).max(azos_time::slept_until())",
        "motor_cmd::zero_floor(stopped_at(),cleared_at)",
        "motor_cmd::age(CH_MOTOR_CMD.age(now),now,stopped_at())",
    ] {
        assert!(src.contains(wired), "lost `{wired}`");
    }
}
