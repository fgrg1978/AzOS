// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The moderation controller under steady, rising and falling event rates.

use azos_irq::moderation::{Moderator, Profile, BOUND_US, LEVEL_MAX, WINDOW_US};

const BOUND: u64 = BOUND_US as u64;

/// `windows` windows in which `per_bound` events arrive in each latency bound; the profiles it changed to.
fn run(m: &mut Moderator, now: &mut u64, per_bound: u32, windows: u64) -> Vec<Profile> {
    let mut seen = Vec::new();
    for _ in 0..windows * WINDOW_US.div_ceil(BOUND) {
        *now += BOUND;
        seen.extend(m.record(per_bound, *now));
    }
    seen
}

/// The count rises with the rate, holds while the rate holds, and falls back to one interrupt per event when the device goes quiet.
///
/// **Canary.** `dim-stuck-profile-canary`: the profile never changes.
#[test]
fn count_follows_the_rate() {
    let (mut m, mut now) = (Moderator::new(true), 1_000_000);
    assert_eq!(m.profile(), Profile::IMMEDIATE);
    let up = run(&mut m, &mut now, 8, 20);
    assert_eq!(up.iter().map(|p| p.events).collect::<Vec<_>>(), [2, 4, 8]);
    assert!(up.iter().all(|p| u64::from(p.usecs) == BOUND));
    assert!(run(&mut m, &mut now, 8, 40).is_empty(), "a steady rate moves nothing");
    let down = run(&mut m, &mut now, 0, 20);
    assert_eq!(down.last(), Some(&Profile::IMMEDIATE));
    run(&mut m, &mut now, 4096, 40);
    assert_eq!(m.profile().events, 1 << LEVEL_MAX);
}

/// A rate between the two thresholds, or one burst, changes nothing.
///
/// Mutation: move at the first window that asks for it, or use one threshold for both ways.
#[test]
fn burst_does_not_move() {
    let (mut m, mut now) = (Moderator::new(true), 0);
    run(&mut m, &mut now, 4, 20);
    assert_eq!(m.profile().events, 4);
    for _ in 0..10 {
        assert!(run(&mut m, &mut now, 64, 1).is_empty());
        assert!(run(&mut m, &mut now, 3, 1).is_empty());
    }
    assert!(run(&mut m, &mut now, 2, 40).is_empty());
}

/// Beside real-time rows no rate makes an event wait.
///
/// Mutation: ignore `moderate` in `new`.
#[test]
fn realtime_never_coalesces() {
    let (mut m, mut now) = (Moderator::new(false), 0);
    assert!(run(&mut m, &mut now, 4096, 50).is_empty());
    assert_eq!(m.profile(), Profile::IMMEDIATE);
}
