// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The hardware watchdog is fed only while both safety heartbeats advance.

use crate::liveness::Feed;

const LIMIT: u32 = 4;
const GRACE: u64 = 400;

/// **Canary.** Feed on the control heartbeat alone: the enforcer's stall feeds.
#[test]
fn a_stalled_enforcer_stops_the_watchdog_feed() {
    let f = Feed::new();
    assert!(f.kick(0, 0, 0, LIMIT, GRACE), "nothing has run yet: the boot must not reset");
    let mut t = 0;
    for beat in 1..=10u32 {
        t += 100;
        assert!(f.kick(beat, beat, t, LIMIT, GRACE), "both advancing at {t}");
    }
    let (control, enforce) = (10u32, 10u32);
    let mut fed = true;
    let mut c = control;
    for _ in 0..20 {
        t += 100;
        c += 1;
        fed = f.kick(c, enforce, t, LIMIT, GRACE);
    }
    assert!(!fed, "the enforcer stood still 2 s and the watchdog was still fed");
    t += 100;
    assert!(f.kick(c + 1, enforce + 1, t, LIMIT, GRACE), "the enforcer advanced again and the feed did not resume");
    for _ in 0..20 {
        t += 100;
        fed = f.kick(c + 1, enforce + 1 + (t as u32), t, LIMIT, GRACE);
    }
    assert!(!fed, "the control loop stood still 2 s and the watchdog was still fed");
    let quiet = Feed::new();
    for i in 1..=30u32 {
        assert!(quiet.kick(i, 0, i as u64 * 100, LIMIT, GRACE), "an image without an enforcer stalled the feed");
    }
}

#[test]
fn a_pause_inside_the_grace_feeds() {
    let f = Feed::new();
    assert!(f.kick(1, 1, 100, LIMIT, GRACE));
    for i in 1..=LIMIT {
        assert!(f.kick(1 + i, 1, 100 + i as u64, LIMIT, GRACE), "call {i} of the tick bound");
    }
    assert!(f.kick(1 + LIMIT + 1, 1, 500, LIMIT, GRACE), "inside the time bound");
    assert!(!f.kick(1 + LIMIT + 2, 1, 501, LIMIT, GRACE), "past both bounds");
}

use crate::liveness::{act, Act, Bound, Verdict};

const GROUND: Bound = Bound { limit: 40, grace: 400 };
const FLIGHT: Bound = Bound { limit: 4, grace: 50 };

fn verdict(ground_stalled: bool, flight_stalled: bool, flight_running: bool) -> Verdict {
    Verdict { ground_stalled, flight_stalled, flight_running }
}

/// The verdict the timer interrupt reaches after 80 periods: each loop beats on every one, or not at all. Only `Feed::judge` makes verdicts, so no combination a real tick cannot reach is fed to `act`.
fn after(ground_beats: bool, flight_beats: bool, armed: bool) -> Verdict {
    let f = Feed::new();
    let mut last = verdict(false, false, armed);
    for t in 0..80u64 {
        let hb = |beats: bool| if beats { 1 + t as u32 } else { 1 };
        last = f.judge(hb(ground_beats), hb(ground_beats), hb(flight_beats), armed, 1 + t * 20, GROUND, FLIGHT);
    }
    last
}

/// **Canary** `stall-cuts-flight-canary`: a wheel loop stalled while the flight loop beats cuts the ESCs.
#[test]
fn ground_stall_in_flight_lands() {
    assert_eq!(act(after(false, true, true), true), Act::Land, "the ESCs were cut under a flight loop that beats");
    assert_eq!(act(after(false, true, false), true), Act::Cut, "a ground robot's stalled loop did not cut");
    assert_eq!(act(after(true, false, true), true), Act::Cut, "a dead flight loop kept its throttle");
    assert_eq!(act(after(true, false, true), false), Act::Watch, "the image's choice to keep the ESCs was ignored");
    assert_eq!(act(after(false, false, true), true), Act::Cut, "both lost in the air was not a cut");
    assert_eq!(act(after(true, true, true), true), Act::Fed);
    assert_eq!(act(after(true, false, false), true), Act::Fed, "a ground robot's idle flight loop stopped it");
}

/// The flight loop's bound is its own: 50 ms of silence is a stall for an armed flight loop and nothing for a wheel loop.
#[test]
fn flight_bound_is_its_own() {
    let f = Feed::new();
    let v = |hb: u32, t: u64| f.judge(1, 1, hb, true, t, GROUND, FLIGHT);
    assert_eq!(v(1, 1), verdict(false, false, true));
    let mut t = 1;
    for _ in 0..8 {
        t += 10;
        let r = v(1, t);
        if t > 60 {
            assert!(r.flight_stalled, "the flight loop stood still {t} ms");
        }
    }
    let r = v(2, t + 1);
    assert!(!r.flight_stalled, "the flight loop beat again and the verdict stayed");
    assert!(!r.ground_stalled, "the wheel loop was judged by the flight bound");
}

/// **Canary** `flight-unarmed-judged-canary`: a wheeled robot's flight loop beats and pauses, and the pause is a stall.
#[test]
fn disarmed_flight_not_judged() {
    let f = Feed::new();
    let v = |hb: u32, t: u64| f.judge(1 + t as u32, 1 + t as u32, hb, false, t, GROUND, FLIGHT);
    assert_eq!(v(1, 1), verdict(false, false, false));
    for t in 2..40u64 {
        let r = v(1, t * 100);
        assert_eq!(r, verdict(false, false, false), "an unarmed flight loop that paused was judged at {t}");
        assert_eq!(act(r, true), Act::Fed, "a wheeled robot with a paused flight loop was stopped");
    }
}

/// A ground stall with the ESCs not armed is a cut whatever the flight loop does: the landing is for a vehicle in the air.
#[test]
fn ground_stall_unarmed_cuts() {
    assert_eq!(after(false, true, false), verdict(true, false, false), "the wheel loop stood still and was not judged");
    assert_eq!(after(false, false, false), verdict(true, false, false), "a flight loop that never beat on the ground was judged");
}
