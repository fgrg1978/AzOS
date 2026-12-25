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

use crate::liveness::{act, calm_enough, cancel_step, gesture_hold, land_cancel_sticks, Act, Bound, Cancel, Pilot, Verdict};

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

/// **Canary** `land-cancel-uncalm-canary`: the pilot may cancel at once, while the loops may still fall again.
#[test]
fn cancel_waits_for_calm() {
    assert!(!calm_enough(1_000, 1_000, 500), "calm at the first beat");
    assert!(!calm_enough(1_000, 1_499, 500));
    assert!(calm_enough(1_000, 1_500, 500));
    assert!(calm_enough(1, 9_999, 500));
}

/// The gesture is three sticks at once, each past 90 %: one stick, or two, is a pilot flying.
#[test]
fn cancel_gesture_is_three_sticks() {
    assert!(land_cancel_sticks(500, -500, -500));
    assert!(land_cancel_sticks(450, -450, -450));
    assert!(!land_cancel_sticks(449, -500, -500));
    assert!(!land_cancel_sticks(500, -449, -500));
    assert!(!land_cancel_sticks(500, -500, -449));
    assert!(!land_cancel_sticks(500, 500, -500), "pitch forward");
    assert!(!land_cancel_sticks(-500, -500, -500), "roll left");
    assert!(!land_cancel_sticks(0, 0, 0));
}

/// **Canary** `land-cancel-no-hold-canary`: the first tick of the gesture cancels.
#[test]
fn cancel_gesture_must_be_held() {
    let (s, fire) = gesture_hold(0, true, 1_000, 500);
    assert!(!fire, "a gesture that has not held cancelled");
    let (s, fire) = gesture_hold(s, true, 1_499, 500);
    assert!(!fire);
    let (_, fire) = gesture_hold(s, true, 1_500, 500);
    assert!(fire, "a gesture held for the whole time did not cancel");
    let (s, _) = gesture_hold(s, false, 1_200, 500);
    assert_eq!(s, 0, "letting go did not start the hold over");
    let (s, fire) = gesture_hold(s, true, 1_600, 500);
    assert!(!fire && s == 1_600);
}

const HOLD: u64 = 1_000;

fn pilot(calm: bool, fresh: bool, gesture: bool, matched: bool) -> Pilot {
    Pilot { calm, fresh, gesture, matched }
}

/// Runs the gesture to the end of its hold and returns the armed state.
fn armed_cancel() -> Cancel {
    let (mut c, mut now) = (Cancel::default(), 10_000);
    for _ in 0..=HOLD / 100 {
        let (next, hand) = cancel_step(c, pilot(true, true, true, false), now, HOLD);
        assert!(!hand);
        c = next;
        now += 100;
    }
    c
}

/// **Canary** `land-cancel-uncentred-canary`: the controls go to the pilot at once, with the gesture's own sticks.
#[test]
fn cancel_hands_over_centred() {
    let c = armed_cancel();
    let (c, hand) = cancel_step(c, pilot(true, true, true, false), 12_000, HOLD);
    assert!(!hand, "the gesture's own sticks took the controls");
    let (c, hand) = cancel_step(c, pilot(true, true, false, false), 12_100, HOLD);
    assert!(!hand, "off centre: the landing goes on");
    let (c, hand) = cancel_step(c, pilot(true, true, false, true), 12_200, HOLD);
    assert!(hand, "centred sticks did not take the controls");
    assert_eq!(c, Cancel::default());
}

/// A landing a lost link started: no calm or gesture is asked, a fresh link and matching sticks held for the time hand the controls back, and a stale link starts the time over.
#[test]
fn lost_link_landing_ends_on_link() {
    let on = |fresh, matched| pilot(true, fresh, true, matched);
    let (c, hand) = cancel_step(Cancel::default(), on(true, true), 1_000, HOLD);
    assert!(!hand);
    let (c, hand) = cancel_step(c, on(false, true), 1_050, HOLD);
    assert!(!hand && c == Cancel::default(), "a stale link kept the time running");
    let (c, hand) = cancel_step(c, on(true, true), 2_000, HOLD);
    assert!(!hand);
    let (c, hand) = cancel_step(c, on(true, false), 2_000 + HOLD, HOLD);
    assert!(!hand, "the time passed but the sticks do not match");
    let (_, hand) = cancel_step(c, on(true, true), 2_100 + HOLD, HOLD);
    assert!(hand, "a fresh link and matching sticks did not take the controls back");
}

#[test]
fn cancel_starts_over_uncalm() {
    let c = armed_cancel();
    let (c, hand) = cancel_step(c, pilot(false, true, false, true), 12_000, HOLD);
    assert!(!hand && c == Cancel::default(), "a new stall left the cancel armed");
    let (_, hand) = cancel_step(c, pilot(true, true, false, true), 12_100, HOLD);
    assert!(!hand, "centred sticks without a gesture took the controls");
}

#[test]
fn cancel_needs_a_fresh_link() {
    let c = armed_cancel();
    let (c, hand) = cancel_step(c, pilot(true, false, true, true), 12_000, HOLD);
    assert!(!hand && c == Cancel::default(), "a silent receiver kept the cancel");
    let mut c = Cancel::default();
    for i in 0..30 {
        let fresh = i < 5;
        c = cancel_step(c, pilot(true, fresh, true, false), 20_000 + i * 100, HOLD).0;
    }
    assert!(c == Cancel::default(), "a gesture held on a link that fell silent armed the cancel");
}
