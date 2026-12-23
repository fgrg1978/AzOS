// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stop's own ordering: its stamp, and its device fence before the provider stops.
use crate::ext_conformance::{fresh, install};
use crate::estop::{self, ReleaseAuthority, KEEP_FENCE, KEEP_LANDING};
use azos_ext_api::{Manifest, Provider, API_LEVEL};
use std::sync::atomic::Ordering::SeqCst;

/// A latch hook that is a signed release of the arming it ran under: a release landing between the latch and whatever the stop does next.
fn release_what_latched() {
    let _ = estop::estop_release_if(ReleaseAuthority::for_test_arming(estop::estop_arming()));
}

static RELEASER: Manifest = Manifest {
    name: "releaser",
    api_level: API_LEVEL,
    providers: &[Provider {
        name: "releaser",
        kinds: &[],
        stop: || {},
        panic_stop: || {},
        on_latch: Some(release_what_latched),
        ready: None,
    }],
    hooks: &[],
};

/// Canary `estop-spend-after-hooks-canary`: the stamp is zeroed after the hooks, over the release's.
#[test]
fn release_inside_stop_keeps_stamp() {
    let _g = fresh();
    install(&RELEASER);
    beh_test_drivers::clint::set_test_time(9_000);
    estop::estop_activate();
    beh_test_drivers::clint::clear_test_time();
    assert!(!estop::estop_is_active(), "the hook released the latch");
    assert_ne!(estop::estop_cleared_at(), 0, "a release between the latch and the stamp spend lost its stamp");
}

/// Canary `estop-stop-unfenced-canary`: no device-order barrier between the latch and the provider stops.
#[test]
fn stop_fences_before_providers() {
    let _g = fresh();
    let before = azos_common::order::MB_CALLS.load(SeqCst);
    estop::latch_and_stop();
    assert!(azos_common::order::MB_CALLS.load(SeqCst) > before, "the stop ran its providers with no device fence");
}

static HOOKS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn count_hook() {
    HOOKS.fetch_add(1, SeqCst);
}

static COUNTER: Manifest = Manifest {
    name: "counter",
    api_level: API_LEVEL,
    providers: &[Provider {
        name: "counter",
        kinds: &[],
        stop: || {},
        panic_stop: || {},
        on_latch: Some(count_hook),
        ready: None,
    }],
    hooks: &[],
};

/// Canary `isr-latch-skipped-canary`: the interrupt never latches.
#[test]
fn isr_latch_holds() {
    let _g = fresh();
    let a = estop::estop_arming();
    assert!(estop::estop_latch_from_isr());
    assert!(estop::estop_is_active());
    assert_eq!(estop::estop_arming(), a + 1);
    assert!(!estop::estop_latch_from_isr(), "an armed latch is reported as armed already");
    assert_eq!(estop::estop_arming(), a + 2, "a stall seen again did not move the arming number");
}

/// Canary `isr-latch-keeps-number-canary`: a release signed for the arming the stall first took lands after the stall latched again, and takes.
#[test]
fn release_during_stall_refused() {
    let _g = fresh();
    assert!(estop::estop_latch_from_isr());
    let signed = estop::estop_arming();
    assert!(!estop::estop_latch_from_isr());
    let r = estop::estop_release_if(ReleaseAuthority::for_test_arming(signed));
    assert_eq!(r, estop::Release::NotAtArming, "a warrant signed before the stall's next tick released the latch");
    assert!(estop::estop_is_active());
}

static LIFTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn lift() {
    LIFTED.fetch_add(1, SeqCst);
}

/// Canary `stop-holds-kept-canary`: the stop's holds on the outputs outlive the signed release.
#[test]
fn release_lifts_stop_holds() {
    let _g = fresh();
    LIFTED.store(0, SeqCst);
    estop::set_stop_release(lift);
    estop::note_stop_holds();
    estop::estop_activate();
    assert_eq!(LIFTED.load(SeqCst), 0, "the holds were lifted under the latch");
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(LIFTED.load(SeqCst), 1, "the signed release left the stop's holds on");
    estop::estop_activate();
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(LIFTED.load(SeqCst), 1, "a release with no stop in between lifted again");
}

/// Canary `stop-holds-kept-canary`: while a watcher sees a stall the holds stay, and they lift when it sees the loops beat again.
#[test]
fn stall_keeps_holds_until_beat() {
    let _g = fresh();
    LIFTED.store(0, SeqCst);
    estop::set_stop_release(lift);
    estop::note_stop_holds();
    estop::stall_found(1, estop::STALL_GROUND);
    estop::estop_activate();
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(LIFTED.load(SeqCst), 0, "the holds were lifted while a watcher saw the stall");
    estop::stall_found(1, 0);
    assert_eq!(LIFTED.load(SeqCst), 1, "the holds stayed after the loops beat again");
}

/// A stall that latched leaves a replayable record; a land request is taken once.
#[test]
fn stall_record_and_land_request() {
    let _g = fresh();
    estop::stall_found(0, estop::STALL_GROUND | estop::STALL_LATCHED);
    estop::record_pending_stall();
    assert_eq!(estop::stall_pending_for_test(), 0, "the pending stall was not taken");
    assert_eq!(crate::logger::estop_action_latches(estop::ESTOP_ACTION_LOOP_STALL), Some(true), "a stall record did not replay as a latch");
    estop::request_land();
    assert!(estop::take_land_request());
    assert!(!estop::take_land_request(), "a land request was taken twice");
}

/// The end of a stall, and a signed release, leave the holds of a landing that still wants them; each keeper lifts only its own.
#[test]
fn landing_keeps_its_holds() {
    let _g = fresh();
    LIFTED.store(0, SeqCst);
    estop::set_stop_release(lift);
    estop::set_ground_hold(hold_ground_probe);
    estop::keep_ground(KEEP_FENCE);
    estop::keep_ground(KEEP_LANDING);
    estop::stall_found(1, estop::STALL_GROUND);
    estop::stall_found(1, 0);
    assert_eq!(LIFTED.load(SeqCst), 0, "the end of a stall lifted the holds of a landing");
    estop::estop_activate();
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(LIFTED.load(SeqCst), 0, "a release lifted the holds of a landing");
    estop::lift_ground_hold(KEEP_LANDING);
    assert_eq!(LIFTED.load(SeqCst), 0, "one keeper lifted the other's holds");
    estop::lift_ground_hold(KEEP_FENCE);
    assert_eq!(LIFTED.load(SeqCst), 1, "nobody wants the holds and they stay");
}

static GROUND_HELD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn hold_ground_probe() {
    GROUND_HELD.fetch_add(1, SeqCst);
    estop::note_stop_holds();
}

/// Canary `ground-hold-skipped-canary`: a landing holds the wheels and the pump at once, and the holds lift when the stall ends, with no latch.
#[test]
fn landing_holds_ground_outputs() {
    let _g = fresh();
    GROUND_HELD.store(0, SeqCst);
    LIFTED.store(0, SeqCst);
    estop::set_stop_release(lift);
    estop::set_ground_hold(hold_ground_probe);
    estop::hold_ground();
    assert_eq!(GROUND_HELD.load(SeqCst), 1, "the ground outputs were not held for the landing");
    estop::stall_found(0, estop::STALL_GROUND);
    assert_eq!(LIFTED.load(SeqCst), 0, "the holds were lifted while the stall lasted");
    estop::stall_found(0, 0);
    assert_eq!(LIFTED.load(SeqCst), 1, "the holds stayed after the loops beat again");
    assert!(!estop::estop_is_active(), "a landing latched");
}

/// Canary `stall-record-in-tick-canary`: the flusher's pass takes the stall record, with no logger tick and no release.
#[test]
fn flusher_pass_records_stall() {
    let _g = fresh();
    estop::stall_found(0, estop::STALL_GROUND | estop::STALL_LATCHED);
    crate::logger::logger_flusher_pass();
    assert_eq!(estop::stall_pending_for_test(), 0, "a latched stall waited for a release to be recorded");
}

/// Canary `isr-hooks-lost-canary`: the interrupt could not run the hooks and the release does not either, so the cached action survives.
#[test]
fn isr_latch_hooks_at_release() {
    let _g = fresh();
    install(&COUNTER);
    HOOKS.store(0, SeqCst);
    assert!(estop::estop_latch_from_isr());
    assert_eq!(HOOKS.load(SeqCst), 0, "the interrupt ran a hook");
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(HOOKS.load(SeqCst), 1, "the hooks never ran for the interrupt's latch");
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(HOOKS.load(SeqCst), 1, "and they ran once");
}
