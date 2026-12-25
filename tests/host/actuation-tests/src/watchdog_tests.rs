// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! From a control loop that stops beating to the stop: the timer tick of `watchdog.rs` over the real judge, latch and providers.
//!
//! Mutants `watchdog-act-lost`, `watchdog-peer-act-lost`, `watchdog-bounds-lost`, `watchdog-fed-while-stalled`,
//! `watchdog-land-lost`, `watchdog-ground-kept`.

use crate::estop::{self, ReleaseAuthority};
use crate::ext_conformance::{fresh, install};
use crate::watchdog::{self, CONTROL_HEARTBEAT, ENFORCE_HEARTBEAT, FLIGHT_ARMED, FLIGHT_HEARTBEAT};
use azos_ext_api::{Manifest, Provider, API_LEVEL};
use crate::liveness::{Loop, Stall};
use beh_test_drivers::watch::{HART, KEEPALIVE_US, KICKS, OVERDUE};
use beh_test_drivers::{clint, TIMER_FREQ};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};

pub(crate) const MS: u64 = TIMER_FREQ / 1000;
/// `ESTOP_STALL_GROUND_MS` and `ESTOP_STALL_FLIGHT_MS` of the scene.
const GROUND_MS: u32 = 100;
const FLIGHT_MS: u32 = 20;

static CUTS: AtomicU32 = AtomicU32::new(0);
pub(crate) static STOPS: AtomicU32 = AtomicU32::new(0);
/// The last stop ran where its caller could not be switched out.
pub(crate) static IN_ONE_STEP: AtomicBool = AtomicBool::new(false);
pub(crate) static HELD: AtomicU32 = AtomicU32::new(0);
static NOW: AtomicU64 = AtomicU64::new(1_000_000 * MS);

static WHEELS: Manifest = Manifest {
    name: "wheels",
    api_level: API_LEVEL,
    providers: &[Provider {
        name: "wheels",
        kinds: &[],
        stop: || { STOPS.fetch_add(1, SeqCst); IN_ONE_STEP.store(azos_sync::preempt::disabled(), SeqCst); },
        panic_stop: || { CUTS.fetch_add(1, SeqCst); IN_ONE_STEP.store(azos_sync::preempt::disabled(), SeqCst); },
        on_latch: None,
        ready: None,
    }],
    hooks: &[],
};

fn hold() {
    HELD.fetch_add(1, SeqCst);
    estop::note_stop_holds();
}

/// A robot whose loops beat, seen once by both watchers. Dropped, no loop has ever run.
pub(crate) struct Robot {
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl Robot {
    pub(crate) fn new(flying: bool, cut_dead_flight: bool) -> Self {
        let r = Robot { _serial: fresh() };
        install(&WHEELS);
        estop::set_ground_hold(hold);
        watchdog::set_stall_bounds(GROUND_MS.into(), FLIGHT_MS.into(), cut_dead_flight);
        FLIGHT_ARMED.store(flying, SeqCst);
        beat_ground();
        beat_flight();
        tick(0, 1);
        tick(1, 0);
        for c in [&CUTS, &STOPS, &HELD, &KICKS] { c.store(0, SeqCst); }
        crate::fault_stop::test_reset();
        estop::land_clear();
        let _ = estop::take_land_request();
        assert!(!estop::estop_is_active());
        r
    }
}

impl Drop for Robot {
    fn drop(&mut self) {
        for hb in [&CONTROL_HEARTBEAT, &ENFORCE_HEARTBEAT, &FLIGHT_HEARTBEAT] { hb.store(0, SeqCst); }
        FLIGHT_ARMED.store(false, SeqCst);
        watchdog::set_stall_bounds(u64::MAX, u64::MAX, true);
        // Both watchers see the zeroes, so the next scene starts unstalled.
        tick(0, 0);
        tick(1, 0);
        HART.store(0, SeqCst);
        clint::clear_test_time();
    }
}

fn beat_ground() {
    CONTROL_HEARTBEAT.fetch_add(1, SeqCst);
    ENFORCE_HEARTBEAT.fetch_add(1, SeqCst);
}

fn beat_flight() {
    FLIGHT_HEARTBEAT.fetch_add(1, SeqCst);
}

/// The timer interrupt of CPU `hart`, `ms` after the last one.
fn tick(hart: usize, ms: u64) {
    HART.store(hart, SeqCst);
    clint::set_test_time(NOW.fetch_add(ms * MS, SeqCst) + ms * MS);
    watchdog::feed_from_timer_tick();
}

/// The latch is set; an output was cut.
pub(crate) fn cut() -> (bool, bool) {
    (estop::estop_is_active(), CUTS.load(SeqCst) != 0)
}

#[test]
fn stalled_wheel_loop_latches() {
    let _r = Robot::new(false, true);
    for _ in 0..GROUND_MS {
        tick(0, 1);
    }
    assert_eq!(cut(), (false, false), "stopped inside the bound");
    assert_eq!(KICKS.load(SeqCst), GROUND_MS);
    tick(0, 1);
    assert_eq!(cut(), (true, true), "the bound passed with the last command on the wheels");
    assert_eq!(estop::stall_pending_for_test(), estop::STALL_GROUND | estop::STALL_LATCHED);
    assert_eq!(KICKS.load(SeqCst), GROUND_MS, "the hardware watchdog is fed over a stalled loop");

    // A release signed in the stall is for a number that has passed by the next tick.
    let signed = estop::estop_arming();
    tick(0, 1);
    assert_eq!(estop::estop_release_if(ReleaseAuthority::for_test_arming(signed)), estop::Release::NotAtArming);

    beat_ground();
    tick(0, 1);
    assert_eq!(KICKS.load(SeqCst), GROUND_MS + 1, "the loops beat again");
    let after = estop::estop_arming();
    tick(0, 1);
    assert_eq!(estop::estop_arming(), after, "nothing is stalled: no tick latches");
    assert!(estop::estop_is_active(), "only the operator lifts it");
}

/// Nothing beats while the machine is suspended, however long and whether or not the timer still ticks. Awake again, the bound counts.
///
/// Mutant `watchdog-counts-sleep`.
#[test]
fn sleep_is_no_stall() {
    let _r = Robot::new(true, true);
    beh_test_drivers::machine_sleeps();
    for _ in 0..100 {
        tick(0, 100);
        tick(1, 0);
    }
    beh_test_drivers::machine_wakes();
    for _ in 0..FLIGHT_MS {
        tick(0, 1);
    }
    assert_eq!(cut(), (false, false), "the sleep passed for a stall");
    tick(0, 1);
    assert_eq!(cut(), (true, true), "a loop dead since the wake is not seen");
}

/// A rule that calls something dead after a silence reads the clock that stands in a sleep, and so does whoever stamps for it.
///
/// Mutants `hung-counts-sleep`, `hung-tick-on-counter`, `driver-counts-sleep`, `output-left-on-asleep`, `output-left-on-redark`.
#[test]
fn silence_rules_read_awake_clock() {
    let has = |src: &str, what: &str| assert!(code(src).contains(what), "lost `{what}`");
    let wdt = include_str!("../../../../crates/core/actuation/src/sys_wdt.rs");
    has(wdt, "driver_check_health(azos_time::awake_now_ms());");
    has(wdt, "&HUNG,azos_time::awake_now(),");
    has(wdt, "due(azos_time::awake_now())");
    has(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"), "driver_on_crash_with_time(exit_tid,azos_time::awake_now_ms());");
    has(include_str!("../../../../kernel/src/trap/kernel.rs"), "hung::tick(azos_time::awake_at(now));");
    has(include_str!("../../../../kernel/src/boot/seams.rs"), "bus_stale::Clock{now:azos_time::awake_now,");
    has(include_str!("../../../../crates/core/sync/src/qsbr.rs"), "fnnow_ms()->u64{azos_time::awake_now_ms()}");
    let sleep = include_str!("../../../../kernel/src/boot/energy.rs");
    has(sleep, "freezer::freeze();azos_devhost::bus_stale::apply();");
    has(sleep, "freezer::redark();azos_devhost::bus_stale::apply();");
}

/// The enforcement task alone, while the wheel loop beats.
#[test]
fn stalled_enforcer_latches() {
    let _r = Robot::new(false, true);
    for _ in 0..=GROUND_MS {
        CONTROL_HEARTBEAT.fetch_add(1, SeqCst);
        tick(0, 1);
    }
    assert_eq!(cut(), (true, true));
}

/// CPU 0 takes no interrupt any more: CPU 1 sees the stall. No other CPU looks.
#[test]
fn second_cpu_sees_the_stall() {
    let _r = Robot::new(false, true);
    for _ in 0..=GROUND_MS {
        tick(2, 1);
    }
    assert_eq!(cut(), (false, false), "CPU 2 judges nothing");
    for _ in 0..GROUND_MS {
        tick(1, 1);
    }
    assert_eq!(cut(), (true, true));
    assert_eq!(KICKS.load(SeqCst), 0, "CPU 1 does not feed the hardware watchdog");
}

/// The wheel loop dies in the air: the wheels are held, the flight loop is asked to land, and nothing is cut.
#[test]
fn ground_stall_in_flight_lands() {
    let _r = Robot::new(true, true);
    for _ in 0..=GROUND_MS {
        beat_flight();
        tick(0, 1);
    }
    assert_eq!(cut(), (false, false), "the ESCs were cut in the air");
    assert!(estop::take_land_request(), "nobody asked the flight loop to land");
    assert_ne!(HELD.load(SeqCst), 0, "the wheels keep their last command");
    assert_eq!(estop::stall_pending_for_test(), estop::STALL_GROUND);
    assert_eq!(KICKS.load(SeqCst), GROUND_MS + 1, "a reset in the air drops the vehicle");
}

/// The flight loop dies armed: the ESCs are cut, or left where the image says so, and the hardware watchdog bites either way.
#[test]
fn dead_flight_loop_follows_image() {
    for cuts in [true, false] {
        let _r = Robot::new(true, cuts);
        for _ in 0..FLIGHT_MS {
            beat_ground();
            tick(0, 1);
        }
        assert_eq!((cut(), KICKS.load(SeqCst)), ((false, false), FLIGHT_MS));
        beat_ground();
        tick(0, 1);
        assert_eq!(cut(), (cuts, cuts), "ESTOP_STALL_FLIGHT_CUT={cuts}");
        assert_eq!(KICKS.load(SeqCst), FLIGHT_MS, "fed over a dead flight loop");
        if !cuts {
            assert_eq!(HELD.load(SeqCst), 1, "the wheels are held under a dead flight loop");
        }
    }
}

pub(crate) fn code(src: &str) -> String {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
}

/// The robot gives the watchdog its bounds and its beats, and the timer tick asks it.
#[test]
fn the_robot_is_watched() {
    let wire = code(include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs"));
    assert!(wire.contains("azos_actuation::watchdog::set_stall_bounds(azos_limits::ESTOP_STALL_GROUND_MS,azos_limits::ESTOP_STALL_FLIGHT_MS,azos_limits::ESTOP_STALL_FLIGHT_CUT);"),
            "no bound is set: a stall is never reached");
    let beats = [
        ("CONTROL_HEARTBEAT", include_str!("../../../../crates/domains/robot/safety-core/src/rt_motor.rs")),
        ("ENFORCE_HEARTBEAT", include_str!("../../../../crates/core/actuation/src/enforce.rs")),
        ("FLIGHT_HEARTBEAT", include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs")),
    ];
    for (hb, src) in beats {
        let src = code(src);
        assert!(src.contains(&format!("{hb}.fetch_add(1,")), "{hb} never beats, so it is never judged");
        assert!(src.contains("ran_here("), "{hb}: its stall would name CPU 0");
    }
    // The two tasks live on different CPUs: the one that is left says that the other stands still.
    for src in [beats[0].1, include_str!("../../../../crates/core/actuation/src/sys_wdt.rs")] {
        assert!(code(src).contains("estop::say_stall();"), "a stop of the timer interrupt is silent");
    }
    let trap = code(include_str!("../../../../kernel/src/trap/kernel.rs"));
    let at = |s: &str| trap.find(s).unwrap_or_else(|| panic!("the timer tick lost `{s}`"));
    assert!(at("watchdog::halt_if_panicked();") < at("watchdog::feed_from_timer_tick();"));
}

/// What the console says while `f` runs.
fn said(f: impl FnOnce()) -> String {
    beh_test_drivers::SAID.with(|s| *s.borrow_mut() = Some(String::new()));
    f();
    beh_test_drivers::SAID.with(|s| s.borrow_mut().take()).unwrap()
}

/// The enforcement task's CPU 2 is stopped from outside: the latch says who, where and how long, once, however many ticks and tasks look.
///
/// Mutants `stall-unnoted`, `stall-said-each-tick`, `stall-cpu-lost`, `stall-loop-misnamed`.
#[test]
fn stall_latch_is_said_once() {
    let _r = Robot::new(false, true);
    HART.store(2, SeqCst);
    watchdog::ran_here(Loop::Enforcement);
    *OVERDUE.lock().unwrap() = Some((2, NOW.load(SeqCst) + 10 * MS));
    let recorded = || crate::logger::logger_analytics().safety_violations;
    let before = recorded();
    let out = said(|| {
        for i in 0..3 * GROUND_MS {
            CONTROL_HEARTBEAT.fetch_add(1, SeqCst);
            tick(i as usize % 2, 1);
            estop::say_stall();
        }
    });
    *OVERDUE.lock().unwrap() = None;
    assert!(estop::estop_is_active());
    assert_eq!(out.lines().count(), 1, "{out}");
    let s = estop::last_stall().expect("the stall left no trace");
    assert_eq!((s.which, s.cpu, s.latched), (Loop::Enforcement, 2, true));
    assert!((GROUND_MS..GROUND_MS + 3).contains(&s.stood_ms), "{s:?}");
    assert!(s.cpu_stood_still(), "{s:?}");
    assert!(out.contains("the enforcement loop stood still for") && out.contains("on CPU 2 (that CPU took no timer interrupt either)")
            && out.contains("e-stop latched until the operator's signed release"), "{out}");
    assert_eq!(recorded(), before + 1, "one record of the stall");

    // The end of the stall is said too, and what still holds.
    beat_ground();
    let out = said(|| { tick(0, 1); tick(1, 0); estop::say_stall(); estop::say_stall(); });
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.contains("the e-stop stays latched until the operator's signed release"), "{out}");
}

/// CPU 1, the second watcher, takes no tick any more: CPU 0 alone cuts a stalled loop at the bound, and stops the feed.
/// CPU 1 back online watches again: it cuts the next stall with CPU 0 silent.
///
/// Mutant `watcher-zero-defers`.
#[test]
fn first_watcher_cuts_alone() {
    let _r = Robot::new(false, true);
    let mut ms = 0;
    for _ in 0..GROUND_MS / 2 {
        tick(1, 1);
        ms += 1;
    }
    assert_eq!(cut(), (false, false));
    let kicks = KICKS.load(SeqCst);
    while cut() == (false, false) && ms <= 2 * GROUND_MS {
        tick(0, 1);
        ms += 1;
    }
    assert_eq!(cut(), (true, true), "CPU 1 went away and nothing cut the stalled loop");
    assert_eq!(ms, GROUND_MS + 1, "CPU 0 alone cut later than the bound");
    let fed = KICKS.load(SeqCst) - kicks;
    tick(0, 1);
    assert_eq!(KICKS.load(SeqCst) - kicks, fed, "the hardware watchdog is still fed over the stall");

    beat_ground();
    tick(0, 1);
    tick(1, 0);
    estop::estop_release(ReleaseAuthority::for_test());
    CUTS.store(0, SeqCst);
    assert_eq!(cut(), (false, false));
    for _ in 0..=GROUND_MS {
        tick(1, 1);
    }
    assert_eq!(cut(), (true, true), "CPU 1 came back and does not watch");
}

/// A loop that stands still on a CPU that goes on is not the host's doing.
#[test]
fn stalled_loop_told_apart() {
    let _r = Robot::new(false, true);
    for _ in 0..=GROUND_MS {
        tick(0, 1);
    }
    let s = estop::last_stall().unwrap();
    assert_eq!((s.which, s.cpu_stood_still()), (Loop::Wheels, false));
}

/// CPU 1 finds the wheel loop stalled in the air, holds the wheels, and takes no tick again. Once CPU 0 sees the loops beat the wheels are free, and it is said.
///
/// Mutant `silent-watcher-holds`. A peer that still ticks keeps its own finding: mutant `live-watcher-overruled`.
#[test]
fn silent_watcher_leaves_no_hold() {
    static LIFTED: AtomicU32 = AtomicU32::new(0);
    let _r = Robot::new(true, true);
    LIFTED.store(0, SeqCst);
    estop::set_stop_release(|| { LIFTED.fetch_add(1, SeqCst); });
    let held = said(|| {
        for _ in 0..=GROUND_MS {
            beat_flight();
            tick(1, 1);
        }
        estop::say_stall();
    });
    assert!(held.contains("wheels and pump held until the loops beat again"), "{held}");
    assert!(estop::stop_holds_noted() && !estop::estop_is_active());
    let free = said(|| {
        for i in 0..=GROUND_MS {
            beat_ground();
            beat_flight();
            tick(0, 1);
            if i + 1 < GROUND_MS {
                assert_eq!(LIFTED.load(SeqCst), 0, "a peer {i} ms silent was overruled");
            }
        }
        estop::say_stall();
    });
    assert_eq!(LIFTED.load(SeqCst), 1, "held with no latch and nobody left to lift it");
    assert!(!estop::stop_holds_noted());
    assert!(free.contains("wheels and pump are free"), "{free}");
}

/// What CPU 0 has to know before it drops the finding of a CPU 1 that takes no tick: that the loops beat now, and that CPU 1 is not between two ticks of its own.
///
/// Mutants `dead-loop-freed-by-count`, `idle-peer-overruled`, `sleeper-dates-a-beat`.
#[test]
fn dead_loop_keeps_its_hold() {
    static LIFTED: AtomicU32 = AtomicU32::new(0);
    let scene = || {
        let r = Robot::new(true, true);
        LIFTED.store(0, SeqCst);
        estop::set_stop_release(|| { LIFTED.fetch_add(1, SeqCst); });
        for _ in 0..=GROUND_MS {
            beat_flight();
            tick(1, 1);
        }
        assert!(estop::stop_holds_noted());
        r
    };
    // Dead, and CPU 0 idles at 125 ms a tick: it has made few calls, which is no beat.
    let r = scene();
    for _ in 0..10 {
        beat_flight();
        tick(0, 125);
        assert_eq!(LIFTED.load(SeqCst), 0, "the wheels were freed under a dead loop");
    }
    drop(r);
    // One beat somewhere in a sleep longer than the bound, then dead.
    let r = scene();
    beat_ground();
    beat_flight();
    tick(0, 3 * GROUND_MS as u64);
    assert_eq!(LIFTED.load(SeqCst), 0, "a beat of unknown age freed the wheels");
    drop(r);
    // The loops beat, and an idle CPU ticks every 200 ms: CPU 1 is silent only after two of those.
    let _r = scene();
    KEEPALIVE_US.store(200_000, SeqCst);
    let mut freed = None;
    for i in 1..=500 {
        beat_ground();
        beat_flight();
        tick(0, 1);
        freed = freed.or((LIFTED.load(SeqCst) != 0).then_some(i));
    }
    KEEPALIVE_US.store(0, SeqCst);
    assert_eq!(freed, Some(401));
}

/// The durable record of the latch may race a reset: it is made before the console line of the stall.
///
/// Mutant `stall-said-before-record`.
#[test]
fn stall_latch_recorded_first() {
    static AT_LINE: AtomicU32 = AtomicU32::new(0);
    fn records() -> u32 { crate::logger::logger_analytics().safety_violations }
    let _r = Robot::new(false, true);
    for _ in 0..=GROUND_MS {
        tick(0, 1);
    }
    let before = records();
    AT_LINE.store(0, SeqCst);
    beh_test_drivers::ON_LINE.with(|c| c.set(Some(|l| if l.contains("stood still for") { AT_LINE.store(records(), SeqCst) })));
    estop::record_pending_stall();
    beh_test_drivers::ON_LINE.with(|c| c.set(None));
    assert_eq!(AT_LINE.load(SeqCst), before + 2, "the latch and the stall are recorded before the line");
}

/// Two CPUs find one short stall and see it end, and a task looks twice, in every order of their steps. No order leaves the outputs held, a stall unsaid, or "held" as the last word.
///
/// Mutant `stall-end-unsaid`.
#[test]
fn no_order_leaves_silent_hold() {
    static LIFTED: AtomicU32 = AtomicU32::new(0);
    let _g = fresh();
    estop::set_ground_hold(estop::note_stop_holds);
    estop::set_stop_release(|| { LIFTED.fetch_add(1, SeqCst); });
    let step = |cpu: usize, n: u32| match n {
        0 => estop::note_stall(Some(Stall { which: Loop::Wheels, watcher: cpu as u8, cpu: 3, stood_ms: 401, overdue_ms: 0, latched: false })),
        1 => estop::hold_ground(),
        2 => estop::stall_found(cpu, estop::STALL_GROUND),
        _ => estop::stall_found(cpu, 0),
    };
    let mut orders = 0;
    // Base 3: who makes the next step. CPU 0 and CPU 1 make four each, the task two.
    for order in 0..3u32.pow(10) {
        let who = |i: u32| order / 3u32.pow(i) % 3;
        if [4, 4, 2] != [0, 1, 2].map(|w| (0..10).filter(|&i| who(i) == w).count()) {
            continue;
        }
        orders += 1;
        LIFTED.store(0, SeqCst);
        let mut made = [0u32; 2];
        let out = said(|| {
            for i in 0..10 {
                match who(i) {
                    2 => estop::say_stall(),
                    cpu => {
                        step(cpu as usize, made[cpu as usize]);
                        made[cpu as usize] += 1;
                    }
                }
            }
            estop::say_stall();
        });
        assert!(!estop::stop_holds_noted() && LIFTED.load(SeqCst) != 0, "order {order}: still held");
        let stalls = out.matches("stood still for").count();
        assert!((1..=2).contains(&stalls), "order {order}: {out}");
        assert!(out.lines().last().is_some_and(|l| l.contains("wheels and pump are free")), "order {order}: {out}");
    }
    assert_eq!(orders, 3150);
}

/// Every field comes back from the word that carries it to task context, and what does not fit saturates.
#[test]
fn stall_word_keeps_its_fields() {
    for which in Loop::ALL {
        for (watcher, latched, cpu) in [(0, false, 0), (1, true, 63), (1, false, 4095)] {
            let s = Stall { which, watcher, cpu, stood_ms: 401, overdue_ms: 4_194_303, latched };
            assert_eq!(Stall::unpack(s.pack()), Some(s));
        }
    }
    let s = Stall { which: Loop::Wheels, watcher: 0, cpu: u16::MAX, stood_ms: u32::MAX, overdue_ms: 0, latched: false };
    let back = Stall::unpack(s.pack()).unwrap();
    assert_eq!((back.cpu, back.stood_ms, back.overdue_ms), (4095, 4_194_303, 0));
    assert_eq!(s.detail(), u32::MAX);
    assert_eq!(Stall::unpack(0), None);
}

/// Mutant `power-down-cuts-flight`: the machine goes down under a vehicle in the air.
#[test]
fn power_down_never_cuts_flight() {
    let _r = Robot::new(true, false);
    assert!(!crate::power_down::begin(), "the kernel would stop under a flying vehicle");
    assert_eq!(STOPS.load(SeqCst), 0);
    assert!(!estop::estop_is_active(), "a refusal is not a stop");
    estop::estop_stop(estop::ESTOP_ACTION_KILL_SWITCH, 0);
    assert!(crate::power_down::begin(), "a latch already took its ESCs");
    estop::estop_release(ReleaseAuthority::for_test());
}

/// Mutant `power-down-no-stop`: the machine goes down with its wheels at the last command.
#[test]
fn power_down_rests_actuators() {
    let _r = Robot::new(false, false);
    assert!(crate::power_down::begin());
    assert_eq!(STOPS.load(SeqCst), 1);
    assert!(estop::estop_is_active(), "a later command would move it again");
    estop::estop_release(ReleaseAuthority::for_test());
}

/// Both ground loops die in the air and stay dead for an hour: the flight loop beats, so nothing cuts. A person's stop does.
///
/// Mutant `ground-stall-cuts-flight`.
#[test]
fn dead_ground_never_cuts_flight() {
    let _r = Robot::new(true, true);
    for _ in 0..36_000 {
        beat_flight();
        tick(0, 100);
    }
    assert_eq!((cut(), STOPS.load(SeqCst)), ((false, false), 0), "a clock cut the motors of a drone that is still flown");
    assert!(estop::landing(), "it was not brought down");
    assert!(estop::estop_stop(estop::ESTOP_ACTION_RC_KILL, 0));
    assert_eq!(STOPS.load(SeqCst), 1, "a person's stop waits for a dead loop");
    FLIGHT_ARMED.store(false, SeqCst);
    estop::land_clear();
    assert!(!estop::landing());
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    assert_eq!(flight.matches("take_land_request()").count(), 1, "nobody lands it");
}
