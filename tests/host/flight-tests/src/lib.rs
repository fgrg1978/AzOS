// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/domains/robot/flight` does not build on the host (AHRS, GPS, drivers), so `path3d` is pulled in with `#[path]`.
//! The planner cases share one `#[test]`: the tree, grid and RNG share a `static`, `path3d_reset` does not clear the seed, and tests run on separate threads.

#[path = "../../../../crates/domains/robot/flight/src/path3d.rs"]
pub mod path3d;

/// Names no external crate, so it is compiled unmodified.
#[path = "../../../../crates/domains/robot/flight/src/failsafe.rs"]
pub mod failsafe;

/// Names no external crate, so this crate can pull it in directly.
#[path = "../../../../crates/domains/robot/flight/src/pid.rs"]
pub mod pid;

#[path = "../../../../crates/domains/robot/flight/src/mixer.rs"]
pub mod mixer;

#[path = "../../../../crates/domains/robot/flight/src/steer.rs"]
pub mod steer;

#[path = "../../../../crates/lib/control/ahrs/src/tilt.rs"]
pub mod tilt;

#[cfg(test)]
mod thrust_tests;

#[cfg(test)]
mod failsafe_tests {
    use super::failsafe::*;

    const MS: u64 = 1_000;

    /// Mutants `refusal-silences-the-rest`, `last-refusal-named`.
    /// The pilot sets the drone down and holds the sticks: it disarms after five seconds, not sooner, and a break starts the count again.
    ///
    /// Mutants `pilot-cannot-disarm`, `pilot-disarms-at-once`.
    #[test]
    fn pilot_sticks_disarm_after_hold() {
        const FREQ: u64 = 10_000_000;
        let at = |ms: u64| 77 + ms * FREQ / 1_000;
        let held = sticks_ask_disarm(0, -500);
        assert!(held && !sticks_ask_disarm(0, 0) && !sticks_ask_disarm(ARM_THROTTLE_MAX_US + 1, -500) && !sticks_ask_disarm(0, 500),
                "a low throttle alone, a climb or a right turn asks for a disarm");
        let mut pilot = StickDisarm::default();
        assert!((0..5_000).all(|ms| !pilot.step(held, at(ms), FREQ)), "disarmed before the sticks were held");
        assert!(pilot.step(held, at(5_000), FREQ), "the pilot cannot disarm a landed drone");
        assert!(!pilot.step(false, at(5_001), FREQ));
        assert!(!pilot.step(held, at(9_000), FREQ) && !pilot.step(held, at(13_999), FREQ), "the break was forgotten");
        assert!(pilot.step(held, at(14_000), FREQ));
    }

    #[test]
    fn refused_motor_leaves_others_driven() {
        for refusing in [&[][..], &[0], &[1, 3], &[3]] {
            let mut asked = std::vec::Vec::new();
            let first = throttle_all(4, |m| { asked.push(m); !refusing.contains(&m) });
            assert_eq!(asked, [0, 1, 2, 3], "a motor keeps its last throttle");
            assert_eq!(first, refusing.first().copied());
        }
    }

    #[test]
    fn every_arm_of_the_priority_chain_is_reachable() {
        // A later arm shadowed by an earlier one still passes if each assertion stands alone against a function that always returns it.
        assert!(check_failsafe(0, 0, 0) == FailsafeAction::None);
        assert!(check_failsafe(0, 2_000 * MS, 0) == FailsafeAction::RTL);
        assert!(check_failsafe(0, 0, 4_000 * MS) == FailsafeAction::PosHold);
        assert!(check_failsafe(100 * MS, 0, 0) == FailsafeAction::Land);
    }

    /// **Canary.** Disarm instead of landing once the hold is over.
    #[test]
    fn a_lost_link_holds_then_lands_and_never_disarms() {
        assert!(handoff_action(true, 0) == FailsafeAction::PosHold);
        assert!(handoff_action(true, HANDOFF_HOLD_US - 1) == FailsafeAction::PosHold);
        assert!(handoff_action(true, HANDOFF_HOLD_US) == FailsafeAction::Land);
        assert!(handoff_action(true, u64::MAX) == FailsafeAction::Land);
        for held in [0, HANDOFF_HOLD_US, u64::MAX] {
            assert!(handoff_action(false, held) == FailsafeAction::None, "the pilot's flight is not the link's");
            assert!(handoff_action(true, held) != FailsafeAction::Disarm, "airborne motors are never cut");
        }
    }

    /// **Canary.** `handoff-poshold-canary`: the handoff is consulted only while
    /// the chain is quiet; the drone holds forever.
    #[test]
    fn a_stale_target_does_not_keep_the_handoff_from_landing() {
        const FREQ: u64 = 1_000_000_000;
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Mode { Auto, PosHold, Land }
        let tick = FREQ / 10;
        let mut mode = Mode::Auto;
        let mut landed_at = None;
        for n in 0..200u64 {
            let held = Some(n * tick);
            let driven = matches!(mode, Mode::Auto | Mode::PosHold);
            let fs = flight_failsafe(0, 0, u64::MAX, driven, held, FREQ);
            assert!(fs != FailsafeAction::Disarm, "airborne motors are never cut");
            match fs {
                FailsafeAction::Land => mode = Mode::Land,
                FailsafeAction::PosHold if mode == Mode::Auto => mode = Mode::PosHold,
                _ => {}
            }
            if mode == Mode::Land && landed_at.is_none() {
                landed_at = Some(n);
            }
            if n * tick / (FREQ / 1_000_000) < HANDOFF_HOLD_US {
                assert!(mode != Mode::Land, "no landing before the hold is over");
            }
        }
        assert_eq!(landed_at, Some(HANDOFF_HOLD_US / 100_000));
    }

    #[test]
    fn handoff_ticks_do_not_overflow() {
        assert_eq!(ticks_to_us(10_000_000_000, 1_000_000_000), 10_000_000);
        assert_eq!(ticks_to_us(u64::MAX, 1_000_000_000), 18_446_744_073_709_551);
        assert_eq!(ticks_to_us(10_000_000, 10_000_000), 1_000_000);
        assert_eq!(ticks_to_us(0, 1_000_000_000), 0);
    }

    #[test]
    fn attitude_loss_outranks_rc_loss_and_server_loss() {
        // All three at once must give the most severe answer: the mildest, with attitude gone, holds level with no idea which way is up.
        assert!(check_failsafe(100 * MS, 2_000 * MS, 4_000 * MS) == FailsafeAction::Land);
        assert!(check_failsafe(0, 2_000 * MS, 4_000 * MS) == FailsafeAction::RTL);
    }

    #[test]
    fn the_thresholds_are_exclusive_at_the_boundary() {
        // 50 ms / 1 s / 3 s, and `>` not `>=`. An off-by-one fires on one late sample, or never fires at all.
        assert!(check_failsafe(50_000, 0, 0) == FailsafeAction::None);
        assert!(check_failsafe(50_001, 0, 0) == FailsafeAction::Land);
        assert!(check_failsafe(0, 1_000_000, 0) == FailsafeAction::None);
        assert!(check_failsafe(0, 1_000_001, 0) == FailsafeAction::RTL);
        assert!(check_failsafe(0, 0, 3_000_000) == FailsafeAction::None);
        assert!(check_failsafe(0, 0, 3_000_001) == FailsafeAction::PosHold);
    }

    #[test]
    fn a_failsafe_frame_is_not_fresh_rc_input() {
        // A failsafe frame must not refresh the channel, or the age never grows, RTL cannot fire, and Stabilize flies those sticks.
        assert!(!rc_frame_is_fresh_input(true), "a failsafe frame must not refresh the channel");
    }

    /// **Canary.** `rc-restamp-canary`: a held sample is stamped again each tick, the link never ages and RTL never comes.
    #[test]
    fn silent_receiver_ages_to_rtl() {
        const TICK_US: u64 = 1_000;
        const FRAME_EVERY: u64 = 10;
        const SILENT_FROM: u64 = 2_000;
        let (published, mut stamped_at, mut rtl_at) = (core::sync::atomic::AtomicU64::new(0), 0u64, None);
        let mut last_update = 0u64;
        for n in 1..6_000u64 {
            let now = n * TICK_US;
            if n < SILENT_FROM && n % FRAME_EVERY == 0 {
                last_update = now;
            }
            if let Some(stamp) = rc_publish_step(&published, false, true, last_update, now) {
                stamped_at = stamp;
            }
            if check_failsafe(0, now - stamped_at, 0) == FailsafeAction::RTL && rtl_at.is_none() {
                rtl_at = Some(n);
            }
        }
        let rtl = rtl_at.expect("a receiver silent with the sticks held must age into RTL");
        assert!(rtl > SILENT_FROM + 990, "RTL must not come before the link was a second old");
        assert!(rtl <= SILENT_FROM + 1_100, "RTL comes within a tick of the first second of silence");
    }

    /// A companion that asks for no throttle in the air would cut the motors. On the ground it may, and more than the floor is its own business.
    ///
    /// Mutants `companion-throttle-unfloored`, `companion-spins-up-on-ground`, `flight-loop-floor-unused`.
    #[test]
    fn companion_throttle_has_a_floor() {
        for asked in [0, 1, LEFT_GROUND_THROTTLE, 299] {
            assert_eq!(companion_throttle(asked, true, 300), 300, "{asked} cut the motors in the air");
            assert_eq!(companion_throttle(asked, false, 300), asked, "{asked} spun a drone up on the ground");
        }
        assert_eq!(companion_throttle(700, true, 300), 700);
        let code: String = include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs").split_whitespace().collect();
        assert!(code.contains("FlightTarget{throttle:companion_throttle(asked.throttle,is_airborne(),COMPANION_FLOOR),..asked}"));
        assert_eq!(code.matches("companion_throttle(").count(), 1, "the pilot's stick has no floor");
        assert_eq!(code.matches("CH_FLIGHT_TARGET.read()").count(), 1, "a companion's target flies without the floor");
    }

    /// Mutant `missing-gate-arms`.
    #[test]
    fn missing_arm_gate_refuses() {
        assert!(gate_refuses(None), "a robot arms before the safety layer is there");
        assert!(gate_refuses(Some(|| true)) && !gate_refuses(Some(|| false)));
        let lib: String = include_str!("../../../../crates/domains/robot/flight/src/lib.rs").split_whitespace().collect();
        assert!(lib.contains("fnarm_refused()->bool{gate_refuses(ARM_GATE.get())}"));
    }

    #[test]
    fn arming_needs_a_live_link() {
        assert!(rc_link_usable(Some(0), ARM_LINK_US));
        assert!(rc_link_usable(Some(ARM_LINK_US), ARM_LINK_US));
        assert!(!rc_link_usable(Some(ARM_LINK_US + 1), ARM_LINK_US), "a link about to age out arms into a return to launch");
        assert!(!rc_link_usable(Some(u64::MAX), ARM_LINK_US), "no frame ever is the channel's age");
        assert!(!rc_link_usable(None, ARM_LINK_US), "not ready or in failsafe");
    }

    #[test]
    fn arming_needs_the_throttle_down() {
        assert!(arm_allowed(Some(0), 0));
        assert!(arm_allowed(Some(ARM_LINK_US), ARM_THROTTLE_MAX_US));
        assert!(!arm_allowed(Some(0), ARM_THROTTLE_MAX_US + 1), "a raised stick arms into a climb");
        assert!(!arm_allowed(None, 0), "no link, sticks down");
        assert!(!arm_allowed(Some(ARM_LINK_US + 1), 0), "an old link");
    }

    /// **Canary.** `handback-prior-canary`: the pilot ends a landing into whatever mode came before it.
    #[test]
    fn handback_is_a_stick_mode() {
        use super::failsafe::{handback_mode, FlightMode as M};
        for m in [M::Manual, M::Stabilize, M::AltHold] {
            assert!(handback_mode(m) == m);
        }
        for m in [M::Disarmed, M::PosHold, M::Auto, M::RTL, M::Land] {
            assert!(handback_mode(m) == M::Stabilize, "{} came back as itself", m.name());
        }
    }

    /// **Canary.** `rc-handover-canary`: the controls are handed back with the sticks anywhere.
    #[test]
    fn handover_needs_centred_sticks() {
        let land = LAND_THROTTLE as i32;
        assert!(sticks_match(0, 0, 0, land, land));
        assert!(sticks_match(50, -50, 50, land + 100, land));
        assert!(!sticks_match(51, 0, 0, land, land), "roll off centre");
        assert!(!sticks_match(0, -51, 0, land, land), "pitch off centre");
        assert!(!sticks_match(0, 0, 51, land, land), "yaw off centre");
        assert!(!sticks_match(0, 0, 0, land - 101, land), "throttle below the held one");
        assert!(!sticks_match(0, 0, 0, land + 101, land), "throttle above the held one");
        assert!(!sticks_match(500, -500, -500, 0, land), "the gesture itself");
    }

    /// The step records what it published: the same frame does not go out every tick.
    #[test]
    fn one_frame_is_published_once() {
        let published = core::sync::atomic::AtomicU64::new(0);
        assert_eq!(rc_publish_step(&published, false, true, 700, 9_000), Some(700));
        assert_eq!(rc_publish_step(&published, false, true, 700, 9_100), None, "the same frame was published again");
        assert_eq!(rc_publish_step(&published, false, true, 800, 9_200), Some(800));
        assert_eq!(rc_publish_step(&published, true, true, 900, 9_300), None, "a failsafe frame never refreshes");
    }

    /// The flight loop publishes the receiver through the step, on the one static it records in, and with the stamp the step gave.
    #[test]
    fn flight_loop_records_its_frames() {
        let code: String = include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs")
            .lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        assert_eq!(code.matches("rc_publish_step(&RC_PUBLISHED, failsafe,").count(), 1);
        assert_eq!(code.matches(".publish(rc, stamp)").count(), 1);
    }

    #[test]
    fn no_frame_means_live_link() {
        assert_eq!(rc_publish_stamp(false, false, 5, 5, 9_000), Some(9_000));
    }

    #[test]
    fn a_good_frame_still_is_fresh_rc_input() {
        // Without this, `rc_frame_is_fresh_input` can return false always: the link ages out one second after arming and a good link RTLs.
        assert!(rc_frame_is_fresh_input(false));
    }
}

#[cfg(test)]
mod tests {
    use super::path3d::*;
    use core::sync::atomic::Ordering;

    fn samples() -> u64 { IS_FREE_SAMPLES.load(Ordering::Relaxed) }

    const START: Point3D = Point3D { x: -30_000, y: 0, z: 0 };
    const GOAL:  Point3D = Point3D { x:  30_000, y: 0, z: 0 };

    fn build_wall(gap: Option<(i32, i32)>) {
        const HALF: i32 = 20000;
        for y in -48..=48 {
            for z in -48..=48 {
                let (wy, wz) = (y * 1_000, z * 1_000);
                if let Some((gy, gz)) = gap {
                    if (wy - gy).abs() <= HALF && (wz - gz).abs() <= HALF { continue; }
                }
                path3d_mark_obstacle(0, wy, wz);
            }
        }
    }

    #[test]
    fn the_planner_holds_its_invariants() {
        let mut path = [Point3D::default(); PATH3D_MAX_PATH];

        // `path3d_plan` holds `PATH3D`, so the sample count is blocking time. Dropping the rewire near-radius filter returns the same path at 2.6x (7,070 with the filter, 18,532 without), and nothing about `path_out` shows it.
        // `is_free` samples every `PATH3D_VOXEL_MM / 2`, so cost follows line length, not node count. `PATH3D_NEAR_MM` (8 m) caps one call at 6 samples; the volume diagonal (173 m) takes 111. One thread, one fixed seed: the headroom is for a deliberate change, not noise.
        path3d_reset();
        let n = path3d_plan(&START, &GOAL, &mut path);
        let open_cost = samples();
        assert!(n >= 2, "planner found no path in empty space (n={n})");

        const OPEN_SPACE_SAMPLE_BUDGET: u64 = 10_000;
        assert!(
            open_cost <= OPEN_SPACE_SAMPLE_BUDGET,
            "planning in open space took {open_cost} voxel samples, budget is \
             {OPEN_SPACE_SAMPLE_BUDGET}. `is_free` cost is proportional to the \
             length of the line it is asked about, so this grows when a loop \
             stops bounding those lines — check the rewire loop's near-radius \
             filter."
        );

        // A sealed wall must make the planner fail. Without it, a planner that ignored the grid would still satisfy what follows.
        path3d_reset();
        build_wall(None);
        let n = path3d_plan(&START, &GOAL, &mut path);
        assert!(
            n == 0,
            "a sealed wall stands between start and goal, yet the planner \
             returned a {n}-waypoint path through it"
        );

        // Off-axis hole, 40 m across: the straight line hits the wall, so a returned path is routing, not a missed obstacle.
        // 10, 16, 20, 24 and 30 m holes, at several offsets, were not found: 512 nodes over a 100 m cube and no bias toward the gap. RRT* is probabilistically complete, not complete.
        path3d_reset();
        build_wall(Some((20000, 0)));
        let n = path3d_plan(&START, &GOAL, &mut path);

        assert!(n >= 2, "planner found no path through the off-axis gap (n={n})");
        assert!(path[0] == START, "path does not start at the start point");
        assert!(
            path[n - 1].dist(&GOAL) <= PATH3D_GOAL_TOL,
            "path ends {} mm from the goal, tolerance is {}",
            path[n - 1].dist(&GOAL), PATH3D_GOAL_TOL,
        );

        // Waypoints are a child and its parent, so the path is the tree's edges. A zero-length edge stops "cost strictly decreases towards the root" being strict, which keeps the parent chain from closing on itself.
        for i in 1..n {
            assert!(
                path[i - 1] != path[i],
                "waypoints {} and {} are the same point", i - 1, i
            );
        }
    }
}

#[cfg(test)]
mod pid_tests {
    use super::pid::Pid;

    /// D term overflows `i32` if written `((error - self.prev_error) as i64 * ...)` (subtract before widening): `i32::MAX` after `i32::MIN`. Debug here and the kernel release both enable `overflow_checks`. MPU-6050 samples are `i16`; SITL can drive this.
    #[test]
    fn a_toxic_gyro_sample_does_not_overflow_the_d_term() {
        let mut pid = Pid::new(1000, 0, 1000, i32::MIN, i32::MAX);
        let _ = pid.update(i32::MIN, 1000);
        let out = pid.update(i32::MAX, 1000);
        assert!(out >= i32::MIN && out <= i32::MAX);
    }

    #[test]
    fn a_steady_error_produces_a_steady_positive_output() {
        let mut pid = Pid::new(1000, 0, 0, -1000, 1000);
        let out = pid.update(500, 1000);
        assert!(out > 0, "a positive error must produce a positive output, got {out}");
    }
}
