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

#[cfg(test)]
mod failsafe_tests {
    use super::failsafe::*;

    const MS: u64 = 1_000;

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
