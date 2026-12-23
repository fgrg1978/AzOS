// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scaled × 1000 so 1.000 == 1000 (avoids floating point). Angles are centi-degrees: 36000 cdeg = 360°.

pub use azos_flight_math::trig::{cos1000, sin1000};

#[cfg(test)]
mod tests {
    use super::*;

    /// Allowed error tolerance (scaled × 1000, i.e. ±2 counts = ±0.002).
    const TOL: i32 = 2;

    fn near(got: i32, want: i32) -> bool { (got - want).abs() <= TOL }

    #[test]
    fn sin_cardinal_angles() {
        assert!(near(sin1000(0),       0),    "sin(0°)   got {}", sin1000(0));
        assert!(near(sin1000(9_000),   1000), "sin(90°)  got {}", sin1000(9_000));
        assert!(near(sin1000(18_000),  0),    "sin(180°) got {}", sin1000(18_000));
        assert!(near(sin1000(27_000), -1000), "sin(270°) got {}", sin1000(27_000));
        assert!(near(sin1000(36_000),  0),    "sin(360°) got {}", sin1000(36_000));
    }

    #[test]
    fn cos_cardinal_angles() {
        assert!(near(cos1000(0),       1000), "cos(0°)   got {}", cos1000(0));
        assert!(near(cos1000(9_000),   0),    "cos(90°)  got {}", cos1000(9_000));
        assert!(near(cos1000(18_000), -1000), "cos(180°) got {}", cos1000(18_000));
        assert!(near(cos1000(27_000),  0),    "cos(270°) got {}", cos1000(27_000));
    }

    #[test]
    fn sin_45_approx() {
        // sin(45°) = 0.7071 → scaled 707
        let v = sin1000(4_500);
        assert!((v - 707).abs() <= 2, "sin(45°) got {}", v);
    }

    #[test]
    fn sin_30_approx() {
        // sin(30°) = 0.5 → 500
        let v = sin1000(3_000);
        assert!((v - 500).abs() <= 2, "sin(30°) got {}", v);
    }

    #[test]
    fn sin_120_approx() {
        // sin(120°) = sin(60°) = 0.866 → 866
        let v = sin1000(12_000);
        assert!((v - 866).abs() <= 2, "sin(120°) got {}", v);
    }

    #[test]
    fn pythagorean_identity() {
        for cdeg_steps in 0..36 {
            let cdeg = cdeg_steps * 1_000;
            let s = sin1000(cdeg);
            let c = cos1000(cdeg);
            let sum_sq = s * s / 1000 + c * c / 1000;
            assert!((sum_sq - 1000).abs() <= 5,
                "cdeg={} sin²+cos²={} (expected ~1000)", cdeg, sum_sq);
        }
    }

    #[test]
    fn negative_angles_wrap_correctly() {
        assert!(near(sin1000(-9_000), sin1000(27_000)), "sin(-90°) ≠ sin(270°)");
        assert!(near(cos1000(-9_000), cos1000(27_000)), "cos(-90°) ≠ cos(270°)");
    }

    #[test]
    fn angles_beyond_360_wrap_correctly() {
        assert!(near(sin1000(40_000), sin1000(4_000)), "sin(400°) wrap");
        assert!(near(cos1000(40_000), cos1000(4_000)), "cos(400°) wrap");
    }
}
