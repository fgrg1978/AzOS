// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Angles are centi-degrees. Results are scaled ×1000, so `sin1000(9_000) == 1000` is sin(90°) = 1.
//! Integer only, so any kernel context can call it.

pub const TRIG_SCALE: i32 = 1_000;

pub const FULL_CIRCLE_CDEG: i32 = 36_000;

pub const QUARTER_CIRCLE_CDEG: i32 = 9_000;

pub fn sin1000(cdeg: i32) -> i32 {
    let cdeg = ((cdeg % FULL_CIRCLE_CDEG) + FULL_CIRCLE_CDEG) % FULL_CIRCLE_CDEG;
    let q = cdeg / QUARTER_CIRCLE_CDEG;
    let r = cdeg % QUARTER_CIRCLE_CDEG;

    // 0°..89° in 1° steps, scaled × TRIG_SCALE.
    // Entry 89 is sin(89°) ≈ 1000 and stands in for the sin(90°) boundary.
    const SIN_LUT: [i32; 90] = [
        0, 17, 35, 52, 70, 87, 105, 122, 139, 156, 174, 191, 208, 225, 242, 259, 276, 292, 309,
        326, 342, 358, 375, 391, 407, 423, 438, 454, 469, 485, 500, 515, 530, 545, 559, 574,
        588, 602, 616, 629, 643, 656, 669, 682, 695, 707, 719, 731, 743, 755, 766, 777, 788,
        799, 809, 819, 829, 839, 848, 857, 866, 875, 883, 891, 899, 906, 914, 921, 927, 934,
        940, 946, 951, 956, 961, 966, 970, 974, 978, 982, 985, 988, 990, 993, 995, 996, 998,
        999, 999, 1000,
    ];

    const CDEG_PER_ENTRY: i32 = 100;
    const LAST_ENTRY: i32 = 89;

    let sin_q0 = |r: i32| -> i32 {
        let deg = (r / CDEG_PER_ENTRY).clamp(0, LAST_ENTRY) as usize;
        let frac = r % CDEG_PER_ENTRY;
        let s0 = SIN_LUT[deg];
        let s1 = SIN_LUT[(deg + 1).min(LAST_ENTRY as usize)];
        s0 + (s1 - s0) * frac / CDEG_PER_ENTRY
    };

    match q {
        0 => sin_q0(r),
        1 => sin_q0(QUARTER_CIRCLE_CDEG - r),    // sin(90°+r) = cos(r) = sin(90°−r)
        2 => -sin_q0(r),                         // sin(180°+r) = −sin(r)
        _ => -sin_q0(QUARTER_CIRCLE_CDEG - r),   // sin(270°+r) = −cos(r)
    }
}

pub fn cos1000(cdeg: i32) -> i32 {
    sin1000(cdeg + QUARTER_CIRCLE_CDEG)
}

/// Integer square root, rounded down.
pub const fn isqrt(n: u64) -> u64 {
    if n <= 1 {
        return n;
    }
    let mut x = n;
    let mut y = n.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Roll and pitch scaled together so that the lean they make as one stays within `full_cdeg`: two axes at their own limit lean a vehicle further than either.
/// The heading of the lean is kept. For the angles a vehicle is asked to hold, the lean is at most the length of the pair.
pub const fn lean_capped(roll_cdeg: i32, pitch_cdeg: i32, full_cdeg: i32) -> [i32; 2] {
    let (roll, pitch) = (roll_cdeg as i64, pitch_cdeg as i64);
    // Rounded up. Unsigned: two extreme squares overflow an i64.
    let lean = isqrt((roll * roll) as u64 + (pitch * pitch) as u64) as i64 + 1;
    if lean <= full_cdeg as i64 {
        return [roll_cdeg, pitch_cdeg];
    }
    [(roll * full_cdeg as i64 / lean) as i32, (pitch * full_cdeg as i64 / lean) as i32]
}

/// Angle of the vector (`x`, `y`) from the x axis, centidegrees, -18000 to 18000. Within 30 of the true angle. (0, 0) gives 0.
pub const fn atan2_cdeg(y: i32, x: i32) -> i32 {
    /// One radian: `atan(r)` is close to `r / (1 + 0.28 r^2)` radians for a ratio up to 1.
    const RADIAN_CDEG: i64 = 5_730;
    if x == 0 && y == 0 {
        return 0;
    }
    let (across, along) = (y.unsigned_abs() as i64, x.unsigned_abs() as i64);
    let steep = across > along;
    let ratio = if steep { along * 1_000 / across } else { across * 1_000 / along };
    let acute = ratio * RADIAN_CDEG / (1_000 + 280 * (ratio * ratio / 1_000) / 1_000);
    let quarter = QUARTER_CIRCLE_CDEG as i64;
    let first = if steep { quarter - acute } else { acute };
    let upper = if x < 0 { 2 * quarter - first } else { first };
    (if y < 0 { -upper } else { upper }) as i32
}
