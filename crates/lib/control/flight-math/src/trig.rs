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
