// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]
//! Simulated 8×4 grayscale sensor. CLEAR means 0.800 front and 0.302 right
//! (go_forward), RIGHT_WALL means 0.600 and 0.102 (turn_right), and OBSTACLE
//! means 0.102 and 0.502 (stop).

/// Frame width in pixels.
pub const CAM_W: usize = 8;
/// Frame height in pixels.
pub const CAM_H: usize = 4;
/// Total pixels per frame (CAM_W × CAM_H).
pub const CAM_PIXELS: usize = CAM_W * CAM_H;

/// Clear path ahead → predicts go_forward.
pub const PATTERN_CLEAR: u8 = 0;
/// Right-side wall, path clear ahead → predicts turn_right.
pub const PATTERN_RIGHT_WALL: u8 = 1;
/// Obstacle directly ahead → predicts stop.
pub const PATTERN_OBSTACLE: u8 = 2;
/// Number of synthetic patterns.
pub const PATTERN_COUNT: u8 = 3;

// Row-major, 8 wide by 4 tall. F is front (rows 1-2, cols 2-5); R is right (cols 6-7).
//   col:  0  1  2  3  4  5  6  7
//  row 0 [ .  .  .  .  .  .  R  R ]
//  row 1 [ .  .  F  F  F  F  R  R ]
//  row 2 [ .  .  F  F  F  F  R  R ]
//  row 3 [ .  .  .  .  .  .  R  R ]

static PIXELS_CLEAR: [u8; CAM_PIXELS] = [
    128, 128, 128, 128, 128, 128,  77,  77,
    128, 128, 204, 204, 204, 204,  77,  77,
    128, 128, 204, 204, 204, 204,  77,  77,
    128, 128, 128, 128, 128, 128,  77,  77,
];

static PIXELS_RIGHT_WALL: [u8; CAM_PIXELS] = [
    128, 128, 128, 128, 128, 128,  26,  26,
    128, 128, 153, 153, 153, 153,  26,  26,
    128, 128, 153, 153, 153, 153,  26,  26,
    128, 128, 128, 128, 128, 128,  26,  26,
];

static PIXELS_OBSTACLE: [u8; CAM_PIXELS] = [
    128, 128, 128, 128, 128, 128, 128, 128,
    128, 128,  26,  26,  26,  26, 128, 128,
    128, 128,  26,  26,  26,  26, 128, 128,
    128, 128, 128, 128, 128, 128, 128, 128,
];

/// A single 8×4 grayscale frame (row-major, u8 per pixel).
#[derive(Clone, Copy)]
pub struct Frame {
    pub pixels: [u8; CAM_PIXELS],
}

/// Scalar features extracted from a [`Frame`].
#[derive(Clone, Copy)]
pub struct CamFeatures {
    /// Mean of center region (rows 1-2, cols 2-5), normalised 0..1.
    pub dist_front: f32,
    /// Mean of right region (all rows, cols 6-7), normalised 0..1.
    pub dist_right: f32,
}

/// Return the frame for `pattern`. A value outside `0..PATTERN_COUNT` is `PATTERN_CLEAR`.
pub fn cam_capture(pattern: u8) -> Frame {
    let src = match pattern {
        PATTERN_RIGHT_WALL => &PIXELS_RIGHT_WALL,
        PATTERN_OBSTACLE   => &PIXELS_OBSTACLE,
        _                  => &PIXELS_CLEAR,
    };
    let mut f = Frame { pixels: [0u8; CAM_PIXELS] };
    f.pixels.copy_from_slice(src);
    f
}

/// Mean of each region after dividing each pixel by 255. The architecture's
/// [dot product](azos_arch::Vector::dot_f32) applies uniform weights.
pub fn cam_extract_features(frame: &Frame) -> CamFeatures {
    const UNIFORM_8: [f32; 8] = [0.125; 8];

    let center: [f32; 8] = [
        frame.pixels[10] as f32 / 255.0,
        frame.pixels[11] as f32 / 255.0,
        frame.pixels[12] as f32 / 255.0,
        frame.pixels[13] as f32 / 255.0,
        frame.pixels[18] as f32 / 255.0,
        frame.pixels[19] as f32 / 255.0,
        frame.pixels[20] as f32 / 255.0,
        frame.pixels[21] as f32 / 255.0,
    ];

    let right: [f32; 8] = [
        frame.pixels[6]  as f32 / 255.0,
        frame.pixels[7]  as f32 / 255.0,
        frame.pixels[14] as f32 / 255.0,
        frame.pixels[15] as f32 / 255.0,
        frame.pixels[22] as f32 / 255.0,
        frame.pixels[23] as f32 / 255.0,
        frame.pixels[30] as f32 / 255.0,
        frame.pixels[31] as f32 / 255.0,
    ];

    let dist_front = dot(&center, &UNIFORM_8);
    let dist_right = dot(&right,  &UNIFORM_8);

    CamFeatures { dist_front, dist_right }
}

/// Print the resolution, the patterns, both regions, and the feature extractor in this build.
pub fn cam_info() {
    azos_records::kprintln!("[CAM] ========================================");
    azos_records::kprintln!("[CAM]  Phase 14: Virtual Camera Driver");
    azos_records::kprintln!("[CAM]  Resolution: {}x{} pixels (grayscale u8)", CAM_W, CAM_H);
    azos_records::kprintln!("[CAM]  Patterns: CLEAR({}), RIGHT_WALL({}), OBSTACLE({})", PATTERN_CLEAR, PATTERN_RIGHT_WALL, PATTERN_OBSTACLE);
    azos_records::kprintln!("[CAM]  dist_front region: rows 1-2, cols 2-5  (8 px)");
    azos_records::kprintln!("[CAM]  dist_right region: cols 6-7, all rows  (8 px)");
    azos_records::kprintln!("[CAM]  Feature extractor: region mean via Vector::dot_f32");
    azos_records::kprintln!("[CAM] ========================================");
}

#[inline(always)]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    azos_arch::Vector::dot_f32(&azos_arch::ARCH, a, b)
}
