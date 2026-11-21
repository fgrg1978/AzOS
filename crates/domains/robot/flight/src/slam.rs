// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 2D occupancy grid filled by rangefinder rays.
//!
//! Cells are i8 log-odds × 10. Zero is unknown, positive is occupied,
//! negative is free. A ray decrements the free cells and increments the
//! hit. Pose is dead reckoning from odometry, with no loop closure.
//! Each cell is `SLAM_CELL_MM` mm on a side. The grid is `SLAM_GRID`
//! cells square, centred on the start pose.

use core::sync::atomic::{AtomicI32, Ordering};
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

/// Cells along one side of the grid.
pub const SLAM_GRID:      usize = 256;
/// Cell edge, mm.
pub const SLAM_CELL_MM:   i32   = 100;
/// Map width and height, mm.
pub const SLAM_EXTENT_MM: i32   = SLAM_GRID as i32 * SLAM_CELL_MM;
/// Log-odds added on a hit, stored × 10.
const SLAM_L_HIT:   i8 = 20;
/// Log-odds added to each free cell along the ray.
const SLAM_L_FREE:  i8 = -5;
/// Keep cells off the i8 rails so one long stare cannot pin them.
const SLAM_L_MAX:   i8 = 100;
const SLAM_L_MIN:   i8 = -100;
/// Ranges shorter than this are dropped, in mm.
const SLAM_MIN_RANGE_MM: i32 = 50;
/// At or beyond this, the ray clears free space and records no hit, in mm.
const SLAM_MAX_RANGE_MM: i32 = 8_000;

/// Robot pose in the plane.
#[derive(Clone, Copy, Default)]
pub struct Pose2D {
    /// East, mm.
    pub x_mm: i32,
    /// North, mm.
    pub y_mm: i32,
    /// 0 is north, 9000 is east, in centi-degrees.
    pub heading_cdeg: i32,
}

struct SlamState {
    /// Positive occupied, negative free, zero unknown.
    grid: [[i8; SLAM_GRID]; SLAM_GRID],
}

impl SlamState {
    const fn new() -> Self {
        SlamState {
            grid: [[0i8; SLAM_GRID]; SLAM_GRID],
        }
    }
}

static SLAM: SpinLock<SlamState> = SpinLock::new(SlamState::new());

/// Pose and the odometry sums behind it, published as one item.
/// A reader must not pair one update's x with another's y. Kept out of
/// the grid lock, which the ray caster holds for a whole scan.
#[derive(Clone, Copy)]
struct PoseState {
    pose: Pose2D,
    /// Accumulated odometry, mm.
    odo_x: i64,
    odo_y: i64,
}

const POSE_ZERO: PoseState = PoseState { pose: Pose2D { x_mm: 0, y_mm: 0, heading_cdeg: 0 }, odo_x: 0, odo_y: 0 };
static POSE: Log<PoseState, 1> = Log::new(POSE_ZERO);
/// Taken on the first update. The lock makes each read-modify-publish whole and masks preemption for it.
static POSE_TX: SpinLock<Option<Writer<'static, PoseState, 1>>> = SpinLock::new(None);

fn pose_update(f: impl FnOnce(PoseState) -> PoseState) {
    let mut tx = POSE_TX.lock();
    let w = tx.get_or_insert_with(|| POSE.writer().expect("SLAM: second pose writer"));
    w.publish(f(POSE.latest().1));
}
static SLAM_UPDATES: AtomicI32 = AtomicI32::new(0);

// Shared with the wind estimator so the two copies of the table cannot drift.
use crate::trig::{cos1000, sin1000};

/// `None` when `(x_mm, y_mm)` falls outside the grid.
fn world_to_cell(x_mm: i32, y_mm: i32) -> Option<(usize, usize)> {
    let half = SLAM_EXTENT_MM / 2;
    let xi = (x_mm + half) / SLAM_CELL_MM;
    let yi = (y_mm + half) / SLAM_CELL_MM;
    if xi < 0 || yi < 0 || xi >= SLAM_GRID as i32 || yi >= SLAM_GRID as i32 {
        return None;
    }
    Some((xi as usize, yi as usize))
}

fn update_cell(grid: &mut [[i8; SLAM_GRID]; SLAM_GRID], xi: usize, yi: usize, delta: i8) {
    let v = grid[xi][yi].saturating_add(delta);
    grid[xi][yi] = v.clamp(SLAM_L_MIN, SLAM_L_MAX);
}

fn bresenham(x0: i32, y0: i32, x1: i32, y1: i32, mut visit: impl FnMut(i32, i32)) {
    let dx = (x1 - x0).abs();
    let dy = -(y1 - y0).abs();
    let sx = if x0 < x1 { 1i32 } else { -1 };
    let sy = if y0 < y1 { 1i32 } else { -1 };
    let mut err = dx + dy;
    let mut x = x0;
    let mut y = y0;
    loop {
        visit(x, y);
        if x == x1 && y == y1 { break; }
        let e2 = 2 * err;
        if e2 >= dy { err += dy; x += sx; }
        if e2 <= dx { err += dx; y += sy; }
    }
}

/// Clear the grid, the pose, and the update count.
pub fn slam_reset() {
    let mut s = SLAM.lock();
    s.grid = [[0i8; SLAM_GRID]; SLAM_GRID];
    pose_update(|_| POSE_ZERO);
    SLAM_UPDATES.store(0, Ordering::Relaxed);
}

/// Integrate one odometry step.
///
/// `dist_mm` is signed, negative when reversing. `heading_cdeg` is 0 north, 9000 east.
pub fn slam_update_odometry(dist_mm: i32, heading_cdeg: i32) {
    let dx = dist_mm * cos1000(heading_cdeg) / 1_000;
    let dy = dist_mm * sin1000(heading_cdeg) / 1_000;
    pose_update(|p| {
        let (odo_x, odo_y) = (p.odo_x + dx as i64, p.odo_y + dy as i64);
        PoseState { pose: Pose2D { x_mm: odo_x as i32, y_mm: odo_y as i32, heading_cdeg }, odo_x, odo_y }
    });
}

/// Fold one scan into the grid.
///
/// `ranges` and `angles_cdeg` are paired beam by beam. Headings are
/// absolute, in centi-degrees. The beam count is capped at
/// `azos_flight_math::scan::SLAM_MAX_BEAMS` inside this function. Unlike
/// `nav`'s `Scan2D`, nothing in the signature bounds the caller, so the
/// cap has to be applied here. The number itself lives in
/// `azos_flight_math::scan`, where the host tests can see it.
pub fn slam_update_scan(ranges: &[u16], angles_cdeg: &[i32]) {
    let (ranges, angles_cdeg) = azos_flight_math::scan::cap_scan(ranges, angles_cdeg);
    let n = ranges.len();
    let pose = POSE.latest().1.pose;
    let mut s = SLAM.lock();
    let rx = pose.x_mm;
    let ry = pose.y_mm;

    for i in 0..n {
        let r = ranges[i] as i32;
        if r < SLAM_MIN_RANGE_MM { continue; }

        let angle = angles_cdeg[i];
        let (hit_valid, hit_x, hit_y) = if r < SLAM_MAX_RANGE_MM {
            let hx = rx + r * cos1000(angle) / 1_000;
            let hy = ry + r * sin1000(angle) / 1_000;
            (true, hx, hy)
        } else {
            (false, 0, 0)
        };

        let end_x = if hit_valid { hit_x } else {
            rx + SLAM_MAX_RANGE_MM * cos1000(angle) / 1_000
        };
        let end_y = if hit_valid { hit_y } else {
            ry + SLAM_MAX_RANGE_MM * sin1000(angle) / 1_000
        };

        let half = SLAM_EXTENT_MM / 2;
        let cx0 = (rx + half) / SLAM_CELL_MM;
        let cy0 = (ry + half) / SLAM_CELL_MM;
        let cx1 = (end_x + half) / SLAM_CELL_MM;
        let cy1 = (end_y + half) / SLAM_CELL_MM;

        // The walk skips the endpoint. A hit increments that cell below. A max-range ray leaves it alone.
        let hit_cx = if hit_valid { (hit_x + half) / SLAM_CELL_MM } else { cx1 };
        let hit_cy = if hit_valid { (hit_y + half) / SLAM_CELL_MM } else { cy1 };

        let grid = &mut s.grid;
        bresenham(cx0, cy0, cx1, cy1, |cx, cy| {
            if cx == hit_cx && cy == hit_cy { return; } // endpoint, not free space
            if cx < 0 || cy < 0 || cx >= SLAM_GRID as i32 || cy >= SLAM_GRID as i32 { return; }
            update_cell(grid, cx as usize, cy as usize, SLAM_L_FREE);
        });

        if hit_valid {
            if let Some((hxi, hyi)) = world_to_cell(hit_x, hit_y) {
                update_cell(&mut s.grid, hxi, hyi, SLAM_L_HIT);
            }
        }
    }

    SLAM_UPDATES.fetch_add(1, Ordering::Relaxed);
}

/// Log-odds at a world point. Positive is occupied, negative is free, zero is unknown or off the map.
pub fn slam_cell_logodds(x_mm: i32, y_mm: i32) -> i8 {
    match world_to_cell(x_mm, y_mm) {
        Some((xi, yi)) => SLAM.lock().grid[xi][yi],
        None           => 0,
    }
}

/// Log-odds above zero.
pub fn slam_is_occupied(x_mm: i32, y_mm: i32) -> bool {
    slam_cell_logodds(x_mm, y_mm) > 0
}

pub fn slam_pose() -> Pose2D { POSE.latest().1.pose }

/// `(cells, occupied, free)`.
pub fn slam_stats() -> (u32, u32, u32) {
    let s = SLAM.lock();
    let mut occ = 0u32;
    let mut free = 0u32;
    for row in &s.grid {
        for &v in row.iter() {
            if v > 0 { occ += 1; }
            else if v < 0 { free += 1; }
        }
    }
    ((SLAM_GRID * SLAM_GRID) as u32, occ, free)
}

pub fn slam_update_count() -> i32 { SLAM_UPDATES.load(Ordering::Relaxed) }
