// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Waypoints, mission, occupancy grid, and obstacle avoidance. All arithmetic is integer.

use core::sync::atomic::{AtomicU8, Ordering};
use azos_channel::Channel;

pub static CH_OBSTACLES: Channel<ObstacleSet> = Channel::new(ObstacleSet::new());

pub static CH_PROXIMITY: Channel<ProximityData> = Channel::new(ProximityData::new());

#[derive(Clone, Copy)]
pub struct ProximityData {
    /// mm (0 = no sensor): front, right, rear, left, down, up.
    pub distances_mm: [u16; 6],
    pub count: u8,
}

impl ProximityData {
    pub const fn new() -> Self {
        ProximityData { distances_mm: [0; 6], count: 0 }
    }

    pub fn obstacle_within(&self, threshold_mm: u16) -> bool {
        for i in 0..self.count as usize {
            if i >= 6 { break; }
            if self.distances_mm[i] > 0 && self.distances_mm[i] < threshold_mm {
                return true;
            }
        }
        false
    }
}

pub const MAX_OBSTACLES: usize = 8;

#[derive(Clone, Copy)]
pub struct Obstacle {
    /// Positive is right.
    pub x_mm: i32,
    /// Positive is forward.
    pub y_mm: i32,
    pub radius_mm: u16,
    /// 0-100.
    pub confidence: u8,
    /// 0 = local sensor, 1 = server perception.
    pub source: u8,
}

impl Obstacle {
    pub const fn new() -> Self {
        Obstacle { x_mm: 0, y_mm: 0, radius_mm: 0, confidence: 0, source: 0 }
    }
}

#[derive(Clone, Copy)]
pub struct ObstacleSet {
    pub obstacles: [Obstacle; MAX_OBSTACLES],
    pub count: u8,
}

impl ObstacleSet {
    pub const fn new() -> Self {
        ObstacleSet {
            obstacles: [Obstacle::new(); MAX_OBSTACLES],
            count: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum WaypointAction {
    None,
    /// Seconds ×10, so 30 = 3.0s.
    Hover(u16),
    Land,
    RTL,
}

#[derive(Clone, Copy)]
pub struct Waypoint {
    pub lat_deg7: i32,
    pub lon_deg7: i32,
    /// Above MSL.
    pub alt_mm: i32,
    pub speed_cms: u16,
    pub action: WaypointAction,
}

impl Waypoint {
    pub const fn new() -> Self {
        Waypoint {
            lat_deg7: 0,
            lon_deg7: 0,
            alt_mm: 0,
            speed_cms: 100,
            action: WaypointAction::None,
        }
    }
}

pub const MISSION_MAX: usize = 32;

pub struct Mission {
    waypoints: [Waypoint; MISSION_MAX],
    count: u8,
    current: u8,
}

static MISSION_CURRENT: AtomicU8 = AtomicU8::new(0);

impl Mission {
    pub const fn new() -> Self {
        Mission {
            waypoints: [Waypoint::new(); MISSION_MAX],
            count: 0,
            current: 0,
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
        self.current = 0;
        MISSION_CURRENT.store(0, Ordering::Relaxed);
    }

    pub fn add_waypoint(&mut self, wp: Waypoint) -> bool {
        if self.count as usize >= MISSION_MAX { return false; }
        self.waypoints[self.count as usize] = wp;
        self.count += 1;
        true
    }

    pub fn current_waypoint(&self) -> Option<&Waypoint> {
        if self.current < self.count {
            Some(&self.waypoints[self.current as usize])
        } else {
            None
        }
    }

    pub fn advance(&mut self) -> bool {
        if self.current + 1 < self.count {
            self.current += 1;
            MISSION_CURRENT.store(self.current, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub fn len(&self) -> u8 { self.count }

    pub fn current_index(&self) -> u8 { self.current }

    pub fn get_waypoint(&self, idx: usize) -> Option<Waypoint> {
        if idx < self.count as usize { Some(self.waypoints[idx]) } else { None }
    }
}

const ARRIVAL_THRESHOLD_MM: i32 = 2000;

pub fn nav_update(
    current: &azos_gps::GpsPosition,
    target: &Waypoint,
) -> (azos_flight::FlightTarget, bool) {
    let dlat = target.lat_deg7 - current.lat_deg7;
    let dlon = target.lon_deg7 - current.lon_deg7;

    // 1 deg7 ≈ 11.11 mm of latitude. Longitude is not scaled by latitude.
    let dy_mm = (dlat as i64 * 11) as i32;
    let dx_mm = (dlon as i64 * 11) as i32;

    let dist_sq = dx_mm as i64 * dx_mm as i64 + dy_mm as i64 * dy_mm as i64;
    let dist_mm = isqrt(dist_sq as u64) as i32;

    if dist_mm < ARRIVAL_THRESHOLD_MM {
        return (azos_flight::FlightTarget {
            roll_cdeg: 0,
            pitch_cdeg: 0,
            yaw_rate_mdps: 0,
            throttle: 400, // hover throttle
            alt_mm: target.alt_mm,
        }, true);
    }

    let bearing_cdeg = atan2_cdeg(dx_mm, dy_mm);

    let current_hdg = current.course_cdeg as i32;
    let mut hdg_error = bearing_cdeg - current_hdg;
    if hdg_error > 18000 { hdg_error -= 36000; }
    if hdg_error < -18000 { hdg_error += 36000; }

    let roll_cdeg = if hdg_error > 3000 { 3000 }
                    else if hdg_error < -3000 { -3000 }
                    else { hdg_error };

    let pitch_cdeg = if dist_mm > 10000 { -1500 }
                     else { -(dist_mm * 1500 / 10000) };

    let alt_error = target.alt_mm - current.alt_mm;
    let throttle_adj = if alt_error > 1000 { 100 }
                       else if alt_error < -1000 { -100 }
                       else { 0 };
    let throttle = (400 + throttle_adj) as u16; // hover ≈ 400

    (azos_flight::FlightTarget {
        roll_cdeg,
        pitch_cdeg,
        yaw_rate_mdps: 0,
        throttle,
        alt_mm: target.alt_mm,
    }, false)
}

pub const GRID_SIZE: usize = 100;
pub const CELL_SIZE_MM: u32 = 100;

/// 0 = free, 255 = occupied, 1-254 = probability. The centre cell is the robot.
pub struct OccupancyGrid {
    cells: [u8; GRID_SIZE * GRID_SIZE],
}

impl OccupancyGrid {
    pub const fn new() -> Self {
        OccupancyGrid {
            cells: [0u8; GRID_SIZE * GRID_SIZE],
        }
    }

    pub fn clear(&mut self) {
        for c in self.cells.iter_mut() { *c = 0; }
    }

    pub fn get(&self, x: usize, y: usize) -> u8 {
        if x >= GRID_SIZE || y >= GRID_SIZE { return 255; }
        self.cells[y * GRID_SIZE + x]
    }

    pub fn set(&mut self, x: usize, y: usize, val: u8) {
        if x >= GRID_SIZE || y >= GRID_SIZE { return; }
        self.cells[y * GRID_SIZE + x] = val;
    }

    pub fn mark_obstacle(&mut self, dx_mm: i32, dy_mm: i32, radius_mm: u16) {
        let cx = (GRID_SIZE / 2) as i32 + dx_mm / CELL_SIZE_MM as i32;
        let cy = (GRID_SIZE / 2) as i32 + dy_mm / CELL_SIZE_MM as i32;
        let r = (radius_mm as i32 / CELL_SIZE_MM as i32).max(1);

        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r * r {
                    let gx = (cx + dx) as usize;
                    let gy = (cy + dy) as usize;
                    self.set(gx, gy, 255);
                }
            }
        }
    }

    pub fn occupied_count(&self) -> u32 {
        let mut count = 0u32;
        for &c in self.cells.iter() {
            if c > 127 { count += 1; }
        }
        count
    }

    pub fn path_clear(&self, dx_mm: i32, dy_mm: i32) -> bool {
        let cx = (GRID_SIZE / 2) as i32;
        let cy = (GRID_SIZE / 2) as i32;
        let tx = cx + dx_mm / CELL_SIZE_MM as i32;
        let ty = cy + dy_mm / CELL_SIZE_MM as i32;

        // Bresenham.
        let mut x = cx;
        let mut y = cy;
        let adx = (tx - cx).unsigned_abs() as i32;
        let ady = (ty - cy).unsigned_abs() as i32;
        let sx: i32 = if cx < tx { 1 } else { -1 };
        let sy: i32 = if cy < ty { 1 } else { -1 };
        let mut err = adx - ady;

        loop {
            if self.get(x as usize, y as usize) > 127 {
                return false;
            }
            if x == tx && y == ty { break; }
            let e2 = 2 * err;
            if e2 > -ady { err -= ady; x += sx; }
            if e2 < adx  { err += adx; y += sy; }
        }
        true
    }
}

fn isqrt(n: u64) -> u64 {
    if n == 0 { return 0; }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Centidegrees, 0 = north (+Y), clockwise. Math atan2 is 0 = east.
fn atan2_cdeg(x: i32, y: i32) -> i32 {
    if x == 0 && y == 0 { return 0; }

    let math_angle = math_atan2_cdeg(y, x); // (y, x): math atan2 is 0 = east
    let mut bearing = 9000 - math_angle;
    if bearing < 0 { bearing += 36000; }
    if bearing >= 36000 { bearing -= 36000; }
    bearing
}

/// Centidegrees, -18000..+18000, 0 = east.
fn math_atan2_cdeg(y: i32, x: i32) -> i32 {
    if x == 0 && y == 0 { return 0; }

    let abs_y = (y as i64).unsigned_abs().max(1) as i64;
    let abs_x = (x as i64).unsigned_abs() as i64;

    let (ratio_num, ratio_den) = if abs_x >= abs_y {
        (abs_y, abs_x)
    } else {
        (abs_x, abs_y)
    };

    let r_1000 = (ratio_num * 1000 / ratio_den) as i32;
    let r2 = r_1000 as i64 * r_1000 as i64 / 1000;
    let numer = r_1000 as i64 * 4500;
    let denom = 1000 + 280 * r2 / 1000;
    let atan_cdeg = if denom == 0 { 4500 } else { (numer / denom) as i32 };

    let angle = if abs_x >= abs_y { atan_cdeg } else { 9000 - atan_cdeg };

    if x >= 0 && y >= 0 { angle }
    else if x < 0 && y >= 0 { 18000 - angle }
    else if x < 0 && y < 0 { -(18000 - angle) }
    else { -angle }
}

pub const SCAN_MAX_POINTS: usize = 360;

const ICP_MAX_ITER: usize = 20;

const ICP_CONVERGENCE_MM2: i64 = 25; // 5mm

#[derive(Clone, Copy, Default)]
pub struct Point2D {
    pub x: i32,
    pub y: i32,
}

pub struct Scan2D {
    pub points: [Point2D; SCAN_MAX_POINTS],
    pub count: u16,
}

impl Scan2D {
    pub const fn new() -> Self {
        Self {
            points: [Point2D { x: 0, y: 0 }; SCAN_MAX_POINTS],
            count: 0,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct ScanMatchResult {
    pub dx_mm: i32,
    pub dy_mm: i32,
    pub dtheta_cdeg: i32,
    pub converged: bool,
    pub mean_error_mm2: i64,
}

/// Translation only. `dtheta_cdeg` stays 0.
pub fn scan_match_icp(reference: &Scan2D, current: &Scan2D) -> ScanMatchResult {
    let ref_count = reference.count as usize;
    let cur_count = current.count as usize;
    if ref_count < 2 || cur_count < 2 {
        return ScanMatchResult::default();
    }

    let mut tx: i32 = 0;
    let mut ty: i32 = 0;
    let mut mean_err: i64 = i64::MAX;

    for _iter in 0..ICP_MAX_ITER {
        let mut sum_dx: i64 = 0;
        let mut sum_dy: i64 = 0;
        let mut sum_err: i64 = 0;
        let mut matches: u32 = 0;

        for i in 0..cur_count.min(SCAN_MAX_POINTS) {
            let cx = current.points[i].x + tx;
            let cy = current.points[i].y + ty;

            let mut best_dist = i64::MAX;
            let mut best_rx: i32 = 0;
            let mut best_ry: i32 = 0;

            for j in 0..ref_count.min(SCAN_MAX_POINTS) {
                let dx = (reference.points[j].x - cx) as i64;
                let dy = (reference.points[j].y - cy) as i64;
                let dist = dx * dx + dy * dy;
                if dist < best_dist {
                    best_dist = dist;
                    best_rx = reference.points[j].x;
                    best_ry = reference.points[j].y;
                }
            }

            sum_dx += (best_rx - cx) as i64;
            sum_dy += (best_ry - cy) as i64;
            sum_err += best_dist;
            matches += 1;
        }

        if matches == 0 { break; }

        tx += (sum_dx / matches as i64) as i32;
        ty += (sum_dy / matches as i64) as i32;
        mean_err = sum_err / matches as i64;

        if mean_err < ICP_CONVERGENCE_MM2 {
            return ScanMatchResult {
                dx_mm: tx, dy_mm: ty,
                dtheta_cdeg: 0, // rotation not estimated
                converged: true,
                mean_error_mm2: mean_err,
            };
        }
    }

    ScanMatchResult {
        dx_mm: tx, dy_mm: ty,
        dtheta_cdeg: 0,
        converged: mean_err < ICP_CONVERGENCE_MM2 * 4, // relaxed threshold
        mean_error_mm2: mean_err,
    }
}

pub fn grid_update_from_scan(
    grid: &mut OccupancyGrid,
    robot_x: usize, robot_y: usize,
    scan: &Scan2D,
) {
    const LOG_ODDS_OCC: i16 = 20;
    const LOG_ODDS_FREE: i16 = -5;

    for i in 0..(scan.count as usize).min(SCAN_MAX_POINTS) {
        let p = &scan.points[i];
        let gx = robot_x as i32 + p.x / CELL_SIZE_MM as i32;
        let gy = robot_y as i32 + p.y / CELL_SIZE_MM as i32;

        if gx >= 0 && (gx as usize) < GRID_SIZE && gy >= 0 && (gy as usize) < GRID_SIZE {
            let cell = grid.get(gx as usize, gy as usize);
            let new_val = (cell as i16 + LOG_ODDS_OCC).clamp(0, 255) as u8;
            grid.set(gx as usize, gy as usize, new_val);
        }

        let dist_cells = isqrt(((p.x / CELL_SIZE_MM as i32).pow(2)
            + (p.y / CELL_SIZE_MM as i32).pow(2)) as u64) as i32;
        if dist_cells > 1 {
            for step in 1..dist_cells {
                let fx = robot_x as i32 + (p.x * step) / (dist_cells * CELL_SIZE_MM as i32);
                let fy = robot_y as i32 + (p.y * step) / (dist_cells * CELL_SIZE_MM as i32);
                if fx >= 0 && (fx as usize) < GRID_SIZE && fy >= 0 && (fy as usize) < GRID_SIZE {
                    let cell = grid.get(fx as usize, fy as usize);
                    let new_val = (cell as i16 + LOG_ODDS_FREE).clamp(0, 255) as u8;
                    grid.set(fx as usize, fy as usize, new_val);
                }
            }
        }
    }
}

pub fn nav_info() {
    let obs = CH_OBSTACLES.read();
    let prox = CH_PROXIMITY.read();

    azos_records::kconsoleln!("[NAV] Obstacles: {} detected (ch seq={})",
        obs.val.count, obs.seq);
    azos_records::kconsoleln!("[NAV] Proximity: {} sensors (ch seq={})",
        prox.val.count, prox.seq);

    if prox.val.count > 0 {
        let d = &prox.val.distances_mm;
        let labels = ["front", "right", "rear", "left", "down", "up"];
        for i in 0..prox.val.count as usize {
            if i >= 6 { break; }
            if d[i] > 0 {
                azos_records::kconsoleln!("[NAV]   {}: {} mm", labels[i], d[i]);
            }
        }
    }

    let wp_idx = MISSION_CURRENT.load(Ordering::Relaxed);
    azos_records::kconsoleln!("[NAV] Mission: waypoint {}", wp_idx);
}

pub const ASTAR_MAX_PATH: usize = 128;

const ASTAR_MAX_OPEN: usize = 512;

const COST_STRAIGHT: u16 = 10;
const COST_DIAGONAL: u16 = 14; // ~sqrt(2) × 10

const OBSTACLE_THRESHOLD: u8 = 127;

#[derive(Clone, Copy)]
struct AstarNode {
    x: u8,
    y: u8,
    g: u16,
    f: u16,
    parent: u16, // u16::MAX = no parent
    open: bool,
    closed: bool,
}

impl AstarNode {
    const fn empty() -> Self {
        Self { x: 0, y: 0, g: u16::MAX, f: u16::MAX, parent: u16::MAX, open: false, closed: false }
    }
}

pub struct AstarPath {
    pub points: [(u8, u8); ASTAR_MAX_PATH],
    pub len: usize,
}

impl AstarPath {
    const fn empty() -> Self {
        Self { points: [(0, 0); ASTAR_MAX_PATH], len: 0 }
    }
}

pub fn astar_plan(grid: &OccupancyGrid, sx: usize, sy: usize, gx: usize, gy: usize) -> Option<AstarPath> {
    if sx >= GRID_SIZE || sy >= GRID_SIZE || gx >= GRID_SIZE || gy >= GRID_SIZE {
        return None;
    }
    if grid.get(gx, gy) > OBSTACLE_THRESHOLD {
        return None;
    }

    let mut nodes = [AstarNode::empty(); ASTAR_MAX_OPEN];

    // `u16::MAX` is unvisited.
    let mut cell_node: [u16; GRID_SIZE * GRID_SIZE] = [u16::MAX; GRID_SIZE * GRID_SIZE];

    let start_h = heuristic(sx, sy, gx, gy);
    nodes[0] = AstarNode { x: sx as u8, y: sy as u8, g: 0, f: start_h, parent: u16::MAX, open: true, closed: false };
    cell_node[sy * GRID_SIZE + sx] = 0;
    let mut node_count: usize = 1;

    // First four are cardinal. `di < 4` uses `COST_STRAIGHT`.
    const DIRS: [(i8, i8); 8] = [
        (0, -1), (1, 0), (0, 1), (-1, 0),
        (1, -1), (1, 1), (-1, 1), (-1, -1),
    ];

    loop {
        let mut best_idx: usize = usize::MAX;
        let mut best_f: u16 = u16::MAX;
        for i in 0..node_count {
            if nodes[i].open && nodes[i].f < best_f {
                best_f = nodes[i].f;
                best_idx = i;
            }
        }
        if best_idx == usize::MAX {
            return None;
        }

        let current = nodes[best_idx];
        nodes[best_idx].open = false;
        nodes[best_idx].closed = true;

        if current.x as usize == gx && current.y as usize == gy {
            return Some(reconstruct_path(&nodes, best_idx));
        }

        for (di, &(dx, dy)) in DIRS.iter().enumerate() {
            let nx = current.x as i16 + dx as i16;
            let ny = current.y as i16 + dy as i16;
            if nx < 0 || ny < 0 || nx >= GRID_SIZE as i16 || ny >= GRID_SIZE as i16 {
                continue;
            }
            let nx = nx as usize;
            let ny = ny as usize;

            if grid.get(nx, ny) > OBSTACLE_THRESHOLD {
                continue;
            }

            let move_cost = if di < 4 { COST_STRAIGHT } else { COST_DIAGONAL };
            let new_g = current.g.saturating_add(move_cost);

            let cell_idx = ny * GRID_SIZE + nx;
            let existing = cell_node[cell_idx];

            if existing != u16::MAX {
                let node = &mut nodes[existing as usize];
                if node.closed { continue; }
                if new_g < node.g {
                    node.g = new_g;
                    node.f = new_g + heuristic(nx, ny, gx, gy);
                    node.parent = best_idx as u16;
                    node.open = true;
                }
            } else {
                if node_count >= ASTAR_MAX_OPEN {
                    return None;
                }
                let h = heuristic(nx, ny, gx, gy);
                nodes[node_count] = AstarNode {
                    x: nx as u8, y: ny as u8,
                    g: new_g, f: new_g + h,
                    parent: best_idx as u16,
                    open: true, closed: false,
                };
                cell_node[cell_idx] = node_count as u16;
                node_count += 1;
            }
        }
    }
}

fn heuristic(x1: usize, y1: usize, x2: usize, y2: usize) -> u16 {
    let dx = if x1 > x2 { x1 - x2 } else { x2 - x1 };
    let dy = if y1 > y2 { y1 - y2 } else { y2 - y1 };
    ((dx + dy) as u16) * COST_STRAIGHT
}

fn reconstruct_path(nodes: &[AstarNode; ASTAR_MAX_OPEN], goal_idx: usize) -> AstarPath {
    let mut path = AstarPath::empty();

    let mut stack = [(0u8, 0u8); ASTAR_MAX_PATH];
    let mut stack_len = 0;
    let mut idx = goal_idx;

    while idx != usize::MAX && stack_len < ASTAR_MAX_PATH {
        let node = &nodes[idx];
        stack[stack_len] = (node.x, node.y);
        stack_len += 1;
        idx = if node.parent == u16::MAX { usize::MAX } else { node.parent as usize };
    }

    for i in 0..stack_len {
        path.points[i] = stack[stack_len - 1 - i];
    }
    path.len = stack_len;
    path
}

// Next mission legs, so a completed waypoint can start before the companion replies. A miss costs one heading change.

use azos_sync::SpinLock;

pub const SPEC_WP_CACHE_SIZE: usize = 4;

/// 0-255. 255 is certain.
pub const SPEC_CONFIDENCE_HIGH:   u8 = 200;
pub const SPEC_CONFIDENCE_MEDIUM: u8 = 128;
pub const SPEC_CONFIDENCE_LOW:    u8 = 64;

#[derive(Clone, Copy)]
pub struct SpecWaypoint {
    pub wp: Waypoint,
    pub confidence: u8,
    pub valid: bool,
}

impl SpecWaypoint {
    pub const fn empty() -> Self {
        SpecWaypoint {
            wp: Waypoint::new(),
            confidence: 0,
            valid: false,
        }
    }
}

struct SpecCache {
    candidates: [SpecWaypoint; SPEC_WP_CACHE_SIZE],
    count: usize,
    hits: u32,
    misses: u32,
}

impl SpecCache {
    const fn new() -> Self {
        SpecCache {
            candidates: [SpecWaypoint::empty(); SPEC_WP_CACHE_SIZE],
            count: 0,
            hits: 0,
            misses: 0,
        }
    }
}

static SPEC_CACHE: SpinLock<SpecCache> = SpinLock::new(SpecCache::new());

pub fn spec_wp_prefill(mission: &Mission) {
    let mut cache = SPEC_CACHE.lock();
    cache.count = 0;

    let current = mission.current_index() as usize;
    let total   = mission.len() as usize;

    let fill = (SPEC_WP_CACHE_SIZE).min(total.saturating_sub(current + 1));
    for i in 0..fill {
        let wp_idx = current + 1 + i;
        if wp_idx >= total { break; }
        let confidence = if i == 0 {
            SPEC_CONFIDENCE_HIGH
        } else if i == 1 {
            SPEC_CONFIDENCE_MEDIUM
        } else {
            SPEC_CONFIDENCE_LOW
        };
        if let Some(wp) = mission.get_waypoint(wp_idx) {
            cache.candidates[i] = SpecWaypoint {
                wp,
                confidence,
                valid: true,
            };
        }
        cache.count += 1;
    }
}

pub fn spec_wp_top() -> Option<Waypoint> {
    let cache = SPEC_CACHE.lock();
    if cache.count == 0 { return None; }
    let mut best_idx = 0;
    let mut best_conf = 0u8;
    for i in 0..cache.count {
        if cache.candidates[i].valid && cache.candidates[i].confidence > best_conf {
            best_conf = cache.candidates[i].confidence;
            best_idx = i;
        }
    }
    if cache.candidates[best_idx].valid {
        Some(cache.candidates[best_idx].wp)
    } else {
        None
    }
}

pub fn spec_wp_hit() {
    SPEC_CACHE.lock().hits += 1;
}

pub fn spec_wp_miss() {
    let mut cache = SPEC_CACHE.lock();
    cache.misses += 1;
    for c in cache.candidates.iter_mut() { *c = SpecWaypoint::empty(); }
    cache.count = 0;
}

pub fn spec_wp_push(wp: Waypoint, confidence: u8) -> bool {
    let mut cache = SPEC_CACHE.lock();
    if cache.count >= SPEC_WP_CACHE_SIZE { return false; }
    let idx = cache.count;
    cache.candidates[idx] = SpecWaypoint { wp, confidence, valid: true };
    cache.count += 1;
    true
}

pub fn spec_wp_stats() -> (u32, u32) {
    let cache = SPEC_CACHE.lock();
    (cache.hits, cache.misses)
}
