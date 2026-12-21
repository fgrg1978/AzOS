// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RRT* over a 3D occupancy grid. Coordinates are millimetres, NED: X north, Y east, Z negative-up.

use azos_sync::kmutex::Mutex;

pub const PATH3D_MAX_NODES: usize = 512;
pub const PATH3D_MAX_PATH:  usize = 64;
pub const PATH3D_GRID_SIZE: usize = 32;
pub const PATH3D_VOLUME_MM: i32 = 100_000;
pub const PATH3D_VOXEL_MM:  i32 = PATH3D_VOLUME_MM / PATH3D_GRID_SIZE as i32;
pub const PATH3D_STEP_MM:   i32 = 3_000;
/// Parent search and rewire radius, mm.
pub const PATH3D_NEAR_MM:   i32 = 8_000;
/// The node cap usually binds first.
pub const PATH3D_MAX_ITERS: u32 = 2_000;
pub const PATH3D_GOAL_TOL:  i32 = 2_000;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Point3D {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl Point3D {
    /// mm². Fine for separations under about 46 km.
    pub fn dist_sq(&self, other: &Point3D) -> i64 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        dx as i64 * dx as i64 + dy as i64 * dy as i64 + dz as i64 * dz as i64
    }

    pub fn dist(&self, other: &Point3D) -> i32 {
        isqrt64(self.dist_sq(other)) as i32
    }
}

#[derive(Clone, Copy)]
struct RrtNode {
    pos:    Point3D,
    parent: u16,         // u16::MAX is the root
    cost:   i32,         // cost from the root, mm
}

const RRTNODE_EMPTY: RrtNode = RrtNode {
    pos: Point3D { x: 0, y: 0, z: 0 },
    parent: u16::MAX,
    cost: 0,
};

/// One bit per voxel, packed into `u32` words. 32³ voxels is 1024 words, 4 KiB.
const GRID_WORDS: usize = PATH3D_GRID_SIZE * PATH3D_GRID_SIZE * PATH3D_GRID_SIZE / 32;

struct Path3dState {
    grid:      [u32; GRID_WORDS],
    nodes:     [RrtNode; PATH3D_MAX_NODES],
    node_count: u16,
    rng:       u32,
}

impl Path3dState {
    const fn new() -> Self {
        Path3dState {
            grid: [0; GRID_WORDS],
            nodes: [RRTNODE_EMPTY; PATH3D_MAX_NODES],
            node_count: 0,
            rng: 0xDEAD_BEEF,
        }
    }
}

/// `Mutex`, not `SpinLock`. `path3d_plan` holds this for the whole search; a spinlock would do that with preemption disabled.
/// Not recursive, and `Mutex::lock` from an IRQ is unsound, so `is_free` and `is_occupied` take the `&Path3dState` already held.
/// Do not drop it between iterations. `path3d_reset` zeroes `nodes` with no generation count, so a stale index would name the wrong node.
/// `Path3dState` is about 14.3 KB against about 12 KB of usable kernel stack, so the search cannot run in a local and publish under a short lock.
static PATH3D: Mutex<Path3dState> = Mutex::new(Path3dState::new());

/// Newton's method. No float sqrt in this crate.
fn isqrt64(n: i64) -> i64 {
    if n <= 0 { return 0; }
    let mut x = n;
    let mut x1 = (x + 1) / 2;
    while x1 < x {
        x = x1;
        x1 = (x + n / x) / 2;
    }
    x
}

fn rng_next(seed: &mut u32) -> u32 {
    let mut x = *seed;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *seed = x;
    x
}

fn world_to_voxel(v: i32) -> usize {
    let idx = (v + PATH3D_VOLUME_MM / 2) / PATH3D_VOXEL_MM;
    idx.clamp(0, PATH3D_GRID_SIZE as i32 - 1) as usize
}

fn voxel_index(x: usize, y: usize, z: usize) -> (usize, u32) {
    let flat = x * PATH3D_GRID_SIZE * PATH3D_GRID_SIZE + y * PATH3D_GRID_SIZE + z;
    (flat / 32, 1u32 << (flat % 32))
}

fn is_occupied(state: &Path3dState, pt: &Point3D) -> bool {
    let xi = world_to_voxel(pt.x);
    let yi = world_to_voxel(pt.y);
    let zi = world_to_voxel(pt.z);
    let (word, bit) = voxel_index(xi, yi, zi);
    state.grid[word] & bit != 0
}

fn steer(a: &Point3D, b: &Point3D, step_mm: i32) -> Point3D {
    let d = a.dist(b);
    if d == 0 || d <= step_mm { return *b; }
    Point3D {
        x: a.x + (b.x - a.x) * step_mm / d,
        y: a.y + (b.y - a.y) * step_mm / d,
        z: a.z + (b.z - a.z) * step_mm / d,
    }
}

/// Voxels `is_free` has sampled. Compiled out for `target_os = "none"`, so the kernel does not pay for the counter.
#[cfg(not(target_os = "none"))]
pub static IS_FREE_SAMPLES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

fn is_free(state: &Path3dState, a: &Point3D, b: &Point3D) -> bool {
    let d = a.dist(b);
    if d == 0 { return true; }
    let steps = (d / (PATH3D_VOXEL_MM / 2)).max(1);
    #[cfg(not(target_os = "none"))]
    IS_FREE_SAMPLES.fetch_add(steps as u64 + 1, core::sync::atomic::Ordering::Relaxed);
    for i in 0..=steps {
        let pt = Point3D {
            x: a.x + (b.x - a.x) * i / steps,
            y: a.y + (b.y - a.y) * i / steps,
            z: a.z + (b.z - a.z) * i / steps,
        };
        if is_occupied(state, &pt) { return false; }
    }
    true
}

pub fn path3d_reset() {
    #[cfg(not(target_os = "none"))]
    IS_FREE_SAMPLES.store(0, core::sync::atomic::Ordering::Relaxed);
    let mut s = PATH3D.lock();
    s.grid = [0; GRID_WORDS];
    s.nodes = [RRTNODE_EMPTY; PATH3D_MAX_NODES];
    s.node_count = 0;
}

pub fn path3d_mark_obstacle(x: i32, y: i32, z: i32) {
    let mut s = PATH3D.lock();
    let xi = world_to_voxel(x);
    let yi = world_to_voxel(y);
    let zi = world_to_voxel(z);
    let (word, bit) = voxel_index(xi, yi, zi);
    s.grid[word] |= bit;
}

/// Waypoints written into `path_out`. Zero means no node landed inside `PATH3D_GOAL_TOL` before the node cap or the iteration cap.
pub fn path3d_plan(start: &Point3D, goal: &Point3D, path_out: &mut [Point3D]) -> usize {
    let mut s = PATH3D.lock();
    s.nodes[0] = RrtNode { pos: *start, parent: u16::MAX, cost: 0 };
    s.node_count = 1;

    let mut goal_node: Option<u16> = None;

    for _ in 0..PATH3D_MAX_ITERS {
        if s.node_count as usize >= PATH3D_MAX_NODES { break; }

        // One sample in ten is the goal. The rest are uniform in the volume.
        let rand = rng_next(&mut s.rng);
        let q_rand = if rand % 10 == 0 {
            *goal
        } else {
            Point3D {
                x: (rand as i32 % PATH3D_VOLUME_MM) - PATH3D_VOLUME_MM / 2,
                y: ((rng_next(&mut s.rng) as i32) % PATH3D_VOLUME_MM) - PATH3D_VOLUME_MM / 2,
                z: ((rng_next(&mut s.rng) as i32) % PATH3D_VOLUME_MM) - PATH3D_VOLUME_MM / 2,
            }
        };

        let mut nearest_idx = 0u16;
        let mut nearest_dist = i64::MAX;
        for i in 0..s.node_count as usize {
            let d = s.nodes[i].pos.dist_sq(&q_rand);
            if d < nearest_dist { nearest_dist = d; nearest_idx = i as u16; }
        }

        let q_new = steer(&s.nodes[nearest_idx as usize].pos, &q_rand, PATH3D_STEP_MM);

        if !is_free(&s, &s.nodes[nearest_idx as usize].pos, &q_new) { continue; }

        let new_cost_base = s.nodes[nearest_idx as usize].cost
            + s.nodes[nearest_idx as usize].pos.dist(&q_new);

        let mut best_parent = nearest_idx;
        let mut best_cost   = new_cost_base;
        for i in 0..s.node_count as usize {
            if s.nodes[i].pos.dist(&q_new) > PATH3D_NEAR_MM { continue; }
            if !is_free(&s, &s.nodes[i].pos, &q_new) { continue; }
            let c = s.nodes[i].cost + s.nodes[i].pos.dist(&q_new);
            if c < best_cost { best_cost = c; best_parent = i as u16; }
        }

        let new_idx = s.node_count;
        s.nodes[new_idx as usize] = RrtNode { pos: q_new, parent: best_parent, cost: best_cost };
        s.node_count += 1;

        // Same radius as the parent search. Without it, `is_free` walks to the volume diagonal (about 111 samples instead of 6) while the lock is held, and a rewired node 100 m away comes back as a leg about 33× `PATH3D_STEP_MM`.
        for i in 0..new_idx as usize {
            let d = s.nodes[i].pos.dist(&q_new);
            if d > PATH3D_NEAR_MM { continue; }
            let c = best_cost + d;
            if c < s.nodes[i].cost && is_free(&s, &q_new, &s.nodes[i].pos) {
                s.nodes[i].parent = new_idx;
                s.nodes[i].cost   = c;
            }
        }

        if q_new.dist(goal) <= PATH3D_GOAL_TOL {
            match goal_node {
                None    => goal_node = Some(new_idx),
                Some(g) => {
                    if best_cost < s.nodes[g as usize].cost {
                        goal_node = Some(new_idx);
                    }
                }
            }
        }
    }

    let goal_idx = match goal_node { Some(g) => g, None => return 0 };

    let mut path_rev = [Point3D::default(); PATH3D_MAX_PATH];
    let mut path_len = 0usize;
    let mut idx = goal_idx;
    loop {
        if path_len >= PATH3D_MAX_PATH { break; }
        path_rev[path_len] = s.nodes[idx as usize].pos;
        path_len += 1;
        let parent = s.nodes[idx as usize].parent;
        if parent == u16::MAX { break; }
        idx = parent;
    }

    let out_len = path_len.min(path_out.len());
    for i in 0..out_len {
        path_out[i] = path_rev[path_len - 1 - i];
    }
    out_len
}
