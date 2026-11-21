// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RRT* over a 3D occupancy grid.
//!
//! Coordinates are millimetres, NED. X is north, Y is east, Z is negative
//! up. The tree, the grid, and the path are fixed buffers
//! (`PATH3D_MAX_NODES`, `PATH3D_GRID_SIZE` cubed, `PATH3D_MAX_PATH`).

use azos_sync::kmutex::Mutex;

/// Nodes in the tree. Static storage, no heap.
pub const PATH3D_MAX_NODES: usize = 512;
/// Waypoints written back to the caller.
pub const PATH3D_MAX_PATH:  usize = 64;
/// Voxels along one axis.
pub const PATH3D_GRID_SIZE: usize = 32;
/// Planning volume edge, mm. 100 m.
pub const PATH3D_VOLUME_MM: i32 = 100_000;
/// Edge of one voxel, mm.
pub const PATH3D_VOXEL_MM:  i32 = PATH3D_VOLUME_MM / PATH3D_GRID_SIZE as i32;
/// Longest extension in one iteration, mm. 3 m.
pub const PATH3D_STEP_MM:   i32 = 3_000;
/// Parent search and rewire radius, mm. 8 m.
pub const PATH3D_NEAR_MM:   i32 = 8_000;
/// Iteration cap. The node cap usually binds first.
pub const PATH3D_MAX_ITERS: u32 = 2_000;
/// Close enough to the goal to accept a node, mm. 2 m.
pub const PATH3D_GOAL_TOL:  i32 = 2_000;

/// A point in millimetres, NED.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Point3D {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl Point3D {
    /// Squared distance, mm². Fine for separations under about 46 km.
    pub fn dist_sq(&self, other: &Point3D) -> i64 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        dx as i64 * dx as i64 + dy as i64 * dy as i64 + dz as i64 * dz as i64
    }

    /// Distance in mm, via an integer square root.
    pub fn dist(&self, other: &Point3D) -> i32 {
        isqrt64(self.dist_sq(other)) as i32
    }
}

/// One RRT* tree node.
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
    /// Xorshift state for sampling the volume.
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

/// `Mutex`, not `SpinLock`. `path3d_plan` holds this across the whole search,
/// and a spinlock would run that hold with preemption disabled.
///
/// The loop stops at `PATH3D_MAX_NODES` (512). `PATH3D_MAX_ITERS` (2000)
/// rarely binds first. Each accepted node scans the existing nodes twice,
/// once to pick a parent and once to rewire, so the hold is Θ(N²). Every
/// iteration also walks the tree for a nearest neighbour, including samples
/// that never become nodes.
///
/// On the release RV64 build `is_free` stays a real call, about
/// `138 + 122×(steps+1)` instructions for a segment of `steps` samples.
/// Against the compile-time bounds that is a range. The floor is about 85M
/// instructions, near 55 ms at 1.5 GHz and 170 ms at 0.5 GHz if the hart
/// retires one instruction per cycle. The near-radius test usually fails,
/// so most of those iterations never call `is_free`, and the rewire
/// predicate usually fails too. That floor is just the linear scans. The
/// ceiling is about 2 billion instructions, near 1.3 s at 1.5 GHz and 4 s
/// at 0.5 GHz, when the tree stays dense enough that the near check keeps
/// succeeding. A short replan boxed in by obstacles does that.
///
/// One open-space plan takes 7,070 voxel samples with the near-radius
/// filter and 18,532 without, and the waypoints come back identical.
/// `tests/host/flight-tests` counts `IS_FREE_SAMPLES` because the path
/// itself cannot show the extra work. Nothing in the tree calls
/// `path3d_plan` yet, so nothing is starved today. A planner task sharing
/// a hart with a spinlock around this search would be, even at the floor.
///
/// Planning into a local and publishing under a short lock does not fit.
/// `Path3dState` is about 14.3 KB, 4 KB of grid plus 512 nodes at about
/// 20 bytes once padded, and the kernel stack has about 12 KB usable.
/// Fitting it means a second static scratch buffer and a swap protocol.
///
/// Unlocking between iterations would cap the worst case, not only make it
/// preemptible, but a reader must not observe the tree mid-plan.
/// `path3d_reset` zeroes `nodes` and `node_count` and there is no generation
/// count. A reset between two iterations leaves the stack-local
/// `nearest_idx` and `best_parent` aimed at nodes that have been
/// reinitialized. The array is fixed-size, so the indices stay in range,
/// but they no longer name the nodes the search thinks they name. Nothing
/// here would notice. An incremental plan needs that invariant first.
///
/// The mutex guard carries no preempt count, so a higher-priority task on
/// the same hart can run during the search. The search itself is no shorter.
///
/// Do not lock this from an interrupt handler. A LiDAR or depth ISR is the
/// obvious future caller of `path3d_mark_obstacle`, and `Mutex::lock` in
/// IRQ context is unsound. The owner check can see the interrupted task
/// and refuse to donate, and an IRQ must not yield. The lock is not
/// recursive either. `is_free` and `is_occupied` take the `&Path3dState`
/// they are handed instead of locking again.
///
/// No host test can tell this from a `SpinLock`. Both deref the same way
/// on one thread, and there is no scheduler on the host. `flight-sim` and
/// `flight-math-tests` run a single thread, so whether the holder's hart
/// is preemptible never shows up. Same gap as the untested guard on
/// `user_leaf_is_task_owned` in `crates/core/mm/src/vmm.rs`.
static PATH3D: Mutex<Path3dState> = Mutex::new(Path3dState::new());

/// Newton's method. This crate stays in integers.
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

/// Xorshift32. Good enough to scatter samples through the volume.
fn rng_next(seed: &mut u32) -> u32 {
    let mut x = *seed;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *seed = x;
    x
}

/// Voxel index for one world axis. Past the volume, the index sits on the edge.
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

/// Point at most `step_mm` from `a` toward `b`. `b` itself when it is already closer.
fn steer(a: &Point3D, b: &Point3D, step_mm: i32) -> Point3D {
    let d = a.dist(b);
    if d == 0 || d <= step_mm { return *b; }
    Point3D {
        x: a.x + (b.x - a.x) * step_mm / d,
        y: a.y + (b.y - a.y) * step_mm / d,
        z: a.z + (b.z - a.z) * step_mm / d,
    }
}

/// How many voxels `is_free` has sampled. Compiled out when
/// `target_os = "none"`, so the kernel does not pay for the counter.
///
/// The stride is fixed, so the cost tracks the length of the segment, not
/// the node count. A near-radius edge is 6 samples. The volume diagonal is
/// 111. Leaving the call count alone can still multiply the work by about
/// twenty, and the waypoints usually come back unchanged. The count is
/// what holds that cost to a budget.
#[cfg(not(target_os = "none"))]
pub static IS_FREE_SAMPLES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// True when the segment from `a` to `b` hits no occupied voxel.
/// The stride is half of `PATH3D_VOXEL_MM`.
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

/// Clear the grid, the tree, and (on host builds) the sample counter.
pub fn path3d_reset() {
    #[cfg(not(target_os = "none"))]
    IS_FREE_SAMPLES.store(0, core::sync::atomic::Ordering::Relaxed);
    let mut s = PATH3D.lock();
    s.grid = [0; GRID_WORDS];
    s.nodes = [RRTNODE_EMPTY; PATH3D_MAX_NODES];
    s.node_count = 0;
}

/// Mark the voxel under `(x, y, z)` occupied. Coordinates are millimetres.
pub fn path3d_mark_obstacle(x: i32, y: i32, z: i32) {
    let mut s = PATH3D.lock();
    let xi = world_to_voxel(x);
    let yi = world_to_voxel(y);
    let zi = world_to_voxel(z);
    let (word, bit) = voxel_index(xi, yi, zi);
    s.grid[word] |= bit;
}

/// Grow an RRT* from `start` toward `goal` and write the waypoints into `path_out`.
///
/// The return is how many waypoints were written. Zero means no node
/// landed inside `PATH3D_GOAL_TOL` before the node cap or the iteration cap.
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

        // Same radius as the parent search. Without it, `is_free` walks
        // edges out to the volume diagonal (about 111 samples instead of 6)
        // while the lock is held, and a rewired node 100 m away comes back
        // as a waypoint leg about 33 times `PATH3D_STEP_MM`.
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
