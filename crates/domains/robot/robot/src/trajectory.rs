// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_sync::SpinLock;

pub const TRAJ_CAP: usize = 256;

/// What the inference service reported for the `Infer` `Done` (`azos_devif::infer::Done`). All zero when no verdict decided the command (ML off, or the call produced none and L1 held STOP).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ModelRecord {
    /// `azos_devif::infer::model_ref` of the bundle that ran.
    pub model_hash: u64,
    pub variant_id: u32,
    /// Backend it ran on (`azos_ml::bundle::BACKEND_*`).
    pub backend: u32,
}

impl ModelRecord {
    pub const NONE: ModelRecord = ModelRecord { model_hash: 0, variant_id: 0, backend: 0 };
}

#[derive(Copy, Clone)]
pub struct TrajPoint {
    /// CLINT time in milliseconds.
    pub timestamp_ms: u64,
    /// Left motor speed (−100 .. 100).
    pub speed_l:      i32,
    /// Right motor speed (−100 .. 100).
    pub speed_r:      i32,
    /// ML class (0 = forward, 1 = right, 2 = stop).
    pub ml_class:     u8,
    pub model:        ModelRecord,
    /// Total path length in mm.
    pub dist_mm:      i64,
    /// Cumulative heading change in centidegrees.
    pub heading_cdeg: i64,
}

const ZERO_POINT: TrajPoint = TrajPoint {
    timestamp_ms: 0, speed_l: 0, speed_r: 0,
    ml_class: 0, model: ModelRecord::NONE, dist_mm: 0, heading_cdeg: 0,
};

struct TrajBuf {
    buf:   [TrajPoint; TRAJ_CAP],
    head:  usize,
    count: usize,
}

impl TrajBuf {
    const fn new() -> Self {
        Self { buf: [ZERO_POINT; TRAJ_CAP], head: 0, count: 0 }
    }
}

static TRAJ: SpinLock<TrajBuf> = SpinLock::new(TrajBuf::new());

/// A full ring overwrites the oldest point.
pub fn traj_record(ts_ms: u64, speed_l: i32, speed_r: i32,
                   ml_class: u8, model: ModelRecord, dist_mm: i64, heading_cdeg: i64) {
    let mut g = TRAJ.lock();
    let idx = (g.head + g.count) % TRAJ_CAP;
    g.buf[idx] = TrajPoint { timestamp_ms: ts_ms, speed_l, speed_r,
                              ml_class, model, dist_mm, heading_cdeg };
    if g.count < TRAJ_CAP {
        g.count += 1;
    } else {
        g.head = (g.head + 1) % TRAJ_CAP;
    }
}

pub fn traj_len() -> usize {
    TRAJ.lock().count
}

/// Point at `pos` (0 = oldest), or `None` if `pos >= traj_len()`.
pub fn traj_get(pos: usize) -> Option<TrajPoint> {
    let g = TRAJ.lock();
    if pos >= g.count { return None; }
    Some(g.buf[(g.head + pos) % TRAJ_CAP])
}

pub fn traj_reset() {
    let mut g = TRAJ.lock();
    g.head  = 0;
    g.count = 0;
}
