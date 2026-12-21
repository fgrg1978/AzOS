// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// HC-SR04 (ultrasonic) and VL53L0X (time of flight).
/// Under QEMU (`azos_drv_base::ON_QEMU`) the distances are simulated.
/// No board driver yet (GPIO trigger and echo timing, or I2C for the VL53L0X),
/// so on hardware `us_init` and `tof_init` refuse and record `Rule::Rangefinder`.
/// A read is `None`, never a simulated distance. Obstacle avoidance and the
/// REFLEX daemon then run with no rangefinder, and the daemon refuses to start.

use azos_decision::{Rule, Verdict};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

fn record_refusal(kind: u32, asked: u8, max: usize) {
    if !cfg!(feature = "rangefinder-record-canary") {
        azos_decision::record(Rule::Rangefinder, Verdict::Refuse, kind, [asked as u64, max as u64, 0]);
    }
}


/// Upper bound on ultrasonic sensors.
pub const US_MAX: usize = 4;

static US_READY: AtomicBool = AtomicBool::new(false);
static US_COUNT: AtomicU8 = AtomicU8::new(0);

/// Simulated range in millimetres, one slot per sensor.
static US_DIST: [AtomicU16; US_MAX] = [
    AtomicU16::new(1500),  // front
    AtomicU16::new(800),   // right
    AtomicU16::new(2000),  // rear
    AtomicU16::new(800),   // left
];

/// `count` sensors, clamped to [`US_MAX`].
/// No board driver, so on hardware this returns `false`, leaves the sensors
/// unready, and records `Rule::Rangefinder`.
pub fn us_init(count: u8) -> bool {
    if !azos_drv_base::ON_QEMU {
        azos_records::kwarn!("[RANGE] Ultrasonic: no driver for this board: not initialized, no simulated distances served");
        record_refusal(0, count, US_MAX);
        return false;
    }
    let count = if count > US_MAX as u8 { US_MAX as u8 } else { count };
    US_COUNT.store(count, Ordering::Relaxed);
    US_READY.store(true, Ordering::Release);
    azos_records::kprintln!("[RANGE] Ultrasonic: {} sensors initialized (simulated)", count);
    true
}

/// Distance in millimetres. An HC-SR04 reports 20–4000 mm; the stored value is not clamped.
pub fn us_read_mm(index: u8) -> Option<u32> {
    if !US_READY.load(Ordering::Acquire) { return None; }
    let idx = index as usize;
    if idx >= US_COUNT.load(Ordering::Relaxed) as usize { return None; }
    Some(US_DIST[idx].load(Ordering::Relaxed) as u32)
}

/// Plant a simulated distance. Test hook.
pub fn us_set_distance(index: u8, mm: u16) {
    let idx = index as usize;
    if idx < US_MAX {
        US_DIST[idx].store(mm, Ordering::Relaxed);
    }
}

/// Sensors accepted by the last successful [`us_init`].
pub fn us_count() -> u8 {
    US_COUNT.load(Ordering::Relaxed)
}


/// Upper bound on time-of-flight sensors.
pub const TOF_MAX: usize = 2;

static TOF_READY: AtomicBool = AtomicBool::new(false);
static TOF_COUNT: AtomicU8 = AtomicU8::new(0);

/// Simulated time-of-flight range in millimetres.
static TOF_DIST: [AtomicU16; TOF_MAX] = [
    AtomicU16::new(1200),  // down, altitude
    AtomicU16::new(3000),  // forward
];

/// VL53L0X address out of reset.
pub const VL53L0X_ADDR: u8 = 0x29;

/// `count` sensors, clamped to [`TOF_MAX`].
/// Same hardware refusal as [`us_init`].
pub fn tof_init(count: u8) -> bool {
    if !azos_drv_base::ON_QEMU {
        azos_records::kwarn!("[RANGE] ToF VL53L0X: no driver for this board: not initialized, no simulated distances served");
        record_refusal(1, count, TOF_MAX);
        return false;
    }
    let count = if count > TOF_MAX as u8 { TOF_MAX as u8 } else { count };
    TOF_COUNT.store(count, Ordering::Relaxed);
    TOF_READY.store(true, Ordering::Release);
    azos_records::kprintln!("[RANGE] ToF VL53L0X: {} sensors initialized (simulated)", count);
    true
}

/// Distance in millimetres. A VL53L0X reports 0–2000 mm; the stored value is not clamped.
pub fn tof_read_mm(index: u8) -> Option<u16> {
    if !TOF_READY.load(Ordering::Acquire) { return None; }
    let idx = index as usize;
    if idx >= TOF_COUNT.load(Ordering::Relaxed) as usize { return None; }
    Some(TOF_DIST[idx].load(Ordering::Relaxed))
}

/// Plant a simulated time-of-flight distance. Test hook.
pub fn tof_set_distance(index: u8, mm: u16) {
    let idx = index as usize;
    if idx < TOF_MAX {
        TOF_DIST[idx].store(mm, Ordering::Relaxed);
    }
}

/// Sensors accepted by the last successful [`tof_init`].
pub fn tof_count() -> u8 {
    TOF_COUNT.load(Ordering::Relaxed)
}


/// Print both sensors on the console.
pub fn range_info() {
    let us_n = US_COUNT.load(Ordering::Relaxed);
    let tof_n = TOF_COUNT.load(Ordering::Relaxed);

    if us_n > 0 {
        azos_records::kconsoleln!("[RANGE] Ultrasonic: {} sensors", us_n);
        for i in 0..us_n {
            if let Some(d) = us_read_mm(i) {
                azos_records::kconsoleln!("[RANGE]   US{}: {} mm", i, d);
            }
        }
    } else {
        azos_records::kconsoleln!("[RANGE] Ultrasonic: not initialized");
    }

    if tof_n > 0 {
        azos_records::kconsoleln!("[RANGE] ToF VL53L0X: {} sensors", tof_n);
        for i in 0..tof_n {
            if let Some(d) = tof_read_mm(i) {
                azos_records::kconsoleln!("[RANGE]   ToF{}: {} mm", i, d);
            }
        }
    } else {
        azos_records::kconsoleln!("[RANGE] ToF: not initialized");
    }
}
