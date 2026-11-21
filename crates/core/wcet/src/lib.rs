// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Worst-case execution time of named points. Min, max and average cycles per measurement point, from the CPU cycle counter. A missing counter reads 0 and figures stay in raw ticks (`cycles_per_us` is 1).

#![no_std]
#![forbid(unsafe_code)]

// `build.rs` writes `POINT_<FN>` and `WCET_FN_NAMES` here. Empty annotations still emit `WCET_FN_NAMES`, so the include is always valid.
include!(concat!(env!("OUT_DIR"), "/wcet_points_generated.rs"));

/// Kconfig `WCET_MAX_POINTS`: the 9 fixed points plus every `#[wcet]` annotation.
pub use azos_limits::WCET_MAX_POINTS;

/// PID flight-controller loop.
pub const WCET_PID_LOOP:        u8 = 0;
/// IMU or sensor read.
pub const WCET_SENSOR_READ:     u8 = 1;
/// Context switch, `schedule` entry to exit.
pub const WCET_CTX_SWITCH:      u8 = 2;
/// Timer ISR handler.
pub const WCET_TIMER_ISR:       u8 = 3;
/// Motor or ESC actuator write.
pub const WCET_ACTUATOR_WRITE:  u8 = 4;
/// TCP send path.
pub const WCET_NET_SEND:        u8 = 5;
/// CNN inference, one frame.
pub const WCET_CNN_INFER:       u8 = 6;
/// LiDAR scan processing.
pub const WCET_LIDAR_SCAN:      u8 = 7;
/// A* path-planning step.
pub const WCET_PATH_PLAN:       u8 = 8;

/// PID loop bound, microseconds (20 kHz).
pub const WCET_BOUND_PID_US:        u64 = 50;
/// Sensor read bound, microseconds.
pub const WCET_BOUND_SENSOR_US:     u64 = 100;
/// Context-switch bound, microseconds.
pub const WCET_BOUND_CTX_SWITCH_US: u64 = 5;
/// Timer ISR bound, microseconds. 0 under `qemu`: TCG `-smp` runs every hart on one host thread, so `rdcycle` keeps moving while this hart is not scheduled and the bound only spams `[WCET] VIOLATION`. Samples still accumulate.
#[cfg(not(feature = "qemu"))]
pub const WCET_BOUND_TIMER_ISR_US:  u64 = 10;
#[cfg(feature = "qemu")]
pub const WCET_BOUND_TIMER_ISR_US:  u64 = 0;
/// Actuator-write bound, microseconds.
pub const WCET_BOUND_ACTUATOR_US:   u64 = 10;

/// Fixed points 0–8. Ids 9+ are scanned from `WCET_FN_NAMES` in [`name_of`] (report paths only; a 512-slot name table would sit in BSS unused).
const WCET_FIXED_NAMES: [&str; 9] = [
    "pid_loop",
    "sensor_read",
    "ctx_switch",
    "timer_isr",
    "actuator_write",
    "net_send",
    "cnn_infer",
    "lidar_scan",
    "path_plan",
];

/// Name of point `id`, or `"unknown"`.
pub fn name_of(id: u8) -> &'static str {
    let idx = id as usize;
    if idx < WCET_FIXED_NAMES.len() {
        return WCET_FIXED_NAMES[idx];
    }
    for &(gid, gname, _budget) in WCET_FN_NAMES {
        if gid == id { return gname; }
    }
    "unknown"
}

/// Bounds in microseconds; 0 means do not enforce. Points 5–8 have none. Generated budgets are 0 under `qemu` for the same TCG reason as [`WCET_BOUND_TIMER_ISR_US`].
const WCET_BOUNDS_US: [u64; WCET_MAX_POINTS] = {
    let mut a = [0u64; WCET_MAX_POINTS];
    a[0] = WCET_BOUND_PID_US;
    a[1] = WCET_BOUND_SENSOR_US;
    a[2] = WCET_BOUND_CTX_SWITCH_US;
    a[3] = WCET_BOUND_TIMER_ISR_US;
    a[4] = WCET_BOUND_ACTUATOR_US;
    let mut i = 0usize;
    while i < WCET_FN_NAMES.len() {
        let (id, _name, budget) = WCET_FN_NAMES[i];
        let slot = id as usize;
        if slot < WCET_MAX_POINTS {
            a[slot] = if cfg!(feature = "qemu") { 0 } else { budget as u64 };
        }
        i += 1;
    }
    a
};

/// Per-point WCET statistics.
#[derive(Clone, Copy)]
pub struct WcetStats {
    /// Minimum observed cycles.
    pub min_cycles:    u64,
    /// Maximum observed cycles.
    pub max_cycles:    u64,
    /// Sum of samples, for the average.
    pub total_cycles:  u64,
    /// Samples recorded.
    pub count:         u64,
    /// Bound violations.
    pub violations:    u32,
}

impl WcetStats {
    const fn new() -> Self {
        WcetStats {
            min_cycles:   u64::MAX,
            max_cycles:   0,
            total_cycles: 0,
            count:        0,
            violations:   0,
        }
    }

    /// Average cycles, or 0 with no samples.
    pub fn avg_cycles(&self) -> u64 {
        if self.count == 0 { 0 } else { self.total_cycles / self.count }
    }
}

use azos_arch::Cpu as _;
use core::sync::atomic::{AtomicU64, AtomicU32, Ordering};

struct WcetTable {
    min:        [AtomicU64; WCET_MAX_POINTS],
    max:        [AtomicU64; WCET_MAX_POINTS],
    total:      [AtomicU64; WCET_MAX_POINTS],
    count:      [AtomicU64; WCET_MAX_POINTS],
    violations: [AtomicU32; WCET_MAX_POINTS],
}

// `[AtomicU64::new(0); N]` needs `Copy`. `[const { ... }; N]` does not.
static WCET: WcetTable = WcetTable {
    min:        [const { AtomicU64::new(u64::MAX) }; WCET_MAX_POINTS],
    max:        [const { AtomicU64::new(0) };        WCET_MAX_POINTS],
    total:      [const { AtomicU64::new(0) };        WCET_MAX_POINTS],
    count:      [const { AtomicU64::new(0) };        WCET_MAX_POINTS],
    violations: [const { AtomicU32::new(0) };        WCET_MAX_POINTS],
};

/// This CPU's cycle counter (`rdcycle`, `PMCCNTR_EL0`, PMU or TSC). 0 where the platform has none: calibration then stores 1, so figures stay raw counts. Not serialising; a narrow counter wraps, so subtract with [`cycles_between`].
#[inline(always)]
pub fn read_cycles() -> u64 {
    use azos_arch::Pmu as _;
    azos_arch::ARCH.cycles()
}

/// Counter width in bits, from [`calibrate_cpu_freq`].
static CYCLE_BITS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(64);

/// `end - start` of two [`read_cycles`] on one CPU, across a narrow wrap.
#[inline(always)]
pub fn cycles_between(start: u64, end: u64) -> u64 {
    azos_arch::pmu::delta(CYCLE_BITS.load(core::sync::atomic::Ordering::Relaxed), start, end)
}

/// Measured cycles per microsecond, 0 until [`calibrate_cpu_freq`]. The cycle counter runs at the CPU clock, not `TIMER_FREQ`, and the tree has no CPU-frequency constant, so the rate is measured.
static CYCLES_PER_US: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Measure the CPU clock against the timebase, once, before any figure is read. Waits `TIMER_FREQ / 100` of `mtime` (a wall-clock hundredth, from the DTS) and counts cycles across it. The loop exits on `mtime`, so a stopped counter cannot hang it. A zero delta leaves the stored rate at 1 (`cycles_to_us` must not divide by zero).
pub fn calibrate_cpu_freq() {
    use azos_arch::Pmu as _;
    let caps = azos_arch::ARCH.caps();
    CYCLE_BITS.store(caps.cycle_bits, core::sync::atomic::Ordering::Relaxed);
    let interval = azos_time::TIMER_FREQ / 100;
    let t0 = azos_time::now();
    let c0 = read_cycles();
    while azos_time::now().wrapping_sub(t0) < interval {
        core::hint::spin_loop();
    }
    let elapsed_us = (azos_time::now().wrapping_sub(t0))
        .saturating_mul(1_000_000) / azos_time::TIMER_FREQ.max(1);
    let cycles = cycles_between(c0, read_cycles());
    let ratio = azos_arch::pmu::rate_per_us(cycles, elapsed_us);
    CYCLES_PER_US.store(ratio, core::sync::atomic::Ordering::Release);
    // Lockdep times spinlock holds with this counter once the rate is known. A counter that did not run (cycles 0) leaves it on the timer.
    if cycles != 0 {
        azos_sync::lockdep::set_cycle_rate(ratio, caps.cycle_bits);
    }
}

/// Cycles per microsecond, or 1 before calibration.
#[inline]
pub fn cycles_per_us() -> u64 {
    CYCLES_PER_US.load(core::sync::atomic::Ordering::Acquire).max(1)
}

/// Cycle delta in microseconds.
#[inline]
pub fn cycles_to_us(cycles: u64) -> u64 {
    cycles / cycles_per_us()
}

/// Cycle count at the start of a measured section.
#[inline(always)]
pub fn wcet_begin() -> u64 {
    read_cycles()
}

/// Record `point` from `start` ([`wcet_begin`]). Returns elapsed cycles.
#[inline]
pub fn wcet_end(point: u8, start: u64) -> u64 {
    let elapsed = cycles_between(start, read_cycles());

    let idx = point as usize;
    if idx >= WCET_MAX_POINTS { return elapsed; }

    let mut cur_min = WCET.min[idx].load(Ordering::Relaxed);
    while elapsed < cur_min {
        match WCET.min[idx].compare_exchange_weak(
            cur_min, elapsed, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(v) => cur_min = v,
        }
    }

    let mut cur_max = WCET.max[idx].load(Ordering::Relaxed);
    while elapsed > cur_max {
        match WCET.max[idx].compare_exchange_weak(
            cur_max, elapsed, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(v) => cur_max = v,
        }
    }

    // Relaxed: these are statistics, not synchronisation.
    WCET.total[idx].fetch_add(elapsed, Ordering::Relaxed);
    WCET.count[idx].fetch_add(1, Ordering::Relaxed);

    let bound_us = WCET_BOUNDS_US[idx];
    if bound_us > 0 {
        let elapsed_us = cycles_to_us(elapsed);
        if elapsed_us > bound_us {
            WCET.violations[idx].fetch_add(1, Ordering::Relaxed);
            // `try_print`: an interrupt must not spin on the console lock.
            azos_records::log::try_print(format_args!(
                "[WCET] VIOLATION: {} took {}µs > bound {}µs\n",
                name_of(point), elapsed_us, bound_us
            ));
        }
    }

    elapsed
}

// `#[wcet]` calls these, not `wcet_begin`/`wcet_end` (those stay live for the hand-instrumented points). Off unless feature `wcet`: under QEMU TCG `-smp` a function's `rdcycle` delta includes other harts' time, so the wrappers are no-ops the optimiser deletes. Turn the feature on where the counter is real.

/// Start of a `#[wcet]` measurement. No-op without feature `wcet`.
#[cfg(feature = "wcet")]
#[inline(always)]
pub fn wcet_begin_fn() -> u64 {
    wcet_begin()
}

/// No-op without feature `wcet`. Returns 0; [`wcet_end_fn`] ignores it.
#[cfg(not(feature = "wcet"))]
#[inline(always)]
pub fn wcet_begin_fn() -> u64 {
    0
}

/// End of a `#[wcet]` measurement. No-op without feature `wcet`.
#[cfg(feature = "wcet")]
#[inline]
pub fn wcet_end_fn(point: u8, start: u64) -> u64 {
    wcet_end(point, start)
}

/// No-op without feature `wcet`.
#[cfg(not(feature = "wcet"))]
#[inline(always)]
pub fn wcet_end_fn(_point: u8, _start: u64) -> u64 {
    0
}

/// Snapshot of one point. An unknown point is all zeroes (`min` is `u64::MAX`).
pub fn wcet_stats(point: u8) -> WcetStats {
    let idx = point as usize;
    if idx >= WCET_MAX_POINTS {
        return WcetStats::new();
    }
    WcetStats {
        min_cycles:   WCET.min[idx].load(Ordering::Relaxed),
        max_cycles:   WCET.max[idx].load(Ordering::Relaxed),
        total_cycles: WCET.total[idx].load(Ordering::Relaxed),
        count:        WCET.count[idx].load(Ordering::Relaxed),
        violations:   WCET.violations[idx].load(Ordering::Relaxed),
    }
}

/// Clear every point.
pub fn wcet_reset_all() {
    for i in 0..WCET_MAX_POINTS {
        WCET.min[i].store(u64::MAX, Ordering::Relaxed);
        WCET.max[i].store(0, Ordering::Relaxed);
        WCET.total[i].store(0, Ordering::Relaxed);
        WCET.count[i].store(0, Ordering::Relaxed);
        WCET.violations[i].store(0, Ordering::Relaxed);
    }
}

/// Print the report. Points with no samples are skipped.
pub fn wcet_report() {
    azos_records::kconsoleln!("[WCET] ── Execution Time Report ────────────────────────────────────");
    azos_records::kconsoleln!("[WCET]  {:16} {:>10} {:>10} {:>10} {:>7} {:>6}",
        "name", "min_us", "max_us", "avg_us", "count", "viol");
    for i in 0..WCET_MAX_POINTS {
        let count = WCET.count[i].load(Ordering::Relaxed);
        if count == 0 { continue; }
        let min_c  = WCET.min[i].load(Ordering::Relaxed);
        let max_c  = WCET.max[i].load(Ordering::Relaxed);
        let total  = WCET.total[i].load(Ordering::Relaxed);
        let avg_c  = total / count;
        let viol   = WCET.violations[i].load(Ordering::Relaxed);

        let min_us = cycles_to_us(min_c);
        let max_us = cycles_to_us(max_c);
        let avg_us = cycles_to_us(avg_c);

        azos_records::kconsoleln!("[WCET]  {:16} {:>10} {:>10} {:>10} {:>7} {:>6}",
            name_of(i as u8), min_us, max_us, avg_us, count, viol);
    }
    azos_records::kconsoleln!("[WCET] ────────────────────────────────────────────────────────────");
}

/// Log every point that has a violation. Returns how many such points.
pub fn wcet_check_bounds() -> usize {
    let mut total_violations = 0usize;
    for i in 0..WCET_MAX_POINTS {
        let viol = WCET.violations[i].load(Ordering::Relaxed);
        if viol > 0 {
            let max_c  = WCET.max[i].load(Ordering::Relaxed);
            let max_us = cycles_to_us(max_c);
            let bound  = WCET_BOUNDS_US[i];
            azos_records::kwarn!(
                "[WCET] BOUND EXCEEDED: {} max={}µs bound={}µs violations={}",
                name_of(i as u8), max_us, bound, viol
            );
            total_violations += 1;
        }
    }
    total_violations
}

/// Interval between successive events of one series.
pub const JITTER_MAX_SERIES: usize = 4;

/// Timer ISR interval.
pub const JITTER_TIMER_ISR:     u8 = 0;
/// ISR to actuator-write latency.
pub const JITTER_ISR_TO_ACT:    u8 = 1;

/// Harts with their own `last` sample. `NUM_CPUS`, so a hart this config actually has is never dropped.
const JITTER_MAX_HARTS: usize = azos_drv_base::platform::hw::NUM_CPUS;

struct JitterTable {
    /// Previous reading, `[hart][series]`. `rdcycle` is per-hart and not synchronised across harts (RISC-V priv spec; QEMU TCG offsets them), and the timer ISR records on every hart, so a shared slot would mix two counters.
    last:       [[AtomicU64; JITTER_MAX_SERIES]; JITTER_MAX_HARTS],
    min_delta:  [AtomicU64; JITTER_MAX_SERIES],
    max_delta:  [AtomicU64; JITTER_MAX_SERIES],
    count:      [AtomicU64; JITTER_MAX_SERIES],
}

static JITTER: JitterTable = JitterTable {
    last:      [const { [const { AtomicU64::new(0) }; JITTER_MAX_SERIES] }; JITTER_MAX_HARTS],
    min_delta: [const { AtomicU64::new(u64::MAX) }; JITTER_MAX_SERIES],
    max_delta: [const { AtomicU64::new(0) };        JITTER_MAX_SERIES],
    count:     [const { AtomicU64::new(0) };        JITTER_MAX_SERIES],
};

/// One observation of series `series` (`JITTER_*`).
pub fn jitter_record(series: u8) {
    let idx = series as usize;
    if idx >= JITTER_MAX_SERIES { return; }

    // percpu-hint: called from the timer interrupt (entry/riscv64/irq.rs): interrupts off
    let hart = azos_arch::ARCH.hart_id();
    if hart >= JITTER_MAX_HARTS { return; }

    let now = read_cycles();
    let prev = JITTER.last[hart][idx].swap(now, Ordering::Relaxed);

    if prev == 0 { return; }
    if now < prev { return; }

    let delta = now - prev;

    let mut cur_min = JITTER.min_delta[idx].load(Ordering::Relaxed);
    while delta < cur_min {
        match JITTER.min_delta[idx].compare_exchange_weak(
            cur_min, delta, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(v) => cur_min = v,
        }
    }

    let mut cur_max = JITTER.max_delta[idx].load(Ordering::Relaxed);
    while delta > cur_max {
        match JITTER.max_delta[idx].compare_exchange_weak(
            cur_max, delta, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(v) => cur_max = v,
        }
    }

    JITTER.count[idx].fetch_add(1, Ordering::Relaxed);
}

/// Print the jitter report.
pub fn jitter_report() {
    const NS_PER_SEC: u64 = 1_000_000_000;

    const NAMES: [&str; JITTER_MAX_SERIES] = [
        "timer_isr", "isr_to_act", "unused_2", "unused_3"
    ];

    azos_records::kconsoleln!("[JITTER] ── Jitter Report ──────────────────────────────────────────");
    azos_records::kconsoleln!("[JITTER]  {:12} {:>12} {:>12} {:>10}",
        "series", "min_ns", "max_ns", "samples");

    // CPU clock, not `TIMER_FREQ`: same reason as [`cycles_to_us`].
    let freq = cycles_per_us().saturating_mul(1_000_000);
    for i in 0..JITTER_MAX_SERIES {
        let count = JITTER.count[i].load(Ordering::Relaxed);
        if count == 0 { continue; }

        let min_c = JITTER.min_delta[i].load(Ordering::Relaxed);
        let max_c = JITTER.max_delta[i].load(Ordering::Relaxed);

        let min_ns = if freq > 0 { min_c.saturating_mul(NS_PER_SEC) / freq } else { 0 };
        let max_ns = if freq > 0 { max_c.saturating_mul(NS_PER_SEC) / freq } else { 0 };

        azos_records::kconsoleln!("[JITTER]  {:12} {:>12} {:>12} {:>10}",
            NAMES[i], min_ns, max_ns, count);
    }
    azos_records::kconsoleln!("[JITTER] ────────────────────────────────────────────────────────────");
}
