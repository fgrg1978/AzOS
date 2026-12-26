// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! QEMU has no thermal sensor, so this is the one place the path runs on a booted kernel.
//! Canary `thermal-tick-canary` (the task never ticks): governor FAIL.
//! Canary `thermal-tick-canary`: throttle FAIL.
//! Canary `thermal-floor-canary` (the framework lowers the clock below the floors): floor FAIL.
//! Canary `thermal-tick-canary`: degrade FAIL.
//! Canary `thermal-tick-canary`: recover FAIL.
//! Runtime canary `fan-spin` (every tachometer reads as turning): FAIL.

use core::sync::atomic::{AtomicI32, Ordering};
#[cfg(feature = "energy")]
use core::sync::atomic::AtomicBool;

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};
#[cfg(feature = "energy")]
use azos_energy::governor::{deadline_floor_opp, safety_floor_opp};
use azos_energy::model::MAX_DOMAINS;
use azos_energy::thermal::{LEVEL_CAUTIOUS, LEVEL_SLOW};
#[cfg(any(feature = "energy", feature = "fan-tach"))]
use azos_energy::thermal::{Event, LOG_LEN};
use azos_sched::{task_block_outcome, BlockOutcome, WaitReason};
use azos_thermal::runtime::Runtime;

const CTL_PRIO: u32 = 14;
/// Behind `THERMAL_TASK_PRIORITY` (20 by default): a busy task that out-ranked it would starve the tick under test.
const BUSY_PRIO: u32 = 28;
const COOL_MDEG: i32 = 40_000;
const WARM_MDEG: i32 = 75_000;
const HOT_MDEG: i32 = 95_000;
/// Longest wait for a phase to show its effect, milliseconds of virtual time.
const PHASE_MS: u64 = 800;
/// The fixture fan's simulated PWM channel (no motor, not the buzzer's).
#[cfg(feature = "fan")]
pub(crate) const FAN_CH: u32 = 6;
#[cfg(feature = "fan")]
pub(crate) const FAN_SUPPLY_PIN: u32 = 60;
#[cfg(feature = "fan")]
pub(crate) const FAN_TACH_PIN: u32 = 61;
/// Between the active and the passive trips of the fixture.
#[cfg(feature = "fan-tach")]
const FAN_WARM_MDEG: i32 = 60_000;

static TEMP: AtomicI32 = AtomicI32::new(COOL_MDEG);
#[cfg(feature = "energy")]
static FLOOR_HELD: AtomicBool = AtomicBool::new(true);

/// The scripted temperature, milli-degrees Celsius: the fake sensor's reading.
pub fn temp() -> i32 {
    TEMP.load(Ordering::Relaxed)
}

fn ms(ms: u64) -> u64 {
    TIMER_FREQ.saturating_mul(ms) / 1_000
}

fn block_until(deadline: u64) {
    while now() < deadline {
        if task_block_outcome(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
            while now() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}

pub fn spawn() {
    azos_sched::task_create_affinity("thermal-ctl", ctl_task, 0, CTL_PRIO, 0);
    azos_sched::task_create_affinity("thermal-busy0", busy_task, 0, BUSY_PRIO, 0);
    azos_sched::task_create_affinity("thermal-busy1", busy_task, 1, BUSY_PRIO, 1);
    kprintln!("[THERMAL] created thermal-ctl on cpu 0, a busy task on each cpu");
}

fn busy_task(_: usize) {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(feature = "energy")]
fn clocks() -> ([u32; MAX_DOMAINS], [u32; MAX_DOMAINS]) {
    let (mut top, mut floor) = ([0; MAX_DOMAINS], [0; MAX_DOMAINS]);
    for (i, d) in azos_sched::energy::model().domains().iter().enumerate().take(MAX_DOMAINS) {
        top[i] = d.opps().last().map_or(0, |o| o.freq_khz);
        let opp = deadline_floor_opp(d, azos_sched::energy::domain_admitted_ppm(i)).max(safety_floor_opp(d));
        floor[i] = d.opps().get(opp).map_or(0, |o| o.freq_khz);
    }
    (top, floor)
}

#[cfg(any(feature = "energy", feature = "fan-tach"))]
fn has(rt: &Runtime, ev: Event, arg: u8) -> bool {
    (0..LOG_LEN).filter_map(|i| rt.thermal.record(i)).any(|r| r.event == ev && r.arg == arg)
}

#[cfg(feature = "energy")]
fn sample_floor(floor: &[u32; MAX_DOMAINS]) {
    let n = azos_sched::energy::model().domains().len().min(MAX_DOMAINS);
    let below = crate::boot::thermal::smoke_view(|_, khz| (0..n).any(|d| khz[d] != 0 && khz[d] < floor[d]));
    if below == Some(true) {
        FLOOR_HELD.store(false, Ordering::Relaxed);
    }
}

fn wait_for(floor: &[u32; MAX_DOMAINS], mut f: impl FnMut(&Runtime, &[u32; MAX_DOMAINS]) -> bool) -> bool {
    let end = now() + ms(PHASE_MS);
    loop {
        #[cfg(feature = "energy")]
        sample_floor(floor);
        #[cfg(not(feature = "energy"))]
        let _ = floor;
        if crate::boot::thermal::smoke_view(|rt, khz| f(rt, khz)) == Some(true) {
            return true;
        }
        if now() >= end {
            return false;
        }
        block_until(now() + ms(5));
    }
}

fn verdict(name: &str, ok: bool, what: &str) {
    let ok = if ok { "PASS" } else { "FAIL" };
    match crate::boot::thermal::smoke_view(|rt, khz| (rt.ticks, *khz)) {
        Some((ticks, khz)) => kprintln!("[THERMAL] {} {} ({}; ticks={} khz={},{})", name, ok, what, ticks, khz[0], khz[1]),
        None => kprintln!("[THERMAL] {} {} ({}; no runtime)", name, ok, what),
    }
}

#[cfg(feature = "fan-tach")]
fn fan_hw() -> (u32, i32) {
    let duty = azos_drv_actuator::pwm::pwm_get(FAN_CH).map_or(u32::MAX, |c| c.duty_pct());
    (duty, azos_drv_gpio::gpio::gpio_read(FAN_SUPPLY_PIN))
}

#[cfg(feature = "fan-tach")]
fn fan_wait(ms_max: u64, spin: bool, mut f: impl FnMut(&Runtime) -> bool) -> bool {
    let end = now() + ms(ms_max);
    let mut high = false;
    loop {
        if crate::boot::thermal::smoke_view(|rt, _| f(rt)) == Some(true) {
            return true;
        }
        if now() >= end {
            return false;
        }
        if spin {
            high = !high;
            let _ = azos_drv_gpio::gpio::gpio_inject(FAN_TACH_PIN, high);
        }
        block_until(now() + ms(5));
    }
}

#[cfg(feature = "fan-tach")]
fn fan_phase(floor: &[u32; MAX_DOMAINS]) {
    let _ = floor;
    let stall_ms = azos_limits::FAN_STALL_MS as u64;
    let claimed = azos_drv_actuator::pwm_claim::claimed(FAN_CH)
        && azos_drv_gpio::claim::claimed(FAN_SUPPLY_PIN)
        && azos_drv_gpio::claim::claimed(FAN_TACH_PIN);
    let off = fan_wait(PHASE_MS, false, |_| fan_hw() == (0, 0));
    TEMP.store(FAN_WARM_MDEG, Ordering::Relaxed);
    let on = fan_wait(PHASE_MS, false, |_| fan_hw() == (100, 1));
    let stalled = fan_wait(stall_ms + PHASE_MS, false, |rt| {
        rt.thermal.fan_stalled(0) && has(rt, Event::FanStall, 0) && rt.last().level == LEVEL_CAUTIOUS
    });
    let spun = fan_wait(PHASE_MS, true, |rt| !rt.thermal.fan_stalled(0) && has(rt, Event::FanSpin, 0) && rt.last().level == 0);
    TEMP.store(COOL_MDEG, Ordering::Relaxed);
    let cut = fan_wait(PHASE_MS, true, |rt| fan_hw() == (0, 0) && has(rt, Event::FanOff, 0));
    kprintln!(
        "[THERMAL] fan claimed={} off={} on={} stalled={} spun={} cut={}",
        claimed, off, on, stalled, spun, cut
    );
    verdict("fan", claimed && off && on && stalled && spun && cut, "the fan follows the trip, stalls without pulses and is cut cool");
}

#[cfg(feature = "energy")]
fn run_phases() {
    let n = azos_sched::energy::model().domains().len().min(MAX_DOMAINS);
    let (top, floor) = clocks();
    let at = |want: &[u32; MAX_DOMAINS], khz: &[u32; MAX_DOMAINS]| (0..n).all(|d| khz[d] == want[d]);

    TEMP.store(COOL_MDEG, Ordering::Relaxed);
    let ok = wait_for(&floor, |_, khz| at(&top, khz));
    verdict("governor", ok, "the governed clocks are the top OPPs");

    TEMP.store(WARM_MDEG, Ordering::Relaxed);
    let ok = wait_for(&floor, |rt, khz| {
        at(&floor, khz) && rt.last().level == LEVEL_CAUTIOUS && has(rt, Event::TripUp, 0) && has(rt, Event::Uncooled, 0)
    });
    verdict("throttle", ok, "the clocks stand at the floors, the level is cautious");

    TEMP.store(HOT_MDEG, Ordering::Relaxed);
    let ok = wait_for(&floor, |rt, khz| rt.last().level == LEVEL_SLOW && has(rt, Event::Level, LEVEL_SLOW) && at(&floor, khz));
    verdict("degrade", ok, "the level is slow and the ring holds it");
    verdict("floor", FLOOR_HELD.load(Ordering::Relaxed), "no clock was ever below its floor");

    TEMP.store(COOL_MDEG, Ordering::Relaxed);
    let ok = wait_for(&floor, |rt, khz| {
        at(&top, khz) && rt.last().level == 0 && has(rt, Event::Level, 0) && has(rt, Event::TripDown, 0)
    });
    verdict("recover", ok, "the clocks are back at the top, the level is 0");

    #[cfg(feature = "fan-tach")]
    fan_phase(&floor);
}

#[cfg(not(feature = "energy"))]
fn run_phases() {
    let floor = [0; MAX_DOMAINS];
    let watch = |level, temp| {
        TEMP.store(temp, Ordering::Relaxed);
        wait_for(&floor, |rt, khz| rt.last().level == level && *khz == floor && rt.ticks > 0)
    };
    verdict("watch", watch(LEVEL_CAUTIOUS, WARM_MDEG) && watch(LEVEL_SLOW, HOT_MDEG) && watch(0, COOL_MDEG), "trips run without clock requests");
    #[cfg(feature = "fan-tach")]
    fan_phase(&floor);
}

fn ctl_task(_: usize) {
    run_phases();
    kprintln!("[THERMAL] done");
    loop {
        block_until(now() + ms(10_000));
    }
}
