// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `tick`, `halt_if_panicked` and `feed_from_timer_tick` run inside the timer ISR: atomics, `hart_id` and `wdt_kick` only.
//! `#[inline]` on the ISR entries: the release profile has `lto = false`.

use azos_arch::Cpu as _;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use azos_records::kprintln;
use crate::liveness::{Loop, Stall};

pub(crate) static TICK_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Count one tick and return the new total: the ISR hands it to `vdso_update`, and a separate `ticks` load could already include another hart's tick.
#[inline]
pub fn tick() -> u64 {
    (TICK_COUNT.fetch_add(1, Ordering::Relaxed) as u64).wrapping_add(1)
}

#[inline]
pub fn ticks() -> u64 {
    TICK_COUNT.load(Ordering::Relaxed) as u64
}

/// One per `rt_motor_task` iteration. The timer ISR feeds the hardware watchdog only while it advances. Zero: no control task has run yet, and the feed does not stall on it.
pub static CONTROL_HEARTBEAT: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn control_heartbeat() -> u32 {
    CONTROL_HEARTBEAT.load(Ordering::Relaxed)
}
/// One per iteration of the flight loop, 0 until a flight loop runs. Kept apart from the wheel loops' beat: a stalled wheel loop does not mean the vehicle is falling, and a stalled flight loop does.
pub static FLIGHT_HEARTBEAT: AtomicU32 = AtomicU32::new(0);
/// Whether the ESCs are armed, published by the flight loop each tick. The flight loop beats on every robot image; it is judged, and "in flight" is true, only while this holds.
pub static FLIGHT_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// One per pass of `enforce::enforce_task`. The feed stalls on it as on [`CONTROL_HEARTBEAT`].
pub static ENFORCE_HEARTBEAT: AtomicU32 = AtomicU32::new(0);

/// Hart 0's own look at the heartbeats, and the one that kicks the hardware watchdog.
static WDT_FEED: crate::liveness::Feed = crate::liveness::Feed::new();
/// Hart 1's look, so a hart 0 that stopped taking interrupts is seen by another CPU. Without a second hart only the hardware watchdog can see it.
static PEER_FEED: crate::liveness::Feed = crate::liveness::Feed::new();
const WDT_CONTROL_STALL_LIMIT: u32 = 40;
/// The image's bounds (`ESTOP_STALL_*`, the robot group), set once at boot by [`set_stall_bounds`]. Until then no bound is reached, and no heartbeat beats either.
static STALL_GROUND_MS: AtomicU64 = AtomicU64::new(u64::MAX);
static STALL_FLIGHT_MS: AtomicU64 = AtomicU64::new(u64::MAX);
static STALL_FLIGHT_CUT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
/// Boot, before the safety tasks start: `ESTOP_STALL_GROUND_MS`, `ESTOP_STALL_FLIGHT_MS`, `ESTOP_STALL_FLIGHT_CUT`.
pub fn set_stall_bounds(ground_ms: u64, flight_ms: u64, cut_dead_flight: bool) {
    STALL_GROUND_MS.store(ground_ms, Ordering::Relaxed);
    STALL_FLIGHT_MS.store(flight_ms, Ordering::Relaxed);
    STALL_FLIGHT_CUT.store(cut_dead_flight, Ordering::Relaxed);
}
const WDT_FLIGHT_STALL_LIMIT: u32 = 4;

/// The CPU each [`Loop`] last ran on, for the report of its stall.
static RAN_ON: [AtomicU32; Loop::ALL.len()] = [const { AtomicU32::new(0) }; Loop::ALL.len()];

/// A judged loop, each pass, before its beat.
#[inline]
pub fn ran_here(l: Loop) {
    // percpu-hint: only names the CPU in a stall's report
    RAN_ON[l as usize].store(azos_arch::ARCH.hart_id() as u32, Ordering::Relaxed);
}

/// When each watcher last took a tick, in ticks awake, as every bound here.
static LOOKED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// When watcher `watcher` (0 or 1) last took a tick; 0 before its first.
pub fn last_look(watcher: usize) -> u64 {
    LOOKED.get(watcher).map_or(0, |l| l.load(Ordering::Relaxed))
}

static PEER_BLIND: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Runtime canary `stop-peer-blind`: from here on hart 1 takes its ticks and looks at nothing.
pub fn canary_peer_blind() {
    PEER_BLIND.store(true, Ordering::Relaxed);
}

#[inline]
pub fn halt_if_panicked() {
    if azos_common::is_panicked() {
        crate::gate::run_panic_stops();
        // PANIC_QUIESCE: the panicking CPU waits for this bit; this CPU writes nothing after it.
        // percpu-hint: the watchdog tick runs in the timer interrupt: interrupts off
        azos_common::note_parked(azos_arch::ARCH.hart_id());
        // `Cpu::halt` parks, and must not power off or reset before the panic report.
        azos_arch::ARCH.halt()
    }
}

/// One flight tick is 1 ms: the bound is time, per kind of output. A wheel loop may run late under load; a flight loop may not.
#[inline]
fn bounds() -> (crate::liveness::Bound, crate::liveness::Bound) {
    let ms = |ms: u64| azos_time::TIMER_FREQ.saturating_mul(ms) / 1_000;
    (
        crate::liveness::Bound { limit: WDT_CONTROL_STALL_LIMIT, grace: ms(STALL_GROUND_MS.load(Ordering::Relaxed)) },
        crate::liveness::Bound { limit: WDT_FLIGHT_STALL_LIMIT, grace: ms(STALL_FLIGHT_MS.load(Ordering::Relaxed)) },
    )
}

/// What a stall verdict does, in the timer interrupt: atomics and lock-free stops only.
/// Every tick of a stall latches again, which moves the arming number: a release signed for the number before, or one that raced the stall, does not take, and the outputs stay held until the loops beat again.
#[inline]
fn act_on(watcher: usize, v: crate::liveness::Verdict) {
    use crate::liveness::Act;
    use crate::estop;
    let act = crate::liveness::act(v, STALL_FLIGHT_CUT.load(Ordering::Relaxed));
    if act != Act::Fed {
        estop::note_stall(stall_of(watcher, v, act == Act::Cut));
    }
    let mut bits = 0;
    if v.ground_stalled {
        bits |= estop::STALL_GROUND;
    }
    if v.flight_stalled {
        bits |= estop::STALL_FLIGHT;
    }
    match act {
        Act::Fed => {}
        Act::Cut => {
            let _ = estop::estop_latch_from_isr();
            crate::gate::run_panic_stops();
            // Every tick that cuts is marked: a landing that ends in a cut, or a flight loop that dies under one, has no first tick left.
            estop::stall_found(watcher, bits | estop::STALL_LATCHED);
        }
        Act::Land => {
            estop::hold_ground();
            estop::request_land();
            estop::stall_found(watcher, bits);
        }
        Act::Watch => {
            estop::hold_ground();
            estop::stall_found(watcher, bits);
        }
    }
    if act == Act::Fed {
        estop::stall_found(watcher, 0);
        drop_silent_peer(watcher, v.flight_running);
    }
}

/// A peer that takes no tick any more (its CPU sleeps or was taken down) cannot take back the stall it found last, and the outputs would stay held with nobody left to lift them.
/// Only when every loop `watcher` judges beat within its bound, the call count ignored, and the peer stayed silent past that bound and two idle keepalives (an idle CPU looks silent between its own ticks). One that still sees a stall says so again on its next tick.
#[inline]
fn drop_silent_peer(watcher: usize, flight_judged: bool) {
    let peer = 1 - watcher;
    if !crate::estop::stall_seen_by(peer) {
        return;
    }
    let now = azos_time::awake_now();
    let (ground, flight) = bounds();
    let feed = if watcher == 0 { &WDT_FEED } else { &PEER_FEED };
    let keepalive = azos_time::idle_keepalive_us().map_or(0, |us| azos_time::TIMER_FREQ.saturating_mul(us) / 1_000_000);
    let silent = now.saturating_sub(LOOKED[peer].load(Ordering::Relaxed)) > ground.grace.max(keepalive.saturating_mul(2));
    if silent && feed.beat_within(flight_judged, now, ground.grace, flight.grace) {
        crate::estop::stall_found(peer, 0);
    }
}

fn stall_of(watcher: usize, v: crate::liveness::Verdict, latched: bool) -> Option<Stall> {
    let (ground, flight) = bounds();
    let feed = if watcher == 0 { &WDT_FEED } else { &PEER_FEED };
    let (which, stood) = feed.stalled(v.flight_stalled, azos_time::awake_now(), ground, flight)?;
    let cpu = RAN_ON[which as usize].load(Ordering::Relaxed);
    let ms = |ticks: u64| (ticks / (azos_time::TIMER_FREQ / 1_000)).min(u32::MAX as u64) as u32;
    Some(Stall {
        which, watcher: watcher as u8, cpu: cpu as u16, latched,
        stood_ms: ms(stood), overdue_ms: ms(azos_time::timer_overdue(cpu as usize, azos_time::now())),
    })
}

/// The system watchdog task's look at the flight loop.
static TASK_LOOK: crate::liveness::Liveness = crate::liveness::Liveness::new();

/// The system watchdog task, each pass of a frozen timer: is the armed flight loop dead, and does the image cut it? The bound and the choice are the timer interrupt's, which may be what stopped.
pub fn dead_flight_is_cut(now: u64) -> bool {
    let alive = TASK_LOOK.alive(FLIGHT_HEARTBEAT.load(Ordering::Relaxed), now, 0, bounds().1.grace);
    !alive && FLIGHT_ARMED.load(Ordering::Acquire) && STALL_FLIGHT_CUT.load(Ordering::Relaxed)
}

#[inline]
pub fn feed_from_timer_tick() {
    // percpu-hint: the watchdog tick runs in the timer interrupt: interrupts off
    let hart = azos_arch::ARCH.hart_id();
    if hart > 1 || (azos_limits::CANARY_RUNTIME && hart == 1 && PEER_BLIND.load(Ordering::Relaxed)) {
        return;
    }
    let (ground, flight) = bounds();
    let (control, enforce, flying) = (
        CONTROL_HEARTBEAT.load(Ordering::Relaxed),
        ENFORCE_HEARTBEAT.load(Ordering::Relaxed),
        FLIGHT_HEARTBEAT.load(Ordering::Relaxed),
    );
    let armed = FLIGHT_ARMED.load(Ordering::Relaxed);
    let now = azos_time::awake_now();
    LOOKED[hart].store(now, Ordering::Relaxed);
    if hart == 0 {
        // A stuck non-zero heartbeat stops the kick, or the last motor command stays. No second trap before `schedule()` (`sstatus.SIE` stays clear).
        let v = WDT_FEED.judge(control, enforce, flying, armed, now, ground, flight);
        // Land keeps the hardware watchdog fed while the ESCs are armed: a reset in the air drops the vehicle, which is the cut the landing avoids. A person's stop ends the landing, and none of them is read by the dead loop alone.
        let fed = (!v.ground_stalled || (v.flight_running && !v.flight_stalled)) && !v.flight_stalled;
        if fed {
            azos_wdt::wdt_kick();
        }
        act_on(0, v);
    } else {
        let v = PEER_FEED.judge(control, enforce, flying, armed, now, ground, flight);
        act_on(1, v);
    }
}

/// The timeout to arm for the configured `watchdog_ms`: never under the
/// floor four scheduler ticks set (`azos_time::timer_arm::watchdog_floor_ms`).
pub fn armed_timeout_ms(configured_ms: u32) -> u32 {
    let floor = azos_time::timer_arm::watchdog_floor_ms(azos_time::sched_hz_get(), azos_config::WATCHDOG_MS_FLOOR);
    if configured_ms < floor {
        azos_records::kwarn!("[WDT] watchdog_ms={} is under four scheduler ticks: raised to {} ms", configured_ms, floor);
        floor
    } else {
        configured_ms
    }
}

/// The boot CPU's last step before it enters the scheduler.
pub fn hw_init() {
    crate::estop::set_boot_done(true);
    let wdt_ms = armed_timeout_ms(azos_config::CFG_WATCHDOG_MS.load(Ordering::Relaxed));
    azos_wdt::wdt_init(wdt_ms);
    use azos_time::watchdog::Armed;
    match azos_time::watchdog() {
        Armed::Hardware(ms) => {
            kprintln!("[WDT] Hardware watchdog initialized ({} ms timeout, {} ms asked)", ms, wdt_ms);
            kprintln!("[WDT] Counter = {}", azos_wdt::wdt_counter());
        }
        Armed::Simulated(ms) => {
            azos_records::kwarn!("[WDT] No hardware WDT armed: simulated {} ms (wdt-sim), nothing resets a hung machine", ms);
        }
        Armed::None => {
            azos_records::kwarn!("[WDT] No hardware WDT armed{}: only the software watchdog runs, nothing resets a hung machine",
                if azos_wdt::wdt_has_hardware() { " (the block took no timeout)" } else { "" });
        }
    }
}
