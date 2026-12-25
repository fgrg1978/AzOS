// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot install of the motor gate, the halt query, actuation records, and the flight-arm check.

use azos_actuation::{estop, estop_line, held, kind};
use azos_ext_api::BootHook;
use azos_records::kprintln;
use core::sync::atomic::{AtomicU32, Ordering};
use azos_sync::SpinLock;

// Change-only is not a rate limit. A ramp still moves duty every tick, so the budget is per wheel.

/// Per-motor admission window. `last` is the newest change offered, admitted or not, so a ramp that then holds is still written on the next window.
#[derive(Clone, Copy)]
struct MotorRecordWindow {
    used:       bool,
    start:      u64,
    recorded:   u32,
    suppressed: u32,
    last:       (u8, u32),
}
impl MotorRecordWindow {
    const FRESH: Self = Self { used: false, start: 0, recorded: 0, suppressed: 0, last: (0, 0) };
}

/// Records per motor per `TIMER_FREQ` ticks (about a second). Extra changes are counted.
const MOTOR_RECORD_BUDGET_PER_WINDOW: u32 = 4;

static MOTOR_RECORD_TABLE: SpinLock<[MotorRecordWindow; azos_robot::motor::MAX_MOTORS]> =
    SpinLock::new([MotorRecordWindow::FRESH; azos_robot::motor::MAX_MOTORS]);

/// Suppressed records since boot. Catch-up writes the settled value next window, so this is not its own flight-recorder event.
/// `fetch_add` wraps. `overflow-checks` skips it, and `rt_motor` races a ring-3 syscall on this counter.
static MOTOR_RECORDS_SUPPRESSED: AtomicU32 = AtomicU32::new(0);

/// Suppressed records since boot. Diagnostics only.
pub fn motor_records_suppressed() -> u32 {
    MOTOR_RECORDS_SUPPRESSED.load(Ordering::Relaxed)
}

/// `(admit, catch_up)`. If the previous window suppressed anything, `catch_up` is that window's last value and is written before this change.
/// An id past `MAX_MOTORS` is admitted with no catch-up. `motor_set_reporting` already refuses it.
fn admit_motor_record(id: u32, dir_code: u8, speed: u32, now: u64, window: u64) -> (bool, Option<(u8, u32)>) {
    let idx = id as usize;
    if idx >= azos_robot::motor::MAX_MOTORS { return (true, None); }
    let mut table = MOTOR_RECORD_TABLE.lock();
    let w = &mut table[idx];
    let mut catch_up = None;
    if !w.used || now.wrapping_sub(w.start) >= window {
        if w.used && w.suppressed > 0 {
            catch_up = Some(w.last);
        }
        *w = MotorRecordWindow { used: true, start: now, recorded: 0, suppressed: 0, last: (dir_code, speed) };
    }
    w.last = (dir_code, speed);
    let admit = if w.recorded < MOTOR_RECORD_BUDGET_PER_WINDOW {
        w.recorded += 1;
        true
    } else {
        w.suppressed = w.suppressed.saturating_add(1);
        MOTOR_RECORDS_SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        false
    };
    (admit, catch_up)
}

/// The two wheels `robot_init` starts, a bit each.
pub(crate) const WHEELS: u32 = 0b11;

/// Stop after the latch: motors 0 and 1, then the ESC, then the payload. `robot_init` starts only those two motors. `MAX_MOTORS` is 4.
/// The holds come first and take no lock, so a writer stalled inside a driver lock cannot keep an output on while the stop waits for it. The locking stops that follow leave the tables and the drivers' own state right.
fn stop_robot_actuators() {
    stop_robot_actuators_panic();
    let wheels = azos_robot::motor_stop_wheels(WHEELS);
    let escs = azos_robot_drivers::esc::esc_disarm_confirmed();
    // A spray already in flight stops here. Waiting for `payload_exec` to refuse the next command is too late.
    let pump = azos_behavior::payload::payload_emergency_stop();
    // Said after every output was asked: a line waits for the UART. The latch holds, and the loops ask the wheels and the ESCs again on each tick.
    for id in (0..2u32).filter(|&id| wheels & (1 << id) != 0) {
        azos_records::kerr!("[SAFETY] wheel {} refused the stop", id);
    }
    if !escs {
        azos_records::kerr!("[SAFETY] an ESC refused the stop: it keeps its throttle");
    }
    if !pump {
        azos_records::kerr!("[SAFETY] pump line refused the stop: the latch holds, the pump reads on");
    }
}

/// Lock-free. Called from the panic handler, from a timer interrupt on a hart that sees another hart panicked, from the stall stop, and first by every ordinary stop.
/// The outputs stay held until [`release_robot_holds`] lifts them at the operator's signed release.
fn stop_robot_actuators_panic() {
    estop::note_stop_holds();
    azos_robot::motor_safe_state(0);
    azos_robot::motor_safe_state(1);
    azos_robot_drivers::esc::esc_disarm_panic();
    azos_behavior::payload::payload_emergency_stop_panic();
    // Again, after the holds: a release on another CPU that read "clear" before this stop latched may have cleared the flag, and would leave these holds on with no one to lift them.
    estop::note_stop_holds();
}

/// A landing's first act, from the timer interrupt: hold the wheels and the pump and leave the ESCs, which the flight loop is bringing down. Lock-free.
fn hold_ground_outputs() {
    estop::note_stop_holds();
    azos_robot::motor_safe_state(0);
    azos_robot::motor_safe_state(1);
    azos_behavior::payload::payload_emergency_stop_panic();
    estop::note_stop_holds();
}

/// The signed release: lift the holds a stop took, except those a safe-state deadline took, which have their own release.
fn release_robot_holds() {
    for id in 0..2u32 {
        if !held(kind::KIND_MOTOR, id) {
            azos_robot::motor_release(id);
        }
    }
    azos_robot_drivers::esc::esc_release_holds(|ch| held(kind::KIND_ESC, ch));
    azos_behavior::payload::payload_release_holds();
}

/// `azos_safety_core::actuation::latch_and_stop` for robot callers.
pub use azos_actuation::gate::latch_and_stop;

/// A channel the motor layer bound to a wheel is not an ESC channel.
fn esc_channel_is_wheel(ch: u32) -> bool {
    azos_robot::motor::pwm_channel_is_wheel(ch)
}

/// Whether an arm is refused, saying why (`landing::arm_refusal`).
pub(crate) fn arm_refused() -> bool {
    let why = azos_behavior::landing::arm_refusal(azos_flight::is_armed());
    if let Some(why) = why {
        azos_records::kwarn!("[FLIGHT] ARM refused — {}", why.why());
    }
    why.is_some()
}

/// Arm the ESCs, past the holds an earlier disarm left on them.
pub(crate) fn arm_escs() -> bool {
    use azos_robot_drivers::esc;
    crate::esc_rule::arm_past_own_holds(
        || estop::stop_holds_noted() || estop::estop_is_active(),
        || esc::esc_release_holds(|ch| held(kind::KIND_ESC, ch)),
        esc::esc_disarm_panic,
        esc::esc_arm,
    )
}

/// Last recorded throttle per ESC channel, in tenths of a percent.
#[cfg(feature = "effect-gate")]
static ESC_RECORDED: [core::sync::atomic::AtomicU16; azos_robot_drivers::esc::ESC_MAX_CH] =
    [const { core::sync::atomic::AtomicU16::new(0) }; azos_robot_drivers::esc::ESC_MAX_CH];

/// Zero while halted, otherwise at most the envelope; a drone in the air answers to the e-stop latch alone (`landing::esc_bounds`). A move off the recorded value is a `KIND_ESC` effect, `Class::Safe` when it goes down.
fn esc_throttle_gate(ch: u8, asked: u16, permit: azos_common::order::Permit, write: &mut dyn FnMut(u16) -> bool) -> bool {
    use crate::esc_rule::{esc_allowed_tenths, esc_write_looked};
    // The permit is the number the flight loop read before it read its inputs. Nothing here reads a newer one to decide with.
    let arming_now = estop::estop_arming;
    let airborne = azos_flight::is_airborne();
    let bounds = || azos_behavior::landing::esc_bounds(airborne, azos_robot::motor::motor_halted(), (asked / 10) as i32);
    let still = || !bounds().0;
    let (halted, envelope) = bounds();
    let allowed = esc_allowed_tenths(asked, halted, envelope);
    #[cfg(not(feature = "effect-gate"))]
    {
        let _ = ch;
        esc_write_looked(allowed, permit, arming_now, still, write)
    }
    #[cfg(feature = "effect-gate")]
    {
        use crate::esc_rule::esc_write_recorded;
        use azos_actuation::effect_gate::{issue_served, Class, Effect, KIND_ESC};
        use azos_actuation::logger::{effect_room, EffectRoom};
        static HELD_SHORT: AtomicU32 = AtomicU32::new(0);
        let cell = &ESC_RECORDED[ch as usize];
        // A channel that reads zero is zero, whoever cleared it, disarm included.
        let last = if azos_robot_drivers::esc::esc_get_throttle(ch) == 0 { 0 } else { cell.load(Ordering::Relaxed) };
        // Asked first: a refusal is a record of its own, and this loop would write one per motor and tick.
        let room = !matches!(effect_room(), EffectRoom::Full { .. });
        let done = esc_write_recorded(last, allowed, room, &mut |down, throttle, put| {
            let e = Effect {
                kind: KIND_ESC,
                class: if down { Class::Safe } else { Class::Reversible },
                subject: ch as u16,
                tid: azos_sched::current_task_tid(),
                a0: 0,
                a1: (throttle / 10) as u32,
            };
            let mut stood = false;
            issue_served(&e, &mut || {
                stood = put(throttle);
                stood
            })
            .then_some(stood)
        }, &mut |t| esc_write_looked(t, permit, arming_now, still, write));
        if let Some(throttle) = done.recorded {
            cell.store(throttle, Ordering::Relaxed);
        }
        if done.held {
            let n = HELD_SHORT.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if n.is_power_of_two() {
                azos_records::kwarn!("[SAFETY] ESC {}: {} raise(s) held short, the recorder has no room", ch, n);
            }
        }
        done.stood
    }
}

/// A motor op as the effect gate sees it.
#[cfg(feature = "effect-gate")]
pub(crate) fn gate_pair(e: &azos_syscall::motor_host::MotorEffect) -> (azos_actuation::effect_gate::Effect, azos_actuation::effect_gate::Timing) {
    use azos_actuation::effect_gate::{Class, Effect, Timing, KIND_MOTOR};
    let effect = Effect {
        kind: KIND_MOTOR,
        class: if e.toward_safe { Class::Safe } else { Class::Reversible },
        subject: e.wheel as u16,
        tid: e.tid,
        a0: e.dir,
        a1: e.pct,
    };
    let t = Timing {
        deadline_ns: e.timing.deadline_ns,
        placement_ns: e.timing.placement_ns,
        commit_ns: e.timing.commit_ns,
        safe_op: e.timing.safe_op,
        compensate_op: e.timing.compensate_op,
    };
    (effect, t)
}

/// `EFFECT_WRITE_AHEAD`: the record commits before a ring-3 motor op is issued. A missed deadline is driven safe by the kernel.
#[cfg(feature = "effect-gate")]
fn wire_motor_effects() {
    use azos_actuation::effect_gate::{issue, Class, Effect, KIND_MOTOR};
    // Hook: the syscall crate cannot depend on this one. Stop, brake, and coast are `Class::Safe` and are never refused.
    fn motor_effect(e: &azos_syscall::motor_host::MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
        let (effect, t) = gate_pair(e);
        issue(&effect, &t, || ((), op())).is_ok()
    }
    azos_syscall::motor_host::set_effect_gate(motor_effect);
    fn manual_drive() -> bool {
        crate::enforce::rc_override(azos_time::now()).is_some()
    }
    azos_syscall::motor_host::set_manual_drive(manual_drive);
    // Pump, gripper, and shutter are recorded before they move.
    fn payload_effect(e: &azos_behavior::payload::PayloadEffect, op: &mut dyn FnMut() -> bool) -> bool {
        azos_actuation::effect_gate::issue_served(
            &Effect {
                kind: azos_actuation::effect_gate::KIND_PAYLOAD,
                class: if e.toward_safe { Class::Safe } else { Class::Reversible },
                subject: e.payload_type as u16,
                tid: azos_sched::current_task_tid(),
                a0: e.value as u32,
                a1: 0,
            },
            op,
        )
    }
    azos_behavior::payload::set_payload_gate(payload_effect);
    #[cfg(feature = "effect-spec")]
    wire_speculative_effects();
    // Missed deadline, and the inverse of a failed command. Lock-free: the entry holds the pins and the channel until release.
    // No second hold. A command fails only for a wheel this layer does not own, after a panic, or when one drive already holds it.
    azos_actuation::safe_state::register(
        KIND_MOTOR,
        azos_syscall::motor_host::drive_safe,
        azos_syscall::motor_host::drive_safe,
        azos_syscall::motor_host::release_safe,
    );
    kprintln!("[SAFETY] ring-3 motor effects recorded write-ahead (effect gate)");
    kprintln!("[SAFETY] motor effects watched against their deadline (safe-state sweep in sys-wdt)");
}

/// Dry run, held chain, and commit, wired behind `dry_drive`, `hold_drive`, and `spec_end`.
#[cfg(feature = "effect-spec")]
fn wire_speculative_effects() {
    use azos_actuation::effect_gate::{self, Class};
    use azos_actuation::effect_spec::{self, HoldError, Replay};
    use azos_actuation::{effect, kind::KIND_MOTOR};
    use azos_syscall::motor_host::{self as host, Ended, HoldReply, MotorEffect, MotorTiming, Receipt, Replayed};

    fn domain_of(tid: u32) -> u32 {
        let key = azos_sched::idx_for_tid(tid).map_or(azos_sched::domain::NONE, |i| {
            azos_sched::domain::root_of(azos_sched::task_domain(i))
        });
        if key == azos_sched::domain::NONE { 0x8000_0000 | tid } else { key }
    }
    fn dry(e: &MotorEffect, halted: bool) -> Receipt {
        let (effect, t) = gate_pair(e);
        if let Err((rule, n)) = effect::dry_kind(KIND_MOTOR, effect.class, e.wheel) {
            return Receipt { rule, verdict: effect::VERDICT_REFUSE, why: 0, n };
        }
        if halted {
            return Receipt { rule: host::RULE_NONE, verdict: effect::VERDICT_REFUSE, why: 0, n: [0; 3] };
        }
        let r = effect_gate::dry_run(&effect, &t);
        Receipt { rule: r.rule as u8, verdict: r.verdict as u8, why: r.why.map_or(0, |w| w as u8), n: r.numbers }
    }
    fn hold(e: &MotorEffect, halted: bool) -> HoldReply {
        let (effect, t) = gate_pair(e);
        if effect::admit_kind(KIND_MOTOR, effect.class, e.wheel, e.tid).is_err() {
            return HoldReply::NoDevice;
        }
        if halted {
            return HoldReply::Halted;
        }
        match effect_spec::hold(domain_of(e.tid), &effect, &t, azos_time::now()) {
            Ok(n) => HoldReply::Held(n as u32),
            Err(HoldError::Straight) => HoldReply::Straight,
            Err(HoldError::Refused { id, .. }) => HoldReply::Refused(id),
            Err(HoldError::Full { id }) => HoldReply::Full(id),
        }
    }
    fn motor_of(e: &effect_gate::Effect, t: &effect_gate::Timing) -> MotorEffect {
        MotorEffect {
            wheel: e.subject as u32, tid: e.tid, dir: e.a0, pct: e.a1,
            toward_safe: e.class == Class::Safe,
            timing: MotorTiming {
                deadline_ns: t.deadline_ns, placement_ns: t.placement_ns, commit_ns: t.commit_ns,
                safe_op: t.safe_op, compensate_op: t.compensate_op,
            },
            ep: 0,
        }
    }
    fn end(tid: u32, commit: bool, allowed: &dyn Fn(u32) -> bool) -> Ended {
        let domain = domain_of(tid);
        if !commit {
            return Ended { issued: 0, dropped: effect_spec::abort(domain), step: u32::MAX, expired: false, receipt: 0 };
        }
        let r = effect_spec::commit(domain, azos_time::now(), |e, t, permit| {
            match host::replay(&motor_of(e, t), tid, allowed, permit) {
                Replayed::Issued => Replay::Issued,
                Replayed::Halted => Replay::Halted,
                Replayed::Refused(receipt) => Replay::Refused(receipt),
                Replayed::NoDevice | Replayed::Denied => Replay::Denied,
            }
        });
        Ended {
            issued: r.issued, dropped: r.dropped, step: r.stopped.map_or(u32::MAX, |s| s.0),
            expired: r.expired, receipt: r.stopped.map_or(0, |s| s.1),
        }
    }
    fn receipt_gate(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> Result<(), u64> {
        let (effect, t) = gate_pair(e);
        effect_gate::issue(&effect, &t, || ((), op())).map_err(|r| r.receipt)
    }
    // `spec_end` replays up to EFFECT_SPEC_HELD drives, each inside the `drive` bound.
    const _: () = {
        assert!(
            effect_spec::HELD_MAX as u64 * host::DRIVE_DEADLINE_NS <= host::SPEC_END_DEADLINE_NS,
            "spec_end's deadline is below EFFECT_SPEC_HELD drives"
        );
    };
    host::set_spec_gates(dry, hold, end, receipt_gate);
    kprintln!("[SAFETY] speculative motor effects: dry run, held chain, commit through the gate");
}

/// Drivetrain loop, at the top of the hard real-time band.
pub const RT_MOTOR_PRIORITY: u32 = azos_sched::HARD_RT_PRIORITY;
/// Same band and CPU. This task writes the state rt-motor reads.
pub const FLIGHT_CTRL_PRIORITY: u32 = azos_sched::HARD_RT_PRIORITY;

/// PID, the motor-command watchdog, and the wheel writes.
pub static RT_MOTOR: azos_ext_api::EffectLoop = azos_ext_api::EffectLoop {
    name: "rt-motor",
    body: crate::rt_motor::rt_motor_task,
    priority: RT_MOTOR_PRIORITY,
};

/// PID, mixer, ESC writes, and the failsafes.
pub static FLIGHT_CTRL: azos_ext_api::EffectLoop = azos_ext_api::EffectLoop {
    name: "flight-ctrl",
    body: crate::flight_ctrl::flight_control_task,
    priority: FLIGHT_CTRL_PRIORITY,
};

#[cfg(feature = "effect-gate")]
const ROBOT_HOOKS: &[BootHook] = &[
    BootHook::Devices(azos_robot_sensors::register),
    BootHook::Effects(wire_motor_effects),
    BootHook::EffectLoop(&RT_MOTOR),
    BootHook::Tasks(crate::sensor_tasks::create),
    // The rows are in by this phase, and not yet at the effects phase.
    BootHook::Tasks(|_| { azos_syscall::motor_host::say_unknown_safe_states(); }),
    BootHook::Enforcer(&crate::enforce::ROBOT_ENFORCER),
    #[cfg(feature = "estop-ingress")]
    BootHook::Tasks(crate::estop_in::create_ingress_task),
    #[cfg(feature = "estop-ingress-release")]
    BootHook::Tasks(crate::estop_in::create_release_worker),
    BootHook::EffectLoop(&FLIGHT_CTRL),
    BootHook::ConfigChanged(crate::console::config_changed),
    BootHook::SecurityReport(crate::console::security_report),
    BootHook::RecoveryCommand(&azos_robot_bench::RECOVERY_BENCH),
];
#[cfg(not(feature = "effect-gate"))]
const ROBOT_HOOKS: &[BootHook] = &[
    BootHook::Devices(azos_robot_sensors::register),
    BootHook::EffectLoop(&RT_MOTOR),
    BootHook::Tasks(crate::sensor_tasks::create),
    BootHook::Enforcer(&crate::enforce::ROBOT_ENFORCER),
    #[cfg(feature = "estop-ingress")]
    BootHook::Tasks(crate::estop_in::create_ingress_task),
    #[cfg(feature = "estop-ingress-release")]
    BootHook::Tasks(crate::estop_in::create_release_worker),
    BootHook::EffectLoop(&FLIGHT_CTRL),
    BootHook::ConfigChanged(crate::console::config_changed),
    BootHook::SecurityReport(crate::console::security_report),
    BootHook::RecoveryCommand(&azos_robot_bench::RECOVERY_BENCH),
];

const _: () = assert!(azos_ext_api::enforcers_in(ROBOT_HOOKS) <= azos_actuation::enforce::MAX_ENFORCERS,
    "the robot registers more enforcers than the enforcement task runs");

/// Wheels, ESC, and payload. Ring-3 images start only after `gate_installed` is true.
pub static ROBOT: azos_ext_api::Manifest = azos_ext_api::Manifest {
    name: "robot",
    api_level: azos_ext_api::API_LEVEL,
    providers: &[azos_ext_api::Provider {
        name: "robot actuators",
        kinds: &[
            kind::KIND_MOTOR,
            kind::KIND_PAYLOAD,
            kind::KIND_ESC,
        ],
        stop: stop_robot_actuators,
        panic_stop: stop_robot_actuators_panic,
        on_latch: None,
        ready: Some(azos_robot::motor::motor_gate_installed),
    }],
    hooks: ROBOT_HOOKS,
};

/// Once, from `kernel_main`, after the file-ops seam and before `azos_actuation::gate::install`.
pub fn install() {
    // Registered first, so every latch stops the wheels, the ESC, and the payload.
    if let Err(e) = azos_actuation::providers::install(&ROBOT) {
        panic!("the robot extension's providers were refused: {:?}", e);
    }
    // Claim the kernel e-stop line before any ring-3 program can, with or without the network.
    let line = estop_line::line(
        azos_drv_bus::uart_bridge::BRIDGE_IN_BUILD,
        azos_drv_bus::uart_bridge::bridge_claim_for_estop(),
    );
    if !estop_line::report(line) {
        estop_line::mark_dead();
    }
    // Authority frames from the ring-3 behaviour engine.
    azos_syscall::authority_host::set_handler(crate::frames::submitted);

    #[allow(dead_code, reason = "dead only under `gate-skip-smoke`, which skips the call below")]
    fn actuation_gate(_id: u32, speed_pct: u32) -> u32 {
        // E-stop first. The latch outranks the envelope.
        if azos_behavior::safety::estop_is_active() { return 0; }
        // Tightest of the robot ceiling, the low-confidence cap, and the degrade level. One unsigned speed is passed as both sides.
        let s = speed_pct.min(100) as i32;
        let (l, _) = azos_behavior::safety::motor_envelope(s, s);
        if l <= 0 { 0 } else { l as u32 }
    }
    // `gate-skip-smoke` canary, off the default features. Skips only this `set_motor_gate` call.
    // Halt, denial records, and the ring-3 e-stop still arm, so boot only checks that `gate_speed`'s `None` clamps to 0.
    #[cfg(not(feature = "gate-skip-smoke"))]
    azos_robot::motor::set_motor_gate(actuation_gate);
    // The safety layer's verdict on every write. A stale one is a stop.
    fn l0_motor_cap() -> u32 {
        crate::enforce::l0_cap(azos_time::now()).clamp(0, 100) as u32
    }
    azos_robot::motor::set_motor_cap(l0_motor_cap);
    #[cfg(feature = "gate-skip-smoke")]
    kprintln!("[SAFETY] actuation gate SKIPPED (gate-skip-smoke) — motor writes must clamp to 0");

    // Direction pins, next to the duty gate. While halted, forward and backward never touch the pins, `rt_motor_task` included. Brake and coast still write, and the channel stays at duty 0.
    // Latched e-stop, or companion-loss containment (`DEGRADE_LEVEL_CONTAINED`, speed cap 0%).
    fn actuation_halt() -> bool {
        azos_behavior::safety::estop_is_active()
            || azos_caps::cap::degraded_active()
    }
    azos_robot::motor::set_motor_halt(actuation_halt);
    fn wheel_hold_owned(id: u32) -> bool {
        estop::stop_holds_noted() || held(kind::KIND_MOTOR, id)
    }
    azos_robot::motor::set_motor_hold_owned(wheel_hold_owned);
    azos_robot::motor::set_motor_arming(estop::estop_arming);
    kprintln!("[SAFETY] actuation gate armed (estop + envelope on every motor write)");

    // Only on a change of (id, direction, speed). `ch0` is the `MotorDir` discriminant (0 Forward, 1 Backward, 2 Brake, 3 Coast), `ch1` the speed 0-100, `ch2` and `ch3` stay 0.
    // Telemetry ring, not the flight recorder: losing a sample is acceptable, and there is no lock and no allocation.
    fn record_motor_change(id: u32, dir: azos_robot::motor::MotorDir, speed_pct: u32) {
        let now = azos_time::now();
        let dir_code = dir as u8;
        let speed = speed_pct.min(100);
        let (admit, catch_up) = admit_motor_record(
            id, dir_code, speed, now, azos_time::TIMER_FREQ);

        // The previous window dropped a change. Write that last value first so the ring stays in time order.
        if let Some((cdir, cspeed)) = catch_up {
            azos_behavior::logger::log_actuator_cmd(id as u8, cdir as i16, cspeed as i16, 0, 0);
            #[cfg(feature = "actuation-smoke")]
            kprintln!("[ACTREC] motor id={} dir={} duty={} telemetry={} (catch-up)",
                id, cdir, cspeed, azos_behavior::logger::telemetry_recorded());
        }

        if !admit { return; }
        azos_behavior::logger::log_actuator_cmd(id as u8, dir_code as i16, speed as i16, 0, 0);
        #[cfg(feature = "actuation-smoke")]
        kprintln!("[ACTREC] motor id={} dir={} duty={} telemetry={}",
            id, dir_code, speed, azos_behavior::logger::telemetry_recorded());
    }
    azos_robot::motor::set_motor_recorder(record_motor_change);
    kprintln!("[SAFETY] actuation record armed (motor commands logged on change)");

    // `flight_arm` needs the e-stop bit and cannot depend on `azos_behavior`: this crate already depends on `azos_flight`.
    // A wheel's ESC channel is refused. The others follow the halt rule and the envelope, and are recorded.
    azos_robot::set_cleared_at(estop::estop_cleared_at);
    azos_robot_drivers::esc::set_wheel_channel_probe(esc_channel_is_wheel);
    azos_robot_drivers::esc::set_throttle_gate(esc_throttle_gate);
    azos_robot_drivers::esc::set_arming(estop::estop_arming);
    estop::set_stop_release(release_robot_holds);
    estop::set_ground_hold(hold_ground_outputs);
    azos_actuation::watchdog::set_stall_bounds(
        azos_limits::ESTOP_STALL_GROUND_MS, azos_limits::ESTOP_STALL_FLIGHT_MS, azos_limits::ESTOP_STALL_FLIGHT_CUT);

    azos_flight::set_arm_gate(arm_refused);
    kprintln!("[SAFETY] flight-arm gate armed (refuses while e-stop latch holds)");
    if azos_limits::FLIGHT_CONTROL_UNPROVEN {
        azos_records::kwarn!("[FLIGHT] FLIGHT_CONTROL_UNPROVEN: a landing holds a fixed throttle and reads no altitude");
    }

    // Denial records and the ring-3 e-stop arm next, in `azos_actuation::gate::install`.
}
