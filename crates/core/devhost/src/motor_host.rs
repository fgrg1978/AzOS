// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Motor` interface the kernel hosts: one wheel of the drivetrain and the
//! drivetrain's PID loop, served on the `motor.0` / `motor.1` endpoints
//! (`azos_devif::Motor`). It replaces the typed motor calls (550-555, 560, 576,
//! 578, 584) and `SYS_ROBOT_ESTOP`; the authority is the same, stated as
//! op classes on the endpoint capability.
//!
//! * **Per-wheel ops** (`speed`, `drive`, `direction`) need `WRITE` and are
//!   resolved WITHOUT the containment step: whether a command may move the
//!   wheel is decided one level down, in `azos_robot::motor_set_reporting`.
//!   While an e-stop is latched or containment is armed it carries out brake
//!   and coast and refuses forward and backward, so
//!   refusing a stop here would leave a task that may drive unable to stop.
//! * **Pair-wide ops** (the PID loop) command the whole drivetrain in one
//!   operation, so they need `WRITE` on BOTH wheels' endpoints and a contained
//!   system refuses them (disabling the loop included: it leaves the wheels as
//!   they were and lets `rt_motor_task` apply the open-loop command).
//!   The loop is the actuator driver's (`board-io`): without it these ops, once
//!   authorised, read as not ready.
//! * `estop` needs `WRITE` on any wheel and is never refused for containment.
//!
//! * **Write-ahead receipts** (innovation B1): the three per-wheel ops reach the
//!   motor layer through the effect gate ([`set_effect_gate`], installed by
//!   `azos_actuation::gate::install`), which commits the op's record to the
//!   flight recorder first and refuses a motion op when it cannot. An op toward
//!   a safe state (a stop, brake, coast) is never refused, and a motion op the
//!   halt rule refuses anyway is not recorded (nothing moves). A refusal answers
//!   `REFUSED` and nothing reaches the wheel. The receipt (a decision record
//!   id) lives in the decision journal for `why`; the `Motor` reply carries an
//!   outcome code only. `estop` is not an effect of this kind: it is the stop
//!   itself and waits for no record.
//!
//! * **The control loop's contract.** A drivetrain command takes its record
//!   where it enters `CH_MOTOR_CMD` ([`drivetrain_command_via`], through the
//!   gate); the kernel's 1 kHz loop (`rt_motor_task`) only replays it, held to
//!   the halt rule and the envelope on every write, and never calls the gate:
//!   a full recorder queue must not be able to refuse the control loop. So
//!   every source the loop drives from must take its record at its own
//!   ingress, as this one does. The operator's RC override takes its records
//!   where the enforcer publishes the sticks (`azos_safety_core::enforce`),
//!   the same wheel effects ([`command_effect`]) on the stop's admission: a
//!   human taking control is recorded when there is room and never refused.
//!
//! * **Deadline or safe state** (innovation B2): each of those ops also hands
//!   the gate its contract: the op's IDL `#[deadline_ns]`, the server's
//!   placement latency (the op's `#[budget_us]`, or the call budget of the
//!   ring-3 driver the wheel's `[device.motor.N]` row names) and the row's
//!   `commit_ns`, `safe_state` and `compensate` ([`MotorTiming`]). The gate refuses
//!   an op whose contract cannot be met, watches an admitted one, and has
//!   the kernel drive the wheel to its safe state ([`drive_safe`], the
//!   motor layer's own lock-free safe-state entry, never the wheel's locks or
//!   the driver) when the watch finds it overdue. A wheel held there takes
//!   stops only, and no stop lifts the hold: it lasts `B2_HOLD_MIN_MS` and
//!   then ends only with the operator's signed release
//!   (`azos_actuation::safe_state::release`), so this module keeps no
//!   listener for stops. A wheel's row is optional: with none, the wheel's
//!   safe state is a coast and there is no commit time and no inverse.
//!
//! The wheel is the endpoint's badge; there is no id argument that could
//! disagree with it. Every refusal by class is recorded as a capability
//! denial (`Caller::deny`), a refusal by the halt rule is not (it is the
//! safety system working).

#[cfg(not(feature = "use-robot"))]
use crate::no_robot::{robot as azos_robot};
use azos_abi::cap::CapPerms;
use azos_devif::motor::{DIR_BACKWARD, DIR_BRAKE, DIR_COAST, DIR_FORWARD, WHEELS};
use azos_devif::{key, outcome, Out};
use azos_robot::{motor_halted, motor_release, motor_safe_state, motor_set_reporting, motor_stop_reporting, MotorDir, MOTOR_REFUSED_HALTED};


use crate::caller::Caller;

/// What a motor op declares about its timing and its wheel's inverse ops
/// (the gate's `Timing`; this crate cannot name the actuation crate). The
/// ops are this module's `OP_*` codes, 0 for none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MotorTiming {
    /// The op's `#[deadline_ns]`.
    pub deadline_ns: u64,
    /// The server's placement latency.
    pub placement_ns: u64,
    /// The wheel row's `commit_ns` (0: none declared).
    pub commit_ns: u64,
    /// The op that drives the wheel to its safe state.
    pub safe_op: u8,
    /// The op that undoes a failed command (0: none declared).
    pub compensate_op: u8,
}

impl MotorTiming {
    /// A stop declares nothing: it is never refused or watched.
    pub const NONE: MotorTiming =
        MotorTiming { deadline_ns: 0, placement_ns: 0, commit_ns: 0, safe_op: 0, compensate_op: 0 };

    /// This timing for an op caused by a call that carries a deadline with
    /// `left_ns` left (`None`: none): the effect's deadline is the sooner of its
    /// op's and the call's ([`azos_abi::ipc_msg::effect_deadline_ns`]), so the gate
    /// refuses an effect that no longer fits what is left of the chain's deadline.
    /// A stop ([`MotorTiming::NONE`]) is never held to one.
    pub const fn under_chain(mut self, left_ns: Option<u64>) -> MotorTiming {
        if self.safe_op != 0 || self.deadline_ns != 0 || self.placement_ns != 0 || self.commit_ns != 0 {
            self.deadline_ns = azos_abi::ipc_msg::effect_deadline_ns(self.deadline_ns, left_ns);
        }
        self
    }
}

/// A motor op as the effect gate sees it: which wheel, who asked, what was
/// asked (`dir` is a `DIR_*` code, `pct` the duty) and whether it moves the
/// wheel toward its safe state (brake, coast, duty 0), which is never refused.
#[derive(Clone, Copy)]
pub struct MotorEffect {
    pub wheel: u32,
    pub tid: u32,
    pub dir: u32,
    pub pct: u32,
    pub toward_safe: bool,
    pub timing: MotorTiming,
    /// The raw handle of the capability the op came through: the `QUOTA`
    /// caveats of its warrant are charged one reversible effect each, a stop
    /// none (0: no capability, as for the kernel's own commands).
    pub ep: u32,
}

/// The effect gate: commit the effect's record, then run `op`; `false` when
/// the effect was refused and `op` did not run. `op` returns whether the
/// wheel took the command (`false`: a fault, which the gate undoes with the
/// row's `compensate` op).
pub type EffectGate = fn(&MotorEffect, &mut dyn FnMut() -> bool) -> bool;

azos_common::ro_hook! {
    /// The installed gate, 0 until `azos_actuation::gate::install` runs. Without
    /// one the op runs unrecorded, as the motor layer's own gate, halt query and
    /// recorder do before their install: the loader refuses to start a ring-3
    /// image while `gate_installed()` is false, so no ring-3 op can reach this
    /// before the gate is in.
    static EFFECT_GATE: EffectGate;
}

/// Install the effect gate (the kernel, at boot, once).
pub fn set_effect_gate(gate: EffectGate) {
    EFFECT_GATE.set(gate);
}

/// Does an installed effect provider own the motor kind? `false`: the image
/// has no wheels, and the check has written the refusal's receipt.
pub type ProviderCheck = fn(&MotorEffect) -> bool;

azos_common::ro_hook! {
    /// The installed check (`azos_actuation::gate::motor_served`), 0 until the
    /// kernel installs it before the actuation gate, which every image does. Unset reads as no provider: fail closed.
    static PROVIDER_CHECK: ProviderCheck;
}

/// Install the provider check (the kernel, at boot, once).
pub fn set_provider_check(check: ProviderCheck) {
    PROVIDER_CHECK.set(check);
}

// ── Speculative effects (R6, Kconfig `EFFECT_SPECULATION`) ─────────────────
//
// The ops `dry_drive`, `hold_drive` and `spec_end` reach the effect gate
// through the hooks below, installed by `azos_safety_core::actuation` only
// when the image has the feature; unset, the ops answer `UNSUPPORTED`.

/// The IDL deadlines of `drive` and of `spec_end`: a commit replays one drive
/// per held effect, so the second must cover `EFFECT_SPEC_HELD` of the first
/// (asserted where the gates are wired).
pub const DRIVE_DEADLINE_NS: u64 = azos_devif::motor::MotorIdl::OPS[(azos_devif::motor::MotorIdl::OP_DRIVE - 1) as usize].deadline_ns;
pub const SPEC_END_DEADLINE_NS: u64 = azos_devif::motor::MotorIdl::OPS[(azos_devif::motor::MotorIdl::OP_SPEC_END - 1) as usize].deadline_ns;

/// The rule number of a receipt that names no decision rule: the motor layer's
/// own refusal while the machine is halted for motion writes no record.
pub const RULE_NONE: u8 = 255;

/// What a dry run answers: the rule and verdict of the decision record the
/// real call would write (or the verdict it would pass with) and its numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub rule: u8,
    pub verdict: u8,
    /// The gate's reason number for a refusal; 0 for none.
    pub why: u8,
    pub n: [u64; 3],
}

/// What a hold came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldReply {
    /// Kept; the chain's length.
    Held(u32),
    /// The gate would refuse it now (the receipt's decision record id).
    Refused(u64),
    /// The Domain's chain is full (the decision record id).
    Full(u64),
    /// A stop: not held, to be carried out now.
    Straight,
    /// No provider owns the motor kind.
    NoDevice,
    /// The machine is halted for motion.
    Halted,
}

/// How a chain ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    pub issued: u32,
    pub dropped: u32,
    /// The step the chain stopped at; `u32::MAX` for none.
    pub step: u32,
    pub expired: bool,
    /// The refusal's decision record id.
    pub receipt: u64,
}

/// `dry_drive`'s gate: the effect and whether the machine is halted for motion.
pub type DryGate = fn(&MotorEffect, bool) -> Receipt;
/// `hold_drive`'s gate, with the same two arguments.
pub type HoldGate = fn(&MotorEffect, bool) -> HoldReply;
/// `spec_end`'s gate: the caller's task, whether to commit, and whether the
/// caller holds `WRITE` now on the endpoint of a wheel.
pub type EndGate = fn(u32, bool, &dyn Fn(u32) -> bool) -> Ended;
/// The effect gate for a step of a commit: like [`EffectGate`], with the
/// refusal's receipt.
pub type ReceiptGate = fn(&MotorEffect, &mut dyn FnMut() -> bool) -> Result<(), u64>;

azos_common::ro_hook! {
    static DRY_GATE: DryGate;
}
azos_common::ro_hook! {
    static HOLD_GATE: HoldGate;
}
azos_common::ro_hook! {
    static END_GATE: EndGate;
}
azos_common::ro_hook! {
    static RECEIPT_GATE: ReceiptGate;
}

/// Install the speculative gates (the kernel, at boot, once).
pub fn set_spec_gates(dry: DryGate, hold: HoldGate, end: EndGate, receipt: ReceiptGate) {
    DRY_GATE.set(dry);
    HOLD_GATE.set(hold);
    END_GATE.set(end);
    RECEIPT_GATE.set(receipt);
}

/// Host tests: forget the speculative gates (hooks are process-wide there).
#[cfg(not(target_os = "none"))]
pub fn clear_spec_gates_for_tests() {
    DRY_GATE.clear_for_tests();
    HOLD_GATE.clear_for_tests();
    END_GATE.clear_for_tests();
    RECEIPT_GATE.clear_for_tests();
}

/// One step of a commit, as the host sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replayed {
    Issued,
    /// The machine is halted for motion: the motor layer refuses and writes no record.
    Halted,
    /// The gate refused it, with its receipt.
    Refused(u64),
    NoDevice,
    /// The committer's authority or the holder's standing did not carry the
    /// step: see [`replay`].
    Denied,
}

/// The device op of an admitted drive: write the wheel and note `commander`
/// (the task whose exit stops it) as `drive` does. Whether the wheel took it.
fn apply(e: &MotorEffect, commander: u32) -> bool {
    let Some(d) = direction_of(e.dir) else { return false };
    let (rc, applied) = motor_set_reporting(e.wheel, d, e.pct);
    crate::motor_commander::note(e.wheel, commander, applied);
    took(rc)
}

/// Issue a held drive as `drive` would now: the provider check, the halt rule
/// before any record, then the effect gate (so the world as it is decides).
/// The wheel is noted against `committer`, the task that ended the chain, not
/// the holder, which may be gone. Nothing of the hold's authority is carried:
/// the step is `Denied` unless the holder is still a live task of the
/// committer's Domain (a reused tid would run it under another label) and
/// `allowed` says the committer holds `WRITE` on the wheel now.
pub fn replay(e: &MotorEffect, committer: u32, allowed: &dyn Fn(u32) -> bool) -> Replayed {
    fn root(tid: u32) -> Option<u32> {
        azos_sched::idx_for_tid(tid).map(|i| azos_sched::domain::root_of(azos_sched::task_domain(i)))
    }
    let holder_here = {
        let h = root(e.tid);
        h.is_some() && h == root(committer)
    } || cfg!(feature = "spec-replay-holder-canary");
    if !holder_here || !allowed(e.wheel) {
        return Replayed::Denied;
    }
    match PROVIDER_CHECK.get() {
        Some(served) if served(e) => {}
        _ => return Replayed::NoDevice,
    }
    if !e.toward_safe && motor_halted() && !cfg!(feature = "spec-replay-halted-canary") {
        return Replayed::Halted;
    }
    match RECEIPT_GATE.get() {
        Some(gate) => match gate(e, &mut || apply(e, committer)) {
            Ok(()) => Replayed::Issued,
            Err(receipt) => Replayed::Refused(receipt),
        },
        None => {
            apply(e, committer);
            Replayed::Issued
        }
    }
}

/// Forget the provider check: host-test hygiene (the hook is process-wide).
#[cfg(not(target_os = "none"))]
pub fn clear_provider_check_for_tests() {
    PROVIDER_CHECK.clear_for_tests();
}

/// Why a motor op did not reach a wheel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unissued {
    /// The effect gate refused it, with its receipt.
    Refused,
    /// No effect provider owns the motor kind, so there is no wheel; refused
    /// with a receipt.
    NoDevice,
}

impl Unissued {
    /// The interface's outcome for it.
    fn outcome(self) -> u32 {
        match self {
            Unissued::Refused => outcome::REFUSED,
            Unissued::NoDevice => outcome::UNSUPPORTED,
        }
    }
}

/// Safe-state / compensating ops of a wheel (the codes of [`drive_safe`]).
/// `coast` and `stop` are the motor layer's lock-free safe state; a row naming
/// any other op (`brake`: there is no lock-free brake) gets
/// [`OP_UNSUPPORTED`], which the driver refuses, so the miss is recorded as a
/// safe state the kernel could not reach instead of being taken for one.
pub const OP_COAST: u8 = 1;
pub const OP_STOP: u8 = 2;
pub const OP_UNSUPPORTED: u8 = 255;

/// The op a row names, as a code; 0 for none.
fn op_code(name: &[u8]) -> u8 {
    match name {
        b"" => 0,
        b"coast" => OP_COAST,
        b"stop" => OP_STOP,
        _ => OP_UNSUPPORTED,
    }
}

/// Drive `wheel` to its safe state with `op`, without a lock the stalled path
/// may hold: `azos_robot::motor_safe_state` writes both direction pins low and
/// the duty 0 through the lock-free GPIO and PWM writers, from the pin wiring
/// the motor layer published at init, and brings the motor table in step. The
/// kernel's own hold on the wheel, used by the watch
/// (`azos_actuation::safe_state`) when the wheel's op missed its deadline and
/// for a failed command's inverse. `false` for an op this module does not
/// implement or a wheel that is not initialised.
pub fn drive_safe(wheel: u16, op: u8) -> bool {
    if (wheel as u32) >= WHEELS || !matches!(op, OP_COAST | OP_STOP) {
        return false;
    }
    motor_safe_state(wheel as u32)
}

/// Lift the hold [`drive_safe`] put on `wheel`'s pins and channel: the
/// kernel's release of the device, after the operator's signed warrant
/// (`azos_actuation::safe_state::release`). `false` for a wheel that is not
/// initialised.
pub fn release_safe(wheel: u16) -> bool {
    (wheel as u32) < WHEELS && motor_release(wheel as u32)
}

/// The contract of per-wheel op `op` (an `OP_*` of `azos_devif::motor::MotorIdl`)
/// on `wheel`: the IDL's deadline and server bound, then the wheel's row.
fn timing_of(toward_safe: bool, wheel: u32, op: u16) -> MotorTiming {
    if toward_safe {
        return MotorTiming::NONE;
    }
    // Under a call that carries a deadline (`khost::serve_admitted`): held to
    // what is left of it.
    let left = azos_sched::current_task_slot().and_then(|(slot, _)| {
        let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
        crate::hosted_deadline::hosted_left(slot, now)
    });
    timing_of_op(wheel, op).under_chain(left)
}

/// [`timing_of`] for an op that moves the wheel: the IDL's contract and the row.
fn timing_of_op(wheel: u32, op: u16) -> MotorTiming {
    let info = &azos_devif::motor::MotorIdl::OPS[(op - 1) as usize];
    let mut t = MotorTiming {
        deadline_ns: info.deadline_ns,
        placement_ns: info.budget_us as u64 * 1_000,
        commit_ns: 0,
        safe_op: OP_COAST,
        compensate_op: 0,
    };
    let Some(topo) = azos_topology::state::get() else { return t };
    let name = [b'm', b'o', b't', b'o', b'r', b'.', b'0' + wheel as u8];
    let Some(row) = topo.devices().iter().find(|d| d.name.as_bytes() == &name[..]) else { return t };
    t.commit_ns = row.commit_ns;
    if !row.safe_state.is_empty() {
        t.safe_op = op_code(row.safe_state.as_bytes());
    }
    t.compensate_op = op_code(row.compensate.as_bytes());
    // A ring-3 driver is called through its endpoint: its row's call budget
    // is what one call costs from here, if that is more than the server bound.
    if !row.driver.is_empty() {
        if let Some(task) = topo.find_task(&row.driver) {
            if task.place.host == azos_topology::placement::Host::Ring3 {
                t.placement_ns = t.placement_ns.max(task.place.call_budget_us as u64 * 1_000);
            }
        }
    }
    t
}

/// Run `op` through the effect gate: `Ok` with its result, or `Err` when it
/// was refused (no provider owns the motor kind, or the gate refused it) and
/// `op` did not run. `op` returns its result and whether the wheel took the
/// command.
fn through_gate<R>(e: &MotorEffect, op: impl FnOnce() -> (R, bool)) -> Result<R, Unissued> {
    match PROVIDER_CHECK.get() {
        Some(served) if served(e) => {}
        _ => return Err(Unissued::NoDevice),
    }
    // The halt rule is checked BEFORE a record is committed. While it holds
    // (a latched e-stop or containment), the motor layer refuses a motion op
    // itself: nothing moves, so there is no effect to record, and a record
    // would pin ring space for an op that does not happen (a halted task could
    // fill the ring with them and make other tasks' motion `RingFull`). The op
    // still runs, for the motor layer's own answer: it writes duty 0 and
    // returns `MOTOR_REFUSED_HALTED`. The halt query is read twice, here and
    // in the motor layer. A latch landing between the reads leaves a record
    // without an effect (harmless); a latch lifted between them (the
    // operator's clear, in the same microseconds as a motion op) lets one op
    // through with no record: a window of a few instructions, accepted.
    if !e.toward_safe && motor_halted() {
        return Ok(op().0);
    }
    // A quota counts the effects that reach the gate: a reversible one takes a
    // count (or is refused when the quota is spent), a stop takes none and is
    // never refused (a spent quota is recorded as an overrun).
    if e.ep != 0 {
        effect_authority(e)?;
    }
    let Some(gate) = EFFECT_GATE.get() else {
        return Ok(op().0);
    };
    let (mut op, mut out) = (Some(op), None);
    let issued = gate(e, &mut || match op.take().map(|f| f()) {
        Some((r, landed)) => { out = Some(r); landed }
        None => false,
    });
    match out {
        Some(r) if issued => Ok(r),
        _ => Err(Unissued::Refused),
    }
}

/// The capability an effect came through: a wheel as it was (wired again since)
/// carries out a stop and nothing else, and a reversible effect takes one
/// count of its quota. Not generic and not inlined: `through_gate` is
/// instantiated once an op, and this holds the table read once.
#[inline(never)]
fn effect_authority(e: &MotorEffect) -> Result<(), Unissued> {
    let h = azos_abi::cap::CapHandle(e.ep);
    let checked = azos_caps::cap_store::read_table(e.tid, |t| {
        if !e.toward_safe
            && !cfg!(feature = "device-gen-unchecked-canary")
            && t.ext_of(h).is_some_and(|x| crate::caller::device_moved(azos_devif::key::MOTOR, &x))
        {
            return Err(azos_caps::cap::CapError::Stale);
        }
        t.charge_effect(h, e.toward_safe)
    });
    match checked {
        Some(Err(azos_caps::cap::CapError::Stale)) => {
            crate::denial::note(e.tid, azos_abi::cap::ty::ENDPOINT, azos_caps::cap::CapError::Stale);
            Err(Unissued::Refused)
        }
        Some(Err(_)) => Err(Unissued::Refused),
        _ => Ok(()),
    }
}

/// Did the motor layer take the command? A fault is a wheel it does not have
/// or a halt after a panic; the halt rule's own refusal moved nothing by
/// design and is not a failure.
fn took(rc: i32) -> bool {
    rc >= 0 || rc == MOTOR_REFUSED_HALTED
}

/// Does `dir` at `pct` move a wheel toward rest?
fn toward_safe(dir: u32, pct: u32) -> bool {
    pct == 0 || dir == DIR_BRAKE || dir == DIR_COAST
}

/// `drive` of `wheel` at `pct` in direction `dir`, as the effect gate sees it.
fn drive_effect(wheel: u32, tid: u32, dir: u32, pct: u32) -> MotorEffect {
    let safe = toward_safe(dir, pct);
    MotorEffect { wheel, tid, dir, pct, toward_safe: safe,
                  timing: timing_of(safe, wheel, azos_devif::motor::MotorIdl::OP_DRIVE), ep: 0 }
}

/// One wheel's `speed` op for task `tid`: 0 coasts, anything else drives
/// forward. **The one path of a speed command from ring 3**: the `Motor`
/// interface's `speed`, called or submitted as an io_ring `OP_CALL`, comes
/// here. The effect gate first (the
/// write-ahead record, a held wheel's refusal, the deadline watch, the
/// provenance of `tid`), then the motor layer with its halt rule and
/// envelope, then the commander note that lets `tid`'s exit stop the wheel
/// (`motor_commander`). `Ok` with the motor layer's code and the duty its
/// write left (see `MotorServer::speed` for why that, and not a read back);
/// `Err` when the gate refused and nothing reached the wheel.
pub fn wheel_speed(id: u32, tid: u32, pct: u32) -> Result<(i32, Option<u32>), Unissued> {
    wheel_speed_via(id, tid, 0, pct)
}

/// [`wheel_speed`] for a command that came through the capability `ep` (a raw
/// handle in `tid`'s table), whose `QUOTA` caveats it charges.
pub fn wheel_speed_via(id: u32, tid: u32, ep: u32, pct: u32) -> Result<(i32, Option<u32>), Unissued> {
    let dir = if pct == 0 { DIR_COAST } else { DIR_FORWARD };
    let effect = MotorEffect { wheel: id, tid, dir, pct, toward_safe: toward_safe(dir, pct),
                               timing: timing_of(toward_safe(dir, pct), id, azos_devif::motor::MotorIdl::OP_SPEED), ep };
    let (rc, applied) = through_gate(&effect, || {
        let r = if pct == 0 {
            motor_stop_reporting(id)
        } else {
            motor_set_reporting(id, MotorDir::Forward, pct)
        };
        (r, took(r.0))
    })?;
    crate::motor_commander::note(id, tid, applied);
    Ok((rc, applied))
}

/// `wheel`'s half `v` (a signed duty percent) of a drivetrain command from
/// `tid`, as the effect gate sees it: backward below 0, toward rest at 0. The
/// one mapping for every source the drivetrain loop drives from (the command
/// channel here, the RC override at its own ingress).
pub fn command_effect(wheel: u32, v: i32, tid: u32, ep: u32) -> MotorEffect {
    let (dir, pct) = if v < 0 { (DIR_BACKWARD, v.unsigned_abs()) } else { (DIR_FORWARD, v as u32) };
    let safe = toward_safe(dir, pct);
    MotorEffect { wheel, tid, dir, pct, toward_safe: safe,
                  timing: timing_of(safe, wheel, azos_devif::motor::MotorIdl::OP_COMMAND), ep }
}

/// The drivetrain's `command` op for task `tid`: each wheel's effect through
/// the gate in turn (its write-ahead record, a held wheel's refusal, the
/// deadline watch, `tid`'s provenance), the command published to the
/// drivetrain's effect loop inside the right wheel's, so it reaches the loop
/// only with both admitted; then each wheel noted against `tid`, so its exit
/// stops them. Neither op can fail once admitted (the loop applies the
/// command later, under its own envelope and halt rule), so the gate never
/// compensates, and a wheel's inverse never puts a hold on it for a command
/// that moved nothing. The halt rule is the caller's.
///
/// Each half stands on its own record: a stop half (`toward_safe`) whose
/// partner is refused is still published, with the partner's last command
/// left as it was, so a refusal on one wheel never leaves the other's
/// committed stop unapplied.
pub fn drivetrain_command(left: i32, right: i32, tid: u32) -> Result<(), Unissued> {
    drivetrain_command_via(left, right, tid, 0)
}

/// [`drivetrain_command`] through the capability `ep`: its `QUOTA` is charged
/// once for the command, at the first wheel that is not toward rest (a command
/// that rests both wheels is a stop and takes none).
pub fn drivetrain_command_via(left: i32, right: i32, tid: u32, ep: u32) -> Result<(), Unissued> {
    let effect = |wheel: u32, v: i32, ep: u32| command_effect(wheel, v, tid, ep);
    let right_pays = left == 0 && right != 0;
    let (l, r) = (effect(0, left, if right_pays { 0 } else { ep }), effect(1, right, if right_pays { ep } else { 0 }));
    let l_res = through_gate(&l, || ((), true));
    let r_res = match &l_res {
        Ok(()) => through_gate(&r, || {
            azos_robot::motor_cmd_publish(left, right);
            ((), true)
        }),
        Err(e) if r.toward_safe => {
            let _ = through_gate(&r, || {
                azos_robot::motor_cmd_publish(azos_robot::motor_cmd_read().speed_l, right);
                ((), true)
            });
            Err(*e)
        }
        Err(e) => Err(*e),
    };
    if l_res.is_ok() && r_res.is_err() && l.toward_safe {
        #[cfg(not(feature = "drivetrain-half-canary"))]
        azos_robot::motor_cmd_publish(left, azos_robot::motor_cmd_read().speed_r);
    }
    if l_res.is_ok() && (r_res.is_ok() || l.toward_safe) {
        crate::motor_commander::note(0, tid, Some(l.pct));
    }
    if r_res.is_ok() || (l_res.is_err() && r.toward_safe) {
        crate::motor_commander::note(1, tid, Some(r.pct));
    }
    l_res.and(r_res)
}

/// May an io_ring pass serve a `Motor` call? A wheel is a PWM duty and the
/// board's direction pins, register writes on every backend
/// (`pwm::write_may_sleep`; the board's GPIO controller does not sleep).
pub(crate) fn ring_served(badge: u32) -> bool {
    crate::devices::pwm_ring_served(badge)
}

/// The `Motor` interface served for one caller.
pub struct MotorServer(pub Caller);

/// An op's outcome from the motor layer's return code: `0` and positive are
/// served, the halt rule's refusal is `REFUSED`, any other negative is a fault
/// (a wheel the layer has not initialised).
fn outcome_of(rc: i32) -> u32 {
    if rc == MOTOR_REFUSED_HALTED {
        outcome::REFUSED
    } else if rc < 0 {
        outcome::FAULT
    } else {
        outcome::OK
    }
}

/// The return code the `[ACTSMOKE]` markers have always printed: the halt
/// rule's refusal as the contained-write errno, anything else as it came.
#[cfg(feature = "actuation-smoke")]
fn marker_rc(rc: i32) -> i64 {
    if rc == MOTOR_REFUSED_HALTED { azos_abi::error::Status::Again.to_syscall_ret() } else { rc as i64 }
}

fn direction_of(dir: u32) -> Option<MotorDir> {
    match dir {
        DIR_FORWARD => Some(MotorDir::Forward),
        DIR_BACKWARD => Some(MotorDir::Backward),
        DIR_BRAKE => Some(MotorDir::Brake),
        DIR_COAST => Some(MotorDir::Coast),
        _ => None,
    }
}

impl MotorServer {
    /// The wheel the badge names.
    fn wheel(&self) -> Result<u32, u32> {
        if self.0.badge < WHEELS {
            Ok(self.0.badge)
        } else {
            Err(outcome::BAD_ARGUMENT)
        }
    }

    /// The gate of a per-wheel command: `WRITE` held (containment is NOT asked
    /// here, the halt rule is the motor layer's), and the badge names a wheel.
    fn wheel_writer<T: Default>(&self) -> Result<u32, Out<T>> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Err(Out::err(outcome::DENIED));
        }
        self.wheel().map_err(Out::err)
    }

    /// The gate of a pair-wide op: `WRITE` (containment refuses it) on this
    /// wheel's endpoint AND on the other wheel's in the same table.
    fn pair<T: Default>(&self) -> Result<(), Out<T>> {
        self.0.gate::<T>(CapPerms::WRITE)?;
        let other = match self.wheel() {
            Ok(w) => 1 - w,
            Err(c) => return Err(Out::err(c)),
        };
        if !self.0.also_holds(key::MOTOR, other, CapPerms::WRITE, false) {
            self.0.deny_missing();
            return Err(Out::err(outcome::DENIED));
        }
        Ok(())
    }
}

impl azos_devif::Motor for MotorServer {
    fn command(&mut self, left: i32, right: i32) -> Out<()> {
        // `WRITE` on both wheels, and no containment step: a stop must reach
        // the loop whatever the system's state; the halt rule refuses motion.
        if let Err(o) = self.wheel_writer::<()>() {
            return o;
        }
        let other = 1 - self.0.badge;
        if !self.0.also_carries(key::MOTOR, other, CapPerms::WRITE, (left, right) == (0, 0)) {
            self.0.deny_missing();
            return Out::err(outcome::DENIED);
        }
        if left.unsigned_abs() > 100 || right.unsigned_abs() > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if (left, right) != (0, 0) && motor_halted() {
            return Out::err(outcome::REFUSED);
        }
        match drivetrain_command_via(left, right, self.0.tid, self.0.ep) {
            Ok(()) => Out::ok(()),
            Err(u) => Out::err(u.outcome()),
        }
    }

    fn dry_drive(&self, dir: u32, pct: u32) -> Out<[u64; 2]> {
        let id = match self.wheel_writer::<[u64; 2]>() {
            Ok(id) => id,
            Err(o) => return o,
        };
        if direction_of(dir).is_none() || pct > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let Some(dry) = DRY_GATE.get() else { return Out::err(outcome::UNSUPPORTED) };
        let effect = drive_effect(id, self.0.tid, dir, pct);
        let r = dry(&effect, !effect.toward_safe && motor_halted());
        const N40: u64 = (1 << 40) - 1;
        Out::ok([(r.rule as u64) << 56 | (r.verdict as u64) << 48 | (r.why as u64) << 40 | r.n[2] & N40, r.n[1]])
    }

    fn hold_drive(&mut self, dir: u32, pct: u32) -> Out<u64> {
        let id = match self.wheel_writer::<u64>() {
            Ok(id) => id,
            Err(o) => return o,
        };
        if direction_of(dir).is_none() || pct > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let Some(hold) = HOLD_GATE.get() else { return Out::err(outcome::UNSUPPORTED) };
        let effect = drive_effect(id, self.0.tid, dir, pct);
        // A stop is never held: the ordinary drive, through the gate, now.
        let reply = if effect.toward_safe && !cfg!(feature = "spec-hold-stop-canary") { HoldReply::Straight } else { hold(&effect, motor_halted()) };
        match reply {
            HoldReply::Held(n) => Out::ok(n as u64),
            HoldReply::Refused(seq) => Out::new(outcome::REFUSED, crate::denial::receipt(self.0.tid, seq)),
            HoldReply::Halted => Out::err(outcome::REFUSED),
            HoldReply::Full(seq) => Out::new(outcome::NO_RESOURCE, crate::denial::receipt(self.0.tid, seq)),
            HoldReply::NoDevice => Out::err(outcome::UNSUPPORTED),
            HoldReply::Straight => {
                let out = azos_devif::Motor::drive(self, dir, pct);
                Out::new(out.code, 0)
            }
        }
    }

    fn spec_end(&mut self, commit: bool) -> Out<[u64; 2]> {
        if let Err(o) = self.wheel_writer::<[u64; 2]>() {
            return o;
        }
        let me = &self.0;
        // The committer's authority now, for every wheel in the chain.
        let allowed = |wheel: u32| {
            cfg!(feature = "spec-end-any-wheel-canary")
                || wheel < WHEELS && (wheel == me.badge || me.also_carries(key::MOTOR, wheel, CapPerms::WRITE, false))
        };
        let Some(end) = END_GATE.get() else { return Out::err(outcome::UNSUPPORTED) };
        let e = end(self.0.tid, commit, &allowed);
        let n = |v: u32| v.min(0xFFFF) as u64;
        Out::ok([n(e.issued) << 48 | n(e.dropped) << 32 | n(e.step) << 16 | e.expired as u64, crate::denial::receipt(self.0.tid, e.receipt)])
    }

    fn speed(&mut self, pct: u32) -> Out<()> {
        let id = match self.wheel_writer::<()>() {
            Ok(id) => id,
            Err(o) => return o,
        };
        // Refused, not clamped: the motor layer clamps to 100, so a reverse
        // written as `u32` would drive forward at full speed.
        if pct > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let (rc, applied) = match wheel_speed_via(id, self.0.tid, self.0.ep, pct) {
            Ok(r) => r,
            Err(u) => return Out::err(u.outcome()),
        };

        // The marker that says ring 3 COMMANDED a motor, not merely that it
        // ran. **It reports the duty the write itself left on the channel, not
        // the value that was asked for**, read inside the critical section
        // that performs the write (`motor_set_reporting`): a second look at
        // the channel would race `rt_motor_task`, which drives the same two
        // wheels every control tick. The gap between `ask` and `duty` is where
        // the safety envelope shows up. Only under `actuation-smoke`, and off
        // in every shipped build: a UART write costs ~160 us per 64 bytes
        // under QEMU, on the actuation path.
        #[cfg(feature = "actuation-smoke")]
        {
            let duty = applied.map(|d| d as i64).unwrap_or(-1);
            azos_records::kprintln!(
                "[ACTSMOKE] ring3 motor id={} ask={} duty={} rc={}",
                id, pct, duty, marker_rc(rc));
        }
        #[cfg(not(feature = "actuation-smoke"))]
        let _ = applied;
        Out::new(outcome_of(rc), ())
    }

    fn drive(&mut self, dir: u32, pct: u32) -> Out<()> {
        let id = match self.wheel_writer::<()>() {
            Ok(id) => id,
            Err(o) => return o,
        };
        let Some(d) = direction_of(dir) else { return Out::err(outcome::BAD_ARGUMENT) };
        if pct > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let effect = MotorEffect { wheel: id, tid: self.0.tid, dir, pct, toward_safe: toward_safe(dir, pct),
                                   timing: timing_of(toward_safe(dir, pct), id, azos_devif::motor::MotorIdl::OP_DRIVE), ep: self.0.ep };
        let (rc, applied) = match through_gate(&effect, || {
            let r = motor_set_reporting(id, d, pct);
            (r, took(r.0))
        }) {
            Ok(r) => r,
            Err(u) => return Out::err(u.outcome()),
        };
        crate::motor_commander::note(id, self.0.tid, applied);
        #[cfg(feature = "actuation-smoke")]
        {
            let duty = applied.map(|v| v as i64).unwrap_or(-1);
            azos_records::kprintln!(
                "[ACTSMOKE] ring3 motor id={} dir={} ask={} duty={} rc={}",
                id, dir, pct, duty, marker_rc(rc));
        }
        #[cfg(not(feature = "actuation-smoke"))]
        let _ = applied;
        Out::new(outcome_of(rc), ())
    }

    fn direction(&mut self, dir: u32) -> Out<()> {
        let id = match self.wheel_writer::<()>() {
            Ok(id) => id,
            Err(o) => return o,
        };
        // A direction past coast is refused before anything reaches the motor
        // layer (gap 1 Q5): no pin written, no marker printed.
        let Some(d) = direction_of(dir) else { return Out::err(outcome::BAD_ARGUMENT) };
        let effect = MotorEffect { wheel: id, tid: self.0.tid, dir, pct: 50, toward_safe: toward_safe(dir, 50),
                                   timing: timing_of(toward_safe(dir, 50), id, azos_devif::motor::MotorIdl::OP_DIRECTION), ep: self.0.ep };
        let (rc, applied) = match through_gate(&effect, || {
            let r = motor_set_reporting(id, d, 50);
            (r, took(r.0))
        }) {
            Ok(r) => r,
            Err(u) => return Out::err(u.outcome()),
        };
        crate::motor_commander::note(id, self.0.tid, applied);
        // The same readback marker as `speed`, and reflex is why it has to be
        // here too: it backs up on an obstacle, and reverse is a direction
        // command, so the speed marker sees only reflex's stops. The duty is
        // what the write left, not the 50 asked: a latched e-stop or a
        // tightened envelope shows up as a smaller number, not a missing line.
        #[cfg(feature = "actuation-smoke")]
        {
            let duty = applied.map(|v| v as i64).unwrap_or(-1);
            azos_records::kprintln!(
                "[ACTSMOKE] ring3 motor id={} dir={} duty={} rc={}", id, dir, duty, marker_rc(rc));
        }
        #[cfg(not(feature = "actuation-smoke"))]
        let _ = applied;
        Out::new(outcome_of(rc), ())
    }

    fn angle(&self) -> Out<i64> {
        if let Err(o) = self.0.gate::<i64>(CapPerms::READ) {
            return o;
        }
        let wheel = match self.wheel() {
            Ok(w) => w,
            Err(c) => return Out::err(c),
        };
        let (left, right) = azos_robot::encoder_read();
        Out::ok(if wheel == 0 { left } else { right })
    }

    fn pid_target(&mut self, left: i32, right: i32) -> Out<()> {
        if let Err(o) = self.pair::<()>() {
            return o;
        }
        // Refused rather than truncated or clamped: a target is a percentage,
        // and anything past it is a different speed than the one asked for.
        let (Ok(l), Ok(r)) = (i16::try_from(left), i16::try_from(right)) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        if l.unsigned_abs() > 100 || r.unsigned_abs() > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        #[cfg(feature = "board-io")]
        {
            azos_drv_actuator::motor_pid::motor_pid_set_target(l, r);
            Out::ok(())
        }
        #[cfg(not(feature = "board-io"))]
        {
            let _ = (l, r);
            Out::err(outcome::NOT_READY)
        }
    }

    fn pid_tick(&mut self, ticks_left: i64, ticks_right: i64, now: u64) -> Out<[i32; 2]> {
        if let Err(o) = self.pair::<[i32; 2]>() {
            return o;
        }
        #[cfg(feature = "board-io")]
        {
            let (l, r) = azos_drv_actuator::motor_pid::motor_pid_tick(ticks_left, ticks_right, now);
            Out::ok([l, r])
        }
        #[cfg(not(feature = "board-io"))]
        {
            let _ = (ticks_left, ticks_right, now);
            Out::err(outcome::NOT_READY)
        }
    }

    fn pid_enable(&mut self, on: bool) -> Out<()> {
        if let Err(o) = self.pair::<()>() {
            return o;
        }
        #[cfg(feature = "board-io")]
        {
            azos_drv_actuator::motor_pid::motor_pid_enable(on);
            Out::ok(())
        }
        #[cfg(not(feature = "board-io"))]
        {
            let _ = on;
            Out::err(outcome::NOT_READY)
        }
    }

    fn pid_enabled(&self) -> Out<bool> {
        if let Err(o) = self.0.gate::<bool>(CapPerms::READ) {
            return o;
        }
        #[cfg(feature = "board-io")]
        {
            Out::ok(azos_drv_actuator::motor_pid::motor_pid_enabled())
        }
        #[cfg(not(feature = "board-io"))]
        {
            Out::err(outcome::NOT_READY)
        }
    }

    fn pid_gains(&mut self, kp: i32, ki: i32, kd: i32) -> Out<()> {
        if let Err(o) = self.pair::<()>() {
            return o;
        }
        #[cfg(feature = "board-io")]
        {
            azos_drv_actuator::motor_pid::motor_pid_set_gains(kp, ki, kd);
            Out::ok(())
        }
        #[cfg(not(feature = "board-io"))]
        {
            let _ = (kp, ki, kd);
            Out::err(outcome::NOT_READY)
        }
    }

    fn pid_reset(&mut self) -> Out<()> {
        if let Err(o) = self.pair::<()>() {
            return o;
        }
        #[cfg(feature = "board-io")]
        {
            azos_drv_actuator::motor_pid::motor_pid_reset();
            Out::ok(())
        }
        #[cfg(not(feature = "board-io"))]
        {
            Out::err(outcome::NOT_READY)
        }
    }

    fn estop(&mut self) -> Out<()> {
        // `WRITE` on the endpoint used, and no containment step: an e-stop is
        // issued exactly when something has gone wrong, which is when
        // containment is likely armed, and refusing the stop to the task
        // entitled to drive would be the worst answer the call can give.
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        // A missing handler fails CLOSED: success for an emergency nothing
        // carried out is not an answer.
        if run_estop_handler() {
            Out::ok(())
        } else {
            Out::err(outcome::FAULT)
        }
    }
}

// ── The e-stop ──────────────────────────────────────────────────────────────

azos_common::ro_hook! {
    /// Where a ring-3 emergency stop is carried out, installed by the kernel at
    /// boot.
    ///
    /// Same seam and the same reason as the dispatcher's capability-denial
    /// recorder (`handlers::set_cap_deny_recorder`): latching the
    /// e-stop lives in `crates/domains/robot/behavior`, disarming the ESC in `crates/drivers/rc-esc`,
    /// and the durable record in the flight recorder — all above this crate in the
    /// graph, so the kernel is the one place that can see both sides.
    ///
    /// **`None` fails CLOSED here, not silently.** A missing denial recorder costs
    /// a log line; a missing e-stop handler would mean returning success for an
    /// emergency that nothing carried out, which is the worst answer this call can
    /// give. `MotorServer::estop` reports the failure to the caller instead.
    static ESTOP_HANDLER: fn();
}
/// Install the emergency-stop handler. Called once at boot.
pub fn set_estop_handler(f: fn()) {
    ESTOP_HANDLER.set(f);
}

/// Test-only: forget the installed handler.
#[cfg(test)]
pub fn __estop_handler_clear_for_tests() {
    ESTOP_HANDLER.clear_for_tests();
}

/// Run the installed emergency-stop handler (the `Motor` interface's `estop`,
/// after its authority check). `false` when none is installed: the stop was
/// not carried out, and the caller must say so.
fn run_estop_handler() -> bool {
    let h = ESTOP_HANDLER.get();
    match h {
        Some(f) => {
            f();
            true
        }
        None => false,
    }
}

/// The row of `Motor` in the kernel's endpoint table.
pub const ROW: crate::row::Hosted =
    crate::hosted!(ring = ring_served; azos_devif::key::MOTOR, azos_devif::MotorIdl, MotorServer);
