// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel `Motor` host (`azos_devif::Motor`). The badge is the wheel. Per-wheel ops need `WRITE` and skip containment, because the motor layer carries out brake and coast and refuses motion, so a stop refused here would stick. Pair ops need `WRITE` on both wheels, and containment refuses them, disable included (the wheels stay, and `rt_motor_task` keeps the open-loop command). `estop` needs `WRITE` on any wheel and is never contained.
//! Those ops and a drivetrain command go through [`set_effect_gate`]: the record is committed first, a motion op is refused when that fails, and an op toward rest is never refused. A motion the halt rule would refuse is not recorded. The 1 kHz loop only replays `CH_MOTOR_CMD` and never calls the gate, so a full recorder cannot stall it. [`drive_safe`] is lock-free. A held wheel takes stops only, and the hold ends with the operator's signed release. No row means coast. A class refusal is a capability denial, and a halt-rule refusal is not.

#[cfg(not(feature = "use-robot"))]
use crate::no_robot::{robot as azos_robot};
use azos_abi::cap::CapPerms;
use azos_devif::motor::{MotorIdl, DIR_BACKWARD, DIR_BRAKE, DIR_COAST, DIR_FORWARD, WHEELS};
use azos_devif::{key, outcome, Out};
pub use azos_devif::StopTaken;
use azos_robot::{motor_arming, motor_cmd_publish_at, motor_cmd_publish_half_at, motor_cmd_zero_wheel, motor_halted, motor_release, motor_safe_brake, motor_safe_state, motor_set_reporting_at, motor_state, MotorDir, MOTOR_REFUSED_HALTED};


use azos_common::order::Permit;

use crate::caller::Caller;

/// A motor op's timing and inverse ops (the gate's `Timing`, `OP_*` codes, 0 for none).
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

    /// This timing under a call with `left_ns` left (`None`: none). The deadline is the sooner of the two. A stop ([`MotorTiming::NONE`]) is never held.
    pub const fn under_chain(mut self, left_ns: Option<u64>) -> MotorTiming {
        if self.safe_op != 0 || self.deadline_ns != 0 || self.placement_ns != 0 || self.commit_ns != 0 {
            self.deadline_ns = azos_abi::ipc_msg::effect_deadline_ns(self.deadline_ns, left_ns);
        }
        self
    }
}

/// A motor op as the effect gate sees it. `dir` is a `DIR_*` code, `pct` the duty. Toward rest (brake, coast, duty 0) is never refused.
#[derive(Clone, Copy)]
pub struct MotorEffect {
    pub wheel: u32,
    pub tid: u32,
    pub dir: u32,
    pub pct: u32,
    pub toward_safe: bool,
    pub timing: MotorTiming,
    /// Capability the op came through. A reversible effect takes one `QUOTA` count, a stop none (0: the kernel's own command).
    pub ep: azos_abi::cap::HandleWord,
}

/// Commit the record, then run `op`. `false`: refused, `op` did not run.
/// `op` reports whether the wheel took it (`false` is undone by `compensate`).
pub type EffectGate = fn(&MotorEffect, &mut dyn FnMut() -> bool) -> bool;

azos_common::ro_hook! {
    /// The installed gate. Unset, the op runs unrecorded; the loader waits for it.
    static EFFECT_GATE: EffectGate;
}

/// Install the effect gate (the kernel, at boot, once).
pub fn set_effect_gate(gate: EffectGate) {
    EFFECT_GATE.set(gate);
}

/// Does an effect provider own the motor kind? `false`: no wheels, receipt written.
pub type ProviderCheck = fn(&MotorEffect) -> bool;

azos_common::ro_hook! {
    /// The installed check. Unset reads as no provider: fail closed.
    static PROVIDER_CHECK: ProviderCheck;
}

/// Install the provider check (the kernel, at boot, once).
pub fn set_provider_check(check: ProviderCheck) {
    PROVIDER_CHECK.set(check);
}

azos_common::ro_hook! {
    /// Whether the sticks drive the wheels now: a fresh manual override. Unset reads false.
    static MANUAL_DRIVE: fn() -> bool;
}

/// Install the manual-override query (the robot extension, at boot, once).
pub fn set_manual_drive(f: fn() -> bool) {
    MANUAL_DRIVE.set(f);
}

/// The sticks have the wheels, and no halt rule overrides them. A stop request then coasts the wheel and the loop writes it again at its next tick, so the stop does not stand.
fn sticks_drive() -> bool {
    #[cfg(feature = "stop-under-sticks-landed-canary")]
    {
        false
    }
    #[cfg(not(feature = "stop-under-sticks-landed-canary"))]
    {
        !motor_halted() && MANUAL_DRIVE.get().is_some_and(|f| f())
    }
}

// `dry_drive`, `hold_drive` and `spec_end` go through the hooks below. Unset, they answer `UNSUPPORTED`.

/// Deadlines of `drive` and `spec_end`. A commit replays one drive per held effect, so the second must cover `EFFECT_SPEC_HELD` of the first.
pub const DRIVE_DEADLINE_NS: u64 = azos_devif::motor::MotorIdl::OPS[(azos_devif::motor::MotorIdl::OP_DRIVE - 1) as usize].deadline_ns;
pub const SPEC_END_DEADLINE_NS: u64 = azos_devif::motor::MotorIdl::OPS[(azos_devif::motor::MotorIdl::OP_SPEC_END - 1) as usize].deadline_ns;

/// A receipt that names no decision rule: a halt-for-motion refusal writes none.
pub const RULE_NONE: u8 = 255;

/// What a dry run answers: the rule, verdict and numbers the real call would write.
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
/// `spec_end`'s gate: the caller's task, whether to commit, and whether the caller holds `WRITE` now on the endpoint of a wheel.
pub type EndGate = fn(u32, bool, &dyn Fn(u32) -> bool) -> Ended;
/// The effect gate for a step of a commit: like [`EffectGate`], with the refusal's receipt.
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
    /// The committer's authority or the holder's standing did not carry the step.
    Denied,
}

/// A drive through capability `ep` left a wheel turning, and `tid` may have lost the capability while the drive was on its way (its ring's
/// poller runs on another CPU). Whoever takes a capability away stops the wheels after that; the table's lock orders the two, so either
/// this look finds it gone or that stop finds the wheel noted.
///
/// A live update leaves the old server's table to its successor, so a task that is ending may still show the capability: its end alone
/// stops the wheel. The fence orders the note before that look, as `exit_stop`'s orders the mark of the end before its own.
fn stop_if_taken(tid: u32, ep: azos_abi::cap::HandleWord, turning: bool) {
    if ep == 0 || !turning || !azos_limits::MOTOR_COMMANDER_EXIT_STOP {
        return;
    }
    let h = azos_abi::cap::CapHandle::from_wire(ep as u64).unwrap_or(azos_abi::cap::CAP_NULL);
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    let ending = azos_sched::tid_is_exiting(tid);
    // No table: the task is gone.
    if ending || azos_caps::cap_store::with_table(tid, |t| t.ext_of(h).is_some()) != Some(true) {
        let _ = crate::motor_commander::exit_stop(tid);
    }
}

fn turning(applied: Option<u32>) -> bool {
    applied.is_some_and(|duty| duty != 0)
}

fn apply(e: &MotorEffect, commander: u32, permit: Permit) -> bool {
    let Some(d) = direction_of(e.dir) else { return false };
    let ((_, applied), landed) = wheel_write(permit, e.wheel, d, e.pct);
    crate::motor_commander::note(e.wheel, commander, applied);
    landed
}

/// Issue a held drive as `drive` would now, noted against `committer`. `permit` is the chain's arming number, read before the first effect was judged: a stop and its signed release since then leave the write retracted.
/// `Denied` unless the holder is still in the committer's Domain and `allowed` says `WRITE` now.
pub fn replay(e: &MotorEffect, committer: u32, allowed: &dyn Fn(u32) -> bool, permit: Permit) -> Replayed {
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
    if !has_wheel(e) {
        return Replayed::NoDevice;
    }
    if !e.toward_safe && motor_halted() && !cfg!(feature = "spec-replay-halted-canary") {
        return Replayed::Halted;
    }
    match RECEIPT_GATE.get() {
        Some(gate) => match gate(e, &mut || apply(e, committer, permit)) {
            Ok(()) => Replayed::Issued,
            Err(receipt) => Replayed::Refused(receipt),
        },
        None => {
            apply(e, committer, permit);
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
    /// No provider owns the motor kind (refused with a receipt), or the wheel is not wired: nothing to drive and nothing to stop.
    NoDevice,
    /// Admitted, but the wheel did not take the stop: no receipt, and the caller asks again or for the latch.
    Unlanded,
}

impl Unissued {
    fn outcome(self) -> u32 {
        match self {
            Unissued::Refused => outcome::REFUSED,
            Unissued::NoDevice => outcome::UNSUPPORTED,
            Unissued::Unlanded => outcome::FAULT,
        }
    }
}

/// Safe-state ops [`drive_safe`] implements. Any other name is [`OP_UNSUPPORTED`]: refused, and the first miss stops the machine.
pub const OP_COAST: u8 = 1;
pub const OP_STOP: u8 = 2;
pub const OP_BRAKE: u8 = 3;
pub const OP_UNSUPPORTED: u8 = 255;

pub(crate) fn op_code(name: &[u8]) -> u8 {
    match name {
        b"" => 0,
        b"coast" => OP_COAST,
        b"stop" => OP_STOP,
        b"brake" => OP_BRAKE,
        _ => OP_UNSUPPORTED,
    }
}

/// Drive `wheel` to its safe state with `op`, lock-free, so a stalled path's lock is not required. `false` if unimplemented or the wheel is not initialised.
pub fn drive_safe(wheel: u16, op: u8) -> bool {
    let wheel = wheel as u32;
    match op {
        _ if wheel >= WHEELS => false,
        OP_COAST | OP_STOP => motor_safe_state(wheel),
        OP_BRAKE => motor_safe_brake(wheel),
        _ => false,
    }
}

/// Whether a wheel held by safe-state op `op` rests at its brake, at duty 0; else it coasts. A `bool`: a build without the robot domain has a `MotorDir` of its own here.
pub const fn rests_at_brake(op: u8) -> bool {
    op == OP_BRAKE
}

/// Lift the hold [`drive_safe`] put on `wheel`, after the operator's signed release. `false` for a wheel that is not initialised.
pub fn release_safe(wheel: u16) -> bool {
    (wheel as u32) < WHEELS && motor_release(wheel as u32)
}

fn timing_of(toward_safe: bool, wheel: u32, op: u16) -> MotorTiming {
    if toward_safe {
        return MotorTiming::NONE;
    }
    // Under a call that carries a deadline: held to what is left of it.
    let left = azos_sched::current_task_slot().and_then(|(slot, _)| {
        let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
        crate::hosted_deadline::hosted_left(slot, now)
    });
    timing_of_op(wheel, op).under_chain(left)
}

fn wheel_row<'a, 't>(topo: &'a azos_topology::Topology<'t>, wheel: u32) -> Option<&'a azos_topology::DeviceSpec<'t>> {
    let name = [b'm', b'o', b't', b'o', b'r', b'.', b'0' + wheel as u8];
    topo.devices().iter().find(|d| d.name.as_bytes() == &name[..])
}

/// Boot, once the topology is in: name each wheel whose row asks for a safe state this driver does not know. Its first missed deadline stops the machine.
pub fn say_unknown_safe_states() -> u32 {
    let Some(topo) = azos_topology::state::get() else { return 0 };
    let mut unknown = 0;
    for wheel in 0..WHEELS {
        let Some(row) = wheel_row(topo, wheel) else { continue };
        if op_code(row.safe_state.as_bytes()) == OP_UNSUPPORTED {
            azos_records::kerr!("[SAFETY] motor.{}: safe_state \"{}\" is not coast, stop or brake: a missed deadline stops the machine", wheel, row.safe_state.as_str());
            unknown |= 1 << wheel;
        }
    }
    unknown
}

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
    let Some(row) = wheel_row(topo, wheel) else { return t };
    t.commit_ns = row.commit_ns;
    if !row.safe_state.is_empty() {
        t.safe_op = op_code(row.safe_state.as_bytes());
    }
    t.compensate_op = op_code(row.compensate.as_bytes());
    // A ring-3 driver is called through its endpoint. Its row's call budget is what one call costs from here, if that is more than the server bound.
    if !row.driver.is_empty() {
        if let Some(task) = topo.find_task(&row.driver) {
            if task.place.host == azos_topology::placement::Host::Ring3 {
                t.placement_ns = t.placement_ns.max(task.place.call_budget_us as u64 * 1_000);
            }
        }
    }
    t
}

/// Whether there is a wheel to act on: a provider owns the kind (it writes the receipt of a refusal), and the wheel is wired.
fn has_wheel(e: &MotorEffect) -> bool {
    matches!(PROVIDER_CHECK.get(), Some(served) if served(e)) && motor_state(e.wheel).is_some()
}

/// Run `op` through the effect gate. `Err` when no provider owns the kind or the gate refused it, and `op` did not run.
/// The arming number is read here, once, before the first check, and the op carries it to its write: nothing below reads a newer one to decide with.
fn through_gate<R>(e: &MotorEffect, op: impl FnOnce(Permit) -> (R, bool)) -> Result<R, Unissued> {
    let permit = Permit::at(motor_arming());
    if !has_wheel(e) {
        return Err(Unissued::NoDevice);
    }
    // Halt before any record: a record would let a halted task fill the ring (`RingFull` for others). The op still runs for the layer's answer.
    // A latch in this window is a few instructions, accepted.
    if !e.toward_safe && motor_halted() {
        return Ok(op(permit).0);
    }
    // A reversible effect takes one quota count. A stop takes none and is never refused (a spent quota is recorded as an overrun).
    if e.ep != 0 {
        effect_authority(e)?;
    }
    let Some(gate) = EFFECT_GATE.get() else {
        return Ok(op(permit).0);
    };
    let (mut op, mut out) = (Some(op), None);
    let issued = gate(e, &mut || match op.take().map(|f| f(permit)) {
        Some((r, landed)) => { out = Some(r); landed }
        None => false,
    });
    match out {
        Some(r) if issued => Ok(r),
        _ => Err(Unissued::Refused),
    }
}

/// The capability an effect came through. A wheel wired again since carries out a stop only. Not inlined: one table read, shared by every op.
#[inline(never)]
fn effect_authority(e: &MotorEffect) -> Result<(), Unissued> {
    let h = azos_abi::cap::CapHandle::from_wire((e.ep) as u64).unwrap_or(azos_abi::cap::CAP_NULL);
    let moved = !e.toward_safe
        && !cfg!(feature = "device-gen-unchecked-canary")
        && azos_caps::cap_store::read_table(e.tid, |t| {
            t.ext_of(h).is_some_and(|x| crate::caller::device_moved(azos_devif::key::MOTOR, &x))
        })
        .unwrap_or(false);
    let checked = if moved {
        Some(Err(azos_caps::cap::CapError::Stale))
    } else {
        azos_caps::cap_store::with_table(e.tid, |t| t.charge_effect(h, e.toward_safe))
    };
    match checked {
        Some(Err(azos_caps::cap::CapError::Stale)) => {
            crate::denial::note(e.tid, azos_abi::cap::ty::ENDPOINT, azos_caps::cap::CapError::Stale);
            Err(Unissued::Refused)
        }
        Some(Err(_)) => Err(Unissued::Refused),
        _ => Ok(()),
    }
}

/// Did the command reach the wheel? A halt-rule refusal moved nothing, so it is not a landing and leaves no receipt.
fn took(rc: i32) -> bool {
    #[cfg(feature = "halted-drive-landed-canary")]
    {
        rc >= 0 || rc == MOTOR_REFUSED_HALTED
    }
    #[cfg(not(feature = "halted-drive-landed-canary"))]
    {
        rc >= 0
    }
}

/// Does wheel `id` read stopped?
fn stopped(id: u32) -> bool {
    matches!(motor_state(id), Some((MotorDir::Brake | MotorDir::Coast, _) | (_, 0)) | None)
}

/// One wheel write for a caller, and whether it landed. A write toward rest first invalidates that wheel's half of the published command, which the control loop rewrites within a tick while it is valid.
/// Then it is written, ordered and looked at: the wheel must read stopped, or the stop is written once more. A receipt follows a landing, never the commit before it.
fn wheel_write(permit: Permit, id: u32, d: MotorDir, pct: u32) -> ((i32, Option<u32>), bool) {
    let (r, held) = wheel_take(permit, id, d, pct);
    // The sticks write the wheel again at the loop's next tick: a stop that does not stand leaves no receipt.
    (r, held && !(rests(d, pct) && sticks_drive()))
}

fn rests(d: MotorDir, pct: u32) -> bool {
    pct == 0 || matches!(d, MotorDir::Brake | MotorDir::Coast)
}

/// The write of [`wheel_write`], and whether the wheel took it, whoever writes it next.
fn wheel_take(permit: Permit, id: u32, d: MotorDir, pct: u32) -> ((i32, Option<u32>), bool) {
    if !rests(d, pct) {
        let r = motor_set_reporting_at(permit, id, d, pct);
        return (r, took(r.0));
    }
    #[cfg(not(feature = "wheel-stop-keeps-command-canary"))]
    motor_cmd_zero_wheel(id);
    // Resting is never retracted by a stop that came after the decision: the look is whether the wheel reads stopped, taken at the number now. A stop command that races a new stop is not reported refused for a wheel that coasted.
    let _ = permit;
    let at_rest = Permit::at(motor_arming());
    let (r, stands) = azos_common::order::write_fenced(
        at_rest, motor_arming, || stopped(id), |_| motor_set_reporting_at(at_rest, id, d, pct));
    (r, took(r.0) && stands)
}

fn toward_safe(dir: u32, pct: u32) -> bool {
    pct == 0 || dir == DIR_BRAKE || dir == DIR_COAST
}

fn drive_effect(wheel: u32, tid: u32, dir: u32, pct: u32) -> MotorEffect {
    let safe = toward_safe(dir, pct);
    MotorEffect { wheel, tid, dir, pct, toward_safe: safe,
                  timing: timing_of(safe, wheel, azos_devif::motor::MotorIdl::OP_DRIVE), ep: 0 }
}

/// `speed` for `tid`: 0 coasts, else forward. `Ok` is the layer's code and the duty left. `Err` means the gate refused and nothing moved.
pub fn wheel_speed(id: u32, tid: u32, pct: u32) -> Result<(i32, Option<u32>), Unissued> {
    wheel_speed_via(id, tid, 0, pct)
}

/// [`wheel_speed`] through capability `ep`, whose `QUOTA` it charges.
pub fn wheel_speed_via(id: u32, tid: u32, ep: azos_abi::cap::HandleWord, pct: u32) -> Result<(i32, Option<u32>), Unissued> {
    let dir = if pct == 0 { DIR_COAST } else { DIR_FORWARD };
    let effect = MotorEffect { wheel: id, tid, dir, pct, toward_safe: toward_safe(dir, pct),
                               timing: timing_of(toward_safe(dir, pct), id, azos_devif::motor::MotorIdl::OP_SPEED), ep };
    let (rc, applied) = through_gate(&effect, |permit| {
        wheel_write(permit, id, if pct == 0 { MotorDir::Coast } else { MotorDir::Forward }, pct)
    })?;
    crate::motor_commander::note(id, tid, applied);
    stop_if_taken(tid, ep, turning(applied));
    Ok((rc, applied))
}

/// Wheel `wheel`'s half `v` of a drivetrain command. The one mapping for this channel and the RC override.
pub fn command_effect(wheel: u32, v: i32, tid: u32, ep: azos_abi::cap::HandleWord) -> MotorEffect {
    let (dir, pct) = if v < 0 { (DIR_BACKWARD, v.unsigned_abs()) } else { (DIR_FORWARD, v as u32) };
    let safe = toward_safe(dir, pct);
    MotorEffect { wheel, tid, dir, pct, toward_safe: safe,
                  timing: timing_of(safe, wheel, azos_devif::motor::MotorIdl::OP_COMMAND), ep }
}

/// Drivetrain `command` for `tid`, published inside the right wheel's gate so it reaches the loop only with both admitted.
/// A stop half whose partner is refused is still published: one refusal never drops the other's stop.
pub fn drivetrain_command(left: i32, right: i32, tid: u32) -> Result<(), Unissued> {
    drivetrain_command_via(left, right, tid, 0)
}

/// [`drivetrain_command`] through `ep`. Its `QUOTA` is charged once, at the first wheel that is not toward rest. Both at rest is a stop and takes none.
pub fn drivetrain_command_via(left: i32, right: i32, tid: u32, ep: azos_abi::cap::HandleWord) -> Result<(), Unissued> {
    // Before any check: the command is granted at this arming, and one that waits across a stop and its signed release is published at a number the loop no longer honours.
    let arming = motor_arming();
    let effect = |wheel: u32, v: i32, ep: azos_abi::cap::HandleWord| command_effect(wheel, v, tid, ep);
    let right_pays = left == 0 && right != 0;
    let (l, r) = (effect(0, left, if right_pays { 0 } else { ep }), effect(1, right, if right_pays { ep } else { 0 }));
    // A stop's receipt is written after its op, so the op is the stop: `wheel_write` zeroes the wheel's half of the command, so the loop does not write the old one back, then brings the wheel to rest. A move's op is the publish, and the loop writes it.
    // A stop half whose wheel did not take it has landed nothing: no receipt, and `Unlanded` to the caller. One the sticks
    // write over was taken, and leaves no receipt either: the caller is not sent to the latch against the person who drives.
    let rest = |permit: Permit, e: &MotorEffect| {
        let taken = !e.toward_safe || wheel_take(permit, e.wheel, MotorDir::Coast, 0).1;
        #[cfg(feature = "drivetrain-unlanded-stop-canary")]
        let taken = { let _ = taken; true };
        (taken, taken && !(e.toward_safe && sticks_drive()))
    };
    let landed = |res: Result<bool, Unissued>| res.and_then(|ok| if ok { Ok(()) } else { Err(Unissued::Unlanded) });
    let l_res = landed(through_gate(&l, |p| rest(p, &l)));
    let r_res = match l_res {
        Ok(()) => landed(through_gate(&r, |p| {
            motor_cmd_publish_at(left, right, arming);
            rest(p, &r)
        })),
        Err(e) if r.toward_safe => {
            // The left half's error is the caller's answer either way; the right stop still runs.
            landed(through_gate(&r, |p| {
                motor_cmd_publish_half_at(None, Some(right), arming);
                rest(p, &r)
            }))
            .and(Err(e))
        }
        Err(e) => Err(e),
    };
    if l_res.is_ok() && r_res.is_err() && l.toward_safe {
        #[cfg(not(feature = "drivetrain-half-canary"))]
        motor_cmd_publish_half_at(Some(left), None, arming);
    }
    if l_res.is_ok() && (r_res.is_ok() || l.toward_safe) {
        crate::motor_commander::note(0, tid, Some(l.pct));
    }
    if r_res.is_ok() || (l_res.is_err() && r.toward_safe) {
        crate::motor_commander::note(1, tid, Some(r.pct));
    }
    stop_if_taken(tid, ep, left != 0 || right != 0);
    match (l_res, r_res) {
        // A wheel that is there and did not stop is the answer, not the one that is missing.
        (Err(Unissued::NoDevice), Err(e)) => Err(e),
        _ => l_res.and(r_res),
    }
}

/// An io_ring `Motor` pass when the PWM backend does not sleep. Direction pins are register writes, and the board's GPIO controller does not sleep.
pub(crate) fn ring_served(badge: u32) -> bool {
    crate::devices::pwm_ring_served(badge)
}

pub struct MotorServer(pub Caller);

/// The layer's code as an outcome: halt is `REFUSED`, any other negative is a fault.
fn outcome_of(rc: i32) -> u32 {
    if rc == MOTOR_REFUSED_HALTED {
        outcome::REFUSED
    } else if rc < 0 {
        outcome::FAULT
    } else {
        outcome::OK
    }
}

/// The `[ACTSMOKE]` return code: a halt-rule refusal as the contained-write errno.
#[cfg(feature = "actuation-smoke")]
fn marker_rc(rc: i32) -> i64 {
    if rc == MOTOR_REFUSED_HALTED { azos_abi::error::Status::Contained.to_syscall_ret() } else { rc as i64 }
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
    fn wheel(&self) -> Result<u32, u32> {
        if self.0.badge < WHEELS {
            Ok(self.0.badge)
        } else {
            Err(outcome::BAD_ARGUMENT)
        }
    }

    /// Per-wheel gate: `WRITE` held, containment not asked (the halt rule is the layer's).
    fn wheel_writer<T: Default>(&self) -> Result<u32, Out<T>> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Err(Out::err(outcome::DENIED));
        }
        self.wheel().map_err(Out::err)
    }

    /// Pair gate: `WRITE` (containment refuses it) on this wheel and the other.
    fn pair<T: Default>(&self, op: u16) -> Result<(), Out<T>> {
        self.0.gate::<T>(CapPerms::WRITE)?;
        let other = match self.wheel() {
            Ok(w) => 1 - w,
            Err(c) => return Err(Out::err(c)),
        };
        if !self.0.also_holds(key::MOTOR, other, CapPerms::WRITE, op, false) {
            self.0.deny_missing();
            return Err(Out::err(outcome::DENIED));
        }
        Ok(())
    }
}

impl azos_devif::Motor for MotorServer {
    fn command(&mut self, left: i32, right: i32) -> Out<()> {
        // `WRITE` on both wheels, and no containment step. A stop must reach the loop whatever the system's state. The halt rule refuses motion.
        if let Err(o) = self.wheel_writer::<()>() {
            return o;
        }
        let other = 1 - self.0.badge;
        if !self.0.also_carries(key::MOTOR, other, CapPerms::WRITE, MotorIdl::OP_COMMAND, (left, right) == (0, 0)) {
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
                || wheel < WHEELS && (wheel == me.badge || me.also_carries(key::MOTOR, wheel, CapPerms::WRITE, MotorIdl::OP_SPEC_END, false))
        };
        let Some(end) = END_GATE.get() else { return Out::err(outcome::UNSUPPORTED) };
        let e = end(self.0.tid, commit, &allowed);
        stop_if_taken(self.0.tid, self.0.ep, e.issued != 0);
        let n = |v: u32| v.min(0xFFFF) as u64;
        Out::ok([n(e.issued) << 48 | n(e.dropped) << 32 | n(e.step) << 16 | e.expired as u64, crate::denial::receipt(self.0.tid, e.receipt)])
    }

    fn speed(&mut self, pct: u32) -> Out<()> {
        let id = match self.wheel_writer::<()>() {
            Ok(id) => id,
            Err(o) => return o,
        };
        // Refused, not clamped. The motor layer clamps to 100, so a reverse written as `u32` would drive forward at full speed.
        if pct > 100 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let (rc, applied) = match wheel_speed_via(id, self.0.tid, self.0.ep, pct) {
            Ok(r) => r,
            Err(u) => return Out::err(u.outcome()),
        };

        // Duty sampled inside `motor_set_reporting`. A later read races `rt_motor_task`. A UART line is ~160 us, so this stays off the shipped path.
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
        let (rc, applied) = match through_gate(&effect, |permit| {
            wheel_write(permit, id, d, pct)
        }) {
            Ok(r) => r,
            Err(u) => return Out::err(u.outcome()),
        };
        crate::motor_commander::note(id, self.0.tid, applied);
        stop_if_taken(self.0.tid, self.0.ep, turning(applied));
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
        // A direction the interface does not name never reaches the motor layer.
        let Some(d) = direction_of(dir) else { return Out::err(outcome::BAD_ARGUMENT) };
        let effect = MotorEffect { wheel: id, tid: self.0.tid, dir, pct: 50, toward_safe: toward_safe(dir, 50),
                                   timing: timing_of(toward_safe(dir, 50), id, azos_devif::motor::MotorIdl::OP_DIRECTION), ep: self.0.ep };
        let (rc, applied) = match through_gate(&effect, |permit| {
            wheel_write(permit, id, d, 50)
        }) {
            Ok(r) => r,
            Err(u) => return Out::err(u.outcome()),
        };
        crate::motor_commander::note(id, self.0.tid, applied);
        stop_if_taken(self.0.tid, self.0.ep, turning(applied));
        // Same readback as `speed`. Reflex reverses by direction, so the speed marker would see only its stops. Duty is what the write left.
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
        if let Err(o) = self.pair::<()>(MotorIdl::OP_PID_TARGET) {
            return o;
        }
        // Refused rather than truncated or clamped. A target is a percentage, and anything past it is a different speed than the one asked for.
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
        if let Err(o) = self.pair::<[i32; 2]>(MotorIdl::OP_PID_TICK) {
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
        if let Err(o) = self.pair::<()>(MotorIdl::OP_PID_ENABLE) {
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
        if let Err(o) = self.pair::<()>(MotorIdl::OP_PID_GAINS) {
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
        if let Err(o) = self.pair::<()>(MotorIdl::OP_PID_RESET) {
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

    fn estop(&mut self) -> Out<StopTaken> {
        // `WRITE`, and no containment: an e-stop is issued while contained, and refusing it sticks the wheels.
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        // A missing handler fails CLOSED. Success for an emergency nothing carried out is not an answer.
        match ESTOP_HANDLER.get() {
            Some(stop) => Out::ok(stop()),
            None => Out::err(outcome::FAULT),
        }
    }
}

azos_common::ro_hook! {
    /// Where a ring-3 e-stop runs. The latch and the record live above this crate. Unset fails closed: [`MotorServer::estop`] answers `FAULT`.
    static ESTOP_HANDLER: fn() -> StopTaken;
}
/// Install the emergency-stop handler. Called once at boot.
pub fn set_estop_handler(f: fn() -> StopTaken) {
    ESTOP_HANDLER.set(f);
}

/// Test-only: forget the installed handler.
#[cfg(test)]
pub fn __estop_handler_clear_for_tests() {
    ESTOP_HANDLER.clear_for_tests();
}

pub const ROW: crate::row::Hosted =
    crate::hosted!(ring = ring_served; azos_devif::key::MOTOR, azos_devif::MotorIdl, MotorServer);
