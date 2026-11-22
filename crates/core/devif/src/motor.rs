// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Motor` interface: one wheel of the drivetrain, and the drivetrain's
//! PID loop.
//!
//! The endpoint's badge is the wheel (`endpoint = "motor.0"` left,
//! `"motor.1"` right). Two kinds of op:
//!
//! * **Per-wheel** (`speed`, `drive`, `direction`, `angle`): they act on, or
//!   read, the wheel the badge names. Commanding a wheel needs `WRITE`, and
//!   the halt rule is the motor layer's, not the capability's: while an e-stop
//!   is latched or containment is armed a stop (speed 0, brake, coast) is
//!   carried out and a forward or backward is refused with
//!   [`outcome::REFUSED`](crate::outcome::REFUSED). A task that holds the wheel can always stop it.
//! * **Pair-wide** (the PID loop: `pid_target`, `pid_tick`, `pid_enable`,
//!   `pid_gains`, `pid_reset`): one operation commands the whole drivetrain,
//!   so the caller needs `WRITE` on BOTH wheels' endpoints, and a contained
//!   system refuses them. `pid_enabled` observes and needs `READ` on any wheel.
//!
//! * **The drivetrain's command** (`command`): a percent per wheel, published
//!   to the drivetrain's effect loop in the kernel, which applies it on every
//!   control tick through its PID and the envelope, and stops the wheels
//!   when no command has come within its watchdog. It needs `WRITE` on both
//!   wheels; a stop (0, 0) is always carried out, a motion is `REFUSED` while
//!   halted. The deliberative layer (ring 3) commands the robot this way; the
//!   per-wheel ops write a wheel once and leave the loop out.
//!
//! `estop` latches the emergency stop: it needs `WRITE` on any wheel and is
//! never refused for containment (it is issued exactly when something has
//! gone wrong).
//!
//! Register-form interface (`words = 4`): the control loop's `speed` and
//! `pid_tick` pay one call and no message descriptor.

//!
//! # Failure contract
//!
//! Every op declares what happens when the motor service fails
//! (`#[on_failure]`) and how long it may take (`#[deadline_ns]`,
//! `#[budget_us]`). An op that can leave a wheel running (commands, the PID
//! loop's configuration and tick) drives the drivetrain to its safe state, a
//! stop; `estop` escalates to the safety path; the readers degrade (the caller
//! gets a refusal and the drivetrain is untouched). The bounds are of the
//! order of the control loop's period, to be tightened from measurements.

use crate::outcome::Out;
use azos_idl::azos_interface;

/// The interface id (ASCII "MOTR").
pub const MOTOR_ID: u32 = 0x4D4F_5452;

/// Wheels of the drivetrain: 0 (left) and 1 (right).
pub const WHEELS: u32 = 2;

/// Direction for [`Motor::drive`] and [`Motor::direction`]: forward.
pub const DIR_FORWARD: u32 = 0;
/// Direction: backward.
pub const DIR_BACKWARD: u32 = 1;
/// Direction: brake (both pins high).
pub const DIR_BRAKE: u32 = 2;
/// Direction: coast (both pins low).
pub const DIR_COAST: u32 = 3;

#[azos_interface(id = 0x4D4F_5452, level = 1, words = 4)]
pub trait Motor {
    /// Run the wheel forward at `pct` percent; 0 stops it, more than 100 is
    /// `BAD_ARGUMENT`. Needs `WRITE`. `REFUSED` for a nonzero speed while
    /// halted.
    #[on_failure(safe_state)]
    #[effect(reversible, physical)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn speed(&mut self, pct: u32) -> Out<()>;
    /// Run the wheel in direction `dir` ([`DIR_FORWARD`]..=[`DIR_COAST`], else
    /// `BAD_ARGUMENT`) at `pct` percent (more than 100 is `BAD_ARGUMENT`).
    /// Needs `WRITE`. `REFUSED` for forward or backward while halted.
    #[on_failure(safe_state)]
    #[effect(reversible, physical)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn drive(&mut self, dir: u32, pct: u32) -> Out<()>;
    /// Set the wheel's direction at 50 percent duty. `BAD_ARGUMENT` outside
    /// [`DIR_FORWARD`]..=[`DIR_COAST`]. Needs `WRITE`. `REFUSED` for forward
    /// or backward while halted.
    #[on_failure(safe_state)]
    #[effect(reversible, physical)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn direction(&mut self, dir: u32) -> Out<()>;
    /// The wheel's accumulated encoder ticks. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[effect(safe)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn angle(&self) -> Out<i64>;
    /// Set the PID loop's targets, percent of full speed per wheel (-100 to
    /// 100, else `BAD_ARGUMENT`). Needs `WRITE` on both wheels.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_target(&mut self, left: i32, right: i32) -> Out<()>;
    /// Advance the PID loop by one sample (`now` on the caller's clock): the
    /// encoder ticks of both wheels in, the duty (left, right) out. Needs
    /// `WRITE` on both wheels.
    #[on_failure(safe_state)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 500]
    fn pid_tick(&mut self, ticks_left: i64, ticks_right: i64, now: u64) -> Out<[i32; 2]>;
    /// Arm or disarm the PID loop. Needs `WRITE` on both wheels.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_enable(&mut self, on: bool) -> Out<()>;
    /// Whether the PID loop is armed. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn pid_enabled(&self) -> Out<bool>;
    /// Set the PID gains. Needs `WRITE` on both wheels.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_gains(&mut self, kp: i32, ki: i32, kd: i32) -> Out<()>;
    /// Clear the PID loop's integrator and previous error. Needs `WRITE` on
    /// both wheels.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_reset(&mut self) -> Out<()>;
    /// Emergency stop: latch the e-stop, stop both wheels, disarm the ESC and
    /// write the durable safety record. Needs `WRITE` on any wheel; not
    /// refused for containment.
    #[on_failure(escalate)]
    #[effect(safe, physical)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 1_000]
    fn estop(&mut self) -> Out<()>;
    /// Publish the drivetrain's command to its effect loop: percent of full
    /// speed per wheel, negative backward (-100 to 100, else `BAD_ARGUMENT`).
    /// Needs `WRITE` on both wheels. (0, 0) is always carried out; any other
    /// command is `REFUSED` while halted.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn command(&mut self, left: i32, right: i32) -> Out<()>;
    /// Ask the effect gate whether it would admit [`Motor::drive`] with these
    /// arguments now, and answer with the receipt that call would get, in one
    /// reply from one moment: `[rule << 56 | verdict << 48 | why << 40 | n2,
    /// n1]`. The rule and verdict are those of the decision record a refusal
    /// writes (an admission is verdict 0; a machine halted for motion is rule
    /// 255, verdict 1); `why` is the gate's reason number (0 for an
    /// admission); `n1` and `n2` are the record's second and third numbers,
    /// `n2` cut to its low 40 bits. **Dropped:** the record's first number
    /// (the effect word, a subject or a count: what the caller asked about),
    /// which a reply of two words has no room for. Nothing moves and nothing
    /// is recorded, and the call takes no `QUOTA` use of its warrant. Needs
    /// `WRITE`; `UNSUPPORTED` without Kconfig `EFFECT_SPECULATION`.
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn dry_drive(&self, dir: u32, pct: u32) -> Out<[u64; 2]>;
    /// [`Motor::drive`] held instead of issued: the gate's admission as it
    /// stands now, and the effect kept in the caller's Domain until
    /// [`Motor::spec_end`]. Answers the number held; `REFUSED` when the gate
    /// would refuse it now, `NO_RESOURCE` at the Domain's limit, each with
    /// the caller's receipt for the refusal as the value (its Domain's own
    /// id, as `VTP_LAST_DECISION` of the vDSO task page carries it). A stop
    /// (brake, coast, duty 0) is never held: it is carried out at once, as
    /// `drive` does. Needs `WRITE`; `UNSUPPORTED` without Kconfig
    /// `EFFECT_SPECULATION`.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn hold_drive(&mut self, dir: u32, pct: u32) -> Out<u64>;
    /// End the caller's Domain's chain of held drives: with `commit` the
    /// effects are issued in order, each through the gate as it is now (the
    /// first refusal ends the chain), without it they are dropped. The
    /// caller must hold `WRITE` on the endpoint of every wheel in the chain
    /// now, whoever held the effect, else the step is refused (a `speculative`
    /// record, phase 7). A commit takes one `QUOTA` use of its own, besides
    /// the one of each `hold_drive`. Answers
    /// `[issued << 48 | dropped << 32 | step << 16 | flags, receipt]`, each
    /// count 16 bits: `step` is the one the chain stopped at (`0xFFFF` if
    /// none), `flags` bit 0 the chain's deadline had passed, `receipt` the
    /// caller's receipt for the refusal (its Domain's own id). Needs
    /// `WRITE`; `UNSUPPORTED` without Kconfig `EFFECT_SPECULATION`.
    // Sized for up to 32 held drives (Kconfig EFFECT_SPEC_HELD's range), each
    // replayed at the `drive` bound (2 ms, 200 us); the kernel build asserts it.
    #[on_failure(safe_state)]
    #[deadline_ns = 70_000_000]
    #[budget_us = 6_500]
    fn spec_end(&mut self, commit: bool) -> Out<[u64; 2]>;
}
