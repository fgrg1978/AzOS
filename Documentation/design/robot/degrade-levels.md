# Graded degrade levels

The robot profile lets the companion (the untrusted, AI-driven planner on the other
end of the link) restrict what the machine may do without stopping it
outright. The companion selects one of four ordered levels. Each level caps motor
speed, and the most restrictive one also denies write and actuation
capabilities to user tasks. The kernel decides what each level means; the
companion can raise the level on the wire at any time, lowering it needs the
operator's signed warrant, a level can only deny or slow and never grants
anything, and an unrecognised or malformed input resolves to the most
restrictive level.

This is one use of the general kernel: the level state lives in the capability
core, the speed mapping lives in a robot-domain leaf crate, and the enforcement
points are the ones every motor command and every capability use already
crosses.

## Levels

Source: `crates/domains/robot/degrade-policy/src/lib.rs`, `crates/core/caps/src/cap.rs`

```text
FULL (0)  <  CAUTIOUS (1)  <  SLOW (2)  <  CONTAINED (3)
100 %         70 %             30 %          0 %
```

| Level | Index | Speed ceiling | Meaning |
|---|---:|---:|---|
| `DEGRADE_LEVEL_FULL` | 0 | 100 % | No extra restriction. |
| `DEGRADE_LEVEL_CAUTIOUS` | 1 | 70 % | The companion perceived a mild situational risk. |
| `DEGRADE_LEVEL_SLOW` | 2 | 30 % | The companion perceived a significant situational risk. |
| `DEGRADE_LEVEL_CONTAINED` | 3 | 0 % | Critical hazard, or the companion lost its perception. Stop, plus capability denial. |

Higher is more restrictive. The ceiling is a percentage of the per-robot-type
maximum, not of an absolute speed, so a level never widens a limit that was
already tighter. The ordering is what lets the level compose with the other
ceilings by taking a minimum.

`DEGRADE_LEVEL_MAX` equals `DEGRADE_LEVEL_CONTAINED`. Clamping an out-of-range
index to the maximum is therefore the same operation as failing closed.

## Where the pieces live

Source: `crates/domains/robot/degrade-policy/src/lib.rs`, `crates/core/caps/src/degrade.rs`, `crates/core/caps/src/cap.rs`, `crates/domains/robot/behavior/src/safety.rs`

Three places hold part of the design, and the split is deliberate.

* **Level state and containment** are in the capability core: the level, with
  the level containment was entered from, in one atomic word,
  `degrade_level_set` and `degrade_level` (`crates/core/caps/src/degrade.rs`),
  and the denial inside `CapTable::get` (`crates/core/caps/src/cap.rs`). The capability core is part of the
  trusted base, and containment has to be enforced where capabilities are
  dereferenced.
* **The level-to-speed mapping** is `level_cap_pct` in the dependency-free
  crate `crates/domains/robot/degrade-policy` (`azos_degrade_policy`). A speed ceiling
  is motor policy, and putting it in the trusted base would grow that base
  without any security gain. The crate has no dependencies, so the capability
  core and the robot domain can both see it without seeing each other.
* **Application of the ceiling** is `motor_envelope` in
  `crates/domains/robot/behavior/src/safety.rs`.

The level numbers are declared in both the capability core and the policy
crate. `crates/domains/robot/behavior/src/safety.rs` sees both and asserts at compile
time that the five constants agree, so a drift is a build error and not a
mis-mapped speed cap.

`level_cap_pct` is a pure `const fn`. Its last match arm maps any level that is
not FULL, CAUTIOUS or SLOW to `DEGRADE_SPEED_CAP_CONTAINED_PCT` (0). The
catch-all arm is the fail-closed property: a companion running newer software than
the kernel cannot unlock speed by sending a level the kernel does not know.

## Wire protocol

Source: `crates/domains/robot/behavior/src/companion_protocol.rs`, `crates/domains/robot/safety-core/src/frames.rs`

Two packet types set the level. The behaviour engine (ring 3) receives them on
the companion link, a Noise session, and hands them to the kernel through the
`Authority` interface, whose handler (`frames.rs`) sets the level and records it.

**`PKT_SEMANTIC_LEVEL` (0x8B)** carries one byte, the level index.

* A packet with no payload is treated as `DEGRADE_LEVEL_CONTAINED`, not FULL.
* An out-of-range index is clamped by `degrade_level_set` (`level.min(DEGRADE_LEVEL_MAX)`),
  not rejected. Rejecting would leave the previous, looser level in force in
  response to a message sent because something got worse.

**`PKT_DEGRADE` (0x8A)** is the older one-bit form. Its payload byte is a
reason: `DEGRADE_CLEAR` (0) clears, and `DEGRADE_REASON_PERCEPTION_BLIND` (1),
`DEGRADE_REASON_SENSOR_INCOHERENT` (2) and `DEGRADE_REASON_UNMODELLED_HAZARD`
(3) arm. Arming means `degraded_set(true)`, which sets CONTAINED; the reason
only distinguishes the record the flight recorder keeps. A frame with no reason
byte arms containment with `DEGRADE_REASON_MALFORMED` (0xFF); it does not clear.

`degraded_set(bool)` and `degraded_active()` write and read the same atomic as
the graded level, with the invariant that `degraded_active()` is true exactly
when the level is CONTAINED. The one-bit and four-level views cannot disagree.

**Relaxing needs the operator.** A frame that tightens the machine is always
admitted: it can only stop or slow it. A frame that relaxes it is admitted only
with the operator's signed warrant appended (a nonce and an Ed25519 signature
over the frame's kind and body), which the kernel verifies before it acts
(`relax_body_len`, `warranted`). Relaxing is clearing degraded mode, lowering the
semantic level, and, while the machine is contained, a payload or configuration
frame that turns something on or moves it (turning spray, the buzzer or camera
power off tightens, and needs none). A relaxing frame without a valid warrant is
refused and recorded. A `DEGRADE_CLEAR` that passes lifts containment and the
low-confidence cap together.

**Clearing from a mode command.** A `PKT_MODE` command clears containment only
when its mode id is `MODE_ID_ESTOP_RESET` (0xFF), the same reserved value that
clears an emergency stop (`mode_clears_containment`), and, like every relaxing
frame, only with the operator's warrant. Any other mode id leaves the level as
it was and, while containment is active, is recorded as a refusal
(`mode_degrade_record`).

**Sticky.** A level holds until the companion sends another. There is no timeout on
the level: it is a standing constraint, not a heartbeat. Loss of the link is a
separate failure, handled by the 500 ms motor-command watchdog in
`crates/domains/robot/safety-core/src/rt_motor.rs`, which safe-stops at any level.

**Global.** The level is one system-wide value, set at packet ingest and read
at each enforcement point. It is coarse by design: the level is not per task
and does not decay.

## Companion loss

Source: `crates/domains/robot/behavior/src/containment.rs`, `link_watch.rs`, `frames.rs`

The engine reports the link with `PKT_LINK_STATE` (engine to kernel only; one byte:
up, lost, verdict lost). A loss report, an unreadable one, or a session reported up
that goes 1 s without a report arms the profile of `ROBOT_TYPE_ID`:

| Profile | Effect |
|---|---|
| Wheeled, Ackermann | `degraded_set(true)`: CONTAINED, speed cap 0 and every motor write refused; the engine publishes `(0, 0)` |
| Drone | no degraded mode and no motor cut: a flight handoff the flight task reads (`link_watch::flight_handoff_since`). A server-driven flight (Auto, PosHold) holds position, then after `HANDOFF_HOLD_US` lands; a pilot-flown flight is left to the pilot; ESCs are cut only disarmed or by an e-stop |
| Humanoid | the posture hold (`frames::hold_posture`; no posture code exists, so it stops the joints) and CONTAINED as above |

The record is `SAFETY_DEGRADE` with `DEGRADE_REASON_COMPANION_LOST`. A reconnect does
not lift CONTAINED: that stays the operator's signed `PKT_DEGRADE` clear.

## Enforcement

Source: `crates/domains/robot/behavior/src/safety.rs`, `crates/domains/robot/safety-core/src/actuation.rs`, `crates/domains/robot/robot/src/motor.rs`, `crates/core/caps/src/cap.rs`

Two mechanisms apply a level, and neither replaces the other.

A drone in the air is the exception to the first: a cut or a cap of its motors drops
it, so a level lands it with the motors on (`azos_behavior::landing`, cause
`Degrade` in its `SAFETY_LANDING` record), and on the ground any level above full
refuses the arm. The first level does not land a drone its pilot flies by stick
(`landing::degrade_lands`). Its wheels, if it has any, are capped
like a ground robot's.

### Speed ceiling at the motor write

`motor_envelope(speed_l, speed_r)` in `crates/domains/robot/behavior/src/safety.rs`
returns the permitted pair. In order: an active emergency stop returns
`(0, 0)`; the per-robot-type cap applies (`SAFETY_WHEELED_MAX_SPEED_PCT` for
wheeled and Ackermann robots; other types pass through at 100 and have their own
envelope elsewhere); a low-confidence command is capped at
`SAFETY_LOW_CONFIDENCE_CAP_PCT`; finally the degrade ceiling,
`level_cap_pct(degrade_level())`, is applied. Each step is a `min`, so the
tightest ceiling wins and clearing the tighter one restores the wider. Using
`max`, or letting the last step overwrite, would let the looser constraint
through. The pair is then clamped to plus or minus the resulting cap.
The composed envelope is described in [motor-envelope.md](motor-envelope.md).

The envelope is applied by `rt_motor_task` and, more importantly, by the
actuation gate installed into the motor layer at boot
(`crates/domains/robot/safety-core/src/actuation.rs`, `set_motor_gate` in
`crates/domains/robot/robot/src/motor.rs`). `motor_set` is where the duty is written,
so every caller crosses the gate: the control task, a ring-3 syscall, a
driver server. Until the kernel installs a gate, the gate answers 0.

### Capability denial at CONTAINED

`CapTable::get` returns `CapError::Contained` for a request that needs
`CapPerms::WRITE` while `degraded_active()` is true. The check runs after the
forgery checks (null, slot, generation, kind, permissions, revocation), so a
stale, forged or under-permissioned capability still fails with its own error
first and containment never changes the outcome of those checks. Read access
stays live: a contained task can still observe. `CapError::Contained` is a
distinct error so callers and tests can tell containment from a permission
bug. Nothing is checked when not contained beyond one atomic load.

The same predicate is consulted on paths that do not resolve through `get`:
the kernel-hosted endpoint checks (`table_holds_host_right`,
`table_holds_host_badge_right` in `crates/core/ipc/src/endpoint.rs`), the
untyped write paths (`untyped_write_contained` in
`crates/core/syscall/src/handlers.rs`), I/O ring submission
(`crates/core/syscall/src/ioring_ops.rs`) and the host-interface caller
(`Caller::allows` in `crates/core/syscall/src/khost.rs`).

A small set of operations is deliberately resolved without the containment step:
releasing an object the caller holds (`get_uncontained`, as `io_ring_destroy_cap`
does), and commanding a wheel (`Caller::holds` in
`crates/core/syscall/src/khost.rs`, used by the `Motor` interface's per-wheel
ops, from the call or from an I/O ring `OP_CALL`). Destroying stays
live the way closing a socket does. Wheel commands are not refused one level up
because the motor layer applies its own halt rule: while an emergency stop is
latched or containment is active (`actuation_halt`), `motor_set_reporting`
admits brake and coast and refuses forward and backward.

### Why both are needed

The kernel's own control loop does not go through `CapTable::get`. Capability
denial alone would contain user tasks while the in-kernel loop kept driving.
The speed ceiling alone would slow the wheels while a user task kept a live
write capability to everything else it can reach. A change that removes one
because the other covers it is wrong.

## Constrain-only

Source: `crates/core/caps/src/cap.rs`

A level can only deny or slow. It grants nothing. A companion that is wrong
or hallucinating can over-contain, which fails safe; it cannot lower a level or
widen access through this path, because lowering needs the operator's warrant.
The emergency stop and the in-kernel envelope remain the authority on physical
motion regardless of the companion.

## Flight recorder

Source: `crates/core/actuation/src/logger.rs`, `crates/domains/robot/safety-core/src/frames.rs`

Level changes are safety events and are recorded.

* `SAFETY_DEGRADE` records `PKT_DEGRADE` arm and clear, and mode-command
  clears and refusals.
* `SAFETY_SEMANTIC_LEVEL` records a `PKT_SEMANTIC_LEVEL` change. The action
  field is the level that took effect (after clamping), the detail is the level
  it replaced. A repeat of the level already in force writes nothing.
* `SAFETY_SEMANTIC_MALFORMED` records a payload-less `PKT_SEMANTIC_LEVEL`
  that was treated as CONTAINED. It is a separate code from the previous one on
  purpose: it says the kernel could not tell what was asked, which is a link
  fault or a hostile sender and not a decision.
* `SAFETY_UNKNOWN_PKT` records a packet type the build does not act on, so a
  companion that sends a level to a kernel without this support does not fail open
  in silence.

The decision of what to record is `semantic_level_record` in
`crates/core/actuation/src/logger.rs`, a pure function shared by both receive paths.

## The same vocabulary elsewhere

Source: `crates/core/topology/src/types.rs`, `crates/core/actuation/src/effect_gate.rs`, `crates/core/ipc/src/endpoint.rs`, `crates/core/energy/src/thermal.rs`

The four levels are also the vocabulary of other restrictions. These are
separate from the companion-set global level above: they do not write
`degrade_level_set`, and the global level does not read them.

**Class envelope and provenance meet.** A scheduling class in the signed
topology declares an `envelope` (`Envelope::Full`, `Cautious`, `Slow`,
`Contained` in `crates/core/topology/src/types.rs`) and a principal kind. The
kernel keeps, per task, a label of the principal kinds whose data the task is
serving or has read (`label` in `crates/core/ipc/src/endpoint.rs`), and per
kind the most restrictive envelope any class declares for it. When a ring-3
task issues a motor effect through the `Motor` interface (a call or an I/O ring
`OP_CALL`), the effect gate (`issue` in
`crates/core/actuation/src/effect_gate.rs`) asks `provenance_of(tid)` for the
label and the meet of its envelopes, the most restrictive one, and applies that
level before anything else. At CAUTIOUS or SLOW, a motor effect whose duty
percent is above `ENVELOPE_DUTY_CAP_PCT[level]` (`[100, 70, 30, 0]`, the same
numbers as the policy crate, kept as literals because the gate links no robot
domain) is refused; the envelope-row kinds (delete, egress, config, OTA,
real-time time) are held to their own per-level ceilings, and the SoC kinds have
no magnitude and pass. At CONTAINED every non-motor effect kind is refused, and a motor effect passes
only with a duty of 0 (the cap at that level). A refusal is a decision record
(`Rule::ProvenanceMeet`) with a receipt, and a stop is never refused. The
effect that is let through still crosses the motor-layer gate and the global
level. The effect gate is installed when the build enables write-ahead receipts
(Kconfig `EFFECT_WRITE_AHEAD`); the provenance meet additionally needs IPC
labels (Kconfig `IPC_LABELS`), and without them no effect is held to a label.

The effect: data the companion touched is held to the companion's envelope even when a
more trusted planner issues the effect, because the planner's label carries
the companion's kind.

**Thermal and battery.** The thermal policy maps its situations to levels
(`LEVEL_CAUTIOUS`, `LEVEL_SLOW`, `LEVEL_CONTAINED` in
`crates/core/energy/src/thermal.rs`), and the energy policy accepts a battery
report carrying a level from the topology's `[degrade.NAME]` rows
(`report_battery` in `crates/core/energy/src/policy.rs`). Each keeps its own
level and records its changes.

## Design rationale

Source: `crates/core/caps/src/cap.rs`, `crates/domains/robot/behavior/src/safety.rs`

**Why the trigger is the companion.** Two kinds of hazard reach the kernel. The
kernel derives physical ones from its own sensors (an obstacle, a tilt, a flat
battery) and answers them locally. A situational hazard (the planner has gone
blind, its sensors disagree, something it cannot model) is knowledge only the
companion has. The level is the channel for that knowledge, and it only ever
constrains. Per-command doubt is a different signal: the confidence flag in
[motor-envelope.md](motor-envelope.md) says "trust this one command less",
the level says "I cannot assess the world".

**Why policy sits at the capability chokepoint.** A minimal capability system
keeps policy out of its dereference path (mechanism and policy are separate, and
every line there is trusted base). Here the check is one atomic load and one
compare after every forgery check, so it cannot change the outcome of those
checks, and containment cannot be bypassed by any path that dereferences a
capability. That is what a blunt stop cannot express: freeze the blast radius of
untrusted user-space activity (no message sends, no socket or file writes, no
actuation calls) while the kernel's own control loop keeps the machine safe.

**Why every write is frozen, not a class of capabilities.** Exempting a
"safety-critical" capability class from the freeze would keep the safe-stop path
usable, but the safe-stop path in the kernel does not dereference capabilities,
so the exemption would protect a path the capability layer does not gate. Worse,
exempting the actuation capabilities would let a compromised user task keep
actuating while contained. Freezing all user-task writes is simpler and strictly
more restraining. The few operations that must stay live are named and resolved
on separate paths, as in [Enforcement](#enforcement): releasing an object the
caller holds, and wheel commands, which the motor layer halts by its own rule.

**Why a graded level and not a bit.** Four ordered levels compose with the other
ceilings by taking a minimum, and the unknown resolves to the tightest. A
single containment bit is the degenerate case, and the one-bit packet is kept
as such.

## Limitations

Source: `crates/domains/robot/degrade-policy/src/lib.rs`, `crates/core/caps/src/cap.rs`

* The 70 % and 30 % ceilings are chosen values. No stopping-distance model and
  no measurement supports them, and the kernel does not know a robot's mass,
  brake authority or sensor range. What the design fixes is the shape: four
  ordered levels, each strictly more restrictive, unknown input at the tightest.
  A deployment must not treat the two interior numbers as validated safe
  speeds. Replacing them needs a per-robot-type stopping-distance model or a
  measured stopping distance validated against one.
* The level is global and sticky. There is no per-task level and no automatic
  decay.
* Capability containment covers write access through user-task capabilities. It
  does not restrict the in-kernel control loop, which is governed by the
  envelope, the emergency stop and the watchdog.
