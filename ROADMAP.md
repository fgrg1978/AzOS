# AzOS roadmap

> **AzOS is the kernel where descriptor calls can carry deadlines and every physical
> effect carries its authority: admitted against a declared budget, or refused
> with a receipt. It never degrades silently.**

Machines that act in the physical world (robots, industrial controllers,
vehicles, gateways, connected devices) cannot undo what they do. AzOS makes
authority over those effects a kernel object: who may cause an effect, within
which envelope, before which deadline, and the record of every decision. The
same kernel builds for desktops and servers from one source tree and one
`make config`; a separate small kernel (`micro/`) covers MMU-less parts and
shares the ABI, topology and scheduling crates.

## What the kernel provides

Each item names the code that implements it; the reference documentation is in
[`Documentation/`](Documentation/README.md).

- **Effects under authority.** Motor, configuration, update, storage,
  egress and real-time reservations pass one effect gate. With the gate
  enabled, an effect needs a capability and a check against a declared envelope
  made by the kernel, and the decision is recorded; durability of the record is
  a Kconfig option. A refusal returns a receipt, and `why <id>` prints the chain: row, capability, rule and
  numbers.
- **Deadlines in the call.** The call descriptor carries an absolute deadline
  and the clock it is measured on, or 0 for none; a call whose deadline has
  passed is refused before it is queued. The register form, which the IPC fast
  path takes, carries no deadline of its own.
- **Capabilities with a warrant tree.** Typed handles that can be narrowed,
  given an expiry and revoked with everything derived from them. 30 system
  calls; everything else is an operation on an object a task holds.
- **A declared topology.** Capabilities, schedules and placement come from a
  topology admitted at boot: signed files bound to the device, or the one built
  into the kernel image. Kconfig says which, and can refuse to boot without the
  signed files. A program runs under a
  system-call filter bound to the digest of its image and inherits nothing
  else. There is no root user to escalate to.
- **Scheduling that admits or refuses.** Deadline (EDF with CBS reservations),
  fixed-priority real-time, fair (EEVDF) and idle classes; a reservation that
  does not fit is refused, not degraded.
- **An e-stop that latches.** The kernel enforcer caps every motor command and
  latches the stop; only the operator's signed release clears it. The latch
  and the release floor are kept in the durable flight recorder, so a captured
  release cannot be replayed after a reset.
- **AI as a principal.** An AI agent is a principal of its own: whatever it
  touched carries its label to the effect gate and is held to its envelope.
  Inference runs in ring 3 from signed model bundles.
- **Evidence you can check.** A flight recorder that survives resets, and a
  sealed security log anchored to a TPM counter where the board has one,
  verifiable offline.
- **Hybrid placement.** The safety-relevant core is in the kernel; drivers and
  services that can be isolated run in ring 3. A driver written once runs in
  either place behind the same endpoint; a stateless driver can be restarted on
  the other host at run time, and each move is recorded.
- **One tree, three ISAs, every domain.** riscv64, aarch64 and x86_64 behind
  one architecture API. Presets for robot, industrial, automotive, firmware,
  IoT/HMI, wearable, gateway, desktop, server, IA (intent environment) and
  microVM, plus a separate MMU-less kernel (`micro/`) for microcontrollers.
  A release is tested with the Desktop and Server presets on x86_64 and
  aarch64; the others are available and are not part of those tests.
- **Interfaces.** A native Rust `std` target, optional Linux binaries in a capability box, and endpoints exported to peer
  nodes under per-session warrants.
- **Model checking and bounded proofs.** TLA+ models of the capability table,
  topology admission and the memory model; Kani harnesses over the capability
  core.

## Goals

These are directions, in no order and with no dates.

| Area | Goal |
|---|---|
| Silicon and measured demos | The same images on RISC-V and Arm boards and on Intel and AMD PCs. Demonstrators measured on silicon: e-stop, envelope, durable record and latch restored after a power cut, with `why` on the device; worst-case latency of a control loop against Linux PREEMPT_RT on the same board; a declared degrade mode under thermal stress with zero missed admitted deadlines. A public measurements page: methodology, configurations and scripts to reproduce every number. |
| The safety core and its evidence | A bounded safety core with requirement identifiers, a traceability matrix from requirement to test, and a lint that keeps them in step; a restart policy per topology row (effect holders restart into their safe state). Evidence shaped for functional-safety assessment. |
| Proofs of the effect gate and the e-stop latch | Machine-checked properties for the latch, the gate, capability narrowing, IPC transfer and admission arithmetic, each a permanent row of the test gate. |
| Receipts everywhere | A receipt for every admitted or refused grant of time, memory, energy, placement and effect, on every preset, with the provenance of the inputs behind an effect. A signed retention policy with kernel minimums, and erasure of personal fields by key destruction. An operator, an insurer or a regulator can ask why a machine moved, and get an answer the machine cannot rewrite. |
| ROS 2 through Zenoh | A ring-3 gateway that speaks `rmw_zenoh`: ROS 2 nodes request effects and AzOS decides, with receipts. The gateway carries data, never authority. |
| Linux outside the core | Linux binaries through a ring-3 runtime, a full Linux guest on the built-in hypervisor, and Linux drivers inside a virtual machine that serves the native side over virtio. The kernel itself carries no Linux personality. |
| Every domain on its own hardware | Industrial: envelopes for outputs, setpoints, recipes and mode changes, with time-sensitive networking. IoT and gateways: atomic signed updates, configuration writes and network egress as admitted effects. Desktop: a framebuffer console, an input server and a compositor with a trusted path for consent. Server and PC: Intel and AMD platforms with their IOMMUs. Microcontrollers: the same scheduling, topology and ABI sources on RISC-V and Arm MCUs. |
| Releases | A versioned ABI level that programs can test for. |

## Scope

- **No certificate is claimed.** AzOS produces evidence for an assessment; a certificate belongs to a product on its hardware.
- **Proofs name their mechanisms:** the latch, the gate, capabilities, IPC and admission.
- **Linux programs and drivers** are welcome through the ring-3 runtime and the guest; the native ABI stays small and its own.
- **No number without its method.** Every published measurement names the configuration, the unit (instructions, cycles or nanoseconds) and the script that reproduces it.
- **Stability.** ABI surfaces are versioned from 1.0. A surface marked `frozen` grows only by adding; a `provisional` one may still change. Nothing is promised as stable before a release for users, and that includes the on-disk formats.

Licence: `Apache-2.0 OR GPL-2.0-only`. Security reports: [`SECURITY.md`](SECURITY.md).
