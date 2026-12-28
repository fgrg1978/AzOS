# Effects

An effect is a change a task makes to a device that cannot be taken back by
discarding state: a wheel turning, a clock gated, a regulator switched, a pin
muxed. Holding the right capability ([capabilities.md](capabilities.md)) is
necessary to cause one but is not the whole check. The effect gate sits between
the capability check and the device. For the effects it issues (the ring-3
`Motor` interface's per-wheel ops, the SoC managers' changes and the envelope
kinds below) it makes sure that every effect that reached a device has a
record, that an effect which cannot meet its deadline is
refused, that a device which stalled is driven to a safe state, and that data
which passed through a less trusted principal cannot drive an effect harder than
that principal is allowed. Every refusal leaves a decision record that
`why` can print.

## Effect gate and actuation authority

**Bus actuators.** A device on an I2C or SPI bus that moves something (a motor controller, a servo driver) is marked
`class = "actuator"` in the grant that names it. Only an actuation row may write it: the topology refuses any other
ring-3 row a `WRITE` grant of it, and the kernel's I2C and SPI servers refuse and record a write from a caller whose row
is not one, whatever its capability says: by `write`, by a `transfer` that sends, and by every SPI operation that puts
bytes on the wire. An I2C `read` sends a register byte first, which on a part with one register is its output, so on a
marked device it asks what a write does, and so does the probe of `detect`, which sends none. A `transfer` that sends
nothing only observes. The record names the row, the device and the operation, never the bytes.
A row that runs on a period declares `period_us`, `stale_after_us` and `safe_op`; a periodic row with no safe operation
is not admitted. Each admitted write of such a row to a marked device stamps the row. When `stale_after_us` pass with
no write, the system watchdog's pass finds the output stale and the flusher runs the row's `safe_op` on each marked device
the row may write, once per stale output, and records each with `Rule::SafeState` (cause 6, stale output). Which function
a `safe_op` name runs is the device driver's to register; a name nobody registered is refused and recorded, and the
device stays as it was. The span is time awake, and a suspend does not wait for it: once the rows are frozen nobody can
renew an output, so each one goes to its safe state then, and again when a partial wake ends.

**Marked outputs.** A pin or a PWM channel that moves something (a relay, a valve, a servo) is marked by a device row
whose `safe_state` says the level it rests at:

```toml
[device.gpio.22]
match = "dt:vendor,valve"
safe_state = "low"      # or "high"
```

`gpio.N`, `gpio.C.N`, a range of either and `pwm.N` can be marked. An operation on a marked pin, channel or bus device, by
a call or by a ring entry, goes through the effect gate as a wheel's does (`KIND_OUTPUT`):

- A **move** needs an actuation row, no containment, no latched e-stop, a record, and the envelope of the data behind it:
  how far the operation drives the output from its rest, in percent, may not exceed the level's ceiling. A refusal's
  record names the task and the label, so an agent's request is seen as the agent's.
- A **stop**, an operation that leaves the output at its rest, needs `WRITE` on it and nothing else. It lands under
  containment, under a latched e-stop and for a task whose row may not move the output. It always reaches the driver. It
  is recorded once: the same stop again, with no move admitted in between, adds no record, so a task that may only stop
  cannot fill the recorder that every move needs. It is recorded again when the device's answer changes (a stop that
  failed and then lands, or the other way round) and when the record of the first one found no room.

A pin is at 0 or 100 %. A duty counts as its part of the period, from the end the channel rests at. A change of
direction or of period counts as a full move, and so does enabling a channel that is not at its rest. A channel judged at
its rest is turned on only while it still stands there, in one step with every write of its duty: when another thread set
one meanwhile, the enable is judged again as a full move. It is looked at once more afterwards, and the next stop is
recorded if it moved. A range of pins is judged on the marked pin it moves the most. The kernel does not know what bytes on a bus ask
of a device, so every write to a marked one is a full move but the one the row's `safe_op` recognises
(`SafeOp::is_safe`), which is a stop. An agent held to an envelope below `Full` therefore moves no marked bus device at
all. A row with no `safe_op` that a driver registered for that device (`SafeOp::serves`) has no stop the kernel would see:
the latch does not refuse its writes, since one of them may be the stop, and containment and the envelope do.

A periodic row that falls silent for its `stale_after_us` has its `safe_op` applied to the marked bus devices it drives:
those whose last move was its own. A row that moves a device another row drove takes it over, and the silence of
the first then stops nothing there. A stop takes a device from nobody. Neither does a move that fails on the bus, unless
nobody had moved the device: its bytes may have arrived in part, so the device is then that row's.

An output nobody marks (a LED, a sensor register) asks its capability and nothing else. What it pays is the look for a
mark: each write of a pin or a channel walks the topology's device rows, and each I2C or SPI operation that sends bytes
walks its grants.

The boot names a device row that reads as a mark and is none (a bus device, a name that is no pin or channel, a
`safe_state` that is neither word), and each marked bus device a row may write that no stop registered by then
serves: the row declares no `safe_op`, or one no driver knows, or one of another device. Without `EFFECT_WRITE_AHEAD` a
marked output asks its caller's row and is not held to the envelope or the latch, and the boot says so.

What this does not do: the e-stop refuses the moves that follow it and does not itself drive a marked pin, channel or bus
device to its rest. An output the stop must cut is a wheel, an ESC or a payload actuator, whose driver the stop calls. The
interfaces that act on the world, and what each is asked:

| Interface | Asked for the label | Why |
|-----------|---------------------|-----|
| `Motor` | yes | `KIND_MOTOR` |
| `Gpio`, `Pwm`, `I2c`, `Spi` | on a marked output | `KIND_OUTPUT` |
| ESC, payload | by the gate | `KIND_ESC`, `KIND_PAYLOAD`: the kernel issues them, no ring-3 interface drives them |
| `Buzzer` | no | a sound, on a channel of its own |
| `Can`, `Uart` | no | the topology has no mark for a frame or a port; the `WRITE` right decides, and containment refuses a CAN frame |
| `Power` | `shutdown`, `reboot` and `suspend` | `KIND_MACHINE_POWER`; a machine that is armed to fly refuses to power off |
| `Flight`, `Behavior` | no | the `WRITE` right decides |
| `Config` | yes | `KIND_CONFIG_WRITE` |
| `Ota` | staging, the slot switch and a rollback | `KIND_OTA_APPLY` |

**Who may cause an effect.** The caller first resolves a capability. For the
kernel-hosted `Motor` interface, one wheel is one endpoint (`motor.0`,
`motor.1`); the wheel is the endpoint's badge, so there is no wheel argument that
could disagree with the capability. The per-wheel ops need `WRITE`; pair-wide ops
need `WRITE` on both wheels; `estop` needs `WRITE` on any wheel and is never
refused for containment. The per-wheel ops check `WRITE` without the containment
step (`Caller::holds`), because whether a command may move the wheel is decided
one level down, by the motor layer's halt rule: while an e-stop is latched or
containment is armed, brake and coast are carried out and forward and backward
are refused. Refusing a stop at the capability layer would leave a task that may
drive unable to stop.

**The drivetrain's command.** `command(left, right)` (percent per wheel, negative
backward) does not write a wheel: it publishes the command the drivetrain's
effect loop (`rt-motor`) applies on every control tick, through the envelope,
the PID and the motor-command watchdog. It needs `WRITE` on both wheels without
the containment step (`Caller::also_carries`): `(0, 0)` is always carried out,
any other command is `REFUSED` while halted. Each wheel's effect goes through
the gate in turn, the publication inside the right wheel's, so the command
reaches the loop only with both admitted; neither op can fail once admitted,
so the gate never compensates (a compensation would put the kernel's hold on a
wheel for a command that moved nothing). Each wheel then names its caller, and
the caller's exit puts a stop on the loop's channel as well as on the wheels
(`motor_commander::exit_stop`). A wheel that refuses that stop is a refused safe state:
the machine stops, or a drone in the air lands. A wheel that refuses the stop of the
motor-command watchdog is asked again on every tick until it takes it. It is the ring-3 behaviour engine's way to command
the robot (`COMPCLI.ELF`).

**The gate.** `azos_actuation::effect_gate` is the second check. It is built with
Kconfig `EFFECT_WRITE_AHEAD` (default `y` in the control domains: robot, industrial, automotive) and
installed at boot by `azos_actuation::gate::install`. With it off the gate is
neither linked nor installed and a motor op goes straight to the motor layer.
The kernel's own motor writes (the real-time motor task, the PID loop) are not
ring-3 ops and do not pass through it; they are recorded after the write, on a
change of duty, at most four records per wheel per second
(`record_motor_change`, `crates/domains/robot/safety-core/src/actuation.rs`). A
motor command submitted on the I/O ring is an `OP_CALL` of the `Motor`
interface: the same op as the call, through the gate.

An effect is described by an `Effect`: a kind, a class, a subject (the device;
for a motor, the wheel), the asking task id, and two kind-specific arguments (for
a motor, direction and duty percent). Its 20-byte payload is what the flight
recorder stores: bytes 0..16 hold those words and bytes 16..20 the permit id
(see below), zero.

| Kind constant      | Value | Effect                      |
|--------------------|-------|-----------------------------|
| `KIND_MOTOR`       | 1     | one wheel of the drivetrain |
| `KIND_CLOCK`       | 2     | a clock gate or rate        |
| `KIND_RESET`       | 3     | a reset line                |
| `KIND_REGULATOR`   | 4     | a regulator rail            |
| `KIND_PINCTRL`     | 5     | a pin mux or bias           |
| `KIND_POWER_DOMAIN`| 6     | a power domain              |
| `KIND_STORAGE_DELETE` | 7  | a delete on a volume (see [Storage and network envelopes](#storage-and-network-envelopes)) |
| `KIND_NET_EGRESS`  | 8     | a Domain's first packet to a destination off the node |
| `KIND_CONFIG_WRITE`| 9     | a write of a configuration key (see [Configuration, update and real-time envelopes](#configuration-update-and-real-time-envelopes)) |
| `KIND_OTA_APPLY`   | 10    | a step of applying an update: staging, the slot switch, a rollback |
| `KIND_RT_TIME`     | 11    | a real-time (deadline) reservation |
| `KIND_PAYLOAD`     | 12    | a payload actuator command (spray pump, gripper, camera shutter) from the companion link; pump off and gripper at rest are `Safe` |
| `KIND_ESC`         | 13    | one ESC channel written by the flight mixer; a throttle below the last recorded one is `Safe` (0 is the ESC's safe state), a channel a wheel owns is refused, and a move is recorded when it is 5 % or more from the last recorded throttle. A raise that finds no room for its record is not made: the motor gets the part of it that needs none (under 5 %), and a warning counts it. While the recorder stays full a motor that made a large correction comes back only that far, which costs a multirotor balance |
| `KIND_OUTPUT`      | 22    | a pin, a PWM channel or a bus device the topology marks as an actuator: the subject is the interface, `a0` the badge, `a1` how far from its rest it is driven, in percent; at rest it is `Safe` |
| `KIND_MACHINE_POWER` | 23  | a power-off, a reboot or a suspend a program asks for: the subject is the op (1, 2, 3); see [Power](#power) |

| `Class`      | Meaning                                                            | Refused when it cannot be recorded |
|--------------|--------------------------------------------------------------------|------------------------------------|
| `Safe`       | moves a device toward its safe state (stop, brake, coast, gate a clock, assert a reset, cut a rail, power a domain off) | never |
| `Reversible` | any other effect; a later effect can undo it                       | yes, with a receipt                |
| `Irreversible` | an unlink, a cut below a file's size, a rename over an existing file (`Replace`), a snapshot drop (`SnapshotDrop`) and the OTA slot switch, with `EFFECT_IRREVERSIBLE_DURABLE`; no later effect undoes it | yes, with a receipt, when its record cannot be made durable first |

An `Irreversible` effect's record is on the medium before its op runs
(`logger::commit_effect_record_durable`: queued as a reversible one is, then the
calling task flushes and waits for the fsync that covers it), on every envelope
row, `full` included. A snapshot drop asks the gate before the azvol engine opens its transaction, from the volume's `Claim` (no spinlock, so preemption stays enabled and the caller may block); a caller inside a spinlock or with interrupts masked gets `NotDurable` like any other irreversible effect. It is refused (`Why::RingFull`, `RecorderBusy` or
`NotDurable`) when the queue stays full after the caller's own drain, the flush
or its fsync fails, the caller may not block, or there is no recorder (no log
medium opened); the op does not run and the
medium is untouched. With the option off these three effects are `Reversible`:
queued, not flushed, and not recorded at all under a `full` row. `class_of`
chooses the class; the class byte 2 appears only in a build with the option.

**The once-only permit (reserved).** A later version lets one approved physical
or external effect run exactly once: a permit is an id and the hash of the
intent it allows, and a replay of the same permit is refused. Nothing mints or
consumes a permit yet; the room for it is fixed so that a record written then
cannot be read as a record without one. The id is a little-endian `u32` in
bytes 16..20 of the effect record's payload (`azos_abi::permit`), and 0 means no
permit, which is every effect today. A reader that finds any other value
refuses the record (`Effect::from_payload` returns `None`, the Perfetto export
shows it undecoded): it never skips the word and reads the effect as unpermitted,
because a record whose permit was dropped would look like an effect nothing
approved. The intent hash is 32 bytes of SHA-256, held by the permit; a second
record of kind `LOG_EVT_EFFECT_INTENT` (reserved, no writer) will carry the id
and the first 16 bytes of the hash, so the two records pair by the id. Two more
kinds named by the id are reserved, with no writer (`LOG_EVT_EFFECT_ACTION`,
`LOG_EVT_EFFECT_STEP`; [abi.md](abi.md#places-kept)). A record
that carries an id belongs to a flight-recorder file of version 3 or later
(`EFFECT_RECORD_RESERVED_PERMIT`); version 2, the current one, never has one. The
decision record needs no new field for it: the capability a decision is about
already has its own word (`warrant`).

A task entitled to switch something on must always be able to switch it off, so
the safe class is never refused. The SoC resource managers (`azos_soc`) hand
each clock, reset, rail, pin-mux and power-domain change to an `EffectSink`
before they touch a register, and the kernel's sink forwards it to the gate
through `effect_gate::record`. That order is the manager's property; the gate
enforces that the record is committed, or the effect refused, when `record`
returns. The SoC kinds have no deadline, safe state or inverse op: they are
recorded, not watched, and `safe_state` tables are sized so a held mask can
never alias them.

**The stop path.** The emergency stop is a latch plus stop work, and both are
shared by every domain with an actuator.

- `estop::estop_activate` sets the latch first. From that store on, every motor
  write from every path is clamped, so no command can slip in between the latch
  and the stop.
- `gate::latch_and_stop` is the sequence the e-stop sources end in (ring 3,
  the companion's `PKT_ESTOP` (through `Authority` or the UART bridge), the RC link, the kill switch and the system
  watchdog), for a drone in the air only once it has landed unless a person asked (below): it latches, then runs the stop of every effect provider the
  extensions installed (`providers::install`, the contract in
  `crates/core/ext-api`), in installation order. The boot's lost-config-authority
  latch calls `estop_activate` alone; the clamp stops the wheels at their next
  write. A geofence breach that latches (any robot but a drone) runs the whole stop, through `Held::Geofence`, so a
  running pump or an armed ESC does not outlast the latch. Each provider also has a lock-free stop for the
  panic path (`gate::run_panic_stops`), which the panic handler and the timer
  interrupt run.
- **A write is looked at twice.** A writer reads the **arming number** once,
  before it decides, and that number is its permit (`azos_common::order::Permit`).
  It writes, orders the write with the device-order barrier
  (`azos_common::order::device_mb`: `fence iorw,iorw` on riscv64, `dsb sy` on
  aarch64, a full fence elsewhere; a plain `SeqCst` fence does not order device
  I/O on riscv64), and looks again: the latch bit, and the arming number against
  the permit. If a stop landed in between, the writer puts the output back to its
  safe level, last. The write and the look run with preemption off, so a writer
  switched out between them cannot leave the write standing. The stop orders its
  latch store with the same barrier before it runs the providers, so either the
  writer sees the latch or the stop's writes come after its own. The permit is
  carried, never read again to decide with: a write granted before a stop and its
  signed release is refused though the latch reads clear again, whatever happened
  between the decision and the write. The wheels (`motor_set_reporting_at`), the
  ESC throttle and the payload go through the one helper
  (`azos_common::order::write_fenced`), and so does a replayed step of a
  speculative chain. A published drivetrain command carries, in the same channel
  value, the arming number it was granted at, and a command of another number
  reads as a stop. A stop of one wheel also zeroes that wheel's half of the
  published command, because the control loop rewrites the wheel from it within
  a tick. A speculative chain carries the arming number read before its first
  hold was judged; it is dropped at commit, or by the watchdog's pass, when a
  stop landed since, and each step of a commit looks again.
- **An output that can act on the world is the kernel's to gate.** The pump
  and shutter pins, the gripper channel and the ESC channels are claimed when
  their driver initialises (`azos_drv_gpio::claim`, `azos_drv_actuator::pwm_claim`),
  so the generic `Gpio` and `Pwm` endpoints refuse them to every holder,
  whatever capability a ring-3 program has been granted. Only the actuator's
  own driver reaches them, through the helper above. An image that adds an
  actuator output on a pin or channel claims it the same way; an output nobody
  claimed is a plain port, and a ring-3 grant on it is outside the e-stop. The
  neverallow and the topology builder keep the claimed numbers out of the
  grants the other way round.
- **A stop holds the outputs until the release.** Every stop first holds the
  wheels, the ESC channels and the pump pin with the lock-free hold variants
  (`motor_safe_state`, `esc_disarm_panic`, `payload_emergency_stop_panic`), then
  runs the stops that take driver locks. A writer stalled inside a driver lock
  therefore cannot keep an output on while the stop waits. The motor table is
  held only with interrupts off, so a stop in an interrupt never finds the CPU
  it interrupted holding it, and it does not wait for another CPU: the next
  holder writes down what the stop left on the wheel. The holds are lifted
  by the operator's signed release (the provider's stop-release hook), not by a
  later command, and not while a watcher still sees a loop stalled. A hold a
  safe-state deadline took has its own release and is left alone.
- **A stop is done when the output took it.** What the kernel keeps for a wheel or
  an ESC is what its pins and channel hold: a refused write leaves the old level,
  the old duty or the old throttle standing in the table, and the stop answers an
  error. It is asked again through the holding write. A ring-3 program that is
  refused twice asks for the e-stop. An ESC of a flight that is over is asked on
  every tick of the flight loop until its channel reads 0, and the first refusal
  takes the e-stop. The ESCs do not arm while a stop holds one of their channels,
  or while a channel refuses its zero. A hold that no stop stands behind, left by a
  disarm that only the holding write carried out, is lifted by the next arm
  (`esc_rule::arm_past_own_holds`). A channel of a controller the board does not have
  drives nothing: it counts as stopped, and no drone arms with it.
- **A stop the timer takes is said.** The interrupt keeps one word: the loop, the CPU it
  last ran on, how long it stood, the CPU that judged it, whether it latched, and how
  long the loop's CPU had left its own timer interrupt untaken
  (`liveness::Stall`). The wheel loop and the system watchdog, on different CPUs, both
  look for it, so the one that is left writes one console line and one
  `SAFETY_LOOP_STALL` record per stall (and one more if a hold becomes a latch). When the
  loops beat again a line says what is still held. A hold with no latch lifts itself
  then; if the CPU that found the stall takes no tick any more, the other watcher drops
  its finding after `ESTOP_STALL_GROUND_MS` (and at least two idle keepalives), and only
  while it sees every judged loop beat within its bound: a loop it merely has not looked
  at often enough yet keeps the hold. A CPU stopped from outside (a virtual CPU
  the host does not run) for longer than the bound stops the machine like any other
  stall: nobody drove the outputs meanwhile.
- **A dead control loop is stopped by the timer.** A timer interrupt on hart 0,
  and another on hart 1 where there is one, judge the wheel, enforcement and flight
  heartbeats; hart 0 also feeds the hardware watchdog. A stall of the wheel or
  enforcement loop (`ESTOP_STALL_GROUND_MS`, 400 ms is for wheels) latches with
  atomics alone (`estop_latch_from_isr`: no stamp, hook, record or lock) and runs
  the lock-free panic stops on every tick of the stall. Each tick moves the
  arming number, so a release signed before it, or one racing it, does not take
  while the stall lasts. Task context writes a `SAFETY_ESTOP` record, action
  `ESTOP_ACTION_LOOP_STALL`, durably at the logger flusher's next pass (about
  every 500 ms) or at the next release; a cut that stops the hardware watchdog
  can be followed by a reset before that pass reaches the medium, so the record
  is best effort and the outputs are off either way; every tick that cuts is marked, so one
  that follows a landing is recorded too; the boot replay reads it as any latch. In flight the outputs
  differ. "In flight" means the ESCs are armed: the flight loop beats on every
  robot image and is judged only while armed. A stalled wheel or enforcement
  loop while the ESCs are armed holds the wheels and the pump at once, and asks
  the flight loop to land. No clock cuts a drone that is still flown: a person's
  stop ends that landing, and each is read outside the loop that died. The stop pin
  has its own task, the flight loop reads the receiver's kill switch every tick as
  the enforcement task does (`rc_link::kill_step`), and the signed stop has its own
  task (`estop-ingress`), which the enforcement task watches in turn: a reader that
  stands still stops a ground robot and lands a drone (`fault_stop::watch_signed_stop`,
  `SAFETY_ESTOP` action 16, detail 1). Until the boot has ended and that task has begun its first pass nothing moves
  (`estop::stop_reader_missing`): no drone arms, the wheels' cap is 0 and the payload takes
  only a command toward its safe state. So the wait for it bounds no motion, and it is a
  fixed 10 s (`fault_stop::SIGNED_STOP_START_MS`) counted from the end of the boot, not from
  the first look: the boot CPU may still be waiting for a CPU that says nothing, and any wake may put the task, begun or not, in the
  queue of one that runs nothing yet. Past it, or at
  once when the task could not be created, the machine latches, and a release does not hold
  while there is no task. A stall
  that ends lifts the wheel and pump holds, unless a landing for another
  cause keeps them, and the landing goes on. When both loops have beaten for
  `ESTOP_LAND_CALM_MS` the pilot may end the landing with a held stick gesture
  (roll full right, pitch full back, yaw full left, for one second, on a fresh
  link) and then bringing the sticks back to centre with the throttle where the
  landing holds it: the earlier flight mode returns (Stabilize unless it was Manual,
  Stabilize or AltHold), and a new stall, or a cause that still stands, starts a new
  landing. A landing that a fault of the machine asked for (`fault_stop::waiting`) is not
  the pilot's to end. A receiver link lost in the air, a stale attitude
  estimate or a lost companion lands the vehicle the same way, as there is no home
  position to return to. After a lost receiver link a
  fresh link held for half a second with the sticks at centre and the throttle
  stick where the landing holds it gives the controls back, with no gesture. After
  a stale attitude or a lost companion the link was never lost, so the pilot
  takes the controls back as after a stall: calm, then the gesture. A stalled flight loop (`ESTOP_STALL_FLIGHT_MS`) latches
  and cuts the ESCs by default (`ESTOP_STALL_FLIGHT_CUT`), because a dead loop
  leaves the last throttle on them, and an image may choose to keep them and let
  the hardware watchdog decide. It is the one exception to the rule below: the
  loop that lands a drone is the one that died, and until the image carries a
  reserve lander nothing else can fly the descent. When the hart-0 timer itself stops,
  hart 1 sees the stall; with one CPU, or with CPU 1 taken offline, only the hardware
  watchdog does. CPU 0 cannot be taken offline, and CPU 1 watches again once it is back.
  The flight controller arms
  only with a receiver frame no older than 200 ms and the throttle stick down; a
  receiver that falls silent is a lost link after one second, whatever its last
  sticks were, and the simulated receiver exists only on a QEMU image. The wheel loop discards its
  PID state when the arming number moves or the latch holds. A stop command
  (Brake or Coast) to a wheel a stop holds moves the hold to that level, 0 %
  duty, so a robot on a slope can still brake; motion stays refused.
- **A drone in the air lands; it is not cut.** Every cause that stops or
  caps a ground robot, other than the latch, brings a flying drone down with its
  motors on (`azos_behavior::landing`). The exceptions are a person's e-stop, a stalled
  loop (above), and a drone that lies overturned and still for three seconds
  (`landing::answer`), whose motors are cut. In the air a command to cut is a
  person's: the stop pin, the receiver's kill switch, or an AZES STOP frame whose
  tag verified (`ESTOP_INGRESS`). The tag decides, not who carried the frame: a STOP
  a companion relays cuts, and nothing the companion writes in a frame of its own
  makes its stop a person's. The last two are radio stops and go with their link, so
  a drone always has the first: an image without the stop pin's driver (`KILL_SWITCH`)
  does not build (`azos_config::limits::drone_stop_refusal`), and a board where no pin
  is read, because CONFIG.INI names none (`estop_gpio_pin`) or the controller did not
  take it (which latches the e-stop as well), does not arm (`landing::ArmRefusal::NoStopPin`, answered `NO_RESOURCE`).
  No program takes that stop away from a machine that is live, whatever right it holds.
  A drone is live while it flies; any machine is, from the first write that moves a
  wheel or the payload to the next time the latch is taken, the pauses between two moves
  included (`fault_stop::live`). While it is, the configuration keys a person's stop depends on (`envelope::is_stop_key`:
  the pin, the address, the tick rate), the defaults, `Power::set_sched_hz` and the
  hand-over of a network interface are refused with `Denied` or `REFUSED` and a
  `safety-line` record (`fault_stop::holds_setting`), and another key applies without
  touching the address or the tick rate. To change one, press the stop first: the
  settings are open while the latch holds, and after the operator's signed release until
  something moves. The kill-switch task goes on reading the pin
  the machine armed with, however the setting changed (`estop_pin::wanted`). The address
  is held where it is written (`Iface::held`), so a DHCP exchange that began at
  rest, a renewal and the end of a lease ask too, and what was refused is asked for again after
  the stop ([network](network.md#tcp-and-udp)). No
  `Gpio` op reaches that line. The polarity comes from the device tree and the
  receiver's channels from the build; an update or a topology takes a reboot, which
  is refused in the air. A stop asked by the companion (`PKT_ESTOP`, over the
  link or the UART line, or the emergency flag of its actuator command) or by a
  program (`Motor::estop`) lands the drone with its motors on, and the latch is
  taken once it is disarmed (`fault_stop::by_companion`, `fault_stop::by_program`).
  No time limit ends that landing. On the ground, and on any robot type without
  flight, the same stop latches at once; a drone that is armed and never left the
  ground is disarmed at the flight loop's next tick, and latches there. The caller
  is told which it was: `Motor::estop` and `Authority::frame` answer
  `StopTaken::Stopped` or `StopTaken::Landing`, the behaviour engine answers the
  companion with a status frame whose mode byte is `STATUS_MODE_STOPPED` or
  `STATUS_MODE_LANDING` (no answer: the kernel took no stop), and the AZES STATUS
  carries the flag `status::LANDING` while the drone comes down, whatever asked for it. The legacy
  UART line has no answer of its own. A disarm that a program (`Flight::disarm`) or
  the console asks for while the drone flies is a landing too, answered
  `StopTaken::Landing` and recorded once (45); a drone that never left the ground
  since its arm disarms at once. The look at the flight and the disarm are one atomic
  step (`flight_disarm_grounded`), and one arm or disarm runs at a time
  (`esc_rule::alone`), so an op that was switched out after its look never writes 0 to
  a drone that took off meanwhile; an arm that has to be backed out in the air is a
  landing too. A stop takes no lock of these: a person's stop cuts under an op that is
  half done, and that op finds the arming number moved and arms nothing. The record of the
  landing is written after the op's lock is let go, so a disk that does not answer keeps no
  later arm or disarm waiting. A software
  stop and a power-off look and latch with preemption off (`fault_stop::unless_flying`),
  for the same reason. However low the throttle is, neither may take the
  drone to be down. Only the pilot may, who sees it: the receiver's sticks, throttle
  down and yaw at its left end, held for five seconds on a fresh link while the pilot
  flies (`failsafe::StickDisarm`), disarm it. Nothing reads the ground, so after a
  landing the kernel flew, where the sticks do not fly, the
  motors turn until a person stops them. A fault of the machine that latches a ground
  robot goes the same way (`azos_actuation::fault_stop`): the component manager lost, a hung task under
  `HUNG_ACTION_SAFE_STOP`, a broken stack canary, a frozen timer count, the
  operator's silence under `ESTOP_DEADMAN_LATCH`, an ESC that refuses its throttle in
  the air. Each asks the flight loop to land and writes a `SAFETY_LANDING` record under
  its own `SAFETY_ESTOP` number; the flight loop takes the stop it asked for when it
  finds the vehicle disarmed. A robot type without flight never lands: it stops at
  once, and it does not arm for flight (`landing::ArmRefusal::NotADrone`, answered
  `UNSUPPORTED`). After a refused throttle the other motors are still
  driven. When a frozen timer took the flight loop with it, nobody flies the landing
  and the system watchdog takes the stop under `ESTOP_STALL_FLIGHT_CUT`. A lost receiver link under `RC_FAILSAFE_ESTOP` latches
  a drone only once it is down. Two of them take the machine down
  afterwards, the lost manager (safe mode or a reset) and a critical temperature (a
  power-off): both wait until the vehicle is disarmed. While a cause stands, the enforcement task
  holds the wheels and the pump and asks the flight loop to land, and writes one
  `SAFETY_LANDING` record per cause and flight: the action byte is the cause and
  the detail what it measured. It is not a latch, and replay takes none from it.
  The causes are a geofence breach (8, metres beyond the fence), a degrade order or a semantic level
  (32, the level), a command the companion marked low-confidence (33), a low or
  critical battery (34 and 35, millivolts), a spin or a tilt past
  `DRONE_TILT_LAND_DEG` (37 and 38), overheating (39), an inertial sensor gone
  silent (40), an overturned vehicle (43) and a contained kernel panic (44). The
  companion's doubt, and the first semantic level, count only while the companion
  flies the drone: they take none from a pilot on the sticks. A battery must stay
  low for five seconds, a spin or a tilt for one, the rest for 300 ms, each on its
  own count. In the air the tilt is the attitude the flight loop holds, on the ground
  the accelerometer's: in flight that one reads thrust and drag. The
  sticks cannot ask for a lean that lands it (`DRONE_STICK_LEAN_DEG`, checked at
  build time). An armed drone whose throttle never left the ground's range is
  disarmed, not landed, whatever asks: the landing's throttle would spin it up.
  Nothing in this landing cuts the motors: there is
  no ground detector, so
  the motors stay on until the vehicle is disarmed or stopped. A cause that ends
  does not end the landing. In the air a companion that flies the drone gets no
  less throttle than `DRONE_COMPANION_THROTTLE_PCT`: a throttle of 0 there would be
  a cut by a program. The pilot's stick has no such floor.
  While no person's stick flies it (a landing, a lost link, the companion), a correction
  neither adds lift nor takes it: the mean of the motors is the asked throttle up to three
  quarters of full, none of them is under the idle floor, and the corrections share the
  room that leaves, roll and pitch before yaw (`azos_flight::steer`, `keep_thrust`). Past
  three quarters a correction that needs the rest may lower the mean as far as there. At
  the landing's throttle the room is half of a full roll or pitch correction, so a drone
  that was thrown takes longer to come level, and its heading may turn meanwhile. On the
  pilot's sticks a correction is flown whole, and at a low throttle it adds lift: with the
  stick low the drone sinks more slowly than the stick asks.
  An attitude older than 50 ms lands the drone and is not steered by. While the IMU's own
  task still gives fresh rates, the vehicle is kept from turning and holds the lean it had.
  Without them every motor turns alike at the landing's throttle, which holds nothing.
  The first sample back is taken for the whole gap, up to a second, and the landing goes
  on from there and comes level again. After more than a second without samples the lean
  is not known: in a landing the accelerometer reads thrust and does not correct it, so
  the lean of the gap may stay.
  The descent is a fixed throttle at level attitude, and
  the landing after a lost receiver link is no different; nothing reads the altitude and
  there is no home position, so a drone image for a real board does not build
  without `FLIGHT_CONTROL_UNPROVEN`. On the ground the same causes refuse the arm,
  and the console says which one (`landing::arm_refusal`): a drone outside its
  fence does not arm. With no safety layer to ask, no arm is granted. Every other robot type latches at a breach, and a drone
  configured to (`GEOFENCE_BREACH_LATCH`) is refused by name.
- **A stop ends the flight.** The flight controller disarms when it finds the latch,
  or finds its ESCs disarmed by a stop that was released again, and latches nothing
  of its own: the operator's plain release leaves a disarmed vehicle, and flying
  again takes a new arm. A throttle refused with no stop behind it is a flight
  failure (`Held::FlightFailsafe`), which stops holding a release back once the
  vehicle is disarmed.
- **A receipt follows the op.** The gate writes the receipt of a stop (the
  index of [Receipt-conditioned warrants](#receipt-conditioned-warrants)) after
  the op ran and its second look stood, never at the record's commit; a stop that
  did not land leaves none. A move is noted before its op, so a stop's receipt
  checked while the move runs is already contradicted. A drivetrain stop is
  carried out by its own op (the wheel's half of the command is zeroed, then the
  wheel is coasted), so its receipt follows a stop that happened. While a fresh manual stick
  override drives the wheels, a stop request coasts the wheel but does not stand:
  the loop writes it again, so the request leaves no receipt, and the gate still
  answers it as done. The sticks rank above the companion and the engine's zeros
  never hold them; after an e-stop and its signed release both wheels stay at 0
  until both sticks are neutral.
- `gate::gate_installed` is false until `install` has run and while any
  provider's readiness check says its own gate is not in place. The loader and
  the driver supervisor refuse to start ring-3 images while it is false.
- A provider names the effect kinds it owns (the robot's provider owns
  `KIND_MOTOR`) and wires them itself, from a boot hook at the effects phase
  of `gate::install` (the write-ahead gate and the safe-state drivers of the
  wheels). An effect of a kind no installed provider owns is refused with a
  `Rule::EffectUnserved` receipt (`effect::admit_kind`): on an image without
  the robot extension a `Motor` op answers `UNSUPPORTED` and an io_ring motor
  entry `NoDevice`, before the effect gate or the motor layer is reached. A wheel
  that was never wired answers the same, a stop included: there is nothing to
  stop, so no caller goes on to the e-stop for it. A wheel whose setup was refused
  is not wired, and its pins and channel are claimed from the generic ports.
- A manifest also declares boot hooks at named phases (`ext_api::BootHook`):
  after CONFIG.INI is loaded, at the effects phase, with the board's devices
  (the extension attaches what it produces to the instance numbers the base
  reserves: the robot's ten sensors), and with the system watchdog's task.
  Its console hooks run at events, each time: after a configuration change
  (`ConfigChanged`: the robot takes its behaviour layers and encoder
  parameters again), in the recovery console's `security` overview
  (`SecurityReport`: the RT motor watchdog's line), and as recovery commands
  (`RecoveryCommand`: the robot's `bench`). The recovery console names no
  extension crate.
- The only tasks an extension keeps in the kernel are its hard-deadline
  loops over an effect (`ext_api::EffectLoop`: a name, the loop body its
  driver provides, a priority in the real-time band). The robot registers
  two, `rt-motor` (command, PID, motor-command watchdog, wheel writes) and
  `flight-ctrl` (PID, mixer, ESC writes, failsafes). The base creates each
  one at the task phase, on the effect loops' CPU (Kconfig
  `TASK_CONTROL_PLACE`), exempt from the real-time band's budget and
  registered as a safety task, so a fault in it is never contained. The
  kernel names no loop.
  The GPIO kill switch is a base provider
  (`crates/drivers/kill-switch`, Kconfig `KILL_SWITCH`, which the robot's kernel
  feature turns on; the industrial domain may enable it, no other domain has it): its manifest has no effect of its own, a hook that
  reports the configured pin and a hook that creates its task, whose press
  ends in `gate::latch_and_stop`.
- Periodic enforcement is an extension's `ext_api::Enforcer` (a name, a
  period, a tick), run by the base's one enforcement task (`enforce`,
  `azos_actuation::enforce`). The robot's enforcer runs the safety layer's
  check on the sensor bus (L0: a latched e-stop, a fall or spin, a flat
  battery) and publishes it as a cap the drivetrain loop applies to every
  command before the envelope (`enforce::l0_cap`: 0 stops, a speed limit
  bounds); it retires the payload pulse, latches the e-stop on an RC link
  loss or kill switch (Kconfig `RC_INPUT`) and arms the geofence and acts on a
  breach: a latch, or a landing for a drone (Kconfig `GEOFENCE`,
  `GEOFENCE_BREACH_LAND`).
- A frame of the companion protocol that asks for authority is answered in the
  kernel (`azos_safety_core::frames`): the behaviour engine hands it over (in
  ring 3 through the `Authority` interface: `put` the payload in 48-byte
  pieces, then `frame`; `WRITE` without the containment step, because an
  e-stop, a degrade and the operator's release are what a contained system
  must still take). The kernel decides the e-stop, degraded mode, the
  semantic level, the operator's signed e-stop and device-hold release, the
  payload and configuration effects and the confidence of an actuator
  command, and records every unknown frame type. **Tightening never needs a
  signature; relaxing always does**: clearing degraded mode (which also lifts
  the low-confidence cap), lowering the semantic level, and, while contained,
  a payload or configuration frame that turns something on or moves it (spray,
  buzzer and camera power off stay unsigned) carry the operator's warrant after the
  body (nonce, Ed25519 signature over `RELAX_CONTEXT`, the device id, the frame
  kind and body; `estop::verify_operator_relax`, the release's key, nonce floor
  and durable record). An unsigned relaxation is refused with a
  `Rule::EstopRelease` receipt (cause `RELEASE_CAUSE_UNSIGNED_RELAX`). A mode
  change never lifts degraded mode.
- The engine's report of the companion link (`PKT_LINK_STATE`, engine to kernel
  only) arms the robot type's containment on a loss, and so does a session
  reported up (or whose companion commands reach the kernel) that goes silent for 1 s (`frames::link_tick`, run by the robot's
  enforcer): wheeled and Ackermann stop (degraded mode, every motor write
  refused); a drone is handed to the flight failsafe (hold position, then a
  controlled landing, raised from the hold by `flight_failsafe` whatever the server-age chain says; its ESCs are cut only on the ground or by an e-stop); a
  humanoid holds a safe posture (no posture code exists: the hold stops the
  joints). The per-profile effects are `azos_behavior::containment`, which the
  engine compiles too. Only the operator's signed degrade clear lifts a
  containment.
- A contained robot can still send on the companion link, so that clear can
  arrive: containment refuses every untyped socket write (connect, send,
  sendto), except those of the task that holds the `authority` endpoint grant
  (the behaviour engine's row, the only one seeded with it) on a stream socket
  connected to the configured companion (CONFIG.INI `behavior_server_ip` and
  `behavior_server_port`; none configured, nothing is exempt). Another socket of
  that task, a connect elsewhere, and every other task stay refused.
- The UART bridge (VF2) is the companion's TCP-independent e-stop channel: the
  robot's install claims and initialises the line (independent of `NET`) and
  says at boot whether it is ready (the SoC UART answered and looped a byte
  back), absent (no bridge hardware in the build) or dead (the e-stop is
  latched and recorded, and the signed release lifts it; the far-side ESP32 is
  not probed); the robot enforcer reads the line and every
  `PKT_ESTOP` frame stops straight in the kernel, or lands a drone in the air; it takes no other frame, and the `Uart` interface refuses to
  attach the claimed line.
- Every motor write is capped by the safety layer's fresh verdict
  (`enforce::l0_cap`, two enforcer periods): the drivetrain loop's, a ring-3
  per-wheel op's and a driver's alike (`motor::set_motor_cap`), and a wheel
  already running above that cap is stopped (`Coast` at 0) on every enforcer
  and rt-motor tick, safe mode included (`motor::motor_recap`), never rewritten
  at a lower duty in its old direction, so a stop that lands between the check
  and the write stays a stop; its writer drives it again within the cap. A stale
  verdict, or none yet, caps to 0, so a stalled enforcer stops the robot; the
  hardware watchdog is fed only while the enforcement task and the control
  loop both advance (`liveness::Feed`), so a stalled enforcer also resets the
  board after 400 ms of grace. The
  operator's RC override outranks the behaviour engine and is bounded by the
  same cap and the envelope.
- Releasing the latch needs the operator's signed release proof
  (`estop::verify_operator_release`): an Ed25519 signature over a message that
  names the target, the robot, the **arming number** being released and a
  nonce, which must be strictly newer than the last accepted one. The warrant
  releases that arming and no later one: the latch word is a 64-bit atomic
  (bit 0 armed, 63 bits of arming count) and the release is one compare and
  swap against exactly the signed arming, so an undelivered warrant cannot
  release a newer latch. A release while a held source (the RC lost link or
  kill switch, the geofence, the flight failsafe: `estop::Held`) still asserts
  its condition does not clear: the same compare and swap takes the next
  arming instead (`Release::Relatched`, a `Rule::EstopRestop` record naming the
  source), so the latch never reads clear while the condition holds and a new
  warrant names the new arming. The operator reads the arming number from the
  kernel's log line for a refused request. Wire: a `PKT_MODE` payload of
  `0xFF || arming (8, big-endian) || nonce (8, big-endian) || signature (64)`
  (`LATCH_PROOF_BYTES` after the mode id); a shorter payload is a bare request. Over the
  e-stop ingress (Kconfig `ESTOP_INGRESS_RELEASE`) the same warrant comes in an
  AZES RELEASE frame (arming and nonce at 64 bits, the signature, the frame's
  tag) and goes through the same rule (`estop::release_by_warrant`): the tag
  only gates the verification, the arming is refused before it when it is not
  the current one, and the operator's key, nonce floor and arming are the one
  release authority whichever source stopped the robot. The
  nonce floor is written to the flight recorder before the in-memory floor
  moves, so a proof captured before a reset cannot be replayed after it. With no
  durable recorder active the release **fails closed**: it is refused with a
  `Rule::EstopRelease` receipt (`ReleaseDenial::NoDurableRecorder`) and the latch
  stays engaged, because an unpersisted floor would let the captured proof replay
  after a reset. Only a build with Kconfig `ESTOP_DEV_RELEASE` (a development
  build of the General posture) proceeds without a recorder. A recorder that is active but cannot take
  the write refuses the same way in every build.
- The boot installs the release key right after the topology, from the installed
  topology's `[operator]` section (`install_safety_authority`, which also takes the
  fence's position sources). A release build never reads the loose
  `/fat/OPERATOR.PUB`; a development build reads it only when the topology
  declares no key, installs it unpinned and writes a `Rule::EstopRelease` receipt
  (`RELEASE_CAUSE_UNSIGNED_KEY`, admitted) with its fingerprint. It does not read
  it at all, and writes the same cause refused, when the robot ever pinned a signed
  key or when the volume's signed topology was refused in this boot: spoiling
  `CAPS.SIG` must not make the volume's writer the operator. The first topology key a robot
  installs is pinned in the flight recorder (`SAFETY_OPERATOR_KEY`, a 16-byte
  SHA-256 fingerprint), written again by every boot that installs the key and
  carried into every log file a rotation opens, so the log-serial wrap (which
  overwrites the oldest file) cannot take the only copy. A later boot whose topology offers another key installs
  nothing, so every release is refused, and writes a `Rule::EstopRelease`
  receipt (`RELEASE_CAUSE_KEY_CHANGED`). An active recorder that cannot take
  the first pin installs nothing (`RELEASE_CAUSE_KEY_NOT_DURABLE`).
- The pin is kept twice more beside the topology counter floor (`azos_topology::operator_record`, both copies of the
  sector), written when a boot is confirmed. At boot the record with the higher sequence counts. Two records that name
  different keys for one sequence, or a damaged record with no pin in the recorder, install nobody: every release is
  refused and a receipt says so.
- The key changes only by a signed change in the signed topology's `[operator]` section
  (`crates/core/actuation/src/operator_rotation.rs`; the keys are in
  [static-topology.md](design/static-topology.md)). It names the key it replaces, which must be the pinned one, and a
  sequence above the last one accepted, so an old change cannot be played again. Either the old key signed the handover
  to the new key for this device, or the section says the old key is lost, and then the topology key answers for it with
  its signature over the file: possession of the medium is not enough. The new key signs the same message, so a key
  nobody holds is not installed. Until the boot is confirmed the old key stays in
  force, so a trial slot that fails leaves the pin the other slot knows; then the new pin is stored, and only then does
  the new key release the stop. A pin that cannot be stored leaves the old key. The nonce floor and the latch are not
  touched. A change writes `RELEASE_CAUSE_KEY_ROTATED` (admitted), a refused one `RELEASE_CAUSE_ROTATION_REFUSED` with
  its reason. A topology's changes are for one device and one step: a robot that missed a change needs a topology that
  starts from the key it still obeys.
- Whoever can write the raw medium can erase the recorder and the records together. The next boot then takes the
  topology's key as the first one, so in a release build the key still comes from a file the topology key signed.
- The recorder's own names are its own: `/LOG/LOGnnnnn.BIN`, the directory
  `/LOG`, and the stop state's two files `STOPST.A` and `STOPST.B` at the root
  of the boot volume. Opening one of them for write or create, cutting it,
  renaming it (either name of a rename), removing it, making a directory of
  that name, and removing or renaming the directory, is refused in the file
  layer (`FsErr::Denied`) whatever right the task holds, and the refusal is
  recorded (`SAFETY_LOG_NAME_REFUSED`: the operation and the serial named; the
  1st, 2nd, 4th, 8th ... refusal, so a loop cannot fill the queue). The gate is
  asked with the name the volume resolves, so `LOG.` and `LOG` are one name, and
  it covers the boot volume only. Reading stays allowed, and so does every other
  name in the directory: the log service keeps its `KLOGn.TXT` files beside
  them.
- What a boot trusts for the stop is not in the log. The latch, the
  release-nonce floor, the pinned release key and the serial the recorder opens
  next are kept in two fixed-size files, each with a sequence number and a
  checksum, overwritten in place (both are made at full size before the first
  write, so a full volume still takes a stop). A change of the latch, the floor
  or the pin goes to both copies, one after the other, each synced, before the
  records of that flush; a change of the serial alone goes to one, and the file
  of a serial is created only after the state naming it is on the medium. The
  latch is written as held when the recorder's carry says so or the e-stop word
  does, the floor never goes down and a pin never goes away. A change that has not
  reached the medium keeps the stop record from being reported durable, and the
  flusher writes it with an empty queue, with no file open and outside the
  back-offs of a failing log. Boot reads both copies: the newer valid one is the
  whole answer, with no listing and no walk. A copy that does not check out next
  to a good one moves the serial one on; one that cannot be read after a second
  try starts the boot latched. With no valid copy and no log file the medium is
  blank. With no valid copy and log files, the state was lost: the boot starts
  latched, the serial follows the highest name, and the floor and the pin are
  what the newest file carries. A source that keeps no stop state decides from
  the log files, newest first.
- The state also carries a mark: no change of a key was begun and not ended. The boot reads the newest log file for such a
  change (`open_key_changes`) unless both copies are whole and the newest has the mark.
  The mark is taken away before the intent of a change is written and set again by the flusher after its end is. It is
  no fact of the stop: it is written as the serial is, to one copy, and a copy torn in that write only sends the boot to the log.
  Where an index of the TPM vouches for the state (below), a torn copy starts the machine latched. So there the mark is never set, a
  change of a key writes no stop state, and every boot reads the log file.
- The two files have a checksum and no secret, so whoever takes the medium out can
  write an older pair back or make one. With Kconfig `STOP_STATE_TPM` (on above the
  General posture), in an image that declares a measured boot chain
  (`KEYSTORE_TPM_CHAIN`), an NV extend index of the TPM (`0x0150000A`) vouches for
  them. A change of the latch, the floor or the pin is then written to one copy, the
  one the index does not vouch for, together with the value the index holds; it is
  durable, and reported so, at that point. A task of its own extends the index afterwards
  (`stop_state_vouch`), with no claim of the recorder held, so no stop and no flush waits
  for the TPM.
- Boot believes the newest copy when the index holds what that copy was written over
  extended by its facts, and the other copy checks out or is missing. Everything else starts the
  machine latched and distrusted: a change cut before the index took it, an older pair
  written back, a copy made elsewhere, a damaged one, a medium erased after the index was
  used, an index left behind by a loader or kernel update, and a TPM that is gone. The
  floor and the pin then come from the copy the index still vouches for, or are none, so
  a forged copy can stop the machine and nothing else.
- A distrusted start may have a floor behind warrants somebody recorded, and the first
  arming of a start is always the same number. So the latch moves to an arming number drawn
  from the entropy pool (`distrust_recorded_warrants`), which the status shows and the
  operator signs, and hold releases and relaxations, which name no arming, are refused
  (`ReleaseDenial::Distrusted`) until that release. With no entropy yet no warrant is
  taken. Nothing is extended before the release either, so the start after it is distrusted
  as well. The release raises the floor above what was recorded and, where the index was
  lost, defines it again. Without a TPM each start takes one release.
- A start with no volume to read is latched and distrusted too: a disk whose volume does
  not mount or fails its check (`FS_CHECK_FAILED_REFUSE`) may hold a stop, and so may a disk
  that is missing from a machine whose TPM keeps the index. So does a boot partition that
  the loader named (the firmware's word, or `azos.part=`) and that no disk, or more than one,
  holds: a full copy of the boot disk plugged in beside it is enough. A partition with no GUID
  (an MBR disk's, a disk with no partition table that EFI or Limine read the loader from, or an
  `azos.part=` that is none, an empty one included) counts as named when there is no
  disk. A start whose firmware and command line name different partitions is latched and distrusted
  on whatever volume it reads, unless the TPM vouches for the stop state there; it does take a
  release signed for its number. A machine with no disk, no named partition and no index starts released. The latch holds the actuators and nothing else, so the rest of the
  system comes up. The operator key is in the signed topology of the volume, and a release
  is recorded before it frees anything, so this start takes no release. Put the volume
  back, or repair it, and restart: that start reads the stop state and, if it is latched,
  takes the signed release. The start says which of these it met and what to do (`NoVolume`):
  no disk, a volume that does not mount, a partition that no disk has, a loader on a USB stick,
  two copies, a controller that could not be asked, or an `azos.part=` that is no GUID. It says
  so on the console when it latches, and once there is a screen on the trusted plane
  (`HMI_TRUSTED_PLANE`), or else on the text console (`FB_CONSOLE`). A question on that plane (a
  new input device, an installer, the first user's code) takes its place, and when it ends the
  text is back for as long as the latch stands. An image that needs the
  signed topology of the volume halts there: it brings the screen up first, and with neither of
  the two the panic screen (`FB_PANIC_SCREEN`) shows the text. With none of the three, or no
  framebuffer, only the console has it. A volume made new has no stop state: without an index the
  machine then starts released, and with one that was used the start takes one signed release.
- Whoever holds the TPM's owner authority can delete the index: the files then start the
  machine latched, and with a blank medium as well it passes for a new machine. In an image that
  declares no measured chain the files are taken at their word.
- The recorder's current file can still end under it (a medium that went, a
  handle the file layer ended). The next write or sync answers
  `LogStorageError::Gone`, and the recorder goes on in the next serial in the
  same flush: the records it had staged are written there, and
  `SAFETY_LOG_HANDLE_ENDED` (detail = the serial that ended) is queued with
  them. A caller waiting on a durable record is not told it failed for a file
  that was already gone. A write that stops inside a record leaves that file
  ending in half a record: the recorder closes it there and goes on in the next
  file, up to three files in one flush, then waits for the next flush.
- The recorder with no file open (an open that failed, or a file closed after a
  tear) opens one at the start of every flush, under the same serial: the serial
  moves on only once a file is open, so a refused open leaves no gap. A durable
  caller asks every time; the flusher asks on every pass at first and then on
  every 2nd, 4th ... 64th. The first failure is recorded
  (`SAFETY_LOG_OPEN_FAILED`, the serial it keeps trying) and so is the recovery
  (`SAFETY_LOG_OPEN_RECOVERED`: the failed asks and the records lost meanwhile);
  both reach the next file. A file whose header cannot be written is closed.

Source: `crates/core/actuation/src/effect_gate.rs` (`Effect`, `Class`,
`KIND_*`, `record`, `issue`), `crates/core/actuation/src/gate.rs`
(`latch_and_stop`, `run_panic_stops`, `gate_installed`, `install`),
`crates/core/actuation/src/estop.rs` (`estop_activate`,
`verify_operator_release`), `crates/core/actuation/src/providers.rs`,
`crates/core/actuation/src/effect.rs`, `crates/core/ext-api/src/lib.rs`,
`crates/drivers/kill-switch/src/lib.rs`,
`crates/core/devhost/src/motor_host.rs`, `crates/core/syscall/src/ioring_ops.rs`
(`idl_call`), `crates/drivers/soc/src/effect.rs`,
`crates/core/actuation/Kconfig.effects` (`EFFECT_WRITE_AHEAD`).

**An unfinished control machine.** Every start of a control-domain image says, in one `[SAFETY]` line, that the code
that moves its actuators is not finished (`azos_actuation::unfinished`). On QEMU nothing else changes. On a real board,
unless Kconfig `CONTROL_UNFINISHED_ACCEPTED` is set, the start holds the latch for the whole boot before any actuator
exists: every signed release, of the latch, of a held device or of a relaxation, is refused before its key and its
signature are looked at (`ReleaseDenial::Unfinished`; an `EstopRelease` receipt of cause 8, once per kind), and a stop
is still taken. Its `SAFETY_ESTOP` record (code 28) is never replayed: the next start decides again from its own
image, and a stop somebody gave before stays on the disk. The boot-good mark of an update and the crash count do not
read the latch. The paths it holds and the ones it does not are listed in the option's help
(`crates/core/actuation/Kconfig.effects`).

## Write-ahead receipts and the safety reserve

`effect_gate::issue` takes the device op as a closure and runs it itself, after
the record is committed to the flight recorder (its CPU's durable queue). The order is structural:
there is no call that issues an effect without committing its record first. The
consequence is that every effect that reached a device through the gate has a
record, and the
only other state a stop can leave is a record without an effect (the machine
stopped between the two), which is harmless.

For a reversible effect `issue` runs these steps in order, and the first failure
returns a `Refusal` carrying the `Why` and the receipt:

1. The provenance meet (see [Provenance labels](#provenance-labels-and-the-envelope-meet)),
   together with the Domain's envelope row for the row kinds (see
   [Storage and network envelopes](#storage-and-network-envelopes)); a row kind
   that nothing holds runs its op here, unrecorded, unless the label of its
   data holds an agent (`LABEL_AGENT`): an agent's effect is recorded or
   refused on every row. An effect for a task that has ended is refused here,
   whatever its kind (`Why::Ended`, see
   [A task that has ended](#a-task-that-has-ended)).
2. A device held in its safe state takes stops only (`Why::Held`).
3. If the effect declares a deadline and the driver's placement latency plus the
   device row's `commit_ns` cannot fit it, the effect is refused
   (`Why::Deadline`).
4. If the effect can be watched, a watch slot is claimed (`Why::NoWatch` if the
   table is full or the device is out of range).
5. The record is committed (`Why::RingFull` if this CPU's queue is at its limit).
6. The device op runs.
7. The watch is taken down, or the miss handled, and a failed op is compensated.

The `Refusal::receipt` is the id of the refusal's decision record (see
[Decision records and `why`](#decision-records-and-why)); 0 means decision
records are off in this build, and the refusal still happened. It stays in the
kernel: a reply to ring 3 carries the caller's Domain's own receipt for it
(`hold_drive`, `spec_end`; [observability.md](observability.md)), which
`why own` resolves.

**The queues and their reserve.** The flight recorder keeps its records in one
single-producer queue per CPU (the smaller of `LOG_QUEUES` and `NR_CPUS`: up to
16 by default, so such a machine never shares one; a CPU past them shares the
queue of its number modulo the count), each `LOG_QUEUE_ENTRIES` deep. A push
takes its queue's one writer handle with interrupts off, so no other context of
that CPU writes the queue at the same time. A handle another CPU holds is never
a full queue: the push tries the other queues, and a safety, stop or effect
record keeps going round them (`BUSY_ROUNDS`, at most 50 us) before it is refused as busy
(`Why::RecorderBusy` for an effect, `events_busy` and a console line naming the
cause for a lost latch); a queue seen full stays full for the push, and only the
record's own queue refuses an effect. Nothing is ever evicted: a queue that has
no room for a record's class refuses it. `LOG_QUEUE_SAFETY_RESERVE` of each queue's slots are
used only by safety records: a latching or releasing `SAFETY_ESTOP`, the boot
replay's restore record, the release nonce floor and the release-key pin
(`SAFETY_OPERATOR_KEY`). Everything else is admitted only while fewer than
`ORDINARY_QUEUE_LIMIT` (the queue minus the reserve) records are queued:

| Record                     | Queue below its limit | Queue at its limit                                             |
|----------------------------|-----------------------|----------------------------------------------------------------|
| Ordinary record            | queued                | refused, counted in `events_dropped`                           |
| Reversible effect record   | committed             | refused: `Why::RingFull` (the receipt names the queue and its length), nothing counted |
| Irreversible effect record | committed, then flushed before the op | the caller flushes once and pushes again; still full: refused as a reversible one |
| Safe effect record (a stop)| committed             | uses the reserve, down to the last `STOP_KEEPS_FREE` slots (half the reserve); past that it goes to another queue's; with every queue past it, lost, counted dropped and unrecorded |
| Safety record              | committed             | may take any free slot, the reserve included, then another queue's; lost (counted, a latch also in `logger_latch_stats` and on the console) only with every queue full |

A committed record leaves RAM only once an `Ok` fsync of a file that holds it
covered it: the flusher, the queues' one consumer, takes the queue fronts in the
order of every push (each push takes a number from one counter while it holds a
writer handle) into a batch it keeps through a failed or short write, a failed
fsync, a rotation whose old file did not sync and a cut anywhere, and writes the
batch again (into the next file after a rotation). A record written twice is
harmless: the replay keeps the last latch, the highest nonce floor and the last
key pin, all in push order. A latch or release pushed before a file opened is
written into it as history (`LOG_FLAG_HISTORY`): the file's opening state
records are newer, and the replay never takes the latch from a record older
than them, whatever a power cut keeps after it. A rotation does not take the
old file's `Ok` fsync for a batch whose own fsync just failed. Durability is the flusher's, a flush interval later.
Any push that fills its queue to the flush watermark wakes the flusher. A loop
of stops cannot fill the slots the e-stop needs, and the stop's record is
admitted into the reserve so that a stop is recorded even when the queue is at
its effect limit. While the medium fails, each queue keeps the oldest records it
took and refuses the newer ones; what it took is never lost.

The promise gives way in two places, and both give way toward safety. A stop
whose record finds its queue past the stop limit goes ahead and is counted as
unrecorded (a warning at each power of two). And with no recorder at all (the
logger is off) a safe or reversible effect goes ahead and is counted as
unrecorded, because there is nowhere to commit to. An irreversible effect
(`EFFECT_IRREVERSIBLE_DURABLE`) does not: with no recorder it is refused
(`Why::NotDurable`), since nothing could undo it and nothing would say it
happened.

Source: `crates/core/actuation/src/effect_gate.rs` (`issue`, `Why`, `Refusal`,
`Timing`), `crates/core/actuation/src/logger.rs` (`commit_effect_record`,
`EffectCommit`, `queue_push`, `next_record`, `QUEUE_SAFETY_RESERVE`,
`ORDINARY_QUEUE_LIMIT`, `STOP_KEEPS_FREE`, `LOG_FLUSH_WATERMARK`),
`config/limits/Kconfig.limits` (`LOG_QUEUES`, `LOG_QUEUE_ENTRIES`,
`LOG_QUEUE_SAFETY_RESERVE`).

### Durability invariants of the recorder

What the recorder promises about its durable records, what carries each promise
(`logger.rs` unless named), and the test that holds it.

| # | Invariant | Carried by | Held by |
|---|-----------|------------|---------|
| D1 | A reversible effect's record is in RAM before its op runs, and durable only a flush interval later: a power cut or hardware-watchdog bite inside that window loses it (the model keeps the cache out of the medium and asserts this, `a_reversible_record_is_in_ram_when_its_op_runs`). An irreversible effect (`EFFECT_IRREVERSIBLE_DURABLE`) has its record durable before its op, so the cut after the op keeps it. At the limit the effect is refused with a receipt, nothing evicted or counted | `Admit::Commit` at `ORDINARY_QUEUE_LIMIT` of the CPU's queue; another CPU's queue is not affected | actuation-tests `the_op_runs_only_after_…`, `a_ring_at_its_effect_limit_…`, `a_full_queue_refuses_its_cpus_effect_…` (`durable-full-canary`), `a_power_cut_never_leaves_…`, `a_power_cut_after_the_op_keeps_an_irreversible_record` (`irreversible-no-wait-canary`), `an_irreversible_record_is_durable_when_the_op_runs_on_a_full_row` (`irreversible-full-row-canary`), `an_irreversible_op_does_not_run_when_its_record_cannot_be_made_durable` (`irreversible-ignores-failure-canary`), `with_the_option_off_…` (`irreversible-off-canary`); ktest `logger_a_full_queue_…` (`log-queue-full-drops`) |
| D2 | A committed record leaves RAM only after the medium took it | nothing is evicted from a queue; the pin is gone | `committed_effect_records_are_never_evicted`, `no_committed_effect_is_ever_evicted_…` |
| D3 | A stop is never refused; its record uses the reserve down to `STOP_KEEPS_FREE` | past the stop limit of its queue it goes to another queue; with every queue past it, lost, counted dropped and unrecorded: it no longer displaces an ordinary record | `a_stop_is_never_refused_…`, `a_loop_of_stops_cannot_take_…`, `a_full_queue_hands_a_stop_and_a_latch_to_another_queue_in_order` (`durable-spill-canary`) |
| D4 | Only a latching or releasing e-stop, the nonce floor and the key pin use the reserve; such a record is lost only with the reserves full, and then counted (`LATCH_LOST`, a warning naming the cause) | each queue's reserve, then the other queues' (the number keeps the order); a busy writer handle is waited for, not taken for a full queue | `only_a_safety_record_may_use_the_reserve`, `release_restore_and_nonce_…`, `the_estop_is_recorded_when_…` (`ring-reserve-canary`), `a_busy_writer_handle_is_waited_for_not_called_full` (`durable-busy-canary`) |
| D5 | A latching e-stop pushed by a durable call is pending until an `Ok` fsync covers it, then `[SAFETY] ESTOP record durable (action N): fsync confirmed` once | `LATCH_PENDING` in push numbers; no pin needed; every flusher pass ends with the announcement check | `a_pending_latch_record_survives_…`, `a_latch_after_a_release_on_another_cpu_survives_the_restart`, `a_cut_flush_keeps_its_records_…`; QEMU `safety: latch record flushed` (and its aarch64 run) |
| D6 | An ordinary record never takes the reserve and every loss is counted | at the limit the NEWEST record is refused; what a queue took stays, so a failing medium keeps the oldest records | `ordinary_records_never_queue_into_the_reserve`, `a_full_queue_refuses_the_newest_…` (`durable-full-canary`), `a_saturated_queue_counts_every_refusal_…` |
| D7 | Records reach the medium in the order they were pushed, across every producer | one push counter (`NEXT_SEQ`) taken under the writer handle; the flusher merges the queue fronts by it and waits for a number whose producer is publishing (bounded by `GAP_SPINS`, then stepped over, counted in `holes` with a warning; `DURABLE_POS` stays below the stepped-over number until it is written) | `records_of_every_cpu_reach_the_medium_in_push_order`, `a_latch_after_a_release_…` (`durable-merge-canary`), `the_flusher_waits_for_a_number_in_flight` (`durable-gap-skip-canary`), `a_stepped_over_number_holds_the_durable_mark` (`durable-stall-cap-canary`) |
| D8 | A failed or short write keeps the rest, a torn record rotates the file | the flusher's staged batch (`Flush::staged`), cut only after an `Ok` fsync of a file that holds it; written again otherwise | `a_failed_flush_does_not_destroy_…`, `a_short_write_is_completed_…`, `a_device_that_stalls_mid_record_…`, `a_cut_flush_keeps_its_records_…` (`durable-staging-canary`), `a_record_written_twice_after_a_failed_sync_is_replayed_once` |
| D9 | `durable_record_pending` holds until an `Ok` fsync covers every record a durable call pushed; only the flush that carries one asks for the real-time block class | the same in push numbers, moved only by an `Ok` fsync of a file that holds the records (the rotation's included); after four failed fsyncs in a row the flusher retries every 2nd..64th pass | `a_durable_record_is_pending_until_…`, `only_the_flush_that_carries_…`, `a_cut_flush_keeps_its_records_…`, `a_rotation_whose_old_file_did_not_sync_keeps_its_records` (`durable-rotate-sync-canary`), `a_rotation_does_not_trust_its_fsync_after_the_batchs_own_failed` (`durable-rotate-trust-canary`) |
| D10 | A real-time caller never does block I/O: `Err(Deferred)`, record queued, flusher woken; a caller that may not block only bumps the request | `flush_by` | `an_rt_durable_record_is_written_by_the_flusher_…` (`rt-flush-canary`) |
| D11 | A non-real-time durable call flushes itself and `Ok` means fsync confirmed; refused a slot it drains and retries once, then `Err(Io)` | `push_durable` | `log_safety_violation_durable_reaches_storage_…`, `a_durable_record_behind_a_pinned_full_ring_…` |
| D12 | The release nonce floor is written synchronously before the in-memory floor moves; `Err` refuses the release | `log_release_nonce_floor_durable` | behavior-tests `estop_release_authority` |
| D13 | No storage: the logger is inactive, pushes are refused, safe and reversible effects go ahead counted unrecorded, an irreversible one is refused (`NotDurable`), a release is refused, a flush counts an error | `LOG_ACTIVE` | `a_durable_record_is_pending_…`, `estop_release_authority`, `no_recorder_refuses_an_unlink` (`irreversible-inactive-canary`), `no_recorder_still_runs_unlinks` (`irreversible-off-canary`) |
| D14 | A failing medium keeps records in RAM and counts `flush_errors`; the queues fill and effects are refused at the limit | D8 + D1, per CPU | `a_failed_flush_does_not_destroy_…` |
| D15 | Every file opens with the latch, nonce floor and key pin; the latch carry follows every e-stop at push time; the wrap notice lands in the outgoing file; no record older than a file's opening state decides the latch from that file | the same; a latch or release pushed before the file opened is written as history (`LOG_FLAG_HISTORY`), which the replay skips | `a_rotation_carries_the_latch_…` (`rotate-latch-canary`), `the_wrap_notice_is_logged_before_…`, `a_release_carried_across_a_rotation_does_not_outlive_a_later_latch` (`durable-resnap-canary`) |
| D16 | The flusher never loses a wake and one consumer writes at a time | every push that reaches the watermark rings the one request word the flusher waits on; the next file is opened under the claim | `concurrent_flush_and_push_never_invert_…`, `a_push_that_reaches_the_watermark_asks_for_a_flush` (`durable-nowake-canary`) |
| D17 | Producers take no lock and never sleep | the queue's writer handle (an atomic), interrupts off over the push; a safety, stop or effect record spins at most 50 us (`BUSY_WAIT_TICKS`, `BUSY_ROUNDS`) for a handle another CPU holds, skipping queues it saw full | `concurrent_producers_past_capacity_…`, `a_saturated_queue_counts_every_refusal_…`, `a_queue_seen_full_is_not_waited_for`, `an_effect_whose_queue_has_room_waits_for_it` (`durable-full-mask-canary`) |
| D18 | `log-latch-defer` holds every flush back while a latch record is pending; `logger_drain` hands what is owed to the flusher and waits | the flush hold alone | QEMU `safety: kill switch (gpio)`, `safety: latch survives reboot` under the canary; `orderly-drain-smoke` |

## Deadline or safe state

A reversible effect may carry a `Timing`, resolved by the effect's host from the
op's IDL contract (`#[deadline_ns]`) and the topology's `[device.*]` row.

| Field          | Meaning                                                              |
|----------------|----------------------------------------------------------------------|
| `deadline_ns`  | longest from request to commit; 0 means none, and the effect is neither checked nor watched |
| `placement_ns` | what one call costs from the caller's side in the host the driver is placed in |
| `commit_ns`    | the row's accepted-command-to-effect-committed time                  |
| `safe_op`      | the op that drives the device to its safe state; 0 means none, so the effect cannot be watched |
| `compensate_op`| the op that undoes this effect; 0 means none declared               |

**Admission.** An effect whose `placement_ns + commit_ns` exceeds its deadline is
refused before anything is recorded or issued, with a `Rule::EffectDeadline`
receipt. The reasoning is in the rule's table entry: the device would act on the
world after the moment the effect was meant for.

**The watch.** An admitted effect with a deadline and a `safe_op` is watched from
admission until its device op returns. The watch table has
`EFFECT_WATCH_SLOTS` slots (Kconfig, default 8); a slot is claimed by one
compare-and-swap, and completion and the sweep race for it, so exactly one
handler writes the record for a missed effect. A full table refuses the effect
(an effect that cannot be watched is not issued).

**The miss.** If the op has not returned by its deadline, the kernel drives the
device to its declared safe state, through its own hold on the device and not
through the driver, which is the thing that stalled. The timer is the system
watchdog's pass (`safe_state::sweep`, called by `sys_wdt`), not the scheduler's
timer heap, which a stalled scheduler would take down with the thing being
watched. A stalled device is therefore driven within its deadline plus one pass.
An op that returns late is a miss too: the caller that finds its own watch
overdue at completion drives the device after its op, so the stop is the last
write. Each kind registers how it is driven (`safe_state::register`, with a safe
drive and a compensating drive); these run in the watchdog's task or the
caller's context and must not block or take a lock the stalled driver may hold.
Only the motor kind has a safe state (`safe_state::MAX_KINDS`). One
`Rule::SafeState` record is written, admit if the drive worked and refuse if it
could not be done.

The first miss of a hold is one console line: the device, the task, how late its op was
and whether it had returned, and that the operator's signed release of this hold is the
way out. It also says whether the op's CPU had left its timer interrupt untaken, which is
a CPU that stood still. The line comes after every overdue device is driven. A console line is never written between the admission of an effect and its op,
nor before a stop: with no recorder, the warning that an effect went unrecorded comes
after the op, or it would spend the deadline it is watched against.

**A refused safe state.** The device keeps what the missed op left on it, so the
machine stops: the e-stop latches with atomics and the lock-free stops
(`fault_stop::stop_lock_free`), and a `SAFETY_ESTOP` record, action 24
(`ESTOP_ACTION_SAFE_STATE_REFUSED`), names the device. A drone in the air lands with
its motors on, and the latch is taken once it is disarmed. The drive after an op that
returned late and the drive of a hold that came back during a release are answered the
same way.

A wheel's row (`[device.motor.N]`) may name `coast`, `stop` (the same) or `brake`; with
no name it is `coast`. The brake is a safe state like the others: both direction pins are
held at the brake's level with duty 0, without a lock, and the machine is not stopped. A
stop coasts every wheel, and so does the end of a commander; the control loop puts a wheel
that is held at its brake back there on its next tick, in every mode, so it does not roll
on a slope while the hold stands. Any other name can only be refused: the boot says it
(`motor_host::say_unknown_safe_states`), and the first missed deadline stops the machine.

**The hold.** From the drive on, the device is **held**. A further reversible
effect through the gate is refused with a receipt (`Why::Held`,
`Rule::SafeState`) and only stops pass; the kernel's control loop writes a held wheel its
safe state and nothing else (`rt_motor::control_command`). A stop does not lift the hold, from whichever path: a device that stalled
once is not trusted again because somebody told it to stop. The hold is a time,
not a bit: it records when the device was last driven, and lasts at least
`B2_HOLD_MIN_MS` from then (Kconfig, 0 to 60000, default 500). After that only
`safe_state::release` lifts it. The hold is volatile; a reboot re-initialises the
device.

`release(kind, subject, nonce, sig)` is checked in this order, cheapest and
key-free first:

| Check                              | Failure                           | Record                                  |
|------------------------------------|-----------------------------------|-----------------------------------------|
| the device is held                 | `ReleaseError::NotHeld`           | none                                    |
| the minimum hold has elapsed       | `ReleaseError::TooEarly { remaining_ms }` | `Rule::SafeState` refuse, `CAUSE_RELEASE_TOO_EARLY` |
| the operator's signed warrant verifies (`verify_operator_release`: the same proof and key path as the e-stop release) | `ReleaseError::NoWarrant` | `Rule::SafeState` refuse, `CAUSE_RELEASE_NO_WARRANT` |
| the hold was not re-armed meanwhile (compare-and-swap) | `TooEarly`          | `Rule::SafeState` refuse                |
| success                            | `Ok(())`                          | `Rule::SafeState` admit, `CAUSE_RELEASED` |

A warrant sent too early is not burned: only a release that could be accepted
spends the nonce. The operator reaches `release` through a mode-reset frame that
names the device (`safe_state::release_from_frame`): a body of exactly
`HOLD_RELEASE_BODY_BYTES` (the 8-byte big-endian nonce, the Ed25519 signature,
the device kind and the big-endian subject). Any other body length is not this
frame, and the warrant's nonce is spent by whichever release accepts it first,
so one warrant cannot both release a hold and the e-stop latch. The signed
message is the release message (`estop::release_message`): a fixed context,
the purpose, the robot, the device's kind and subject, the arming (0 for a
hold) and the nonce, so a warrant taken off the wire is good for that one
device and nothing else.

**Compensation.** An op that reports failure (the device did not take the
effect) is undone by the row's `compensate` op, run by the kernel
(`safe_state::compensate`). One `Rule::Compensation` record is written: admit
when it ran, refuse when the row declares no inverse (`COMP_NO_INVERSE`) or the
kind's driver refuses it (`COMP_REFUSED`).

Stops are never refused by any of this and are never watched.

Source: `crates/core/actuation/src/safe_state.rs` (`arm`, `cancel`,
`complete`, `sweep`, `register`, `held`, `release`, `release_from_frame`,
`ReleaseError`, `compensate`, `HOLD_RELEASE_BODY_BYTES`, `CAUSE_*`, `COMP_*`),
`crates/core/actuation/src/effect_gate.rs` (`Timing`), `crates/core/actuation/src/sys_wdt.rs`,
`crates/core/actuation/Kconfig.effects` (`EFFECT_WATCH_SLOTS`, `B2_HOLD_MIN_MS`).

## Speculative effects: a dry run and a held chain

Kconfig `EFFECT_SPECULATION` (needs `EFFECT_WRITE_AHEAD`; `n` by default, on in
the development builds of the robot preset). It lets a caller use the effect
gate earlier than the effect, and nothing else: the kernel is still the only
checker. A client does not carry a proof; it asks, and the gate decides.

**What it is.** Three ops of the existing `Motor` interface
(`crates/core/devif/src/motor.rs`):

- `dry_drive(dir, pct)` answers "would you admit this drive?" with the
  receipt the same `drive` would get now, in one reply from one moment: the
  rule, the verdict and the reason of the decision record a refusal writes,
  its second number whole and its third cut to 40 bits (an admission is verdict
  0). The record's first number (the effect word, a subject or a count: what
  the caller asked about) is dropped, as a two-word reply has no room for it.
  It changes nothing: no record is queued, no watch is armed, no decision
  record is written, no wheel moves, and it takes no `QUOTA` use of the
  caller's warrant.
- `hold_drive(dir, pct)` runs the same admission and, if the drive would pass,
  keeps it in the caller's Domain instead of issuing it. No device op, no effect
  record, one `speculative` decision record.
- `spec_end(commit)` ends the Domain's chain. With `commit` the held drives are
  issued in order, each through the gate as it is at that moment (its provider
  check, the halt rule, then the write-ahead gate), so a world that changed
  since the hold is honoured: an envelope tightened, a device held in its safe
  state, an e-stop latched. Nothing of the hold's authority is carried: the
  committer must hold `WRITE` on every wheel of the chain now (else the step is
  denied, a `speculative` record of phase 7), the holder must still be a live
  task of the committer's Domain (a reused tid would run under another label),
  and each wheel is noted against the committer, whose exit stops it. The first refusal ends the chain, drops the rest and
  returns its receipt. Without it the chain is dropped.

**Why the kernel stays the checker.** `dry_drive` and the hold call
`effect_gate::dry_run`, which runs `judge`, the function `issue` runs for the
real call, and builds the refusal's numbers with the same `refusal_parts` the real
refusal's record uses. The two checks that need a resource (a watch slot, a
queue slot) are probed, not taken, by a read-only twin that shares the queue's
limit test with the real push. Dry run and real call therefore cannot diverge
by edit; `actuation-tests` holds them equal over 1000 random cases. A held
effect proves nothing at commit: it is a request the gate decides again.

**Limits.**

- A stop (brake, coast, duty 0) is never held: `hold_drive` carries it out at
  once, as `drive` does, because the gate never refuses or delays a stop. A dry
  run admits one under every restriction.
- `spec_end`'s deadline (70 ms) is sized for the Kconfig range of
  `EFFECT_SPEC_HELD` (at most 32 drives at the 2 ms of a `drive`); the build
  asserts it.
- At most `EFFECT_SPEC_HELD` effects per Domain and `EFFECT_SPEC_DOMAINS`
  Domains at a time, in static memory. The next hold is refused (`NO_RESOURCE`)
  with a `speculative` record.
- A chain not ended within `EFFECT_SPEC_WINDOW_MS` of its first hold is dropped
  with a record by the watchdog's pass (every 500 ms); a commit that comes late
  is refused, and nothing is issued.
- A chain is not a transaction. Steps that were issued before a refusal stay
  issued; the rest is dropped.
- A dry run is for the moment it is asked: a queue that fills or an envelope
  that tightens afterwards changes the real call's answer. It cannot see a
  recorder writer handle another CPU holds at that instant, which reads as room.
- Each op is a call on the endpoint capability: its warrant's caveats
  (`EXPIRY`, `QUOTA`, `RECEIPT`, `OP_MASK`) are checked at the call by the same
  code as for every call, and a caveat refusal is the call failing, not a
  receipt in a reply. `QUOTA` counts calls: `hold_drive` takes one use, and
  `spec_end` one more; `dry_drive` takes none (the use its resolve counted is
  given back at the admission, `CapTable::refund_quota`). A race between that
  count and the refund can make a concurrent call at the last use see none.
- A halted machine (a latched e-stop, containment) refuses a held motion at
  commit with a `speculative` record (phase 6); the motor layer writes no record
  of its own for it.
- The ops are on the descriptor-free register form of `Motor`; they carry no
  deadline of the caller's and take no capability entries.

Source: `crates/core/actuation/src/effect_spec.rs`,
`crates/core/actuation/src/effect_gate.rs` (`judge`, `refusal_parts`, `dry_run`),
`crates/core/devhost/src/motor_host.rs`, `crates/domains/robot/safety-core/src/actuation.rs`
(`wire_speculative_effects`), `crates/core/actuation/Kconfig.effects` (`EFFECT_SPECULATION`,
`EFFECT_SPEC_HELD`, `EFFECT_SPEC_DOMAINS`, `EFFECT_SPEC_WINDOW_MS`).

## Receipt-conditioned warrants

A committed effect record is the device's receipt once the op has run: the gate
issues the op only after the record, and notes the receipt only after the op landed. A warrant can be made conditional on one with the `RECEIPT` caveat
([capabilities.md](capabilities.md#caveats)), so the kernel can ask at the point
of use "did this device stop in the last 200 ms, and has nothing moved it since".
Only effect records the gate commits are receipts: a caveat is satisfied or
contradicted by those alone.

**The index.** The recorder keeps the time of the newest receipt of each device
and receipt kind, one word each, written by whoever commits the record and read
lock-free (`logger::receipt_ages`). It does not walk the ring, which is bounded,
flushed and evicted. A receipt is named by:

- the **device**: `effect kind << 8 | subject`;
- the **receipt kind**: the effect's class byte, `0` for a safe-state effect (a
  stop) and `1` for a reversible one (a drive). The contrary of a kind is the
  other one (`kind ^ 1`).

The index is not durable and not replayed. A reboot leaves no receipts, so a
conditioned warrant refuses until the device acts again (fail closed). A device
or kind outside the index's bounds leaves no receipt, so a caveat naming it is
refused.

**The caveat.** The `RECEIPT` caveat's argument packs the device in bits 0..16,
the receipt kind in bits 16..24 and `max_age_ms` in bits 24..56; bits 56..64 must
be 0. A use is valid while:

1. the newest receipt of that kind on that device exists and is at most
   `max_age_ms` old, and
2. no receipt of the contrary kind is as recent or more recent: a contrary
   receipt whose age is less than or equal to the newest receipt's age
   contradicts it. Equal ages count as contradicted, because the clock cannot
   order them.

A drive receipt is therefore contradicted by a later stop, and the reverse.
Presence tests (is the capability held) are unaffected; only a use is checked.

**Refusal.** A use the caveat does not allow returns `MissingPerms`. The table
counts refusals and writes a `Rule::ReceiptCaveat` record (verdict `Refuse`,
subject the Domain key of the table) when the count reaches a power of two, so a
loop refused a million times leaves a bounded number of records. The record's
first number names the device, the receipt kind and the cause, laid out in
`azos_decision::receipt`:

| Cause           | Value | Meaning                                                   |
|-----------------|-------|-----------------------------------------------------------|
| `MISSING`       | 1     | the device has left no receipt of the kind (or no index is registered) |
| `OLD`           | 2     | the newest receipt is older than the caveat allows        |
| `CONTRADICTED`  | 3     | a later receipt of the contrary kind contradicts it       |

The second number is the age in milliseconds of the newest receipt of the kind
(0 when there is none) and the third the limit. `why` and the recovery console
decode the first number and print the device, the receipt kind and the cause.

The kernel registers the index as the caveat's probe at boot
(`azos_caps::cap::set_receipt_probe(azos_actuation::logger::receipt_ages)`). With
no probe registered, every `RECEIPT` caveat finds no receipt and refuses.

Source: `crates/core/actuation/src/logger.rs` (`receipt_ages`,
`commit_effect_record`, `NO_RECEIPT_AGE`), `crates/core/caps/src/cap.rs`
(`caveat::RECEIPT`, `caveat::receipt`, `ReceiptProbe`, `set_receipt_probe`,
`CapTable::receipt_refusal`), `crates/core/decision/src/receipt.rs`
(`MISSING`, `OLD`, `CONTRADICTED`, `word`, `Refusal`), `kernel/src/boot/caps/mod.rs`.

## Storage and network envelopes

Two more kinds are held to the Domain's `[envelope.NAME]` row of the signed
topology: `KIND_STORAGE_DELETE` (row kind `delete`) and `KIND_NET_EGRESS` (row
kind `egress`). The row belongs to a scheduler class; a Domain is held by the
row of the class its task was seeded from. The filesystem and the socket layer
sit below the gate, so each asks through a hook the gate's wiring installs
(`crates/core/actuation/src/envelope.rs`); with `EFFECT_WRITE_AHEAD` off, or on
a build with no topology, nothing is installed and nothing is held.

The row's `level` is a ceiling (`azos_common::envelope`):

| level       | `delete` lets through                         | `egress` lets through (first packet to) |
|-------------|-----------------------------------------------|-----------------------------------------|
| `full`      | every delete                                  | any destination                         |
| `cautious`  | every delete but the drop of a snapshot       | the local link and private networks     |
| `slow`      | a cut below a file's size                     | the local link                          |
| `contained` | no delete                                     | no destination off the node             |

* **Deletes** are an unlink, a rename onto a name that already holds a file,
  a cut below a file's size (`truncate`, or an open with `O_TRUNC` of a file
  that holds data) and the drop of an azvol snapshot, each on a device-backed
  volume (tmpfs holds no stored data). The VFS asks before anything
  changes; a refusal answers `Denied`, and a delete that finds nothing to delete
  asks nothing.
* **Egress** is a socket's first packet to a destination that is not this node
  (never asked about: for IPv4 loopback and the node's own addresses; a dial to `::1`
  is refused): the connect, or an unconnected `sendto` once per change of
  destination (the socket remembers the last destination it was cleared to); an
  IPv6 socket is asked once, at its connect. A name a program has the
  kernel's resolver look up counts as its datagram to the name server
  ([network.md](network.md#dns)). The destination class is
  link (link-local, link-scoped multicast, limited broadcast), private
  (RFC 1918, 100.64/10), public, or special (multicast a router forwards,
  240/4, the unspecified address), which only a `full` row reaches
  (`classify_v4`, `classify_v6`). The answer is `Denied`. The packet
  is the Domain's own start: replies on an accepted TCP stream are not gated,
  and the kernel's own traffic (ARP, DHCP) and a kernel-owned socket (the
  OTA, TFTP, every `AF_PACKET` socket, which only the kernel may
  own) belong to no Domain. This
  hook is the envelope's; the packet filter's egress hook (`filter::egress`) is
  a separate check.
* A task seeded from no row (the kernel's own OTA, package apply, log
  rotation), a class with no row, and a row that says `full` hold nothing: the
  effect goes ahead with no record, so a full ring cannot refuse an unlink on a
  dev image. Under any other level an effect the row lets through is recorded
  first, like a reversible effect, and a ring at its limit refuses it.
* The provenance meet applies too: the more restrictive of the row and the
  meet decides, and a tie is the data's (`ProvenanceMeet`).

A refusal is `Rule::EnvelopeDelete` or `Rule::EnvelopeEgress` (see the table
under [Decision records and `why`](#decision-records-and-why)) with a receipt.

Source: `crates/core/actuation/src/effect_gate.rs` (`KIND_STORAGE_DELETE`,
`KIND_NET_EGRESS`, `EnvelopeProbe`, `Why::Envelope`),
`crates/core/actuation/src/envelope.rs`, `crates/core/common/src/envelope.rs`,
`crates/fs/src/vfs.rs` (`DeleteGate`), `crates/fs/src/azvol/snap.rs`,
`crates/net/stack/src/socket.rs` (`EgressGate`).

## Configuration, update and real-time envelopes

Three more kinds are held to the Domain's `[envelope.NAME]` row the same way
(row kinds `config`, `ota`, `rt_time`; same cost, same `full` fast path, same
provenance meet). The writer sits below the gate, so each asks through one hook,
`azos_common::envelope::asked`, that the gate's wiring installs
(`crates/core/actuation/src/envelope.rs`); with `EFFECT_WRITE_AHEAD` off, or on
a build with no topology, nothing is installed and nothing is held.

| level       | `config` lets through                        | `ota` lets through | `rt_time` lets through (the Domain's sum) |
|-------------|----------------------------------------------|--------------------|------------------------------------------|
| `full`      | every key                                    | stage, switch and rollback | whatever admission has room for          |
| `cautious`  | every key but those that open a way in or change what boots | stage only | half a hart                   |
| `slow`      | tuning keys only                             | nothing            | a tenth of a hart                        |
| `contained` | no key                                       | nothing            | no reservation                           |

* **Config.** `config set` (the console's and the ring-3 `Config` interface's,
  one body: `azos_recovery::families::config_set`; the signed `CONFIG.INI` load
  at boot (`azos_config::signed`) and any other `cfg_set` caller are not
  asked, on purpose: the file is signed by the topology's key, loaded at boot by
  the kernel before a Domain exists to hold, and is the operator's own authority) classes the key
  (`ConfigOp::of_key`): `ota_auto_recv_port`, `bench_boot` and `autorun` open a
  way in or change what boots; `estop_gpio_pin`, `watchdog_ms` and
  `panic_reboot_ms` arm or disarm a guard; any other key tunes. A refusal answers
  `Denied` and the store is untouched. The row is asked once per write, before
  the store.
* **OTA.** The updater (`azos_ota::update`) asks once in `stage`, after the
  manifest verified and before the inactive slot is written, and once in
  `switch`, after the staged set verified and before the kernel is promoted, so
  a refusal changes nothing and a forged bundle is refused for what is wrong with
  it before any row is asked. A refusal is `update::Refusal::Envelope`. The
  switch is asked in the kernel under the calling task (the `Ota` interface's
  `switch`, the console's `ota switch`). A rollback (`ota_rollback`, of the same
  interface and the console) is asked the same way, once the last good slot is
  known to be one the next boot takes and before the boot record changes. It is
  never `Irreversible`: the way back does not wait for a record on the medium.

  **The installer's staging is held by the caller's row.** The whole-system
  stage that `pkgd` (ring 3) writes into the inactive slot asks the `ota`
  ceiling of the row that called it: the kernel stamps each row's call right on
  `endpoint.packages` with that row's ceiling (`azos_common::envelope::ota_badge`),
  and `pkgd` reads the badge of each call (`Store::may_apply`). A row whose
  ceiling is `slow` or `contained`, or a call that carries no badge, is refused
  `Envelope` before a file is written, and the refusal is journalled. The switch
  is the kernel's and stays under the row of the task that calls it.
  Callers that hold no stamped call right cannot stage: a kernel-originated call
  to `packages` and a copy the name server lends (both badge 0) are refused, so the
  `azpkg` tool holds its row's call right directly, and a kernel-side stage through
  the installer would need a badge of its own. A row that declares `READ` beside
  `WRITE` on `endpoint.packages` is seeded as a server grant, with no badge. The
  stamped badge does not travel by message (`move_caps` and the spawn handoff both
  refuse it), so `transfer` on the call right does not lend the row's ceiling.
* **RT time.** `rt::reserve` and `rt::declare` ask once per request, however many CPUs it is then tried on (`rt/row.rs`, `rt_receipt::held_by_row`),
  before it masks anything or takes the admission lock, with the reservation's density in parts per
  million of a hart (`azos_common::envelope::RT_CEILING_PPM`) and all that the
  Domain has booked already, reservations and declared budgets of all its threads
  on every hart (`rt/share.rs`), and what threads that are gone still count for ([scheduler.md](scheduler.md)): the row caps the sum, so more threads are not more
  time. A request counts from before the row is asked, so of two at once the second
  is refused, also when the first then finds no room. What a task has booked goes with it when it joins another Domain (a live update), and a
  request whose task changed Domain since its row was asked is `Busy`. The sum is a Domain's, not a
  row's: a program that may spawn copies of itself has one share for each copy that
  runs, as many as the row's `instances` lets live at once. `full` caps nothing, and the
  scheduler's own admission still decides whether a request fits.
  The row is the row of the Domain of the task admitted: a reservation made at
  spawn finds it because `spawn.rs` records the child's row before it reserves
  (`seed_row::record_row_named`), and one made by `schedctl` is the caller's own.
  A refusal is
  `Refusal::Envelope` (`Denied`) and is the gate's own record: the
  `Rule::DeadlineAdmission` record that every other refusal of `rt::reserve`
  leaves (budget asked, budget the best hart could still give, reason) is not
  written for it, so a refusal is one record. While the Domain still has time booked for threads that are gone, two dry questions
  (`Ask::RtTimeDry`, `effect_gate::dry_run`) come first: a request the row holds only for that time is `Refusal::RunAhead` (`Busy`), with
  the `Rule::DeadlineAdmission` record and none of the gate's.
* A class with no row, a task seeded from no row (the kernel's own tasks, the
  recovery console) and a row that says `full` hold nothing, and cost one probe.

A refusal is `Rule::EnvelopeConfig`, `Rule::EnvelopeOta` or
`Rule::EnvelopeRtTime` (see the table under
[Decision records and `why`](#decision-records-and-why)) with a receipt.

Source: `crates/core/common/src/envelope.rs` (`ConfigOp`, `OtaOp`,
`RT_CEILING_PPM`, `Ask`, `asked`), `crates/core/actuation/src/effect_gate.rs`
(`KIND_CONFIG_WRITE`, `KIND_OTA_APPLY`, `KIND_RT_TIME`),
`crates/core/actuation/src/envelope.rs`, `crates/core/recovery/src/families.rs`,
`crates/core/ota/src/update.rs` (`Store::may_apply`), `crates/core/sched/src/rt_receipt.rs`
(`held_by_row`), `crates/core/sched/src/rt/row.rs`, `crates/core/sched/src/rt/share.rs`, `crates/core/sched/src/rt.rs`, `crates/core/syscall/src/spawn.rs`.

## Power

A program that holds `WRITE` on `Power` may switch the machine off, start it
again or suspend it. Each of the three asks the gate
(`Ask::Power`, `KIND_MACHINE_POWER`) after the right and before anything of it
begins:

* No topology row holds the kind. The provenance meet does: a caller that works
  on data held to anything tighter than `full` is refused (`ProvenanceMeet`).
* An agent's data at `full` lets the op through, and its record is queued first.
* With no agent's data in it, as when a person asks, the op is neither recorded
  here nor refused, also when the recorder has no room.
* The caller gets `REFUSED`; from `suspend` with `SUSPEND_REFUSED_PROVENANCE`.
* A press of the power key is the act of the person at the machine, whatever the
  data of the power service that carries it out. For 60 s after a press the next
  `shutdown` of that service is not asked: the task the component manager
  started from a row with `WRITE` on `power`, once it has read the key. A `power shutdown` run from a shell is
  asked as ever and leaves the press to the service. One press answers one call,
  taken or refused, and only a `shutdown`: a reboot and a suspend are judged as
  ever. A press from before the service started is answered too while it is
  within its 60 s, and not a second time by a service that starts again. A press that wakes the machine from suspend asks for nothing, and an
  armed vehicle still refuses.
* What the kernel does of its own accord (the thermal critical trip, the
  recovery console, a panic, the watchdog) does not ask.
* With `EFFECT_WRITE_AHEAD` off nothing asks, and the right alone decides.

Source: `crates/core/syscall/src/power.rs` (`may_power`, `take_press`),
`crates/core/common/src/envelope.rs` (`PowerOp`),
`crates/core/actuation/src/effect_gate.rs` (`bare_kind`).

The agent power gate boots a trial volume on each ISA. The ring-3 power and
OTA tools hold their usual write rights. A cautious agent leaves the machine
running and the trial slot selected. A user can select the previous slot and
shut down. The aarch64 canary gives only the power tool the user role, so its
shutdown succeeds while rollback is still refused.

## A task that has ended

The kernel may still be at work for a program when the program ends: an entry of
its I/O ring, a packet of its socket. The gate looks the task up when it judges
the effect (`crates/core/actuation/src/standing.rs`), for every kind, and the
answer is one of four (`effect_gate::Standing`):

| Answer     | Who                                                                      | Effect |
|------------|--------------------------------------------------------------------------|--------|
| `Row`      | a live task; a thread has the row of its process                         | held to the row's level |
| `NoRow`    | no task (number 0), a live task seeded from no row, or no topology yet   | held to nothing |
| `Gone`     | no task has the number, its process is gone, or it is on its way out and another task asks | refused |
| `Reissued` | its slot was given to another task while it was looked at                | refused |

* The refusal is `Why::Ended`, one `Rule::EffectRecord` record whose third number
  is 1 for `Gone` and 2 for `Reissued`. `effect_gate::level_of` answers the
  tightest level, so an earlier clearance does not stand.
* A task in its own exit is judged by its own row for what it does itself.
* A stop (`Class::Safe`) is not judged, whoever asked for it.
* A task's number is given again once the numbers have wrapped. The gate sees the
  number only, so whoever keeps one over time also keeps what tells two tasks
  apart: a socket is closed with its owner, and a held chain is its Domain's.
* The camera and the microphone are asked by `task_has`
  (`crates/core/devhost/src/effect.rs`), which grants nothing to a task it finds
  no row for.

## Provenance labels and the envelope meet

A **label** records the principal kinds that a piece of data has passed through
and whether it crossed a node boundary. It is a `u32` (`azos_abi::ipc_msg`):

| Bit | Constant        | Principal kind (`PrincipalKind`)                         |
|-----|-----------------|----------------------------------------------------------|
| 0   | `LABEL_SYSTEM`  | `System`: platform code the signed topology vouches for  |
| 1   | `LABEL_SERVICE` | `Service`: an application service                        |
| 2   | `LABEL_USER`    | `User`: a human user's session                           |
| 3   | `LABEL_AGENT`   | `Agent`: an AI agent, untrusted ring-3 code held to an envelope |
| 4   | `LABEL_REMOTE`  | External data (node crossing); no principal kind |

`LABEL_KNOWN` is the union. A descriptor that sets any other bit is refused
(`Invalid`), so a later kind cannot be mistaken for nothing; with `IPC_LABELS`
off a descriptor that sets any label bit is refused, since nothing would
enforce it (`label_mask`, `crates/core/syscall/src/ipc_v2.rs`).

`LABEL_REMOTE` alone denotes external data; producers at the node boundary
are implemented separately (distributed-01). The wide label's integrity
and secrecy ranges are named in [the ABI](abi.md#the-message-descriptor),
and both remain unserved. Labels are defence in depth. The request's warrant
determines its authority (`CEILING` caveat), while the producer records the
request's origin (voice, network, user) in the provenance record.

**How labels travel** (Kconfig `IPC_LABELS`; with it off every function is a
no-op and no label is ever set). The kernel keeps two small tables per task and
one per kind, all plain atomics with no lock on the send path:

- The **principal** of a task is the kind its topology row's class declares
  (`principal = "agent"`, and so on). It is set once at spawn, inherited by a
  fork child, and cleared when the task goes. A thread has its process leader's
  principal as well as its own, so a thread of an agent is an agent. In the
  built-in topology one class declares a principal other than `system`:
  `session`, the interactive class (fair-share at the latency QoS tier, reported
  as `interactive`), with `principal = "user"`. The
  interactive shell row (`SH.ELF`) is in it, so the shell is the task that acts
  as the human user; a program the shell starts runs under its own row, and so
  under that row's class. This holds only for the built-in topology. A signed
  SCHED.TOML written by a deployment's own topology tool carries what that tool
  wrote: unless its shell row is in a class with `principal = "user"`, the shell
  there is a `system` task and no task can mint a declassification warrant. The
  scheduler accepts `session` as the name of such a class (it schedules it as
  `interactive`) and no other name beyond the five built-in ones, so a
  deployment that wants a user principal declares `[class.session]`.
- The **scope** of a task is the label of the data it is working on. A server's
  scope is the label of the request it accepted (`label::enter`) until its reply
  (`label::leave`). What a task reads, the label of an IPC answer
  (`label::absorb`) as much as bytes off a socket (`label::read`), stays in its
  scope through accepts and replies until the task ends, unless its row says
  `requests_apart = true`: then it stays until the task's next request or reply
  ([network.md](network.md)). What a ring of such a task receives stays through
  requests and replies until the task has read it (below). A kernel-hosted interface serves a request inside
  the caller's scope. A fork child starts with every label its parent holds,
  out of any request: its memory is a copy of the parent's. A program that is
  spawned does too (`label::descend`), since what it is told to do comes from
  the data its starter works on: every label but `system`, whatever its own row
  says, and `agent` when the starter is an agent. No accept or reply of the
  child's takes them out. The one exception is a session that a login at the
  console starts: the kernel has just checked the credential typed there, and a
  program whose own row names the user starts without the labels of the login
  service (`exec_grant::begin_session`). What an SSH login starts keeps them,
  a shell too, and so does the session of a console with no user.
  A new thread starts with its creator's labels in the same way, and with what
  any other thread of its program has read.
- What one thread **reads**, every thread of its program holds: they share the
  memory the bytes go to. The read marks them, before it writes the bytes and
  before the answer wakes its caller, and a send looks its label up after it has
  copied its bytes, so whatever leaves with them has their label. Each of the
  others keeps it until it ends, since nothing tells when a thread is done with
  what another one read. `system` is left out: it marks no data as anybody's. A
  send and a call look up their own thread only; the first read of each kind of label writes one word per thread.
  An accepted request is not a read: its label is on the thread that serves it.
- A server that accepts connections in one thread and serves each in one of its
  own says `threads_apart = true` in its row, which its signer answers for: no
  thread hands to another what it read. A label is then on the thread that read
  the data alone. Accepting reads nothing, so the listener stays clean. Kconfig
  `IPC_LABELS_PER_THREAD` lets every program off; only the General posture offers
  it, and the boot says so.
- `requests_apart = true` frees the thread that read, at its own next request.
  The other threads were told of the label and not of the request, so they keep
  it. A server with several threads that wants both says both.
  The console server's built-in row says `requests_apart = true`: it answers
  every program, and one program's data must not reach the person's shell with
  the next answer.
  No other built-in row says either key. A service that reads no socket and
  takes no answer from another ring-3 server needs neither: an accept already
  starts its labels again. Each of the others has a reason to keep the union:

  | Service | Why its labels add up |
  |---|---|
  | `SSHD.ELF` | A thread per connection, but the records of its refusals are common: a refusal held back, with the name the client gave, is written later by the thread that finds the window over. |
  | `RPCSRV.ELF` | The thread of the link and the one that serves local callers share one engine: its session, its window of repeated calls and the answers. |
  | `RPCQUIC.ELF` | One session for as long as it relays, nothing in it belongs to one datagram. |
  | `MCPD.ELF`, `ZENOHD.ELF` | One stream to one peer, with no requests to tell apart; proposals, receipts and topics outlive a message. |
  | `NTPD.ELF`, `PTPD.ELF` | One clock estimate out of the datagrams of every server or master. |
  | `PKGD.ELF` | What a fetch brought is staged and in its journal, and later calls are answered from there. |
  | `COMPSRV.ELF` | Three threads, one state: refusals and the focus are read in one and drawn by another. |
  | `NAMESD.ELF` | It lends the endpoints it holds and calls none, so either key would change nothing. |

  `COMPCLI.ELF`, which the `autorun` row hosts, dials one companion over one
  stream and steers by all of it.
- The **envelope** of a kind is the most restrictive `envelope` of any class row
  that declares the kind (`label::set_envelope`, which clamps the level and keeps
  the maximum).

A message's label is the union of the data label the sender wrote in
`MsgDesc::label`, the sender's scope and the sender's own principal
(`label::outgoing`, `send_label`). A sender can only add to a label, never take
from it, so a planner that forwards what an agent said cannot drop the agent's
label by not copying it. The register fast path has no label word; there the
label is read from the tasks, the server's scope entered when the call is
accepted, and the replier's label absorbed by the caller before the reply is
published, so the two paths agree. A task that is gone, or whose exit has let go
of its labels, is never answered for by the program that got its slot: what it
says or orders has every label, and its principal reads as `agent`. Until its
exit does that, it has its own. An entry of its ring that still runs then has
those it left with the ring.

**The meet.** An envelope is one of four levels, ordered from no restriction to
none at all: `Full` (0), `Cautious` (1), `Slow` (2), `Contained` (3). Because the
levels form a chain, the meet of several envelopes is the most restrictive
(`Envelope::meet`, `label::envelope_of`). The topology's class `envelope` and
`principal` are installed into the kernel's tables when the scheduler topology is
applied (`crates/core/syscall/src/row_start.rs`).

The gate asks `label::provenance_of(tid)`, installed with
`effect_gate::set_provenance_probe` when `IPC_LABELS` is on. It returns the label
of the data behind the effect and the meet of the envelopes of the kinds in it.
For a reversible effect this is the first check `issue` makes:

| Meet        | What the gate allows                                                              |
|-------------|-----------------------------------------------------------------------------------|
| `Full`      | no restriction                                                                    |
| `Cautious`, `Slow` | the effect must fit the level's ceiling. The percent (`a1`) of a motor, an ESC or a marked output may not exceed `ENVELOPE_DUTY_CAP_PCT` for the level (100, 70, 30, 0 for `Full` to `Contained`); an envelope-row kind is held to the level's own ceiling (the tables above); a SoC kind has no magnitude to compare and passes |
| `Contained` | no reversible effect but one at 0 % (the level's cap)               |

The gate admits or refuses; it never rewrites an effect, so an issuer whose
effect is refused for its duty retries lower. The refusal is `Why::Provenance`
with a `Rule::ProvenanceMeet` receipt whose numbers are the count of kinds in the
label, the label and the meet. A value the agent touched is therefore held to the
agent's envelope even when a fully rated planner issues the effect through the
gate, because the
planner's label carries the agent's kind. A stop is never refused. Without a
probe, or with an empty label, nothing changes.

What the labels do not cover: a server that hands a request to a worker thread
and replies from another (the scope is the thread's), a server that holds two
requests at once (the scope is the last accepted, and the first reply empties
it, but for what the server read), a task that keeps in memory what an IPC
request brought and uses it after its reply, and
a task whose row says `requests_apart = true` and does not keep them apart.

Labels follow messages and socket data, the paths where the kernel sees each
transfer. Socket data carries less than a message does: `remote` when it came
over a wire. Between two sockets of the node over IPv4 it carries only the
`remote` and `agent` of the sending thread, the kinds of data it holds, never
`system`, `service` or `user`: the reader learns what was read, not who sends. A
stream keeps every label its sending connection has sent with. Once data leaves
the node its frames say nothing of the sender, so another node reads it as
`remote`. An io_ring entry has the label its owner had when it published it: a
send, a connect or a call ordered while the owner served an agent is judged as
the agent's, whichever task runs the pass and whatever the owner does by then.
The kernel does not see an entry published, so the label is what the owner works
on when the pass runs and every kind with an envelope, `agent` and `remote` it
went on from since the queue last ran empty. A ring is the process's and a scope
the thread's: every thread of the process counts. A control loop therefore does
not share a process with a thread that serves agents. What that thread reads of
an agent's marks the loop until it ends, on a ring or not; while it works on an
agent's request, or until the queue next runs empty, the loop's drives through
the ring are judged as the agent's too. Its stops still land. The loop runs in a
process of its own, with a ring of its own. Where the row says
`threads_apart = true`, calls the loop makes directly (`SYS_IPC_CALL`) carry its
own scope alone.

What a ring receives for an owner that keeps its requests apart is on the owner
from before the bytes are in their window until the first accept, reply or
socket request after the owner has moved `cq_head` past the last receive that
brought a label (`io_ring/left.rs`). The program writes that word, so the kernel
takes it as read only from the end of that completion up to the queue's tail;
anything else counts as unread, and the label stays. A program that moves it
before it looks gains what `requests_apart` already trusts it with: it could as
well read the bytes and keep them past its reply. An owner that closes a ring
with a labelled receive unread keeps the label until it ends. Any thread may read
the window, so the owner's other threads hold the label too, until they end.
Under `threads_apart` a receive marks the owner, the process's first thread,
which is then the one to read the window.

Bytes a task places in memory another task maps (a pipe, a shared
region, a mapped file) or in a file another task reads later carry no label: the
reader's scope is its own. A pipe is read and written without entering the
kernel, by design, so a label per write would cost the call the pipe exists to
avoid, and a file is reached through several paths (calls, rings, mappings) whose
writers the reader no longer sees. Where an agent's data must not reach an effect
through such a channel, the topology does not grant that channel between the
agent's row and the row that issues the effect.

Source: `crates/core/abi/src/ipc_msg.rs` (`LABEL_*`, `LABEL_KNOWN`,
`principal_bit`, `send_label`, `MsgDesc`), `crates/core/ipc/src/endpoint/label.rs`
(`outgoing`, `enter`, `leave`, `absorb`, `read`, `request`, `share`,
`envelope_of`, `provenance_of`), `crates/net/stack/src/socket.rs` (`Use::carrying`),
`crates/net/stack/src/tcp/provenance.rs`, `crates/core/topology/src/types.rs` (`PrincipalKind`,
`Envelope`), `crates/core/syscall/src/row_start.rs`,
`crates/core/syscall/src/fastpath.rs`, `crates/core/actuation/src/effect_gate.rs`
(`ProvenanceProbe`, `set_provenance_probe`, `ENVELOPE_DUTY_CAP_PCT`),
`crates/core/ipc/Kconfig.ipc` (`IPC_LABELS`, `IPC_LABELS_PER_THREAD`).

### Declassification

A label never shrinks on its own. The one way to lower it is a **declassify
warrant**: a one-shot `DECLASSIFY` caveat on an endpoint capability, a human's
authority to let one message that passed through an agent go out with a lower
label.

- **Issuing.** Only a task whose principal is a user may ask, through
  `ENDPOINT_DERIVE` (`mint_badged_issued`): it is refused with `MissingPerms` for
  any other principal and whenever `IPC_LABELS` is off. The argument is the label
  bits the warrant may take off, at least one and only known bits, and at most one
  such caveat per call. `derive_warrant` and `narrow_warrant` refuse to copy or
  add one, since every other caveat only restricts and this one grants; the issued
  copy travels to whoever is to use it by MOVE.
- **Spending.** The call that presents the capability spends it
  (`CapTable::take_declassify`), in the same lock hold that reads its badge. The
  warrant allows the label bits all its `DECLASSIFY` caveats name together
  (their intersection with `LABEL_KNOWN`). If the message carries none of those
  bits, or the warrant is already spent, nothing is taken and an unneeded warrant
  stays whole. Otherwise each caveat's argument is set to 0 with one atomic swap,
  so two racing callers cannot both win, and the message goes out with
  `label & !allowed`. A spent warrant is `Revoked` from then on.
- **Record.** `Rule::Declassify`, verdict admit, subject the table's Domain, and
  the numbers `from` label, `to` label and the handle.
- **Over a link.** A node never accepts a `DECLASSIFY` caveat in a token
  (`session::Refusal::Declassify`); only a local user session issues one.

Source: `crates/core/caps/src/cap.rs` (`caveat::DECLASSIFY`,
`CapTable::take_declassify`, `CapTable::mint_badged_issued`, `derive_warrant`,
`narrow_warrant`), `crates/core/ipc/src/endpoint.rs` (`mint_badged_issued`),
`crates/core/syscall/src/ipc_v2.rs`, `crates/core/abi/src/invoke.rs`
(`ENDPOINT_DERIVE`), `userspace/lib/rpc/src/session.rs` (`Refusal::Declassify`).

## Decision records and `why`

Every admission, placement and refusal path writes a decision record where a
store is built: with the ring off (Kconfig `DECISION_RECORDS_DEV`, default `n`
outside `KTEST`) only the records the durable sink takes are kept, so a refusal
leaves one and an admission none. A record names the rule that decided, the verdict, the subject, up to three numbers the
rule compared and, from the rule's table entry, the alternative it rejected.

| Piece        | Contents                                                                                |
|--------------|-----------------------------------------------------------------------------------------|
| `Rule`       | which rule decided; `RULES` names it, its subject, its three number fields and the alternative rejected for each verdict |
| `Verdict`    | `admit`, `refuse`, `place`, `deny`                                                       |
| `subject`    | a task id, a Domain key, a device or a count: per rule                                  |
| numbers      | the values the rule compared, named by the rule's table entry                           |
| id (`seq`)   | the sequence number the record claimed; unique since boot, restarting at a reset         |

A record can be stored in three places. The ring and the durable sink do not
depend on each other (the sink with the ring off still leaves every refusal's
receipt on the medium); the journal is written where the sink is called:

- **The ring** (Kconfig `DECISION_RECORDS_DEV`, `DECISION_RECORDS_ENTRIES`): every
  verdict, lock-free so the wake path can write to it; the newest 24 are
  published in the introspection tree's admin region
  (`decisions/records/<n>`), oldest first. The oldest record is
  overwritten.
- **The durable sink** (Kconfig `DECISION_REFUSALS_DURABLE`): a `Refuse` record,
  every `Login` verdict and a `Placement` `Place` are handed to a sink the
  kernel installs (`set_durable_sink`), which writes it to the flight recorder so
  it survives the reset. The rules a task can raise once per syscall
  (`Rule::caller_paced`: `cap-denial`, `deadline-expired`, `call-admission`,
  `wait-cycle`, `exec-grant`) pass a token bucket per Domain and rule first (a `CapRevoke`
  `Deny` stays in the ring) (`DECISION_DENY_DURABLE_PER_SEC`,
  `DECISION_DENY_DURABLE_BURST`); what the bucket drops is counted into
  `refusal-limited` records (Domain, rule, count), the first when the run
  begins, the rest when the pair is next written, displaced or quiet for a
  second, so the counts add up to the drops. A denial's third number carries its count
  too. The sink
  must defer when the caller is real-time, so it queues onto the recorder's queue
  and wakes the flusher rather than flushing in the caller.
- **The journal** (`DECISION_JOURNAL_ENTRIES`): every record that reaches the
  durable path is also kept whole in a small RAM journal, so `why` can name it
  whether or not the ring is built.

`record_receipt` is `record` that returns the record's id. That id is the
**receipt** a refusal hands back, and it is 0 only when the record was stored
nowhere, so 0 is never a valid receipt.

The rules this document touches:

| Rule (`Rule::`)      | Written by                                  | Subject | Numbers                                             |
|----------------------|---------------------------------------------|---------|-----------------------------------------------------|
| `EffectRecord`       | gate, ring or watch table full, or the task has ended | task | effect (`kind << 8 \| class`), reason, ring length (how the task ended) |
| `EffectDeadline`     | gate, deadline cannot be met                | task    | effect, `deadline_ns`, `needed_ns`                  |
| `SafeState`          | miss, held refusal, release                 | device (`kind << 16 \| subject`) | from state, to state, cause (and the asking task or held time above the cause byte) |
| `EstopRelease`       | e-stop release refused (no durable recorder, or the write failed), the topology's release key differs from the pinned one, the first pin could not be written, an unsigned key off the volume was accepted (admitted, development build), or a signed change of key was made (admitted) or refused | - (a change: 1 the old key signed, 2 the topology key, 3 stored by an earlier boot) | cause, nonce floor, nonce offered (key changed or rotated: pinned and offered fingerprint words; rotation refused: reason, offered fingerprint word) |
| `Compensation`       | failed effect                               | task    | effect, action (compensating op), status            |
| `ProvenanceMeet`     | gate, envelope meet                         | task    | kinds in the label, label, meet                     |
| `EnvelopeDelete`     | gate, `storage_delete` refused by the Domain's `delete` row | task | op (1 cut, 2 rename over, 3 unlink, 4 snapshot drop), volume, level |
| `EnvelopeEgress`     | gate, `net_egress` refused by the Domain's `egress` row     | task | destination, class (1 link, 2 private, 3 public, 4 special), level |
| `EnvelopeConfig`     | gate, `config_write` refused by the Domain's `config` row   | task | op (1 tuning key, 2 arms a guard, 3 opens a way in), key (first 8 bytes), level |
| `EnvelopeOta`        | gate, `ota_apply` refused by the Domain's `ota` row         | task | step (1 stage, 2 switch, 3 rollback), slot, level |
| `EnvelopeRtTime`     | gate, `rt_time` refused by the Domain's `rt_time` row       | task | asked (ppm of a hart), ceiling (ppm), level |
| `ReceiptCaveat`      | capability resolve, `RECEIPT` caveat        | Domain  | packed device/kind/cause, age (ms), limit (ms)      |
| `Declassify`         | `take_declassify`                           | Domain  | from label, to label, handle                        |
| `ShadowRefusal`      | capability resolve, weak mask               | task    | rule, verdict, would-be word                        |
| `CapDenial`          | capability resolve, any refused handle      | task    | kind, reason code (`CapError::code`), dropped count |
| `CapDerive`          | DUP transfer, badged mint or detached open  | Domain  | new slot reference, parent reference, expiry (ns)   |
| `CapRevoke`          | subtree sweep                               | Domain  | revoked slot reference, parent reference, descendant flag |
| `SubtreePolicy`      | creation gate                               | Domain  | policy Domain, depth, action                        |
| `RemoteRevoke`       | RPC server, withdrawn export                | node    | Domain, capability, epoch                           |

**The full form.** `ProvenanceRecord` is the record plus the fields that say who
and what it was about: the capability it was about and its parent (`warrant`, `parent`), the
topology row and its signer, the writer site, the node, the image hash prefix, the session, the slack
and up to two cited samples, a `present` mask of which of those were captured, and the kernel clock
in TAI-based nanoseconds (time since boot until the offset is set). It has a
160-byte little-endian wire form, version 1.1 (`to_bytes`), a 20-word form the journal stores
and the `Decisions` interface carries (`to_words`), and a compact form that fits
the flight recorder's 20-byte payload as four records pushed together (one more with
an image hash, one more with a launch), layout version 1.1: every payload carries the rule, the verdict
and the receipt id's low half, and together they hold the subject, the three
numbers whole, the id, the boot (the log file serial the boot opened, in
`session_id`), the clock, the topology row and the image hash prefix. The
compact form does not carry the capability references or the node; they exist
in the full form only. A field that a
record's call site does not supply is 0. For the warrant rules (`CapDerive`,
`CapRevoke`) the widening of a ring record moves the first two numbers into
`warrant` and `parent`.

**Which launch.** `launch` is the number of the launch the subject was when the record was written
(`DOMAIN_LABEL`; [the message descriptor](abi.md#the-message-descriptor) tells the same number as `origin`). A task id or a Domain key
may name another program later; this number never does, so a record and a message, or the records of two boots,
can be compared by it. It is compared for equality and grants nothing. It reads `-` when the subject is no task and no
Domain (a device, a CPU, a row) or had already ended. The ring, the journal, the receipt and the export have it; an
event of the sealed security log does not, so a receipt found in the chain vouches for its numbers and not for its launch.

**Asking why.** The query is two functions, `lookup` (one record by id) and
`query` (ids that pass a `Filter` on rule, verdict and subject, paged by the last
id seen), which read the ring first and the journal for what the ring has
overwritten or never held. Nothing parses text. They are served three ways:

| Surface                  | Use                                                                            |
|--------------------------|--------------------------------------------------------------------------------|
| recovery console `why`   | `why` lists the latest records; `why <id>` prints the chain (`cmd_why`)        |
| `WHY.ELF` and the `Decisions` interface | a ring-3 client asks `DECISD.ELF` over `endpoint.decisions`; `why`, `why ID`, `why list [-r RULE] [-v VERDICT] [-s SUBJECT] [-a AFTER_ID]`, and `--remote` to ask a peer node's decision server through the RPC proxy endpoint |

The chain `why <id>` prints (`ProvenanceRecord::write_chain`) is one fact a line:
the rule and verdict, the subject, the numbers the rule compared by name, the
alternative it rejected, the capability and its parent, the topology row, the
image hash prefix and the clock, with `-` where no call site has the value. A
receipt-caveat record is decoded into the device, receipt kind and cause, and a
run-time reservation refusal into its reason.

Because the id is the receipt, the path from a refused effect to its explanation
is direct: the refusal returns a receipt id, and `why <id>` shows the effect, the
reason and the figures that were compared.

Source: `crates/core/decision/src/lib.rs` (`Rule`, `Verdict`, `RuleInfo`,
`RULES`, `record`, `record_receipt`, `set_durable_sink`, `set_clock`),
`crates/core/decision/src/journal.rs`, `crates/core/decision/src/query.rs`
(`Filter`, `lookup`, `query`), `crates/core/decision/src/prov.rs`
(`ProvenanceRecord`, `write_line`, `write_chain`, `COMPACT_BYTES`),
`crates/core/decision/src/receipt.rs`, `crates/core/decision/src/deny.rs`,
`userspace/lib/decisions/src/lib.rs` (`DECISIONS_ID`, `ENDPOINT`),
`userspace/services/why/src/main.rs`, `crates/core/recovery/src/lib.rs`
(`cmd_why`), `crates/core/decision/Kconfig.decisions` (`DECISION_RECORDS_DEV`,
`DECISION_REFUSALS_DURABLE`, `DECISION_DENY_DURABLE_PER_SEC`,
`DECISION_DENY_DURABLE_BURST`, `DECISION_RECORDS_ENTRIES`,
`DECISION_JOURNAL_ENTRIES`).
