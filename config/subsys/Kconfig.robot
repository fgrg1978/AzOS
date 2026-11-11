# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# config/subsys/Kconfig.robot — Robot domain: robot type, safety layer, RC input
#
# Shown only for USE_ROBOT (config/axes/Kconfig.use; set by PRESET_ROBOT).
# config/Kconfig hides the Robot menu
# with `visible if`, not wrapped in `if USE_ROBOT`: a hidden option keeps
# its unconditional default, so the integers below are written to .config in
# every domain (ROBOT_TYPE_ID, read by robot code only, is the exception: it
# depends on USE_ROBOT), and a hidden `bool` that is n reaches azos_limits as
# `false` (crates/core/limits/build.rs fills in every hideable bool that
# .config leaves out). Wrapping in `if` would drop the integers from a
# Generic .config instead.

# ---------------------------------------------------------------------------
# Robot type
# ---------------------------------------------------------------------------

choice
    prompt "Robot type"
    default ROBOT_NONE
    help
      The robot type the safety envelope starts with
      (crates/domains/robot/behavior/src/safety.rs, ROBOT_TYPE; the value comes
      from ROBOT_TYPE_ID). It selects the type-specific checks
      `safety_check` runs every tick and the motor cap `motor_envelope`
      applies. No production code changes the type at run time today:
      `safety_set_robot_type` is called only by host tests. So before this
      option every image ran the wheeled checks, and the drone and
      humanoid checks were reachable only from host tests.

      The companion-link status packet reports this type
      (`safety_robot_type()`, kernel/src/tasks/behavior.rs).

    config ROBOT_NONE
        bool "None (no platform chosen at build time)"
        help
          No mechanical platform is fixed. The envelope starts with the
          wheeled checks and the wheeled motor cap
          (SAFETY_WHEELED_MAX_SPEED_PCT), the tightest one, as every
          image did before this option existed: the same value as Wheeled.

    config ROBOT_WHEELED
        bool "Wheeled (2-channel differential drive)"
        help
          Two- or four-wheel differential drive. Actuator output:
          (speed_l, speed_r). Wheeled checks and the wheeled motor cap.

    config ROBOT_DRONE
        bool "Drone (4-channel quadrotor PWM)"
        help
          Quadrotor. The envelope starts with the drone checks
          (`check_drone`) and without the wheeled motor cap on the
          differential-drive path.

    config ROBOT_HUMANOID
        bool "Humanoid (N-channel joint angles)"
        help
          Multi-joint robot. The envelope starts with the humanoid checks
          (`check_humanoid`) and without the wheeled motor cap on the
          differential-drive path. There is no inverse kinematics in the
          tree.

    config ROBOT_ACKERMANN
        bool "Ackermann (car-like, 2-channel: throttle + steering)"
        help
          Rear-wheel drive with front steering. Same envelope as Wheeled
          (wheeled checks and the wheeled motor cap).

endchoice

config ROBOT_TYPE_ID
    int
    depends on USE_ROBOT
    default 1 if ROBOT_DRONE
    default 2 if ROBOT_HUMANOID
    default 3 if ROBOT_ACKERMANN
    default 0
    help
      The robot type as the safety layer numbers it (ROBOT_TYPE_* in
      crates/domains/robot/behavior/src/safety.rs and companion_protocol.rs):
      0 wheeled, 1 drone, 2 humanoid, 3 ackermann. No prompt: derived from
      the choice above. It exists only in the robot domain: no other image
      carries a robot type.

# ---------------------------------------------------------------------------
# Safety layer and motor control loop
# ---------------------------------------------------------------------------

menu "Safety layer and motor control"

config SAFETY_COMMS_TIMEOUT_S
    int "Safety comms timeout (seconds)"
    range 1 600
    default 5
    help
      crates/domains/robot/behavior/src/safety.rs, SAFETY_COMMS_TIMEOUT_TICKS =
      TIMER_FREQ x this, so the time is the same on every board (a raw
      tick count was 5 s on QEMU, 7.5 s on the VF2, 1.25 s on the K1).
      No safety check reads the wheeled comms timeout today: the wheeled
      robot's comms-loss stop is rt_motor's own (unlatched, unrecorded).
      Was SAFETY_COMMS_TIMEOUT_TICKS, read by no code.

config SAFETY_DRONE_COMMS_TIMEOUT_S
    int "Drone comms timeout (seconds)"
    range 1 600
    default 3
    help
      crates/domains/robot/behavior/src/safety.rs,
      SAFETY_DRONE_COMMS_TIMEOUT_TICKS = TIMER_FREQ x this. `check_drone`
      returns ReturnToLaunch (CommsTimeout) when the last companion command is
      older than this.

config PID_DT_MS
    int "Motor PID loop delta-T (ms)"
    range 1 1000
    default 10
    help
      crates/drivers/actuator/src/motor_pid.rs, PID_DT_MS: the period the
      motor PID reports in its init line, and the delta-T `motor_pid_tick`
      uses when the timer frequency is 0. With a running timer the loop
      measures its real interval from the timer instead, so on every
      board in the tree this value changes the init line and nothing else.
      The file used its own literal 10 before.

config PID_MAX_DT_MS
    int "Motor PID: longest gap (ms) between two ticks that still gives a velocity"
    range 10 60000
    default 1000
    help
      crates/drivers/actuator/src/motor_pid.rs, MAX_DT_MS: when the motor loop
      has not run for longer than this, the interval says nothing about the
      wheel speed (the robot may have moved anywhere in between), and an
      integral and a derivative that saw one huge delta-T would command a jump.
      The tick then takes its encoder reading and its time as the new
      baseline, clears the integral and the derivative history, and commands
      nothing for that step; the next regular tick regulates again. Below the
      nominal period (PID_DT_MS) this would fire on every tick, so it must
      stay above it. The default is 100 times the nominal period: it fires on
      a loop that lost sync (a suspended task, a stalled timer), not on jitter.

config ML_REPLY_TIMEOUT_US
    int "Behaviour engine: inference service reply budget (us)"
    range 2000 40000
    default 10000
    help
      userspace/services/companion_client/src/mlcall.rs: how long one engine
      cycle waits for the ring-3 inference service's verdict before it
      counts as missing for that cycle, and L1 holds a stop (a missing
      verdict never lets the robot drive). It is also the deadline the
      cycle's Infer call carries, so the service refuses at once a call
      whose signed worst case (the cost row of BEHAVIOR.MBL, 1000 us)
      does not fit it, which is why the range starts above that cost row.
      The engine runs every 50 ms and the call is waited for inside that
      cycle, so the range stops below it.

config MOTOR_COMMANDER_EXIT_STOP
    bool "A dead motor commander's wheels go to a safe stop"
    default y if USE_ROBOT
    default n
    help
      When a ring-3 task that commanded a wheel
      through the Motor interface (speed, drive, direction) exits or dies with
      that wheel at a non-zero duty, its exit stops the wheel (duty 0,
      coast) and writes a durable SAFETY_ESTOP record, action 14
      (commander lost: the task and the wheels in its detail). It does
      NOT latch the e-stop: the machine is stopped, not locked, and a
      restarted commander drives again (rt_motor's own SAFE STOP has the
      same contract). rt_motor_task rewrites the wheels every tick only
      while its command channel is live, so without this a ring-3 duty
      written after its watchdog fired stays on the channel. A wheel driven
      through an I/O ring OP_CALL is the same op, and is noted the same way.

      Cost: one atomic store per typed motor call, and per task exit one
      compare-and-swap per wheel (MAX_MOTORS, 4); a stop and a record
      only when the dying task commanded a wheel. No RAM beyond 4 B per
      wheel. Turn it off only for a robot whose ring-3 commander is meant
      to leave its last duty running after it exits.

config EFFECT_WRITE_AHEAD
    # cargo-feature: effect-gate
    bool "Write-ahead receipts: record a ring-3 motor op before it reaches the wheel"
    default y if USE_ROBOT
    default n
    help
      Innovation B1. A motor op from ring 3 through the Motor interface
      (speed, drive, direction) is issued by the effect gate
      (crates/core/actuation/src/effect_gate.rs): its record is committed
      to the flight recorder's ring first, and only then does the op reach
      the wheel. Every effect that reached a wheel has a record; a record
      without an effect (the machine stopped between the two) is harmless.

      A stop, brake or coast is never refused. Any other motion is refused
      with a receipt (an `effect-record` decision record; the caller sees
      outcome REFUSED) while the recorder's ring already holds 3/4 of its
      capacity in queued records, and the record it does commit is pinned
      until the flusher takes it. While the machine is halted
      (a latched e-stop or containment) a motion op is refused by the motor
      layer and records nothing. The latching SAFETY_ESTOP record evicts a
      pinned record when the ring is otherwise full, with a warning.

      Cost, per ring-3 motor op: one clock read, a 32-byte encode, one
      compare-and-swap of the ring head, five stores and one fetch_max; a
      flusher wake past the flush watermark. No lock, no I/O. Off: the gate
      is not linked or installed, and the op goes straight to the motor
      layer. Maps to the kernel cargo feature `effect-gate`. The kernel's
      own motor writes (rt_motor_task, the PID loop) are not ring-3 ops and
      are not recorded by this gate; an I/O ring OP_CALL of the motor
      interface is the ring-3 op, and is.

      Innovation B2, deadline or safe state, rides on the same gate (it has
      no switch of its own: it needs the gate). A motion op carries its
      IDL deadline (#[deadline_ns]); the gate refuses it, with a receipt
      (an `effect-deadline` decision record, outcome REFUSED), when the
      driver's placement latency plus the device row's commit_ns cannot fit
      the deadline. An admitted op is watched until the device op returns;
      the system watchdog's pass (crates/core/actuation/src/sys_wdt.rs, 500
      ms) drives a device that missed its deadline to the safe state its
      [device.*] row declares (`safe_state`; a wheel's default is a coast),
      through the kernel's own lock-free path, not the driver's, and writes
      one `safe-state` record. A stalled device is therefore safe within the
      deadline plus one watchdog pass. The device then takes stops only
      until one lands. An op that reports failure is undone by the row's
      `compensate` op, with a `compensation` record. A stop is never
      refused, never watched. A wheel's row is `[device.motor.N]`; with no
      row the admission has no commit time and the safe state is the
      default.

      Cost, per watched motion op: one compare-and-swap to claim a watch
      slot, three stores and a release store, one compare-and-swap to
      complete, two clock reads. Nothing for a stop.

      The same gate holds two more kinds to the Domain's `[envelope.NAME]`
      row of the signed topology (Documentation/effects.md, "Storage and
      network envelopes"): a delete on a volume (unlink, rename over a file,
      a cut below a file's size, a snapshot drop; row kind `delete`) and a
      Domain's first packet to a destination off the node (row kind
      `egress`). A class with no row, a task seeded from no row (the kernel's
      own work) and a row that says `full` hold nothing, and cost one probe
      per delete and per first packet to a destination: no record, no ring
      slot. A refusal is an `envelope-delete` or `envelope-egress` decision
      record with a receipt, and the call answers EACCES.

      Three more kinds are held to the same rows: a write of a configuration
      key (row kind `config`), a step of applying an update, staging or the
      slot switch (`ota`), and a real-time reservation (`rt_time`, the share of
      a hart one reservation may take). They cost the same: one probe per
      write, per step and per reservation, no record when the row says `full`.
      A refusal is an `envelope-config`, `envelope-ota` or `envelope-rt-time`
      decision record with a receipt.

config EFFECT_IRREVERSIBLE_DURABLE
    # cargo-feature: effect-irreversible-durable
    bool "Durable record before an irreversible effect (unlink, truncate, replace, snapshot drop, OTA switch)"
    depends on EFFECT_WRITE_AHEAD
    default y if PRESET_ROBOT
    default n
    help
      An effect whose record is only queued is lost with RAM when the power
      goes or the hardware watchdog bites before the flusher's next pass
      (the flush interval; Documentation/effects.md). That is fine for a
      motor duty, which a later effect undoes, and not for an effect nothing
      undoes. With this option an unlink, a truncate to below a file's size,
      a rename over an existing file, a snapshot drop and the OTA slot switch are `Class::Irreversible`
      (crates/core/actuation/src/effect_gate.rs): the gate queues the record,
      then the calling task flushes the flight recorder and waits for the
      fsync that covers it, and only then runs the effect. It does so on
      every envelope row, `full` included, where a delete used to leave no
      record at all.

      An effect whose record cannot be made durable does not run and is
      refused with a receipt (the unlink answers EACCES): the recorder's
      queue stays full after the caller's own drain, the flush or its fsync
      fails, or the caller may not block (a real-time task). A volume with
      no flight recorder (no medium opened) runs the effect and counts it
      unrecorded, as before.

      Cost: one flush and one fsync per such effect, in the calling task and
      only for those five effects. Nothing for any other effect, and nothing
      on a motor path.

      Off: the three effects are reversible, as before: held to their
      envelope row, queued (not flushed) when a row restricts them, and not
      recorded at all under a `full` row; a power cut can leave an unlink with
      no surviving record. On in the robot preset, which is the only one that
      links the effect gate and whose image carries the durable flight
      recorder (DECISION_REFUSALS_DURABLE is on in every preset). Maps to the
      kernel cargo feature `effect-irreversible-durable`.

config EFFECT_WATCH_SLOTS
    int "In-flight effects the deadline watch holds"
    range 1 32
    default 8
    help
      Innovation B2 (EFFECT_WRITE_AHEAD): the watch table
      (crates/core/actuation/src/safe_state.rs) holds one slot per motion
      op between its admission and the return of the device op. A slot is
      busy for microseconds for a kernel-hosted device; it stays busy for a
      stalled one until the watchdog's pass drives it (up to 500 ms). A
      full table refuses the op with a receipt (fail closed: an effect that
      cannot be watched is not issued), so size it for the harts that can
      be inside a motor op at once plus the stalls a pass may hold.

      Cost: 32 bytes of RAM per slot; the watchdog's pass scans them.

config EFFECT_SPECULATION
    # cargo-feature: effect-spec
    bool "Speculative effects: ask the gate first, hold a chain, commit or abort"
    depends on EFFECT_WRITE_AHEAD
    default y if USE_ROBOT && BUILD_TYPE_DEV
    default n
    help
      Innovation R6. Three ops of the Motor interface (dry_drive,
      hold_drive and spec_end, crates/core/devif/src/motor.rs) let a
      caller use the effect gate earlier than the effect:

      - dry_drive answers "would you admit this?" with the receipt
        (rule, verdict and numbers) the same drive would get now, and
        changes nothing: no record queued, no watch armed, no decision
        record, nothing issued. It runs the gate's own admission code.
      - hold_drive checks the effect with that same code and, if it would
        pass, keeps it in a per-Domain buffer instead of issuing it.
        spec_end with commit set issues the held effects in order, each
        through the normal gate again, so a world that changed since
        (an envelope tightened, an e-stop latched, a capability lost) is
        honoured; the first refusal ends the chain with its receipt and
        drops the rest.
        spec_end without it drops them. A chain that is not ended within
        EFFECT_SPEC_WINDOW_MS is dropped by the watchdog's pass.
      - A stop, brake or coast is never held: it goes straight through, as
        the gate never refuses or delays one.

      The kernel is still the only checker: a held effect is not a proof
      the caller carries, it is a request the gate decides again at commit.
      Off: the three ops answer UNSUPPORTED and the gate is as before.

config EFFECT_SPEC_HELD
    int "Held effects per Domain"
    depends on EFFECT_SPECULATION
    range 1 32
    default 16
    help
      Innovation R6: the most effects one Domain may hold in a chain
      (crates/core/actuation/src/effect_spec.rs). The next hold is refused
      with a `speculative` record. Cost: about 56 bytes of RAM per held
      effect per tracked Domain (EFFECT_SPEC_DOMAINS), static.

config EFFECT_SPEC_DOMAINS
    int "Domains that may hold a chain at once"
    depends on EFFECT_SPECULATION
    range 1 16
    default 4
    help
      Innovation R6: chains are kept for this many Domains at a time; a
      Domain that finds none free is refused its hold with a record.

config EFFECT_SPEC_WINDOW_MS
    int "Longest a chain may stay held (ms)"
    depends on EFFECT_SPECULATION
    range 10 60000
    default 1000
    help
      Innovation R6: a chain is dropped, with a `speculative` record,
      when it has been held this long from its first effect and not
      committed or aborted. The watchdog's pass checks every 500 ms, and a
      commit checks it too, so a late commit is refused, not issued.

config EFFECT_LEASES
    # cargo-feature: effect-leases
    bool "Effect leases: a non-Safe effect falls back to a Safe op when its holder stops renewing"
    depends on EFFECT_WRITE_AHEAD
    default n
    help
      A `[device.NAME]` row of the signed topology may declare an effect
      lease: `lease_period_us` (the renewal period), `fallback` (brake, hold
      or coast: a Safe op) and `axis` (linear, rotary or gravity). The
      effect gate keeps a timer per lease; if the holder admits no command
      within the period, or the deadline its last call carried passes with
      no newer one, the kernel drives the fallback itself and writes a
      `safe-state` record with the lease's holder, last command and
      fallback. No task runs to do it (design:
      Documentation/design/effect-leases.md). Admission refuses `coast` on a
      `gravity` axis (letting go drops the load) with a `device-admission`
      record, and a lease row that lacks its fallback or axis.

      Off (the default): the lease table is absent, and a row that names
      `lease_period_us`, `fallback` or `axis` is REFUSED at parse time
      (`LeaseKeysOff`), not ignored: a topology that asks for a lease on a
      kernel that would not enforce it does not boot. Default `n` until the
      gate wiring lands (phase 2); a preset that wants it later turns it on
      with `default y if <preset>` and says why here.

      Cost: EFFECT_LEASE_MAX slots of 40 bytes; one load and a compare per
      timer tick when no lease is due; per admitted command of a leased
      effect one scan of the table and a compare-and-swap.

config EFFECT_LEASE_MAX
    int "Effect leases the table holds"
    depends on EFFECT_LEASES
    range 1 64
    default 16
    help
      One slot per live lease: a (holder, effect kind, subject) whose row
      declares `lease_period_us`. A full table refuses the leased effect
      with a receipt (fail closed: an effect that cannot be leased is not
      issued), so size it for the leased axes the holders drive at once.
      The timer tick scans at most this many slots when a lease is due.

config B2_HOLD_MIN_MS
    int "Minimum hold of a device after the kernel drove it to its safe state (ms)"
    range 0 60000
    default 500
    help
      Innovation B2 (EFFECT_WRITE_AHEAD): after the kernel drives a device
      to its safe state (a missed deadline), the device is HELD: motion
      effects are refused with a receipt and only stops pass, and a stop
      does not lift the hold. The hold lasts at least this long from the
      last drive; afterwards only an explicit release lifts it, and that
      needs the operator's signed warrant, the proof and key that release
      the e-stop latch (`safe_state::release`, crates/core/actuation). A
      release inside the minimum, or without a valid warrant, is refused.
      Every release and every refused release is a `safe-state` decision
      record. The hold is not persisted: a reboot re-initialises the
      device.

      Cost: 8 bytes of RAM per (kind, device), 1 KiB in all.

config EFFECT_FRESHNESS
    # cargo-feature: effect-freshness
    bool "Freshness at actuation: refuse an effect that cites a stale or reset sensor's sample"
    depends on EFFECT_WRITE_AHEAD
    default n
    help
      Innovation I-B1-3 (Documentation/design/actuation-freshness.md). The
      kernel stamps every sample it publishes on a stamped stream with the
      device's generation, the sample's sequence number and the kernel's
      clock, when it writes the slot (not the producer: a consumer maps its
      ring read-write, so a stamp in the slot would be its own to forge; the
      stamps are kept in kernel memory). A non-stop effect may cite the
      samples it was computed from, by stream and sequence number. The effect
      gate refuses it, with a receipt that reports the age, when a cited
      sample is older than the `max_age_us` of the effect's [device.NAME]
      row or was published before the sensor was re-initialised. A stop,
      brake or coast is never refused for staleness.

      This checks freshness, not that the command was computed from the
      samples it cites: the issuer says what it cites, and the kernel vouches
      only for when those samples were published and for which generation of
      the device. The age is counted from the kernel's write, so a sample a
      ring-3 or Linux driver held before handing it over is older than it
      reads: declare `max_age_us` with that delay in it. With the kernel
      clock not running, a non-stop effect that cites a sample is refused.

      Phase 1 (this symbol): the stamp, the check and the `max_age_us` and
      `cite` keys of the device row. Off: none is compiled, and a topology
      that names either key is refused at parse time. Cost per stamped
      sample: one clock read and 16 bytes of kernel memory per ring slot.
      Cost per cited sample at the gate: two loads of the stamp, one of the
      device's generation, a compare and a subtract; nothing for an effect
      on a device whose row has no bound. Maps to the kernel cargo feature
      `effect-freshness`.


endmenu # Safety layer and motor control

# ---------------------------------------------------------------------------
# RC receiver input and geofence
# ---------------------------------------------------------------------------

menu "RC input and geofence"

config RC_INPUT
    # cargo-feature: rc-input
    bool "RC receiver feeds the safety path"
    default y if USE_ROBOT
    default n
    help
      Wires the RC receiver (crates/drivers/rc-esc/src/rc.rs) into the
      behavior loop (kernel/src/tasks/rc_safety.rs; the policy is
      crates/domains/robot/behavior/src/rc_link.rs): a receiver failsafe or a link
      silent for RC_LINK_TIMEOUT_MS latches the e-stop (when
      RC_FAILSAFE_ESTOP), the kill switch latches it on every robot type,
      and with the mode switch high the sticks drive: the arbiter ranks them
      below L0 and L1's stop and above the companion and autonomy, and they
      reach the motors only through the motor envelope and the actuation
      gate. Each latch writes a durable SAFETY_ESTOP record (action 12 link
      loss, 13 kill switch).

      Nothing acts before the first frame arrives through rc_feed_byte (the
      SBUS byte source a board's UART receive interrupt calls; QEMU feeds
      it from a smoke task), so a robot without a transmitter is not held
      stopped.

      Cost: one rc_read and a few compares per behavior tick (100 ms) and a
      25-byte frame buffer. n compiles the policy, the kernel hook and the
      receiver init out (kernel feature `rc-input`); the flight controller
      then sees no RC link and fails closed.

config RC_FAILSAFE_ESTOP
    bool "RC link loss latches the e-stop"
    depends on USE_ROBOT
    default n if ROBOT_DRONE
    default y
    help
      On a ground robot, stopping is the safe reaction to losing the
      transmitter. On a drone, stopping the motors drops it: there the
      flight controller's own reaction (return to launch,
      crates/domains/robot/flight/src/failsafe.rs) is the right one, so the
      default is n for ROBOT_DRONE. The kill switch latches either way.
      No cost either way.

config RC_LINK_TIMEOUT_MS
    int "RC link timeout (ms)"
    range 20 5000
    default 300 if HWCLASS_EMBEDDED
    default 500
    help
      With a link established, no fresh frame for this long is link loss
      (the receiver's own failsafe bit counts at once). SBUS sends a frame
      every 7-14 ms, so 500 ms is ~40 missed frames: long enough to ride
      out interference, short enough that the robot does not travel far
      uncontrolled. The embedded profile's smaller, slower robots get
      300 ms. The behavior loop samples every 100 ms, so a value under
      100 acts at the next tick. No RAM or instruction cost.

config RC_MODE_CHANNEL
    int "RC channel of the manual-override switch (1-16, 0 = none)"
    range 0 16
    default 5
    help
      With this channel above RC_SWITCH_HIGH_US the sticks drive (manual
      override of the companion); below it the companion drives. 0 disables manual
      control: the receiver is then only a failsafe and a kill switch.
      Channel 5 is the conventional mode switch.

config RC_KILL_CHANNEL
    int "RC channel of the kill switch (1-16, 0 = none)"
    range 0 16
    default 6
    help
      Above RC_SWITCH_HIGH_US this channel latches the e-stop (action 13).
      The latch holds until an operator releases it, like every stop.
      0 disables the RC kill switch.

config RC_SWITCH_HIGH_US
    int "RC switch threshold (us)"
    range 1100 1950
    default 1700
    help
      A switch channel above this pulse width is on. 1700 leaves neutral
      (1500) and a three-position switch's middle position well below it.

config RC_DRIVE_CHANNEL
    int "RC channel of the drive (forward/back) stick (1-16)"
    range 1 16
    default 2
    help
      Manual override: this stick's deflection from 1500 us is the forward
      speed. Channel 2 (pitch, self-centring on a mode-2 transmitter) is the
      default, so letting go of the stick stops the robot.

config RC_STEER_CHANNEL
    int "RC channel of the steering stick (1-16)"
    range 1 16
    default 1
    help
      Manual override: this stick's deflection turns the robot by
      differential mixing (left = drive + steer, right = drive - steer).

config RC_STICK_DEADBAND_US
    int "RC stick deadband (us)"
    range 0 200
    default 20
    help
      Deflections within this many microseconds of 1500 read as zero, so a
      stick that does not centre exactly does not creep the robot.

config RC_STICK_FULL_SCALE_PCT
    int "RC stick full-deflection speed (percent)"
    range 1 100
    default 100
    help
      The speed full stick deflection ASKS for. The motor envelope still
      clamps it to the robot type's cap (SAFETY_WHEELED_MAX_SPEED_PCT, the
      low-confidence cap and the degrade level): this is a request, not a
      bound. Lower it to give a novice operator less authority.

config GEOFENCE
    # cargo-feature: geofence
    bool "On-board geofence armed at the home fix"
    default y if USE_ROBOT
    default n
    help
      Arms the circular geofence (crates/domains/robot/behavior/src/safety.rs, E03)
      at the first trusted GPS fix of the boot, with radius
      GEOFENCE_RADIUS_M. Leaving it latches the e-stop with a durable
      SAFETY_ESTOP record (action 8, detail = metres beyond the fence), and
      the actuation gate then refuses every motor write. Before this option
      nothing armed the fence on a normal boot.

      Cost: one fence evaluation per behavior tick (an integer square root
      only on a breach) and 16 bytes of state. n compiles the fence, its
      checks in safety_check and the kernel hook out (kernel feature
      `geofence`).

config GEOFENCE_RADIUS_M
    int "Geofence radius (m)"
    range 1 100000
    default 300 if ROBOT_DRONE
    default 100
    help
      The fence is a circle of this radius around the home fix. A drone
      needs more room than a ground robot for the same mission, and its
      breach reaction (return to launch) flies back from beyond the edge.
      No cost.

config GEOFENCE_MIN_SATELLITES
    int "Geofence: minimum satellites for a trusted fix"
    range 4 32
    default 4
    help
      The fence neither arms nor acts on a fix with fewer satellites in
      use. 4 is the fewest that fix a 3-D position plus the receiver clock;
      raise it where multipath makes a 4-satellite fix wander. Was the
      literal GEOFENCE_MIN_SATELLITES = 4 in safety.rs. No cost.

config GEOFENCE_POSITION_SOURCES
    hex "Geofence: position sources it may trust (bit i: source i)"
    range 0x1 0xf
    default 0x1
    help
      The sources whose fixes the fence acts on: bit 0 GNSS, bit 1 UWB, bit 2
      a map localizer, bit 3 an external positioning system
      (`safety::PositionSource`). The signed topology's `[geofence]
      position_sources` narrows it for a deployment; the fence trusts the
      sources both name. A good, fresh fix from any trusted source outside
      the fence is a breach; a held breach ends only on a good, fresh fix
      inside it from a trusted source, never on a stale or poor one. GNSS is
      the one source with a producer today (the GPS stream); the others
      report through `safety::geofence_report_position`. No cost.

config GEOFENCE_FIX_MAX_AGE_MS
    int "Geofence: oldest fix it acts on (ms)"
    range 50 10000
    default 1000
    help
      A fix older than this, from any source, is no evidence for the fence:
      it neither starts nor ends a breach. The GNSS stream is also held to
      its own staleness bound by the sensor bus. No cost.

endmenu # RC input and geofence

comment "Fleet OTA has no build-time option: tools/dev/ota_send.py --inventory"
