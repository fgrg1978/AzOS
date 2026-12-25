# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# crates/domains/robot/Kconfig.robot — Robot domain: robot type, safety layer, RC input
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
          Quadrotor, X layout. Motor order, propeller directions, IMU
          mounting and stick directions are fixed, and they are not those of
          ArduPilot or Betaflight: Documentation/design/robot/drone-axes.md.
          The envelope starts with the drone checks
          (`check_drone`) and without the wheeled motor cap on the
          differential-drive path. The only type that arms for flight: on
          any other a fault stops the motors at once, which drops a vehicle
          in the air.

          The build stops without KILL_SWITCH, the stop pin. A program and
          a fault only land a drone, and nothing reads the ground, so a
          person's stop is what ends a landing. The receiver's kill switch
          and the signed stop are radio stops, gone with their link: they
          come besides the button, not instead of it. The build cannot know
          the board, so a drone whose CONFIG.INI names no `estop_gpio_pin`,
          or one the controller does not take, refuses to arm and says so.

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

config DRONE_STICK_LEAN_DEG
    int "Drone: roll and pitch at full stick (degrees)"
    range 5 60
    default 30
    help
      How far a full roll or pitch stick leans the vehicle, and the most both
      together, or a companion's target, may lean it. It must stay at least 5 degrees under
      DRONE_TILT_LAND_DEG, or the build stops: a stick must not be able to
      ask for a lean that lands the drone.

config DRONE_TILT_LAND_DEG
    int "Drone: tilt that lands it (degrees)"
    range 10 80
    default 35
    help
      A drone the accelerometer sees leaning past this for one second is
      brought down with its motors on. On the ground the same tilt refuses
      the arm.

config DRONE_COMPANION_THROTTLE_PCT
    int "Drone: least throttle a companion flies with in the air (percent)"
    range 20 30
    default 30
    help
      In the air (Auto and position hold) a companion's target is not flown
      with less throttle than this: a throttle of 0 there cuts the motors,
      and only a person cuts. 30 is the landing's own throttle, so the
      companion can always bring the drone down, and never faster than the
      kernel lands it. Lower it only for an airframe that still holds its
      attitude there: the mixer needs throttle to steer with, and a
      correction never adds lift to what the companion asks. At 20 a
      vehicle with weak motors for its size turns over when it is thrown,
      and less than 20 is not offered for that reason. On the ground
      there is no floor, and the pilot's stick has none anywhere.
      No cost.

config FLIGHT_CONTROL_UNPROVEN
    bool "Build a drone for a real board with a flight control that is not proven"
    depends on ROBOT_DRONE && !BOARD_QEMU
    default n
    help
      Without it, a drone build for any board but QEMU stops. Say y only
      for a bench or a tethered airframe, by someone who has read this:

      - A landing holds the vehicle level at a fixed 30 % throttle. Nothing
        reads the altitude or the ground. An airframe that hovers below that
        climbs instead of descending.
      - A lost receiver link holds it level at a fixed 40 % throttle, with no
        end. There is no home position and no return flight.
      - The IMU must lie with its x axis to the nose, its y axis to the left
        and its z axis up. Nothing checks it, and mounted another way the
        corrections turn the vehicle over.
      - Motor outputs 0 to 3 are front right, propeller clockwise; front
        left, counter-clockwise; rear left, clockwise; rear right,
        counter-clockwise, seen from above. With the directions of the
        ArduPilot X or Betaflight X layouts, which are the opposite, the yaw
        correction spins the vehicle up.
      - The receiver's pulse must rise for roll right, pitch forward and yaw
        right. A transmitter that sends pitch the other way, as many do,
        must be reversed in the transmitter.
      - Documentation/design/robot/drone-axes.md has the tables and a check
        on the bench, propellers off, before the first flight.
      - After a landing the kernel flew the propellers turn until a person
        stops them. A disarm from a program or the console does not.

      The image says at boot that it was built with this. QEMU images need
      nothing.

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
      that wheel at a non-zero duty, or an execve takes its row and its
      motor capability away, the wheel is stopped (duty 0,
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
      only when the dying task commanded a wheel. No RAM beyond one atomic per
      wheel. Turn it off only for a robot whose ring-3 commander is meant to
      leave its last duty running after it exits.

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
      RC_FAILSAFE_ESTOP), the kill switch latches it on every robot type
      (the flight loop and the enforcement task both read it, so it outlives
      either one),
      and with the mode switch high the sticks drive: the arbiter ranks them
      below L0 and L1's stop and above the companion and autonomy, and they
      reach the motors only through the motor envelope and the actuation
      gate. Each latch writes a durable SAFETY_ESTOP record (action 12 link
      loss, 13 kill switch).

      On a drone the sticks also disarm: throttle down and yaw at its left
      end, held together for five seconds while the pilot flies. The pilot
      sees the vehicle, so this alone counts it as down; a disarm asked for
      by a program or the console lands it instead.

      Nothing acts before the first frame arrives through rc_feed_byte (the
      SBUS byte source a board's UART receive interrupt calls; QEMU feeds
      it from a smoke task), so a robot without a transmitter is not held
      stopped.

      Cost: one rc_read and a few compares per behavior tick and a frame
      buffer. n compiles the policy, the kernel hook and the receiver init out
      (kernel feature `rc-input`); the flight controller then sees no RC link
      and fails closed.

config RC_FAILSAFE_ESTOP
    bool "RC link loss latches the e-stop"
    depends on USE_ROBOT
    default n if ROBOT_DRONE
    default y
    help
      On a ground robot, stopping is the safe reaction to losing the
      transmitter. On a drone, stopping the motors drops it: there the
      flight controller keeps the motors on and lands the vehicle, and the
      pilot may take it back once the link is there again (see
      crates/domains/robot/safety-core/src/flight_ctrl.rs), so the default is
      n for ROBOT_DRONE. There is no home position and no return flight. With
      y a drone's latch waits until it is down. The kill switch latches
      either way.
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
      GEOFENCE_RADIUS_M. Leaving it lands a drone; any other robot latches
      the e-stop with a durable SAFETY_ESTOP record (action 8, detail =
      metres beyond the fence) and the actuation gate then refuses every
      motor write.

      Cost: one fence evaluation per behavior tick (an integer square root
      only on a breach) and a small state. n compiles the fence, its checks in
      safety_check and the kernel hook out (kernel feature `geofence`).

config GEOFENCE_RADIUS_M
    int "Geofence radius (m)"
    range 1 100000
    default 300 if ROBOT_DRONE
    default 100
    help
      The fence is a circle of this radius around the home fix. A drone
      needs more room than a ground robot for the same mission, and it
      comes down from beyond the edge. No cost.

choice
    prompt "Geofence breach"
    default GEOFENCE_BREACH_LAND if ROBOT_DRONE
    default GEOFENCE_BREACH_LATCH
    depends on GEOFENCE
    help
      What the robot does when a trusted fix puts it outside the fence. The
      robot type decides: each value is offered only to the types it is for,
      and a configuration that asks for the other one is refused by name.

    config GEOFENCE_BREACH_LAND
        bool "Land"
        depends on ROBOT_DRONE
        help
          The drone lands. The wheels and the pump are held, the flight loop
          is asked to land with the ESCs up, and one SAFETY_LANDING record is
          written (cause 8, detail = metres beyond the fence). Nothing
          latches. The motors stay on until a person stops them: there is no
          ground detector, and a cut in the air drops the vehicle. The sticks do not fly the
          drone meanwhile. A drone outside the fence refuses to arm and says
          so: it flies again only from inside the fence, or after a restart,
          when the fence arms again at the new home fix. A breach that ends,
          because a trusted fix is back inside, lifts the wheel and pump
          holds once the landing is over.

    config GEOFENCE_BREACH_LATCH
        bool "Latch the e-stop"
        depends on !ROBOT_DRONE
        help
          The e-stop latches at once: the wheels stop, and only the
          operator's signed release lifts it. Not for a drone, which it would
          drop.

endchoice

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
