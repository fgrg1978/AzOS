----------------------------- MODULE estop_gate -----------------------------
(*
The emergency stop against the writers of an actuator
(crates/core/actuation/src/estop.rs, crates/core/actuation/src/effect_gate.rs,
crates/core/actuation/src/fault_stop.rs, crates/core/actuation/src/watchdog.rs,
crates/domains/robot/robot/src/motor.rs, crates/domains/robot/safety-core/src).
A writer on any CPU is granted a permit (the latch is clear, the effect is
recorded), checks the latch and the L0 verdict again, writes the output,
reads the latch once more and puts the output back when it is armed. A command
may also be published for the control loop, which applies it later. A stop arms
the latch and raises the arming number in one step, then drives every output
to zero. A release names one arming, needs the operator's signature, stamps
the instant of the clear and then clears the latch only if it is still armed
at that arming and no held source asserts. A drone in the air keeps its
motors (the lift): any stop but a person's lands it instead, holding the wheels
at once and arming the latch only once it is disarmed, with no clock that ends
the landing; a lost wheel or enforcement loop lands it too, and the hardware
watchdog stays fed while it is armed. The invariants:

  NoPowerAfterStop     once a stop has completed and while the latch is armed,
                       no output is driven, except between a writer's write
                       and its own second look
  PermitDead           with the latch clear, a driven output was granted at
                       the arming in force: no permit or published command
                       older than the last stop drives it
  ClearNeedsWarrant    the latch is clear only at an arming the operator
                       signed, with a warrant used for that arming
  HeldRelatches        a source that still asserts leaves the latch armed
  VerdictFailsClosed   without a fresh L0 verdict the control loop leaves no
                       output driven
  LossEndsInStop       with the enforcement or the control loop lost, no
                       output is driven after WdtLimit further ticks
  StopBounded          a stop ends within StopMax steps of its own CPU,
                       whatever the writers do
  OnlyPersonCuts       in the air the lift is cut only by a person's stop:
                       no other stop, no clock, no watchdog reset
  LatchCuts            an armed latch leaves no lift
  GroundHeld           while a stop waits for the landing no wheel is driven
  StopKept             a stop asked in the air is taken once the drone is
                       disarmed: it waits, or the latch is armed

MODEL VS CODE: 2 writers, 2 wheels, one plain stop source (1: a program, the
companion, a fault, a dead reader of the signed stop; fault_stop::stop) and one
held source (2: the kill switch, a person), one release in progress. One lift
stands for the ESCs; Arm and Disarm are the flight loop's armed flag, and a
disarm is taken as the end of a flight. The flight loop itself is assumed
alive: a dead flight loop (ESTOP_STALL_FLIGHT_CUT) and an overturned drone cut,
and are outside the model, as are the geofence and the RC link. Steps
interleave under sequential consistency: the order between a device write and
the latch is an assumption, not a result. The locks inside a step are taken
as short. The control loop's pass, the enforcement pass and the hardware
watchdog share one Tick, and a hardware watchdog is present. A reset leaves
the outputs off and ends the run. Only the wheel path is modelled with its
writers: the payload has a path of its own. The key, the nonce floor, the saved latch
and safe mode are outside the model.

`Fine` names steps the configuration takes one by one; without them, they are
one step and the invariants are claimed only under that assumption:
  "permit"   a writer granted before a stop may still be under way when the
             release of that stop stamps and clears the latch
  "stamp"    a stop arms the latch and forgets the stamp of the last clear in
             two steps

Mutant selects one injected defect; every estop_gate_mut_*.cfg must be
rejected for the invariant named on its `expect:` line.
*)

EXTENDS Integers

CONSTANTS MaxArm, Fine, Mutant

Mutants == {"none", "no-recheck", "stop-skips-wheel", "clear-keeps-command",
            "release-unsigned", "release-any-arming", "release-past-held",
            "stale-verdict-passes", "wdt-fed-by-tick", "stop-waits-writer",
            "program-cuts-in-flight", "landing-clock", "reset-in-flight",
            "landed-forgets", "latch-keeps-lift", "landing-skips-hold"}

ASSUME Mutant \in Mutants /\ Fine \subseteq {"permit", "stamp"}

Writers  == {1, 2}
Wheels   == {1, 2}
Sources  == {1, 2}
Held     == 2
FreshMax == 1
WdtLimit == 3
StopMax  == 4

VARIABLES
    latch, arming,          \* the two halves of ESTOP_STATE
    since, done,            \* arming at which the latch closed; a stop completed since
    out, operm,             \* per wheel: driven, and the arming its permit was granted at
    pc, perm, tgt,          \* per writer
    cmd, live,              \* the published command: its permit (-1 none), newer than the floor
    spc, sarm, steps,       \* per stop source
    asserted,               \* the held source's level
    signed, used,           \* armings the operator signed; warrants spent
    rpc, rarm, rlive, clr,  \* the release in progress; arming of the last clear
    enf, ctl, age, wdt,     \* the two loops, the verdict's age, unfed watchdog ticks
    ranStale, lag, off,     \* observers of a Tick; the watchdog reset the machine
    fly, cut,               \* the lift is driven in the air; who last cut it there
    wait, owed, hold        \* a stop waits for the landing; one not taken yet; wheels held

wv == <<pc, perm, tgt>>
cv == <<cmd, live>>
sv == <<spc, sarm, steps>>
rv == <<signed, used, rpc, rarm, rlive, clr>>
tv == <<enf, ctl, age, wdt, ranStale, lag, off>>
lv == <<latch, arming, since, done>>
ov == <<out, operm>>
fv == <<fly, cut, wait, owed, hold>>
vars == <<lv, ov, wv, cv, sv, asserted, rv, tv, fv>>

Min(a, b) == IF a < b THEN a ELSE b

TypeOK ==
    /\ latch \in BOOLEAN /\ arming \in 0..MaxArm /\ since \in 0..MaxArm /\ done \in BOOLEAN
    /\ out \in [Wheels -> BOOLEAN] /\ operm \in [Wheels -> 0..MaxArm]
    /\ pc \in [Writers -> {"idle", "recorded", "ready", "wrote"}]
    /\ perm \in [Writers -> 0..MaxArm] /\ tgt \in [Writers -> Wheels]
    /\ cmd \in -1..MaxArm /\ live \in BOOLEAN
    /\ spc \in [Sources -> {"idle", "fire", "stamp", "w1", "w2"}]
    /\ sarm \in [Sources -> 0..MaxArm] /\ steps \in [Sources -> 0..StopMax + 1]
    /\ asserted \in BOOLEAN
    /\ signed \subseteq 1..MaxArm /\ used \subseteq 1..MaxArm
    /\ rpc \in {"idle", "verified", "stamped"} /\ rarm \in 0..MaxArm
    /\ rlive \in BOOLEAN /\ clr \in 0..MaxArm
    /\ enf \in BOOLEAN /\ ctl \in BOOLEAN /\ age \in 0..FreshMax + 1
    /\ wdt \in 0..WdtLimit + 1 /\ ranStale \in BOOLEAN /\ lag \in 0..WdtLimit + 1
    /\ off \in BOOLEAN
    /\ fly \in BOOLEAN /\ cut \in {"none", "person", "other"}
    /\ wait \in BOOLEAN /\ owed \in BOOLEAN /\ hold \in BOOLEAN

Init ==
    /\ latch = FALSE /\ arming = 0 /\ since = 0 /\ done = FALSE
    /\ out = [w \in Wheels |-> FALSE] /\ operm = [w \in Wheels |-> 0]
    /\ pc = [c \in Writers |-> "idle"] /\ perm = [c \in Writers |-> 0]
    /\ tgt = [c \in Writers |-> 1]
    /\ cmd = -1 /\ live = FALSE
    /\ spc = [s \in Sources |-> "idle"] /\ sarm = [s \in Sources |-> 0]
    /\ steps = [s \in Sources |-> 0]
    /\ asserted = FALSE /\ signed = {} /\ used = {}
    /\ rpc = "idle" /\ rarm = 0 /\ rlive = FALSE /\ clr = 0
    /\ enf = TRUE /\ ctl = TRUE /\ age = 0 /\ wdt = 0
    /\ ranStale = FALSE /\ lag = 0 /\ off = FALSE
    /\ fly = FALSE /\ cut = "none" /\ wait = FALSE /\ owed = FALSE /\ hold = FALSE

Fresh == age <= FreshMax \/ Mutant = "stale-verdict-passes"

------------------------------------------------------------------------------
\* The writers. An idle writer's registers are reset: they carry nothing.

Rest(c) == /\ pc' = [pc EXCEPT ![c] = "idle"]
           /\ perm' = [perm EXCEPT ![c] = 0]
           /\ tgt' = [tgt EXCEPT ![c] = 1]

\* A command that asks for motion, from any caller, judged and recorded.
Grant(c, w) ==
    /\ pc[c] = "idle" /\ ~latch
    /\ pc' = [pc EXCEPT ![c] = "recorded"]
    /\ perm' = [perm EXCEPT ![c] = arming]
    /\ tgt' = [tgt EXCEPT ![c] = w]
    /\ UNCHANGED <<lv, ov, cv, sv, asserted, rv, tv, fv>>

\* The control loop takes the published command, which kept its own permit.
Take(c, w) ==
    /\ pc[c] = "idle" /\ ctl /\ ~latch /\ live
    /\ pc' = [pc EXCEPT ![c] = "recorded"]
    /\ perm' = [perm EXCEPT ![c] = cmd]
    /\ tgt' = [tgt EXCEPT ![c] = w]
    /\ UNCHANGED <<lv, ov, cv, sv, asserted, rv, tv, fv>>

\* The effect of the call is the command itself: the loop applies it later.
Publish(c) ==
    /\ pc[c] = "recorded"
    /\ cmd' = perm[c] /\ live' = TRUE
    /\ Rest(c)
    /\ UNCHANGED <<lv, ov, sv, asserted, rv, tv, fv>>

\* motor_set_reporting: the halt check and the cap of the L0 verdict.
Check(c) ==
    /\ pc[c] = "recorded"
    /\ IF latch \/ ~Fresh
       THEN Rest(c) /\ out' = [out EXCEPT ![tgt[c]] = FALSE]
       ELSE /\ pc' = [pc EXCEPT ![c] = "ready"]
            /\ UNCHANGED <<perm, tgt, out>>
    /\ operm' = [operm EXCEPT ![tgt[c]] = IF out'[tgt[c]] THEN @ ELSE 0]
    /\ UNCHANGED <<lv, cv, sv, asserted, rv, tv, fv>>

\* A held output stays off whatever is written to it.
Write(c) ==
    /\ pc[c] = "ready"
    /\ out' = [out EXCEPT ![tgt[c]] = ~hold]
    /\ operm' = [operm EXCEPT ![tgt[c]] = IF hold THEN 0 ELSE perm[c]]
    /\ IF Mutant = "no-recheck" THEN Rest(c)
       ELSE pc' = [pc EXCEPT ![c] = "wrote"] /\ UNCHANGED <<perm, tgt>>
    /\ UNCHANGED <<lv, cv, sv, asserted, rv, tv, fv>>

Recheck(c) ==
    /\ pc[c] = "wrote"
    /\ IF latch
       THEN /\ out' = [out EXCEPT ![tgt[c]] = FALSE]
            /\ operm' = [operm EXCEPT ![tgt[c]] = 0]
       ELSE UNCHANGED ov
    /\ Rest(c)
    /\ UNCHANGED <<lv, cv, sv, asserted, rv, tv, fv>>

------------------------------------------------------------------------------
\* The stop: latch_and_stop.

\* A stop forgets the stamp of the last clear, so a command older than that
\* clear is readable again; the armed latch is what refuses it now. It takes the
\* lift: in the air only a person's stop gets here.
ArmLatch(s) ==
    /\ arming < MaxArm
    /\ latch' = TRUE
    /\ arming' = arming + 1
    /\ since' = IF latch THEN since ELSE arming + 1
    /\ done' = (latch /\ done)
    /\ sarm' = [sarm EXCEPT ![s] = arming + 1]
    /\ steps' = [steps EXCEPT ![s] = 1]
    /\ IF "stamp" \in Fine
       THEN spc' = [spc EXCEPT ![s] = "stamp"] /\ UNCHANGED live
       ELSE spc' = [spc EXCEPT ![s] = "w1"] /\ live' = (cmd # -1)
    /\ fly' = (fly /\ Mutant = "latch-keeps-lift")
    /\ cut' = IF fly /\ ~fly' THEN (IF s = Held THEN "person" ELSE "other") ELSE cut
    /\ owed' = FALSE
    /\ UNCHANGED <<ov, wv, cmd, asserted, rv, tv, hold>>

\* fault_stop::stop in the air: the wheels are held at once, the lift stays and
\* the stop waits for the landing. A person's stop is not one of these.
Lands(s) == fly /\ s # Held /\ Mutant # "program-cuts-in-flight"

Land ==
    /\ wait' = TRUE /\ owed' = TRUE
    /\ IF Mutant = "landing-skips-hold"
       THEN UNCHANGED <<hold, ov>>
       ELSE /\ hold' = TRUE
            /\ out' = [w \in Wheels |-> FALSE]
            /\ operm' = [w \in Wheels |-> 0]
    /\ UNCHANGED <<lv, wv, cv, sv, asserted, rv, tv, fly, cut>>

Latch(s) ==
    /\ spc[s] = IF s = Held THEN "fire" ELSE "idle"
    /\ IF Lands(s) THEN Land ELSE ArmLatch(s) /\ UNCHANGED wait

\* fault_stop::landed: the flight loop, each tick with the drone disarmed, takes
\* the stop that waited.
Landed ==
    /\ wait /\ ~fly /\ spc[1] = "idle"
    /\ wait' = FALSE
    /\ IF Mutant = "landed-forgets"
       THEN UNCHANGED <<lv, ov, wv, cv, sv, asserted, rv, tv, fly, cut, owed, hold>>
       ELSE ArmLatch(1)

\* The flight loop publishes armed: refused under the latch.
Arm ==
    /\ ~fly /\ ~latch
    /\ fly' = TRUE
    /\ UNCHANGED <<lv, ov, wv, cv, sv, asserted, rv, tv, cut, wait, owed, hold>>

\* Disarmed on the ground: the end of a flight, not a cut.
Disarm ==
    /\ fly
    /\ fly' = FALSE
    /\ UNCHANGED <<lv, ov, wv, cv, sv, asserted, rv, tv, cut, wait, owed, hold>>

Unstamp(s) ==
    /\ spc[s] = "stamp"
    /\ live' = (cmd # -1)
    /\ spc' = [spc EXCEPT ![s] = "w1"]
    /\ steps' = [steps EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<lv, ov, wv, cmd, sarm, asserted, rv, tv, fv>>

StopWheel(s) ==
    /\ spc[s] \in {"w1", "w2"}
    /\ LET w == IF spc[s] = "w1" THEN 1 ELSE 2
           waits == Mutant = "stop-waits-writer" /\ \E c \in Writers : pc[c] # "idle" /\ tgt[c] = w
           skips == Mutant = "stop-skips-wheel" /\ w = 2
       IN /\ steps' = [steps EXCEPT ![s] = Min(@ + 1, StopMax + 1)]
          /\ IF waits
             THEN UNCHANGED <<lv, ov, spc, sarm>>
             ELSE /\ out' = [out EXCEPT ![w] = skips /\ @]
                  /\ operm' = [operm EXCEPT ![w] = IF skips THEN @ ELSE 0]
                  /\ spc' = [spc EXCEPT ![s] = IF w = 1 THEN "w2" ELSE "idle"]
                  /\ sarm' = [sarm EXCEPT ![s] = IF w = 1 THEN @ ELSE 0]
                  /\ done' = (done \/ (w = 2 /\ latch /\ sarm[s] >= since))
                  /\ UNCHANGED <<latch, arming, since>>
    /\ UNCHANGED <<wv, cv, asserted, rv, tv, fv>>

\* Held::fires: a new assertion, or an old one that finds the latch clear.
Sample(l) ==
    /\ spc[Held] = "idle"
    /\ asserted' = l
    /\ spc' = [spc EXCEPT ![Held] = IF l /\ (~asserted \/ ~latch) THEN "fire" ELSE "idle"]
    /\ UNCHANGED <<lv, ov, wv, cv, sarm, steps, rv, tv, fv>>

------------------------------------------------------------------------------
\* The release.

\* Without "permit", no writer is under way while an armed latch is released.
Drained == latch /\ "permit" \notin Fine => \A c \in Writers : pc[c] = "idle"

Sign ==
    /\ latch /\ arming \notin signed
    /\ signed' = signed \cup {arming}
    /\ UNCHANGED <<lv, ov, wv, cv, sv, asserted, used, rpc, rarm, rlive, clr, tv, fv>>

\* Anyone may present a warrant for any arming; one that does not verify, or
\* was used, changes nothing.
Present(a) ==
    /\ rpc = "idle"
    /\ \/ a \in signed /\ a \notin used
       \/ Mutant = "release-unsigned"
    /\ used' = used \cup {a}
    /\ rpc' = "verified" /\ rarm' = a
    /\ UNCHANGED <<lv, ov, wv, cv, sv, asserted, signed, rlive, clr, tv, fv>>

Stamp ==
    /\ rpc = "verified" /\ Drained
    /\ rpc' = "stamped"
    /\ rlive' = live
    /\ live' = (Mutant = "clear-keeps-command" /\ live)
    /\ UNCHANGED <<lv, ov, wv, cmd, sv, asserted, signed, used, rarm, clr, tv, fv>>

\* The compare-and-swap of the latch word, and what follows it.
Clear ==
    /\ rpc = "stamped"
    /\ LET match  == latch /\ (arming = rarm \/ Mutant = "release-any-arming")
           blocks == asserted /\ Mutant # "release-past-held"
           clears == match /\ ~blocks
       IN /\ (match /\ blocks) => arming < MaxArm
          /\ clears => Drained
          /\ latch' = (latch /\ ~clears)
          /\ arming' = IF match /\ blocks THEN arming + 1 ELSE arming
          /\ done' = (done /\ ~clears)
          /\ clr' = IF clears THEN rarm ELSE clr
          /\ live' = IF clears THEN live ELSE live \/ rlive
          /\ hold' = (hold /\ ~(clears /\ ~wait /\ enf /\ ctl))
    /\ rpc' = "idle" /\ rarm' = 0 /\ rlive' = FALSE
    /\ UNCHANGED <<since, ov, wv, cmd, sv, asserted, signed, used, tv, fly, cut, wait, owed>>

------------------------------------------------------------------------------
\* The loops and the hardware watchdog.

Lose ==
    /\ \/ enf /\ enf' = FALSE /\ UNCHANGED ctl
       \/ ctl /\ ctl' = FALSE /\ UNCHANGED enf
    /\ UNCHANGED <<lv, ov, wv, cv, sv, asserted, rv, age, wdt, ranStale, lag, off, fv>>

\* One period: the enforcement loop publishes its verdict, each live loop
\* re-applies the gate to what runs (motor_recap), and the timer tick feeds
\* the watchdog only if both heartbeats moved, or while the drone flies: a lost
\* loop in the air holds the wheels and lands it instead (liveness::act).
Tick ==
    /\ age' = IF enf THEN 0 ELSE Min(age + 1, FreshMax + 1)
    /\ wdt' = IF (enf /\ ctl) \/ (fly /\ Mutant # "reset-in-flight") \/ Mutant = "wdt-fed-by-tick"
             THEN 0 ELSE wdt + 1
    /\ off' = (wdt' > WdtLimit)
    /\ hold' = (hold \/ (fly /\ ~(enf /\ ctl)))
    /\ fly' = (fly /\ ~off' /\ ~(Mutant = "landing-clock" /\ wait))
    /\ cut' = IF fly /\ ~fly' THEN "other" ELSE cut
    /\ LET zero == off' \/ hold' \/ ((enf \/ ctl) /\ (latch \/ ~Fresh'))
       IN /\ out' = [w \in Wheels |-> out[w] /\ ~zero]
          /\ operm' = [w \in Wheels |-> IF zero THEN 0 ELSE operm[w]]
    /\ ranStale' = (ctl /\ age' > FreshMax /\ \E w \in Wheels : out'[w])
    /\ lag' = IF ~(enf /\ ctl) /\ \E w \in Wheels : out'[w] THEN Min(lag + 1, WdtLimit + 1) ELSE 0
    /\ UNCHANGED <<lv, wv, cv, sv, asserted, rv, enf, ctl, wait, owed>>

------------------------------------------------------------------------------

Next ==
    /\ ~off
    /\ \/ \E c \in Writers :
            \/ \E w \in Wheels : Grant(c, w) \/ Take(c, w)
            \/ Publish(c) \/ Check(c) \/ Write(c) \/ Recheck(c)
       \/ \E s \in Sources : Latch(s) \/ Unstamp(s) \/ StopWheel(s)
       \/ \E l \in BOOLEAN : Sample(l)
       \/ Sign \/ Stamp \/ Clear
       \/ Landed \/ Arm \/ Disarm
       \/ \E a \in 1..MaxArm : Present(a)
       \/ Lose \/ Tick

Spec == Init /\ [][Next]_vars

InFlight(w) == \E c \in Writers : pc[c] = "wrote" /\ tgt[c] = w
Stopping    == \E s \in Sources : spc[s] \in {"stamp", "w1", "w2"}

NoPowerAfterStop == latch /\ done => \A w \in Wheels : out[w] => InFlight(w)

PermitDead == ~latch /\ ~Stopping => \A w \in Wheels : out[w] => operm[w] = arming

ClearNeedsWarrant == ~latch /\ arming > 0 => clr = arming /\ clr \in signed /\ clr \in used

HeldRelatches == asserted /\ spc[Held] = "idle" => latch

VerdictFailsClosed == ~ranStale

LossEndsInStop == lag <= WdtLimit

StopBounded == \A s \in Sources : steps[s] <= StopMax

OnlyPersonCuts == cut # "other"

LatchCuts == latch => ~fly

GroundHeld == wait => \A w \in Wheels : ~out[w]

StopKept == owed => wait \/ latch

=============================================================================
