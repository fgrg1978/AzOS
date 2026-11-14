# Effect leases

A non-Safe effect capability ("motor 3 velocity") can be a lease: it holds
only while its holder keeps commanding. The lease names a renewal period and a
Safe fallback (brake, hold or coast) in the signed topology row. If the holder
misses a renewal, or the deadline its last call carried passes with no newer
command, the effect gate drives the fallback itself and writes a receipt. No
task runs to do it, and a holder that has hung, died or lost its link cannot
leave a device running on its last command.

This note is phase 1: the pure core (`crates/core/actuation/src/lease.rs`,
Kconfig `EFFECT_LEASES`, `EFFECT_LEASE_MAX`), the topology row keys and their
admission, and this design. The wiring into `effect_gate.rs` is phase 2, after
the deadline-chain front lands in that file.

## Summary

- A lease is armed by the first admitted command of a (holder, kind, subject)
  whose `[device.*]` row declares `lease_period_us`.
- Any admitted command of the same key renews it. There is no renew op.
- The timer ISR's tick checks one cached minimum deadline per tick and scans
  the table only when it is reached. Lateness is at most one tick plus the
  fallback's own drive time.
- The fallback runs through the existing Safe path: never refused, no lock,
  callable from the ISR. One `Rule::SafeState` record with cause "lease".
- A coast fallback on a gravity-loaded axis is refused when the topology is
  admitted, with an `AdmissionError` and a decision record.

## State and where it lives

Source: `crates/core/actuation/src/lease.rs`.

One slot per live lease, in a fixed table of `EFFECT_LEASE_MAX` slots (a static
in the kernel image, no allocation). The key is the capability holder, the
effect kind and the subject (the wheel, the channel). A slot holds:

| Field | Meaning |
|-------|---------|
| `state` | `generation << 2 \| FREE / ARMED / BUSY` in one atomic word |
| `holder` | the holding task or capability id the receipt names |
| `kind`, `subject` | the effect the lease covers |
| `period` | renewal period in timer ticks (from `lease_period_us`) |
| `deadline` | absolute tick after which the lease has expired; 0: not yet stamped |
| `last_seq` | sequence number of the last admitted command |
| `fallback` | the Safe op code to drive (the topology's `fallback`, as the kind's driver numbers it) |

The state is not in the capability slot (`crates/core/caps/src/cap.rs`). A
capability caveat is checked when the capability is used, by the user; a lease
must fire when nobody uses it. The table is the one place the kernel looks at
without a caller. The capability's identity (holder) is in the key, so a
revocation of the capability expires its leases (see Revocation).

The slot is generation-safe, as the watch table of `safe_state.rs` is: the
generation moves on every free, so a handle kept by a gate call that was slow
(or a late renewal after the lease fired) finds a different state and is
refused instead of resurrecting or clobbering a newer lease in the same slot.

## Renewal

A renewal is any admitted command of the key, Safe or not. The gate already
sees every one of them and already reads the clock, so a renewal costs one
compare-and-swap, two relaxed stores and a release store, and no new interface:
a holder that wants to keep a velocity simply sends it again, which is what a
control loop does anyway.

An explicit renew op was rejected: it would be a new op on the Motor (and every
other) interface, a new capability check, a new IDL contract per kind, and a
second way to be alive that does not prove the holder can still command. A
holder that is alive but wants to hold a value sends that value.

A renewal sets `deadline = min(now + period, call_deadline)`, where
`call_deadline` is the absolute deadline the command carried (the deadline
chain), when it carried one. The lease therefore also expires "when the deadline
its call carried runs out with no new command". All arithmetic saturates: a
period too large to matter, or a clock near its limit, gives a deadline that is
never reached, never a wrapped small one.

A renewal of a lease that has already fired finds a different generation and is
told so (`Expired`). The gate then re-arms by the next admitted command (see
After a fire).

The expiry condition is `now > deadline`, as in `safe_state`: at exactly
`armed + period` the lease holds, one tick later it has expired.

## Expiry detection: a sweep at the timer tick

Two designs:

1. **A timer per lease.** Programs the hardware timer or a timer-heap entry at
   each deadline. A renewal then has to move the entry: a heap operation (a
   lock, or a lock-free heap) on every command, on the hot path, and the timer
   heap is the scheduler's, which a stalled scheduler takes down with the
   thing it is watching.
2. **A sweep at the timer interrupt's tick** (chosen). The timer interrupt
   already runs every tick on each hart that takes it (`watchdog::tick`).

Cost per tick, with the table's cached minimum deadline `next_due`: one relaxed
load and one compare when nothing is due, independent of `EFFECT_LEASE_MAX`.
When `now > next_due` the sweep scans the table (`EFFECT_LEASE_MAX` slots, one
load each, default 16), fires what has expired, stamps leases armed before the
clock was set, and recomputes `next_due` with a compare-and-swap that loses to a
concurrent arm (so the hint is only ever too early, never too late). A renewal
never touches `next_due`: a hint that is too early costs one scan, which finds
nothing due and raises it.

Lateness: the fallback fires at the first tick after the deadline, so at most
one tick period late (1 / SCHED_HZ, 1 to 10 ms) plus the time to drive the
fallback. The system watchdog's pass (`safe_state::sweep`, 500 ms) is not used:
a lease period is a control period, tens of milliseconds, and the watchdog
pass is a task. A board whose period is shorter than its tick period gets a
refusal at admission only if the signing tool is told the tick (not in phase 1);
the lateness bound is documented, and `lease_period_us` below one tick period
simply fires at the first tick after expiry.

If several harts take the tick, each may run the sweep: a lease is claimed by
one compare-and-swap, so exactly one hart fires it and exactly one receipt is
written, as for the deadline watch.

## Firing the fallback

The sweep claims the slot (ARMED to BUSY), reads its key, and hands a `Fire` to
the caller's closure; then it frees the slot (generation + 1). The closure is
the gate's, and it drives the fallback through the registered kind driver
(`safe_state::register`'s safe-state function: the same function the B2 miss
uses), never through the stalled driver's lock.

Constraints, each already true of that path:

- Never refused: it does not go through `issue`'s admission (no envelope, no
  held check, no ring-full refusal). A Safe effect is the one class the gate
  never refuses, and the fallback is Safe by admission (below).
- No lock a non-Safe path holds: the table is atomics only; the driver function
  is the lock-free one the B2 path calls (`azos_robot::motor_safe_state`
  takes none and may run on any hart at any time).
- IRQ-context safe: no allocation, no sleep, no unbounded loop (one pass over
  `EFFECT_LEASE_MAX` slots). The decision record is `record_receipt`, which the
  tick path already uses for the watchdog's miss.

If the kind has no driver registered or the driver says no, the receipt is a
refusal (verdict refuse, as B2 does) and the device stays as it was: the lease
cannot make a device safe that the kernel has no way to drive.

## The receipt

One `Rule::SafeState` record (the rule is "a device was driven into its safe
state"; no new rule, and `why` already prints it). Subject: `kind << 16 |
subject`, as the B2 miss. Numbers: the state change (commanded to safe), the
holder, and `cause << 56 | last_seq << 24 | fallback`, with a new cause code
`CAUSE_LEASE`. The expiry time and the deadline that was missed are the
record's own timestamp and the lease's `deadline`. Text form: "lease expired at
t, last command seq n, fallback=brake". The cause says why it fired:

- `period`: no command within the renewal period,
- `call`: the deadline the last command carried passed first,
- `revoke`: the holder's capability was revoked.

## Row syntax and admission

Lease keys sit on the `[device.NAME]` row (CAPS.TOML format 7, with
`safe_state` and `commit_ns`), next to the device's other failure contract:

```toml
[device.motor.3]
match = "platform:motor3"
safe_state = "coast"
lease_period_us = 20000
fallback = "brake"        # brake | hold | coast
axis = "gravity"          # linear | rotary | gravity
```

- `lease_period_us` is a positive integer (microseconds). Absent: the device
  has no lease and nothing changes.
- `fallback` names a Safe-class op, one of the three words. Any other word (a
  forward, a speed) is `UnknownEnumValue`: a fallback is never an op that
  moves the device away from safe.
- `axis` says what the axis is loaded by: `linear`, `rotary` or `gravity`
  (a vertical axis, a lift, an arm joint: it moves when the drive lets go).
- `safe_state` (B2) and `fallback` are different keys on purpose: a deadline
  miss and a silent holder are different events and a board may want different
  answers (a wheel stalled on a deadline coasts; a wheel whose commander died
  brakes).

Refusals, all at the topology's admission (`Topology::push_device`, so the
signing tool and the boot refuse the same file):

| Condition | Error |
|-----------|-------|
| `fallback = "coast"` on `axis = "gravity"` | `AdmissionError::Lease(LeaseRefusal::CoastOnGravity)` |
| `lease_period_us` without `fallback` or without `axis` | `LeaseRefusal::Incomplete` |
| `fallback` or `axis` without `lease_period_us` | `LeaseRefusal::NoPeriod` |
| `lease_period_us = 0` or not an integer | `BadValue` |
| a lease on a row with `admit = false` | `BadDevice` (never commanded) |

Coast is refused for a gravity axis because letting go drops the load: the
fallback must hold it (brake or hold). There is no default axis: a row that
declares a lease says what it moves. The refusal leaves a decision record
(`boot_admission::lease_receipt`: `Rule::DeviceAdmission`, refuse, bus 5 (a
topology device row), the row as subject, the reason as `why`), written by
`kernel/src/boot/topology.rs` next to the neverallow record before it halts.

## E-stop latch

A latched e-stop already stopped the machine (the halt rule: brake and coast
pass, other motion is refused). A lease that expires under the latch fires
nothing new: the sweep still claims and frees the slot, writes no drive, and
writes one receipt marked "latched", so the table does not hold a dead lease.
After the release the holder's next admitted command arms a fresh lease. A
latch is itself never delayed by a lease: the sweep takes no lock the latch
sequence takes.

## Revocation

A lease is bound to its holder's capability. Revoking the capability
(`Rule::CapRevoke`) expires its leases at once with cause `revoke`: the fallback
fires without waiting for the clock (`lease::revoke(holder)`). The same call is
the only way a lease with an unset clock expires: while the clock has no
value the sweep fires nothing by time (a lease armed then is stamped at the
first sweep that has a clock), but revocation never needs one.

## Deadline chain

The deadline a call carries (the deadline chain front, R1) is an input of the
renewal: the lease deadline is the earlier of `now + period` and the call's. A
chain that is already late when the command is admitted is refused before the
lease sees it (`Why::Deadline`), so it neither arms nor renews. A call with no
deadline leaves the period alone.

## After a fire

The slot is freed. The device is not held (no `HELD_SINCE`): a missed renewal
is a liveness event of the holder, not a fault of the device, so the operator's
signed warrant (B2's release) is not needed. The next admitted command of the
same key arms a new lease. A holder that wants the device to stay stopped after
a missed renewal has the B2 hold for that. This is a design choice to review:
the alternative (hold after a fire) is a one-line addition in the gate and
trades availability for a stricter guarantee.

## Phase-2 wiring points in `effect_gate.rs`

1. `issue`, `Class::Reversible` arm, after the `held` check and the deadline
   admission and before the watch is armed: look up the key's row lease; if it
   has one, `lease::arm` (first command) or `lease::renew` with the call's
   deadline. A full table refuses with a new `Why::NoLease` in the style of
   `Why::NoWatch` (fail closed: an effect that cannot be leased is not issued).
   Cancelled with the watch if the record cannot be committed. The lookup is
   `lease::touch` (find, then renew or arm): a scan of at most
   `EFFECT_LEASE_MAX` slots; if that measures badly the handle moves into the
   holder's per-kind state.
2. `issue`, `Class::Safe` arm: renew only (a stop never arms, never refuses).
3. `sys_wdt`/timer tick: the sweep call, `lease::expire_check(now, |fire|
   ...)`, whose closure drives `safe_state`'s driver and writes the receipt.
4. The capability revoke path: `lease::revoke(holder, ...)`.
5. `Timing` gains the lease's period and fallback op (resolved by the host from
   the `[device.*]` row, as `safe_op` is).

The feature `effect-leases` (Kconfig `EFFECT_LEASES`, default `n` until phase 2,
and it needs `EFFECT_WRITE_AHEAD`) gates the module and every wiring point; with
it off the gate is the one it is today. A preset that wants it later turns it on
with `default y if <preset>` and says why in the symbol's help.

With it off the row keys are refused, not ignored: the parser answers
`ParseError::LeaseKeysOff` to `lease_period_us`, `fallback` and `axis`, so a
topology that asks for a lease never boots on a kernel that would not enforce
it. (The alternative, parse and ignore, was rejected: a safety row that is
silently inert is worse than one that does not load.) A board's tooling builds
its topology with the same feature as its kernel.
