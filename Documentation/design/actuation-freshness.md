# Freshness at actuation

An effect that moves something is computed from samples: a range, an attitude,
a wheel speed. If the sensor behind a sample stalled, was reset, or the sample
sat in a queue, the command is computed from a world that no longer exists. The
write-ahead gate (`crates/core/actuation/src/effect_gate.rs`, Kconfig
`EFFECT_WRITE_AHEAD`) already decides whether an effect may reach its device.
This design lets it also refuse an effect whose cited samples are too old, or
come from a sensor that has been re-initialised since.

**What this checks, and what it does not.** It checks freshness: when the kernel
published each cited sample, and for which generation of the device. It does not
check that the command was computed from those samples. The issuer says what it
cites; a task that cites a fresh sample and computes from another is not caught.
Receipts and docs say "freshness", never "provenance of the computation".

Kconfig `EFFECT_FRESHNESS` (default n, depends on `EFFECT_WRITE_AHEAD`); kernel
cargo feature `effect-freshness`. Phase 1 (this change) is the stamp, the pure
check, the topology row and the symbol. Phase 2 wires the gate and the IDL op.

## Decisions to review

| # | Decision | Alternative not taken |
|---|----------|-----------------------|
| 1 | The authoritative stamp lives in a kernel-private side array, not in the slot header. | A stamp in the slot header (16 bytes per slot). |
| 2 | A citation is a reference (stream, sequence number) the kernel resolves, never a stamp the issuer copies. | The issuer passes the triple. |
| 3 | The bound is on the actuator's `[device.NAME]` row (`max_age_us`), not per sensor. | A bound per input class, on the sensor row. |
| 4 | Uncited effects pass unless the row says `cite = "required"`. | Refuse every uncited effect on a bounded device. |
| 5 | With the clock not running, a non-Safe effect that cites a sample is refused; a Safe effect passes. | Treat "unknown" as fresh. |
| 6 | The age is counted from the kernel's write, so it is a lower bound on the true age. | Trust the producer's `acq_ns`. |
| 7 | `Verdict::Fresh` carries the age (the spec'd shape had none) so a receipt can report it on admission too. | `Fresh` with no payload. |

## The stamp

```text
Stamp { gen: u32, seq: u32, ts_ns: u64 }     16 bytes
```

* `gen`: the device generation at the write. Never 0. A per-device counter
  (`GenCounter`) that starts at 1 and moves whenever the kernel re-initialises
  the device: a rebind, a reset, a driver restart by the component manager. It
  lives with the device's record in the kernel, one word per device.
* `seq`: the stream's sequence number of the sample (the `seq` the slot header
  already carries; it wraps with the `u32`).
* `ts_ns`: the kernel's monotonic clock at the write. `0` is "the clock was not
  running" (the timebase before it is calibrated).

The producer's own `acq_ns` (when the device says it acquired the sample) stays
in the slot header and is unchanged. It is the producer's word, and the stamp is
the kernel's.

### Where it lives: a kernel-private side array

Phase 1 puts no stamp in the slot. The reason is the trust boundary in
`crates/core/rings/src/region/bytes.rs`: a consumer maps the ring read-write
(it must store its tail), so any byte of a slot is the consumer's to rewrite,
and the consumer is, in the case that matters, the task that issues the effect.
A stamp in the slot would let it cite a fresh time for a stale sample.

So the stamp is kept in a `StampBook<K>` (`crates/core/rings/src/stamp.rs`):
`K` entries (the stream's slot count, a power of two), entry `seq % K`, held in
kernel memory the ring's mappers never see. The slot header, and with it the
ring layout, is unchanged: there is no layout version to bump and a ring-3
consumer built before the feature reads the same ring. Each entry is two words,
`gen << 32 | seq` and `ts_ns`, so a book costs 16 bytes per slot of a stamped
stream, in the kernel's RAM, only when `EFFECT_FRESHNESS` is on.

Write (`BytesProducer::push_stamped`): after the slot is filled and before the
head store that publishes it, the producer records the stamp. An item dropped
for a full ring is not stamped and consumes its `seq`, so a cited sequence
number that was dropped resolves to nothing. The write order is
meta-to-zero, release fence, time, meta (release): a reader (the gate, on
another CPU) reads meta (acquire), the time, a fence, meta again, and takes the
stamp only if both reads of meta are equal and the sequence is the one it asked
for. Anything else (an entry the next lap took, a torn read, a stream with no
book) is "unresolved".

An unresolved citation is a stale one, for the gate: it is reported as
`Stale { age: u64::MAX }`. A consumer that is slower than the ring is lapped
learns that by a refusal, not by a stale sample passing.

### Which streams are stamped

Streams whose producer side is kernel code: a kernel driver, and the kernel's
republication of what a ring-3 or Linux driver hands it. See "Ring-3 and Linux
drivers". A ring that a ring-3 task produces into directly, with no kernel
entry, is not stamped (a syscall for authority and sleeping only; data moves
without one), and its samples cannot be cited: they resolve to nothing.

The typed in-kernel `Queue` and `Log` (`crates/core/rings/src/queue.rs`,
`log.rs`) are not stamped in phase 1: nothing cites them. They take the same
`StampBook` if a kernel producer of sensor data ever uses one.

## How an effect cites samples

The effect interface gets an optional field; no new capability, syscall number
or verdict (D0).

```text
Cite  { stream: u16, _pad: u16, seq: u32 }     8 bytes
```

* `stream`: an index into the caller's table of streams it holds the capability
  for (`Cap<Shm>`; holding it is already the authority to read the stream, so
  no new authority is needed to cite it). The kernel resolves the index to the
  stream's `StampBook` and its device.
* `seq`: the sample's sequence number, which the consumer read from the slot.

The IDL motor ops (`speed`, `drive`, `direction`) and the payload and ESC ops
gain an optional trailing `cites: [Cite; 4]` with a count in a reserved byte:
at most 4 samples per effect, 0 meaning none. In `effect_gate`, `Timing`
(the optional extras `issue` already takes: deadline, placement, commit time)
gains `cites: &[Cite]`; `Timing::NONE` has none, so no effect that does not
cite changes. Those two edits are phase 2 and wait for the R1 front's change to
`effect_gate.rs` to land.

## The row

A `[device.NAME]` row of CAPS.TOML (format 7, with `safe_state`, `commit_ns`,
`compensate`) gains two keys:

```toml
[device.motor.0]
match = "dt:azos,motor"
max_age_us = 50000      # oldest a cited sample may be, in microseconds
cite = "required"       # optional; "optional" is the default
```

* `max_age_us = N`: N > 0, a `u64`; `0` is refused (it would read as "none" and
  mean "always stale"). The bound applies to every non-Safe effect on this
  device, whatever it cites. No key means no check at all, whatever is cited.
* `cite = "required"`: a non-Safe effect that cites nothing is refused.
  Without `max_age_us` the row is refused at admission (a citation against no
  bound). A device the bus never binds (`admit = false`) declares neither.

Without `EFFECT_FRESHNESS` the parser treats both keys as an unknown field and
refuses the file: a bound the build does not hold would be one nothing enforces,
so the operator is told at parse time. Before format 7 they are refused with
`FieldNeedsFormat`, like the rest of the failure contract.

The bound sits on the actuator, not the sensor, because an effect is what the
gate sees and a device row is what it already reads for `commit_ns`. The cost is
one bound for every sensor a motor cites; a per-input-class bound
(`sample_max_age_us` on the sensor's row, the effective bound the smaller of the
two) is the extension if one bound proves too coarse, and is not built.

The unit is microseconds in the row and nanoseconds in the check
(`Bound::from_row` multiplies, saturating).

### What an uncited effect does

`check` on no citation answers `Fresh { age: 0 }` (vacuous); whether an uncited
effect is allowed is the row's: it passes by default (`cite` optional, so a
row can be adopted before every issuer cites) and is refused with `Uncited`
under `cite = "required"`. A Safe effect passes either way.

## The gate check (phase 2 wiring point)

In `effect_gate::issue`, for a `Class::Reversible` effect, after the provenance
and envelope checks and before the record is committed and before the deadline
admission: the same place a deadline refusal leaves from, so a refused effect
leaves its refusal receipt and nothing on the recorder's queue, and the device
op is not issued.

```text
let bound = device_row(e).freshness();             // Bound::from_row(max_age_us, cite)
for each cite in timing.cites:
    stamp  = stream(caller, cite.stream).book.lookup(cite.seq)   // None => stale, age MAX
    gen    = stream.device.gen.current()
    v      = v.worst(judge_one(stamp, now, bound.max_age_ns, gen))
```

`Bound::admit(class, cited, now, gen)` is the entry point for one device's
citations; citations of several devices fold `judge_one` with `Verdict::worst`,
each with its own device's generation. A changed generation outranks a stale age
in the verdict, because it names the cause.

The refusal is a decision record with a receipt (a new `Rule` variant,
`EffectStale`, the numbers `[age_ns, bound_ns, stream]`, or `GenChanged`'s
`[cited_gen, current_gen, stream]`): new Rule variants are allowed by D0. An
admitted effect's receipt carries the oldest cited age, for the audit.

## Cost per check

Per cited sample: the capability-table lookup the stream needs anyway, one index
mask, two acquire loads of the entry's words and one of the time (three loads
and a fence on the read side), one load of the device's generation, one
compare, one saturating subtract and one compare. About fifteen instructions
with no lock, no store and no syscall. At most 4 samples per effect. For an
effect on a device whose row declares no bound: one load of the row's bound and
a branch.

Per published sample (stream side): one kernel clock read, which a kernel
producer takes anyway for `acq_ns`, and three stores to the book (zero, time,
meta) plus one release fence, ahead of the publish. On a weakly ordered ISA
(riscv64, aarch64) the fence is one instruction; on x86_64 it costs nothing.
Both costs are paid only in a build with `EFFECT_FRESHNESS`, and only on a
stamped stream.

## Safe effects

A Safe effect (stop, brake, coast: `Class::Safe`) is NEVER refused for
staleness, for a reset sensor, for a missing citation or for a clock that is not
running, because a task entitled to drive must always be able to stop, and
stopping on stale data is exactly what staleness asks for. `Bound::admit`
returns before it looks at the verdict for a Safe effect. The age is still
measured, and the receipt may carry it.

## The clock

Time is the monotonic clock in nanoseconds (never the wall clock, which steps).
`0` is the reading of a clock that is not running.

* A stamp with `ts_ns == 0`, or a `now` of 0, has no age: the verdict is
  `Stale { age: u64::MAX }`. A non-Safe effect that cites is refused (fail
  closed); a Safe effect passes.
* A stamp from a moment after `now` (two CPUs' clocks a few nanoseconds apart)
  has age 0: the subtraction saturates and never wraps into a huge age.
* A bound exactly equal to the age is fresh (the bound is inclusive).
* An effect that cites nothing has no clock dependence.

## Ring-3 and Linux drivers

The stamp is applied at the kernel's queue boundary, which for a ring-3 or Linux
driver is where the kernel takes the sample from the driver (the driver's reply
to the `Sensor` interface, the Linux bridge's delivery) and publishes it into
the stream. The driver's own timestamp is not the stamp.

What that means, stated plainly: the age is counted from the moment the kernel
accepted the sample, so it is a lower bound on the true age. A driver that held a
sample for 30 ms before handing it over makes it 30 ms older than it reads. The
row's `max_age_us` is therefore the bound on the kernel's age; a row for a
ring-3-driven sensor budgets the driver's worst-case hand-over delay inside it.
A ring that a ring-3 driver writes directly into the consumer's mapping is not a
stamped stream and cannot be cited.

The device generation moves with the kernel's view of the device: a ring-3
driver that restarts, or a Linux driver whose device the bridge re-probes, bumps
it, so samples from before the restart are refused even though the driver's own
state reset invisibly.

## Kconfig and tests

`EFFECT_FRESHNESS` (default n, no preset turns it on: no preset has a user for
it until the gate calls the check). Off: `freshness.rs`, `stamp.rs` and
`push_stamped` are not compiled, and a topology naming `max_age_us` or `cite` is
refused.

| What | Test | Canary |
|------|------|--------|
| the bound, inclusive; the refusal and its age | `a_sample_older_than_the_bound_is_stale_and_one_exactly_at_it_is_not`, `a_non_safe_effect_citing_a_stale_sample_is_refused_with_its_age` | `freshness-age-canary` |
| a reset device | `a_sample_of_an_older_generation_is_refused_however_young`, `a_non_safe_effect_citing_a_reset_sensor_is_refused` | `freshness-gen-canary` |
| clock not running, empty and many citations, saturation, Safe class, no bound | `freshness_tests` (actuation-tests) | |
| the stamp is the kernel's, written before publish | `rings-tests` `stamp` | |
| a lapped entry resolves to nothing | `a_lapped_sample_has_no_stamp` | `canary-stamp-no-seq-check` |
| a dropped sample is not stamped | `a_dropped_sample_has_no_stamp` | `canary-stamp-dropped` |
| the row's keys, their refusals and round trip | `topo_rows` (topology-tests) | `freshness-off-accepts-canary`, `freshness-zero-canary`, `freshness-cite-unbound-canary`, `freshness-emit-canary` |

## Not in phase 1

* The call from `effect_gate::issue`, the `cites` field of `Timing` and of the
  IDL ops, the `EffectStale` rule: phase 2, after the R1 change to
  `effect_gate.rs` lands.
* A kernel sensor producer that calls `push_stamped` and the device registry's
  `GenCounter`: the first stamped stream is phase 2's. Nothing in the kernel
  publishes a sensor stream through `BytesProducer` today; the only in-kernel
  `BytesProducer` is the NIC queue, which is not a sensor.
* A QEMU row (an effect refused for a stale or reset sample): waits for the
  wiring and for the testing week.
* An ordering canary for "stamp before publish": the order is structural (the
  stamp is recorded inside the producer's publish, before the head store), and a
  single-threaded host test cannot observe it going wrong.
