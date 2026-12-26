# Re-derivable decisions

> **Status:** draft
>
> **Supersedes:** none
> **Superseded by:** none

## Summary

Every admission or refusal the kernel records is meant to be a pure function of
inputs that are themselves in the record or in the log around it: the row, the
capability state, the budgets, the cited numbers and the clock. A host tool
(`tools/forensic/decision_replay`) reads the decision log, recomputes each
decision with the same functions the kernel site calls, and reports for each
record whether it matches, contradicts the rule, or lacks an input and which.
A receipt can also state its slack: the smallest change in one input that would
have flipped the outcome. An auditor can then check a device's refusal history
without trusting the device.

The first phase covers the decision sites whose records already carry every
number they compare, adds the slack to the record behind Kconfig
`DECISION_SLACK`, and lists, per remaining site, the inputs the record lacks.

Source: `crates/core/decision/src/rederive.rs`, `crates/core/decision/src/slack.rs`,
`tools/forensic/decision_replay/src/lib.rs`.

## Motivation

`why` explains a decision to the person at the console. It cannot convince a
third party that the kernel applied the rule it names: the record is the
kernel's own statement. A record that can be recomputed from its own numbers
turns it into a claim that can be checked, and a record that cannot be
recomputed is at least named as such, with the missing input. Without this, a
refusal history is trusted or ignored, never audited.

The slack answers the question a refusal leaves: how far from admission it was.
"Refused: 2096 B over the Domain's kernel-memory quota" is both an explanation
and a check, because the margin is recomputable from the same numbers.

Source: `crates/core/decision/src/lib.rs` (`Record`, `RULES`),
`crates/core/decision/src/prov.rs` (`ProvenanceRecord::write_chain`).

## Detailed design

### Decision sites and their inputs

`Rule` (`crates/core/decision/src/lib.rs`) names about eighty rules, each with a
table row (`RULES`: subject and three numbers). Four families were asked about;
this table states, for each, what the decision reads, what the record holds and
what phase 1 does with it.

| Rule (site) | Decision | Inputs it reads | In the record | Missing | Phase 1 |
|---|---|---|---|---|---|
| `kmem-charge` (`azos_sched::domain::charge_with`, `azos_mm::budget::KmemBudget::charge`) | refuse when `limit != 0` and `used + bytes > limit` | `bytes`, `used`, `limit` | all three, the ledger value read before the charge, less what is lent from a kernel pool | none | full replay: `rederive::kmem_refuses` |
| `deadline-expired` (`azos_syscall::ipc_deadline::check`, `check_caps`, `sys_cap_derive`, mint) | refuse when the deadline is not 0 and at or before `now` | deadline, `now` (monotonic ns) | both, plus the clock id or handle | none; the clock reading is a parameter at every site | full replay: `rederive::expired` |
| `memory-admission` (`kernel/src/boot/topology.rs`, `Topology::memory_admission`) | refuse when `need > free` | `need`, `free`, `reserve` | all three | which writer wrote it, see below | full replay of the overcommit; the other two writers are reported as not re-derivable |
| `deadline-admission`, run time (`azos_sched::rt_receipt::record_refusal`, `rt::reserve`) | `rt_core::fits`, `density_ppm`, `levels_check`, busy, class | the ask (`runtime_us`, `period_us`, `deadline_us`, band flag), every hart's `HartLoad`, the CPU mask, the band limit, the level order | `runtime_us`, `period_us`, the budget the best hart could still give and the reason code | `deadline_us`, the band flag, the loads, the mask, the band limit | the reason `malformed` for a zero or `runtime_us > period_us`; for `no-room` and `band-cap` the invariant `runtime_us > available_us`, called `consistent`; every other reason `not re-derivable` |
| `deadline-admission`, boot (`azos_topology::boot_admission::deadline_step`) | `Topology::deadline_admission` over the signed rows | the topology, the CPU count, the level order, the core classes | placed, rows, the first row refused | the topology | `not re-derivable`; see "Boot admission" below |
| `rt-band-cap` (same) | `band_check` | the placed rows and their priorities | placed, the cap, the row | the topology | `not re-derivable` |
| `budget-grow` (`azos_sched::domain::charge_request`) | `PageBudget::charge_request`: within, grow to the ceiling, ceiling, pool | `used` before, `limit`, `ceiling`, the growth pool | pages asked, the limit after, the ceiling | `used` before the request, the growth pool; the limit is read after the growth | `consistent` on `limit <= ceiling` (admit), on stored pages in the high half of the first number (admit within the limit, past the base), or `ceiling > limit` (refuse) |
| `effect-deadline` (`azos_actuation::effect_gate::issue`) | refuse when `deadline_ns != 0` and `needed_ns > deadline_ns` | the same two numbers | both | none | `consistent`: the comparison is inline in the gate and the tool restates it; shared in phase 2 |
| `cap-denial` (`azos_caps::cap`, the resolve) | the handle's slot, generation, kind and rights against the request | the capability table at that moment | kind and reason code | the table state | `not re-derivable` |
| every other rule | per rule | per rule | the three numbers | per rule | `not re-derivable: rule not covered` |

Two properties of the records matter beyond the table.

*Identifiability.* A record is replayable only if the replay can tell which
writer wrote it. `memory-admission` has three writers: the overcommit (`[need,
free, reserve]`), the DMA-pool reservation (`[pool, free_before, 0]`) and the
structural refusals (`need` recorded as 0). The replay separates them by the
numbers (`need > free` is an overcommit; `reserve == 0` with `need <= free` is
the DMA pool; `need == 0` is structural), which works because the writers'
shapes do not overlap, not because the record says. A new writer of a rule must
keep its shape distinguishable, or the record needs a discriminator (phase 2).
`deadline-admission` is split the same way between boot and run time, by the
reason code in bits 32..40 of the third number.

*Where the clock is read.* `deadline-expired` is replayable because every site
reads the clock first and passes it to the comparison (`ipc_deadline::check`
takes `now_mono_ns`; the two syscall sites read `timebase::now()` and call
`rederive::expired`). `rt_core.rs` states the same model: its arithmetic holds
no scheduler state and takes ticks as a parameter. These two files are the
existing examples of the constraint below.

Source: `crates/core/syscall/src/ipc_deadline.rs`, `crates/core/sched-core/src/rt_core.rs`,
`crates/core/sched/src/rt_receipt.rs`, `crates/core/topology/src/memory.rs`,
`crates/core/mm/src/budget.rs`, `crates/core/actuation/src/effect_gate.rs`.

### Purity constraint

A rule function is pure when its result is a function of its arguments:

1. It reads no clock. Time is a parameter (`now_ns`), read by the caller before
   the call and recorded in the record's numbers.
2. It reads no static, atomic, per-CPU or device state. State it needs is read
   by the caller, before the decision, into arguments that the record carries.
3. It has no side effect: the record, the counter and the wake are the caller's
   to write after the decision.
4. The kernel site and the replay call the same function. A comparison written
   inline at the site and again in the tool is a mirror, and a bug common to
   both passes unnoticed.

Phase 1 applies point 4 where the comparison was inline: `KmemBudget::charge`,
the three `deadline-expired` sites and `Topology::memory_admission` now call
`azos_decision::rederive`, and the tool calls the same functions. The run-time
reservation arithmetic is already shared by construction: `rt_core.rs` is pulled
into the tool by `#[path]`, as `tests/host/sched-policy-tests` does.

A lint for points 1 and 2 is the next step: a list of rule modules
(`rederive.rs`, `rt_core.rs`, `ipc_deadline`'s pure functions) under
`tools/lint/`, failing when one names a clock reader (`timebase::now`,
`clock_now`, `ticks_to_ns` of a read) or an atomic. The list grows as sites are
moved into pure functions, and a rule not on it is not claimed re-derivable.

Source: `crates/core/decision/src/rederive.rs`.

### Log format

The replay reads the full form of the record, `ProvenanceRecord::to_bytes`:
`PROVENANCE_SIZE` (152) bytes, little-endian, records back to back, version 2
(the universal receipt's layout). It is what the decision journal and the
package installer's journal hold. The slack's fields in it:

| Offset | Field |
|---|---|
| 2 | full-form version, `PROVENANCE_VERSION` (2); `from_bytes` refuses any other (`ProvError::Version`) |
| 3 | `slack_unit` |
| 48 | `slack`, a u64 |
| 98 | `present`: bit `PRESENT_SLACK` says the writer stored a slack |

A slack is held to the recomputed one only when `PRESENT_SLACK` is set; a slack
or a unit stored without the bit, or the bit with no unit, is a mismatch. The
word form (`to_words`) is the full form's 19 words; the `Decisions` interface
sends it in three replies of seven words (`PARTS`), each later part led by the
id, and `fetch` joins them only when the ids agree.

Units (`azos_decision::slack::unit`): pages, bytes, microseconds, nanoseconds.

The slack is on the durable path only: the full form in the journal, and what
the durable sink is handed. The ring's 32-byte payload and the flight
recorder's compact receipt (20-byte payloads, `COMPACT_BASE_CODE` head,
`COMPACT_VERSION` 2) do not carry it, so a record read from either has
`PRESENT_SLACK` clear and is replayed without a stored slack to hold. The compact
receipt keeps every number whole, so the slack of a receipt is recomputed from
it; a stored copy would only repeat what the numbers already say. An
admission is never journaled, so an admission carries no stored slack; the
replay computes it.

A log produced by an older layout is refused by the version check, not read as
the current one. A later change of the full form's layout bumps
`PROVENANCE_VERSION`; the compact receipt has its own version
(`COMPACT_VERSION`, in every payload), since the full form can gain a field the
receipt does not carry without changing the receipt.

Source: `crates/core/decision/src/prov.rs` (`FULL_VERSION`, `OFF_VERSION`,
`OFF_SLACK_UNIT`, `OFF_SLACK`, `PRESENT_SLACK`, `set_slack`),
`crates/core/decision/src/lib.rs` (`Receipt::slack`, `record_slack`),
`userspace/lib/decisions/src/lib.rs` (`PARTS`, `pack_part`, `join_parts`).

### Slack

The slack of a decision is the smallest change in one named input that would
have given the other outcome, in the rule's unit. For a refusal it is how much
more the input would have had to give, for an admission how much worse it could
have been. The margin is a magnitude; the verdict gives the direction.

| Rule | Input | Refusal slack | Admission slack |
|---|---|---|---|
| `kmem-charge` | `limit` (or `bytes`) | `used + bytes - limit`, bytes | `limit - used - bytes`, none without a limit |
| `deadline-expired` | the deadline (or `now`) | `now - deadline`, ns | `deadline - now` (not recorded: an admitted call writes nothing) |
| `memory-admission` | `free` (or `need`) | `need - free`, pages | `free - need`, pages |
| `deadline-admission`, run time, `no-room` and `band-cap` | `runtime_us` | `runtime_us - available_us`, microseconds | not recorded |
| `budget-grow`, `effect-deadline`, `cap-denial`, boot admission | not in phase 1 | | |

For the run-time reservation, `available_us` is already in the record as the
low half of the third number, by design: the slack is `runtime_us` minus it.
That is the margin for a refusal for density; the other reasons have no
margin of this kind and carry none.

The slack is never an input of the verdict. The tool recomputes it from the
record's numbers and holds a stored slack to it: a slack that differs, that has
no unit, or that sits on a rule with none, is a mismatch.

Kconfig `DECISION_SLACK` (cargo feature `decision-slack`, also this crate's)
turns the storing on. Off, `Slack::of` is `Slack::NONE` at compile time and the
sites compile to the call they made without it. It is off in every preset: the
margin costs one saturating subtraction per refusal and the replay recomputes it
without the option, so no preset needs it for the tool to work.

Source: `crates/core/decision/src/slack.rs`, `crates/core/decision/Kconfig.decisions`
(`DECISION_SLACK`).

### Replay tool

`tools/forensic/decision_replay` (own workspace, like `seclog_verify`):

```
decision_replay [--strict] LOG...
```

`LOG` is a file of full-form records. For each record the tool prints one line
(`<id> <rule> <verdict>: <outcome>`) and a summary per file. Outcomes:

- `match`: every input is in the record and the recomputed verdict is the recorded one.
- `consistent (...)`: an invariant of the rule holds; the record lacks inputs for a full replay.
- `MISMATCH ...`: the record contradicts the rule, or its stored slack differs from the recomputed one.
- `not re-derivable: missing input: <what>`: the decision reads an input the record does not hold.

A recomputed slack follows the outcome as `[slack 2096B]`. Exit status: 0 with no
mismatch, 1 with a mismatch, 2 with `--strict` and a record that is not
re-derivable, 3 for a usage, read or format error (a version the tool does not
know, a partial record).

The library (`decision_replay::replay`, `replay_log`, `parse`) is what
`tests/host/decision-replay-tests` drives. The tests run a committed fixture log,
mutate each kind of record and require a mismatch, require a record that lacks
an input to say so, and read records back from the real journal.

Source: `tools/forensic/decision_replay`, `tests/host/decision-replay-tests`.

### Boot admission

The boot deadline and band admissions are functions of the signed topology, not
of the record. The records they write are produced by
`azos_topology::boot_admission::deadline_step`, whose `receipts()` yield the
exact records in order, and the host dry boot (`tools/gate/azos_sim`) runs that
function on a topology. The replay of such a record is to run it on the signed
topology of the boot and compare receipts. Phase 1 reports these records as not
re-derivable and names the topology as the input; wiring the comparison needs
the topology to be bound to the log (its hash in the record or beside it).

Source: `crates/core/topology/src/boot_admission.rs`.

### Failure modes

A log that does not decode (a version byte the tool does not know, a trailing
partial record) is refused whole: the tool reports the record's index and exits
3. It never skips a record. A rule the tool does not cover is reported as such,
never as a match.

Source: `tools/forensic/decision_replay/src/main.rs`.

## Phase 2

- Effect gate: `effect_gate.rs` decides `effect-deadline` with an inline
  comparison and its other refusals (`Why`: queue full, held in the safe state,
  provenance, envelope) from state. Plan: move the comparison to `azos_decision::rederive`
  (`needed_ns > deadline_ns` with `deadline_ns != 0`) and have the gate call it;
  for the state-dependent refusals, put the numbers the decision read (the
  queue depth against the limit, the device's held flag, the meet of the
  labels) into the record's numbers, so each is a comparison over its own
  record. Not done now: the gate is being changed by another front.
- Run-time reservation: carry the missing inputs. Either a second record
  (`rt-ask`: `deadline_us`, the band flag, the band limit, the CPU mask) or a
  second form of the first number set, plus the per-hart `HartLoad`s the decision
  saw. With them the tool replays `rt_core::first_fit_by` instead of checking an
  invariant.
- A discriminator for the rules with more than one writer (`memory-admission`,
  `deadline-admission`), so the replay does not infer the writer from the
  numbers.
- Boot admission: bind the signed topology's hash to the log and replay
  `deadline_step` and `memory_admission` on it.
- Capability state: `cap-denial` and the warrant rules need the table. The
  derive and revoke records already form a chain (`cap_slot`, `parent_cap`); a
  replay of a denial walks that chain to the state the handle had.
- Budgets with a growth pool (`budget-grow`): record `used` before the request
  and the pool's free pages, then replay `PageBudget::charge_request`.
- An input mode that reads compact receipts (`ProvenanceRecord::from_compact`;
  version 2 keeps every number whole), so a log recovered from the medium after
  a reset can be replayed, its slack recomputed.
- Signed refusal proofs: a refusal's full record, with its inputs, signed by
  the device's attestation key and chained as the security log is
  (`azos_seclog`), so an auditor needs neither the device nor its honesty at
  the time of the audit.
- An export path for the journal (a `why` command writing the full form), so the
  tool has a log without the package installer's journal.
- The lint for the purity constraint.

## Drawbacks

The slack's eight bytes and its unit are in every record of the version 2
layout, in the journal, in the admin region's rows and in the `get` exchange,
whether or not `DECISION_SLACK` is on.
The slack is not on the ring or the flight recorder, so the receipts an auditor
most often holds after a reset do not carry it; the tool recomputes it where the
numbers allow.
A rule that is only `consistent` gives the auditor an invariant, not a proof:
the replay cannot catch a refusal the numbers do not contradict.

Moving a comparison into `azos_decision::rederive` puts the decision of other
crates behind this one's version; the functions are small and constant, and the
sites already depended on the crate for the record.

Source: `crates/core/decision/src/prov.rs`, `crates/core/decision/src/rederive.rs`.

## Rationale and alternatives

*A copy of each rule in the tool.* Rejected: a bug common to the site and its
copy passes. Calling the functions the sites call is the check.

*Putting the slack in a field already in the record.* `node_id` and
`session_id` are written by `azos_rpc`'s journal, and the 128-bit capability
words are reserved for a raw slot, so none is free; the slack has a field of its
own in the version 2 layout.

*Slack computed by the tool only.* Possible, and phase 1 does it too. The
stored slack is what a device states about its own refusal, and the check that
the stored and recomputed values agree is what makes it a statement that can be
wrong.

*Recording every input of every decision.* A record per decision with its full
inputs is the strongest form; it costs ring and flight-recorder space on the
hot paths. Phase 1 keeps the existing records and states, rule by rule, what is
missing, so the cost is paid where an audit needs it.

Source: `userspace/lib/decisions/src/lib.rs`.

## Interaction with other subsystems

The record substrate (`azos_records`) and the decision ring are unchanged. The
`Decisions` interface carries the nineteen words in three parts, and the admin
region's rows are `PROVENANCE_SIZE` bytes (`kernel/src/boot/inspect_views.rs`,
`decisd`). The package installer's journal files, which hold the full form, are
written under the new version byte, and `tools/dev/perfetto_export.py` reads the
new layout.
The records front's changes to the record format, when they land, rebase over
the three bytes named in the table above.

Source: `crates/core/records/src/lib.rs`, `crates/core/pkg/src/receipt.rs`.

## Configuration

| Symbol | Effect | Default |
|---|---|---|
| `DECISION_SLACK` | refusal sites store their slack in the full form (`decision-slack`) | n in every preset |

It needs `DECISION_REFUSALS_DURABLE`: the slack lives on the durable path. The
replay needs no symbol: it is a host tool, built by `make decision-replay`.

Source: `crates/core/decision/Kconfig.decisions`, `kernel/Cargo.toml` (`decision-slack`).
