# Safety core: boundary, evidence and change rule

The safety core is the bounded part of AzOS that decides whether an effect on
the physical world may happen, records that decision, latches the machine
when told to, and drives a device to its declared safe state. This page says
where its boundary is, which artefacts make up the evidence for it, and the
rule every change inside it follows.

The evidence is shaped to the software parts of IEC 61508 (IEC 61508-3): a
software safety requirements specification (clause 7.2), software design
and development (7.4), software modification (7.8) and software
verification (7.9). It is evidence for a bounded core, not for the whole
kernel. No safety integrity level (SIL) is claimed for it or for any image
built from it.

## The boundary

A change is inside the boundary when it touches a file the boundary file lists.
The list is data, not prose: `tools/lint/safety_core.tsv`. The lint
`tools/lint/safety_core_trace.py` fails when a listed file does not exist, and
when a `.rs` file appears in the core directory without being listed, so the
boundary cannot shrink or grow by accident.

### Inside the core

| Part | Where | What it does |
|------|-------|--------------|
| Effect gate | `crates/core/actuation/src/effect_gate.rs`, `effect.rs`, `gate.rs`, `envelope.rs`, `kind.rs`, `verdict.rs`, `enforce.rs` | Classifies an effect as Safe or Reversible, holds a reversible one to its envelope, provenance and deadline, commits its record, and only then runs the device op. A Safe effect is never refused. |
| E-stop latch | `crates/core/actuation/src/estop.rs`, `estop_line.rs`, `estop_pin.rs`, `boot_latch.rs` | The latch word, the single arming sequence, and the release authority: a release needs a signature by the operator key over a message bound to the robot, the target and a fresh nonce. |
| Decision and records path | `crates/core/actuation/src/logger.rs` | The flight recorder: per-CPU queues, the slots reserved for safety records, the flusher, the durable nonce floor, replay at boot. |
| Safe-state drive | `crates/core/actuation/src/safe_state.rs`, `providers.rs`, `watchdog.rs`, `sys_wdt.rs`, `liveness.rs` | The deadline watch, the kernel's drive of a device to its safe state, the hold and its release, the stop sequence run by the providers, the watchdog and the kill-switch poll. |
| Crate root | `crates/core/actuation/src/lib.rs` | Module wiring. |

### What the core depends on

These files are listed as `depends` rows. A change to them that alters
what the core relies on is reviewed as a change to the core.

| Area | Files | Relied on for |
|------|-------|---------------|
| Decision records | `crates/core/decision/src/lib.rs` | Receipts for every refusal and release. |
| Per-CPU state | `crates/core/percpu/src/lib.rs` | The recorder queues, one per CPU. |
| Synchronisation | `crates/core/sync/src/spinlock.rs` | The locks under the driver and hold tables. |
| Cryptography | `crates/core/crypto/src/ed25519.rs` | The operator signature check. |
| Scheduler | `crates/core/sched/src/class.rs`, `classes.rs` | The classes in which the watch, the flusher and the stop run. |
| Memory management | `crates/core/mm/src/wx.rs`, `ptprot.rs` | Write-xor-execute and page-table protection, so core code and tables are not writable at run time. |
| IPC | `crates/core/caps/src/cap.rs`, `ep_queue.rs` | The capability that entitles a task to drive, and delivery of the operator's frames. |
| Callers | `crates/domains/robot/safety-core/src/frames.rs`, `actuation.rs`, `crates/drivers/kill-switch/src/lib.rs` | The entry points that arm the latch or present a release. |

### Tests

The tests that verify the core are listed as `test` rows:
`tests/host/actuation-tests/src/` (`lib.rs`, `b4.rs`, `deadline.rs`,
`envelope.rs`, `held.rs`, `ext_conformance.rs`) and
`tests/host/behavior-tests/src/` (`estop_release_authority.rs`, `lib.rs`).

## The artefacts

| Artefact | Where | Notes |
|----------|-------|-------|
| Requirements with IDs | `tools/lint/safety_core.tsv` (`req` rows) | One line each; IDs have the form `SC-AREA-nnn` (areas `GATE`, `REC`, `ESTOP`, `SAFE`). Not to be confused with the coding rules SC-1 to SC-10 of [safety-coding-standard.md](safety-coding-standard.md). |
| Requirement to code to test matrix | [safety-core-matrix.md](safety-core-matrix.md) | Generated from the tags; the lint fails when it is out of date. |
| Fault-injection evidence | the canary and power-cut rows below | Each row names the requirement it discriminates. |
| Assumptions of use | the section below | What the core takes from the system around it. |
| Safety manual outline | the section below | The chapters the manual for an integrator has. |
| Review records | `tools/lint/safety_core_reviews.tsv` | One row per reviewed change. |

### Tags

Code and tests carry the requirement ID as a comment line above the item and
its doc comment:

```
// REQ: SC-GATE-001 SC-REC-003
/// Issue `e`: ...
pub fn issue(...)
```

A tag in a `core` or `depends` file is an implementation tag; a tag in a
`test` file is a test tag. The lint checks that:

- every requirement has at least one implementation tag and at least one test tag;
- no tag names an ID the requirements list does not have, every tag is
  attached to an item, and no file outside the boundary carries a tag;
- every boundary file exists;
- the matrix is the one the tags produce.

It runs in the gate's lint tier (`bash tools/gate/gate_tier.sh lints`) and in
the full gate, each time with its own canary: a fixture with a requirement
that has no test must fail. The boundary and the requirement list are data in
`tools/lint/safety_core.tsv`; a lint has no build-time setting, so there is no
Kconfig symbol for it.

### Fault-injection evidence

Two kinds of row. A canary build changes the code so that one guarantee is
broken on purpose, and the test that holds the guarantee must go red; a
power-cut row stops the model at every step of a write and checks the state
that is left.

| Canary feature | Breaks | Requirement |
|----------------|--------|-------------|
| `effect-issue-before-commit-canary` | the device op runs before its record | SC-GATE-002, SC-REC-003 |
| `effect-wmb-canary` | no fence between the record and the device store | SC-GATE-004 |
| `unserved-safe-canary` | a stop with no provider is refused | SC-GATE-001 |
| `ring-reserve-canary` | effects and ordinary records may use the safety reserve | SC-REC-002 |
| `durable-staging-canary` | a batch leaves RAM before the write | SC-REC-001, SC-REC-004 |
| `durable-full-canary` | a full queue answers as if it took the record | SC-GATE-003 |
| `estop-unrecorded-canary` | a release with no recorder is accepted | SC-ESTOP-006 |
| `estop-stamp-after-canary` | the release stamp follows the latch drop | SC-ESTOP-004 |
| `estop-release-race-canary` | a release clears whatever arming is current | SC-ESTOP-004 |
| `release-race-code-canary` | a raced release has the code of a refused clear | SC-ESTOP-004 |

Power-cut rows: `a_power_cut_never_leaves_an_effect_without_its_record`
(SC-REC-003), `a_cut_flush_keeps_its_records_for_the_next_pass` (SC-REC-004),
and `a_nonce_accepted_in_a_prior_session_is_rejected_after_a_simulated_reboot`
with `a_rotation_carries_the_latch_and_the_nonce_into_the_new_file`
(SC-ESTOP-007).

### Assumptions of use

The core's guarantees hold when the system around it provides:

- an operator key, provisioned through the signed topology and pinned on first
  use, that the companion link never holds;
- a device identity record, so a release warrant names this robot;
- durable storage for the flight recorder in any build that accepts a release;
- a timer and a watchdog that run in the classes the topology gives them;
- device drivers registered with a declared safe-state op for every kind
  that is watched;
- a build whose W^X and page-table protection are enabled, so the core's code
  and tables are not writable at run time.

Each assumption is a line in the safety manual with the check that confirms it
at boot or in the gate.

### Safety manual outline

1. Scope and boundary: the files above and what is outside them.
2. Requirements: the list and the matrix.
3. Assumptions of use: the list above, with the confirming check for each.
4. Configuration: the Kconfig options and topology rows that change the
   core's behaviour, and the combinations the tests cover.
5. Integration: how a driver declares a safe state, a deadline and a
   compensating op; how an operator warrant is made.
6. Operation: the latch, the release, the hold and what each records.
7. Evidence: the matrix, the canary and power-cut rows, the review records.
8. Change: the rule below.

## The change rule

Every change inside the boundary carries a review record: a row in
`tools/lint/safety_core_reviews.tsv` with the commit, the boundary files it
covers, the reviewer and the date. The lint mode
`python3 tools/lint/safety_core_trace.py --reviews` lists commits that touch a
boundary file with no row; it reports, and `--enforce` turns the report into
a failing exit status.

A change that adds or alters a guarantee also adds or alters its requirement
row, its tag and its test in the same commit, and its canary where the
guarantee is one a feature can break.

Code written by an AI agent is treated as the output of an unqualified tool:
nothing it produces is trusted for being produced. Its output inside the
boundary is verified by the requirement's tests, including the canary that
turns the test red, and by a human review whose record is the row above.
