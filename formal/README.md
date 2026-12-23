# Formal verification

This directory holds the model-checking artefacts of AzOS. There are two
kinds, and they live in different places.

| What | Where | Tool | Run by the gate |
|---|---|---|---|
| Bounded proofs over Rust source | inline in `crates/core/caps/src/cap.rs` and `crates/core/caps/src/objref.rs`, under `#[cfg(kani)]` | Kani | yes, when `cargo kani` is installed |
| State-machine specs | `formal/tla/` | TLA+ / TLC | `mm`, `qsbr`, `sched_dispatch`, `pi_graph`, `ipc_call`, `cap_table`, `topology_load`, `estop_gate` when TLC is available; all of them in the nightly row |

The system-wide list of guarantees, with the code that enforces each one and
the test or proof that checks it, is `formal/INVARIANTS.md`.

Source: `formal/tla/`, `crates/core/caps/src/cap.rs`, `crates/core/caps/src/objref.rs`,
`tools/gate/ci_check.sh`.

## Kani harnesses

Source: `crates/core/caps/src/cap.rs`, `crates/core/caps/src/objref.rs`.

The harnesses are compiled only under `cfg(kani)`, so they cost nothing in a
normal build. There is no separate `formal/kani/` source tree.

| Harness | File | Property |
|---|---|---|
| `cap_forge_impossible_empty_slot` | `crates/core/caps/src/cap.rs` | A handle that names an empty slot never validates, whatever its bits. |
| `cap_revoked_stale` | `crates/core/caps/src/cap.rs` | After grant and revoke, the handle is never accepted again. |
| `cap_contained_when_degraded` | `crates/core/caps/src/cap.rs` | In degraded mode a `WRITE` through an otherwise valid cap is refused with `CapError::Contained`; a `READ` still resolves. |
| `cap_derive_never_widens` | `crates/core/caps/src/cap.rs` | A derived warrant has a subset of the source's rights, no later deadline, no larger quota, exactly one more link of depth (never past `WARRANT_DEPTH_MAX`), and keeps the source's caveats. |
| `cap_perms_required` | `crates/core/caps/src/cap.rs` | A cap used without the permission bit the use needs is refused with `CapError::MissingPerms`. |
| `pack_unpack_round_trip` | `crates/core/caps/src/objref.rs` | Every in-range `(index, generation)` pair round-trips through the packed object reference, for each packed kind's layout. |
| `a_taken_slot_generation_is_never_zero` | `crates/core/caps/src/objref.rs` | `take_slot_gen` never hands out generation 0 or a value past `Layout::gen_max`. |
| `a_bare_index_never_matches_a_live_generation` | `crates/core/caps/src/objref.rs` | A bare in-range index (generation 0) never equals the generation of a live slot. |

None of the harnesses covers the actuation path (`crates/core/actuation`,
`crates/domains/robot/behavior/src/safety.rs`); the e-stop and motor gate are checked
by host tests, listed in `formal/INVARIANTS.md`.

### How Kani runs

Source: `tools/gate/ci_check.sh` (row `formal: Kani harnesses`), `tests/host/cap-tests/Cargo.toml`.

`tools/gate/ci_check.sh` has a row named `formal: Kani harnesses`. It

- skips (printing `SKIP`, counted neither as pass nor fail) when
  `cargo kani` is not installed;
- otherwise runs `cargo kani --manifest-path tests/host/cap-tests/Cargo.toml`
  with its target directory under `$AZOS_OUT`, from a temporary directory
  outside the tree. `tests/host/cap-tests` pulls `cap.rs` in with `#[path]`
  (`objref.rs` is a submodule of it). The directory matters: inside the tree
  the workspace's `build-std` setting would make Kani's own pinned toolchain
  build the standard library from source, and that toolchain has no
  `rust-src`;
- passes only if Kani reports every harness verified. The expected count is
  the number of `#[kani::proof]` attributes in the two files, so a harness
  added without being verified, or one that stops being picked up, fails the
  row.

To run one harness by hand, use the same manifest path and add
`--harness <name>` after changing to a directory outside the tree.

A harness has to terminate quickly on default settings. Bound the inputs with
`kani::assume` (the harnesses above do) and, where a loop is unavoidable,
with `#[kani::unwind(N)]`.

## TLA+ specs

Source: `formal/tla/cap_table.tla`, `formal/tla/topology_load.tla`, `formal/tla/mm.tla`, `formal/tla/estop_gate.tla`, `crates/core/topology/src/state.rs`, `crates/core/topology/src/signed.rs`.

| Spec | Config | Invariants checked |
|---|---|---|
| `formal/tla/cap_table.tla` | `cap_table.cfg` | `TypeOK`, `AtMostOneValidPerSlot`, `RevokedNeverValid`, `GenInRange`, `RetiredNeverReissued` |
| `formal/tla/topology_load.tla` | `topology_load.cfg` | `TypeOK`, `SpawnImpliesLoaded`, `LoadedIsFinal`, `FailedIsFinal`, `LoadedWasChecked` |
| `formal/tla/mm.tla` | `mm.cfg` | `TypeOK`, `PteIsCache`, `TlbWritableImpliesSole`, `RefIsHolders`, `NoFreeWhileNamed`, `NoInstallAfterRelease`, `ZeroOnFirstUse`, `MapperIsReverse`, `ChargeAtReserve`, `FrameAccounted`, `DestroyLeavesNothing`, `LockedNeverReclaimed`, `TlbNamesSlotOrPending`, `LockOrder`, `SupplyUnlocked`, `ShootdownAfterRelease`, `FaultNeverTakesMm` |
| `formal/tla/estop_gate.tla` | `estop_gate.cfg` | `TypeOK`, `NoPowerAfterStop`, `PermitDead`, `ClearNeedsWarrant`, `HeldRelatches`, `VerdictFailsClosed`, `LossEndsInStop`, `StopBounded`, `OnlyPersonCuts`, `LatchCuts`, `GroundHeld`, `StopKept` |

How each model relates to the code:

- `cap_table.tla` models one task's table: per-slot generations that retire
  at `MaxGen` instead of wrapping. In the code, `CapTable::place`
  passes over a slot whose generation is not below `CapHandle::MAX_GENERATION`;
  `grant_raw` reaches it through `CapTable::grant_warranted`. It is per slot only. The object generation packed
  into the resource of a Port, Shm or IoRing capability (`objref.rs`) is not
  modelled. A handle is valid when its slot is occupied at the handle's
  generation, as in the code; nothing else marks it revoked. The `Mutant`
  constant and the `cap_table_mut_*.cfg` files work as in `mm.tla`.
- `topology_load.tla` models an all-or-nothing load with the states `init`,
  `loading`, `loaded` and `failed`. The kernel does not drive that state
  machine step by step. It fills a candidate topology, checks it, and
  publishes it only if every check passes (`try_init_with` in
  `crates/core/topology/src/state.rs`; the policy table is
  `signed::decide`). `StartLoading` and `LoadFail` have no direct code
  counterpart. The spec states the property the code is meant to refine: no
  user-space spawn is accepted before a topology is published, and no topology
  replaces a published one, follows a failed one or skips its check. The
  `Mutant` constant and the `topology_load_mut_*.cfg` files work as in `mm.tla`.
- `mm.tla` models user pages: the slot word as the only truth, the PTE and TLB
  as caches, flat COW by refcount, frames released only after the shootdown,
  and the lock order. Its header lists each invariant (the memory model is described in
  `Documentation/memory.md`). The `Mutant` constant injects one defect;
  each `mm_mut_*.cfg` names the invariant TLC must report on its `expect:`
  line.
- `estop_gate.tla` models the emergency stop against the writers of a wheel:
  the latch and its arming number, a writer's checks before and after its
  write, the stop, the signed release, a held stop source, the loss of the
  enforcement or the control loop, and a drone in the air, where any stop but
  a person's lands it and is taken once it is disarmed. Its header lists what
  is left out (the payload path, a dead flight loop, the order of device writes) and the steps the
  configuration takes as one (`Fine`); the invariants are stated under those
  assumptions only. The `Mutant` constant and the `estop_gate_mut_*.cfg` files
  work as in `mm.tla`.

The gate has a `formal: TLC <spec>` row for every spec. Each runs
`tools/gate/tlc_models.sh <spec>`: `<spec>.cfg` and every `<spec>_mut_*.cfg`, with
`tlc` on `PATH` or `java -jar` on the jar named by `TLA2TOOLS_JAR`. Without either
the row prints `skip: no TLC`; the nightly row (`tools/gate/rows/nightly/formal.tsv`)
runs every spec with `--require` and is red without a checker. To run a spec by hand, use TLC from
`tla2tools.jar` (any recent TLA+ tools release; it needs a Java runtime) from
inside `formal/tla/`:

```sh
java -jar /path/to/tla2tools.jar -workers auto -config cap_table.cfg cap_table.tla
java -jar /path/to/tla2tools.jar -workers auto -config topology_load.cfg topology_load.tla
java -jar /path/to/tla2tools.jar -workers auto -config estop_gate.cfg estop_gate.tla
```

TLC writes `states/` and `*_TTrace_*` files next to the spec while it runs;
`.gitignore` already excludes them.

## Maintenance

Source: `formal/INVARIANTS.md`.

- A change to the capability table, the topology admission path, or the
  object-reference layout should update the matching spec or harness in the
  same change.
- A new system-wide guarantee gets a row in `formal/INVARIANTS.md`, with the
  code that enforces it and the test or proof that checks it.
- Spec and harness names follow the code they cover: `cap_table.tla` for
  `crates/core/caps/src/cap.rs`, `topology_load.tla` for
  `crates/core/topology`.
