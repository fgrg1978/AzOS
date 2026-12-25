# Turn budget and placement at admission

> **Status:** draft
>
> **Supersedes:** none
> **Superseded by:** none

## Summary

A turn is the unit of work a server may spend on time it does not own: one call served on a borrowed reservation. The row of a passive server carries one number for it, the turn budget. Admission checks the budget against the caller's reservation and the scheduler enforces the same number while the server runs. Placement at admission is already partitioned: a reservation is booked on one CPU or refused, so a set that no partition can hold is never admitted. This note fixes both definitions and says what the enforcement does when a turn runs out.

Source: `crates/core/sched/src/rt.rs` (`call_limit`, `call_is_over`, `proxy_of`), `crates/core/sched-core/src/rt_core.rs` (`CallMeter`, `call_over`, `proxy_run_bound`), `crates/core/topology/src/deadline.rs` (`admit_booked`), `crates/core/syscall/src/ipc_deadline.rs` (`admit_rule`).

## Motivation

A deadline promise to a caller is only as good as the time the servers behind it may take. Two things decide it: whether each hop's work is bounded by a number the signed row states, and whether the reservations that carry that work sit on CPUs that can run them.

One number has to serve both. A row that stated the admitted budget in one key and the enforced one in another could promise a budget nothing holds the server to: the call would be bounded only by the caller's reservation running out.

Source: `crates/core/syscall/src/topo_sched.rs` (`apply_call_budget`), `crates/core/topology/src/parser.rs` (`call_budget_us`).

## Detailed design

### What a turn is

| Server | Turn | Charged to | Bounded by |
|---|---|---|---|
| passive (no reservation; `call_budget_us` in its row) | one call served with a deadline | the reservation of the caller, by proxy execution | the turn budget, per call (`CallMeter`, keyed by the call's handle) |
| own reservation (`runtime_us`, `period_us` in its row) | one activation | its own reservation | the reservation's CBS budget per period |
| declared band task | one period | its own budget | `rt_core::Budget` per period |

The turn is the call, not the server's activation. The server has no budget of its own while it serves a call; the budget it spends is the caller's, so the density of a hart is counted once, in the caller's reservation, and serving adds none. A hart's admitted density therefore needs no term for passive servers. This is the model of a scheduling context lent along the call (the passive server of seL4 MCS); it is not the model of a server that is given a budget per client.

A batch drained by the submission-queue poller is not a turn of this table. Its bound is the window caveat of the capability it drains (`l2-caps-syscall-91`).

### One number in the row

The turn budget is `call_budget_us`. Admission compares it with the budget the caller's reservation has left and with the time to the call's deadline; enforcement stops the proxy run when the call's total reaches it. `rt::call_limit` reads it from the server's scheduling context (`sc.call_budget_us()`, `rt_core::turn_limit`), which `apply_call_budget` and `apply_exec_row` write and a slot's reuse clears. A row that declares a call budget is held to it, and there is no second key to disagree with it: a row that carries `donate_budget_us` is refused.

### Exhaustion

When a call has used its turn budget under a borrowed reservation, the scheduler stops running the server on it (`Owner::budget_due`, `Notices::tell`): the server runs at its own priority from then on, the caller's reservation keeps what is left and is not charged further, the server is told with `CALL_NOTICE_BUDGET` and one decision record is written. The next call is not refused for this: admission already compares the budget with each call's deadline, and a server that overruns every turn is a row whose budget is wrong, which the notice and the record show. A refused call would turn a server's overrun into the callers' failure; the degrade moves it onto the server alone.

The enforcement instant is armed by `rt_core::proxy_run_bound`, the sooner of the reservation's budget left and the call's budget left, at least one tick.

### Placement at admission

Boot admission places every row that declares a reservation on one CPU of its `cpu_mask` and refuses the set otherwise. Rows are taken by decreasing density, first fit on the CPU list, and a CPU takes a row only if all of these hold: its summed density stays within `DL_CAP_PPM`, the row's class stays within its CPU budget, and the cross-level rule holds under fixed priority (`azos_topology::deadline::admit_booked`). Under `SCHED_ASYM_CPUS` the row must also name a core class and its mask must lie in it (`CoreClass`). The result is `Report::placement`; run-time attachment pins the task to that CPU (`row_reservation`). Run-time `rt::reserve` books on the first CPU of the mask with room and pins likewise.

The contract is: admitted implies placed. There is no admission on the sum of densities over all CPUs, so a set that exceeds every partition (three reservations of 600000 ppm on two CPUs) is refused with `NoCpuFits`, the first row that did not fit. The converse does not hold: first fit by decreasing density is a heuristic, and a set a better packing would place can be refused; the refusal fails closed. A run-time admission sees boot placements as booked, and in arrival order, so a sequence of run-time requests can be refused where the same set placed together at boot would fit.

A passive server has no placement of its own. The IPC wake places it on the hart of the reservation it runs on, and the proxy runs only there; its work needs no admission because it is charged to that reservation.

### Failure modes

| Case | Result |
|---|---|
| row with `donate_budget_us` | refused by the parser: an unknown key |
| call over its turn budget | proxy stopped, notice and record, caller's reservation intact |
| set with no partition | `DeadlineRefusal::NoCpuFits`, boot refused, or `Refusal::NoRoom` at run time |

### Configuration

`IPC_CALL_BUDGET_ENFORCE` turns the enforcement on; with it off a call budget is checked at admission only. No per-ISA difference: the meter and the arm instant are in `sched-core`.

Source: `crates/core/sched/src/rt.rs`, `crates/core/sched-core/src/rt_core.rs`, `crates/core/topology/src/deadline.rs`, `crates/core/syscall/src/topo_sched.rs`, `crates/core/ipc/Kconfig.ipc`.

## Drawbacks

Merging the keys drops the ability to enforce less than admission promises; no row needs that, since a limit below the admitted budget only makes the admitted deadline conservative. The enforcement still reads one load of the server's SC per pick for a server with no budget, as it does today. Partitioned placement leaves capacity unused that global EDF would use.

Source: `crates/core/sched/src/rt.rs` (`call_is_over`).

## Rationale and alternatives

- Keep both keys and refuse `donate_budget_us > call_budget_us`. It keeps two numbers for one limit and leaves the row that sets only `call_budget_us` unenforced unless a default is added. A default of the other key is the merge with an alias left behind.
- Refuse the next call after an overrun. It moves a server's fault onto its callers and needs a per-server state that expires; the degrade and the record carry the same information.
- Global admission across CPUs (the SCHED_DEADLINE model: the sum of densities against the CPU count). It accepts sets such as three reservations of 600000 ppm on two CPUs that no partition serves, and a task's worst case then depends on migration. Partitioned placement keeps each hart's analysis exact, the response-time analysis included.
- A budget on the server per client (a server context funded by each client). It adds a budget to account and replenish per client and per hart; lending the caller's context needs none.

Source: `crates/core/topology/src/deadline.rs`, `crates/core/sched/src/rt.rs`.

## Prior art

- seL4 MCS: a passive server runs on the caller's scheduling context and spends its budget (seL4 manual, "Scheduling contexts").
- Linux `SCHED_DEADLINE`: the admission test is global over the root domain; a task set it accepts need not have a feasible partition, and affinity is by cpuset (the Linux kernel's "Deadline Task Scheduling" document).

Source: external references.

## Unresolved questions

- Whether the stopped proxy should keep its turn's partial work visible to the next call of the same server (the meter is keyed by handle and reset by a new call).
- Whether run-time admissions should be able to re-place boot rows; today a boot row's CPU is fixed once placed.

Source: `crates/core/sched-core/src/rt_core.rs` (`CallMeter`), `crates/core/syscall/src/topo_sched.rs` (`row_reservation`).

## Future possibilities

The same meter could bound the turns of a server that runs on a borrowed priority but no reservation, once the donated priority reaches the band.

Source: `Documentation/scheduler.md` (the known gap in the real-time band).
