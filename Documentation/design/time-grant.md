# Time as a grant

> **Status:** draft
>
> **Supersedes:** none
> **Superseded by:** none

## Summary

A Domain sees a clock because the kernel mapped one for it, not because every Domain reads the same page. Three classes of clock cover every Domain: it keeps the system's page (`shared`), it holds a private copy of the offsets that never moves (`offset`), or its time advances by a deterministic progress counter (`recorded`). The class is part of the Domain's grant: a topology row names it, a spawn can only narrow it, and the handle that names a clock is a badged `clock` endpoint. The clock words are also published on a page of their own, at a fixed address, added as a new minor of the vDSO layout: the data page keeps its clock block for the `shared` class, so a program built before the minor exists keeps reading what it reads, and the read path of every class is the same instructions. A step of the wall clock gains a record that carries evidence of what justified it, with a transferable proof where the source can give one.

Source: `crates/core/mm/src/vdso.rs`, `crates/core/abi/src/vdso.rs`, `crates/core/syscall/src/clock.rs`, `crates/core/devif/src/clock.rs`.

## Motivation

Today one data page serves every Domain. `vdso_init` allocates a single frame; the discipline writes the real, TAI and boot offsets and the rate into it (`vdso_step_wall`, `vdso_set_rate`, `vdso_add_suspended`), and each user task has it at `VDSO_USER_BASE`. Reading `CLOCK_REAL` needs no authority. Three things follow:

- A Domain that must not learn the wall time (a sandbox, a test, a program that handles untrusted input) cannot be denied it, and cannot be given a different one.
- A Domain that is recorded for replay reads a hardware counter (`rdtime`, `cntvct_el0`, `rdtsc`) the recorder does not control.
- The page's clock words are written by the discipline and the page's other words (hardware capabilities, the generator generation, flags) by other writers; a per-Domain copy of the whole page would have to be kept in step with all of them.

The `clock` endpoint (`devif::Clock`) already treats moving time as authority: the badge names a source (`clock.ntp`, `clock.ptp`) or a role (`clock.rtc`, `clock.step`), and a call needs `WRITE`. Reading has no counterpart. A step is recorded as `Rule::ClockStep` with the clock, the cause, the size and its limit, and nothing that says why the time was believed.

Source: `crates/core/mm/src/vdso.rs` (`vdso_init`, `vdso_step_wall`), `crates/core/libsys/src/lib.rs` (`vdso_clock_offsets`, `clock_now`), `crates/core/devif/src/clock.rs` (`SOURCE_*`, `ROLE_*`), `crates/core/syscall/src/clock.rs` (`record`).

## Detailed design

### Clock classes

| Class | The Domain sees | Moved by | Memory |
|---|---|---|---|
| `shared` | the system's time page | the discipline, steps, slews, suspend | none of its own |
| `offset` | a private time page: the monotonic clock of the system plus offsets fixed when the Domain was made, rate 0, step generation 0 | nobody after creation | one page |
| `recorded` | a private time page whose clock is `base + progress * quantum`; the hardware counter is not readable | the progress counter, and the recorder | one page |

The class is a field of the Domain's topology row (`clock`), with the profile's default. A real-time or robot profile defaults to `shared`; a Domain started from a package with an untrusted signer ceiling defaults to `offset`. The micro kernel has the `shared` class only: one real clock, no private pages.

A spawn can pass the child a clock handle (see [the handle](#the-handle-per-clock)). The child's class is the narrower of what the handle names and what its row allows, with the order `shared` above `offset` above `recorded`: a Domain never gets a more real clock than the one that made it. A Domain made with no handle inherits its creator's class, and an `offset` child's offsets are the creator's view at that instant.

Source: `crates/core/topology/src/types.rs` (row fields), `crates/core/syscall/src/spawn.rs`.

### The time page

The clock words get a page of their own. The data page keeps everything that is not time and is written by someone else: layout and ABI versions, hardware capabilities, the generator generation and flags, the page size and the per-switch words, and it keeps its clock block for the `shared` class, unchanged. The time page holds exactly what `clock_now` reads:

| Word | Source today | Writer |
|---|---|---|
| counter base, ticks base, multiplier | copy of the data page's offsets 48..72 | once, before the first user task |
| clock words: real, TAI, boot, own generation | copy of `VDSO_CLOCK_WORDS_OFFSET` | the discipline |
| rate block: monotonic base, real base, rate in ppb, step generation | copy of `VDSO_CLOCK2_OFFSET` | the discipline |
| class word | new | once, at creation |
| progress word (`recorded` only) | new | the kernel, from the progress counter |

The copy of the counter scale is written once and never changes after boot, so a private page needs no update after it is made. The page is mapped read-only at a fixed address, `VDSO_USER_BASE` plus the time page offset, in the 2 MiB slot of the data page. The `shared` class maps the system's time frame there; the other classes map their own frame at the same address. The reader's constants change and its instructions do not.

Writers do not fan out per Domain. The discipline writes two frames, the data page's block and the system's time frame, in the same critical section; a step, a slew and a leap second cost one more store of a few words each. The data page's block is read by `shared` programs that do not know the time page, and only by them: a Domain in another class has its own time page and a program that reads it (see [Compatibility with the frozen layout](#compatibility-with-the-frozen-layout)). An `offset` page is written when the Domain is made. A `recorded` page has one Domain, and the kernel writes its progress word on that Domain's own path.

Source: `crates/core/abi/src/vdso.rs` (`VDSO_CLOCK_WORDS_OFFSET`, `VDSO_CLOCK2_OFFSET`, `VDSO_COUNTER_*`), `crates/core/abi/src/time.rs` (`ClockWords`, `ClockRateWords`, `clock_now_with`).

### Real time per Domain

The wall clock stays one thing in the system: a Domain never moves it, whatever class it has. Whether a Domain may be shown a wall time of its own is decided explicitly:

- Linux time namespaces virtualise the monotonic and boot-time clocks only, and leave the real-time clock out because of the complexity and overhead it would cost. Offsets are written while the namespace has no process and are frozen once the first one enters.
- Here the `offset` class may carry a real and a TAI offset, because a view that cannot move costs nothing to keep: the page is written once and is never on the discipline's path. The offsets are chosen by whoever grants the clock: the creator's own view (the default), a fixed instant (a test), or the monotonic clock's origin (a Domain that is to learn nothing of the date).
- A view is not the system's time. Services that stamp files, certificates and records read the system clock and stamp in it. A Domain in an `offset` class that compares its own `CLOCK_REAL` with a stamp it was handed sees the difference, by design. The note that grants such a class states it in the row's description.
- The monotonic clock is never offset in the `offset` class: deadlines (`SYS_SLEEP_UNTIL`) are absolute on the system's monotonic clock, and a different origin would make the sleep a different instant for the Domain and for the kernel. Only `recorded` replaces it, and then the sleep deadline is in the Domain's own clock (see below).

The boot clock follows the real one: the `offset` class carries its own boot offset, the system's by default.

Source: `crates/core/abi/src/time.rs` (`ClockOffsets`), `crates/core/syscall/src/sleep.rs` (`sys_sleep_until`).

### Recorded mode

A recorded Domain exists so that a run can be replayed with the same answers to every question about time. Two things are needed: the Domain cannot read a counter the recorder does not see, and its clock moves by something the replay reproduces.

- The counter instruction is denied to the Domain: `CR4.TSD` on x86_64, `scounteren.TM` on riscv64, `CNTKCTL_EL1.EL0VCTEN` on aarch64. A denied read faults into the kernel, which answers from the page's clock and logs the answer for the recorder. This is the path the vDSO's `rdtime_is_native` flag already describes for riscv64; the other two ISAs gain the same flag.
- The page's clock is `base + progress * quantum`. The progress counter is a count the replay reproduces. Its source is a per-ISA choice behind a Kconfig symbol: retired conditional branches where the PMU counts them precisely (the choice of the best-known user-space recorder, which also traps the timestamp counter with that prctl), retired instructions otherwise, none where the ISA has neither, and then a Domain row with `clock = recorded` is refused at admission and the refusal is recorded. The gap is declared per ISA, not hidden.
- The recorder writes `quantum` and `base` once. A sleep in a recorded Domain is a wait on its own clock: the deadline is converted to progress, and the kernel wakes the Domain when the count reaches it, or when the recorder advances the count while the Domain has nothing to run.

The progress word is not an absolute time: a recorded Domain that compares it with a stamp from outside sees the same inconsistency as an `offset` one.

Source: `crates/core/libsys/src/lib.rs` (`vdso_rdtime_native`, `read_time_csr`), `arch/api/src/lib.rs` (counter access), `crates/core/sched/src/timer_sleepers.rs`.

### The handle per clock

The `clock` endpoint's badge names today a source or a role in the low numbers 1 to 4. The badge becomes a `ClockId` word (kind in bits 24..32, index below) with the role in the index:

| Badge | Names | Rights that matter |
|---|---|---|
| `ClockId::MONO` | the system's monotonic clock | `READ`: ask the time through the endpoint, and be given its page |
| `REAL`, `TAI`, `BOOT` | the system's clocks | `READ` as above; `WRITE` with a role in the index moves it |
| `REAL` with index 1, 2 | the NTP and PTP sources (`clock.ntp`, `clock.ptp`) | `WRITE`: offer a sample |
| `REAL` with index 3, 4 | the chip and the operator (`clock.rtc`, `clock.step`) | `READ` the chip; `WRITE` the operator's step |
| a private clock | a clock made for one Domain | `READ`; the maker also holds `WRITE` to set `base` and `quantum` of a `recorded` one |

Reading needs no call: the page is the grant, and a Domain with no handle and no mapping of the system's time frame reads its own. A handle is needed to move a clock, to read through IPC another Domain's clock, and to give a child a clock. A handle derived with fewer rights grants a narrower class, as for every capability: a `READ` handle on the system's clock grants `shared`, a derive that keeps the chain but names a private clock grants `offset` or `recorded`.

The existing behaviour is kept in each role: a sample is credited to the badge and never to the argument, `clock.step` is the only badge that steps by operator, and a call without the right is refused.

Source: `crates/core/devif/src/clock.rs`, `crates/core/devif/src/lib.rs` (`clock_source`), `crates/core/syscall/src/clock.rs` (`impl Clock for Server`), `crates/core/abi/src/time.rs` (`ClockId`).

### The record of a step, with evidence

`Rule::ClockStep` is written for each step made or refused: the decision, the clock in the low word of the first argument and the cause above it, the size, and the limit that applied. It is extended with an evidence reference in a fourth argument and a side blob in the sealed log:

| Field | Content |
|---|---|
| `proof` | a kind: `None`, `Operator`, `Roughtime`, `NtsMac`, `PtpIcv` |
| `source` | the source id, and the key or server identity |
| `bound` | the interval the source claimed (midpoint and radius), nanoseconds |
| `blob` | the evidence bytes, at most the proof size limit, kept beside the record and tied to it by a digest that the record carries |

Which evidence can be checked by someone who does not hold the machine's keys decides what the record is worth:

| Source | What the evidence is | Transferable |
|---|---|---|
| Roughtime | the request nonce and the signed response: a signature by a delegated key certified by the server's long-term key, over a midpoint and a radius, that includes the client's nonce. The client queries at least three servers in sequence, each nonce derived from the previous response, so the responses chain, and a chain that cannot be ordered is a malfeasance proof. | Yes. The response verifies with the public key alone. A valid response proves the server signed that interval, not that the time is right. |
| NTS | the packet and the identity of the key-establishment server. The authenticator is a MAC under keys both ends hold (RFC 8915 sections 5.1 and 5.6), so only the machine that holds them can check it. | No. The record states that the local kernel verified it; an auditor cannot repeat the check. |
| PTP | the packet with the authentication TLV and its integrity check value (IEEE 1588-2019, clause 16.14 and Annex P). The key management is not defined by the standard, and the standard leaves replay protection under-specified. | No, and not enough alone: the step budget stays in force for it. |
| operator | the identity of the `clock.step` holder | The handle's own record |

A proof can shorten what a step must wait for, never lengthen the limits: an attested step may exceed the unauthenticated source's budget in a window (`Params::step_budget_ns`) up to its own radius, and still not go before the floor (`Params::floor_ns`). Where the proof is only local (`NtsMac`, `PtpIcv`) the budget rule for an untrusted source stays as it is.

The first proof built is Roughtime, for three reasons: it is the only one that an auditor of a record can check without the machine; the verifier is a signature check and a length-bounded parse, with no key to hold on the machine; and it is the one that chains. NTS follows (the kernel's client already speaks SNTP and the key exchange runs in a service), PTP last.

Source: `crates/core/syscall/src/clock.rs` (`record`, `Cause`), `crates/core/time/src/clockdisc.rs` (`Params`, `Cause`, `source`), `crates/core/decision/src/lib.rs` (`Rule::ClockStep`).

### Reserved shapes

For core-abi, to be taken only after this note is accepted. Nothing is added to a crate by this note.

| Item | Reservation |
|---|---|
| vDSO layout | a new minor of major 1, the next minor (named like the earlier ones), that adds the time page; no offset of the data page changes, moves or is reserved |
| time page offset | one granule above the code page (`0x2_0000` with the largest page size), same 2 MiB slot; a compile-time assert that it does not meet the code page or a device window |
| time page words | the class word and the progress word, 8 bytes each, after the clock block |
| `ClockId` kinds | kind 8 reserved: the progress clock, readable by the recorder through its endpoint |
| clock badge | a `ClockId` word, the role in the index (table above) |
| spawn | a field that carries a clock handle as a full word; zero is "inherit" |
| record | the fourth argument of `Rule::ClockStep` and the evidence blob (the proof size limit, a Kconfig limit) |

Each lands in `tools/lint/abi_snapshot.tsv` with the card that implements it.

Source: `crates/core/abi/src/vdso.rs`, `crates/core/abi/src/time.rs`, `tools/lint/abi_snapshot.tsv`.

### Compatibility with the frozen layout

A reader of layout major 1 takes any minor of its major and reads the offsets it knows. `libsys::clock_now` reads fixed offsets of the data page and checks only the page's magic; it does not read the layout word, and a page of another major would give it zero offsets, that is `CLOCK_REAL` equal to the monotonic clock, with no error. A major bump after the freeze would therefore silently break a program built before it, and is not used. What can be added after the freeze, as a minor of major 1:

- The time page at its fixed address, with its own magic and class word. A reader that finds the magic reads the clock from it, and one that does not (a page absent, or an older kernel) reads the data page's block: the documented fallback, and what every reader built before the minor does.
- The `offset` and `recorded` classes. A program built before the minor reads the data page, which is the system's: it cannot be shown another clock. The kernel therefore admits a class other than `shared` only for an image whose ABI note names the minor that added the page, and refuses the spawn otherwise (failure table). A foreign image (no note, run by the Linux personality) takes the clock from the personality's own call path, which reads the Domain's page in the kernel.
- The progress clock kind, the badge shape and the spawn field, each as an addition to a surface that has an open minor.

What cannot be added later is a change that retires or moves a word of the data page. The design keeps every such word where it is.

Source: `crates/core/libsys/src/lib.rs` (`clock_now`, `vdso_clock_offsets`, `abi_matches`), `crates/core/libsys/src/pure.rs` (`page_clock_offsets`, `page_word_valid`), `crates/core/abi/src/version.rs` (`Version::serves`), `crates/core/image/src/elf_bounds.rs` (the ABI note).

### Failure modes

| Situation | Result |
|---|---|
| a Domain names a clock class its row does not allow | the spawn is refused with a record of the rule |
| a class other than `shared` for an image whose ABI note is older than the minor that added the time page | the spawn is refused with a record of the rule; the program would read the system's clock from the data page |
| `recorded` on an ISA with no progress source | refused at admission, recorded |
| a private page cannot be allocated | the spawn fails with `NoMemory`; the Domain never runs with the wrong clock |
| a read of the denied counter by a Domain that is not `recorded` | cannot happen: only the class sets the denial |
| the evidence blob exceeds the proof size limit or the log is full | the step is recorded with proof `None` and the blob dropped; the step's own limits decide whether it proceeds |
| a Roughtime chain that fails its ordering check | the step is refused, and the evidence is kept as a malfeasance record |

Source: `crates/core/syscall/src/spawn.rs`, `crates/core/syscall/src/clock.rs`.

### Configuration

- TIME_GRANT_OFFSET and TIME_GRANT_RECORDED: build the private-page classes. Off in the micro kernel and in profiles that grant `shared` only; then the time page is the system's and no private frame exists.
- TIME_PROGRESS_SOURCE: per ISA, branches, instructions or none.
- CLOCK_PROOF_MAX: bytes of evidence kept per step.

## Cost

The read path. `clock_now` reads the counter and then the clock words and the rate block of one page. A reader that knows the time page reads the same words of one page, the time page, which also holds the counter scale the x86_64 and aarch64 readers use; an older reader reads the data page as before. The number of instructions, loads and distinct pages touched by a read is the same for all three classes and as before; only the constants differ. The alternative of a base address loaded from the startup block adds one dependent load to the hottest vDSO path, and is rejected for that reason. The cost is measured by the vDSO lanes of `userspace/bench/vsbench/src/vdso.rs` against the Linux counterpart that lane already has; the stage that adds the page has to show no change in them before the next stage starts.

Memory. One page for the system's time frame, which was part of the data page, and one page per Domain of the `offset` and `recorded` classes. The size is the kernel's page size (`PAGE_SIZE`), so 4, 16 or 64 KiB. A Domain of the `shared` class costs nothing.

Spawn. An `offset` Domain costs a frame allocation, a copy of the words above (under 200 bytes) and one mapping. It is paid once per Domain and measured with the spawn lane before the class is the default of any profile.

Writers. The discipline writes one frame, as today. There is no per-Domain write on a step, a slew or a leap second.

Source: `userspace/bench/vsbench/src/vdso.rs` (`vdso_lanes`), `crates/core/mm/src/vdso.rs` (`vdso_update`), `crates/core/libsys/src/lib.rs`.

## Drawbacks

- The clock block is published twice for as long as programs that read the data page's block can run: the discipline writes two frames, and the readers (`libsys`, `stdrt`, the vsbench readers, the ABI test) learn the time page one by one. The data page's block cannot be retired without a new major of the layout.
- A private view is not the system's time. A Domain in `offset` or `recorded` disagrees with the stamps of other services, and the grant has to say so.
- `recorded` needs a counter the ISA may not have, and a denial of the timestamp counter that traps each read of it: the Domain is slower on every read, by design.
- A transferable proof exists for one source only. The records of the others are worth what the machine's own log is worth.

Source: `crates/core/libsys/src/lib.rs`, `crates/core/stdrt/src/time.rs`, `crates/core/linux-abi/src/lib.rs`.

## Rationale and alternatives

- A copy of the whole data page per Domain, at the same address. Reads would not change at all and the layout would stay. Rejected: the page holds the generator generation and flags, so every reseed and every flag change would have to write each copy, which is the fan-out this design avoids.
- A new major of the layout that moves the clock words to the time page and reserves the old offsets. Rejected: after the freeze it breaks every program built before it without an error (`clock_now` does not read the layout word), and the one-time cost of the second write is a few stores on the discipline's path.
- Offsets in a table the kernel applies on a clock call. Rejected: the read is a page read with no call, and a call per read would be the cost the vDSO exists to remove.
- A page address in the startup block. Rejected for the dependent load on every read.
- One class only, `shared`, and a handle that gates the call. Rejected: the page is the read, and a handle cannot take a page that is already mapped away.
- Virtualising the real clock as the system does for other clocks, by moving the discipline per Domain. Rejected: the discipline is one control loop on the machine.
- Evidence as a free-text field of the record. Rejected: the decision log is typed so that an auditor compares records.

Source: `crates/core/mm/src/vdso.rs`, `crates/core/abi/src/vdso.rs`.

## Prior art

- Linux time namespaces, `time_namespaces(7)`: offsets for the monotonic and boot-time clocks, written while the namespace is empty. The real-time clock is not virtualised.
- rr, a record and replay debugger: traps the timestamp counter with the prctl that makes the timestamp counter fault and counts retired conditional branches as the progress measure.
- Roughtime: draft-ietf-ntp-roughtime, published as RFC 10049, "Roughtime: A Protocol for Rough Time Synchronization" (outside the standards track). Signed responses with nonces, chained across servers, with malfeasance reports.
- Network Time Security for NTP: RFC 8915. Authentication by AEAD under keys derived from a TLS 1.3 exporter.
- IEEE 1588-2019 clause 16.14 and Annex P: the PTP authentication TLV and the security concept. IETF drafts on NTS for PTP describe the missing key management.

Source: external references.

## Unresolved questions

- The progress source for `recorded` on riscv64: whether the hardware performance monitor counts retired instructions precisely enough on the parts the ISA's board list names, or the class is refused there.
- The numeric form of the clock badge and the spawn field: needs core-abi's agreement with the freeze.
- Whether the default class of a package whose signer ceilings are low should be `offset` with the creator's view, or the monotonic origin.
- The size of CLOCK_PROOF_MAX against the sealed log's entry size.

Source: `arch/api/src/lib.rs`, `crates/core/abi/src/syscall_nr.rs`.

## Future possibilities

- A `recorded` clock driven by the recorder instead of a counter, for a Domain replayed on another machine.
- Roughtime verified in the kernel's own SNTP path when a source with several servers is configured.
- The progress clock (kind 8) as a source of deterministic timers for tests.

Source: none.

## Stages

Each stage is a card with its own tests; none starts before the owner accepts this note.

| Stage | Content | Tests |
|---|---|---|
| 1 | the time page and its fixed address, written beside the data page's block; readers learn it; `shared` only | the ABI test that reads the page; host tests of the writer on the new frame; the vDSO lanes show no change; a canary that skips the write of one of the two frames turns the clock test red |
| 2 | the `offset` class, the topology field, the spawn path | host: a private page is written once and a discipline step does not reach it; kernel: a Domain in `offset` reads a fixed instant while the system steps; canary: the step writes every page |
| 3 | the clock badge and the handle rules | host: a derive cannot widen the class; the sample is credited to the badge; canaries for the existing role checks |
| 4 | the record with evidence, Roughtime verification, the chain rule | host: signed fixtures, a tampered response, a chain out of order, an oversized blob; canary: a step accepted without its proof where the row requires one |
| 5 | `recorded`: the counter denial on the three ISAs, the progress source, the sleep | per ISA kernel test: a denied read answers from the page; replay yields the logged values; canary: the counter left readable |
| 6 | NTS and PTP evidence, local-only records | host: fixtures, the record states it is local |

Source: `tests/host/abi-tests/src/clock.rs`, `tests/host/syscall-tests/src/clock_guards.rs`, `tools/gate/rows/time.sh`.
