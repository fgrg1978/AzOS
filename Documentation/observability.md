# Observability

What the kernel records about itself and how a developer reads it back. The
mechanisms, from "why was this refused" to "what was every CPU doing":

| Mechanism | Answers | Read with |
|-----------|---------|-----------|
| Decision records | Why did the kernel refuse, deny, admit or place this? | `why`, `tools/dev/perfetto_export.py` |
| Inspect tree and metrics | What are the kernel's current numbers? Why did that task wake? | `toolbox inspect`, `why woke` |
| Crash dumps | What state was a task in when a fault killed it? | `why crash` |
| Panic record | What happened when the kernel itself stopped? | `/fat/CRASH.LOG` |
| Sampling profiler | Where does the CPU time go? | `tracectl profile` |
| Trace | What happened, in order, on each CPU? | `tracectl stream` |
| Kernel log | What is the kernel saying right now? | The console, and `KLOGn.TXT` (`log`) |
| Flight recorder | What durable events and refusals preceded a reset? | `/LOG/LOGnnnnn.BIN` |
| Sealed security log | Was a microphone, camera, egress, denial, image-load or update record removed or rewritten? | `make seclog-verify` over `KLOGn.TXT` |
| Lockdep | Which lock order, interrupt-safety or hold-time rule did the kernel break? | The console |
| Fault injection | Does the kernel survive an allocation, IPC, timer or disk fault? | `chaos/` in the inspect tree |

Most of these are compile-time options (Kconfig symbols are named in each
section); a mechanism that is off is not linked. The authority model that decides
who may read them is in [security.md](security.md); update-time records are in
[update.md](update.md); network refusals in [network.md](network.md).

## Decision records

Source: `crates/core/decision/src/lib.rs`, `crates/core/decision/src/prov.rs`,
`crates/core/decision/src/query.rs`, `crates/core/decision/src/journal.rs`,
`crates/core/decision/src/deny.rs`, `kernel/src/boot/inspect_views.rs`,
`userspace/lib/decisions`, `userspace/services/decisd`,
`userspace/services/why`.

An admission, placement or refusal path writes one record: the rule that
decided (`Rule`), the verdict (`Verdict`: `admit`, `refuse`, `place`, `deny`),
the subject (a task id, a topology row, a CPU count; the meaning is per rule),
up to three numbers the rule compared, and, from the rule's table entry
(`RULES`, one `RuleInfo` per rule), the names of those numbers and the
alternative the rule rejected for each verdict.

**Storage.** There are two independent paths.

- **The ring** (Kconfig `DECISION_RECORDS_DEV`, kernel feature `decisions`)
  is the record substrate's decision ring ([kernel log](#kernel-log)): it
  holds `DECISION_RECORDS_ENTRIES` records and overwrites the oldest, and
  `logd` reads it beside the kernel log. It is lock-free so the wake path,
  which runs with scheduler locks held and interrupts masked, can write to it:
  a writer claims its index with one atomic add and stores the record between
  the slot's two stamps; a reader keeps a slot only if the stamp reads the
  same before and after the fields and the envelope names the index it asked
  for. A record's id is its index plus one. Records are numbers only, so a
  torn read is dropped, never misread. With the feature off, `record` is empty
  and the ring is not linked.
- **The durable path** (Kconfig `DECISION_REFUSALS_DURABLE`, kernel feature
  `decisions-durable`). A record whose verdict is `refuse` is also handed to a
  sink the kernel installs (`set_durable_sink`), which writes it to the flight
  recorder. The sink defers when the caller is real-time (it queues on the
  logger's ring and wakes the flusher), so a refusal never makes a real-time task
  wait on the medium. A `deny` (capability denial) goes there too, but can arrive
  per syscall, so it passes a token bucket per Domain and rule, as do an
  expired deadline, a call refused at admission and a refused wait
  (`DECISION_DENY_DURABLE_PER_SEC`, `DECISION_DENY_DURABLE_BURST`). What the
  bucket drops is counted in `refusal-limited` records (Domain, rule, count);
  a denial's third number carries its count too; `deny_dropped_total` is the
  total. The buckets are held with interrupts off, and a refusal that cannot
  have them (it interrupted their holder) does not wait: it is counted and
  reported by rule, under no Domain. A record that reaches
  the durable path is also kept whole in a small RAM journal
  (`DECISION_JOURNAL_ENTRIES`), so a lookup can name it whether or not the ring
  is built.

**Ids and the clock.** A record that is stored anywhere claims a sequence number
first, its id, unique since boot. Ids restart after a reset; the flight
recorder's compact receipts carry the recorder's own timestamp. Each stored
record is stamped with the kernel clock (`set_clock`; nanoseconds of monotonic
time since boot until something sets the wall clock, then TAI). The ring and the journal keep the
timebase stamp and turn it into TAI when a record is read. A receipt written after the real-time clock
set the wall clock and before the topology gave its leap seconds says that its clock is not known
(`clock_ns` 0, `PRESENT_CLOCK` clear); `seq` still gives its order.

**Provenance record.** `ProvenanceRecord` (160 bytes, little endian, version 1.1) is the
record plus the fields that say who and what the decision was about. It exists
in three forms: the full form for readers on the host, a 20-word form that the
journal stores and the `Decisions` interface carries, and a compact form for the
durable receipt (20-byte flight-recorder payloads, four pushed together, one
more with the image hash prefix and one more with the launch: every number whole, the receipt id, the boot,
the clock and the topology row; a refusal the recorder cannot take is counted
by rule and reported by a `refusal-limited` record). Which
fields are filled:

| Field | State |
|-------|-------|
| `rule`, `verdict`, `subject`, `n[3]`, `seq` | Filled by every record |
| `clock_ns` | Filled by every record (`present` bit `PRESENT_CLOCK`); 0 while it is not known |
| `topology_row_id` | Filled by `placement` (the row's index plus one); 0 otherwise |
| `warrant`, `parent` | Filled by the warrant rules (`cap-derive`, `cap-revoke`) from their first two numbers; 0 otherwise |
| `launch` | Filled by every record whose subject is a task or a Domain that has not ended (`present` bit `PRESENT_LAUNCH`); 0 otherwise |
| `slack`, `slack_unit` | With Kconfig `DECISION_SLACK`, the margin of a `kmem-charge`, `deadline-expired`, `deadline-admission` or `memory-admission` refusal (`present` bit `PRESENT_SLACK`), in the full form only (the journal and the durable sink); 0 otherwise |
| `origin`, `tier` | Bytes 102 and 103 (the old reserved `u16`); 0 means not set. A value past the closed lists below is refused at the same minor |
| `signer`, `site`, `cite_count`, `cites`, `node_id`, `session_id`, `image_hash_prefix` | Part of the layout; no call site has the value, so they read 0 (the kernel keeps no image hash per task) |

The `present` field says which groups of fields a writer captured, so a reader
tells "not captured" from "captured as 0". A reader refuses a version byte it
does not know.

### Origin, tier and forgetting

A decision record holds numbers and names, never the content a person typed,
said or saw. Content has its own retention, so a record can outlive it and the
sealed chain still verifies.

`origin` says who caused the decision. The list is closed: 1 `user-touch`,
2 `user-key`, 3 `voice`, 4 `app`, 5 `agent-composed`, 6 `external`. A new value
is a new minor. The renderer assigns the origin of a view element from the
label of the capability the object arrived by; an app that claims "system" is
read as `app`. No object carries labels per field, so per-element provenance is
the renderer's duty, not the kernel's.

`tier` is the sensitivity of the content the record points to: 0 `none`,
1 `routine`, 2 `personal`, 3 `secret`. It selects retention and which key
protects the content; it does not hide the record.

The layout freezes only the field offsets and these two lists. The `Rule` list
and the `present` bits are not part of it: a new rule id or a new `present` bit
is an additive minor, and a reader decodes a record with an id it does not know.

The sealed chain commits to a digest of each payload, not to the payload.
`commit = HMAC-SHA256(key, "azos/seclog/commit/v1" || kind || payload)`, with the
per-user key for event payloads (so a short or guessable payload cannot be
confirmed from the digest) and a fixed public key for the protocol kinds (anchor,
seal, loss, held, sink loss, image), whose payloads a verifier must always read.
The chain folds `header || commit`. A record whose payload is gone is exported
as `header || commit` and verifies the same; destroying the user key leaves the
chain intact and the content unreadable.

Forgetting is itself evidence. Seclog kind 8, `FORGOTTEN` (not critical, so an
older reader folds it), names a range of sequence numbers, a reason (user,
retention, agent) and the time. `Mark::Forgotten` is the decision mark when the
event the decision cites was forgotten. The deletion by key, the per-user key,
and the retention by age (default 90 days, by day or by agent) are not in this
format.

**Rules.** `Rule` has 66 variants (numbers 0 to 65); the first three numbers are
what `RuleInfo::fields` names.

| Id | Name | Subject | Numbers | Records |
|----|------|---------|---------|---------|
| 0 | `deadline-admission` | cpus or tid | placed or runtime, rows or period, reason and available | Boot deadline admission of real-time rows |
| 1 | `rt-band-cap` | cpus | placed, cap percentage | The real-time band cap on one CPU |
| 2 | `memory-admission` | rows | need, free, reserve (pages) | Boot memory admission of ring-3 rows |
| 3 | `wake-placement` | tid | cpu, last cpu, priority | A woken unpinned task placed on another CPU than its last |
| 4 | `cap-denial` | tid | kind, reason, dropped | A typed capability check refused a handle: `reason` below 32 is the capability error, from 32 on a refusal of the kernel's own (32 a real-time caller on a proxy, 33 a guaranteed task waiting on a socket, 34 a quota a fork would copy, 35 a stop let through a stale device, 36 a launch grant past the table of names or packages, 37 a directory grant past the table of seeded trees) |
| 5 | `deadline-expired` | tid | deadline, now, clock | An IPC call whose deadline had passed, refused before queueing; with bit 63 of the third number set the deadline was a capability's, and bits 0 to 62 are its handle in the caller's table, unmasked (0: the word opened to none) |
| 6 | `split-lock` | tid | rip, cpu | A ring-3 locked atomic crossed a cache line (x86_64) and the task was killed |
| 7 | `cap-derive` | domain | expiry | A capability derived from another, rights attenuated |
| 8 | `cap-revoke` | domain | descendant | A capability revoked: 0 asked for, 1 as a descendant, 2 because its children could not be forwarded, 3 when an RPC session closed |
| 9 | `neverallow` | row | rule, kind, grant | A topology refused for a forbidden grant |
| 10 | `device-admission` | device | bus, id, why | A detected device a driver table names and no row admits |
| 11 | `irq-budget` | tid | line, masked, overruns | A reservation serving interrupt lines ran out of budget |
| 12 | `placement` | row | move, measured, limit | A driver changed host, or was refused a move |
| 13 | `package-install` | rows | images, signer, reason | A signed package admitted or refused |
| 14 | `wait-cycle` | slot | kind, owner, links | A wait that would close a cycle of owners was refused (`Deadlock`); with `links` 0, the task was already queued on an object and its second wait was refused |
| 15 | `effect-deadline` | tid | effect, deadline, needed | A physical effect the device cannot commit within its deadline |
| 16 | `safe-state` | device | from, to, cause | A device driven into, or held out of, its safe state |
| 17 | `compensation` | tid | effect, action, status | A compensating action run or refused after a released effect failed |
| 18 | `receipt-caveat` | domain | caveat, age, limit | A receipt caveat on a delegated authority checked |
| 19 | `declassify` | domain | from label, to label, grant | A value moved to a lower information label, or refused |
| 20 | `shadow-refusal` | tid | rule, verdict, would-be | A refusal a rule in audit-only mode would have made |
| 21 | `subtree-policy` | node | policy, depth, action | A policy on a domain-tree node decided an operation under it |
| 22 | `remote-revoke` | node | domain, cap, epoch | A capability revoked on behalf of another node |
| 23 | `compress` | pages | pages, bytes in, bytes out | Pages compressed in memory |
| 24 | `swap-out` | pages | pages, reason, free | Pages written to the backing store |
| 25 | `kmem-charge` | domain | bytes, used, limit | Kernel memory charged to a domain's quota, or refused |
| 26 | `clock-step` | clock | clock, delta, limit | A clock stepped beyond its slew limit, or refused |
| 27 | `packet-refused` | iface | proto, reason, length | A packet dropped by the network rules |
| 28 | `guest-egress` | guest | kind, target, reason | A guest tried to reach outside its grant |
| 29 | `livepatch` | patch | patch, symbol, reason | A kernel livepatch applied or refused |
| 30 | `cpu-hotplug` | cpu | op, load, reason | A CPU taken offline or online, or refused |
| 31 | `suspend` | domain | state, blockers, reason | Suspend of the system or a domain |
| 32 | `battery-degrade` | mode | level, from mode, to mode | A drop to a lower mode on low battery |
| 33 | `provenance-meet` | tid | inputs, label, result | Labelled inputs combined, result given the meet of the labels |
| 34 | `effect-record` | tid | effect, reason, ring length | An effect refused because its record could not be committed first, or because its task has ended |
| 35 | `measured-boot` | pcr | stage, digest, how | A boot stage extended into a TPM PCR, or the extend failed |
| 36 | `hardening-fallback` | guard | isa, why | A hardware guard on the kernel's access to user memory (SMEP, SMAP, PAN) that the CPU lacks, with the boot going on without it. Subjects 4, 6, 7, 8, 11, 12 and 13 are the TPM's: 4 an OTA floor index that is not undeletable (second number 1: an index of it was undefined, or its answers are not the TPM's; 2: it stayed with the PCR values of an earlier loader or kernel, so its level holds and does not rise; 3: the TPM does not have it, on a volume that is not a new one; advisory but for 1 and 3, which cost what `OTA_FLOOR_UNREADABLE` says), 6 and 7 the TPM root on a binding nothing external measured (6 advisory, 7 refused; `why` is the TPM root index and a mask), 8 TPM commands that use password authorization because the entropy pool is unseeded, 11 an OTA floor with no index defined because the bound PCRs hold no loader measurement or the image declares no measured chain, 12 the security log's indexes on such a binding (advisory), 13 the security log's seal refused for it (strict, or no declared measured chain), which seals forward-only with reason `unmeasured`. Subject 10 is x86_64 interrupt remapping the boot went on without: `why` 1 the firmware tables list no IOMMU (Kconfig `X86_IOMMU_REQUIRED` off), 2 an IOMMU whose tables offer no remapping (`X86_INTR_REMAP_PROBE`); `why` 3 is a riscv64 unit that makes no MSI window: a refusal where a kernel driver's device may raise any interrupt of a hart, an admit where it is polled instead (`IOMMU_MSI_HELD_ONLY`). Subject 9 is the kernel's page-table pool: an admit when its protection holds, a refusal when it does not; `why` 0 supervisor key, 6 software window (both admits), 1 the CPU has no key, 2 the hypervisor excludes the key, 3 the ISA has none, 4 the lock did not take, 5 the key is set off by hand, 7 a pool page is not a 4 KiB leaf of the direct map (a kernel layout fault, not the CPU). Subject 14 records the handle mask seeded from the monotonic boot clock when the entropy pool is unseeded. Subject 15 is a lost boot record (update.md): `why` 1 a format this build does not read, 2 a file that could not be read, 3 no record on a volume that is not new. Subject 16 is a key set whose floors are only on the volume (`key floor: bootmeta-only`). Subject 17 is x86_64 PCID kept off for the INVLPG erratum: `why` is the microcode revision that lacks the fix. Subject 22 is a build above the General security level whose grants may name a NIC queue by `eth<N>` (Kconfig `NET_NICQ_ETH_NAMES`). Subject 23 is a trust policy set weaker than the default of the build's SECURITY posture: `why` is the posture (0 general, 1 hardened, 2 separation static, 3 confidential), the third number is how many there are, and the console names each one (`tools/lint/kconfig_posture.tsv`). Subject 24 is a build that uses a TPM on a machine where none answers (Kconfig `TPM_ABSENT`; second number 1: the image keeps a rollback floor in it), subject 25 a hardware rollback floor that could not be read: the index, then the TPM's response code (`OTA_FLOOR_UNREADABLE`), or 1 and why an update was undone for it (1 the floor was not there, 2 no seed to read it); admitted: a person at the machine let that boot take updates without it. Subject 26, above the General level only, is what the boot CPU lacks: `why` has one bit for each protection the build would use and the CPU has not (from bit 0: `smep`, `smap`, `pan`, `umip`, `cet-ibt`, `cet-shstk`, `e0pd`, `pauth`, `bti`, `mte`, `zicfiss`, `zicfilp`; `azos_arch_api::isa::PROTECTIONS`), and the third number one bit for each core defect it stays open to, in the order of the ISA's own boot lines (x86_64 `[MITIGATE]`, from bit 0: `meltdown`, `l1tf`, `mds`, `taa`, `rfds`, `gds`, `spectre_v2`, `bhi`, `retbleed`, `srso`, `zenbleed`); the console names each one. Subject 27 is a start held because it has no seed (Kconfig `ENTROPY_UNSEEDED_HOLD`): `why` is how many bytes counted toward one; admitted: a person at the machine opened safe mode in it. Subject 28 is a TPM that did not say how many times the first user's SSH key changed, so that key logs nobody in: `why` is how many times it was asked and the third number the TPM's response code, or the driver's; admitted: a later try was answered and the key counts. The `why` command labels these numbers `tries` and `code`. The guards are listed in `azos_decision::Guard`. |
| 37 | `pledge` | tid | mask, action, nr | A call refused by the pledge mask of the caller's Domain, at the trap prologue or on an `io_ring` entry (the action word says which), or the mask narrowed |
| 38 | `accel-admission` | domain or badge | accel, need_kib, free_kib | A job admitted to, or refused by, an accelerator's memory and time budget |
| 39 | `tsn-admission` | stream | period_ns, frame_bytes, reason | A time-sensitive network stream admitted to a port's gate schedule, or refused |
| 40 | `envelope-config` | tid | op, key, level | A configuration key written, or the write refused by the Domain's `config` envelope row |
| 41 | `envelope-ota` | tid | step, slot, level | A step of applying an update (stage, switch) taken, or refused by the Domain's `ota` envelope row |
| 42 | `envelope-egress` | tid | dest, class, level | A Domain's first packet to a destination off the node refused by its `egress` envelope row |
| 43 | `envelope-delete` | tid | op, volume, level | A delete on a volume (cut, rename over a file, unlink, snapshot drop) refused by the Domain's `delete` envelope row |
| 44 | `envelope-rt-time` | tid | asked_ppm, ceiling_ppm, level | A real-time reservation refused by the Domain's `rt_time` envelope row |
| 45 | `freeze` | domain | op, tasks, reason | A Domain frozen or thawed, or the request refused |
| 46 | `thread-control` | tid | target, op, reason | A task acted on another (stop, resume, registers, memory, kill), or was refused |
| 47 | `login` | session | method, attempt, reason | A session opened, a passphrase accepted at the console, or an attempt refused. Method 10: the passphrase asked again over SSH for one act, which opens no session: a right one is recorded only for an order (`keys.login_confirm`), the answer about a USB device has a record of its own. Methods 8 and 9 and reason 6 are not given again |
| 48 | `key-use` | tid | key, op, reason | A key used (sign, decrypt, derive, wrap, export), or the use refused |
| 49 | `mem-pressure` | domain | level, free_pages, action | The memory pressure level changed and the action it calls for |
| 50 | `purge` | domain | what, bytes, reason | Cached or secret data purged, or the purge refused |
| 51 | `wipe` | device | how, bytes, status | Storage or a device wiped, or the wipe refused |
| 52 | `mission-energy` | tid | need_mj, left_mj, reserve_mj | An activity admitted against the mission's energy, or refused for the reserve |
| 53 | `deferred-activity` | tid | kind, wait_ms, reason | An activity deferred to an idle or charging window, or run now for its deadline |
| 54 | `time-protection` | domain | from, to, mechanism | A switch between two time-protected Domains (`TIME_PROTECTION`), once per Domain and mechanism set: `from` and `to` the Domains, `mechanism` the bits that ran (1 L1D flush, 2 branch predictors, 4 distinct isolated cache partitions, 8 padded): Admit; Deny with 0 when nothing could run |
| 55 | `attest` | tid | scope, nonce, reason | A quote of the measured state given to a verifier, or refused |
| 56 | `boot-chain` | stage | version, floor, reason | A boot chain link verified before it ran, or refused; stage 6 is the CPU microcode (revision after, revision before, outcome and CPU); stage 8 a program image that cannot be read at boot (first 8 bytes of its name, 0, 1); stage 9 is the boot partition (the two halves of its GPT GUID; 0 named by the loader, 1 the loader named none, 2 unusable name, 3 on no disk, 4 on two disks the loader does not tell apart, 5 named by the loader with a controller that could not be asked, refused where a verified boot is enforced). A system image refused for lack of staging or sealing memory carries reason 7 |
| 57 | `ras` | cpu | kind, addr, action | A hardware error report and the action taken on it |
| 58 | `fieldbus` | bus | node, id, reason | A fieldbus node or frame admitted, or refused |
| 59 | `audio-capture` | tid | device, rate_hz, reason | An audio capture stream admitted once open, refused, failed to open, or ended. `reason` 0 admitted, 1 no grant, 2 no indicator, 3 held, 4 no request, 5 open failed, 6 ended |
| 60 | `focus` | tid | from, to, reason | The input focus moved, or a request to take it refused |
| 61 | `usb-authorize` | port | vid_pid, class, reason | A USB device authorized to bind a driver, or refused; bit 32 of `class` says that the answer came over SSH; the topology row is the `[login.NAME]` row of who answered for it |
| 62 | `block-timeout` | device | sector, waited_ms, action | A block request timed out and the action taken (2 device reset, 3 request failed, 4 device offline, 5 latched with its resets spent, 6 the reset did not bring it back) |
| 63 | `clock-set` | tid | clock, new_ns, reason | A clock set outright, or the set refused |
| 64 | `estop-release` | - | cause, floor, nonce | A verified e-stop release refused because its nonce floor could not be made durable; cause 7 (Admit) a release past a held source no longer evaluated (Kconfig `ESTOP_HELD_DEAD_MS`) that the warrant named, `floor` then the source's action code and `nonce` the arming |
| 65 | `thermal` | zone | event, arg, temp_mdeg | A trip fired (place), a domain the floors keep hot, a level raise, a lost sensor or the shutdown request (refuse), or the relaxation of any of them (admit) |
| 66 | `durability` | record | from, to, flush | A record that must survive a power cut (1 the topology counter floor, 2 the CONFIG.SIG floor) written to a device that cannot confirm the flush (`flush` 1: `Unsupported`): refused, the floor stays the old one this boot. `flush` 2 is an unreadable topology floor: the signed set is refused or judged against zero according to Kconfig `TOPOLOGY_FLOOR_REFUSE_UNREADABLE`. Also the signed early-floor mark of the topology: `flush` 3 the mark raised the floor at admission (an admit), 4 the file carries the mark and the build does not honour it, 5 the build does not honour it and the security level asks for it |
| 67 | `net-timeout` | device | pending, waited_ms, action | A NIC's transmit ring wedged and the action taken (2 device reset, 5 latched with its resets spent, 6 the reset did not bring it back) |
| 68 | `usb-host-fault` | device | cause_trb, waited_ms, action | A USB host controller left a command unanswered or reported a host system / host controller error (`cause_trb`: cause 1 timeout, 2 HSE, 3 HCE in its second byte, the unanswered command's TRB type in its first), and the action taken (2 controller reset and its devices enumerated again, 5 latched with its resets spent, 6 the reset did not bring it back) |
| 69 | `call-admission` | tid | deadline_ns, alt, kind<<32+server | A v2 call refused because its server's scheduling context cannot meet the remaining deadline; `alt` is the counter-offer (kind 1: a deadline in ns, 2: a budget in us) |
| 70 | `opp-apply` | opp-domain | choice, target, outcome | The energy governor's OPP choice stopped reaching the clock (the actuator refused it: refuse; no apply step answered it by `ENERGY_APPLY_DEADLINE_MS`: deny, `outcome` 6) or reaches it again (admit); `target` 255: no apply step answered |
| 71 | `power-assertion` | task | reason, ttl_ms, id | A system power assertion (keep the machine out of system suspend) refused by its quota, or released by the kernel at its timeout with the holder silent; a grant is not recorded |
| 72 | `nic-queue` | tid | ifindex, queue, why | A program refused a NIC queue that carries the node's own stack (1) or the route to its link peer, the e-stop's path (2); `deny` with 3: the holder's capability was revoked or moved away, so its attachment ended |
| 73 | `clocksource` | clock | reason, drift_ppm, limit_ppm | x86_64: the TSC refused as the clock at boot (not invariant) or demoted by the watchdog (it drifted from the HPET or the PM timer) (refuse), or kept though not invariant because nothing else can be read (admit), or its new rate taken because the hypervisor stated one (admit) |
| 74 | `ioport-reserved` | tid | first, last, kernel_port | A topology row's I/O port grant refused: the range holds a port a kernel driver bound (COM1, the CMOS clock, PCI configuration, the 8042, the PIT's channel 0) |
| 85 | `exec-grant` | tid | image digest prefix, basis, site | A process exec, or a native module that asks for a place in executable memory. Basis: admitted on 1 a launch grant on the image, 2 one on its package, 3 the process's own row; refused for 4 no grant, 5 bytes bound to no image, 6 a native row, 7 no topology row, 8 a package below its security floor, 16 an `execve` into a row that names another principal, 18 one into a row that only a spawn starts (a reservation, another trust class, `shadow` on either side) or whose capabilities have no room (after an admitting record of the same exec: the room was gone once the old image was, and the process ended), 19 a program the SSH server starts for an administrator alone, asked for with the login of somebody else or with none, 20 one of those with an order an administrator does not give over SSH, or to outlive the connection, 21 one that needs the administrator's passphrase, asked for without it; for a module 9 not in the module table, 10 too many pages, 11 outside the module window, 12 not the caller's private memory, 13 still writable, 14 not the text the build computed, 15 a rollback floor that could not be kept, 17 a native module whose host exited, or ran another image, before it confirmed the start (from 10 to 14 the first number is the address asked, for 15 and 17 the epoch). Site: 0 `SYS_SPAWN_EX`, 1 `execve`, 2 a module, 3 the autorun loader (a refusal only). The upper half of the site, where it is not zero, names who came in over SSH and asked for one of the administrator's tools: less one it is their `[login.NAME]` row, and zero then is the user the device made |
| 87 | `package-index` | signer | entries, serial, event | A signed repository index accepted (the installer's journal, the boot-time apply: event 0, the body's digest prefix as provenance; event 6 when it rebuilt a lost memory), or a refusal of the boot-time apply about the device's memory of the indexes, by event: 0 no index at or above the one remembered (older, different at the same serial, or deleted: the remembered floors stand), 1 the index not remembered (first number: 1 the table is full, 2 the write or flush failed, 3 a sector did not read), 2 the memory lost (first number: 0 damaged, 1 erased on a provisioned medium), 3 floors past the signer's quota not remembered (first number: how many), 4 a sector of the memory did not read (nothing written that boot), 5 a bank ignored (first number: which) |
| 88 | `budget-grow` | domain | pages, limit, ceiling | A request (`mmap`, a `brk` growth) grew the Domain's budget past its base, within its row's `mem_pages_max` (admit: the limit after), or was refused at that ceiling (refuse). An admit whose first number has a high half is a grant within the limit that took the Domain past its base with its stored pages counted: `pages \| stored << 32` |
| 89 | `safety-line` | tid | controller, pin, op | An op that would drive or turn a GPIO line the safety core reads (the kill switch's input, CONFIG.INI `estop_gpio_pin`, or a `gpio-keys` line) refused, whatever the capability: `op` is the `Gpio` IDL op (an `io_ring` GPIO write is `write`). Also a change of a setting a person's stop depends on, refused while a drone flies: `controller` is 255, `pin` the value and `op` the kind (256 a configuration key, its first eight bytes; 257 the defaults; 258 the tick rate; 259 a network interface handed to a program; 260 a new address) |
| 90 | `ring3-dma` | device | tid, bytes or ports, why | A ring-3 driver's memory for a device no IOMMU confines (`DEVICE_DMA_MAP`): `why` 0 admitted (Kconfig `DMA_RING3_WITHOUT_IOMMU`), 1 refused without it, 2 refused while an earlier binding's pages are kept, 3 pages kept (at an unmap or exit the device could not be shown stopped or the domain's unmap failed; at a map the unit did not confirm the flush), 4 a topology's writable window on a device that masters the bus refused, 5 an I/O port range refused: it holds a bus master's I/O BAR (the policy says no, or a kernel driver owns the function, at the grant or at the open) or the legacy ISA DMA ports (the device is 4294967295); the second number is `first \| last << 16`; a map refused (`bytes` the object's size where it is known): 6 a kernel driver owns the device or may still take it, 7 the device has no domain ring 3 may map into, 8 the object or the device is bound or being ended, 9 no free record or the caller's share is held, 10 the object is not one a device may be given, 11 the domain refused the mapping; 12 an unmap of a binding the caller does not hold |
| 91 | `line-grant` | tid | line, -, why | A topology row's interrupt line grant refused: `why` 0 `irq.<N>` and a kernel device raises the line, 1 `irq.<selector>` and the device is not one ring 3 may have, 2 its line is shared with such a device, 3 no device matches the selector, 4 the device has no line known, 5 `irq.<N>` past the controller's lines, 6 `msi.<k>` where the platform has no MSI for ring 3 (x86_64 without interrupt remapping or `DMA_RING3_WITHOUT_IOMMU`, riscv64 behind an IOMMU) or `k` past 16 bits, 7 the handler holds no hard reservation, 8 its CPU is not the reservation's, 9 another task binds the line, 10 the bind table is full or the owner's Domain has no kernel memory left for an entry, 12 the line has no descriptor, 13 the line's earlier capabilities are being revoked, 14 sharing is refused, 15 a false claim costs the sharer its binding, 16 no sharer slot is left, 17 the CPU of the reservation or of the message went offline before the bind was stored; a Deny with `why` 17 names a line in service on a CPU that stopped, which the controller would not move at its acknowledgement; a Place with `why` 11 records a line's era coming round to a generation an old capability may carry |
| 92 | `msi-vector` | tid | vector, slot, why | An MSI vector a holder gave back, kept for its slot instead of returned to the pool (`why` 0, a Place), or a bind of the slot refused at its vector bound, Kconfig `IRQ_MSI_PER_SLOT` (`why` 1, a Refuse; the vector is 0), or because the slots that hold vectors are at Kconfig `IRQ_MSI_SLOTS` (`why` 2), or a device's registers or ports refused arrival in a task that holds a slot (`why` 3; the first number is the capability's resource, the subject the receiving task), or a queue's vector held masked because every CPU of its device is offline or in `[sched] isolcpus` (`why` 5; the first number is its descriptor) |
| 93 | `cam-capture` | tid | camera, seq, reason | A task became a reader of the camera (reason 0), was refused for its class's `cam` effect (1) or a full reader table (2), read its first frame (3, `seq` the frame), or the pool could not be made (4) |
| 94 | `mem-kill` | tid | reason, charge, step | A task killed because memory ran out under it (Refuse): `reason` 1 the allocator was empty breaking copy-on-write, 2 its Domain's own limit refused the page table an access needs, 3 a first touch found no frame, 4 its Domain was the furthest past its base while a program found no frame (the tid is the Domain's first task), 5 nobody was past its base and its Domain was the first of the pressure list that ran (the same tid), 6 a real-time task found no frame and ends if its next try finds none; `charge` the frames its Domain held; `step` the Domain's pressure level when it died (0 normal, 1 warning, 2 critical). `why` answers "why was my task killed" with the reclaim records before it |
| 95 | `swappable-ring` | tid | region, pages, site | A client handed the kernel a `SHM_ATTR_SWAPPABLE` object as the region of a ring the kernel's end addresses (`site` 1 a device or sound queue, 2 a NIC queue, 3 a buffer shared for one call), refused (Refuse): the kernel does not address memory that can be out |
| 96 | `reclaim-skip` | domain | object, mapper, pages | A storm left a shared swappable object in memory because a process that maps it pins its memory (a real-time thread, a `mem = "locked"` Domain), whichever Domain the object is charged to (Refuse). Once per object per storm |
| 97 | `pin-restore` | tid | object, site, status | A process that pins memory (real-time, or a locked Domain) was refused over a shared swappable object's pages that were out (Refuse): a map by a process already admitted (`site` 1: `Busy` for one with a real-time thread, the restore's errno for a locked Domain alone), a change to a real-time class or priority (3, `object` 0), an exec that locks its Domain (4, `object` 0), or a `MEMOBJ_RESTORE` (5) whose pages could not come back |
| 98 | `speculative` | tid | phase, effect, detail | A speculative chain of effects (`EFFECT_SPECULATION`): phase 1 a hold (admit; refuse when the gate would refuse it, `detail` the rule << 8 \| reason), 2 a commit step issued, 3 a chain dropped by an abort (`detail` the count), 4 dropped by its deadline, 5 a hold refused at the limit, 6 a commit step refused because the machine is halted, 7 a commit step denied (the committer lacks the device's capability now, the holder is gone or in another Domain, or no device serves it); `effect` is kind << 8 \| class |
| 99 | `cap-quota` | domain | what, left, limit | A use of a capability was refused because a `QUOTA` caveat of its warrant was spent (Refuse), or a stop went through a spent one (Admit). `what`: the caveat kind (bits 0..8, 2), its index in the warrant's list (8..16) and the cause (16..24: 1 a count spent, 2 a window's budget spent, 3 a stop that went through); `left` what the caveat had left, `limit` the window's budget (0 for a count). Written at powers of two of the table's count |
| 100 | `estop-ingress` | transport | why, ordinal, detail | The e-stop ingress (Kconfig `ESTOP_INGRESS`) refused a frame or a release (Refuse), or a release over AZES cleared the latch (Admit). `transport` is 1 Ethernet, 2 UDP, 3 the serial line; `why` 1-13 a frame dropped by its filters or its tag (magic, version, kind, length, reserved, device, boot, replay, budget, tag, stale challenge, stale arming, nonce at the floor), 14 a release inside its gap or after another in the pass, 15 a release while not latched, 16 a release the operator's warrant denied, 17 a release raced by a new latch, 18 a full receive ring, 19 no stop key, 20 a release with `ESTOP_INGRESS_RELEASE` off, 21 no entropy for the boot id, 22 a release that cleared the latch, 23 a release a held source armed again, 24 a warrant naming a held source this kernel has not; the 1st, 10th, 100th... of each `why` is a durable record with its `ordinal`, and every other refusal of a RELEASE frame whose tag verified is a ring record (Deny); `detail` the frame's counter or the release's nonce. For 16, 17, 22 and 23 (each one written) `ordinal` is the denial's cause (1 no key, 2 a bad or replayed warrant, 3 no device identity, 4 the nonce floor not durable, 5 no recorder) or the held source's action code, and `detail` the arming |
| 101 | `estop-restop` | source | arming, reason | A stop source stopped again while the e-stop latch already held (`azos_actuation::estop::estop_stop`; Admit): the arming moved on, so a release prepared for the previous arming is refused. `source` is the `SAFETY_ESTOP` action code that source writes when it latches first (0 the companion's `PKT_ESTOP` over TCP or the UART line, 2 the GPIO kill switch, the ring-3 code, 8 the geofence, 12 the RC receiver's lost link, 13 its kill switch, 15 a hang, 17 the flight failsafe, 19 an AZES frame, 20 the dead-man); `arming` the arming after the stop, `reason` that source's detail. A source whose condition holds over many passes (`estop::Held`) writes one on each new assertion, not each pass, and one when a release found its condition still set and armed the latch again instead (`reason` 2^32) |
| 102 | `key-rotation` | seq | op, key, result | A record that changes the update key set (Kconfig `KEY_ROTATION`) was applied (Admit) or refused (Refuse): `op` 1 add, 2 rotate, 3 revoke, 4 raise the key epoch floor (0: it did not parse that far, or, with 0x200, a boot found the chain in one mirror only, or, with 0x100, no recovery system), plus 0x100 when a key was retired and no recovery system starts with the keys that stay, plus 0x200 when one mirror only holds the record, `key` the first eight bytes of the key id it concerns, `result` the floor after it, or the refusal's code. Security class `Update` |
| 103 | `msi-drop` | tid | line, dropped, total | MSI deliveries dropped while their handler was out of budget (Deny): an MSI cannot be masked, so the top half drops instead of holding the line. One record per throttle episode of a binding, at the replenishment that ends it or when the binding goes: `line` the slot, `dropped` the episode's drops, `total` every MSI drop since boot. The overrun that began the episode is its `irq-budget` record |
| 104 | `irq-inline` | cpu | lines, cause, rt_rows | The kernel's own interrupt lines stay in the interrupt handler, unbudgeted (Kconfig `IRQ_THREADED`): Admit when the boot goes on, Refuse when it stops (Kconfig `IRQ_INLINE_REFUSES_RT` and the topology has real-time rows). `lines` the kernel lines registered then (1 for one line's bind); `cause` is `kind << 32 \| detail`: 1 the IRQ thread's reservation was refused (detail its refusal code; the reservation's own `deadline-admission` record says why), 2 the thread has no port, 3 a line's bind was refused at the thread's start (detail the line), 4 the same for a line registered later (never stops the boot), 5 the ISA threads no kernel line (x86_64; never stops the boot), 6 boot admission could not book the thread's share beside the real-time rows, 7 no task slot was free for the thread; `rt_rows` the topology's rows with a deadline profile |
| 105 | `wait-depth` | slot | kind, owner, links | A wait would put the task behind more owners than Kconfig `PI_MAX_DEPTH` (`links`, the bound; `owner` the first task past it; `kind` the object's edge kind): a PI futex lock or an IPC call is refused with `Deadlock` (Refuse); a kernel mutex or claim waits on, its inheritance stopping at the bound (Admit). With `kind` 3 (a call) and Admit, the task is a declared caller whose budget does not reach the end of its chain of calls: `links` is `LEND_DEPTH` and `owner` the first server left at the fair floor, written once in the life of the caller |
| 106 | `boot-meta-repair` | refusal | fw_floor, epoch_floor, key_seq | A lost BOOTMETA (unreadable, damaged or of a format this build does not read) was rewritten from the signed recovery image (`ota bootmeta repair`), or the rewrite was refused: Admit with subject 0; Refuse with the code of `azos_ota::RepairRefusal` (1 not refused, 2 not the recovery slot, 3 a floor below one the boot can still read, 4 a floor unreadable or no read-back, 32 a start of a recovery medium). The fields are the record's floors. For the system of another disk (Kconfig `BLK_REPAIR_TARGET`) the subject is 16 when it was repaired and 16 + the refusal when it was not (4 to 15), and the fields are the disk's number in the records, the epoch it has now, and the code of `azos_ota::update::Refusal`, with 2^32 added when the TPM did not say its floors, had none before this start or holds an epoch of zero, and the question said so, and 2^33 when the TPM knew other floors and vouches for this disk's now |
| 107 | `partition` | row | partition, controller, why | A row's `partition_id` at the boot admission: Admit isolated; Place run in the default partition, not isolated; Refuse under `QOS_PARTITION_REFUSE`. `controller` is the kind (0 none, 1 CBQRI, 2 MPAM, 3 RDT) << 16 \| the highest id it holds; `why` 0, or 1 no tag, 2 a tag with no allocation controller, 3 above the hardware's highest id, 4 no slice in the plan |
| 108 | `dma-gate` | rid | gate, why, standing | What the boot did with a PCI function's DMA (security class `Hardening`): kept off the bus (Refuse), or left mastering it with nothing to confine it, which only the General posture does and only where no IOMMU confines (Admit; gate 4 too). `rid` is its requester id, `bus << 8 \| dev << 3 \| fn`. `gate` 0 its bus master cleared before any driver binds, 1 cleared after the drivers settled, 2 placed into IOMMU Block, 3 left mastering, unconfined, 4 left unconfined by a signed `[device_allow.NAME]` row, 5 an IOMMU unit the firmware lists did not start (Refuse; `rid` is its place in the list; `why` 1 its registers could not be mapped, 2 it refused to start). `why` is 0 for gates 1, 3 and 4; for gate 0 it is 0, or 1 when the firmware did not give a USB controller up; for gate 2 the code of `azos_iommu::Why`: 1 no kernel driver took it, 2 its driver hands the device physical addresses, 3 no translating domain left (Kconfig `IOMMU_DOMAINS`), 4 no memory for its page table, 5 the domain registry full or taken, 6 a domain made, blocked until its driver enables it, 7 a bound function whose driver never enabled its domain, 8 no driver bound it, 9 the unit refused the attach (the function stays as the unit had it), 10 the firmware (`iommu-map`, or the scopes of the ACPI tables) puts the function past every unit the kernel drives, or gives it a device id another function has too (only its cleared bus master bit holds it), 11 the memory the firmware keeps for it does not fit a domain. `standing` is 0 for gates 2 and 5; for gates 0, 1, 3 and 4 bit 0 an IOMMU unit is up, bit 1 the unit holds the function blocked or translating, bit 2 a kernel driver bound it |
| 110 | `rt-block-io` | tid | base_prio, op, sector | A real-time task's block request refused at the block layer, with the typed error `Refused` (Deny, ring only: the durable sink is a block write from the layer that refused). `op` 0 read, 1 write, 2 flush, 3 discard, 4 wait for a queued request; `sector` the first sector asked |
| 111 | `bad-free` | domain | total, site_omitted, offset | PMM refused a frame free. The first refusal is recorded immediately. Later records are at least one second apart and count the intervening omissions in the low half of `site_omitted`. With `PMM_PAGE_OWNER` the subject is the Domain that allocated the frame and the high half is the hash of the allocating call site (file, line and column), both 0 for a frame never recorded. A frame already free keeps its last owner: bit 31 of `site_omitted` is then set and the omissions use the other 31 bits. The offset is `u64::MAX` unless `PMM_BAD_FREE_RECORD_OFFSET` permits a managed RAM offset. |
| 112 | `image-missing` | row | action, hardened, start | The image of a required topology row (`install = "required"`) is not on the volume at boot (Refuse). `action` 0 a warning, 1 safe mode entered (Kconfig `TOPOLOGY_MISSING_IMAGE_SAFE_MODE` with a safe set), 2 the row refused with an alarm (a build with no safe set: safe mode is never entered by guess); `hardened` that option, on by default in every posture above General; `start` the row's `start` flag. A deferred row (`install = "deferred"`) is not recorded: it waits for its package |
| 113 | `frame-retired` | domain | offset, total, cause | A frame was taken out of service (Admit) or a retirement was refused at `MM_RETIRE_MAX` (Deny, the first one only). The subject is the Domain that held the frame, 0 for none; `offset` is bytes from the managed RAM base; `cause` is 0 reported, 1 patrol, 2 immutable frame changed |
| 114 | `sealed-range` | tid | op, start, pages | A call that would unmap, remap or make writable a range the loader sealed (the RELRO of a native image) refused (Deny). `op` is 1 for `mprotect`, 2 for `munmap`; `start` is the first byte of the range asked for and `pages` its length. |
| 115 | `trim-request` | domain | pages, wait_ms, outcome | A holder of the Domain's capability asked it to give memory back (`DOMAIN_TRIM`): posted on its pressure port (Admit), or refused (Deny). `pages` the pages wanted, held to what the Domain has charged (at least 1); `wait_ms` the wait it was given; `outcome` 0 for a posted request, else the status that refused it: `NotFound` (no pressure port, or the port is gone) or `Again` (its queue was full) |
| 116 | `aslr-spawn` | spawn | displacement, places, spawn | A native image was placed at spawn under Kconfig `USER_ASLR` (Admit): `displacement` is how far it sits above its linked address, `places` how many displacements it had room for, `spawn` the boot's spawn count. Deny: the boot had no entropy seed, so the image ran at its linked address (`displacement` 0, `places` 1). The key never appears; security class `ImageLoad` |
| 117 | `last-resort` | domain | stall, place, tasks | The pressure service neither asked a Domain to shrink nor ended one within `PRESSURE_SERVICE_DEADLINE_MS` while a Domain of its list stayed `Critical`: the kernel force-stopped the listed Domain with the largest stalled share (Deny). `stall` per mille, `place` its place in the service's list, `tasks` the tasks stopped. |
| 118 | `vdso-place` | count | base, free, count | A native image's vDSO was placed in a 2 MiB slot of its new address space under Kconfig `USER_ASLR` (Admit): `base` is the data page's address, `free` how many slots the draw chose among, `count` the boot's placement count. Deny: it stayed at the fixed base, `free` says why (1 no entropy seed, 2 no free slot). The key never appears; security class `ImageLoad` |
| 119 | `aslr-areas` | count | stack_top, mmap_base, count | A native image's stack and mmap area were placed at spawn under Kconfig `USER_ASLR` (Admit): `stack_top` is where the stack ends, `mmap_base` the address the mmap area goes down from, `count` the boot's count of these draws. Deny: both stayed at their fixed places, `stack_top` is 0 and `mmap_base` says why (1 no entropy seed, 2 a device window in each place drawn for the stack). The key never appears; security class `ImageLoad` |
| 120 | `hw-integrity` | tid | kind, pc, cause | A task was ended by a control-flow or data-integrity check of the hardware (Refuse, security class `CapDenial`): `kind` is the exit note's fault kind (64 landing pad, 65 shadow stack, 66 signed pointer, 67 memory tag), `pc` the user address that faulted, `cause` the ISA's own word (`scause`, `ESR_EL1`, the vector). A supervisor that restarts such a task restarts what an exploit attempt looks like |
| 121 | `sensor-fault` | I2C bus << 8, address | why, value | A sensor's answer cannot be a reading, so its consumers get none (Refuse). `why` 1: the calibration gives no answer, and the sensor stays bad until it is probed again; 2: `value` is outside what the part measures. One record when it goes bad, not one a read |
| 122 | `pcie-error` | rid | severity, uncorrectable, corrected | A PCI Express function reported an error that nothing mended (Admit: the function stays with its driver). `severity` 1 a transaction was lost, 2 the link or the function is not to be trusted; the other two are the bits of the Uncorrectable and Correctable Error Status registers that are not masked, both 0 when the root port named the function and the function itself says nothing. Only with Kconfig `PCIE_ERRORS` |
| 123 | `sysimage-place` | image | place, places, image | A sealed system image (0 `SYSIMG.ELF`, 1 `STDIMG.ELF`) was placed at boot under Kconfig `USER_ASLR` (Admit): `place` is where its window starts in every program that uses it until the next boot, `places` how many the draw chose among. Deny: no place was drawn and `places` says why (1 no entropy seed, 2 no room): `place` is the linked address it stayed at, or 0 when Kconfig `SYSIMAGE_PLACE_REQUIRE` refused the image. The key never appears; security class `ImageLoad` |
| 124 | `key-change` | user or seq | act, key, why | A key that says who is trusted changed (Admit) or did not (Refuse). `act`: 1 to 4 a record of the update key chain (add, rotate, revoke, raise the epoch), 5 the first user's SSH key set or replaced, 6 removed. `key`: the first eight bytes of the SHA-256 of that key or record, 0 where there was none to remove. `why`: 0 made, 1 no login of that user right before it, 2 not allowed (a contained machine, no such user, an unusable key), 3 the disk did not take it or is not known to have, 4 the recorder could not keep that it was about to be made. At a boot after a change that was cut short: 5 the disk holds it, 6 it does not, 7 nobody can say. 8: a boot found a signed record in the chain that the boot before it did not know, and it is in force. Any other change of the chain has its `key-rotation` record and none of this rule; security class `Update` |
| 125 | `address-reuse` | tid | pages, waiting, ranges | A map of `pages` pages found no room but addresses its program gave back that still wait in its quarantine (`waiting` pages in `ranges` ranges; [memory.md](memory.md#addresses-given-back)). Admit: Kconfig `MM_VA_EARLY_REUSE` is on and they were handed out before their turn. Refuse: it is off, or they were no room for it either. Paced per Domain |
| 126 | `copied-children` | tid | row, limit, requested | The signed row refused a fork at its live child limit. Paced per Domain. |
| 86 | `effect-unserved` | tid | effect, device | An effect of a kind no installed effect provider owns, refused: the image has no such device (a motor op on an image without wheels) |

**Reading them.**

- The introspection tree's admin region holds the newest 24 records whole and
  binary (`decisions/records/<n>`, `ProvenanceRecord::to_bytes`, record `id` in
  slot `id % 24`: from the ring, or the durable journal), each written where it
  is recorded (`azos_decision::set_view_sink`), and the counts
  (`metrics/decisions/*`). The admin region is the one that may name a task, and
  a record's subject may be one; the counts are every Domain's activity, so the
  public region carries none of them.
- `DECISD.ELF` serves the `Decisions` object (`userspace/lib/decisions`) over the
  `endpoint.decisions` endpoint to any row holding a call capability (`WRITE`) on
  it. That right is the record-read authority: a caller reads every Domain's
  decisions, so the always-on neverallow rule `decision-records-readers` refuses
  a topology that grants it, or a right on the proxy `endpoint.rpc-decisions`,
  to any row but the server, the named readers (`WHY.ELF`, `COMPSRV.ELF`,
  `RPCSRV.ELF`, `ZENOHD.ELF`, `MCPD.ELF`) and the rows of the auditor role.
  The three gateways forward records off the machine, and forward only those of
  the Domains whose row says `export_decisions = true` in the signed topology
  (absent: none of the Domain's records leaves the machine). This holds on the
  read side: the kernel grants a gateway's lend right on `endpoint.decisions`
  (`DUP`, no `READ`) with the sticky badge `azos_abi::cap::DECISIONS_EXPORT_BADGE`,
  which every copy it derives keeps (`CapExt::STICKY`), and the server answers a
  call that carries it from `decisions/export/<n>` alone: the admin region's view
  of the records whose subject is a task or a Domain whose row exports (a
  device's, a CPU's or a row's record is of no Domain and never exported). A
  receipt resolves for such a call only to one of those records. The gateways'
  own rows export, since the receipts they hand out are their own decisions.
  The holders of the admin introspection region read the records directly, as
  the server does. `query` lists ids matching a `Filter` (rule, verdict, subject, an
  exclusive `after` id) a page at a time; `get` returns one record in four parts
  (a reply holds seven words and a record is twenty), re-asked if the slot was
  rewritten in between. On each request the server reads the records again;
  the kernel writes a record into the region before its caller goes on, so a
  request sees every decision made before it without waiting for a refresh.
  `sealed` says where a record stands in the sealed security log (Kconfig
  `DECISD_SEAL_MARK`, with `SEC_LOG`): the server's row then also maps the
  security ring alone, read-only (`MemObj klog.sec`, none of the kernel's
  other records), finds the decision's event in it with loads and the first
  seal whose `through` is
  past it, and answers sealed (which seal of the boot, which backend, or
  advisory), not yet, never (a rule the log does not carry) or unknown (the
  ring no longer holds the record). `resolve` turns a receipt into its record
  (below). No text is parsed on either side.
- **Receipts.** A record's id is one sequence over every Domain and never
  reaches a task that does not hold the record-read authority. A refusal that
  answers its caller with a receipt (the `Admission` counter-offer of
  `SYS_IPC_CALL` and of an `OP_CALL` window, a refused `hold_drive` or
  `spec_end`, a pledge refusal) answers with the next number of the caller's
  Domain, from 1, and writes it to the caller's per-task vDSO page
  (`VTP_LAST_DECISION`, beside `VTP_OWNER_TID`) when the task mapped it (Kconfig
  `DECISION_OWN_IDS`; off, the receipt is 0). The number tells the task about
  its own Domain only. The kernel keeps the newest `DECISION_VIEW_ROWS / 2` of
  them with their records (`azos_decision::owned`) in the admin region
  (`decisions/owned/<n>`), and `resolve(tid, receipt)` answers the record's id
  for that task's receipt, never another task's. The single `-1` of a
  capability denial carries no receipt and writes none.
- `WHY.ELF` is the client:

```text
why [--remote]       the latest decisions, one line each
why ID               the chain behind decision ID
why own TID RECEIPT  the chain behind the receipt task TID was handed
why list [-r RULE] [-v VERDICT] [-s SUBJECT] [-a AFTER_ID]
why crash [TID]      the minidump of a task a fault killed
why woke [N]         the last N logged wakes with their source, Domain and age (task IDs with the admin right)
```

`why ID` prints the chain from the record: rule, verdict, subject, the numbers
the rule compared, the capability slot and its parent, the topology row, the image
hash prefix and the clock, with `-` where a field has no value. Exit status is 0,
1 when the decision is not held, 2 on a usage error or missing endpoint, 3 when
the server failed. With `--remote` it asks the peer node's decision server
through the proxy endpoint `endpoint.rpc-decisions`; a lost link is
`NoConnection`, not a dead server.

The recovery console reads the same data with `why [id]`.

## Inspect tree and metrics

Source: `crates/core/inspect/src/lib.rs`, `crates/core/inspect/src/format.rs`,
`kernel/src/boot/inspect.rs`, `kernel/src/boot/inspect_metrics.rs`,
`userspace/lib/inspect`, `userspace/services/toolbox`, Kconfig `INSPECT`.

The introspection tree is what the kernel knows about itself, as data a program
reads without a system call. A **region** is a block of memory (a `MemObj` the
kernel created and alone writes) holding one tree of typed nodes (`Kind`:
directory, `u64`, `i64`, string, bytes, histogram). A reader maps it read-only and walks
it with loads: no syscall, no copy, no lock.

**The regions** have the same layout and no shared byte:

| Region | Handed to | Holds |
|--------|-----------|-------|
| Public (`Class::Public`) | Any task whose topology row has `MemObj inspect.public` (`READ\|MAP`) | Counters, gauges, the devices, the drivers, the system's identity |
| Admin (`Class::Admin`) | A task that also holds the full task view | Subtrees that name other tasks: the task list, the wake log, the decision records |
| A view (`inspect.names`, `.rpc`, `.mcp`, `.components`, `.logins`, `.clock`, `.device`, `.usb`) | Only the rows that declare it | What one service needs: the signed topology's wiring, the device's identity, the names of the USB devices (`kernel/src/boot/inspect_views.rs`) |

There is no `/proc` and no `/sys`: apart from the log and trace rings, these
regions are the kernel's only read-out of its state. A Linux binary's `/proc` is the Linux runtime's
(`userspace/lib/linux_rt`, ring 3), and it answers only `/proc/self/exe`.

The admin region is not a flag on public nodes, so a reader of the public one has
nothing to be refused. A task finds the capability with the capability lookup
(`SYS_CAP_INFO`, query `CAP_INFO_LOOKUP`; `azos_libsys::caps::find`) for type
`Shm` and the key `SHM_INSPECT_PUBLIC`, `SHM_INSPECT_ADMIN` for the admin
region or `SHM_INSPECT_<VIEW>` for a view, then acquires and maps it read-only
(`azos_libsys::inspect_map`, which hands back the region's words for
`Inspector::from_words`, so a reader needs no `unsafe`). Before a
region is published, the kernel opens it the way a ring-3 reader does and
publishes nothing for a region that fails.

**Consistency** is two seqlocks. The epoch (header word 2) covers the tree's
shape; a shape change is a rebuild, during which the epoch is odd. A reader holds
the epoch it opened under and every operation ends by checking it; a change is
`Error::Restructured` (reopen with `Reader::refresh`, look nodes up again, since
ids belong to one epoch). Each node has its own sequence number covering its value,
so a histogram or string is read whole; writers claim it with a compare-exchange,
and a reader that finds it odd for `SPIN_MAX` reads gets `Error::Contended`
instead of spinning on a preempted writer. Every access is an atomic access of an
aligned 64-bit word. The header carries `FORMAT_VERSION`, and `Reader::open`
refuses any other version.

**The tree.** Its shapes are built once, at boot, and never rebuilt. What a
reader acts on is written where it changes, before the change's caller goes
on (below); the counters are sampled by an `inspect` task every
`INSPECT_REFRESH_MS` (a task rather than a timer hook, because the census walks
every task slot), pinned off the real-time CPUs.

```text
inspect/{format_version, refresh_ms, refreshes}
sched/{tasks_ready, tasks_blocked, tasks_running,
       cpu/cpuN/{runq_len, moved_in, moved_out, rt_load_ppm, rt_band_ppm}, blocked_on/{...},
       rt/{...}, balance/{...}}
memory/{page_size, pages_total, pages_free, pages_used, peak_user_pages,
        quota_refusals, budget_growths, bad_frees, domains, blocks_free, blocks_cleared}   (the last two: MM_COMPACT_BUDGET_PAGES)
system/{version, platform}
fs/tmpfs/{files, used_bytes, max_bytes}                    (the /tmp mount)
devices/<handle>/{name, identity, state, driver, base, windows, irq}   (windows: "0:8192 4:16384", the bytes a map of each register window gives ring 3 now)
devices/left_out_no_iommu                                   (PCI functions with a driver that this start left out: DMA_MASTER_NEEDS_IOMMU and no unit)
chaos/{seed, <point>/{rate, checked, fired}}                (CHAOS)
soc/{up, clocks, resets, ...}                               (SOC_FRAMEWORKS)
thermal/{status, board, ticks, level, shutdown, records, zones/<z>/active, domains/<d>/{cap, opp}}   (THERMAL)
latency/{irqsoff, preemptoff}/{max_ns, hart, windows, unpaired, start, end, top/<n>/{max_ns, count, site}}   (LAT_TRACE)
metrics/...                               (below)
admin: sched/tasks/<row>/{tid, name, state, priority, parent}   (64 rows, or MAX_TASKS; tid 0: a free row)
admin: wake/{now_us, rN}                                    (WAKE_RING_ENTRIES: the wake log with task IDs)
admin: decisions/records/<n>                                (the newest 24 records, bytes; record id in slot id % 24)
admin: metrics/decisions/{recorded, deny_dropped, lost, unknown_rule, by_rule/<rule name>}
admin: metrics/records_dropped/{klog, decision, telemetry, security}   (records whose producer found its slot held or taken)
admin: metrics/exits/{teardowns, reuse_teardowns, early_notices, notice_drops, notice_refusals}
admin: decisions/export/<n>                                 (the newest 12 records of the Domains whose rows say export_decisions = true: all a gateway reads)
admin: decisions/owned/<n>                                  (DECISION_OWN_IDS: the receipts handed to ring 3, 24 bytes each: record id, tid, Domain, receipt)
```

The views, each its own region:

```text
inspect.names       endpoints/<name>/{index, server}, imports/<badge> = "name,..."
inspect.rpc         endpoints/<name>/{index, server}, peers/<n>/{class, node, noise_pk}, exports/<n>/{endpoint, class}
inspect.mcp         endpoints/<name>/{index, server}
inspect.components  components/<n>/{image, restart, serves, needs, dir, start}, components/rows   (start: 0 cannot, 1 yes, 2 nothing to do)
inspect.logins      logins/<n>/{user, key}, first/{user, key}
inspect.clock       clock/ptp_domain, clock/masters, clock/trusted
inspect.device      device/{id, topology_floor, boot_count}
inspect.usb         usb/hcK/devN/{claim, standing, root_port, vendor, product, functions, maker, name}   (USB_APPROVE; the public tree has none of the names and numbers)
```

A view lists the named endpoints the rows declaring it hold; the reader
checks its own table for the handle and its rights.

**Written on change.** No reader waits for a refresh, and none sees a value
older than its last change:

* the task list, at each task made, ended, re-linked to a reaper or swapped at
  an exec (`azos_sched::TaskHooks::view`, `crates/core/inspect/src/tasks.rs`);
  a task leaves the list after its teardown and before its exit notice, so a
  spawn's caller finds its child, and a reaped child is gone, when the call
  returns;
* a view's `endpoints/<name>/{index, server}`, at each change in the endpoint
  pool, under its lock (`azos_ipc::endpoint::set_view_hook`): the endpoints a
  row's spawn created are in its view before it runs;
* a component's `start`, when the boot launcher finds its image missing;
* the first user's SSH key in the logins view (`first/{user, key}`), at each change;
* a decision record, where it is recorded (`azos_decision::set_view_sink`).

The writes are atomic stores under each node's seqlock and take no other
lock, so they run under the scheduler's and the pool's locks and on the wake
path. A listed task's state (ready or blocked) and effective priority move at
every switch: they are sampled with the counters, every `INSPECT_REFRESH_MS`.

The per-CPU number is the length of the CPU's run queue; the scheduler keeps no
per-CPU dispatch counter.

**`metrics/`** holds counters and gauges the subsystems already keep, as
read-only nodes. Nothing runs per event: the values are read once per refresh
and no source gets a hook. A source that is not compiled in has no node.

```text
metrics/trace/cpuN/{records, drops}                         (KTRACE)
metrics/sched/{switches_voluntary, switches_preempted, migrations}
metrics/energy/{gov/..., idle/..., domains/dN/opp}          (energy model)
metrics/net/{packet/{delivered, dropped}, rx_drops/.., arp_txq/.., ethN/{mtu, attached, configured}}
metrics/mm/bad_frees                                        (every refused free)
metrics/memory/{zones/.., zpool/..}
metrics/syscalls/{unshown, dN/{domain, none, authority, block_wake}}   (DOMAIN_ENTRY_COUNTERS)
metrics/storage/{written_bytes, unowned_bytes, unshown, dN/{domain, written_bytes}}
metrics/interrupts/{kernel_us, unshown, dN/{domain, ran_us}}   (admin region only, IRQ_TIME_CHARGE)
metrics/sync/<site>/{expired, lost}                         (bounded sleeps)
metrics/wake/{total, offered, now_us, unshown, sources, dN/{domain, wakes, per_s}, rN}   (WAKE_RING_ENTRIES)
```

The machine's free pages (`memory/pages_free`) and the exit path's totals have no
system call: a Domain sees its own numbers (`DOMAIN_TASKINFO`, and `DOMAIN_INFO` of a
child it holds), and the machine's need a region's grant. A reader that
needs a count of everything it did before now reads `inspect/refreshes`, waits until
the region's stamp passes it, and reads.

A counter node never decreases. A 32-bit source is widened so a wrap is not a
drop. The scheduler keeps switch counts per task and a slot's counts leave with
its task, so `SwitchTally` adds each task's growth since the last refresh; a task
that ran and exited between two refreshes loses its last stretch, so the count is
a lower bound. The decision recorder keeps a ring and no per-rule count;
`RuleTally` walks the records written since the previous refresh, and a record
the ring overwrote before the walk got to it is counted in `decisions/lost`.
`sched/migrations` is the count of the `wake-placement` rule.

**`metrics/syscalls/` and `metrics/storage/`** are per-Domain groups, the one
exception to "a counter never decreases". A group `dN` is bound to a Domain the
first time a refresh finds it with kernel entries (or block writes) and keeps it
until the Domain ends; its values are that Domain's and start again with the next
one (`domain` names it); Domains past the `DOMAIN_GROUPS` (4) groups are counted
in `unshown`. `syscalls/dN` counts the Domain's kernel entries by foundational
case (`none`, a Linux task's number with no case; `authority`; `block_wake`).
`storage/` is the write ledger (`azos_sched::domain::add_written`): the bytes of
block writes the device completed, the device total (`written_bytes`), the part
no live Domain owns (`unowned_bytes`), and each group's share.

**`metrics/interrupts/`** (admin region only: how often another Domain's input
device interrupts would show what its user types) has the same groups for the
time of the interrupts served for a Domain's lines, top half and dispatch, in
microseconds, and `kernel_us` for the ones no Domain pays: the tick, the
inter-processor interrupts and the kernel's own lines.

**`metrics/sync/`** is the lost-wake evidence. A sleep that waits for another
task or a device (the block request layer's waiters, the FAT claims, the pager's
store and swap waits, `Claim`, the controller turn queue, the ADS1115 bus) is
bounded by one slice (`WAIT_SLICE_US`, 1 ms) and counted per site when it ends
at its deadline with no wake: `expired`. `lost` is the part of them whose
condition had already become true, the event that happened and whose wake did
not come within a slice. A boot that ends with every `lost` at 0 refutes a lost
wake at those sites; a nonzero one names the site (a waker delayed past a slice
between publishing and waking counts too, so read it on an idle board first).
The sleeps of a lock, the log flusher and the RCU callback task carry no
deadline: their wake is proven in place (comment at each site).

**`metrics/wake/`** is the wake attribution (`crates/core/sched/src/scheduler/wake/attrib.rs`,
Kconfig `WAKE_RING_ENTRIES`; 0 compiles it out). Every wake of a blocked task,
at the four places the scheduler makes one (the TID-directed wake, the sweep, the
wait queue, the K-C25 reaper), is counted in the Domain of the task it woke
(`dN/wakes`, exact, with `per_s` the rate over the last refresh; `total` is the
machine's) and, if the ring takes it, logged with its source: `timer` (a
deadline passed), `irq` (an event of a bound interrupt line, the line in the
entry), `isr` (an interrupt handler of the kernel itself), `ipc_call` /
`ipc_reply` (the peer in the entry), `futex`, `notify` (a word of a shm region),
`ring`, `port`, `waitq`, `wake` (any other wake of a timed sleeper: a signal, a
stop request) and `reap`. `rN` is the N-th newest logged wake, a histogram node of
`[seq, at_us, src, line, domain, cpu, from_cpu]` (`src` indexes the names in
`sources`; `line` is the interrupt line of an `irq` wake, else 0; `domain` the key
of the Domain of the task woken, the same as a `dN/domain`, 0 for a kernel task;
`cpu` the CPU the task was queued on, `from_cpu` the CPU that woke it); `now_us`
is the clock when the values were written. **The public region carries no task
ID**: it is one set of words for every task that maps it, so it cannot show a
reader its own Domain's tasks and hide the others'; it shows none (a
program without the admin right sees the waker only for its
own Domain, and the other Domains' wakes only as counters and a source). The
task IDs are in the admin region, behind the task view (`wake/rN` there is the
same row followed by `[tid, waker]`: the task woken and the task that woke it,
0 when the source names none; only the entries the ring has are nodes). The machine's own wakes are all logged; the wakes tasks make
(an IPC round trip makes two) one in `2^WAKE_RING_SAMPLE_LOG2` per woken Domain,
by the Domain's count, so a busy hand-off pays for the count and one test and the
ring is not filled by it (`offered` counts the wakes the ring was offered; one
that found its slot taken by another wake is offered and not logged, and leaves a
gap in the `seq`s). The ring is
lock-free: a ticket from one atomic add, a swap that takes the slot (a wake that
arrives a lap late finds it taken and writes nothing), the stores, the tag last; a
reader drops an entry whose slot a later wake began to reuse, so it never gets a
mixed one. A wake that finds its target not yet asleep is stamped, not delivered, and is
not a wake. `why woke [N]` (`WHY.ELF`, `userspace/services/why/src/woke.rs`)
prints the last N logged wakes (source, the Domain woken, the CPU, the age; with
the admin region in its row also the waker and the task woken, else a `(admin)`
where the waker would be) and says at the head of the listing which view it read.
It lists the first Domains the tree publishes (`DOMAIN_GROUPS`, in the order they were bound, not ranked by wakes). The line of an `irq` wake is the one
`irq_dispatch` announces around the delivery; the event on the driver's port
carries the CPU the line is routed to (byte 9 of the event).

**Reading it.** `TOOLBOX.ELF`'s `inspect` applet (`inspect [-j [-t MS] [-p MS]]
[PREFIX]`) prints the tree, a subtree such as `metrics`, or with `-j` a Perfetto
counter trace. `ps` reads the task list from the admin tree. The library
`azos_inspect_lib::Inspector` answers paths over both regions as one namespace
and repeats a read that meets a rebuild (`RETRIES` times).

## Crash dumps

Source: `crates/core/recovery/src/crashdump.rs`, `kernel/src/trap/crash.rs`,
`userspace/services/why`, Kconfig `CRASHDUMP`.

A fault that kills a ring-3 task leaves a minidump. A kernel panic is not a
dump; it keeps `/fat/CRASH.LOG` (next section).

**Contents** (`AZCD`, version 1, little endian): the registers of the trap, a
bounded window of the stack from the stack pointer up, the task's maps (runs of
mapped pages with permissions; the executable run holding `pc` gives the image's
load address, which turns `pc` into a symbol), the last decision records whose
subject is the task or its process (why the kernel refused or denied what it did
just before), the SHA-256 of the task's
image (the key the symbol file of that exact build is stored under), the task
name, cause, CPU and tick count, and a CRC-32. The bounds are Kconfig
(`CRASHDUMP_STACK_BYTES`, `CRASHDUMP_MAPS`, `CRASHDUMP_DECISIONS`). The layout
module names nothing but `core`, so the kernel encodes with it, `why` decodes with
the same source, and the host tests run it unchanged.

**On the fault path** (`capture`, before the kill tears the task down): the
registers, the stack window (read through the page table without committing or
copying a page), the maps, the decision records and the image hash go into a
slot of the crash ring (`CRASHDUMP_RING`). There is no I/O, no allocation and
no lock but two capability and tree tables, so a faulting real-time task never
waits on a device. First of all a 32-byte record (task, status) goes into the
flight recorder's queue of the CPU, queue only; once the log flusher has written it out, a
reset does not lose it.

**Off the fault path** (`drain`, a job of the log flusher task): the dump is
written as `CRASHn.DMP` in the root of the first write tree the faulting domain
holds (a `Cap<Dir>`, never a global path), resolved at the fault. A domain whose
row holds no write tree has nowhere to put a dump and takes no ring slot; the
flight-recorder record is all it leaves. The files are a ring of
`CRASHDUMP_FILES` slot names, so a crash loop cannot fill the volume. A ring slot
is a state machine (`FREE`, `FILLING`, `PENDING`, `WRITING`, `DONE`) rather than a
lock, since the fault path may run on several harts; when every slot is busy the
oldest waiting one is overwritten and the drop is counted.

The build leaves the symbols of each program in `NAME.sym`, at their linked addresses. The maps say how far the program was
moved. A program on a shared system image (`SHARED_SYSIMAGE`) has two moved blocks: when `pc` lies in the image's
run, the distance is that of the image (the `sysimage-place` record, or the start of the run), and `NAME.sym` names the
image's functions too.

`why crash [TID]` reads the dump files beneath the read-only root directory its
row holds and prints the report.

`CRASHDUMP` is off by default in the Confidential posture, where a program's
memory is not kept past the program, and on embedded hardware: a fault there
leaves the flight-recorder record alone. A Confidential image built with it on
says so at boot, as every value weaker than its posture.

## Panic record and crash log

Source: `kernel/src/panic.rs`, `crates/fs/src/crash_log.rs`,
`kernel/src/pstore.rs`, `crates/fs/src/pstore.rs`, Kconfig `PSTORE_SIZE_KB`.

- **`/fat/CRASH.LOG`** collects one entry (at most 512 bytes) per kernel panic:
  `[t=..] hart=.. task=.. [CONTAINED] [taint=..] at file:line message`.
  `taint=pmm-bad-free:<count>` says a frame free was refused earlier in the boot
  (`PMM_BAD_FREE_HALT` off; `memory/bad_frees` counts them). With
  `PMM_BAD_FREE_RECORD_OFFSET` the field ends in `@<offset>`, the byte offset of the
  last refused address from the first managed frame; otherwise no address is written.
  The reset path's console report prints the same field on its own line after the hart and task line.
  Appending is capped at `CRASH_LOG_CAP` (64 KiB, 128 entries). When an append
  would exceed the cap the current contents move to `/fat/CRASH.OLD` (best
  effort) and the log is replaced by just the new entry; the new entry is recorded
  even if the copy fails. The decision (`plan_rotation`) is a pure function of two
  sizes and a cap, so it runs on the host.
- **pstore.** With `PSTORE_SIZE_KB` non-zero (default 4 on QEMU, 0 on boards), the top of the RAM range the boot
  found is taken out of the page allocator and holds a panic record that survives a
  warm reboot. The panic handler writes it with no lock and no allocation (one
  atomic claim, so a second panicking hart cannot tear it). The region has two halves: one
  for a contained panic (`PANIC_POLICY_CONTAIN`), cleared once the file has the entry, and one for
  what ended the boot, the first of them. Neither writer touches the other's half, so a contained fault
  the file did not take is still there after the reset. After `/fat` mounts, `recover` appends both to
  `CRASH.LOG`, the contained one first, reports a damaged one, and clears them. A halt that takes no panic handler (a
  fatal kernel trap, a boot the kernel refuses) stores one line there before its report,
  `[t=..] hart=.. task=.. fatal kernel halt, not a switch-off; its report went to the console only`.
  It prints the crash counter as a panic does. That count is in RAM: what outlives the boot is `boot_count`
  ([update.md](update.md)), which a boot that ends before it is confirmed leaves raised, and one that ends later does not.
- **Quiesce.** With `PANIC_QUIESCE` (default y) the reset path claims the console
  and rings every other CPU to park, waiting at most `PANIC_STOP_WAIT_US`, before
  it prints, so two reports never interleave; the report ends with
  `[PANIC] other CPUs parked: n/m`.
- **Backtrace.** With `PROFILER` on, the panic path and every fatal trap print the
  panicking CPU's own call chain with the profiler's walker (`prof::backtrace`);
  `tools/dev/symbolize_bt.py <kernel ELF> <console log>` turns the addresses into function, file and
  line, undoing the KASLR slide the log's `[KASLR]` line gives.

## Sampling profiler

Source: `kernel/src/prof.rs`, `crates/core/trace/src/prof.rs`,
`userspace/services/tracectl/src/profile.rs`, the ISA crates' `pmu.rs`,
Kconfig `PROFILER`, `PROFILER_DEPTH`, `PROFILER_TICK_DIV`, `PROFILER_PMU`,
`PROFILER_PMU_PERIOD`, `RV_SSCOFPMF`.

The profiler is the trace class `prof` (bit 7 of the runtime mask). It needs
`KTRACE`. The scheduler tick of each ISA calls `on_tick` with the PC, frame
pointer, stack pointer and mode (user or kernel) of the code it interrupted.
While the class is on, every `PROFILER_TICK_DIV`-th tick on a CPU walks the
frame-pointer chain and writes one sample (a header record plus the frames, two
to a record) into that CPU's trace ring. Class off, or `PROFILER` off, the hook
is the mask test or nothing at all. The tick runs with interrupts masked, so a
sample's records follow one another; no lock is taken and nothing is allocated,
which is why the user stack is read through its page table without committing a
missing page.

**The walk** (`prof::walk`) believes a link only when the frame pointer is
non-zero and aligned for the ISA, both words of the record lie inside the stack
the sample came from, the pointer is above the previous frame's, the memory read
succeeds, and the return address points into code. The first failing check ends
the walk and the sample says which (`Stop`). A function interrupted before its
prologue or after its epilogue skips its caller. A kernel-mode sample is bounded
by the interrupted stack pointer and the top of the running task's kernel stack
(or this CPU's interrupt stack); a user sample by the user stack pointer and
the stack's size. With `PROFILER` on, the build keeps a frame pointer in every
function of the kernel and user images (`-C force-frame-pointers=yes`,
`tools/build/kconfig_to_cargo.py`). The sampling rate is the
scheduler tick divided by `PROFILER_TICK_DIV`, exact only to the tick: code
running with interrupts masked is sampled at the instruction that unmasks them.

**PMU sampling** (`PROFILER_PMU`, default on with `PROFILER`). A tick-driven
sample cannot see a hot path shorter than a tick, and it is in phase with the
work the tick itself wakes. Where the CPU's PMU can interrupt on an overflow,
a counter of its own (never the cycle counter `Pmu::cycles` readers share)
counts core cycles and interrupts every `PROFILER_PMU_PERIOD` of them; that
interrupt takes the sample, the same walk and record, and the CPU's tick takes
none. The CPU's own tick arms it once the class is on; once the class is off,
the next overflow disarms it, so with the profiler off nothing is armed. The
counter count and widths are the boot probe's (`[PMU] ... sample=<bits>` or
`sample=none`):

| ISA | Counter | Interrupt | Probe |
|-----|---------|-----------|-------|
| riscv64 | an `hpmcounterN` from SBI `counter_config_matching` (CPU_CYCLES), loaded by `counter_start` | LCOFI (`scause` 13), `scountovf` names the counter | `RV_SSCOFPMF`: the `riscv,isa` token, then a trap-safe `scountovf` read; also `RV_PMU`'s programmable counter |
| aarch64 | the last PMUv3 event counter (`PMCR_EL0.N - 1`, `N >= 3`), CPU_CYCLES | the DTB `pmu` node's PPI; `PMOVSSET_EL0` / `PMOVSCLR_EL0` | `A64_PMU` and the DTB |
| x86_64 | Intel PMC1 (UnHalted Core Cycles), AMD core counter 3 (0x76), `INT` set | the LAPIC LVT performance-counter entry, vector 0xEE | `X86_PMU` (CPUID leaf 0xA / AMD leaves) |

The x86_64 interrupt is an ordinary vector, not an NMI: the per-CPU trace ring
is safe against every producer but a re-entrant one, which an NMI landing
inside another record would be, and the kernel has no NMI stack. The price is
the tick's: interrupts-masked code is sampled where it unmasks. A real-time CPU
(`isolcpus`, a band task, an admitted reservation) is never armed and disarms at
its next overflow; its tick records the PC only. QEMU: riscv64 needs
`-cpu rv64,sscofpmf=on`; aarch64 `virt` has the PMU and its PPI; x86_64 TCG has
no PMU, so there the profiler samples on the tick. The summary line
`tracectl: profile origins: tick=N pmu=N rt=N` counts the samples by origin.

**Reading it.** `tracectl profile [-t MS] [-p MS] [-k KERNEL_ELF] [-u USER_ELF]
[-o FOLDED] [-j PERFETTO]` switches the class on, drains every CPU's ring, puts
the mask back, and writes folded stacks (`mode:tidN;outermost;...;innermost COUNT`,
the input of `flamegraph.pl` or `inferno`) and, with `-j`, a Perfetto trace with
one track per CPU. The kernel records addresses, not names; symbols come from the
ELF files given. Without them, or for an address no symbol covers, the output is
`0xADDR`.

## Trace and Perfetto export

Source: `crates/core/trace/src/lib.rs`, `crates/core/abi/src/trace.rs`,
`crates/core/syscall/src/trace_ctl.rs`, `userspace/services/tracectl`,
`tools/dev/perfetto_export.py`, Kconfig `KTRACE`.

The kernel event tracer keeps one lock-free single-producer, single-consumer
ring per CPU in one kernel-owned shared-memory region, mapped read-only for a
reader holding `Cap<Trace>`. Each CPU is the only producer of its ring; the
ring-3 reader is the only consumer, so run one at a time. The producer rings no
doorbell; the reader polls. Records are 32 bytes; each ring holds
`KTRACE_RING_ENTRIES` (a power of two), and `KTRACE_BOOT_MASK` is the mask
recording from boot.

**Classes** (`KTRACE_CLASS_*` compile them in; a runtime mask switches them):

| Class | Bit | Events |
|-------|-----|--------|
| `sched` | 0 | `sched_switch`, `sched_wakeup` |
| `irq` | 1 | `irq_entry`, `irq_exit` |
| `syscall` | 2 | `sys_enter`, `sys_exit`, `sys_deny` |
| `ipc` | 3 | `ipc_call`, `ipc_reply` |
| `fault` | 4 | `page_fault` |
| `proc` | 5 | `proc_spawn`, `proc_exit`, `proc_signal` |
| `lat` | 6 | `lat_irqsoff`, `lat_preemptoff` (a new longest masked window, with `LAT_TRACE`) |
| `prof` | 7 | `prof_sample`, `prof_frames` |

**Tracepoint forms.** `KTRACE` off, or its class off: nothing, because
every tracepoint is an `#[inline(always)]` test of constants that folds away.
Compiled in but masked at run time: a load of the mask, an `and` and a branch (the
mask sits alone on its cache line), or with `KTRACE_STATIC_KEYS` a patched branch
written through the kernel's one text writer (`text_poke`, see
[update.md](update.md)). Recording is out of line: interrupts masked (the ring is
per CPU, so that is its whole mutual exclusion), the CPU taken from `tp` /
`TPIDR_EL1`, a timestamp (`KTRACE_TS_CYCLES`: cycle counter, else the timebase),
and five stores into the record's own cache line. Interrupts are masked with the
CSR or `DAIF` directly, not through `azos_arch`, so the tracer does not measure
(or trace) itself. The CPU, clock and masking code exists for riscv64 and
aarch64 only: an x86_64 kernel builds the host stub, which writes every record
into ring 0 with timestamp 0 and masks nothing. A full ring either overwrites or
drops (`KTRACE_POLICY_OVERWRITE`, else drop); drops are counted per CPU.

**`tracectl`** is the reader. Its topology row is its whole authority: `Cap<Trace>`
and a read-write `/fat` for a trace file. Without the capability it still asks, so
the refusal is the kernel's and is recorded.

```text
tracectl info                      geometry, classes, mask, per-CPU drops
tracectl start [CLASSES]           start recording (default: every class)
tracectl stop                      stop recording (mask 0)
tracectl stream [-n N] [-t MS] [-c CLASSES] [-p MS] [-m N] [-q] [-o FILE]
tracectl profile ...               the sampling profiler (above)
CLASSES: all | a comma list of sched,irq,syscall,ipc,fault,proc,lat,prof | 0xMASK
```

`stream` records the classes, prints decoded records (`[cpuN] SEC.NANOS event
key=value ...`) until `N` records or `MS` milliseconds, and puts the mask back as
found. A change of the mask while it streams opens a segment, and the summary
counts each segment's records per class, those of a masked class near a boundary
("late") and past it ("outside", which must be 0).

**Masked-window tracer** (Kconfig `LAT_TRACE`, kernel feature `lat-trace`;
`kernel/src/lat_trace.rs`, `azos_arch_api::lat`). Hooks on every interrupt
mask and unmask, preemption-counter transition and trap entry and exit time each
window with interrupts or preemption off; a site is the `#[track_caller]`
location that opened it. The longest window of each kind (with its CPU and its
sites) and the sites with the longest windows are published in the introspection
tree's `latency/`, and a new longest window is a `lat`-class
trace record.

**Perfetto.** `tools/dev/perfetto_export.py` merges the flight recorder, the decision
records and a kernel trace into one Chrome trace-event JSON that Perfetto loads, so
"what did the machine decide, and what was it doing at that moment" is one
timeline.

```text
perfetto_export.py [--recorder LOGNNNNN.BIN ...] [--decisions FILE ...]
                   [--trace FILE ...] [--hz TICKS_PER_SECOND] -o out.json
perfetto_export.py --self-test
```

| Input | Format |
|-------|--------|
| `--recorder` | A flight-recorder file; the timestamps are raw timebase ticks, so `--hz` places them. Safety records are named by violation code; durable decision receipts (codes `0x1B` head, `0x1C` parts, layout version 2) are decoded to rule, verdict, subject, numbers, receipt id, boot, clock and row. |
| `--decisions` | `why list` saved as text, or the records raw (152-byte records back to back, as `decisions/records/<n>` of the admin region holds them; file name ends `.bin`); placed by the record's clock |
| `--trace` | `tracectl stream` text output, placed by its own clock |

Tracks: process 1 "kernel trace" (one thread per CPU), process 2 "decisions" (one
thread per rule), process 3 "flight recorder" (one thread per record kind); every
record is an instant event whose arguments are the fields. `--self-test` checks the
script's rule and verdict tables against `crates/core/decision/src/lib.rs` and
`crates/core/actuation/src/logger.rs`. `inspect -j` and `tracectl profile -j` write
Perfetto JSON directly.

## Kernel log

Source: `crates/drivers/console/src/uart.rs`, `crates/drivers/console/src/console_defer.rs`,
`crates/core/trace/Kconfig.trace` (`LOG_LEVEL`), `crates/core/actuation/src/logger.rs`.

Kernel output goes to the console UART through the macros of `azos_records::log`, which the console (`azos_console`) serves:

| Macro | Level | Use |
|-------|-------|-----|
| `kerr!` | 3 (err) | Something failed or was refused and the system is worse for it: a fault that kills a task, a failed boot self-check, a driver given up on, a halting refusal |
| `kwarn!` | 4 (warn) | A security refusal or safety event the system handled (a capability or seccomp denial, a verification failure, an e-stop, a watchdog stop), or a degraded mode |
| `kinfo!`, `kprintln!`, `kprint!` | 6 (info) | Progress and status |
| `kdebug!` | 7 (debug) | Developer diagnostics |
| `kconsole!`, `kconsoleln!` | always | Not a log line: output a person asked for, and the panic report |

The numbering is Linux's. The level is a **compile-time** choice
(`LOG_LEVEL`: err, warn, info or debug; the build script rejects any other value).
A line above it sits behind a constant-false `if`: its format string, formatting
code and call are not in the image and its arguments are not evaluated. Not
affected by the level: the shell's and ring-3 programs' console output, the panic
report, and the durable records (flight recorder, `/fat/CRASH.LOG`, pstore).

**Record substrate** (`crates/core/records`, layout and reader `azos_rings::region::record`).
The kernel log, the decision records, the telemetry and the security records are rings of one region, every record behind one
32-byte envelope: an 8-byte stamp, the sequence number (the record's index in its ring since
boot), the timestamp and the clock it is on, flags, the source's own kind, the payload
length and the CPU (16 bits); the source is the ring's, in the region's header. A producer claims a slot with one atomic add on its ring's head and
stores the record between two stamps; it never waits and takes no lock, so an interrupt
handler that interrupts a producer gets a slot of its own, and a full ring overwrites its
oldest record. A reader writes nothing to the region and keeps a cursor per ring: it takes
slot `c` when its stamp is `2c+2`, re-reads the stamp after the copy, counts as lost what the
producer lapped, and drops (and counts) a whole slot whose envelope names another sequence
than `c`. No two producers store into one slot. A producer takes its slot with a
compare-and-swap from the even stamp of an older record and alone makes it even again. If a
stalled producer still holds the slot, the record that needs it is dropped and the stamp marks
its index, so every reader reports exactly that record lost, without waiting for the stalled
one. A producer that finds a newer record in its slot drops its own and leaves the newer one as
it is. The producer never waits in either case, and the ring's `lapped` word counts both. One reader, `Merge`, takes every ring at once and hands the records out oldest
first, each one after every older one published before it on any ring; a ring with a producer mid-store holds it back. The region is a kernel-owned memory
object a ring-3 task maps read-only (`MemObj klog.ring`, `READ|MAP`); the records written
before the page allocator exists sit in a small region in `.bss` (the kernel log's ring of
`KLOG_EARLY_ENTRIES`, the decision ring at its full depth) until `kernel_main` creates the
object (`kernel/src/boot/klog_region.rs`) and the handover copies them under their own
sequence numbers, so a decision's id names the same record before and after. With Kconfig
`DECISD_SEAL_MARK` or `AUDIT` the security ring, the region's last, is a segment of its own:
it starts on a page behind a header of its own (`azos_rings::region::record::Layout`), and its
pages are a second kernel object over the same frames (`MemObj klog.sec`, `READ|MAP`: the
decision server's, and the rows of the auditor role), which opens as a region of that one
ring. The producers write the ring where they did; `klog.ring` still holds every ring, so the
sink reads it as before. Each ring's descriptor names the version of its records' format (the
security ring's is `azos_seclog::VERSION`, the format's major), so a reader of the segment alone checks it before
it reads a record.

**Auditors** (Kconfig `AUDIT`): the readers of `klog.sec` build on one SDK,
`userspace/lib/audit` (contract version 1). It maps the grant, keeps the reader's cursor in the
reader's memory (any number of readers share the object; none writes it), refuses a ring of
another major of the records' format (seclog 6; the refusal names both versions), reports the
reader's own lap (`Lapped { from, count }`) and decodes every record as a reader of a later
minor must: an unknown class is `Class::Other` (the event says whether it is high value), an
unknown kind `Record::Opaque`, a longer record's extra bytes are ignored, the counts by class
have their 32 fixed slots, and a trust claim it does not know is `Record::Refused`, never
skipped. A reader's own lap is its loss, not a
declaration: the kernel declares the losses of `logd` alone. The reference auditor
(`AUDREF.ELF`, Kconfig `USERSPACE_AUDREF`) copies every record to its own ring of `SECn.TXT` files in
`/fat/AUDIT`, in `logd`'s line format (the store is `userspace/lib/logstore`, both sinks'), with
its own retention (`AUDREF_FILE_KB`, `AUDREF_FILES_KEEP`); see [services.md](services.md#audref).

**Security records** (Kconfig `SEC_LOG`, `crates/core/seclog`) are the substrate's fourth
ring, `SEC_LOG_ENTRIES` slots of a 208-byte payload, with an early ring at its full depth: the
decision records of the security rules (a microphone or camera stream, a destination let out
or refused, a capability denial, an image load, an update step, a login, a USB authorization),
copied as they are written within the rate cap `SEC_LOG_PER_S`, and the records of the `seclog`
task that chains and seals them (`anchor`, `seal`, `loss`, `held`, `sink-loss`). `logd` writes
every one, never filtered, as a line of module `@security` whose message carries every field
the chain hashes (`v4 <seq> <ts> <clock> <kind> <cpu> <flags> <payload hex>`, then a readable
kind and class), longer than a kernel log record's and never cut; it resumes the ring by its
last such line, writes a `logd` line `v4 seam` when it starts reading the ring afresh, and says
on its page (`MemObj klog.ack`) which security records it lost, which the kernel declares in
the chain. The console gets one `seclog: seal ...` line per seal. What is sealed by what, and
the forensic check, are in [security.md](security.md#sealed-security-log).

**Actuation telemetry** (`crates/core/actuation/src/logger.rs`) is the substrate's third ring,
`TELEMETRY_RING_ENTRIES` slots: a motor command, a mode change, a skill start or end, a
waypoint, an error, a sensor snapshot, each an event of the logger's 20-byte payload under the
envelope (its kind is the event kind). It has no early ring: a boot records it from the
handover on. A producer (the real-time motor loop, a fault handler) takes no lock, allocates
nothing and prints nothing, and a full ring overwrites its oldest record: telemetry is
loss-tolerant. `logd` writes it as lines of module `@telemetry`, at most
`LOGD_TELEMETRY_PER_SEC` a second of each kind and source. The robot extension turns `KLOG` on
(`USE_ROBOT`): the region is where a motor command or a user fault is recorded, so a robot image
always has it. A record stamped on the x86_64 TSC before its calibration carries
`FLAG_CLOCK_UNCALIBRATED` (its `ts` runs fast; `logd` marks a decision line `clock=uncalibrated`). The safety records (the e-stop latch, the
release floors, an effect's write-ahead record, the other safety violations) are not
telemetry: they keep the flight recorder's own ring and files below.

The kernel tracer (`region::trace`, `tracectl`) is not a ring of this region: it keeps another
clock (per-CPU cycle stamps), another full-ring policy (drop the newest) and other consumers.

**Structured log** (Kconfig `KLOG`; `crates/drivers/console/src/klog.rs`, `klog/wire.rs`). Each
line the macros above print is also a record of the substrate's kernel-log ring of
`KLOG_ENTRIES` slots of 320 bytes: the envelope (its kind is the level) and a payload of a
24-byte module path and a 256-byte message. The console path is unchanged: the line is
formatted once, before the console lock, as it already was, and the same bytes go out the
same way. A line older than the early ring's depth is only on the console. A `kprint!`
fragment (a line with no newline) is flagged and the record after it continues it; a line
longer than the console's 256-byte pre-format buffer is flagged as cut.

`logd` (`userspace/services/logd`, see [services](services.md#logd)) drains every ring of the
region with the one reader into a ring of files, `KLOGn.TXT`, under its `/fat/LOG` grant: the
kernel log's lines as they are, a decision record as a line of module `@decision` with its
id, rule, verdict, subject and numbers: the refusals and denials only (a placement per
migrating wake would push the kernel log out of the files in seconds), every rule with
`LOGD_DECISIONS_ALL`, and at most `LOGD_DECISIONS_PER_SEC` a second, what the limit holds back
counted on one line. `LOGD_FILE_KB`, `LOGD_FILES_KEEP`, `LOGD_MAX_LEVEL` and
`LOGD_POLL_MS` are its retention. `log [-n N] [-l LEVEL] [-m MODULE]` (`TOOLBOX.ELF`) prints
the last lines back. This is the durable kernel log for a running system; the pstore and
`/fat/CRASH.LOG` stay what they were, the record of a panic, and the flight recorder below
keeps its own queue to its own files (its records must reach the medium before an effect is
let through, which an overwrite ring cannot promise).

**Console ownership** (`console_defer.rs`). Ring 3 can own the UART with
interrupts on. A kernel line written meanwhile waits in a bounded buffer
(`CONSOLE_DEFER_BYTES`) that the owner drains: a kernel writer that finds the console owned, or a residual waiting,
appends to the buffer in order and returns, waiting for the owner only as long as
one of the owner's lock holds. The owner writes its line with interrupts on, then
drains what was deferred, chunk by chunk, each copied out under the lock and written
with it released, and gives the console back in the lock hold that sees the buffer
empty. Each drain has a byte budget, so a kernel printer faster than the wire cannot
keep the owner from returning; a residual is drained by the next kernel line, the
next owner, or the idle loop. A kernel writer in task context takes the same
ownership; one in an interrupt handler or under a spinlock puts at most one chunk
of the residual on the wire and defers its own line.

**Flight recorder.** `crates/core/actuation/src/logger.rs` keeps fixed-size
32-byte records in RAM, one single-producer queue per CPU (`LOG_QUEUES`, each
`LOG_QUEUE_ENTRIES` deep, a power of two), and a log flusher task writes them, in
the order they were pushed on any CPU, to `/LOG/LOGnnnnn.BIN` (a five-digit
monotonic session serial), rotating when a file exceeds `LOG_FILE_ROTATE_BYTES`.

| Part | Layout |
|------|--------|
| File header (16 bytes) | `RBL1`, version u16, state records u8, reserved u8, session serial u32, open timestamp (low word) u32; the state records (the e-stop latch, the release nonce floor, the release-key pin and the changes of keys begun and not over, as of the open) follow it |
| Record (32 bytes) | timestamp u64, kind u8, flags u8 (1: a write-ahead effect record; 2: a latch or release written after newer opening state records, history the replay does not take the latch from), 2 bytes padding, 20-byte payload |

Nothing is evicted: a queue with no room for a record refuses it, counted in
`events_dropped` (a reversible effect is refused with a receipt instead), so a
record the recorder took reaches the medium or is still in RAM. Of each queue,
`LOG_QUEUE_SAFETY_RESERVE` slots are kept for safety records (an e-stop latch or
release, the boot replay's restore record, the release nonce floor, the
release-key pin); a stop's record may use half of them. A push takes its queue's
one writer handle with interrupts off and a number from one counter (a handle
another CPU holds is waited for, a bounded time, not taken for a full queue; a
safety record or a stop whose queue is full goes to another one); the flusher,
the one consumer, merges the queue fronts by that number and keeps the batch it
took until an `Ok` fsync of a file that holds it, writing it again otherwise.
`logger_analytics` counts the records lost as busy (`events_busy`), the rounds a
push waited (`busy_waits`) and the numbers the flusher stepped over (`holes`). Real-time producers never wait: durable entry
points queue and wake the flusher instead of flushing in the caller. The
invariants and their tests: [effects.md](effects.md#durability-invariants-of-the-recorder). The
recorder is where durable decision receipts, the per-fault crash record, safety
violations and the e-stop log land.

**No procfs.** The kernel publishes no text files: what `/proc` and `/sys` once
carried is in the introspection tree (`system/`, `memory/`, `fs/`, `devices/`, the admin task list, the views), the vDSO clock and
`DOMAIN_UPTIME` (the uptime). A Linux binary's `/proc` is the Linux runtime's
(`userspace/lib/linux_rt`, ring 3).

## Lockdep

Source: `crates/core/sync/src/lockdep.rs`, `crates/core/sched/src/lockdep_log.rs`, Kconfig
choice `LOCKDEP_N` / `LOCKDEP_KTEST` / `LOCKDEP_Y` (the last two in development
builds only), cargo feature `lockdep`.

A lock's class is the site of its constructor (`#[track_caller]`). At each
acquisition, from the first lock the boot CPU takes, the checker records the
"A held, B taken" class pair in a fixed lock-free table (`LOCKDEP_EDGES`) and
reports the inversion when B then A is already recorded (before the spin, so a
real deadlock is reported rather than hung). A longer cycle is reported too: the
pairs already recorded are searched for a way back from B to A, and the report
names the lock held, the lock taken and each step of that way with the two sites
it was seen at. The search keeps its own table per CPU (`LOCKDEP_CLASSES`), takes
no lock and allocates nothing. It also reports taking a lock the
holder already holds, a class waited for in interrupt context and taken with
interrupts on (`LOCKDEP_IRQ_INFERENCE`; a `try_lock` in interrupt context does
not wait, and a lock waited for while it is held is checked like any other), object-level and scope violations
(`LOCKDEP_SCOPE_CHECKS`), a sleep or device wait with a spinlock held, and a lock
held on return to user mode. Checked chains are cached (`LOCKDEP_CHAINS`).
Every hold is timed per class (`LOCKDEP_HOLD_BUCKETS`); a spinlock held past
`LOCK_MAX_HOLD_US` is a violation with `LOCKDEP_HOLD_ENFORCE`, a note without.
A sleeping lock contended by real-time tasks on two CPUs is a note
(`LOCKDEP_RT_CROSS_CPU`). Reports are queued once each (`LOCKDEP_REPORTS`) and
never printed from a lock path: the ktest runner prints them and fails the
running test; with `LOCKDEP_Y` outside ktest the log flusher task prints them
(`lockdep_log::drain`). Notes fail nothing. Without the feature no lock carries
a field or a call of it.

Three kinds of class are not `SpinLock` or `Mutex` (`crates/core/sync/src/lockdep_order.rs`):

- **Raw locks**, an atomic word spun on with interrupts off: the task pool, the
  run queues, the donation slots, the timer heaps, the ASID allocator, the SMT
  core claims, the Domain CPU ceilings and pressure cells, the slab classes and
  the page-table window. On x86_64 a CPU
  that spins on one answers no shootdown, so lockdep takes a shootdown to wait
  for every raw lock some CPU has waited for.
- **The shootdown.** `azos_mm::shoot` is the only way to an invalidation that
  waits for other CPUs (`tools/lint/shootdown_lint.py`), and it is a wait to
  lockdep whether or not a CPU had to answer. One under a raw lock is a cycle,
  and so is one under a lock that a raw lock's holder has waited for. One under
  a `SpinLock` is not: its waiters answer while they spin.
- **User-copy sections and parked page-table words.** A shootdown waits for the
  sections, a walk may wait for a parked word, and the CPU that parked it shoots
  it down before it lifts the park. A walk that may wait inside a section, or
  under a raw lock, is a cycle.

The rules are the same on the three ISAs, though only x86_64 needs an answer
from a CPU with interrupts off: the code that takes these locks is shared. A walk
that waits for a parked word under a raw lock is reported by the same rule, though
no ISA both parks words and needs that answer.

## Hung tasks and stuck CPUs

Source: `crates/core/sched/src/hung.rs`, `crates/core/sched/src/hung_chain.rs`, `crates/core/actuation/src/sys_wdt.rs`
(`hung_pass`), `crates/core/syscall/src/trap/irq.rs` (`tick_work`), Kconfig `HUNG_DETECT`,
`HUNG_ACTION`, `HUNG_TASK_TIMEOUT_MS`, `HUNG_CPU_TIMEOUT_MS`.

A step of the system watchdog's 500 ms pass, not a task of its own. It samples
counters the scheduler and the QSBR hooks already keep, so nothing is added to
the syscall, IPC or context-switch paths; the only per-tick work is
`hung::tick`, a depth load and a store in the timer interrupt. Every finding
is a `kwarn!` line and a `Rule::Hang` decision record (subject: the task's tid
or the CPU's id; numbers: ms waited, `kind << 32 | culprit tid`, `action << 32 |
detail`), then the action of `HUNG_ACTION`: none, stop the culprit, when it is a ring-3 task, so its
supervisor respawns it (the callers get a peer-died completion), or latch the
e-stop (`SAFETY_ESTOP`, action 15). Development builds default to none. A
report that took no action is an `admit` record and stays in the ring; one that
acted is a `refuse` record and also goes to the durable sink.

**Hung task.** `Blocked`, on a wait that names who must end it, and its
voluntary plus preempted switch count unchanged for `HUNG_TASK_TIMEOUT_MS` awake
(a suspend does not count, [time.md](time.md)). The
waits that name an owner are the wait graph's edges: a call waiting for its
reply (and a `FastIpcClient` wait with no edge), a kernel mutex, a user driver
serving a kernel request, a FAT claim. Never hung, however long: a server
waiting for calls, an idle worker on a wait queue, a ring or event-port wait, a
timed sleep (no owner), a PI futex wait (a user lock; interruptible on Linux
too). Reported once per hang; a task that runs again is watched afresh.

The culprit is the task at the end of the waits (`hung_chain::held_up_by`): when
a service has called a driver that neither accepts nor answers, the service's
own callers run out of time with it, and it is the driver that is stopped, not
the service. A wait is followed only if that same wait has itself stood for the
timeout. A task whose own wait is younger than half of it has run meanwhile and
answered nobody: it is the culprit, whoever it calls at the moment, so a program
cannot have a healthy server stopped by keeping a client waiting. In between
there is no culprit yet: with `HUNG_ACTION_RESTART` the wait is asked about again
at every pass, until the younger wait ends (its task is the culprit) or has stood
as long (what it waits for is), and only then is a second line written. A chain that ends at input from outside (a shell that waits for a
key) has none. This is how a hung driver is found: with
`HUNG_ACTION_RESTART` it is stopped, and the component manager starts it again.
A loop that nobody calls is not seen here and is watched by what it leaves
behind: the wheel, flight and enforcement loops count their own passes, which
the hardware watchdog's feed judges (`liveness.rs`), and a row that declares a
period has its output judged stale (`bus_stale.rs`). Not detected: a lost timer
wake (a sleeper past its deadline), because a timed sleep names no owner.

**Stuck CPU.** Another CPU's QSBR word (`qsbr::cpu_word`) is odd (in the
kernel) and unmoved for `HUNG_CPU_TIMEOUT_MS` (no kernel entry, exit, idle or
switch), and no timer tick found the CPU preemptible in that time. The second
test is what separates a CPU that cannot schedule (preemption off in a loop,
interrupts masked, a lock nobody releases) from a kernel task that yields in a
loop with nothing else to run. An idle or user-mode CPU is quiescent, so an
idle CPU with its tick stopped is never a suspect. Needs `RCU_QSBR` and a
second CPU; the CPU running the watchdog pass is not read, and for CPU 0 the
hardware watchdog (fed from CPU 0's timer interrupt) is the backstop.

**Against Linux.** `hung_task` samples the same way (state D, `nvcsw + nivcsw`
unchanged for `hung_task_timeout_secs`, 120 s) but over every uninterruptible
sleep, which includes the idle kernel threads', so it needs exceptions and
reports the blocked task without its owner; here only waits that name an owner
count, the owner is in the record, and the timeouts are per preset (seconds on
a robot). `softlockup` is a per-CPU high-priority thread that must get to run
(20 s) and `hardlockup` an NMI that finds the CPU's interrupt count still;
here there is no per-CPU thread and no NMI, so one peer reads the CPU's QSBR
word, which is odd and still only in the kernel with nothing scheduled, and the
tick stamps the last time it found the CPU preemptible. The action differs
too: Linux warns or panics (`hung_task_panic`, `softlockup_panic`); here a
warning and a record always, then the preset's choice, and a safe stop of the
actuators is a latch, not a panic.

## Fault injection

Source: `crates/core/chaos/src/lib.rs`, Kconfig `CHAOS` (development builds,
refused with `SECURE_BOOT_ENFORCED`), `CHAOS_SEED`, `CHAOS_TIMER_DELAY_US`,
kernel feature `chaos`.

A fixed set of named points fails the way the real fault would: `frame-alloc`
(the frame allocator answers out of memory), `heap-alloc` (the kernel heap
answers null; tests only, refused on the command line), `ipc-send` (a channel
send is refused), `timer-wake` (sleepers are woken `CHAOS_TIMER_DELAY_US` late),
`spurious-irq` (an IPI with no cause) and `disk-io` (a block read or write
fails). A point is armed with a rate (one firing in `rate` calls) and an optional
skip count, from a test or with `chaos=<name>:<rate>[,...]` on the kernel command
line, which takes effect once boot init is done. Which calls fire follows a
per-point generator seeded from `chaos_seed=` (default `CHAOS_SEED`), so a seed
and a call order repeat the same failures. Each point's rate, calls checked and
firings are in the introspection tree's `chaos/`. With the feature off every
point is a constant `false`.
