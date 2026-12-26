# Privacy

What personal or sensitive data the system collects, where it lives, how long it
stays, who reads it and how it is forgotten. The kernel's own mechanisms are in
[observability.md](observability.md) and [security.md](security.md); this page is
the inventory over them and the requirements a new data kind must meet before
it is added.

## Requirements

1. **Names and counters, not content.** Telemetry is an event name plus counters.
   No text, audio, image, coordinate or identifier of a person goes into a
   counter, a record or a log line. There is no upload "to improve the product".
2. **Records hold digests, not content.** A record that must refer to private
   input must carry a digest of it. A short input (a name, a phrase) can be
   guessed from a plain digest, so such a digest must be keyed with a per-user
   record key, and destroying that key must destroy the meaning of every record
   that used it. A kind that needs this holds no such record until the key
   exists.
3. **A declaration is a claim, never a control.** A manifest that says its data
   is private or harmless decides nothing. How sensitive a flow is must follow
   from the capabilities the row actually holds (the channel, capability type or
   volume the data passes through), fixed when the topology is signed. A check
   that reads a declared attribute is not an access control.
4. **No sensor without an indicator.** A microphone, camera, location or screen
   capture must not start unless the indicator that tells the person it is live
   can really be shown; when it cannot, the open must be refused.
5. **Every kind has a retention and an erase path.** A kind that is kept must
   have a bound in time (not only in size), a reader, and a way to forget it. A
   kind that cannot be erased must not be kept.
6. **Personal data stays on the device by default.** Leaving the device must need
   a per-destination grant and an admitted-egress record (destination class,
   byte count, keyed digest).
7. **No stable hardware identifier on the wire by default.** A device identifier
   in an address, header or attestation must be opt-in.
8. **Biometric templates** (a voiceprint, a face embedding) are special-category
   data: they must be enrolled on the device only, in a sealed per-user store,
   never exported, never written to a record, erasable, and off by default.

## Inventory

Retention is the default of the shipped profile, and every bound named is the
one the code enforces. Where a kind is written by a Domain, the reader column
names who may open it.

| Data | Where it lives | Retention by default | Who reads it | How it is forgotten |
|---|---|---|---|---|
| Kernel log lines (`KLOGn.TXT`) | `logd` ring of files on the log volume | Bound: `LOGD_FILES_KEEP` files of the file size; oldest file reused | Any row that reads the log volume; the console | Rotation by file count |
| Security records (mic, camera, egress, denial, login, image load, update) | Sealed ring in memory; `logd` copies as `@security` lines | Ring depth `SEC_LOG_ENTRIES`; copies follow the log files above | `decisd` and the auditor-role rows; the copies by whoever reads the volume | Ring overwrite. The chain folds the payload, so a copy cannot be edited without failing the verifier |
| Audit copies (`SECn.TXT`) | `/fat/AUDIT`, written by `audref` | Bound: `AUDREF_FILES_KEEP` files | Rows that read `/fat/AUDIT` | Rotation by file count |
| Decision records | Ring in memory (`klog.ring`); the log carries `@decision` lines | Ring depth; reset at boot for the ring, files as the kernel log | Holders of `endpoint.decisions` (the neverallow `decision-records-readers` names them), each of whom reads the records of every Domain; a gateway's export-only right reads only those of the Domains whose row says `export_decisions = true` | Ring overwrite; files by rotation |
| Flight recorder | `/LOG/LOGnnnnn.BIN` | Bound by its own file ring | The log-reading rows and `why` | Rotation |
| Actuation telemetry | Ring in memory; `@telemetry` lines | Ring depth; rate-capped by `LOGD_TELEMETRY_PER_SEC` | As the kernel log | Overwrite; rotation. Payloads are event kind plus numbers; a position or waypoint is not a counter and is not to be logged as one |
| Crash dump (`CRASHn.DMP`) | Root of the first write tree of the faulting Domain | `CRASHDUMP_FILES` slots per Domain, oldest overwritten | The Domain's own tree; `why crash` over a read-only root | Slot reuse. Holds registers, a stack window (`CRASHDUMP_STACK_BYTES`), maps, recent decisions of the task and the image hash. A stack window can hold what the task held, so a Domain that handles private input is marked `nodump` (below). A Confidential image writes none (`CRASHDUMP` off) |
| Core file | Same tree; development builds only (`CRASHDUMP_CORE_*`) | `CRASHDUMP_CORE_KB` budget | The Domain's tree | Slot reuse. Copies writable memory: never in a build that handles private input |
| Kernel panic record | `/fat/CRASH.LOG` (`CRASH.OLD` for the previous), pstore region in RAM | 64 KiB cap, 128 entries of at most 512 bytes | Whoever reads `/fat` | Rotation to `CRASH.OLD`, then replaced. pstore is cleared once the file has the entry |
| Trace and profile | Per-CPU ring in memory; `tracectl` stream | Ring depth, off unless enabled | The rows the topology grants the tracer to | Overwrite; nothing is written to disk unless the operator streams it |
| Inspect tree and metrics | Computed on read | None kept | The rows the topology grants the inspect tree to | Not stored |
| Swap pages | Swap area, per-boot AES-CTR key | Until the page is read back or the boot ends | The kernel only | The key is lost at reboot, so a previous boot's swap is unreadable |
| Camera frames | Frame ring owned by the camera driver | The ring depth | The rows granted the frame reader; each open is a security record and a log line | Overwrite. Frames are zeroed when allocated, not when freed |
| Microphone capture | Capture arena in the client's memory object; a record at open | The client's choice: the kernel cannot scrub memory the client keeps | The client that opened the stream | The client releases the arena. The capture record holds rate and reason, never samples |
| Network addresses | In the stack's tables; destination IPs in egress records | Table lifetime; records as the security records | The stack; record readers | Table expiry; records as above. Every IPv6 interface identifier, link-local and SLAAC, is an RFC 7217 stable opaque identifier (RFC 8064 §3): a keyed hash of the prefix, the interface and the duplicate-detection counter, so the MAC never appears in an address and two prefixes give unrelated identifiers. The key is drawn from the seeded entropy pool and held in RAM with the stack's other keys; the stack has no store, so the key and the addresses change at each boot. No IPv6 address exists before the pool is seeded. The MAC address of a NIC that brings none is derived from the board seed and stays the same (`NET_MAC_DEVICE`), or is new at each boot |
| Inference prompts and KV state | The inference server's memory | None kept: the server takes one tensor in and gives one out, and holds no prompt | The inference server | Not stored; session state, if a contract adds it, must be zeroed at detach and sit in memory no other Domain maps |

A kind a contract adds enters this table in the same change as that contract.

## The topology row

| Key or rule | Where | What it does |
|---|---|---|
| `nodump = true` | `[task.NAME]` (format minor 18) | A fault of this Domain, or of a Domain it creates, writes no crash dump and no core file. The flight-recorder error record (task, status) is still written. A spawn, the autorun loader and a Linux `execve` set it before the row's image runs. Nothing clears it at run time, and an installed fill must say it as its slot does |
| `export_decisions = true` | `[task.NAME]` | The Domain's decision records may leave the machine through a gateway's export-only right; absent, they stay |
| neverallow `decision-records-readers` | any grant on `endpoint.decisions` or `endpoint.rpc-decisions` | Only the decision server, the readers it names and the auditor-role rows may hold one; a holder reads the records of every Domain |
| neverallow `trace-readers` | any trace grant (`kind = "log"`) | Only the tracing tool's row may read the whole machine's trace; a signed topology that gives it to another row is refused |
| neverallow `usb-names-named-rows` | the view `inspect.usb` | Only the prompt that asks an administrator about a USB device reads its maker, name and numbers; the public tree has its class, speed and port |

## Consent

- A capture is requested for a purpose and a duration, shown by the indicator
  (rule 4) and ended by an end record that names the duration.
- A record of a capture is written when the stream is open, not when the request
  was admitted, so a request that failed later leaves no claim of a live stream.
- A consent text names the destination and the retention of whatever it asks to
  send or keep.
- Another person in the room never consented. A wake or a capture that is not
  accepted keeps nothing.

## Review and the erase path

A change that adds a data kind adds its row to the table above, its retention
bound in time and the way a person erases it. The reviewer checks the row before
the code. A plaintext copy outside the sealed chain (the `KLOGn.TXT` and
`SECn.TXT` files) is erased only by the file ring, so a kind that must be
forgotten at once must be written only inside the sealed chain, under a per-user
key whose destruction erases it.
