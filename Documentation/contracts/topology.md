# Topology contract

What the kernel promises the signer of a topology, the author of a service and the author of a program about
admission, image identity, the cost of starting a program, the start of components and what the loader refuses. It
links to the pages that own each fact and does not copy them: [design/static-topology.md](../design/static-topology.md)
for the file formats and rows, [memory.md](../memory.md) for the frames a kept image holds,
[contracts/image-relro.md](image-relro.md) for RELRO, [contracts/image-placement.md](image-placement.md) for the
addresses a program gets.

## 1. What the boot admits, and in what order

A signed topology is the pair `CAPS.TOM` and `SCHED.TOM` with their `.SIG` sidecars (`crates/core/topology/src/paths.rs`).
`install_topology` follows this order and stops at the first refusal.

| Step | What is checked | Refusal |
|---|---|---|
| 1 | The three files are all there and each fits its buffer (`TOPOLOGY_CAPS_MAX_KB`, `TOPOLOGY_SCHED_MAX_KB`). | `Incomplete` |
| 2 | `CAPS.SIG` verifies over the exact bytes of `CAPS.TOM` against `TRUSTED_PUBKEY`. No byte is interpreted before this passes. | the signature |
| 3 | The top-level binding keys are read from the verified bytes (`parse_binding`). | the parse |
| 4 | `sched_sha256` equals the SHA-256 of `SCHED.TOM`; `device` equals this device's id; `counter` is at least the stored floor. | the hash, `Unprovisioned`, a replay |
| 5 | `SCHED.TOM`, then `CAPS.TOM` are parsed. A key newer than the declared format minor is refused, never dropped. | the parse |
| 6 | The staged packages are merged into the candidate and checked with its rows. | the package |
| 7 | Admission runs on the candidate: class budgets, imports against the name server, schedulability, and the `neverallow` rules below. | the first rule broken |
| 8 | The candidate is published once; the slot is read-only afterwards. | a second `init` |

The floor of step 4 rises when the boot is confirmed on a build with A/B slots (`BOOT_SLOTS`), and at admission on one
without; a signed file that carries the early-floor mark raises it at admission where the build honours the mark
(`TOPOLOGY_EARLY_FLOOR`). It never goes down. The signature, the device and the floor are the reasons an older file put back on the volume is refused. The
numbered list with the keys and canaries is in [design/static-topology.md](../design/static-topology.md#loading-and-installing).

### Rules no topology may break

`crates/core/topology/src/neverallow.rs` holds the table in the kernel image. A topology file cannot add an exception.
Every rule is checked at step 7. The rules whose `always` field is set are the ones the kernel's safety rests on;
`check_always` applies them alone.

| Rule | What it forbids |
|---|---|
| `actuation-outside-actuation-row` | a motor, PWM, GPIO write or buzzer grant on a row that is not an actuation row |
| `desktop-grants-no-motor` | a motor on any row of a desktop image |
| `names-import-and-service-export` | a row that both imports names and serves an endpoint or registers a driver |
| `actuation-grant-not-transferable` | DUP or TRANSFER on an actuator grant |
| `proxy-endpoint-not-realtime` | a real-time row on a proxy endpoint |
| `proxy-endpoint-served-by-rpcsrv-only` | a proxy endpoint served by any row but `RPCSRV.ELF` |
| `msi-slot-one-device` | one `msi.<k>` slot driving two devices |
| `msi-grant-not-transferable` | DUP or TRANSFER of an MSI slot or of a device register while an MSI slot is held |
| `endpoint-grant-transfer-server-only` | DUP or TRANSFER on a task-hosted endpoint by a row that does not serve it |
| `keys-grant-masked` | `keys` with every operation; the session and login operations belong to the SSH and login rows |
| `safety-read-device-not-ring3` | ring-3 registers or line of a device a safety decision reads |
| `record-objects-designated-rows` | `klog.ring`, `klog.ack` or `klog.sec` on a row not designated for it |
| `decision-records-readers` | the decision endpoints on a row that is not a named reader or an auditor |
| `ssh-row-needs-login` | the SSH row with no key (no `[login.NAME]` row), unless its port stays closed until an administrator adds one at the console (`CONSOLE_FIRST_USER`) |
| `linux-row-native-only` | agent, mobility, replay or label attributes on a non-native row |
| `projection-endpoint-reserved` | any grant on a projection endpoint |
| `input-regions-designated-rows` | the input regions on a row not designated for them |
| `agent-row-needs-egress-limit` | an agent whose class has no egress limit below full |
| `safe-row-minimal-authority` | a `safe = true` row that is not the name server or log sink, or holds more than they need |
| `pressure-service-needs-reserve` | the pressure service without locked frames and a CPU profile of its own |
| `install-target-installer-only` | a grant on `block.install_target` by any row but `INSTALL.ELF`: its holder may have the kernel ask the person at the machine for a whole disk |
| `required-row-system` | a `required = true` row that is not platform code the component manager starts at boot |
| `pressure-service-holds-only-its-list` | a Domain grant (`victim.<ROW>`) held by any row but the `[pressure_service]` task, by it for a row it does not end, or with rights other than `READ` and `WRITE`; and any other Domain grant of that task |
| `bus-actuator-outside-actuation-row` | a ring-3 row that is not an actuation row holding `WRITE` on an I2C or SPI device the topology marks `class = "actuator"` on any grant |
| `device-allow-not-on-certifiable` | a `[device_allow.NAME]` row in a certifiable build or the static separation posture |
| `net-grant-stays` | a network grant (`kind = "net"`) carrying `DUP` or `TRANSFER` |
| `trace-readers` | a trace grant (`kind = "log"`) past the holder's own Domain on any row but `TRACECTL.ELF` |
| `ssh-row-starts-no-shell` | a grant on `SH.ELF` or `LOGIND.ELF` in the row of `SSHD.ELF` |
| `root-directory-named-rows` | a grant on `/` on any row but the ones the table names |
| `usb-names-named-rows` | a grant on `inspect.usb` on any row but `TERMD.ELF`, `LOGIND.ELF` and `SSHD.ELF` |

## 2. Image identity and what an exec costs

An image is identified by the SHA-256 of its bytes. The topology row of a program is bound to that digest; a spawn
whose digest no row names is refused (`plan_spawn` in `azos_caps::spawn_policy`), and so is one with no topology row
(`has_row` in `crates/core/syscall/src/spawn.rs`). Three records stand between the file and the digest:

- the content stamp of the file system (start cluster, size, the volume's write epoch): the same stamp is the same bytes;
- the digest cache (`EXEC_DIGEST_SLOTS` entries), keyed by the stamp;
- the kept frames of an image already spawned (`EXEC_IMAGE_CACHE_KB`, `EXEC_FRAME_SLOTS`).

Any write to the volume, mount or unmount changes the epoch and drops what depended on it. On a removable volume
`EXEC_REMOVABLE_REHASH` turns the digest cache and the kept frames off: every spawn reads and hashes.

What a native spawn reads and hashes, by case (`spawn_path_ex`, `read_image`, `image_cache::read_verified`):

| Case | When | Bytes read | Bytes hashed | Memory held while it runs |
|---|---|---|---|---|
| Saved frames at fixed placement | `EXEC_IMAGE_CACHE_KB` is not 0 and the stamp matches an image spawned before | none | none | no bounce buffer; executable pages shared, the rest copied from a kernel template, all of them charged to the spawner |
| Saved text with ASLR | a native program has verified executable frames for this stamp | file data for the private load | as for a digest hit or miss | one bounce buffer and the shared executable frames |
| Digest hit | the stamp is in the digest cache, no frames kept (the cache is 0, or the image was evicted) | once | image up to `EXEC_BOUNCE_KB`: none. Larger: once, while the load copies it, and a changed byte refuses the spawn | one of `EXEC_BOUNCE_SLOTS` buffers of `EXEC_BOUNCE_KB`; a larger image streams through it |
| Bounce miss | no digest known, image up to `EXEC_BOUNCE_KB` | once | once, in the same pass | one bounce buffer |
| Stream miss | no digest known, image over `EXEC_BOUNCE_KB` and up to `EXEC_STREAM_MAX_MB` | twice: once to identify, once to load | twice | one bounce buffer |

A streamed image is judged before it is read whole, by the start of its file (`crates/core/image/src/image_head.rs`): its
headers and its notes. The first 4096 bytes are read, and more when a note ends past them, up to half of `EXEC_BOUNCE_KB`. A
note that ends past that, or past the end of the file, refuses the image: it may name a system image. The load lays the
judged bytes over what it reads again, so the digest covers the bytes that were judged and those are the ones that run. The
build keeps the headers and the notes of its own programs in the first 4096 bytes, which every `EXEC_BOUNCE_KB` reads:
`tools/image/sysimage_pack.py` places the note that names a system image there, and `tools/lint/elf_relocs.py` refuses a
program that ends them later. The console says why an image is refused (`[EXEC] image REFUSED: ...`) and which program it was
(`[SPAWN] REFUSED: NAME -- its image does not load`).

An image over `EXEC_STREAM_MAX_MB` is refused with `NoMemory`. A spawn that finds every bounce buffer taken waits for
one; the bytes are billed to the spawning Domain while it holds the buffer, and the buffer is zeroed before another
Domain takes it. With `EXEC_IMAGE_CACHE_KB` at 0 only the digest cache remains. With `USER_ASLR`, a native program can reuse
its verified executable frames at a new address. The spawn still takes a bounce buffer for the private segments. The frames a kept image holds are described in [memory.md](../memory.md).

## 3. How components start

The kernel starts the component manager and nothing else in ring 3 (`kernel/src/boot/launch.rs`); every other
program is a row the manager starts from the plan it reads.

- **Endpoints exist before any server.** `declare_endpoints` (`kernel/src/boot/topology.rs`) creates every endpoint the
  topology grants, unclaimed, in row order, before anything is spawned. A client finds an endpoint by its pool index, which
  follows the topology and not the spawn order.
- **A call before the first accept waits.** A call on an endpoint with no server queues on the endpoint
  (`crates/core/ipc/src/ep_queue.rs`) and is answered when a server accepts. A component therefore does not need its
  servers to be up to be started, and the manager does not wait for a first accept. If a server exits before its first
  accept, the manager restarts it by the strategy of its row and a call in flight receives the drain code; it does not hang.
- **`settled`.** Once, when nothing is waiting to start and nothing is stopping, the manager prints
  `[compmgr] settled started=N dormant=D blocked=B unstartable=U of=T`, and ` pending=P` when deferred rows still wait
  and ` unneeded=N` when a row has nothing to do on this boot (`VMMD.ELF` with no guest declared).
  `blocked` counts rows whose dependencies are not met, `unstartable` the rows left out of the plan or down (an image missing
  from the volume) and `dormant` the lazy rows that start on their first call. A boot is complete when `blocked` and
  `unstartable` are 0 and `started + dormant + unneeded` is `of`.
- **`install`.** A row is `required` (its image is on the volume; a missing one is recorded, the row is left out of the
  plan and the build reacts) or `deferred` (it waits for a package whose signer or digest the row names in `filled_by`;
  its dependents are blocked as pending, not failed). The static postures admit no deferred row.
- **`required = true`** is a different key: the row can hold back the confirmation of a boot, so
  `required-row-system` limits it to platform code the manager starts at boot.
- The manager sleeps in its port. It has no timer while every child is watched and nothing waits for a cooldown.

## 4. What the loader refuses

The loader checks every `PT_LOAD` before it maps anything (`crates/core/image/src/elf_bounds.rs`). All checks are
bounds with checked arithmetic: a hostile header refuses the image and never resets the board.

| Segment refusal | Meaning |
|---|---|
| `NullGuard` | the segment starts below the null guard |
| `StartAboveLowMax` | it starts at or above the user low limit |
| `EndOutOfRange` | its end overflows or lands past that limit |
| `FileSizeOverMemSize` | `p_filesz` is larger than `p_memsz` |
| `FileRangeOutOfBlob` | the file range overflows or leaves the image |
| `Descending` | it starts below the previous segment's end |
| `UnderAligned` | its `p_align` is below the kernel's page: linked for a smaller granule |
| `SharedPageMixedPerms` | it shares a page with the previous segment under different permissions |
| `ExecMapsHeaders` | an executable file range covers the ELF or program headers |
| `Span` | a position-independent foreign image does not fit between the guard and the lowest address something else owns |

Permissions come from `p_flags`: a writable segment maps read-write and never executable, an executable one maps
read-execute, any other read-only.

A **native** image must also meet the relocation contract. A **foreign** image (another ABI) is loaded as it is: it
must be static, its relocations are its own, and it relocates and seals itself.

| Image refusal | Applies to | Meaning |
|---|---|---|
| `ElfType` | native | `e_type` is neither `ET_DYN` nor `ET_EXEC` |
| `Interp` | native | it asks for a dynamic linker; there is none |
| `ForeignInterp` | foreign | it asks for a dynamic linker; only static foreign images run |
| `Form` | native | a dynamic tag other than a relative relocation (a library, PLT, REL, text relocations); a packed table of relative ones (`DT_RELR`) is accepted |
| `Type` | native | a relocation that is not this machine's `R_*_RELATIVE` |
| `Target` | native | the relocated word is outside every writable segment |
| `Table` | native | the dynamic or relocation table cannot be read whole |
| `Relro` | native | `PT_GNU_RELRO` is repeated or is not inside one writable `PT_LOAD` |

With `USER_ASLR` the kernel places a native image, its stack, its mmap area and its vDSO, each by its own draw, and
relocates the image before any task runs in it; a foreign image and a boot with no seed keep the fixed addresses
([contracts/image-placement.md](image-placement.md)).

RELRO is sealed after relocation and stays sealed for the life of the process; the range comes from headers already
validated. See [contracts/image-relro.md](image-relro.md).
