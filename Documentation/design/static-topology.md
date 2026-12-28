# Static topology

The static topology is the signed, declarative description of what runs on a
machine and what each part of it is allowed to do: the scheduler classes, the
task rows with their capability grants, memory budgets and real-time
profiles, and the rows for devices, package signers, remote peers, guests,
network rules and similar system-level objects. The kernel reads it once at
boot, checks it, and keeps it read-only for as long as it runs. Every task
that is started later takes its capabilities, class and budgets from it.

The topology is two text files in a restricted TOML subset, `CAPS.TOML` and
`SCHED.TOML`, parsed by a small allocation-free parser into a fixed-size
`Topology` value. This note describes the formats the parser accepts,
how the files are authenticated and installed, and which checks run before a
topology is published.

Source: `crates/core/topology/src/lib.rs`, `crates/core/topology/src/types.rs`,
`crates/core/topology/src/parser.rs`.

## Where it lives

All of the code is in the `azos_topology` crate (`crates/core/topology`). The
crate is `no_std` and does not allocate. Its modules:

| Module | Role |
|--------|------|
| `parser` | Parses `SCHED.TOML` (`parse_sched`) and `CAPS.TOML` (`parse_caps`, `parse_binding`). |
| `types` | `Topology`, the row types, the fixed pools and the admission checks (`Topology::admission_check`). |
| `signed` | The signed-file loader (`fill_signed`, `load_signed`) and the boot source policy (`decide`). |
| `verify` | Signature verification of the file bytes against the trusted key (the configured algorithm, `SigAlg::CONFIGURED`). |
| `paths` | The on-disk file names. |
| `deadline` | Feasibility of the declared real-time profiles. |
| `memory` | Frame budgets and memory admission. |
| `neverallow` | Grants that no topology may make. |
| `placement` | Where a driver row runs and whether it may move. |
| `emit` | Writes a `Topology` back out as the two files. |
| `builder` | The built-in topology (`fill_default_minimal`). |
| `state` | The single read-only slot that holds the installed topology. |
| `device_record` | The device id and the counter floor the binding keys are checked against. |
| `apply` | The pure half of applying a row's class and priority to a task. |

The kernel side is `install_topology` in `kernel/src/boot/topology.rs`.

Source: `crates/core/topology/src/lib.rs`, `kernel/src/boot/topology.rs`.

## Files

| File on the volume | Contents |
|--------------------|----------|
| `/fat/CAPS.TOM` | Task rows and every other row kind, plus the binding keys (device, counter, SCHED hash). |
| `/fat/CAPS.SIG` | A `DSIG` (`azos_crypto::sig`): magic, the signature algorithm's id, the signature's length and a signature over the exact bytes of `CAPS.TOM` (72 bytes for Ed25519). |
| `/fat/SCHED.TOM` | The `[sched]` section and the scheduler classes (and, when built with the `energy` feature, the energy model). |

The text formats are called `CAPS.TOML` and `SCHED.TOML`; the file names are
the FAT 8.3 short names. The kernel's FAT32 driver matches short names only,
so a name such as `CAPS.TOML` would be stored under a generated alias that no
loader could guess. For the same reason the signature sidecar shares the
base name of the file it signs.

There is no signature file for `SCHED.TOM`. `CAPS.SIG` covers `CAPS.TOM`, and
`CAPS.TOM` carries the SHA-256 of the `SCHED.TOM` it was signed with, so one
signature authenticates both. A `SCHED.SIG` left on a volume is ignored
(`SCHED_SIG_PATH` is kept only so tools can name it).

Source: `crates/core/topology/src/paths.rs`, `crates/core/topology/src/signed.rs`.

## The accepted syntax

The parser accepts a subset of TOML and refuses everything else with a
`ParseError`. It is single pass and line oriented, borrows every string from
the input buffer, and never allocates. The kernel keeps the file buffers for
its whole life because the installed topology's names and targets point into
them.

| Element | Accepted form |
|---------|---------------|
| Comment | `#` to the end of the line, outside a string. |
| Section header | `[kind.NAME]`, or one of the bare headers `[sched]`, `[operator]`, `[storage]`, `[clock]`, `[energy]`, `[mission]`, `[pressure_service]`, `[rtc]`. Nothing but a comment may follow the `]`. |
| Names | After the dot, any text up to the closing bracket, at most `TOPOLOGY_NAME_MAX` bytes. |
| Integer | Unsigned decimal digits, with nothing after them. A sign, a leading zero (`010`), another base (`0x4000`), a digit separator (`2_000`) and a fraction are refused, as is a number past the key's range. |
| String | `"..."` on one line. No escape sequences: a backslash is refused. |
| Boolean | `true` or `false`. |
| Range | `[lo, hi]`, each 0 to 255 (used only by `priority_range`). |
| String array | `["a", "b"]` on one line. |
| Number array | `[2, 3]` on one line. |
| Inline-table array | `caps = [ { ... }, { ... } ]`, over one or several lines, several tables per line, comments and blank lines between them. |

Rules that hold everywhere:

- An unknown key inside a section, an unknown section header or a key of the
  wrong type is an error, never ignored. A value that does not fit its field is
  refused, never truncated.
- Every key of both files reads its value by the same rule: only blanks and a
  comment may follow it. `period_us = 10_000`, `mem_pages = 0x4000` and
  `caps = [] x` refuse the file with `BadValue`; none is read as 10, 0 or an
  empty list.
- A refusal names the row and the key (`parser::Place`): the boot line that
  refuses a signed set ends in `refused at row [task.A.ELF], key mem_pages`, and
  the signing tool prints the same.
- These keys are refused when repeated: `format`, the binding keys, the keys
  of the sections from `[policy.NAME]` on and of `[clock]`, a task's
  `principal`, `key_id` and a non-empty
  `warrants` in `[signer.*]`, `match` in `[device.*]`, and `noise_pk` in
  `[peer.*]`. For every other key the last occurrence wins.
- Sections belonging to the other file are refused, as are keys outside
  any section in SCHED.TOM. In CAPS.TOM the lines before the first section
  are the header keys. See [topology format reservations](../topology.md).
- An array that is not closed before the end of the file is refused with
  `UnterminatedArray`.

Source: `crates/core/topology/src/parser.rs` (`parse_section_line`,
`parse_inline_table`, `parse_sched`, `parse_caps`),
`crates/core/topology/src/parser/lex.rs` (`uint_only`, `quoted_only`,
`bool_only`, `range_only`), `crates/core/topology/src/parser/place.rs`.

## SCHED.TOML

`SCHED.TOML` holds the global scheduler settings and the scheduler classes.
It has no per-task content: a task names its class in `CAPS.TOML`.

```toml
[sched]
partition_window_us = 10000     # default 10000
isolcpus = 0                    # CPU mask, bit n = CPU n; default 0

[class.safety_critical]
cpu_budget_min_pct = 20
cpu_budget_max_pct = 100
policy = "edf"
priority_range = [0, 7]
preemption = "always"
admission_control = true
envelope = "full"
principal = "system"

[class.soft_rt]
cpu_budget_min_pct = 25
cpu_budget_max_pct = 60
policy = "fair"
priority_range = [16, 23]
preemption = "timer-only"
time_slice_ms = 10

[class.best_effort]
cpu_budget_min_pct = 20
cpu_budget_max_pct = 100
policy = "fair"
priority_range = [24, 30]
preemption = "timer-only"

[class.idle]
cpu_budget_min_pct = 5
cpu_budget_max_pct = 5
policy = "idle"
priority_range = [31, 31]
preemption = "never"
```

### `[sched]`

| Key | Type | Meaning |
|-----|------|---------|
| `partition_window_us` | integer | Window of the partition budget accounting. Default 10000. |
| `isolcpus` | integer | Mask of CPUs kept for isolated real-time rows. Default 0 (none). |

Source: `crates/core/topology/src/parser.rs` (`handle_sched_kv`),
`kernel/src/boot/topology.rs` (the CPUs are handed to the scheduler's
fair-share queue so that it leaves them alone).

### `[class.NAME]`

| Key | Type | Values and default |
|-----|------|--------------------|
| `cpu_budget_min_pct` | integer | 0 to 100. |
| `cpu_budget_max_pct` | integer | 0 to 100. |
| `policy` | string | `fifo` (the real-time band), `edf` (admitted reservations), `fair` (EEVDF), `idle`: the scheduler's dispatch classes. Default `fifo`. |
| `priority_range` | range | `[lo, hi]`, `lo <= hi`. |
| `preemption` | string | `always`, `timer-only`, `never`. Default `always`. |
| `time_slice_ms` | integer | Up to 65535. The fair slice is Kconfig `FAIR_SLICE_US`. |
| `admission_control` | boolean | Whether the real-time profiles of the class's rows are checked for feasibility. Default `false`. |
| `envelope` | string | `full`, `cautious`, `slow`, `contained`: the ceiling on the physical effects the class's tasks may cause. Default `full`. |
| `principal` | string | `system`, `service`, `user`, `agent`: who the class's tasks act as. Default `system`. |

At most `TOPOLOGY_MAX_CLASSES` classes; a class name may not repeat.

What the kernel does with a class:

- A row's class name selects the scheduler class by name (`safety_critical`,
  `hard_rt`, `soft_rt`, `best_effort`, `idle`, and `session` for the interactive
  class). A class with any other name
  parses and is admitted, but the scheduler refuses to apply it: the task keeps
  the priority it was created with and the refusal is recorded.
- The row's priority is clamped into the class's `priority_range` when the
  row is applied to a task.
- A row whose reservation is refused when its task starts runs at the ring-3
  floor, by a spawn or by the autorun loader, and the refusal is recorded. The
  CPU the reservation named goes with it: the task runs wherever a row without a
  reservation runs.
- `admission_control` and `cpu_budget_max_pct` feed boot admission of the
  real-time profiles (see the admission section). `cpu_budget_min_pct` is
  summed over the classes and must not exceed 100.
- `principal` is given to each task that starts from a row of the class, by a
  spawn or by the autorun loader, also when the kernel's scheduler lacks the
  class and before a reservation of the row is judged. The
  `envelope` each principal kind is held to is published, as the most
  restrictive envelope among the classes that declare that kind
  (`apply_principal`, when the IPC label feature is enabled).
- What dispatch applies from a class is its scheduler class, its
  `priority_range` clamp and its principal and envelope. The class budgets are
  checked at boot admission: the minimums sum to at most 100 and, with
  `admission_control`, the real-time profiles are tested against
  `cpu_budget_max_pct`.

Source: `crates/core/topology/src/parser.rs` (`handle_class_kv`,
`handle_sched_kv`), `crates/core/topology/src/types.rs` (`ClassSpec`,
`SchedConfig`, `Topology::push_class`), `crates/core/syscall/src/topo_sched.rs`,
`crates/core/syscall/src/row_start.rs`,
`crates/core/sched/src/class.rs` (`SchedClass::from_name`).

### `[energy]` and `[energy.domain.NAME]`

When the topology crate is built with its `energy` feature (the kernel's
`energy` feature turns it on), `SCHED.TOML` may also declare an energy model.
Without the feature the sections are recognised and skipped.

```toml
[energy]
mode = "balanced"               # performance (default), balanced, endurance

[energy.domain.little]
cpus = 1                        # CPU mask
wcet_ref_khz = 600000           # optional
opps = [
  { freq_khz = 600000, capacity = 300, power_mw = 60 },
  { freq_khz = 1200000, capacity = 600, power_mw = 200 },
]
idle = [
  { name = "wfi", exit_latency_us = 1, target_residency_us = 1, power_mw = 20 },
]
```

The parser checks syntax and ranges only. Whether the model is consistent is
a question for `azos_energy::EnergyModel::validate`, asked at boot.

Source: `crates/core/topology/src/parser.rs` (`parse_energy`),
`crates/core/topology/Cargo.toml` (feature `energy`).

## CAPS.TOML

### Format number and binding keys

The lines before the first section are the top-level keys:

```toml
format = "1.37"
dtb = image
device = "00112233445566778899aabbccddeeff"
counter = 3
sched_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

`format = "N.M"` may appear once, written as a string (a number is a float to a TOML reader, and 1.10 would
read as 1.1; the unquoted form is refused with `FormatWriteAsString`): N is the major of the `topology` surface, and
the only major is 1 (`CAPS_FORMAT_MAX`). A file with no `format` line is read
as 1.0. `format = 0` names a file older than 1.0 and is refused
(`UnsupportedFormat`), as is a second `format` line; a later major is refused at its line with `FormatTooNew`, which names
the surface and both versions. Every key and section below belongs to 1.0.

The minors are one list, `azos_topology::minors::Minor`: each number, the key or section that needs it,
and the numbers reserved for what comes next; a lint refuses a repeated or a skipped number.
The refusal steps of a package are one list too (`azos_pkg::step::Step`).

A bare `format = N` reads as minor 0. A file of the parser's
own version is read exactly: an unknown key is refused (`UnknownField`). A
minor adds keys only; a new section needs a new major, unless its name was already reserved, as `[storage]` was. In a file of a later
minor an unknown key is refused too, unless it uses the
reserved prefix `opt_` (`OPT_PREFIX`): such a key is skipped when its value is
one string, unsigned integer or boolean on the line, and refused
(`OptNotScalar`) otherwise. A writer marks a key `opt_` only when it grants,
limits and trusts nothing, so a row means the same to a reader that drops it;
a reader that knows an `opt_` key reads it like any other. Unknown sections,
enum values and capability kinds stay refused under any minor. Nothing comes
before the `format` line except the binding keys, and any other top-level key
is an unknown key.

```toml
format = "1.37"
[task.CAM.ELF]
opt_note = "front camera"   # a 1.2 reader skips it; an unmarked key would be refused
caps = []
```

The binding keys (each at most once, before the first section) sit inside the signed bytes:

| Key | Meaning |
|-----|---------|
| `device` | 32 hex digits: the id of the one device the file is signed for. |
| `counter` | Integer, at least 1, never decreasing across the files a device accepts. |
| `sched_sha256` | 64 hex digits: SHA-256 of the `SCHED.TOM` this file goes with. |
| `dtb` | `image` or `firmware`, admitted according to security posture. |
| `floor_now` | `true`, optional, and only with `counter`: the signed file asks for the counter floor to rise when it is admitted, not at boot-good (see "Loading and installing", step 4). |

The parser only reads these keys. Whether a missing key is acceptable, and
what they are compared with, is the loader's policy (see "Loading and
installing").

Source: `crates/core/topology/src/parser.rs` (`CAPS_FORMAT_MAX`, `Binding`,
`parse_binding`, `top_level_line`).

### `[task.NAME]`

A task row names an image or a kernel task and everything it may be given.
A row for a program is named after its image (`SENSORD.ELF`); the kernel finds
the row of a program by that name (the autorun loader falls back to a row called
`autorun` for an image that has none). A fork child has no row of its own and
inherits its parent's. Names must be unique, and there are at most `MAX_TASKS`
rows.

| Key | Format | Type | Meaning |
|-----|--------|------|---------|
| `class` | 1 | string | Scheduler class name. Default `best_effort`. |
| `priority` | 1 | integer, 0 to 255 | Static priority; clamped into the class's range. |
| `caps` | 1 | inline-table array | The capability grants, see below. |
| `period_us`, `runtime_us`, `deadline_us` | 1 | integer (`u32`) | Real-time profile. `deadline_us = 0` means the period. |
| `cpu_mask` | 1 | integer (`u64`) | CPUs the row may run on, bit n = CPU n; 0 means any. |
| `mem_pages` | 1 | integer (`u32`) | Frame budget in 4 KiB units. 0, as an absent key, is not "no limit": the row gets the default budget of the build, Kconfig `RING3_MEM_PAGES_DEFAULT`. |
| `mem` | 1 | string | `"ceiling"` (default) or `"locked"`. |
| `mem_huge_mib` | 1 | integer | MiB of a locked row mapped with 2 MiB leaves: even, 2 to 256. |
| `fork_children` | 1.38 | integer | Maximum live fork children across the row, including nested forks. Zero refuses forks. Children still count toward `instances`. |
| `instances` | 1 | integer | Live processes of the row allowed, 1 to `MAX_TASKS`. Default 1. A fork child counts, so a row that forks declares as many as it needs. The successor of a live update (`DRIVER_SWAP`) does not: the boot admission keeps its memory apart. |
| `sqpoll_idle_ms` | 1 | integer (`u32`) | Idle time of an io_ring submission-queue poller the row may start. 0 means it may not start one. |
| `start` | 1 | boolean | The kernel starts this image at boot. Default `false`: a row alone starts nothing. |
| `restart` | 2 | string | `always`, `on-failure` (default), `no`: what the supervisor does when a supervised task of the row ends. |
| `abi` | 3 | string | `native` (default) or `linux`: the syscall table the image is run against. |
| `imports` | 5 | string array | Endpoint names the name server may lend to the row. |
| `timer_slack` | 5 | boolean | The row's timers may be coalesced. Default `false`. |
| `export` | 6 | string array | `"NAME@CLASS"` entries: endpoints the row may lend to the nodes of a peer class. Only the row named `RPCSRV.ELF` may carry it. |
| `place` | 6 | string | `kernel` or `ring3` (default): the host a driver starts in. |
| `stateless` | 6 | boolean | The driver can be started on the other host with no state transfer. Default `false`. |
| `call_budget_us` | 6 | integer (`u32`) | The call budget a move into the kernel is admitted against, and the turn budget of a passive server: what a call with a deadline is admitted against, and the most of the caller's reservation that call may then spend (Kconfig `IPC_CALL_BUDGET_ENFORCE`). 0 means none. |
| `shadow` | 7 | boolean | Observe-only admission: the task starts with weak (read-only) capabilities and each effect it asks for that a strong holder would have been refused is recorded instead of applied. |
| `isolated` | 7 | boolean | The row owns one CPU of `[sched] isolcpus` by itself. |
| `kmem_kib` | 7 | integer (`u32`) | Ceiling on the kernel memory charged to the row's domain. 0, as an absent key, is the default of the preset, Kconfig `KMEM_DEFAULT_KIB` (see [memory.md](../memory.md)). |
| `principal` | 7 | string | `system`, `service`, `user` or `agent`: who the row acts as, over its class's. Default: the class's; and when that is `system`, the principal of the task that spawned it (an agent's children stay agents). |
| `requests_apart` | 7 | boolean | The row keeps what one socket request brings from the next: a thread that takes a datagram off a socket with no peer, or accepts a connection, starts its labels again from that request's. Default `false`: they add up until it ends. See [provenance labels](../effects.md#provenance-labels-and-the-envelope-meet). |
| `threads_apart` | 7 | boolean | Each thread of the row works on data of its own, as in a server that gives every connection a thread: the label of what one reads marks no other. Default `false`: it marks them all. |
| `receives` | 8 | string array | Endpoint names (`term` for `endpoint.term`) the row may be handed a call capability on by its spawner (`SYS_SPAWN_EX`, `MOVE_KIND_ENDPOINT`). Grants nothing. |
| `wake_closure` | 1 | string array | The rows a partial wake of this row thaws (see [Wake sources](#wake-sources)), at most `SUSPEND_WAKE_CLOSURE`. Written by the signing tool. Kconfig `SUSPEND_FREEZER` only. |

Notes on the keys:

- `mem = "locked"` turns `mem_pages` into a reservation that must be
  declared. A locked row cannot fork or demand-page. Any other ring-3 row's
  `mem_pages` is a ceiling.
- A row that sits in the scheduler's real-time band with a reservation must be
  `mem = "locked"`; topology admission refuses it otherwise.
- `abi = "linux"` is refused for a row that holds any grant except `node`
  grants: a translated image reaches the machine only through files and the
  right to start images.
- `isolated` needs a real-time profile whose `cpu_mask` names exactly one CPU,
  that CPU in `isolcpus`, one instance, and no other isolated row on it. An
  isolated row with no `cpu_mask` is refused (`Deadline(IsolatedWithoutCpu)`,
  naming the row): the topology never picks the CPU for it. A row that is not
  isolated may not name any CPU in `isolcpus`.
- `imports` names are 1 to 24 bytes of `[A-Za-z0-9_-]`, no name repeated within the
  row, at most `TOPOLOGY_MAX_IMPORTS` per row, and the key may appear once per
  row. A name is not authority: it lists
  what the row may ask the name server for, and the server lends a derived
  capability or records a refusal. Every imported name must be one the name
  server's row holds (see admission).
- `receives` names follow the rules of `imports` (alphabet, no repeats, at most
  `TOPOLOGY_MAX_IMPORTS`, once per row) and share its pool. A name is not
  authority: the row is granted nothing, and what it may receive is the badged
  call capability its spawner holds; a handed endpoint the row does not name is
  refused at the spawn. Every received name must be an endpoint some row
  serves, and a row may not also import it (see admission).
- `export` entries are checked when the row is committed (alphabet, no
  repeats, only `RPCSRV.ELF`) and at admission (the row holds the endpoint
  with the lend right, and the peer class exists).

Source: `crates/core/topology/src/parser.rs` (`handle_task_kv`),
`crates/core/topology/src/types.rs` (`TaskSpec`, `PersonalityId`, `RestartPolicy`,
`Topology::set_last_task_*`), `crates/core/topology/src/memory.rs`,
`crates/core/syscall/src/spawn.rs`.

### Capability grants

Each element of `caps` is an inline table:

```toml
caps = [
  { kind = "endpoint", target = "endpoint.imu",   perm = "r" },
  { kind = "endpoint", target = "i2c.0.0x68",    perm = "rw" },
  { kind = "endpoint", target = "endpoint.fleet", perm = "w", transfer = true },
  { kind = "node",     target = "/data",          perm = "lracwd" },
  { kind = "node",     target = "TOOLBOX.ELF",    perm = "x" },
  { kind = "device",   target = "irq.3",          perm = "r" },
]
```

| Field | Meaning |
|-------|---------|
| `kind` | Required. One of `endpoint`, `memobj`, `port`, `domain`, `node`, `device`, `log`, `net` (format minor 23, `NET_GRANT_MINOR`). |
| `target` (or `resource`) | What the grant names; its spelling depends on the kind. Default empty. |
| `perm` (or `perms`) | Letters from `r` read, `w` write, `x` exec, `d` dup, `t` transfer, `m` map (either case). Default `r`. On a directory the letters are the classes of what is done there: `l` list, `r` read, `a` append, `c` create, `w` change, `d` delete, `t` lend ([storage.md](../storage.md#directory-capabilities-and-capdir-namespaces); format minor 31, `FOLDER_CLASSES_MINOR`: a file of an older minor that grants a directory is refused). `t` alone is refused. |
| `transfer` | Boolean. On a directory it is the letter `t`. Elsewhere `true` adds the delegate right (dup and transfer), so the task may hand the capability to another task. On a launch grant it adds `DUP` alone: the task may lend the Domain of the child it starts, not the grant. Default `false`. |
| `class` | `"actuator"`, on a grant of one I2C or SPI device only (`i2c.<bus>.<address>`, `spi.<bus>.<chip select>`; format minor 12, `ACTUATOR_ROW_MINOR`): the device moves something in the world. The class belongs to the device: any grant of it with the key marks it, and the rule `bus-actuator-outside-actuation-row` then refuses a `WRITE` grant of it to every ring-3 row that is not an actuation row, whether or not that row's own grant carries the key. The kernel's I2C and SPI servers refuse and record a write to a marked device from a caller whose row is not an actuation row, even when the capability allows it. A grant of anything else, or another word, is refused at parse; a marked grant never carries `transfer`. |
| `thaws` | A task row name, on a `device` grant of `irq.<N>` or the `memobj` grant of `input.events` only: the row a wake from this source thaws out of a system suspend (see [Wake sources](#wake-sources)). Kconfig `SUSPEND_FREEZER` only. |
| `ops` | Positive integer, for a grant of a kernel-hosted interface only (`target = "linkkey"`, `"gpio.17"`, ...): a mask of the IDL ops the holder may call, bit n for the op numbered n of the interface, counted from 1. The kernel mints it as an `OP_MASK` caveat of the capability and holds every call through it to the mask. Absent: every op the rights reach. `0`, a non-number, and a grant of a task's endpoint (`endpoint.NAME`) or of any other kind are refused at parse. A `device` grant (`irq.`, `msi.`, `mmio.`, `ioport.`, `nicq.`) takes a list of op class names instead (`ops = ["PM", "PCI_CFG"]`; format minor 24, `OPS_CLASS_MINOR`): the classes every kind shares (`READ`, `WRITE`, `WAIT`, `CTL`, `ADMIN`, `FS_OPEN`, `FS_MUTATE`, `MODULE`, `NET`, `DRIVER`) and the kind's own (`azos_abi::cap::registry::op_class`: `PM`, `RESET`, `WAKE`, `PCI_CFG`, `IOSPACE` on a device, `FILTER_STEER` on a `nicq.` queue). The list is the whole set: the seed mints the capability with an `OP_MASK` of exactly those classes, so a class not listed is refused, the global ones included, and a row that lists `PM` and wants to map registers lists `DRIVER` too. A name of another kind's class, an unknown or lower-case name, a repeat, an empty list, an escape class (`ESCAPE`) and a class no op uses yet (`PROMISC`) are refused at parse; an integer on a device grant is refused; a file of an older minor that carries the list is refused (`UnknownField`). Absent: the global classes only, no per-kind class. The built-in rows of `RPCSRV.ELF`, `MCPD.ELF` and `SSHD.ELF` hold `READ` on `linkkey` with `ops = 32` (`node_dh`, the fifth op), so they can ask for their node identity and cannot read the board seed. |

A grant transfers authority only when it says so; omission never does.
At most `MAX_CAPS_PER_TASK` grants per row, never more than 512, and `MAX_CAPS_TOTAL` overall.

How the kernel mints a grant from `(kind, target, perm)` is
`seed_one_cap` in `crates/core/ipc/src/cap_seed.rs`. Targets it reads:

| Kind | Target spellings |
|------|------------------|
| `endpoint` | `endpoint.<name>` for a task-hosted endpoint, or `<iface>[.<resource>]` for an interface the kernel hosts (`gpio.17`, `i2c.0.0x68`, `pwm.4`, `entropy`, `power`). A bus device has one spelling: `i2c.<bus>.0x<address>` with the bus in decimal and the address in two lower-case hex digits, `spi.<bus>.<chip select>` with both in decimal. Another one (`i2c.0.104`) is refused with `BusSpelling` and the right one, so a rule that compares targets sees one device. |
| `device` | `irq.<N>`, `irqs.<selector>` (a PCI function that shares its line with other ring-3 drivers; the kernel tells them apart by Interrupt Status, Kconfig `IRQ_INTX_SHARE`), `msi.<k>` (reserved: admission refuses it), `mmio.<selector>` (a hardware-bus selector, see `[device.NAME]`), `ioport.<first>.<count>` or `nicq.<nic>.<queue>`, with `<nic>` a NIC's place `pci@DD.F[/DD.F...]` (device and function of each step from bus 0, two and one lower-case hex digits) or, with Kconfig `NET_NICQ_ETH_NAMES`, `eth<N>`. |
| `node` | An absolute directory path such as `/data`, or an image name such as `TOOLBOX.ELF` with `perm = "x"` (the right to start it), or `swap.NAME` with `perm = "w"` and no `transfer` (the right to swap on and off the area of the `[swap.NAME]` row; admission refuses a name whose row does not name a plain volume). |
| `memobj` | `inspect.<view>` (`public`, `admin`, and the per-service views such as `names`, `logins`, `clock`), or the terminal server's kernel regions `input.events` and `console.screen`. |
| `domain` | `tasks`, with `perm = "r"`. |
| `log` | `trace`, with `perm` within `rw`. |
| `net` | The network objects the row makes, joined with `+`: `connect` (TCP connections), `listen` (TCP listeners), `dgram` (UDP ports); each may be limited to local ports and peers (`listen:22>10.0.0.0/8`, see [network.md](../network.md#rights)); `perm = "rw"` exactly. The parser refuses any other spelling, and `transfer`. |

The parser checks the target of a launch and of a `net` grant and no other: a grant whose target the minter
cannot honour mints nothing. `port` is accepted by the parser, and
`seed_one_cap` has no minter for it.
The endpoints `motor.<wheel>` exist only in a build with the
`profile-actuation` feature; in any other build a row that grants one fails to
parse.

Two rules apply to the whole file, checked after it is parsed:

- One writer per motor: no two rows may hold `WRITE` on the same
  `motor.<wheel>` endpoint (`motor_write_conflict`).
- A row holding `WRITE` on the `flight` endpoint must also hold `WRITE` on
  both wheels (`flight_without_drivetrain`).

Source: `crates/core/topology/src/parser.rs` (`cap_spec_from_inline`,
`parse_cap_kind`, `parse_cap_perms`, `motor_write_conflict`,
`flight_without_drivetrain`), `crates/core/ipc/src/cap_seed.rs`,
`crates/core/abi/src/cap.rs` (`CapPerms`).

### Reserved keys

Some keys are part of the format but no kernel reads them yet. A well-formed
reserved key is refused with `ParseError::Reserved`, so a signed file never
asks for something it would not get. A malformed one fails with its own error,
and a flag at its default value (`false`) means nothing.

| Key | Where | Value | Checked now |
|-----|-------|-------|-------------|
| `telemetry` | `[task.NAME]` | boolean | type |
| `tripwire` | grant | boolean | type; `node` grants only |
| `ttl` | grant | integer | type; not 0 |
| `raise_effect` | grant | `safe`, `reversible`, `irreversible` | the word |

Source: `crates/core/topology/src/parser.rs` (`ParseError::Reserved`,
`cap_spec_from_inline`), `tests/host/topology-tests/src/reserved_keys.rs`.

### Reserved sections

The section name `[[issuer]]` is reserved for foreign issuers, with no fields:
whatever it holds, or nothing, is refused as `ParseError::Reserved` before the
file has any effect, and the format number does not change when a later design
fills it. A package signer is already a foreign issuer with signed ceilings
(`[signer.NAME]`, keyed by `azos_pkg::key_id`); a design for `[[issuer]]` must
reuse that key id and ceiling model, or merge into `[signer.NAME]`, never add a
second concept of issuer. `[storage]` and `[image.NAME]` are reserved the same way.

### Wake sources

With Kconfig `SUSPEND_FREEZER`, a row names what may wake the machine out of
a system suspend, and what then runs ([energy.md](../energy.md#system-suspend)).
Without it each of these keys is refused as `Unsupported`.

- `thaws = "ROW"` on an interrupt grant (`irq.<N>`) or on the
  `input.events` grant: an event of that source thaws `ROW`'s wake set.
- `wakes = true` on a `[activity.NAME]` with `trigger = "timer"`: the
  activity's task wakes the machine every `period_ms` and its wake set thaws.
- `wake_closure = [...]` on a root row (a row some `thaws` names, or a waking
  activity's task): the rows its wake set holds, the root among them. The
  signing tool (`topo_emit`, through `emit`) writes it from
  `Topology::wake_closure`: the root and every row it reaches over its calls,
  which are the servers of its `endpoint.<name>` call grants, imports and
  receives, and the writers of the `stream.<name>` regions it reads. A
  kernel-hosted endpoint is no edge. A topology that declares none (the
  built-in one) gets the computed closure.

The set a source thaws is its root's closure with the source's holder. At
admission every source names rows that exist, a closure holds its root and
names rows that exist (`BadRow(Wake)`), at most `SUSPEND_WAKE_SOURCES` sources
and four `thaws` per row (`DuplicateRow(Wake)`), and a closure is closed: a row
in it that calls a row outside it is refused (`WakeSetOpen`), since a partial
wake would wait on a frozen server.

Source: `crates/core/topology/src/types.rs` (`WakeSpec`, `ClosureSpec`,
`Topology::push_wake`, `calls_of`, `wake_closure`, `wake_set`,
`wake_admission`), `crates/core/topology/src/parser.rs`
(`cap_spec_from_inline`, `TaskExt`, `ActivityStage`),
`crates/core/topology/src/emit.rs` (`emit_closure`),
`tests/host/topology-tests/src/wake_sets.rs`.

### Rows that are not tasks

#### `[pipeline.NAME]`

A data path and the contiguous DMA memory it needs.

```toml
[pipeline.camera]
dma_kb = 2048
```

`dma_kb` is rounded up to 4 KiB pages. At most `TOPOLOGY_MAX_PIPELINES`;
names are unique. The kernel sizes its DMA pool from the pipelines' sum, with
a floor.

Source: `crates/core/topology/src/parser.rs` (`handle_pipeline_kv`),
`kernel/src/boot/topology.rs`.

#### `[operator]`

```toml
[operator]
pubkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

The 32-byte Ed25519 public key of the operator who may release an armed
emergency stop. Exactly 64 hex digits; anything else is a parse error.
Without the section the key is all zero, which means none is declared.

A change of that key adds four keys (from `format = "1.11"`), all or none:

```toml
[operator]
pubkey = "<the new key>"
previous = "<the key it replaces>"
sequence = 1
accepted = "<128 hex digits: the new key's signature>"
handover = "<128 hex digits: the old key's signature>"
```

`sequence` is 1 to 16777215, above that of the change before it. When the old
key is lost, `lost = true` takes the place of `handover`, and the topology key
answers for the change with its signature over the file. A part of a change, a
repeated key, both `handover` and `lost`, or a `previous` equal to `pubkey` is
a parse error. The parser does not verify the signatures: the boot does, the
handover against the key the device pinned. `tools/sign/operator_handover.py` writes the section;
the message both keys sign is in `crates/core/crypto/src/key_handover.rs`. The section
may stay in the file: a change already made is ignored.

Source: `crates/core/topology/src/parser.rs` (`handle_pipeline_kv`,
`OperatorStage` in `parser/operator.rs`), `crates/core/topology/src/types.rs`
(`Topology::operator_pubkey`).

#### `[storage]`

```toml
[storage]
root = "gpt:c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
```

The GPT GUID of the partition these files are signed for. The boot checks it
against the partition it read them from and refuses the set when they differ
(`SignedRefusal::BootVolume`); it never looks for a disk by it. Without the
section any volume will do. The section belongs to format minor 10
(`STORAGE_ROOT_MINOR`; the header is `format = "1.10"`): a file of an older minor that carries it is refused
(`Reserved`), as an older parser refuses the name. The all-zero GUID, a second `root` and the forms
`nguid:`, `eui64:` and `wwn:` are parse errors.

Source: `crates/core/topology/src/parser.rs` (`handle_storage_kv`),
`kernel/src/boot/topology.rs` (`check_boot_volume`).

#### `[device.NAME]`

What the hardware bus does with the devices a selector matches.

```toml
[device.virtio-net]
match = "pci:1af4:1041"
admit = false

[device.motor.0]
match = "dt:vendor,motor-ctl"
safe_state = "brake"
commit_ns = 400000
compensate = "stop"
```

| Key | Format | Meaning |
|-----|--------|---------|
| `match` | 6 | Required. A selector: `pci:<vendor>:<device>` (hex, `*` for any), `pciclass:<class>:<mask>`, `dt:<compatible>`, `virtio:<id>` (decimal). Parsed by `azos_hwbus::Pattern::parse`. |
| `driver` | 6 | Native driver to bind instead of the table's choice. Up to 32 bytes. |
| `admit` | 6 | `false` refuses the device: it is detected and never bound. Default `true`. |
| `irq.vectors` | 7 | How many MSI-X vectors, from the first of its table, the ring-3 driver of a PCI function may bind (`PORT_SRC_MSI`), 0 to 2048; format minor 17, `DEVICE_VECTORS_MINOR`. The lowest of the rows that match the function counts; 1 when none says. A bind past it is `Quota` and recorded (`msi-vector`, why 4). |
| `safe_state` | 7 | Operation of the device's interface that drives it to a safe state. Read for the wheels (`motor.0`, `motor.1`): `coast` (the default), `stop` or `brake`. Any other name is said at boot, and the wheel's first missed deadline stops the machine ([effects](../effects.md#deadline-or-safe-state)). On `gpio.N` or `pwm.N` it marks the output as an actuator and says the level it rests at, `low` or `high` ([effects](../effects.md#effect-gate-and-actuation-authority)). |
| `commit_ns` | 7 | Longest time from an accepted command to its effect being committed. |
| `compensate` | 7 | Operation that undoes a reversible effect. |
| `max_age_us` | 7 | Oldest a sample an effect on the device cites may be, in microseconds, `> 0`. Read only in a build with Kconfig `EFFECT_FRESHNESS`; otherwise the file is refused (unknown field). See [actuation-freshness.md](actuation-freshness.md). |
| `cite` | 7 | `"required"`: an effect that is not a stop and cites no sample is refused; `"optional"` (the default). Needs `max_age_us`; same build condition. |

Operation names are 1 to 24 bytes of `[A-Za-z0-9_-]`. A refused device
(`admit = false`) may not name a driver, a safe state, a commit time, a
compensation, a freshness bound or `irq.vectors`. At most `TOPOLOGY_MAX_DEVICE_ROWS` rows; names are unique.

Source: `crates/core/topology/src/parser.rs` (`handle_device_kv`),
`crates/core/topology/src/types.rs` (`DeviceSpec`, `Topology::push_device`),
`crates/core/hwbus-match/src/pattern.rs`, `kernel/src/boot/hwbus.rs`,
`crates/core/devhost/src/motor_host.rs`.

#### `[signer.NAME]`

A package author the device admits, and the ceiling of what that author's
packages may ask for.

```toml
[signer.vendor-a]
key_id = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
rt = false
mem_pages_max = 1024
warrants = ["endpoint:endpoint.", "node:/data/"]
classes = ["best_effort", "session"]
```

| Key | Meaning |
|-----|---------|
| `key_id` | Required. 64 hex digits: SHA-256 of the algorithm number (2 bytes, little endian) followed by the public key. Unique. |
| `rt` | Whether a package of this signer may ask for real time. Default `false`. |
| `mem_pages_max` | Required, non-zero: the most frames one row of this signer's packages may declare. |
| `warrants` | `"kind:prefix"` entries: a grant kind word, a colon, a target prefix (possibly empty). A package grant is covered when an entry has its kind and its target starts with the prefix. |
| `classes` | The scheduler classes a row of this signer's packages may name (format minor 35, `SIGNER_CLASSES_MINOR`). Without the key, `best_effort` alone. A class carries the effect ceilings of the `[envelope.NAME]` rows and who the row acts as, so a package row may not name another `principal` than its class's; a deferred row keeps the one the topology gave it. A class the schedule does not declare refuses the topology. |

At most `MAX_SIGNERS` signers and `SIGNER_WARRANTS_TOTAL` entries of `warrants` and `classes` in all.

Source: `crates/core/topology/src/parser.rs` (`SignerStage`),
`crates/core/topology/src/types.rs` (`SignerSpec`, `Topology::push_signer`,
`Topology::signer_covers`), `crates/core/pkg/src/admit.rs`.

#### `[peer.NAME]`

A class of remote nodes, used by `export` entries.

```toml
[peer.fleet]
nodes = [2, 3]
noise_pk = ["1111111111111111111111111111111111111111111111111111111111111111", "2222222222222222222222222222222222222222222222222222222222222222"]
```

`nodes` is required: 1 to `TOPOLOGY_PEER_NODES` node ids, none zero (0 is this
node), none repeated and none listed in another class. `noise_pk`
holds one static public key per node, in the order of `nodes`, or is left
out; no key is all-zero or shared by two nodes. A key is a service's, not an
image's (`Documentation/security.md` "Node identity"), so a row of format 1.2
has no `measurement`: the key is refused as an unknown field. A file that
declares an older minor (1.0, 1.1) and still carries one loads: the key is
checked as 64 hex digits, at most once, and dropped. Re-signing such a file
with the emitter writes 1.2.
Class names are 1 to 24 bytes of `[A-Za-z0-9_-]` and unique, at most
`TOPOLOGY_MAX_PEERS`. The RPC server's row can only lend an endpoint to a class
declared here, and only an endpoint an `export` entry names.

Source: `crates/core/topology/src/parser.rs` (`PeerStage`),
`crates/core/topology/src/types.rs` (`PeerSpec`, `ExportSpec`,
`Topology::push_peer`, `Topology::set_last_task_exports`).

### Rows of the first group

Each section is committed when the next
section begins or the file ends. A key may appear once per section. Every
name after the dot is 1 to 24 bytes of `[A-Za-z0-9_-]` and unique within its
kind, and each kind except `[clock]` has a limit on the number of rows.

```toml
[policy.svc-limits]
domain = "SVC.ELF"
scope = "subtree"
create_endpoints = false
memobj_max_pages = 256

[livepatch.fix-a]
isa = "riscv64"
build_id = "00112233445566778899aabbccddeeff"
sec_epoch = 2
sha256 = "4444444444444444444444444444444444444444444444444444444444444444"

[degrade.low]
level = "cautious"
battery_pct = 30
clear_pct = 40

[degrade.critical]
level = "contained"
battery_pct = 10

[clock]
ptp_domain = 24
leaps = ["1435708800:36", "1483228800:37"]

[swap.swap0]
partition = "gpt:0b2b9ff5-63cc-4c4e-9c5b-1d1a3f8d5d10"

[login.alice]
id = 1
ssh_key = ["1111111111111111111111111111111111111111111111111111111111111111"]

[volume.data]
partition = "gpt:5a0d3f7e-2f0c-4a7e-8a53-7e6c1b7f4c21"
mount = "/data"
read_only = true
verity_root = "5555555555555555555555555555555555555555555555555555555555555555"

[guest.linux0]
cpus = 2
mem_mib = 512
envelope = "contained"
devices = ["blk0", "net0"]

[route.default]
dest = "0.0.0.0/0"
via = "10.0.0.1"
dev = "eth0"
metric = 10

[firewall.ssh-in]
dir = "in"
action = "allow"
proto = "tcp"
port = 22
addr = "10.0.0.0/24"

[firewall.drop-in]
dir = "in"
action = "drop"
```

| Section | Keys | What admission checks |
|---------|------|-----------------------|
| `[policy.NAME]` | `domain` (required, the name of a `[task.NAME]` row); `scope` (`self` default, or `subtree`); `create_endpoints`, `create_ports` (booleans, default `true`); `memobj_max_pages` (0 means no ceiling). | The row must restrict something. One row per domain and scope. The named task row must exist. |
| `[livepatch.NAME]` | All required: `isa` (`riscv64`, `aarch64`, `x86_64`); `build_id` (hex, 8 to 32 bytes); `sec_epoch` (at least 1); `sha256` (64 hex digits). | `sha256` not all-zero. No two rows admit the same blob for one ISA. |
| `[degrade.NAME]` | `level` (`cautious`, `slow`, `contained`; required); `battery_pct` (1 to 100, required); `clear_pct` (`battery_pct` to 100; defaults to `battery_pct`). | At most three rows, one per level. A more restrictive level has a strictly lower threshold. |
| `[clock]` | `ptp_domain` (0 to 127); `leaps` (string array of `"unix_seconds:tai_offset"`, oldest first); `masters` and `trusted` (string arrays of 16-hex-digit PTP `clockIdentity`, at most 8 each). | At most one `[clock]` section; it must declare something. Times strictly increase and the offset changes by exactly one second between entries; no offset of 0. `masters` and `trusted` need a `ptp_domain`; no identity is all-zero or listed twice; with `masters` declared, every `trusted` identity is in it. `masters` absent means any grandmaster may be followed; `trusted` ones step the clock without the budget an unauthenticated source gets. |
| `[swap.NAME]` | Exactly one of `partition` (`"gpt:<GUID>"`, the partition with that GPT GUID, on whichever disk it is; a number names none) or `volume` (the name of a `[volume.NAME]` row). | A partition is used by no other swap or volume row. The named volume row may come before or after the swap row; its format must be `azvol`, and it must be read-write, not `aead` and without `verity_root`, since raw swap blocks carry no seal and no hash tree. A volume is named by one swap row at most, and the volume form claims no partition of its own. |
| `[login.NAME]` | `id` (required, 1 to 2147483647: the account); `ssh_key` (array of 64-hex-digit ssh-ed25519 public keys, at most `TOPOLOGY_LOGIN_KEYS`) or `erased = true`, exactly one of the two; `admin = true` (format minor 37, `LOGIN_ADMIN_MINOR`), an administrator, who answers for a USB device no `[usb.NAME]` row names. | NAME is the user name `ssh` is given and the name typed at the console login (at most 16 bytes there). No key all-zero, none listed twice in the topology (a key two accounts share would log in as either). No id and no name twice. An erased row is no login, does not count as one and takes no `admin`. At most `TOPOLOGY_MAX_LOGINS` rows of each kind. What the device adds to this is in [security.md](../security.md), "Accounts". |
| `[volume.NAME]` | `partition` and `mount` (required); `read_only`, `aead` (booleans, default `false`); `verity_root` (64 hex digits). | Partition as for swap. `mount` is absolute, has no trailing slash and no empty, `.` or `..` component, is not `/`, `/fat` or beneath `/fat`, and is unique. `verity_root` only on a read-only volume and never all-zero. |
| `[guest.NAME]` | `cpus` (1 to 255), `mem_mib` (at least 1) and `envelope` (all required: there is no default for a guest); `devices` (string array of backend names, default none). | Backend names in the endpoint alphabet, none twice. |
| `[route.NAME]` | `dest` (required, `addr/len`, IPv4 or IPv6) and `dev` (required, an interface name of 1 to 15 bytes of `[A-Za-z0-9_.-]`); `via` (gateway address); `metric` (default 0). | The gateway is of the destination's family and not the unspecified address. No two rows share a destination and metric. A prefix with host bits set is refused. |
| `[firewall.NAME]` | `dir` (`in`, `out`, `forward`) and `action` (`allow`, `drop`, `reject`), required; `proto` (`any` default, `tcp`, `udp`, `icmp`); `port`, `port_end`; `addr` (a prefix, the remote address). | Rules are tried in file order and the first match decides. A rule that matches exactly what an earlier one matches is refused as unreachable; a rule that a broader earlier one covers is accepted. `port` only with `tcp` or `udp`; `port_end` needs `port` and is not below it; port 0 is spelled by leaving `port` out. |

With the default `TOPOLOGY_MAX_SWAPS` of one row, a swap area on a volume
replaces the partition form rather than joining it:

```toml
[volume.swapvol]
partition = "gpt:7c1e6a52-0d1b-4e55-9b0f-3a4c8d2e6f90"
mount = "/swap"

[swap.swap1]
volume = "swapvol"
```

Which of these rows other code reads:

| Rows | Read by |
|------|---------|
| `policy` | `crates/core/syscall/src/families.rs` (limits on what a domain may create). |
| `livepatch` | `kernel/src/boot/livepatch.rs` (a patch blob is applied only if a row names its SHA-256). |
| `degrade` | `kernel/src/boot/energy.rs`. |
| `clock` | `crates/core/syscall/src/clock.rs` (the TAI-UTC table, whether a grandmaster is pinned), `kernel/src/boot/inspect_views.rs` (the PTP domain and the master lists, in the `inspect.clock` view). |
| `volume` | `kernel/src/boot/azvol.rs`. |
| `guest` | `kernel/src/boot/hv.rs`, `crates/core/hv/src/admit.rs`. |
| `route`, `firewall` | `kernel/src/boot/net.rs` (`install_static_routes`, `install_firewall`). Only the IPv4 rows are installed: a route with an IPv6 destination and a firewall rule with an IPv6 `addr` are admitted, counted on the console and not applied. |
| `login` | `kernel/src/boot/inspect_views.rs` publishes the rows in the `inspect.logins` view (one entry per key, `logins/<n>/{user, key}`); the SSH server (`userspace/services/sshd`) reads it at every connection and the login service (`userspace/services/logind`) whether it is empty. With the login service's row, at least one row gates the console behind a login (`builder::console_gated`, read by `kernel/src/boot/launch.rs` and `crates/core/syscall/src/spawn.rs`). The `login` op of `keys` (`crates/core/syscall/src/keys.rs`) compares a console credential's verifier (`login_enroll`, `tests/host/logind-tests`) with the keys of the row. The row's place in the file plus one is the user's `owner_root`. A key's hex is the 32 bytes of an OpenSSH `ssh-ed25519` public key: `awk '{print $2}' id_ed25519.pub \| base64 -d \| tail -c 32 \| xxd -p -c 64`. |
| `swap` | `kernel/src/boot/swap.rs`, with Kconfig `MM_SWAP_BACKEND_PARTITION`: the first row's partition, of type swap, is the swap area (`azos_drv_block::registry::claim_swap`); with `MM_SWAP_BACKEND_EXTENTS`, extents of a volume: `swap_on` reads the row of the name it is given, which is the name of a `swap.NAME` grant for a caller and the first row that names a volume at boot. Without a row there is none. |

Source: `crates/core/topology/src/parser.rs` (`PolicyStage`, `LivepatchStage`,
`DegradeStage`, `ClockStage`, `SwapStage`, `VolumeStage`, `GuestStage`,
`RouteStage`, `FirewallStage`, `LoginStage`), `crates/core/topology/src/types.rs`
(`Topology::push_policy`, `push_livepatch`, `push_degrade`, `set_clock`,
`push_swap`, `push_login`, `push_erased_login`, `push_volume`, `push_guest`, `push_route`, `push_firewall`).

### Rows of the second group

The rows and keys below follow the rules of the sections above: a section is
committed when the next begins, a key appears once, and a name is 1 to 24
bytes of `[A-Za-z0-9_-]` and unique within its kind. `dev` values are 1 to `TOPOLOGY_NAME_MAX` bytes of
`[A-Za-z0-9_.-]`, not starting with a dot.

```toml
[task.INDEX.ELF]
security_boundary = true
partition_id = 7

[guest.ais]
cpus = 2
mem_mib = 64
envelope = "slow"
passthrough = ["uart2", "nvme0"]
static = true
pcpus = 12
mem_base = 2147483648

[tsn.uplink]
dev = "eth0"
window_us = 1000
link_budget = 100000

[usb.storage]
class = 8
authorize = "deny"

[usb.rest]
authorize = "allow"
```

| Section or key | Keys | What admission checks |
|----------------|------|-----------------------|
| `[task.NAME]` | `security_boundary` (boolean, default `false`): the row's Domain is a security boundary (read only by the admission rule beside it: no code carries it into the Domain); `partition_id` (1 to 65535): the hardware resource partition it runs in. Read by `RowMem::partition_id` into the Domain at spawn and exec (`azos_sched::scheduler::set_task_partition`); a child Domain starts in its creator's. The scheduler makes it the hart's resource tag on every context switch (`azos_sched::qos`; riscv64 Ssqosid `srmcfg`, aarch64 MPAM PARTID, x86_64 RDT CLOS). The boot admission records whether each one is isolated (`partition` record; Documentation/security.md, "Cache partitions and time protection"): one the hardware cannot tag runs in partition 0, and under `QOS_PARTITION_REFUSE` the row is refused. `time_protection` (boolean, default `false`, Kconfig `TIME_PROTECTION`): the row's Domain and each one created beneath it are time-protected; a switch between two time-protected Domains flushes what the CPU can. | A partition id or time protection only on a security-boundary row. |
| `[task.NAME]` | `export_decisions` (boolean, default `false`): the decision records of the row's Domain may leave the machine through a gateway (`RPCSRV.ELF`, `ZENOHD.ELF`, `MCPD.ELF`); absent, none does. Set on the Domain at spawn (`azos_sched::domain::set_export_decisions`); the kernel copies its records into the admin region's `decisions/export/<n>`, all a gateway's export-only right reads. A child Domain does not inherit it. | Once per row, a boolean. |
| `[task.NAME]` | `sees_origin` (boolean, default `false`, format minor 31): a server of the row is told, in `MsgDesc::origin` of each accept, the launch the message acts for. Without it the word is 0, "not told". It attributes work and authorises nothing, so no built-in row has it. | A boolean; a file of an older minor is refused. |
| `[task.NAME]` | `nodump` (boolean, default `false`, format minor 18): a fault of the row's Domain writes no crash dump (`CRASHn.DMP`) and no core file; the flight-recorder error record is still written. Set on the Domain before the row's image runs, by a spawn, by the autorun loader (which also takes it from the `autorun` row) and by a Linux `execve` (`azos_syscall::families`: `install_image`, `install_autorun`, `install_exec`); a Domain it creates is born with it, and nothing clears it. An installed fill must say it as its slot does. | Once per row, a boolean. |
| `[task.NAME]` | `trust_class` (0 to 254, `TRUST_CLASS_MAX`; default 0): the trust class of the row's Domain. Set on the Domain at spawn (`azos_sched::domain::set_trust`); a Domain created beneath it keeps it. Under Kconfig `PREDICTOR_BARRIER_TRUST` the scheduler runs the predictor barrier on a switch between Domains of different classes, and a Linux `execve` into a row of another class is refused: it would change the class within one Domain. A package's row may not name one: the kernel gives each signer's packages a class no row of the topology has, counted down from 254; a deferred row's stands. | Once per row; 255 (the scheduler's "no Domain") is refused. |
| `[task.NAME]` | `cpu_weight` (1 to 10000, `CPU_WEIGHT_MAX`; format minor 30, `CPU_SHARE_ROW_MINOR`; Kconfig `SCHED_DOMAIN_SHARE`): the CPU share of the row's Domain against the other fair work of each CPU. 100 is one task of the default priority, however many tasks the Domain has. A Domain beneath it that declares none runs in the same share; absent, the tasks compete one by one. Set on the Domain at spawn (`azos_sched::domain::set_cpu_weight`); a Linux `execve` only lowers what the process has (`narrow_share`); see [scheduler.md](../scheduler.md#cpu-shares-of-domains). | Once per row; 0, a value above the maximum and a row of a file of an older minor are refused, and so is the key in a kernel built without the option. |
| `[task.NAME]` | `cpu_max_us` (500 to `cpu_period_us` times `NR_CPUS`) and `cpu_period_us` (5000 to 1000000, default 100000, only with `cpu_max_us`), of the same format minor and Kconfig option: the most CPU, over all CPUs, the fair tasks of the row's Domain get in each period. The Domains beneath it that declare no share of their own are under the same ceiling. A row with a ceiling and no `cpu_weight` weighs 100. Set at spawn (`azos_sched::domain::set_cpu_max`), and at a Linux `execve` where it is below the one the process is under. | Each once per row; refused on a row whose class is not fair-share or that declares a real-time profile, so a ceiling never holds back a safety loop. |
| `[task.NAME]` | `safe` (boolean, default `false`; format minor 3, `SAFE_ROW_MINOR`): the row may start in safe mode. Only `NAMESD.ELF` and `LOGD.ELF` may say `true` (`SAFE_MODE_ROWS`); a row of a file of an older minor that carries the key is refused (`UnknownField`), never dropped. `signed::safe_mode_admits` admits the row only when the boot installed the signed topology: a built-in topology, a missing set and a refused one admit none. | A `safe` row holds only the grants its own image needs (rule `safe-row-minimal-authority`). |
| `[task.NAME]` | `required` (boolean, default `false`; format minor 5, `REQUIRED_ROW_MINOR`): a boot is confirmed only with this row up ([update.md](../update.md), "Trial and confirmation"). No other row can hold the confirmation back. A row of a file of an older minor that carries the key is refused (`UnknownField`). The built-in topology marks `NAMESD.ELF` where the native shell session starts it. | A `required` row is platform code the component manager starts at boot (rule `required-row-system`); a package's row may not say it (step 27, `required`). |
| `[task.NAME]` | `wide_va` (boolean, default `false`; format minor 27, `Minor::TaskWideVa`): an image that carries the ABI note `WIDE_VA_NOTE_TYPE` gets user addresses past bit 46 on a kernel built with `X86_USER_HIGH_AREA`. Neither the note nor the key does it alone. | A row of a file of an older minor that carries the key is refused (`UnknownField`). |
| `[task.NAME]` | `image` (absolute path, at most `TOPOLOGY_IMAGE_PATH_MAX` bytes; format minor 7, `IMAGE_ROW_MINOR`): where the row's image file is read, in place of `/fat/<name>`. Once per row. No empty, `.` or `..` component, printable ASCII only; a longer or malformed path is refused when the topology is read, a file of an older minor that carries the key is refused (`UnknownField`). The bytes still choose the row by digest and the spawner's launch grant is checked against the row the bytes resolve to, so the path only says where to read; it never names the row. | A path on a removable volume adds no authority. |
| `[task.NAME]` | `install` (`"required"`, the default, or `"deferred"`; format minor 8, `INSTALL_ROW_MINOR`) and `filled_by` (`{ signer = "NAME", image_sha256 = "<64 hex>" }`, at least one field): a required row's image is on the volume at boot; a deferred row's arrives by package, from the named signer and/or with the named digest. Each once per row; a file of an older minor that carries either is refused (`UnknownField`). | A deferred row names its filler and a required row has none. `signer` names a `[signer.NAME]` row. A deferred row is refused without Kconfig `TOPOLOGY_DEFERRED_ROWS`, off by default in the separation-static and confidential postures: they admit no row that is filled after signing. A deferred row with `start = false` (a lazy service) is admitted. A deferred row may not say `required = true`: the boot confirmation would wait for an image that arrives later, so the row is refused when the topology is read. A package row of the same name fills it (`parse_caps_filling`, `Topology::finish_fill`): the package must be the one `filled_by` names, the row restates the deferred row's class, priority, profile, CPU share and ceiling, placement and isolation and asks for no more grants (kind, target, permissions, `ops`), imports, receives, exports or frames, and at most `TOPOLOGY_FILLS_MAX` rows are filled in one boot. |
| `[task.NAME]` | `period_us`, `stale_after_us` (positive integers, microseconds) and `safe_op` (an operation name of the row's actuator interface; format minor 12, `ACTUATOR_ROW_MINOR`): a periodic actuator. The three come together, each once; `stale_after_us` is never below `period_us` and an empty or malformed `safe_op` is refused, so a periodic row without a safe state is not admitted. | The row declares when its output is stale and what makes it safe; it grants nothing. |
| `[guest.NAME]` | `passthrough` (string array of device names, default none); `static` (boolean, default `false`): a static partition; `pcpus` (CPU mask) and `mem_base` (physical address). | Passthrough names in the endpoint alphabet, none twice and none also in `devices`. A static guest has `pcpus` with exactly `cpus` bits set and a page-aligned, non-zero `mem_base`; no other guest has either key. Two static guests share no CPU and no memory. |
| `[tsn.NAME]` | `dev`, `window_us` (1 to 1000000, the Qbv gate cycle), `link_budget` (1 to 10000000 kbit/s); all required. | One row per device. |
| `[fieldbus.NAME]` | `kind` (`ethercat`, `canopen`, `modbus`) and `dev` required; `cycle_us`. | One row per device. `cycle_us` exactly for EtherCAT. |
| `[audio.NAME]` | `dev`, `rate_hz` (8000 to 384000), `channels` (1 to 32) required; `dir` (`playback` default, `capture`, `duplex`). | One row per device. |
| `[display.NAME]` | `dev`, `width`, `height` required; `rotation` (0, 90, 180, 270; default 0); `primary` (boolean). | One row per device; at most one primary. Sizes of at least 1. |
| `[user.NAME]` | `root` and `keystore`, both required absolute paths (the rules of a `[volume.NAME]` mount point). | No two of the roots and keystores, within a row or across rows, are equal or one beneath the other. |
| `[key.NAME]` | `purpose` (`link`, `sign`, `aead`) and `source` (`dice`, `keystore`, `hardware`) required; `user`. | `user` exactly when the source is `keystore`, and that `[user.NAME]` row must exist. A row holds no key material. |
| `[mission]` | `reserve_mj` (at least 1, required); `task`. | At most one section. The named task row must exist. |
| `[pressure_service]` | `task`, `trim_wait_ms` (at least 1) and `terminates` (string array of task rows, at least one, at most `PRESSURE_TERMINATES_MAX`), all required. | At most one section. The task row and the listed rows must exist; a listed row is ring 3, not the service or the component manager, not in a real-time class and has no CPU profile; names unique. The service's own row holds the reserve (`pressure-service-needs-reserve`). See [contracts/pressure-service.md](../contracts/pressure-service.md). |
| `[boot_chain.NAME]` | `stage` (0 to 255) and `digest` (64 hex digits), both required. | Name and stage unique, digest not all-zero, stages consecutive from 0. |
| `[island.NAME]` | `image` (a file name), `sha256` (64 hex digits) and `mailbox` (a queue name) required; `wake` (string array of event names, at most `TOPOLOGY_ISLAND_WAKE`). | Image and mailbox unique, digest not all-zero, event names in the endpoint alphabet and unique. |
| `[activity.NAME]` | `task` and `trigger` (`idle`, `charging`, `timer`) required; `period_ms`; `wakes` (boolean, timer rows only, see [Wake sources](#wake-sources)). | `period_ms` (at least 1) exactly for `timer`. One activity per task, and the task row must exist. |
| `[irq_thread.CLASS]` | `cpu` (0 to 63), `priority` (1 to 11), `runtime_us` and `period_us` (200 to 100000), all required; format minor 29, `IRQ_THREAD_MINOR`. `CLASS` is what the device of a kernel line is: `console`, `disk`, `net`, `input`, `sound` or `display`. | The kernel serves the lines of that class in a thread of its own on that CPU, with that priority and share, instead of the shared thread of Kconfig `IRQ_THREADED`. One row per class, at most `IRQ_THREADS_MAX` less one, the runtime within the period. Boot admission books each share before it places a task row, and refuses the topology when the CPU does not exist, the shares do not fit it, or the kernel is built without `IRQ_THREADED`. |
| `[numa.NAME]` | `node` (0 to 63) and `cpus` (CPU mask, not empty), both required. | Node unique; no CPU in two nodes. |
| `[envelope.NAME]` | `kind` (`config`, `ota`, `egress`, `delete`, `rt_time`, `mic`, `cam`), `class` and `level` (`full`, `cautious`, `slow`, `contained`), all required. | One row per class and kind. The class must exist. Read by the privacy effects, default-deny (`mic` of `Sound::open` and `cam` of `Frame::next`: a class has the effect only through a row of that kind at a level other than `contained`), and, with Kconfig `EFFECT_WRITE_AHEAD`, by the effect gate for `delete` (unlink, rename over a file, cut below a file's size, snapshot drop), `egress` (a Domain's first packet to a destination off the node, by class), `config` (a write of a configuration key, by the key's reach), `ota` (staging an update, switching to it) and `rt_time` (the share of a hart one deadline reservation may take); the levels are ceilings, see [Storage and network envelopes](../effects.md#storage-and-network-envelopes) and [Configuration, update and real-time envelopes](../effects.md#configuration-update-and-real-time-envelopes). The built-in topology states all five as `full` for `soft_rt`, `best_effort` and `session` (15 rows). A class with no row is `full`, except that a row acting as an agent needs an `egress` row below `full` for its class (`agent-row-needs-egress-limit`). |
| `[rtc]` | `dev` (required); `utc` (boolean, default `true`). | At most one section. |
| `[nic.NAME]` | `dev` required; `mtu` (576 to 9216, default 1500); `mac` (`aa:bb:cc:dd:ee:ff`). | One row per device. A MAC is unicast, not all-zero, and in no other row. |
| `[model.NAME]` | `bundle` (64 hex digits, required); `variant` (a name). | Bundle not all-zero and in no other row. |
| `[usb.NAME]` | `authorize` (`allow`, `deny`; required); `vid`, `pid` (4 hex digits each), `class` (0 to 255, the interface's class), `port` (1 to 255, the root port the device hangs below), `hc` (format 1.14: the USB controller, `pci:DD.F/DD.F` from bus 0 or `mmio:0xBASE`; without it a `port` is the first controller's); `transport` (format 1.26: `bulk-only`, for a disk bridge whose USB Attached SCSI is known to be bad). | Rules are tried in file order, the first match decides, and an interface no rule matches is refused. A `pid` needs a `vid`, and so does a `transport`, which only an `allow` row takes. A row without `vid`, `class`, `port` or `hc` matches every device and ends the list; a repeated selector is unreachable. |
| `[sensor.NAME]` (format 1.22) | `compatible` (required), then where the part is: `bus` and `addr` (`"0x40"`) for `ti,ina219`, `ti,ads1115`, `invensense,mpu6050` and `bosch,bmp280`; `uart` and `baud` (4800 to 921600) for `azos,nmea-gnss`, which may have `pps_gpio` (0 to 63). `ti,ina219` also needs `shunt_uohm` and `max_current_ma`. | One row per part, place and name: a driver runs one device. An I2C address is 0x08 to 0x77. The shunt drops 20.5 to 320 mV at the largest current. There is no default for a shunt: a wrong one gives a current that looks right. A part with no row is not started. |
| `[device_allow.NAME]` | `match` (`"pci-id:VVVV:DDDD@DD.F/DD.F"`: four hex digits each for the vendor and the device, then the route from the root complex, one to four hops, each a device number and a function number in hex; format minor 13, `DEVICE_ALLOW_MINOR`), `reason` (printable text, never empty) and `mode = "passthrough"`, all required. | Names one PCI function that the DMA setup may leave unconfined where a unit or `DEVICE_FAIL_CLOSED` refuses such a function; every other function is still refused. Judged once, when the topology is installed, so it cannot serve the controller of the volume the topology is read from. A bus address alone or ids alone are refused: they name whatever sits there now. A bridge, a root port and a function behind an external or hot-plug port are refused by the DMA setup whatever a row says. The rule `device-allow-not-on-certifiable` refuses the table without Kconfig `TOPOLOGY_DEVICE_ALLOW` (off in certifiable, separation-static and confidential builds). A reader of an older minor refuses the section. Kconfig `TOPOLOGY_MAX_DEVICE_ALLOW` sizes the table. |

`verity_root` is the `[volume.NAME]` key above; there is no second one.

Outside the topology crate, code reads the `[sensor.NAME]` rows
(`kernel/src/boot/sensors.rs`, and a ring-3 driver through `I2c::row`),
`partition_id`, `trust_class`, `cpu_weight` and the `[envelope.NAME]` rows (`crates/core/syscall/src/topo_sched.rs`,
`crates/core/syscall/src/families.rs`,
`crates/core/actuation/src/envelope.rs`, `crates/core/devhost/src/sound_host.rs`).
Nothing outside it reads the other rows of this group and keys (`security_boundary`,
the guest keys `passthrough`, `static`, `pcpus`, `mem_base`, and the `tsn`,
`fieldbus`, `audio`, `display`, `user`, `key`, `mission`, `pressure_service`, `boot_chain`,
`island`, `activity`, `numa`, `rtc`, `nic`, `model` and `usb` rows): they are
parsed and admitted, and change nothing at run time.

Source: `crates/core/topology/src/parser.rs` (`Kind8`, `Stage8` and the
stages beside it, `GuestStage`, `TaskExt`), `crates/core/topology/src/types.rs`
(`Topology::push_tsn` and the other `push_*` and `set_*` functions of the
rows, `format8_admission`, `set_last_task_boundary`, `push_guest`).

## Loading and installing

`install_topology` runs once, after the FAT32 volume is mounted and before any
task that takes capabilities from the topology exists. It returns an
`azos_topology::Installed`, which nothing else makes: a boot step that acts on
the topology takes one, so it cannot run earlier. A plain `azos_topology::get()`
before the install answers `None`; the first one is kept (`early_read`) and the
boot names its file and line. The driver bus, which runs on both sides, asks
`peek` and uses the built-in device rows until the install. Which topology it
installs follows the Kconfig choice between `TOPOLOGY_SOURCE_BUILTIN`,
`TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN` and `TOPOLOGY_SOURCE_SIGNED_REQUIRED`:

| Policy | Behaviour |
|--------|-----------|
| Built-in | The topology compiled into the image. The volume is not read. |
| Signed if present and valid, else built-in | The signed set when all three files are present and it is accepted; the built-in one when none are present. A set that is present but refused falls back to the built-in topology (`TOPOLOGY_INVALID_FALLBACK`), or halts (`TOPOLOGY_INVALID_HALT`). |
| Signed required | The signed set or no boot: a missing or refused set halts. |

The default is "signed required" on every board but `BOARD_QEMU`, and "signed
if present" with `TOPOLOGY_INVALID_FALLBACK` on `BOARD_QEMU` below
`SECURITY_SEPARATION_STATIC`. From Separation up QEMU requires the set too, and
the system volume `make build` makes for `make qemu` carries it, bound to the
volume and signed with `TOPO_PRIV` (the test key unless given). The test key signs
for an emulated board alone: `make build` for any other board signs the set,
`CONFIG.INI` and the model files with `TOPOLOGY_PRIVKEY_PATH` and makes no volume
without it, and `tools/sign/gen_config_sig.py` refuses the test key for a
`.config` that is not `BOARD_QEMU` (a `BUILD_TYPE=DEV` board image says
`--allow-test`). Under "signed if
present", a volume without the files boots the built-in topology and its
grants, and so does a corrupt set with the fallback.

A missing or refused set writes a safety record (`SAFETY_TOPO_SOURCE`) that
names the step and the file, and prints a line to the console.

For a signed set the order is fixed:

1. Read the three files. A partial set is refused (`Incomplete`), as is a file
   larger than its buffer (`TOPOLOGY_CAPS_MAX_KB`, `TOPOLOGY_SCHED_MAX_KB`).
2. Verify `CAPS.SIG` over the exact bytes of `CAPS.TOM` against the trusted key
   (`TRUSTED_PUBKEY`). No byte of the file is interpreted before this passes
   (except in a build with the gate canary feature `topo-verify-skip-canary`,
   which skips the check and is never part of a shipped build).
3. Read the top-level binding keys from the verified bytes (`parse_binding`).
4. Check the binding: `sched_sha256` must match the SHA-256 of `SCHED.TOM`
   (always required, it is what authenticates that file); `device` must match
   this device's id (always required, and a device with no record refuses
   the file, `Unprovisioned`); `counter` must be at least the floor kept in a
   reserved sector past the volume (always required). An older, validly signed file put back on
   the volume is refused as a replay while the floor record is readable. A floor that does not read, or
   whose bytes are no record, refuses every signed set (`FloorUnreadable`, refusal step 15, Kconfig
   `TOPOLOGY_FLOOR_REFUSE_UNREADABLE`, on in every posture above General; off, it reads as 0); the boot
   says so on the console and in a `durability` record, and `tools/sign/device_provision.py
   --set-topo-floor N` writes it again. An all-zero record on a provisioned device is also unknown. Accepting a higher counter raises the floor; a
   failed write leaves the old one. With the A/B boot slots (`BOOT_SLOTS`) the raise waits for
   boot-good: the counter admitted is held, the boot-good hook commits it only after the boot was
   confirmed, and until then the stored floor does not move, so the previous topology still loads
   after a boot that never confirms and one below the stored floor stays refused. The `CONFIG.SIG`
   counter floor follows the same rule and the two rise together, each to the counter it was admitted
   at (`azos_topology::floors`, written by `kernel/src/boot/floors.rs`): the signed topology and
   `CONFIG.SIG` travel in one update set, so raising only one would leave the slot it falls back to
   with a set its own floor refuses. A refused boot-good mark, and safe mode (which installs no
   boot-good hook), raise neither. Without the slots there is no boot-good and each floor rises at
   admission, and the boot log says so. One exception is written in the signed file: `floor_now = true`
   raises the topology floor at admission, through the same writer, where the build honours the mark
   (Kconfig `TOPOLOGY_EARLY_FLOOR`; the security level defaults it on for Hardened and above and off
   for General, and a value set by hand wins). The price is that a marked file which then does not
   boot leaves the device in safe mode with no way back to the one before. A build that does not
   honour the mark reads it, ignores it and records that (`durability` record, `flush` 4); a build
   weaker than its level says so at boot and records it once (`flush` 5); an early raise is recorded
   too (`flush` 3). A mark with no `counter` is refused as unbound. The canary features `topo-sched-hash-canary`,
   `topo-device-canary`, `topo-replay-canary` and `topo-floor-unreadable-canary` each skip one of these checks.
5. Parse `SCHED.TOM`, then `CAPS.TOM`.
6. Merge the staged packages into the candidate (`kernel/src/boot/pkg_boot.rs`):
   their rows are checked with the rest. A candidate refused with them is tried
   once more without them; if that passes, the packages caused the refusal and
   their trial is undone.
7. Run admission on the candidate (next section), before it is published. A
   row with `mem_huge_mib` on a kernel without `LOCKED_HUGE_LEAVES` is refused
   (`HugeLeaves`).
8. Publish it. The slot is written once by the boot CPU; afterwards it is
   read-only, and a second `init` returns an error.

Parsing happens after verification because the parser is a byte-level state
machine fed from a volume that other software can write; verifying first
keeps it off unsigned input.

The trusted public key is embedded at build time from the file named by
`TOPOLOGY_PUBKEY_PATH`, or from the test public key in the `keys` directory under `tools` when the `dev-key`
feature is set (the kernel's `qemu` feature sets it). A build with neither
fails, and a bare-metal build from a `.config` with `BUILD_TYPE_RELEASE` or
`BUILD_TYPE_CERTIFIABLE` refuses the test key, by either route. The key is
one of the device's one signature algorithm, `SigAlg::CONFIGURED` (Ed25519,
the only one), and a sidecar that names another is refused. The same key
verifies the signed `CONFIG.INI`.

Source: `crates/core/topology/src/signed.rs`, `crates/core/topology/src/verify.rs`,
`crates/core/topology/build.rs`, `crates/core/topology/src/state.rs`,
`kernel/src/boot/topology.rs`, `kernel/src/boot/pkg_boot.rs`, `crates/core/topology/Kconfig.topology`.

## Admission

`Topology::admission_check` runs on every topology that is installed: the
signed candidate, the built-in one, and the ones the host tools build. It
returns the first failure as an `AdmissionError`. It cannot know the machine,
so it tests the real-time profiles against `deadline::MAX_ADMISSION_CPUS` CPUs
(32); the kernel then repeats the real-time check with the real CPU count and
adds the memory check against the real amount of free memory, once those are
known.

| Check | Refusal |
|-------|---------|
| The classes' `cpu_budget_min_pct` sum to at most 100. | `BudgetOverflow` |
| Every task names a declared class. | `UnknownClass` |
| No two rows hold `WRITE` on one motor; `flight` implies both wheels. | `MotorWriteConflict`, `FlightWithoutDrivetrain` |
| Every `imports` name is one the name server's row lends: the row holding `READ` on `endpoint.names` must also hold a `WRITE` grant with `transfer = true` and no `READ` on that name. | `UnknownImport` |
| Every `receives` name is an endpoint some row serves (`READ` on `endpoint.<name>`), and not one the same row imports. | `UnknownReceive` |
| Every wake source names rows that exist, and every `wake_closure` holds its root and is closed over the calls of its rows ([Wake sources](#wake-sources)). | `BadRow(Wake)`, `WakeSetOpen` |
| Every `export` names an endpoint the row may lend and a declared peer class. | `UnknownExport` |
| No `neverallow` rule is broken. | `Neverallow` |
| The real-time profiles are feasible (below). | `Deadline` |
| A reserved server reachable from a kernel proxy or a reserved caller has `runtime ≤ deadline ≤ W / 2`. A kernel proxy must have a positive reply wait. | `EdgeDeadline` |
| A row of a class with `policy = "edf"` declares a real-time profile (`period_us`, `runtime_us`). | `Deadline(EdfWithoutProfile)` |
| `isolated` rows name the one CPU of `isolcpus` they own; other rows avoid it. | `BadRow(Task)`, `Deadline(IsolatedWithoutCpu)` (no `cpu_mask`) |
| Every `[policy.NAME]` names an existing row. | `BadRow(Policy)` |
| A row in the real-time band with a reservation is `mem = "locked"`. Asked again at every start of a row: a spawn is `Denied`, the autorun loader does not run the program, an exec into the row is refused; each before anything is granted. | `Deadline(BandNotLocked)` |
| The rows of this group name what exists: the `[mission]` and `[activity.NAME]` tasks, the `[pressure_service]` task and the rows it ends, a `[key.NAME]`'s user, an `[envelope.NAME]`'s class; the `[boot_chain.NAME]` stages run from 0 with no gap (`format8_admission`). | `BadRow(Mission)`, `BadRow(PressureService)`, `BadRow(Activity)`, `BadRow(Key)`, `BadRow(Envelope)`, `BadRow(BootChain)` |

The service-edge check takes its reply wait W in milliseconds from
`PROXY_REPLY_TIMEOUT_MS`. A READ grant on `endpoint.rtc` or `endpoint.powermon`
marks its row as a kernel proxy's server. Reserved callers reach servers through
call grants, imports and received endpoints. A reservation is a declared profile
in a class with admission control. An implicit deadline uses the period.
`EdgeDeadline` identifies the server row, the caller row (or the kernel), the
effective deadline in microseconds and W in milliseconds.

Refused while the rows are read, before `admission_check` runs (the parser
returns them as `ParseError::Admission`, and the host tools that build a
topology get them from the same `push_*` and `set_last_task_*` methods):

| Rule | Refusal |
|------|---------|
| Class names are unique. | `DuplicateClass` |
| Task names are unique. | `DuplicateTask` |
| The class table (`MAX_CLASSES`, Kconfig `TOPOLOGY_MAX_CLASSES`) is not full. | `TooManyClasses` |
| The task table (`MAX_TASKS`) is not full. | `TooManyTasks` |
| The grant pool (`MAX_CAPS_TOTAL`) holds the row's grants. | `TooManyCaps` |
| The built-in topology's component manager row (`builder::manager_caps`) starts no more rows than its table holds (`builder::MANAGER_CAPS_MAX`). | `TooManyComponents` |
| A class's `priority_range` is not inverted. | `InvalidPriorityRange` |
| A row of a non-native personality holds only `node` grants (`Topology::set_last_task_abi`). | `ForeignRowHoldsHardware` |
| Pool sizes, name alphabets, repeated names and the per-row rules listed in the sections above. | `BadRow`, `DuplicateRow`, `BadDevice`, `BadSigner`, `BadPeer`, `BadImport`, ... |

### Real-time feasibility

Only rows with a declared profile in a class with `admission_control = true`
are considered. A row without a profile in a class with `policy = "edf"` is
refused, not skipped, whatever the class is called and with
`admission_control` or not: it would run in the fair class. The model is partitioned earliest-deadline-first:

- Each row runs on one CPU among those its `cpu_mask` allows.
- A row's density is `runtime_us / min(deadline_us, period_us)`, rounded up;
  the sum on one CPU must be at most 100 %.
- Rows are placed first-fit in decreasing density, equal densities in
  declaration order, so the verdict is deterministic.
- The rows of one class on one CPU may not exceed that class's
  `cpu_budget_max_pct`.
- Only when the scheduler runs reservations by fixed priority between levels
  (the `sched-dl-in-level` canary), reservations placed on one CPU at
  different priority levels must also pass the cross-level rule shared with
  run-time `reserve`. The default dispatch is EDF across levels, where the
  density sum is the whole test.
- A profile is malformed if the period or the runtime is zero, the deadline
  exceeds the period, the runtime exceeds the deadline, or the mask names no
  CPU.
- `isolcpus` may not cover every CPU of the machine.

The test is sufficient, not necessary: it never admits an infeasible set, and
it can refuse a feasible one.

At boot the kernel runs the test again with the real hart count, checks the
real-time band's share of each CPU (`RT_BAND_CAP_PCT`), and checks memory
admission: the frames the ring-3 rows may hold (a locked row once, a ceiling
row by `instances`, plus one copy per allowed fork child if its image may fork), plus the kernel's
reserve, must fit in the free pages. A `mem_pages` unit is 4 KiB on every ISA
and page size. Omitting `fork_children` keeps the legacy reservation of one COW copy per instance.

Source: `crates/core/topology/src/deadline.rs` (`admit`, `SchedProfile`),
`crates/core/topology/src/types.rs` (`Topology::deadline_admission`),
`crates/core/topology/src/memory.rs`, `kernel/src/boot/topology.rs`.

### `neverallow`

The rules in `neverallow::RULES` state grants that no topology may make,
whatever its file says (with the canary feature `neverallow-canary` nothing
is checked). The rules marked "always" in the table below are the ones the
kernel's safety rests on; the others are policy. The rules look at
the task rows: their grants, and for `linux-row-native-only` their attributes. A rule's exceptions
live in the kernel image (in the rule table), not in the topology, so a row
cannot excuse itself.

| Rule | Always | Forbids |
|------|--------|---------|
| `actuation-outside-actuation-row` | | A ring-3 row holding a motor, a PWM or GPIO write, or the buzzer, unless the table lists the row as an actuation row. |
| `desktop-grants-no-motor` | | Any row holding a motor in a `USE_DESKTOP` image. |
| `names-import-and-service-export` | | A row that imports names from the name server and also serves an endpoint or registers a driver. |
| `actuation-grant-not-transferable` | | A motor, PWM, GPIO or buzzer grant that carries `DUP` or `TRANSFER` (`transfer = true`, or perm `"d"` or `"t"`). |
| `proxy-endpoint-not-realtime` | | A row with a real-time reservation or class holding any grant on a proxy endpoint (`endpoint.rpc-*`). |
| `proxy-endpoint-served-by-rpcsrv-only` | | A row other than `RPCSRV.ELF` serving a proxy endpoint. |
| `msi-slot-one-device` | yes | Two rows holding one `msi.<k>` slot while driving different devices (`mmio.<selector>` and `ioport.*` grants): a vector a holder gave back is kept for its slot, so the slot's holders must share a device. Admission already refuses every `msi.<k>` grant (`TooManyMsiSlots`), so no admitted row reaches this rule. |
| `msi-grant-not-transferable` | yes | An `msi.<k>` grant carrying TRANSFER or DUP, or any `mmio.*`/`ioport.*` grant doing so while a row holds an `msi.<k>`: the slot's kept vector would reach a holder of another device. As above, no admitted row holds an `msi.<k>`. The kernel refuses the arrival of such a capability in a task that holds a slot as well (`cap_store`, recorded as `msi-vector` why 3). |
| `endpoint-grant-transfer-server-only` | | A ring-3 row holding `DUP` or `TRANSFER` (`transfer = true`, or perm `"d"` or `"t"`) on a task-hosted endpoint it does not serve. The table excuses the rows that derive badged or attenuated copies: `NAMESD.ELF` (`endpoint.term`, `endpoint.vmctl`), `RPCSRV.ELF`, `ZENOHD.ELF` and `MCPD.ELF` (`endpoint.decisions`), `TOOLBOX.ELF` (`endpoint.audio`). |
| `keys-grant-masked` | | A `keys` grant with every op (no ops mask); one with `login_report`, `login_grant` or `login_confirm` (which start a session as any listed user) on any row but the SSH server's; one with `login_drop` on any row but the SSH server's and the login service's; one with `login`, `first_user`, `ssh_key` or `device_answer` on any row but the login service's, except `device_answer` on the SSH server's with Kconfig `SSHD_USB_APPROVE`. |
| `safety-read-device-not-ring3` | yes | A ring-3 row holding the registers or the line (`mmio.<selector>`, `irq.<selector>`, `irqs.<selector>`) of a device whose driver a safety decision reads (`# safety-read:` in `config/subsys/Kconfig.drivers`). |
| `record-objects-designated-rows` | yes | A grant on `klog.ring`, `klog.ack` or `klog.sec` held by any row but the one designated for it: `LOGD.ELF` (`klog.ring`, `klog.ack`), `DECISD.ELF` and the rows of the auditor role (`klog.sec`). |
| `decision-records-readers` | yes | A grant on `endpoint.decisions` or `endpoint.rpc-decisions` held by any row but the decision server, the record readers the table names (`WHY.ELF`, `COMPSRV.ELF`, `RPCSRV.ELF`, `ZENOHD.ELF`, `MCPD.ELF`) and the rows of the auditor role. |
| `ssh-row-needs-login` | yes | A signed topology that starts the row of `SSHD.ELF` with no key (no `[login.NAME]` row), unless the port stays closed until an administrator adds a public key at the console (`CONSOLE_FIRST_USER`). |
| `linux-row-native-only` | yes | A row of a non-native class (a personality process) acting as an agent or holding a mobility, replay or label attribute (the parser reserves their keys). |
| `projection-endpoint-reserved` | yes | Any grant on a projection endpoint (`endpoint.proj-*`): the name is reserved. |
| `input-regions-designated-rows` | yes | A grant on `MemObj input.events` by any row but `TERMD.ELF`, or on `MemObj input.focus` by any row but `INPUTD.ELF`. The focus page holds the focus word and the stream the drivers write; the input server takes the stream as the drivers' own, so a row that maps the page could forge any key and the Secure Attention chord. |
| `install-target-installer-only` | yes | A grant on `block.install_target` by any row but `INSTALL.ELF`: its holder may have the kernel ask the person at the machine for a whole disk. |
| `agent-row-needs-egress-limit` | yes | A row that acts as an agent (its own `principal`, else its class's) whose class has no `[envelope.NAME]` row of kind `egress` below `full`: with none, the effect gate lets the agent's first packet off the node. |
| `pressure-service-holds-only-its-list` | | A grant of a row's Domain (`kind = "domain"`, target `victim.<ROW>`) held by a row other than the `[pressure_service]` task, by it for a row off its `terminates` list, or with rights other than `READ` and `WRITE` or `transfer`; and any other Domain grant of that task. |
| `pressure-service-needs-reserve` | | The task a `[pressure_service]` row names, when its own row does not hold locked frames (`mem = "locked"` with `mem_pages`) and a declared CPU profile. |
| `safe-row-minimal-authority` | yes | A `safe = true` row that is not `NAMESD.ELF` or `LOGD.ELF`, or that holds a grant its own image does not need: the name server holds `endpoint.names`, `endpoint.term`, `endpoint.vmctl`, `inspect.names`; the log sink `klog.ring`, `klog.ack` and the `/fat/LOG` tree (never the `/fat` root, where the configuration is). Nothing that actuates, releases the e-stop, changes power, or writes the configuration or an image. |
| `required-row-system` | yes | A `required = true` row that is not started at boot by the component manager (not started, lazy, placed in the kernel), is of a foreign personality (`abi` other than native), acts as another principal than `system`, or is `install = "deferred"`. |
| `bus-actuator-outside-actuation-row` | yes | A ring-3 row that is not an actuation row (`autorun`, `FLIGHT.ELF`, `BUZZDRV.ELF`) holding `WRITE` on an I2C or SPI device that any grant marks `class = "actuator"`. The mark is the device's. `actuation-grant-not-transferable` also refuses `transfer` on such a grant. |
| `device-allow-not-on-certifiable` | yes | A `[device_allow.NAME]` row in a build without Kconfig `TOPOLOGY_DEVICE_ALLOW` (off in the separation-static and confidential postures and in a certifiable build). The rule reads the table, not a grant; the refusal names row 0. |
| `net-grant-stays` | yes | A network grant (`kind = "net"`) carrying `DUP` or `TRANSFER`. |
| `trace-readers` | yes | A trace grant (`kind = "log"`) that reads past the holder's own Domain, `trace` (the whole machine's) above all, held by any row but the tracing tool (`TRACECTL.ELF`). |
| `ssh-row-starts-no-shell` | yes | A grant on `SH.ELF` or `LOGIND.ELF` in the row of `SSHD.ELF`: the shell's own grants start the power tool and the login service opens a session, and the kernel asks whether an administrator came in only of what the SSH server starts itself. |
| `root-directory-named-rows` | yes | A grant on the root directory (`/`) by any row but the ones the table names, each with its reason: `SH.ELF`, `COREUTIL.ELF`, `TOOLBOX.ELF`, `RG.ELF`, `FD.ELF`, `KIBI.ELF`, `autorun`, and the test programs of a gate build. Every other program reads its own directories and what it is lent. |
| `usb-names-named-rows` | yes | A grant on the view that names the USB devices (`MemObj inspect.usb`) by any row but `TERMD.ELF`, `LOGIND.ELF` and `SSHD.ELF`, which ask an administrator about a device that waits. |

In the rows of the AI profile the applications and the agent Domains hold neither
`endpoint.compositor` nor `display.0`: the renderer and the trusted compositor are
the only holders of either, and a canvas is an extra grant of the row that needs
one. The renderer and the trusted compositor are reserved tasks, never the victims
of the overload policy. No rule of the table states this yet; the rules that do
come with the renderer's row.

A refusal writes a decision record naming the rule and the row.
`make check-neverallow` runs the rules over the topology of every preset and
defconfig, with no kernel build.

Source: `crates/core/topology/src/types.rs` (`Topology::admission_check`,
`isolation_admission`, `deadline_admission`), `crates/core/topology/src/deadline.rs`,
`crates/core/topology/src/memory.rs`, `crates/core/topology/src/neverallow.rs`,
`tools/lint/check_neverallow.py`, `mk/lints.mk`.

## Producing the files

`emit` writes a `Topology` back out as the two files, in the same syntax the
parser reads. It writes every field the parser can express and refuses, with an
`EmitError`, anything it cannot (a grant whose kind has no word, a string with
a quote or backslash, an energy model). Fields at their default are left out.

The host emitter `topo_emit` (`tests/host/topology-tests/src/bin/topo_emit.rs`)
uses it to write the built-in topology of a configuration as `CAPS.TOM` and
`SCHED.TOM`. It is built with the same `.config` and the same topology features
as the kernel that will boot the files, parses its own output back, and exits
with an error unless the result equals the built-in topology field by field.

| Make target | Result |
|-------------|--------|
| `make topology-files` | Both ISAs' files under the build output root, unbound unless `TOPO_DEVICE` is given, signed with the test key (a fixture). |
| `make topo-volume TOPO_IMAGE=<img>` | Emits bound to the image's own device id and `TOPO_COUNTER`, signs `CAPS.TOM` with `TOPO_PRIV` (the test key only for a `BOARD_QEMU` configuration), and copies the three files onto the image. The image must already carry its device record. |

`tools/sign/gen_config_sig.py` writes the signature. With `--kconfig`, the
`.config` of the image the file is for, it signs a `CAPS.TOM` only after the
loader's own parser, built for that image, has read it with the `SCHED.TOM`
beside it (`--sched` names another): a file the boot would refuse to read gets no
signature, and the refusal names its row and key. Every make target above passes
`--kconfig`; without it the tool warns that the text was not parsed. The parser is
`topo_neverallow --parse`, built by `tools/lint/check_neverallow.py`
(`parse_pair`). `tools/sign/device_provision.py`
writes the device record and the counter floor sector that the binding keys
are checked against.

### The capDL-shaped view

`topo_emit ... --capdl <file>` writes, beside the pair, a flat view of what
each row may do (`emit::emit_capdl`), and `--grant-schema <file>` the schema
of a grant (`emit::emit_grant_schema`). Both are written, never edited: the
view from the topology read back from the `CAPS.TOM` just written, the schema
from the parser's tables. A topology that `admission_check` refuses (a row a
`neverallow` rule forbids, say) has no view.

```text
-- generation 3f9a...c210.7          first 16 bytes of SHA-256(CAPS.TOM), then its counter
-- grant schema 51e0c2a4d77b0913    first 8 bytes of the schema's SHA-256
objects {
  endpoint "names"                  each object a grant names, once, in first-use order
}
caps {
  SHELL.ELF {
    0: endpoint "names" (rw) transfer ops 0x6
  }
  IDLE.ELF {}
}
```

A grant line is its position in the row, the object, its perm letters (`-`
for none; a directory's say all of it), `transfer` when the row may hand it on, and the `ops` mask when it
narrows an interface. The view holds no key and no digest but the generation.
`signed::generation` computes the generation of a signed pair once `CAPS.SIG`
verifies, so a decision can name the exact policy that made it.

### The host dry boot

`make sim SIM_DEFCONFIG=<defconfig> [SIM_TOPOLOGY=builtin|<dir>] [SIM_CPUS=<n>]`
builds `tools/gate/azos_sim` the way the emitter is built (the expanded defconfig,
the topology features of that defconfig's kernel, the ISA's `emit-target-*`)
and replays the boot admission of the built-in topology, or of a
`CAPS.TOM`/`SCHED.TOM` pair, on `<n>` CPUs. It calls the functions the kernel
calls (`azos_topology::boot_admission`: the install-time records, the deadline
and band step and its `DeadlineAdmission`/`RtBandCap` records, the huge-leaf
check) and prints the records as `why list` does, the rows placed and each
CPU's load, the refusal, and each `*.ELF` row whose image has no filter row in
the build's table (an exec of it is refused). It does not replay memory
admission (the free pages are the board's), the signature and binding of a
pair, or a critical chain's slack (no row declares per-hop timing). The gate
rows "topology: dry boot on N hart(s)" boot a kernel and hold the dry boot of
the same configuration to its console (`azos_sim --check-log`).

Source: `crates/core/topology/src/emit.rs`,
`tests/host/topology-tests/src/bin/topo_emit.rs`, `mk/images.mk`,
`tools/sign/gen_config_sig.py`, `tools/lint/check_neverallow.py`,
`tests/host/topology-tests/src/bin/topo_neverallow.rs`,
`tools/sign/device_provision.py`.

## The built-in topology

`fill_default_minimal` in `builder.rs` builds the topology a kernel installs
when the policy is built-in, or when a signed set is absent or refused and the
policy falls back. It declares six classes: five (`safety_critical`, `hard_rt`,
`soft_rt`, `best_effort`, `idle`) whose minimum budgets sum to 100 %, and
`session` (the interactive shell's, principal `user`, no reserved share); the
kernel task rows, the rows of the images the configuration ships, and the
hardware bus rows of the board. Features of the topology crate add or remove
rows, which is how test configurations declare extra rows without widening the
default. The drivetrain grant, for example, is the `profile-actuation` feature
and is off unless the build turns it on.

The rows only test and bench kernels carry are data, not code: `TEST_ROWS` in
`builder/test_rows.rs` holds, per row, its image, class and priority, grants,
grants that only some builds add, frame budget and instances, personality, the
gate feature that adds it, whether the shell may start it, and the one
condition that enables it. `tools/lint/test_images_gen.py` writes the list of
the images the shell starts from the entries that say so, and the lint refuses
a list that differs. `push` declares the enabled rows of a slot in table
order; the four slots are the places of `fill_default_minimal` a row is
declared at, so no row index moves. `tests/host/topology-tests` walks the table
(each image is one a Makefile recipe builds or copies, each grant is real) and holds a build's
topology to the entries it enables. `tools/lint/topo_golden.py` emits the
built-in topology as `CAPS.TOM` and `SCHED.TOM` for every kernel build the gate
makes and compares their digests with the table recorded beside it: a change to
how rows are declared that does not change what they declare leaves every digest
as it was. An ISA none of whose builds emitted is an error, and no table is
written from it. The builds need the ISA's image tables
(`make ARCH=<isa> check-inputs`).

Source: `crates/core/topology/src/builder.rs`, `crates/core/topology/src/builder/test_rows.rs`, `crates/core/topology/Cargo.toml`.

## Limits

The topology is stored in fixed arrays. Their sizes are Kconfig symbols, so a
small profile pays for a small table. The ones that bound the formats above:
`MAX_TASKS`, `MAX_CAPS_TOTAL`, `MAX_CAPS_PER_TASK` (`config/limits/Kconfig.limits`),
and `TOPOLOGY_MAX_CLASSES`, `TOPOLOGY_MAX_PIPELINES`,
`TOPOLOGY_MAX_DEVICE_ROWS`, `TOPOLOGY_MAX_IMPORTS`, `TOPOLOGY_IMPORTS_TOTAL`,
`TOPOLOGY_MAX_SIGNERS`, `TOPOLOGY_SIGNER_WARRANTS_TOTAL`, `TOPOLOGY_MAX_PEERS`,
`TOPOLOGY_PEER_NODES`, `TOPOLOGY_EXPORTS_TOTAL`, `TOPOLOGY_MAX_POLICIES`,
`TOPOLOGY_MAX_LIVEPATCHES`, `TOPOLOGY_LEAP_ENTRIES`, `TOPOLOGY_MAX_SWAPS`,
`TOPOLOGY_MAX_VOLUMES`, `TOPOLOGY_MAX_LOGINS`, `TOPOLOGY_LOGIN_KEYS`, `TOPOLOGY_MAX_GUESTS`, `TOPOLOGY_GUEST_DEVICES`,
`TOPOLOGY_MAX_ROUTES`, `TOPOLOGY_MAX_FIREWALL_ROWS`, `TOPOLOGY_MAX_TSN`,
`TOPOLOGY_MAX_FIELDBUS`, `TOPOLOGY_MAX_AUDIO`, `TOPOLOGY_MAX_DISPLAYS`,
`TOPOLOGY_MAX_USERS`, `TOPOLOGY_MAX_KEYS`, `TOPOLOGY_MAX_BOOT_STAGES`,
`TOPOLOGY_MAX_ISLANDS`, `TOPOLOGY_ISLAND_WAKE`, `TOPOLOGY_MAX_ACTIVITIES`,
`TOPOLOGY_MAX_NUMA`, `TOPOLOGY_MAX_ENVELOPES`, `TOPOLOGY_MAX_NICS`,
`TOPOLOGY_MAX_MODELS`, `TOPOLOGY_MAX_USB_RULES`, `TOPOLOGY_MAX_SENSORS`, `TOPOLOGY_GUEST_PASSTHROUGH`,
`TOPOLOGY_NAME_MAX`,
`TOPOLOGY_TARGET_MAX`, `TOPOLOGY_INLINE_FIELDS_MAX` and the buffer sizes
`TOPOLOGY_CAPS_MAX_KB` and `TOPOLOGY_SCHED_MAX_KB` (`crates/core/topology/Kconfig.topology`).
A file that exceeds one of them is refused, never truncated.

Source: `config/limits/Kconfig.limits`, `crates/core/topology/Kconfig.topology`.

## Design choices and costs

- **A restricted syntax, parsed in place.** The parser has to run at boot with
  no allocator, on bytes read from a volume. A hand-written subset keeps the
  accepted language small enough to read in full, and everything outside it
  is an error. The cost is that a file that is valid TOML may be refused.
- **Verify, then parse, then admit.** Each step only sees the output of the
  one before it. A topology that fails any step is never published.
- **Fail closed.** Unknown keys, unknown sections, out-of-range values and
  keys from a later format are errors. The exceptions are the ones listed
  under "The accepted syntax": unknown keys before the first section, and the
  oldest keys, which read a leading number and ignore what follows it.
- **Names are data, authority is a grant.** An `imports` entry or a signer
  warrant states what may be asked for; only a grant in a row of the
  installed topology (the signed set with its merged package rows, or the
  built-in one) is authority.
- **One immutable topology per boot.** There is no run-time grant and no
  in-place update: a different topology means a different signed set (or a
  staged package) and a reboot. This keeps every authority question
  answerable by reading the installed topology.
- **All or nothing.** A single error refuses the whole file. The fallback
  and halt policies of the topology source choice decide what the machine
  does then.
- **Verbose.** A large deployment is hundreds of lines. The files are meant to
  be generated (`emit`, the make rules) and read, not edited blind.

Source: `crates/core/topology/src/parser.rs`, `crates/core/topology/src/signed.rs`,
`crates/core/topology/src/state.rs`.
