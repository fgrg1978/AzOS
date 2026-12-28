# `azos_abi` changelog

Changes to the ABI crate (`crates/core/abi`), in the format of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There are no tagged
releases. Every surface began at 1.0 (`version::ABI_V1`): `ABI`
(`crates/core/abi/src/lib.rs`, the word `ABI_VERSION`), `STATUS_VERSION`, the
vDSO's `VDSO_LAYOUT` and `VDSO_TASK`, and the four structs that cross the
boundary whole (`SpawnReq`, `StartupBlock`, `MsgDesc`, the io_ring page),
each with a `version::Header`. From the freeze a surface only grows by adding,
with its minor raised. The tree-wide changelog is
[`../../../CHANGELOG.md`](../../../CHANGELOG.md).

## [Unreleased]

### Frozen

- The errors (`STATUS_VERSION` 1.4), `SpawnReq` and `StartupBlock` (3.0), `MsgDesc` (1.3), the shared types (`ABI` 1.0) and the
  record region (2.0), with the rights, caveat kinds, capability kinds and types of `cap` they hold. From here each only
  grows by adding, with its minor raised; an element of an array (`CapDesc`, `Move`, `RoleEntry`) never grows. `Stat`, the
  form of a spawn's arguments and `ClockOffsets` stay provisional.

### Changed

- `cap::Cap::from_nonzero` and `CapRef::from_nonzero` take a `NonZeroUsize` and replace the unsafe `from_raw_unchecked`.

- ABI 1.9 serves the reserved event count in `a3` of `SYS_PORT_WAIT`. Zero still requests one event. The return value counts bytes.

- `SpawnReq` 3.2 (`SPAWN_REQ_MINOR_PAGE_LIMIT`): `page_limit` at offset 64, the prefix 72 bytes. The child's Domain is held to
  that many pages before its first instruction; 0 keeps the limit it inherits. A kernel of 3.1 refuses the request by its size.
- `SYS_CAP_DERIVE` copies memory objects, sockets and open files too, never wider than the source and revoked with it. Closing a
  socket's handle ends the socket when it is the caller's last one on it, and a handle on a socket or a memory object that the
  sender names twice does not move.
- `SYS_CAP_CLOSE` of an open file or a socket asks for no op class, deadline or quota, as for an endpoint and a memory object.
  `SYS_MO_UNMAP` of one of two handles the caller has on a region ends that handle; the region, and the
  mapping as far as the other covers it, stay.
- Refusals that had only `-1` have a name: `SYS_MO_MAP` of anonymous memory answers `Invalid` for no length and `NoMemory` past the
  largest map or with no address or frame left; `SYS_MO_UNMAP` answers `Invalid` for a range it refuses; `SYS_THREAD_CREATE` answers
  `Invalid` for a stack or a word that is not aligned; a socket call answers `Invalid` for no buffer or no address, and `OP_NET_SEND`
  answers `MessageTooLong` for a datagram the link cannot carry. No number changes; `-1` stays `Refused`.
- `ABI` 1.6: an image with the ABI note holds its vDSO base in a marked word of its RELRO pages (`vdso::BASE_MARK`), which the
  kernel writes before it seals them. One without the word is refused with `AbiVersion`, and so is a 1.6 image on an older kernel,
  which would not write the word. `vdso::adopt_base`, `startup_base` and libsys's `adopt_vdso` are gone:
  no program takes the base itself. `StartupBlock::vdso_base` still names it, for an image without the note. `ABI_NOTE` is the
  note's bytes. No layout or other number changes.
- `SYSIMAGE_NOTE_TYPE`: the last word of the descriptor, zero until now, is the length of the program's own copy of the system
  image's writable data. The loader moves the image and that copy as one block, and the rest of the program apart. The length of
  the descriptor does not change.
- `a1` of `SYS_IPC_REPLY` is `*mut MsgDesc` and `a1` of `SYS_SPAWN_EX` is `*mut SpawnReq`. After a failed call, reply or
  spawn the kernel writes the new handle of each capability that came back over its entry, and answers `Fault` when it
  cannot (it closes them). No layout changes.

### Added

- `STATUS_VERSION` 1.9: `Status::PeerLost` (62) and `NetError::Lost`. A stream send on a connection the stack gave up, its
  peer silent through the retransmissions, keep-alive or window probes, answers it, and one on a connection a reset ended
  answers `PeerReset` (58). Both were the bare `Refused`. The Linux personality maps them to `ETIMEDOUT` and `ECONNRESET`.
- `STATUS_VERSION` 1.8: `families::ota_status_running` and `ota_status_with_running`: bits 40..48 of `OTA_OP_STATUS`'s word, zero until now, hold the
  slot this boot runs from plus one. An older kernel leaves them 0, which reads as not known: the installer then stages no
  system update. No other field moves.
- `ABI` 1.8: `invoke::WAIT_SUBTREE`, `DOMAIN_WAIT`'s `w1` on a child's handle: the wait ends when every Domain ever started beneath the
  child has ended too. An older kernel answers `Invalid`.
- `STATUS_VERSION` 1.7: `Status::NotRecoverable` (61). A native PI word unlocked with `FUTEX_PI_OWNER_DIED` still set answers it to
  every sleeper and every later lock. The new owner clears the bit in the word when the state is whole again; until now its unlock
  cleared it. Foreign names and the Linux personality's words do not change.
- `NET_ACCEPT` answers a reply word: a tag of the network the peer is in (its IPv4 address, or the first 64 bits of its IPv6
  address), equal for one network, for one program, until the next boot: two accepts can be compared, the address is not told, and
  two programs cannot compare theirs. An older kernel leaves the register as the caller passed it, 0 from libsys.
- `invoke::op_shape` and `invoke::Word`: what each word of an op is (a value, a length, the address of what the op reads or writes),
  from which `op_words` counts. `invoke::MEMOBJ_INFO_BYTES`: the size of what `MEMOBJ_ACQUIRE` writes. No op, number or layout
  changes.
- `ABI` 1.7: `keys_ops::op::LOGIN_CONFIRM` (24, in `SSH_OPS`), an administrator's passphrase for the one order over SSH that its first two words name, and
  `ssh_orders`, the list of those orders. An older kernel answers that it does not know the op.
- `ABI` 1.4: `keys_ops::op::SSH_KEY` (19), the first user's SSH key, and `DEVICE_ANSWER` (20), an administrator's answer about a
  USB device with the credential that proves an SSH user, both in `LOGIN_OPS`. An older kernel answers that it does not know the op.
- `ABI` 1.3: `fs::OpenFlags::DETACHED` and `ushell::STOP_WITHDRAW`. An older kernel answers `Invalid` to both.
- `STATUS_VERSION` 1.6: `Status::TooDeep` (60) and `CapError::TooDeep`: a chain of capabilities takes no more links; it was
  `TableFull`.
- `ABI` 1.2: `cap::DirRights` (what a directory capability allows, `DIR_LETTERS`), `fs::OpenFlags::NEW`, `OpenFlags::needs`
  and `without`, and the two ops below. An older kernel answers `Invalid` to an open with `NEW`. `NODE_SUBDIR` takes a `DirRights`
  word: the values of `READ` and `WRITE` are those of `READ` and `MODIFY`.
- `SpawnReq` 3.1 (`SPAWN_REQ_MINOR_DIR_CLASSES`): `MOVE_F_DIR_CLASSES` on a `Role::Dir` entry says that `perms` is a
  `DirRights` word (`Move::with_dir_rights`, `dir_rights`). A kernel of 3.0 refuses such an entry. One without the flag means
  what it did in 3.0: `READ` is `VIEW` and `WRITE` is `CHANGES`.
- `DOMAIN_MEMORY` (`Domain`, class 0, op 59) and `DomainMemory`: what a Domain's memory is made of, five words and a mask
  of those told (all but pinned). `MEMOBJ_DESCRIBE` (`MemObj`, class 0, op 6): a region's geometry and what using it costs, with no
  reference taken.
- A handle is `registry::word64` (`micro32` on rv32), and `cap::handle_cell` is gone: no cell of 32 bits holds one. A
  principal is a `u64` wherever one is told: `keys.login`, `login_grant` and `first_user` answer 64 bits.
- Decision records 1.1, full and compact: `launch`, the launch the subject was (offset 152, size 160, bit 8 of `present`; compact
  part 5). A record of 1.0 is still read, without one.
- `MsgDesc` 1.4: `request` (offset 320, size 328), `MSG_FOR` (bit 2), and `origin`, which the kernel now writes on an accept for a
  row with `sees_origin`. A writer of 1.3 is still served.
- `STOP_LOANS_LEFT` (2), beside `CAP_REVOKE_PENDING` in the answer of a stop that withdraws.
- `reserved`: places kept on the frozen surfaces, refused until served (`Documentation/abi.md`, "Places kept"). No version
  changes. `op_class::node::SEND_SEALED` (13) and `UNDO` (14). Also `PLACE_REMOTE`, `CAP_REVOKE_REMOTE` and the reasons a
  shared ring is closed (`CLOSED_*`); a reader takes any revoke answer but 0 as not ended.
- `reserved`: the outcome of a reply has three bits (`OUTCOME_HELD`, `OUTCOME_RELEASED`, `OUTCOME_DROPPED`), and the place of a
  server three (`PLACE_GUEST`). `ACTION_RECORD_KIND`, `STEP_RECORD_KIND` and the fields of the two records, `BUDGET_RATE`, and
  the `keys` op numbers of `secret_op`. All are refused or 0; no version changes.
- `STATUS_VERSION` 1.5: `call_error::SpawnError::Isa` and the six fault kinds below. `ABI` 1.1: `time::counter_hz`, and the
  numbers below that the syscall table, `SYS_INVOKE` and `cap` gain. A program built against 1.1 is refused by a kernel of 1.0.
- `call_error::SpawnError::Isa` (`IsaFeature`): the image's `e_flags` ask for something the machine
  does not give ring 3. Before, such an image started and died at its first instruction of that kind.
- `PORT_SRC_MSI` (13): an MSI-X vector of a PCI function bound to a port through the function's
  handle. The kernel writes the message; the answer is the binding's handle, as for a line.
- Decision rule `hw-integrity` (120; `Rule::HwIntegrity`, verdict `Refuse`, class `CapDenial`): a
  task ended by a landing-pad, shadow-stack, signed-pointer or memory-tag check.
- `CAP_INFO_ENDPOINT` also finds a device by the name of its kernel-hosted interface (`i2c`), so
  a driver needs no address to find the one its row grants.
- `SENSOR_SAMPLE_DISTRUST` and `sample_is_sound`: the low half of a sample's flags takes trust
  away, and a reader refuses such a bit it does not handle, named or not.
- `sensor_sample::power_record`: the record of a power monitor, 20 bytes, with a signed current
  and a net charge that names its count; `SENSOR_SAMPLE_FLAG_OVERRANGE` (bit 3). The 12-byte
  record with an unsigned current, a capacity and a failsafe level is gone.
- `VDSO_TASK_MINOR_SENSORS` (per-task page 1.5): the slot count at `VTP_SENSOR_COUNT`, and the
  sample's flags and the instance in each sensor slot. A slot ends with the capability it was bound with.
- `sensor_sample::quantity`: the numbers of what a sensor channel measures, each with its base unit.
- The energy policy is an interface of its own, `EnergyPolicy` on the `energypolicy` endpoint; `Power` keeps the machine's
  state. `POLICY_SETTER_*` are its op numbers (before: `POWER_OP_POLICY_*`, which stopped matching at the sixth).
- Sets of CPUs and of domains go by word (`POWER_CPU_WORDS`), and a numbered state word has a selector made by `policy_sel`
  (before: flat bases, one over the other from 16 domains on). `POLICY_STATS_LOG_REST_BASE` replaces `POLICY_STATS_LOG_HI_BASE`.
- `SUSPEND_REFUSED_*` and `HOTPLUG_REFUSED_*`: why `Power::suspend` and `Power::cpu_online` refuse.
- `SUSPEND_REFUSED_PROVENANCE` (17): the envelope of the data the caller works on does not allow a suspend.
- `SUSPEND_REFUSED_GUEST_RUNS` (18): a vCPU of a guest runs.
- `HOTPLUG_REFUSED_INTERRUPT_STAYS` (15): an interrupt on the CPU would not move; `HOTPLUG_REFUSED_COUNT` bounds the reasons.
- `guid::from_text`: the text of a GPT GUID to its bytes on the medium. A helper, no layout.
- `PORT_SRC_OBJECT` is served, for a memory object: `PORT_EVENT_OBJECT` says that
  a hardware error took contents of it.
- `FaultKind::Arithmetic` (6), `LandingPad` (64), `ShadowStack` (65), `PointerAuth` (66),
  `TagCheck` (67) and `HardwareError` (128), at the details reserved for them.
- `SHM_ACPI_TABLES` (`0x5354_0019`): the key of `MemObj acpi.tables`, the AML tables for a ring-3
  ACPI service.
- `SHM_ACPI_ANSWERS` (`0x5354_001D`): the key of `MemObj acpi.answers`, where that service says what
  the firmware answered the kernel.
- `SHM_INSPECT_USB` (`0x5354_001E`): the key of `MemObj inspect.usb`, what a person is asked about a USB device. The public
  region no longer has a device's vendor and product numbers, functions, maker, name and claim.
- `POLICY_STATE_POWER_KEY` (8): presses of the machine's power key, `UNSUPPORTED` with none. The first answer to the power
  service leaves out a press of the last 60 s that nobody has answered.
- `POLICY_STATE_WATCHDOG` (9): the watchdog in force and its armed timeout, with the kinds `WATCHDOG_NONE`, `WATCHDOG_HARDWARE`
  and `WATCHDOG_SIMULATED`.
- io_ring 1.9 (`IO_RING_MINOR_FIXED_BLOCK`): `OP_BLOCK_READ` and `OP_BLOCK_WRITE` take `SQE_F_FIXED`. Their `reg` is then
  the registered buffer's slot and `param1` the offset in it, so a run is no longer bounded by the 2 KiB data buffer; the
  first sector is `addr` and `param3`, low to high, below `FIXED_BLOCK_SECTORS` (2^48).
- io_ring 1.8 (`IO_RING_MINOR_RESTRICT`): `QUEUE_RING_RESTRICT` is served. It narrows a ring for good to a mask of
  opcodes and, with `RING_RESTRICT_F_SLOTS`, to the list of handles at `w2` (`w3` of them), which entries name by index
  with `SQE_F_SLOT`. `RingRestrict` carries the list's address and count. `OP_DOMAIN_WAIT` is served: it completes with
  a child's exit note. `io_ring::names_cap` says which opcodes name a capability.
- `SPAWN_REQ_MIN_SIZE`, `STARTUP_MIN_SIZE` (64) and `MSG_MIN_SIZE` (320) are numbers, not the current size of their struct. A
  reader of `SpawnReq` or `StartupBlock` takes the fixed fields of the minor the header declares, so a field added at the
  end refuses no program built before it and is never read from its tail.
- `MapFlags::GUARDS` (32) on `SYS_MO_MAP`: the first and the last page of the range are held and never mapped, not charged,
  and go with the unmap of the range. A native task's hint is read when it is the break. The addresses a task unmaps are
  handed out again after a quarantine (before: never).
- `TASKINFO_PMM_SNAPSHOT`: `DOMAIN_TASKINFO` names `w2`; that bit asks a `PMM_COUNTERS` kernel for its console snapshot of
  the allocator counters, which no other call prints, and any other bit is `Invalid`.
- The kind `Net` (11): `ty::NET`, the network authority of a topology row, its constructors `NET_CONNECT`, `NET_LISTEN` and
  `NET_DGRAM`, and the objects they make, one role each (`NET_LISTENER`, `NET_STREAM`, `NET_DATAGRAM`) with their ops. The
  read of the node's address is `NET_GETIP` on the authority.
- Ring setup accepts a submission queue size in `a2` and maps the entire geometry
  (`IO_RING_MINOR_SIZED`).
- `cap::rights`: `Cap<T, R>` and `CapRef<'_, T, R>` state the rights their holder goes by (`Full` by
  default). A Rust type only; no wire word changes.
- `Role::admits`: the types a handle lent as a role can have.
- A ring's file entries name their place: `addr` is where in the data buffer the place word is
  (`IO_RING_MINOR_FILE_PLACE`).
- `NODE_STAT` and `NODE_TRUNCATE` read the record and set the size of an open file.
- `NODE_SETTIMESAT` sets a file's times. `NODE_RENAMEAT` takes `fs::RenameMode`
  in `w2` and answers `CrossDevice` across two filesystems (before: `Invalid`).
  `NODE_SYMLINKAT`, `NODE_READLINKAT` and `NODE_LINKAT` are reserved.
- `DOMAIN_INFO` on `DOMAIN_SELF`: the caller's own live members, pages used and
  page limit, in every build. The depth, flags, partition and user root are 0 there.
- A `ty::IRQ` capability is found by `CAP_INFO_LOOKUP` with its line number; no other bit of the word the kernel keeps for the capability is promised.
- `ty::SWAP` (`Node`, class 3), `NODE_SWAP_ON` (`Node`, class 4, op 32) and `NODE_SWAP_OFF` (op 33):
  swap on and off the area of one `[swap.NAME]` row. The capability names the row; no op takes a
  name. `CAP_INFO_SWAP` (6), a `SYS_CAP_INFO` query, finds the handle for a row name. `SwapError`.
- `DOMAIN_SET_THREAD_POINTER` (`Domain`, class 3, op 56): the calling thread sets its own thread
  pointer. Served on x86_64, `Unsupported` where user mode writes the register.
- `GROUPS_MAX` and `GROUP_THREADS_MAX` are no longer ABI constants: Kconfig sizes them for the
  hardware class. A program that reaches either is told `Again`, as before.
- Errors surface 1.2. Reserve `MessageTooLong` (50, errors 1.1), `Medium`
  (51), `DataCheck` (52) and `IsaFeature` (53). A removed device answers
  `CapStale` on calls and reports `NoDevice` in its removal notice.
- `net_class` (`AUTHORITY`, `LISTENER`, `STREAM`, `DATAGRAM`: classes 0..3 of the reserved kind
  `Net`) and `registry::op_class::net` (`CONNECT` 10, `LISTEN` 11, `DGRAM` 12, `RAW` 13). No kernel
  decodes the kind. `ty::SOCKET`, `DOMAIN_SOCKET`, `DOMAIN_NET_GETIP` and the socket ops of `Node`
  are provisional.
- Reserved and refused: the number of events in `a3` of `SYS_PORT_WAIT`. `PORT_WAIT_EVENT_BYTES` is the size of an event.
- The argument of caveat `NET` (12) is the number of a network scope of the signed topology
  (`caveat::net_scope`); no kernel evaluates it. `caveat::inherited` says which caveats of a
  capability an object it created keeps.
- Errors surface 1.4, reserved: `CrossDevice` (55), `FileTooLarge` (56), `LinkLoop` (57),
  `PeerReset` (58) and `Unreachable` (59), with their names in `FsError`, `IoError` and `NetError`,
  which also name `Medium` and `DataCheck`. A read that fails after some bytes answers them, and
  the call that starts at the bad place the error, never 0.
- Reserved: op class `SERVE` (11) of `Endpoint` with `ENDPOINT_JOIN`, `ENDPOINT_LEAVE` and
  `ENDPOINT_SERVE_INFO` (`invoke::reserved_op`), `Unsupported`. `ENDPOINT_DERIVE` answers `CapPerms`
  when it asks an unmasked source for a mask that names a class of 10..15.
- `ENDPOINT_JOIN` and `ENDPOINT_LEAVE` are served (a capability with `READ` and the class in its mask) and take no word; they and
  `CLASS_SERVE` are named in `invoke`, no longer in `invoke::reserved_op`, where `ENDPOINT_SERVE_INFO` stays. All three are provisional.
- An op `invoke::op_words` does not list (`OP_UNLISTED`) is `Unsupported` when a word is set, whoever serves it.
- `NODE_READ`, `NODE_WRITE` and `NODE_READDIR` are part of the promise; `NODE_SEEK` and `fs::FILE_CURSOR` are the foreign ABI's.
- Reserved: op classes `WATCH`, `GROUP` and `VOLUME` (10..12) of `Node` and `SERVE` (14) and
  `ESCAPE` (15) of `Net`; the role words `ROLE_SCREEN` (6) and `ROLE_SOUND` (7); kind 15 as the
  escape (`reserved_kind::ESCAPE`). Kinds 10 and 14 are free again (`VM` and `INPUT_SYNTH` are gone).
- `USER_VA_BITS` (47), the width of every user address, and the optional note
  `WIDE_VA_NOTE_TYPE` of an image that takes more.
- `FaultClass` and `fault_class` classify raw fault details: program 1..63,
  integrity 64..127, hardware 128..191, reserved 0 and 192..255. Reserve
  details 6 (`Arithmetic`), 64 (`LandingPad`), 65 (`ShadowStack`), 66
  (`PointerAuth`), 67 (`TagCheck`) and 128 (`HardwareError`) as constants.
  Unnamed details decode as `ExitNote::Other` with the full word.

### Changed

- `SENSOR_SAMPLE_FLAG_SYNTHETIC` is a `u32`, the width of the flags field, and the rule for the
  other bits is written beside it.
- `QUEUE_NICQ_ATTACH` replies the slot geometry in `a2`
  (`nic_queue::geometry_word`): the longest frame in bits 0..32 and the slot
  stride in bits 32..64. `nic_queue::Desc` names its bytes 2..4 `aux`, the
  reason of a refused transmit slot (`REFUSED_*`). A transmit descriptor with
  an unknown kind, flag or field is refused and answered. `QUEUE_NICQ_KICK`
  leaves the slots a full NIC did not take on the ring.
- `NODE_SEND` and `NODE_SENDTO` answer `Again` for a datagram the NIC has no
  room for, where they answered -1.
- `QUEUE_NICQ_ATTACH` takes flags in `w2` (`nic_queue::ATTACH_NEED_WAKEUP`; an
  unknown one is `Invalid`) and replies those granted in bits 8..16 of `a3`.
  `nic_queue::resource` puts the queue in bits 0..12 and the interface in bits
  12..20; the kernel keeps a generation above them. The attachment ends with
  the capability it was made with, not with the thread.
- `QUEUE_NICQ_FILTER` (`Queue` op 7, class `FILTER_STEER`): the multicast
  groups a taken queue receives.
- `NODE_MKDIRAT` is 0x6514, of `CLASS_FS_OPEN` beside the open that makes a file; it was 0x6614, of `CLASS_FS_MUTATE`
  (in `RETIRED_OPS`, not reused). A class mask or a pledge can now leave a program the making of directories and take
  the removing and renaming away.
- `NODE_READDIR` fills a buffer with records (`fs::DirItem`) from a cookie
  where it answered one entry by its number. No name is cut.
- `SYS_MO_CREATE` says whose limit refused it: `Quota` for the Domain's share of objects, page
  budget or kernel memory, `TableFull` for the machine's object table (and, as before, the caller's
  handle table), `NoMemory` for no free page or no contiguous run. All of them were `NoMemory`.
  `MemError` names `Quota`.
- An anonymous mapping (`SYS_MO_MAP`) and a private file mapping (`NODE_MMAP`) past the Domain's page
  budget answer `Quota`; they were `-1` (`NoMemory` with `EXACT`) and `NoMemory`. A file mapping with no
  memory object left for its window answers `TableFull`; it was `NoMemory`.
- A MOVE of a memory object charges the receiver nothing and is not refused for its budgets. `SYS_MO_MAP`, `MEMOBJ_ACQUIRE`
  and `MEMOBJ_RESTORE` of an object another Domain made answer `Quota` when the caller may not borrow or own it. An object
  whose maker ended before anybody used it is gone. In a reply `reply_caps` is the caller's consent: the object is charged to
  it at once, and one it may not borrow or own refuses the reply to the server with `Quota`; the call stays open.
- `OP_FILE_READ` and `OP_FILE_WRITE` are reserved and answer `Unsupported`: a ring entry has no room for the offset, and
- `SpawnReq` 3.0 and `StartupBlock` 3.0: `Move` is 32 bytes and `RoleEntry` 24, each with `at`, the byte
  of a lent file where the child begins (`Move::starting_at`, at most `LEND_AT_MAX`). Anything but a file
  with one is `Invalid`.
- `PORT_BIND` of a message-signalled slot is `Unsupported` and writes no reply word:
  it answered the address, data and vector of the interrupt.
- Settled for good: the words past `n_words` and the entries past `n_caps` of a
  sent `MsgDesc` mean nothing and do not travel, and a sender's input grows only by
  a bit of `flags`, refused until it is served. An IDL reply may grow by words at
  its end, which an older client ignores. A task id has no order.
- `PORT_BIND` of an interrupt line answers 0, not the CPU, which every event says. The word is
  reserved for a handle of the binding, the one `DEVICE_IRQ_ACK` will take.
- `vdso::VDSO_FLAG_RDTIME_NATIVE` has its one definition here. A kernel that stops trusting the counter
  clears it and sets the multiplier to 0 in one generation.
- `NODE_READ` and `NODE_WRITE` take `fs::FILE_CURSOR` in `w2` and refuse any other word, 0 included: the
  word is to take an offset, and a 0 that meant the cursor would then mean the first byte. What `w1` of
  `NODE_READDIR` is to be (a cookie) is written down.
- `DOMAIN_MEMINFO` (`READ` 16) and `DOMAIN_EXIT_STATS` (`READ` 1) with its
  `EXIT_STAT_*` selectors are retired and answer `Unsupported`: they told every
  Domain about the whole machine. The free pages are `memory/pages_free` of the
  public introspection region and the exit counters `metrics/exits` of the admin
  one, for the topology rows that declare them.
- The register contract names the floating-point and vector registers a native
  call changes: every one on riscv64 and x86_64, `v0`..`v7`, `v16`..`v31` and the
  SVE state on aarch64, which keeps `v8`..`v15` whole. The control registers are
  kept. `syscall_asm!` declares them, and every stub uses it.
- An IDL server refuses (`Malformed`) a request with a word set past the ones
  its op names. Zeros there are a register transport's padding.
- `DEVICE_MMIO_MAP` (`Device` `DRIVER` 7) maps a device's registers through the
  capability the call names and replies the address and the length. `w1` is the
  window, a BAR's number on PCI and a `reg` entry on a platform device; `w2` and
  `w3` are the part of it. The
  `Domain` op 48, which took a bus index, is retired, with the `Device`
  numbers the NIC queue ops had (`DRIVER` 5, `NET` 4).
- `DEVICE_MMIO_MAP` `w1` 7 on a PCI function (`DEVICE_WINDOW_CONFIG`): a read-only copy of the
  first 256 bytes of its configuration space (`DEVICE_CONFIG_BYTES`), without the MSI message.
- The vDSO counter scale means the same on every ISA: riscv64 publishes the
  multiplier 2^32, 0 is "ask the kernel", and the three words are read inside
  one generation of the clock words (`time::CounterWords`,
  `time::counter_ticks`). The second clock block reserved at 136 (layout 1.3) holds
  the rate and its base; the words at 88 stay. Reserved `VTP_DOMAIN_LABEL` (per-task page 1.4) and
  `VTP_USER_VA_TOP` (per-task page 1.6). `VDSO_SIGTRAMP_OFFSET` leaves the ABI:
  the Linux trampoline is the kernel's.
- Clock kind 3 (`KIND_PTP`, `ClockId::ptp`) is retired: a NIC's hardware clock
  is reached by a capability, not by an index. The module `types` (`SensorState`,
  `MotorOutput`, `RobotInfo`, `SafetyProfile`), which no call used, is gone.
  The power, sensor, socket-address and NIC queue definitions and the foreign ones
  are tracked as surfaces of their own.
- `io_ring::DEADLINE`: a block, file or network entry of the pass may complete
  with `Deadline` where the word is set. `BlockRequest.mem` of `azos_devif` is the 64-bit handle word.
- A DMA binding and a NIC queue attachment belong to the process that made
  them: any thread of it that holds the capability ends them. `PORT_BIND` no
  longer documents a message-signalled slot: ring 3 is never told a message's
  address or data.
- Unnamed arguments: a call answers `Invalid` when an argument register it does
  not name (`syscall_nr::args_named`), or a word its `SYS_INVOKE` op does not
  name (`invoke::op_words`), is not zero. The exits are never refused. The
  register-form accept and reply-and-accept take `a1` = 0.
- `SYS_MO_CREATE` takes the handle a clone copies in `a2`, a whole handle word;
  `SHM_CREATE_SRC_SHIFT` is gone. `SYS_CAP_REVOKE` answers the handle alone and
  what it still owes in `a1` (`CAP_REVOKE_PENDING`, 1 or 0).
- `DOMAIN_UPTIME` answers nanoseconds of the monotonic clock in its reply words,
  with `a0` = 0. It answered raw counter ticks in `a0`.
- `SYS_FUTEX_WAIT` with a timeout of 0 does not wait (`TimedOut`); no limit is
  `invoke::WAIT_FOREVER`, as in `DOMAIN_WAIT`.
- `SYS_SCHEDCTL` takes its times in nanoseconds, whole microseconds only.
- `SYS_INVOKE` answers `CapStale` for a handle word past the layout, as every
  call does. An unknown `SYS_SCHEDCTL` class or `PORT_BIND` source is
  `Unsupported`.
- `SYS_MO_UNMAP` refuses (`Invalid`) an address that is not page-aligned.
- `NODE_STATFS` returns the bytes written, as `DOMAIN_TASKINFO` does.
- A port event is 24 bytes (`PORT_WAIT_EVENT_BYTES`), with a 64-bit `source_id` at 16
  (it was 32 bits at 12) and bytes 12..16 zero: a whole handle word, of a source,
  of a call that ended or of a frame number, fits.
- `invoke::PROFILE_UNRESTRICTED` and `PROFILE_MINIMAL` name the profiles of
  `DOMAIN_SET_FILTER`.
- riscv32 (provisional, outside 1.0): a 64-bit scalar takes two consecutive
  registers, low half first. `SYS_SLEEP_UNTIL` takes the deadline in `a0`, `a1`
  and the flags in `a2`, and serves the absolute form.
- `NODE_READ` and `NODE_WRITE` take the place in `w2` (`fs::Place`): an
  offset, `FILE_END` or `FILE_CURSOR`. The word was ignored. `NODE_OPENAT`
  answers the cause of a failed open where it answered `-1`.
- `StartupBlock` 2.0 is read forward: `StartupBlock::read` takes any later
  minor, finds the tails by their pointers, skips an unknown optional flag or
  role entry and refuses an unknown required one (`STARTUP_F_REQUIRED`,
  `ROLE_F_REQUIRED`). `RoleEntry` has a `flags` byte at offset 11, padding
  before. The block's flags are `STARTUP_F_KNOWN` only. A program that cannot
  read its block exits with `exit_note::EXIT_STARTUP_REFUSED`.
- Errors surface 1.3: `Contained` (54) is what every use containment holds back
  answers, where it answered `Again`, which now means only "nothing ready yet".
  `CapError::Contained` decodes from it in every call family, and the families'
  own `Contained` variants are gone. A capability whose window budget is spent
  answers `Quota` (`CapError::Spent`), before `Again`.
- An accept names the endpoint a call came through: `MsgDesc` 1.3 (320 bytes)
  has `endpoint` at offset 56, the arrays move by 8 and the oldest minor taken is 3; the
  register form gives the same word in `a1`, where it gave the caller's task id.
  `endpoint_word` builds it, and `CAP_INFO_QUERY` answers it in `a3` for an
  endpoint handle with `READ`.
- A `MsgDesc` of a later minor is `Invalid` when a field this kernel does not
  know is set, and is served when they are all zero. `MSG_MAX_SIZE` (1024)
  bounds the size a header may declare.
- The register-form `SYS_IPC_CALL` answers 0 in `a0` and the four reply words in
  `a1..a4` (before: word 0 in `a0`), so a server's word is never read as a
  kernel status. The layout is that of `SYS_INVOKE`'s register form.
- `SYS_IPC_ACCEPT` with a descriptor reads `n_caps` of the server's descriptor:
  the most capabilities it takes with the message. A call that moves more ends
  `MsgForm` and keeps them. `libsys::ipc::accept_msg` declares none;
  `accept_msg_taking` declares a number, the IDL's `<Name>Idl::REQ_CAPS_MAX`.
- io_ring page 1.5 (3952 bytes, also the minimum a program takes): an entry
  names a capability by its 64-bit handle word, `param0` low and `param3` high
  (`SqEntry::handle`), and an accept gives the new handle in `CQ_HANDLES`, one
  word per completion slot, with `result` 0. `Geometry.cq_handles_off` (was
  `reserved`) says where the words are. The entry stays at 32 bytes and the
  completion at 16.
- `SYS_CAP_DERIVE` takes a mask of op classes in `a4` (0: the source's) and serves Domains beside
  endpoints, with badge 0. It only narrows.
- `SPAWN_F_DOMAIN_LEND` (32): the child's Domain handle also carries `DUP` and `TRANSFER`. Without it
  the handle is `READ | WRITE`. `Denied` for a child of another row unless the row of the launch
  grant says `transfer`; `Invalid` without `SPAWN_F_DOMAIN_CAP`.
- An accept refuses a descriptor that sets anything but its header and `n_caps`, and `PORT_BIND`
  with `PORT_BIND_F_REMOVE` the words it does not read (`Invalid`). The input of an accept grows only
  by a flag of `a1`.
- A frame handed to the display is `PORT_EVENT_FRAME` (17); it was a timer event.
- The code of a port event has one meaning per type, `syscall_nr::port_event_code` (`PortCode`:
  a status, a count or per mille), which replaces `port_event_code_is_status`.
  `CALL_NOTICE_BUDGET` is `Quota` (it was 110 with bit 15 set). A moved interrupt vector is
  `PORT_EVENT_IRQ_MOVED` (16), not a code of `PORT_EVENT_IRQ`.
- The vDSO address is not part of the ABI: a program takes it from `StartupBlock::vdso_base`
  (`vdso::adopt_base`, `user_base`), and `vdso::syscall_entry` answers in the process's own vDSO.
  `syscall_entry_at` is the entry in a vDSO mapped at a given base.
- The authority to wait is op class `CLASS_WAIT`, with no `CapPerms` bit. `PORT_BIND` of
  `PORT_SRC_DOMAIN` resolves the Domain handle with that class (before: `CLASS_CTL`).
- `MsgDesc.reply_caps` (1.3, byte 10, half of the former reserved half-word): the most
  capabilities a caller takes with the reply, 0 by default. A reply that moves
  more is refused `MsgForm` and the call stays open. Size and offsets are
  unchanged.
- `DOMAIN_CREATE_PORT` serves the flag `PORT_CREATE_F_ACK_ON_WAIT` in `w1`: a thread's next wait on the port acknowledges the
  interrupt lines whose events it took from the port. Any other bit stays `Invalid`.
- IPC `CapDesc.mode` carries `CAP_MODE_SAME_RIGHTS` (4) to keep the held
  rights, with `rights` 0. `CAP_RIGHTS_SAME` (0xFFFF) is gone: a rights value
  with a bit outside `CapPerms::ALL` is refused, never read as "same". The
  descriptor stays at 1.2, 312 bytes.

- `call_error::is_error_word` reads `-1..=-4095` (`Status::RESERVED_MAX`) as a failure, the window
  `abi.md` states; the typed errors decode the same range.
- `ranges_share_a_2mib_slot` answers "shares" for an empty range or one that wraps past `usize::MAX`.
- The 64-bit clock word of a target without 64-bit atomics is `repr(C)`, low half first, with its
  offsets asserted.
- Native fault details use `Access`, `Instruction`, `Debug` and `Alignment`
  (1 through 4), with matching `code::FAULT_*` names. `Kernel` remains 5.
  The wire values and Linux signal translations are unchanged.
- Documented `MsgDesc::origin` as the reserved principal-on-behalf-of field
  and named the integrity/channel (bits 0–31) and secrecy (bits 32–63)
  ranges of `label_wide`. Both fields still require zero. `LABEL_REMOTE`
  is the external-data label; new label bits are additive minors. The
  userspace `Blob<S>` contract uses one memory-object capability and four
  inline words. `MsgDesc` remains 1.2, 312 bytes.

- Provisional `SpawnReq` and `StartupBlock` 2.0: 64-byte fixed prefixes,
  counted move and role tails, NUL-terminated argv and opaque personality
  bytes. `Move` is 24 bytes, with a 64-bit handle, explicit 16-bit rights,
  `MOVE_F_SAME_RIGHTS`, and an expiry ceiling. `RoleEntry` is 16 bytes with
  a 64-bit handle and zero padding. The startup magic is `KSB3` and the
  kernel supplies the vDSO base. The old native string fields and fixed
  argument and role arrays are removed. Limits are configured by the kernel.

- `MsgDesc` 1.2 (was 1.1; no program is in production, so the minimum minor
  rises with it): the fixed fields come first and the two arrays last (312
  bytes), `CapDesc` is 24 bytes with a 64-bit `handle` and a zero `_pad2`.
  A word with a bit past a handle's width is `CapStale`, never cut down. The
  kernel reads the header, then what it declares (never more than its own
  struct), and judges the header it read first. Added `CapDesc::decode`,
  `CapDesc::handle_word`, `CapDesc::pads_zero`, `MsgDesc::read_len`,
  `MsgDesc::with_header` and the canaries `msg-read-whole-canary` and
  `msg-header-reread-canary`. The rpc wire carries an entry's position in
  place of the sender's handle (wire version 2).

### Changed

- The v1 freeze. `ABI` is a `version::Version`, 1.0 (was `ABI_VERSION` 10);
  `ABI_VERSION` is its word, the descriptor of the ELF note (type 2,
  `ABI_NOTE_TYPE`; an image built before the freeze has type 1,
  `ABI_NOTE_TYPE_PRE_V1`, and is refused by that name), the vDSO word and a
  package's `abi`. `SpawnReq` 1.0 (was 5.0), `StartupBlock` 1.0 (3.0),
  `MsgDesc` 1.0 (2.0), the io_ring page 1.0 (7.0), `STATUS_VERSION` 1.0, the
  vDSO page and the per-task page 1.0 (layout versions 2). A program, a
  package and an image are served when of the kernel's major and a minor no
  newer (`Version::serves`).
- An op of a handle's kind that the kernel does not have answers
  `Unsupported`, not `Invalid`.
- The kernel writes a descriptor back no further than the size its header
  declares (`MsgDesc::write_back_len`); the descriptor-form accept reads the
  server's header first and refuses one of another major or too short.
- A PI word whose owner's thread ended is a dead owner by its name (the name
  carries the slot's generation), also when another thread took the slot since:
  the next locker takes the word over with `FUTEX_PI_OWNER_DIED` set, and the
  top waiter of an owner that exits holding it wakes owning the word with the
  bit set. A name never issued is `CapStale` unless the word carries the bit.
- `CapType::from_raw` refuses a class of `Null` (raw 16, 32, 48): only 0 is the empty type.
- `reserved_kind` follows the allocation table: `VCPU` leaves kind 11 (it is class 1 of `VM`),
  `NET` takes kind 11, `SEALED` leaves kind 15 (class 2 of `MemObj`, `reserved_class::SEALED`,
  refused by `CapType::is_reserved`).
- `CapHandle::to_ret` no longer masks bit 63: no field of a handle word reaches it
  (`registry::word32`, an assertion at build).
- `ENDPOINT_DERIVE_CAVEATS_MAX` is `caveat::CAVEATS_PER_DERIVE_MAX`; the minors of the vDSO page, the
  io_ring page and the descriptor are the last of their named constants (the same numbers).

### Added

- vDSO layout 1.2: `VDSO_PAGE_SIZE_OFFSET` (132), the kernel's page size, in
  the padding after `rng_flags` (`VDSO_DATA_END` stays 136), and
  `page_word_ok`, the rule a program applies to the word (a power of two from
  `VDSO_PAGE_SIZE_MIN` to `VDSO_PAGE_SIZE_MAX`). No crate gives ring 3 a page
  size at build time.
- `cap::registry`: the handle word layouts (`word32` in use, `word64`, `micro32`) with the
  assertion that their fields tile the word, and `cap::caveat`: the caveat kinds 1..12 and their
  limits, which the capability table and the rpc wire import instead of declaring.
- One constant per published minor of a versioned layout: `VDSO_LAYOUT_MINOR_RNG`,
  `IO_RING_MINOR_RING_TAIL`, `IO_RING_MINOR_BLOCK_SECTOR`, `IO_RING_MINOR_RESERVED_OPS`,
  `IO_RING_MINOR_MULTISHOT`, `MSG_MINOR_ORIGIN`, `MSG_MINOR_HANDLE64`.
- `registry::op_class`: the names of the per-kind op classes (10..15) of `Device`, `Queue`,
  `Endpoint` and `Domain`, one name per `(kind, class)`; no op lives in them yet.
- Reserved for the next lines, refused by the kernel with a canary each:
  `SHM_ATTR_SECRET` (attribute bit 3) with the attributes it will exclude,
  the block class field `27:25` of the creation word (`SHM_CLASS_*`,
  `shm_class`), `SHM_MAP_TAGGED`, `SCHEDCTL_AFFINITY`, `PORT_BIND_F_SHARE`
  with `PORT_BIND_F_KNOWN`, `PORT_SRC_OBJECT` and the event types 12 to 14
  (`PORT_EVENT_OBJECT`, `PORT_EVENT_PRESSURE_FULL`, `PORT_EVENT_PRESSURE_CPU`).
  The code of a pressure event is per mille (`port_event_code_is_status`).
- `SHM_MAP_LOAN` (bit 10 of the `SYS_MO_MAP` word): a mapping that outlives the lender's revoke. `SYS_CAP_CLOSE`
  of a memory object releases it with the caller's last handle, not with the first, and whatever that handle's
  rights, mask or deadline: no mapping, of a loan or not, outlives the last handle that covers it.
- io_ring minor 4: `SQE_F_MULTISHOT`, `CQE_F_MORE`, `CQE_F_BUFFER` (index in
  bits 31:16 of `flags`) and `OP_BUF_PROVIDE` (26), reserved.
- `IpcError::TooLong`, the call-side name of `Status::MessageTooLong`.
- `PORT_EVENT_OVERFLOW` (15): the reader of a port whose queue was full is told how many events were dropped (its code), once the port is drained.
- vDSO layout 1.3: the second clock block at 136 (`ClockRateWords`): the rate REAL and TAI
  run at, its base instant and the step count. `ClockWords` stays 32 bytes at 88.
- vDSO layout 1.4: the CPU count and the online-CPU mask (`VDSO_NCPU_OFFSET`, 184), a mask of
  up to 1024 CPUs whose place and length the page says, and its reader `online_mask`.
  `VDSO_SEQ_OFFSET` names the seqlock.
- `DOMAIN_SUBREAPER` is the foreign family's: `Unsupported` to a thread that registered no foreign entry.
- `SYS_GETPID` (10) and `DOMAIN_SET_CLEAR_TID` are the foreign family's: `Unsupported` to a thread that registered no
  foreign entry. `libsys::domain::self_id` is gone (`self_label`, `task_id`).
- `DOMAIN_LABEL` (`Domain`, class 0, op 57): the label of a child's Domain, alive or ended, or of the caller's own.
- Per-task page 1.6: `VTP_USER_VA_TOP` (752), one past the highest address the kernel maps for the
  Domain. Minor 5 (the sensor count) is still not served. `WIDE_VA_NOTE_TYPE` is served for a row that says
  `wide_va`.
- Per-task page 1.4: `VTP_DOMAIN_LABEL` (744), a number for the process that is never reused and
  that no call takes. The words of minor 2 read 0.
- Per-task page 1.3: `VTP_SYSCALLS` (736) is served: the calls the task has entered. `VDSO_TASK_RESERVED_SYSCALLS`
  becomes `VDSO_TASK_MINOR_SYSCALLS`.
- The vDSO layout series: the offsets and minors of
  the per-task run-time, call-count and sensor words, with `ClockWords::read_at`.

- Reserved for a service's live update, refused by the kernel: the
  `MSG_HANDOVER` message flag (a send that sets it is `Invalid`; `words[0]` is
  the schema id, so the descriptor layout is unchanged), `SHM_ATTR_RETAIN` and
  `SHM_ATTR_KNOWN`, the `DOMAIN_HANDOVER` op (55) with `HandoverReq::decode`,
  and class 2 of `MemObj` (`reserved_class::SEALED`) in place of
  `reserved_kind::SEALED`, which is gone: kind 15 is free. The decision
  records reserve `reserved_rule::HANDOVER` and its two reasons.
- io_ring 1.3: `OP_DOMAIN_WAIT` (25) and `SQE_F_SLOT` reserved; the kernel
  refuses both. `QUEUE_RING_RESTRICT` and `RingRestrict::decode` reserve the
  op that narrows a ring's opcodes. `reserved_class::DOMAIN_SPARE` is the
  spare class of `Domain`.
- `io_ring` minor 2: a block entry's first sector is 64 bits (`addr`, `reg`
  and `param3`, low to high; `SqEntry::block_sector`), so a read past 2 TiB
  reaches the device; `OP_CANCEL` (24) withdraws the parked timers, notify
  waits and accepts a 64-bit tag names.

- Reserved room, refused until a mechanism reads it: `MsgDesc` 1.1 (`origin`,
  `label_wide`, both zero; `MSG_MIN_MINOR` is 1, since the kernel reads the
  whole struct), the io_ring page 1.1 (`RingTail`, zero), `mobility` (the class
  field of `SYS_MO_CREATE`, `a1` of `SYS_RING_SETUP`, `w0` of the two creation
  ops; only pinned), `budget::ResourceKind`, `reserved_kind::{NODE,
  INPUT_SYNTH, SEALED}` and the spare class of `Domain`
  (`CapType::is_reserved`).

- `version::Version` (`major.minor`, one word), `FormatError`, `ABI_V1`, and
  `Version::serves`, the provider's rule beside the reader's
  (`VersionError::Newer`). `azos_rings::version` re-exports them.
- `call_error::SpawnError::Abi` (`AbiVersion`): the image was built for an
  ABI the kernel does not serve.

- `CAP_INFO_LAUNCH` (4), a `SYS_CAP_INFO` query:
  the caller's `Cap<Launch>` on the target named at `a0` (`a2` bytes, an image
  name or `pkg.` and a package id, at most `cap::launch_name::TARGET_MAX`);
  `NotFound` when it holds none. No syscall number or capability kind is new.
- `version`: `Header { major: u16, minor: u16, size: u32 }`, the first 8 bytes
  of `SpawnReq`, `StartupBlock`, `MsgDesc` and the io_ring page, and `check`,
  the one reader's rule: the major must match, the minor be at least the
  reader's oldest (`*_MIN_MINOR`), the size at least the fields of that minor
  (`*_MIN_SIZE`); a newer minor's larger struct is read for the fields the
  reader knows. Each surface has `*_MAJOR`, `*_MINOR`, `*_MIN_MINOR`,
  `*_MIN_SIZE`, and its `*_VERSION` is now the header a writer fills.

- `DOMAIN_TASKINFO` writes a sixth `u64`, the caller's process's parent
  (`syscall_nr::TASKINFO_PARENT`; 0 for none): `TASKINFO_BYTES` is 48. An id
  to print, which names nothing the caller may act on; the hosted Linux
  personality answers `getppid` from it.
- `personality`: `PersonalityId`, the byte a task carries for the system-call
  ABI it speaks, and `PersonalityId::KNOWN`, the personalities a topology row
  may name (`abi = "native" | "linux"`), with `by_name`, `name` and
  `is_known`. It replaces the topology crate's `TaskAbi`. No wire word
  changes.
- `invoke::NODE_SUBDIR` (0x6518, class `FS_OPEN`): mint a `Cap<Dir>` for a
  strict subdirectory of a directory held, rights a subset of its own, a child
  of it in the warrant tree, neither `DUP` nor `TRANSFER` (Kconfig
  `FS_SUBDIR_CAPS`; `Unsupported` without it).
- `ushell::Role::Dir` (`ROLE_DIR` 5): a directory the spawner minted, lent to a
  child as a named role and read from its startup block. No layout grows:
  `SpawnReq` stays version 4 and `StartupBlock` version 2. A reader built
  before the word refuses a block that carries it (it names an unknown role);
  a block without it reads as before.

- `cap`: `CapKind::Thread` (9) and `ty::THREAD` (class 0): a thread of the
  holder's process, named by its handle and by no number. `call_error::ThreadError`
  (`Refused`, `Again`) is what `SYS_THREAD_CREATE` answers.

- `net`: `SocketKind` (the transport in the low byte, the `V6` flag, the
  `REUSE_PORT` bit reserved and refused with `Unsupported`, every other bit
  refused) and `SockAddr`, one 24-byte address for
  both families (family 4 or 6, a zero byte, the port big-endian, the IPv6
  scope id, 0 for IPv4, sixteen address bytes; no flow information), and
  `ConnectReq`, a ring connect's peer and deadline.
- `io_ring`: `OP_NET_CONNECT` (22) and `OP_NET_ACCEPT` (23), and
  `CQE_F_HANDLE`: the completion's word is the handle the entry minted.
  `IO_RING_VERSION` is 4.
- `syscall_nr::PORT_SRC_STOP` (10), reserved for the stop notice.
- `io_ring`: the layout is version 5 (`IO_RING_VERSION`): `DEADLINE` (3608),
  an 8-byte word after `VERSION`, holds the absolute deadline (`MONO` ns, 0 =
  none) the entries of a pass carry to the interface they call, so an effect is
  held to what is left of it; a refusal with a receipt leaves it in the entry's
  window (`CALL_REFUSED_WORDS`). The data buffer is unchanged.

- `cap::CapRef::from_raw` and `from_nonzero`: a view of a handle word
  that no `Cap` holds, checked against `T`'s type tag (or not, for a word
  checked once), for the layers that still keep handles as words. It closes
  nothing.
- `call_error::is_error_word`: a word is a failure only as a negative status
  (`-1..=-4095`), so a handle or an address with its top bit set on a 32-bit
  ISA decodes as the value it is.
- `call_error`: one error enum per call family (`TableError`, `SpawnError`,
  `StopError`, `WaitError`, `SleepError`, `SchedError`, `MemError`, `FsError`,
  `IoError`, `NetError`, `IpcError`, `RingError`, `PortError`, `DeviceError`,
  `ModuleError`), each with `from_word` (the failing call's `-(Errno)` word)
  and `errno`. Each is one 32-bit word: `Cap(cap::CapError)`, the shared
  `Invalid`/`Fault`/`NoMemory`/`Unsupported`, the errnos its calls answer by
  name, and `Other(NonZeroU16)`; `Result<Cap<T>, E>` is at most 8 bytes.
  `Errno::ALL` lists every code. No wire word changes.
- `cap::Cap<T>`, the typed handle ring 3 holds: `#[repr(transparent)]` over
  a non-zero `u32` (`Option<Cap<T>>` is one word), not `Copy`, closed on drop
  through `azos_cap_close`, which `libsys` defines (`SYS_CAP_CLOSE`);
  `from_raw` checks the type tag, `into_raw` gives the word up unclosed.
  `cap::CapRef<'_, T>` is its `Copy` view. `cap::CapTarget` (sealed) and the
  markers of `cap::targets` moved here from `azos_ipc::cap`, which re-exports
  them; `MmioRegion` is `Mmio`, and `Dir` is new (wire type `ty::FILE`). No
  wire word changes.
- `SHM_KLOG_SEC` (0x5354_0011), a `SYS_CAP_INFO(Shm)` key: the caller's
  `Cap<Shm>` to the kernel log's security ring alone (`MemObj klog.sec`,
  Kconfig `DECISD_SEAL_MARK` or `AUDIT`, `READ|MAP`). It is the read handle
  of the auditor contract, version 1 (`userspace/lib/audit`,
  `CONTRACT_VERSION`): what a certified auditor builds against, kept stable
  and versioned, additions only. No syscall number or capability kind is
  added.
- The record region's ring descriptor carries the version of its records'
  format (byte 13; the security ring's is the sealed log's format version),
  which a reader checks before it reads a record.
- `Motor` ops `dry_drive` (a receipt for a drive without issuing it or taking a QUOTA use), `hold_drive`
  and `spec_end` (a held chain of drives, committed through the gate or dropped),
  appended after `command`; `UNSUPPORTED` unless Kconfig `EFFECT_SPECULATION`.
  Decision rule `speculative` (98). No syscall number or capability kind is added.
- Decision rule `estop-ingress` (100): the e-stop ingress's refused frames and releases,
  and a release over AZES that cleared the latch. Decision rule `estop-restop` (101): a
  stop on a held latch, or a release a held source armed again. No syscall number or
  capability kind is added.
- Decision rule `dma-gate` (108; `Rule::DmaGate`, verdict `Refuse`, class `Hardening`): a
  bus master cleared before the drivers bind or after they settled, and a function placed
  into IOMMU Block. No syscall number or capability kind is added.
- Decision rule `dma-gate` (108) has gate 3, verdict `Admit`: a function left mastering the
  bus where no IOMMU confines. No syscall number or capability kind is added.
- Decision rule `dma-gate` (108) has gate 5, verdict `Refuse`: an IOMMU unit the firmware
  lists did not start; the subject is its place in the list. Gate 2 has `why` 11.
- Decision rule `rt-block-io` (110; `Rule::RtBlockIo`, verdict `Deny`, ring only): a
  real-time task refused at the block layer. `BlockError::Refused` is added to the driver
  block API, and the inline io_ring block entry answers `Status::Refused` to such a task.
  The Kconfig symbol `RT_BLOCK_IO_CHECK` is removed: the refusal is always on. No syscall
  number or capability kind is added.
- `MSG_LATE` (bit 29 of `MsgDesc::flags`, kernel-set on the answer of a call): the
  call carried a deadline and was answered after the deadline the kernel held it
  to. `ALT_CEILING` and `ALT_LATE` (kernel-side kind words of the
  `call-admission` record and of the `Admission` counter-offer),
  `CALL_NOTICE_BUDGET` (the code of a call notice for a call that used up its
  server's budget per call), `ipc_msg::effect_deadline_ns`.

- `syscall_nr::FUTEX_OP_REQUEUE`, an operation of `SYS_FUTEX_WAKE`: wake some
  waiters of a word and move others to a second word, the first word always
  compared (Kconfig `FUTEX_REQUEUE`; `Unsupported` without it); the answer is
  the woken count in the low half and the moved count in the high half.
  `FUTEX_OP_PI_WAIT_REQUEUE` (`SYS_FUTEX_WAIT`) and `FUTEX_OP_PI_REQUEUE`
  (`SYS_FUTEX_WAKE`), the wait and the signal of a condition variable whose
  mutex is a PI word: the top waiter wakes owning the mutex, the rest wait for
  it. `futex_a1` builds an `a1` from an operation and its low word.
  `FUTEX_PI_OWNER_MASK`, `FUTEX_PI_OWNER_DIED` and `FUTEX_PI_WAITERS`, the
  fields of a PI word.

- `CAP_INFO_ENDPOINT` (3), a `SYS_CAP_INFO` query: the caller's handle on the
  endpoint named `endpoint.<name>` (`a0` the name, `a2` its length, `a3` the
  rights needed and refused), told apart by the endpoint and not by its rights
  or its slot; `-ENOENT` when the caller's row grants no such right,
  `-ECAPSTALE` when it grants one the caller does not hold.

### Removed

- `sensor_sample::instance`: the numbers of a board's own sensors are not ABI
  (`azos_devif::sensor::instance`, and `SENSOR_INSTANCE_*` in libsys, before `SENSOR_TYPE_*`).
- The Linux numbering leaves the native ABI: `ClockId::from_posix` and
  `posix_clock` (now `azos_linux_abi::clock::to_native`), `Role::linux_fd` and
  `Role::from_linux_fd` (now `azos_linux_abi::startup::{fd_of, role_of}`). The
  native boot path reads `ClockId::REAL` directly. No wire word changes.

### Changed

- `ABI_VERSION` is 10: `SYS_SPAWN_EX` takes the launch authority as a handle.
  `a0` is a `Cap<Launch>` with `EXEC`, resolved before anything is read (a
  word that is none is `CapStale`, `CapKind` or `CapPerms`); `a1` the
  request block; `a2` the path of the bytes, which carries no authority. The
  grant must be on the image the digest resolves to or its package, else
  `Denied` with an `exec-grant` record, whatever else the caller holds. The
  Linux `execve` names the grant its task holds on the image and takes the
  same decision. AzOS-micro starts the row its grant names, `a1 = a2 = 0`.
- `ABI_VERSION` is 9: the four structs below start with the version header,
  and an image of version 8 is refused by the loader.
- `MsgDesc` is 2.0, 232 bytes: the header at 0, `n_words` at 8, `n_caps` at 9,
  `reserved` (u16, zero, refused when set) at 10, `flags` at 12, `badge` at 16,
  the words at 24, the entries at 88, `deadline` at 216, `clock_id` at 224,
  `label` at 228. `MsgDesc::version_ok` is its check; `well_formed` also
  refuses the reserved half-word.
- `SpawnReq` is 5.0, 192 bytes: the header at 0, `flags` at 8, `argc` at 12,
  `argv_ptr` at 16, `argv_bytes` at 24, `envc` at 28, `env_ptr` at 32,
  `env_bytes` at 40, `nmoves` at 44, `cwd_ptr` at 48, `domain_cap` at 56
  (`SPAWN_REQ_DOMAIN_CAP_OFFSET`), `reserved` (u32, zero) at 60, the lend
  list at 64.
- `StartupBlock` is 3.0, 128 bytes: the header at 0, `magic` (`KSB2`) at 8,
  `flags` at 12, `argc` at 16, `envc` at 20, `argv` at 24, `argv_bytes` at 32,
  `env_bytes` at 36, `env` at 40, `cwd` at 48, `cwd_bytes` at 56, `reserved`
  at 60, the roles at 64.
- `io_ring`: the page is 7.0. The header is the word at `HEADER` (0); every
  other offset moves by 8 (`SQ_HEAD` 8, `SQ_TAIL` 12, `SQ_ENTRIES` 16,
  `CQ_HEAD` 1040, `CQ_TAIL` 1044, `CQ_ENTRIES` 1048, `DATA` 1560, `SQ_FLAGS`
  3608, `DEADLINE` 3616), `RING_LAYOUT_SIZE` (3624) is the header's size, and
  the version word at 3604 (`VERSION`) is gone.

- `DOMAIN_WAIT`, `DOMAIN_SUP_GIVE_UP` and `SYS_SCHEDCTL` take a handle, never
  a task id. `DOMAIN_WAIT` on a child's `Cap<Domain>` (`READ`) reaps that
  child only, also after its Domain has ended; on `DOMAIN_SELF` it reaps
  whichever child ended first (an adopted orphan, which no handle names,
  included). Its one word is the time to wait (`w1..w3` 0, else `Invalid`);
  it answers the child's task id (a name, as `SYS_GETPID`'s) with the
  `exit_note::ExitNote` word in the first reply word, `TimedOut` for a child
  that has not ended, and no longer takes a task id or a status pointer. `DOMAIN_SUP_GIVE_UP`'s `w0` is the dead
  child's `Cap<Domain>` (`WRITE`). `SYS_SCHEDCTL`'s `a0` is 0 (the caller) or
  a `Cap<Thread>` / `Cap<Domain>` with `WRITE`; a handle that names another
  task than the caller is `Refused`, a word of another type `CapKind`.
  `DOMAIN_CHILD_CAP` also gives the parent a handle to an ended child that
  waits to be reaped (the Linux personality's `wait4` of a forked child); a
  live child's handle is still minted once. `ABI_VERSION` 8: a program built
  against 7 passes `DOMAIN_WAIT` a task id and a status pointer.
- `ABI_VERSION` 7, `IO_RING_VERSION` 6: words no call reads are refused, and
  a decoder keeps what it does not name. The version is compared for
  equality, so a 6 image, which may leave those words set, is refused rather
  than turned away call by call.
  - `SYS_INVOKE`'s descriptor form refuses a `MsgDesc` with flags, a badge, a
    deadline or a clock id (`Invalid`); `SYS_IPC_CALL` and `SYS_IPC_REPLY`
    refuse a sent badge, as they refuse `MSG_BADGED` and `MSG_MORE`.
  - An io_ring entry with a flag bit outside `SQE_F_KNOWN`, or a non-zero
    field its opcode does not read (`io_ring::sqe_fields`, the table of the
    fields each opcode reads), is refused with `Invalid` and `CQE_F_REFUSED`.
  - `SYS_PORT_WAIT`'s handle and `PORT_BIND`'s handle sources are `CapStale`
    for a word past 32 bits.
  - `DOMAIN_WAIT` answers `TimedOut` for a child that has not ended (it
    answered `-1`); `call_error::WaitError::Pending` is `TimedOut`.
  - `DOMAIN_SUP_GIVE_UP` is 0x5433 and `DOMAIN_CHILD_CAP` 0x5436, both
    `CLASS_ADMIN` (they act on another task); their `CLASS_CTL` numbers are
    in `RETIRED_OPS`. `DOMAIN_CHILD_CAP` is `Invalid` for a caller that hosts
    no foreign program (a Linux task, or a thread with a foreign entry), goes
    to the child's parent alone, and mints a Domain's handle once (`Denied`
    after it or after a `SPAWN_F_DOMAIN_CAP` spawn's).
  - `exit_note::ExitNote::from_word` / `from_code` and `fs::Stat::from_bytes`
    are total: a word this ABI does not name is `ExitNote::Other` or
    `fs::NodeKind::Other`, kept whole, and a stat rights bit outside
    `READ | WRITE` is dropped. `ExitNote`, `FaultKind`, `BreachKind`,
    `LimitKind` and `NodeKind` are `#[non_exhaustive]`; `NodeKind::word` is
    its record word.
  - `CAP_TYPED_SYSCALLS` adds `SYS_STOP`, `SYS_THREAD_CREATE`,
    `SYS_SPAWN_EX` and `SYS_IPC_REPLY_DELEGATE`.
- `ABI_VERSION` 6, `IO_RING_VERSION` 4, for the native typed stack as one
  surface. Every number between 3 and 6 was taken by a front branch that held
  part of it (4: the native status numbers, and the stacks built on them; 5:
  native sockets), and each of those shapes differs from this one: a program
  built on any of them reads `SYS_STOP`'s `a2`, `DOMAIN_WAIT`'s word, the
  spawn's lend list, the open, protection, map and stat words, or
  `SYS_THREAD_CREATE`'s answer and `SYS_IPC_REPLY_DELEGATE`'s target
  differently. The loader, the vDSO check and package admission compare the
  version for equality, so 6 refuses every one of them. The io_ring layout is
  the one native sockets numbered 4 (`OP_NET_CONNECT`, `OP_NET_ACCEPT`,
  `CQE_F_HANDLE`); nothing after it moved the page, so it stays 4.
- `SYS_THREAD_CREATE` answers the new thread's `Cap<Thread>` (`WRITE`, minted
  before the thread runs; `TableFull` and no thread when the table is full)
  instead of its task id, and `SYS_IPC_REPLY_DELEGATE` takes that handle:
  `CapStale` for a word that is no live Thread handle of the caller (a task id
  is not one), `CapKind`, `CapPerms` without `WRITE`, `PeerDied` when the
  thread ended during the move. The Linux personality makes its own thread ids.
- `ushell`: `SpawnReq` is version 4 (`SPAWN_REQ_VERSION`): a lend-list entry
  (`Move`) names the `Role` the child reads the handle by (`In`, `Out`,
  `Log`, `Console`, `Grant(n)`; words `ROLE_*`) and the `Shape` of what flows
  through it (`Bytes`, `Records`), never a child descriptor number; the
  console is lent as `Role::Console` with no handle (`Move::console()`), and
  `MOVE_CONSOLE`, `MOVE_KIND_FD` and `child_fd` are gone (`MOVE_KIND_HANDLE`
  is the handle kind). A role named twice is malformed. The `StartupBlock` is
  version 2 (magic `KSB2`): `roles: [RoleEntry; 8]` (`role`, `shape`,
  `handle`) replaces the fd list, found by word (`role_entry`, never by slot;
  `role_set`); `StartupFd` and `FD_*` are gone. Sizes and offsets are
  unchanged (184 and 120 bytes). `Role::linux_fd`/`from_linux_fd` is the
  Linux personality's numbering, the one place a role is a number.
- `ABI_VERSION` 5: `DOMAIN_SOCKET` takes a `SocketKind` and an optional bind
  address instead of a domain, a type and a protocol; `NODE_BIND`,
  `NODE_CONNECT`, `NODE_SENDTO` and `NODE_RECVFROM` read and write a
  `SockAddr` instead of a `sockaddr_in`/`sockaddr_in6`; `NODE_CONNECT`'s `w2` is
  the handshake's deadline. `SYS_STOP`'s fifth word must be 0. The Linux
  personality's translation is `azos_linux_abi::net`.

- The foreign-ABI family (`SYS_FOREIGN_ENTRY`, `SYS_FOREIGN_RESUME`,
  `SYS_FOREIGN_FORK`, `foreign::ForeignFrame`) is provisional: outside the
  frozen syscall surface until the hosted and in-kernel Linux translations
  are measured against each other. Its own Kconfig option,
  `PERSONALITY_FOREIGN`, answers `Unsupported` for the three numbers when
  off (it was `PERSONALITY_LINUX`). No number or layout changes.

- `ABI_VERSION` is 4: the result codes have the native ABI's own numbering,
  `error::STATUS_VERSION` 1. `Refused` stays 1 (the bare `-1`); every other
  status follows densely up to `Status::LAST` (49), in groups (call shape and
  waits, handles and authority, names and storage, streams, tasks and IPC,
  policy); the numbers are not Linux's. Statuses live in
  `1..=Status::RESERVED_MAX` (4095), are never renumbered or reused, and a
  new one takes `LAST + 1`. `STATUS_VERSION` versions the errors surface alone.
  The enum, `ALL` and `Status::text` (the `Display`) come from one list. `Status::Deadlock` (a
  PI lock its holder asks for again, a wait-graph cycle) and `Status::Over`
  (a reply, reply-accept or delegation of a call that is over, until now the
  bare `-2`) are new; a reply by a task that holds no warrant answers
  `NotOwner` (was `-3`). `Status::code`, `index`, `from_code` and `text` are new.
  The Linux personality (`azos_linux_abi::STATUS_ERRNO`) and relibc translate
  every status through one table, and a word that names no status is `EIO`
  there, never passed through.
- `error::Errno` is `error::Status`, and its variants carry native names
  (`EINVAL` is `Invalid`, `ECAPSTALE` is `CapStale`, `EMSGFORM` is `MsgForm`,
  ...); the numbers do not change. The family errors' `errno()` is `code()` and
  `call_error::NOT_AN_ERRNO` is `NOT_A_STATUS`. Errno names live only in the
  Linux personality (`azos_linux_abi::errno`) and relibc.

- `call_error`: the ring, port and IPC families name what their handlers
  answer. `RingError`: `Busy` is `Full` (the completion queue had no room,
  nothing ran), `Again` is `Contained`, `Closed` (`EBADF`) and `Abi`
  (`EABIVERSION`, a ring page of another layout, decided in ring 3) are new.
  `PortError`: `Refused` is `NotServer` (`EPERM`: a bind of an endpoint the
  caller does not serve), `Empty` is `Contained`, `Closed` (`EBADF`),
  `NoDevice` (`ENODEV`) and `Denied` (`EACCES`) are new, `Timeout` and
  `Interrupted` are gone (a wait past its deadline answers 0, and no port
  call answers `EINTR`). `IpcError`: `Over` (`-2`, the call is over) and
  `NotHolder` (`-3`, not the holder of the reply warrant), the words the
  replies and the delegation answer, and `Denied` (`EACCES`).

- How a task ended is an `exit_note::ExitNote` word (`Exited(code)`,
  `Stopped { forced, reason }`, `Faulted(kind)`, `Breach { kind, what }`,
  `Limit(what)`), in `DOMAIN_WAIT`'s status, the death notice's `source_id` and
  the exit record, instead of `128 + signo` codes. `SYS_EXIT` masks its code to
  16 bits. `exit_status` is gone from this crate: the Linux faces of a note
  (`128 + n`, the `wait4` status) are `azos_linux_abi::exit_status`.

- `SYS_ALERT` (9) is `SYS_STOP`, and its `a2` is a `ushell::StopReason` word
  (a reason of the native table and an 8-bit caller tag) instead of a signal
  number; `KILL_SIGNO_MAX` is gone. A reason outside the table is `Invalid`.
  The reason goes into the target's stop record. The Linux personality maps
  signals to reasons in `azos_linux_abi::stop`.

- `call_error`: the families of the domain, time, scheduling, table and memory
  calls name what their handlers answer: `DomainError` (pledge, filter, exit
  counters, subreaper) is new; `Denied` (`EACCES`, the pledge refusal) joins
  `TableError`, `StopError`, `WaitError`, `SleepError` and `SchedError`;
  `Contained` (`EAGAIN`) joins `StopError`, `SchedError` and `MemError`;
  `TableError::Closed` and `MemError::Closed` (`EBADF`), `MemError::Exists`
  (`EEXIST`). `SpawnError::NoImage`/`Unreadable` and `SchedError::Admission`
  are gone (no spawn or schedctl path answers them); `EQUOTA` moves from
  `MemError` to `NetError::Quota` (the multicast join is its only source).
- Decision 6.2 of the Phase 4 design (D0 reads these as field values, not as
  new kinds or syscall numbers): `ty::DOMAIN` is class 2 of kind `Domain`, a
  handle to a child Domain whose resource is the Domain's key.
  `SpawnReq` is version 3 (`SPAWN_REQ_VERSION`): the padding word is
  `domain_cap`, zero in; with the new flag `SPAWN_F_DOMAIN_CAP` (16) it is
  the handle (`READ | WRITE`) the kernel mints for the child, and the block
  must be writable. Op `DOMAIN_INFO` (`READ` 52).
  Op `DOMAIN_NARROW` (`CTL` 53) with `DOMAIN_NARROW_NO_ENDPOINTS` and
  `DOMAIN_NARROW_NO_PORTS`. The two ops answer `-ENOSYS` without Kconfig
  DOMAIN_CAP; the handle is minted and `SYS_ALERT` takes it in every build
  that spawns. `SYS_ALERT`'s first argument is a `ty::DOMAIN` handle (`WRITE`)
  instead of a task id: the TID form is removed for native callers, and
  `libsys::task_kill` is `domain_alert`. Op `DOMAIN_CHILD_CAP` (`CTL` 54, on
  `DOMAIN_SELF`) gives a parent a handle to a descendant it did not spawn with
  one (a forked child, an adopted orphan), by the ancestry rule the TID form
  used; only in a build with the Linux personality (`-EINVAL` without). No syscall number or capability kind is added.
- `PORT_BIND` has two more source values (D0: field values of the call):
  `PORT_SRC_DOMAIN` (8), a child Domain's end, reported as `PORT_EVENT_SOURCE_GONE`
  (code `EPEERDIED`, the exit code as `source_id`), `-EINVAL` without Kconfig
  `DOMAIN_DEATH_NOTICE`; and `PORT_SRC_CAPS` (9), taken for the revocation
  notices of a later front and refused until then.
- `SpawnReq` is version 2 (`SPAWN_REQ_VERSION`): the last word of a move-list
  entry, padding before, is `Move::kind`. `MOVE_KIND_FD` (0) is the entry it
  was; `MOVE_KIND_ENDPOINT` (1) hands the child a badged endpoint call
  capability (moved with `WRITE` alone; the child's topology row must list the
  endpoint in `receives`, or the spawn is `-EACCES`); `MOVE_F_OFFER` (bit 8)
  makes such an entry optional (skipped, the fd closed, for a row that does not
  receive it). A version 1 request, an unknown kind and a flagged descriptor
  are `-EINVAL`. No syscall number or capability kind is added.

- `SHM_ATTR_SWAPPABLE` means something: the owner's Domain may compress and swap the
  object's pages and any mapper's fault brings them back. The kernel does not read
  such an object by address, a kernel ring over one is refused, and its owner's MOVE
  and a clone answer `-EBUSY` while a page is out. `SHM_ATTR_SWAPPABLE` together
  with `SHM_ATTR_VOLATILE` on one object is refused (`-EINVAL`); it was accepted.
- A `QUOTA` caveat is charged: a count of uses, or with bit 63 of its argument set a budget of effects per window (`left` 16 bits, `limit` 16, window length `2^shift` ms 6, window index 25); a refusal is the decision rule `cap-quota` (99). `Warrant::quota` and `DeriveSpec::quota` are gone: a quota is the caveat. No syscall number or capability kind is added.
- A device capability carries the generation of its device in bits 32..48 of the slot's extension word; a call through one whose device was initialised again is `-ECAPSTALE` (`azos_common::devgen`). The wheel is the first producer (`motor_init`, from its second call). No syscall number or capability kind is added.
- Decision rule `key-rotation` (100) is added: a record that changes the update key set was applied or refused.
- Decision rules `mem-kill` (94), `swappable-ring` (95), `reclaim-skip` (96) and `pin-restore` (97) are
  added; a kill for want of memory is `mem-kill`.
- The GPS sensor record is 14 bytes (latitude and longitude in degrees x 1e7, altitude in mm, fix quality, satellites; the two pad bytes are gone), and a sensor with
  no reading (a battery with no converter, a rangefinder with none, a GPS with no
  fix yet) answers `NOT_READY` instead of an invented or zero record.
- The io_ring layout is version 3 (`IO_RING_VERSION`): `OP_CALL` (14) carries an
  IDL call on a kernel-hosted endpoint in a message window of the data buffer
  (`CALL_WORDS`, `CALL_WINDOW`), and the device opcodes are gone (below).
- `CapHandle` is `kind 6 | generation 16 | slot 10`. The rights left the handle
  (`CAP_INFO_QUERY` reads them), so the generation is the slot word's whole field.

### Removed

- `syscall_nr::CAP_INFO_TREE` (query 1, a tree by absolute path; it had no
  arm and answered `Invalid`, as the retired number still does) and
  `ushell::SPAWN_F_MAP_TASK_PAGE` (bit 2, never implemented; a spawn that
  sets it is still `Invalid`). Neither number is given to anything else.
- The io_ring device opcodes `OP_READ_SENSOR` (1), `OP_WRITE_GPIO` (2),
  `OP_READ_GPIO` (3), `OP_I2C_READ` (4), `OP_I2C_WRITE` (5), `OP_PWM_SET` (6) and
  `OP_MOTOR_SPEED` (7): a device is an `OP_CALL` of its interface. The numbers
  now answer `-ENOSYS`.
- The absolute-path ops of the domain: `DOMAIN_STAT` (0x500D), `DOMAIN_READDIR`
  (0x500E), `DOMAIN_STATFS` (0x500F), `DOMAIN_MKDIR` (0x5614), `DOMAIN_UNLINK`
  (0x5615), `DOMAIN_RMDIR` (0x5616), `DOMAIN_RENAME` (0x5617) and
  `DOMAIN_TRUNCATE` (0x5618) (`CLASS_READ` 13-15 and `CLASS_FS_MUTATE` 20-24,
  in `RETIRED_OPS`, not reused; the dispatcher's default arm answers them). A
  name is beneath a directory handle: the `NODE_*AT` ops below.
- The driver-server ABI: the `drv_kind` module (`DRV_KIND_*`, `power_op`), the
  `ty::DRIVER_REGISTRY` type (`Device` class 2, not reused) and the six
  `DOMAIN_DRIVER_*` ops (`CLASS_DRIVER` 39, 40, 44-47, not reused; the
  dispatcher's default arm answers them). A ring-3 driver serves its class's
  IDL interface on an endpoint.
- `DEVICE_IRQ_BIND` (0x7901, `CLASS_DRIVER` 1, in `RETIRED_OPS`, not reused):
  an interrupt line is bound to a port by the port's `PORT_BIND` with
  `PORT_SRC_IRQ` (below). `DEVICE_IRQ_ACK` stays.

### Added

- `MEMOBJ_RESTORE` (0x2305), an op on a `Cap<Shm>`: take a reference and bring the
  pages of a swappable object that are out back into memory, the setup-phase call of
  a real-time process before it maps such an object. A real-time process's
  `SYS_MO_MAP` of an object with a page out answers `-EBUSY`; a `mem = "locked"`
  process with no real-time thread waits for the pages instead.
- `PORT_SRC_IRQ = 7`: `PORT_BIND` of a `ty::IRQ` handle (`w1`), its CPU in
  `w3` (`DEVICE_IRQ_CPU_ANY`), an MSI slot's message replied in `a1..a3`; with
  `PORT_BIND_F_REMOVE` the caller's binding goes and the port gets a
  `PORT_EVENT_SOURCE_GONE` (`EREVOKED`). The bind needs the line's op class
  (`DRIVER` of a `Device`) in the image's profile as well as the port's.
- `DEVICE_DMA_MAP` (0x7903) and `DEVICE_DMA_UNMAP` (0x7904) on a `ty::MMIO`
  handle, and their direction words `DMA_TO_DEVICE` 0, `DMA_FROM_DEVICE` 1,
  `DMA_BIDIRECTIONAL` 2: a ring-3 `SHM_KIND_CONTIG` object given to a device
  no kernel driver owns; replies bus address, length and coherence. Refused
  for a device no IOMMU confines unless Kconfig `DMA_RING3_WITHOUT_IOMMU`; under
  that rule a topology's writable window on a device that masters the bus is
  not granted either.
- The `Entropy` interface is at level 2: `feed` (`WRITE`) mixes what a
  ring-3 entropy device read into the pool, credited only as Kconfig
  `ENTROPY_RING3_FEED` says (mix-only by default).

- The `*at` ops of a directory handle (`Cap<Dir>`): `NODE_STATAT` (0x6011),
  `NODE_READDIR` (0x6012; size, directory flag and name-cut flag as reply
  words), `NODE_STATFS` (0x6013), `NODE_MKDIRAT` (0x6614), `NODE_UNLINKAT`
  (0x6615, with `UNLINK_DIR` for an empty directory), `NODE_RENAMEAT` (0x6616)
  and `NODE_TRUNCATEAT` (0x6617). `CLASS_FS_MUTATE` is a `Node` class. Their
  numbers are the `Node` and `Dir` IDL interfaces' (`azos_devif::fs`).
- `syscall_nr::IO_MAX_BYTES`: the most one file read or write moves.

- Initial import of the crate. It holds everything that crosses the
  user/kernel boundary, as `no_std` code with no `unsafe`:

  | Module | Contents |
  |---|---|
  | `syscall_nr` | The 30 native system-call numbers and their argument conventions |
  | `invoke` | The op numbers of `SYS_INVOKE`, by handle kind and op class |
  | `cap` | The capability handle wire format: `CapHandle`, `CapKind`, `CapType`, `CapPerms` |
  | `error` | Error codes returned across the system-call boundary |
  | `types` | `#[repr(C)]` types shared by user space and the kernel |
  | `ipc_msg` | `MsgDesc`, the message descriptor of the v2 call |
  | `io_ring` | The io_ring page layout, opcodes and flags |
  | `foreign` | The foreign-ABI family (`SYS_FOREIGN_*`) |
  | `vdso` | The vDSO address and layout offsets |
  | `ushell` | The spawn request block, the startup block and console flags |
  | `exit_status` | Exit statuses the kernel assigns when it kills a task |
  | `families` | Selectors of the flight, behavior, config and OTA families |
  | `rt_levels` | The cross-level admission rule for deadline reservations |
  | `trace` | Event classes and ids of the kernel tracer |
  | `time` | Conversions between nanoseconds and the `time` counter |
  | `power`, `sensor_sample` | Layouts of the power interface and sensor samples |

- `ty::IOPORT` (`Device` class 3), a range of I/O ports (`cap::ioport_range`,
  `cap::ioport_bounds`), and `DEVICE_IOPORT_ENABLE`, the op that opens it
  to the calling thread (x86_64; `-ENODEV` where the ISA has no ports).
  `SYS_CAP_CLOSE` on it revokes it, and the ports close in every thread of
  the holder that opened them.
- `SYS_MO_CREATE` takes the memory-object kind `SHM_KIND_CONTIG` (one
  physically contiguous run, for memory a device reads or writes) from ring 3,
  without the swappable, volatile or clone fields.
