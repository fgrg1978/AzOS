# `azos_abi` changelog

Changes to the ABI crate (`crates/core/abi`), in the format of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There are no tagged
releases. Every surface froze at 1.0 (`version::ABI_V1`): `ABI`
(`crates/core/abi/src/lib.rs`, the word `ABI_VERSION`), `STATUS_VERSION`, the
vDSO's `VDSO_LAYOUT` and `VDSO_TASK`, and the four structs that cross the
boundary whole (`SpawnReq`, `StartupBlock`, `MsgDesc`, the io_ring page),
each with a `version::Header`. From the freeze a surface only grows by adding,
with its minor raised. The tree-wide changelog is
[`../../../CHANGELOG.md`](../../../CHANGELOG.md).

## [Unreleased]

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

### Added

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

- `cap::CapRef::from_raw` and `from_raw_unchecked`: a view of a handle word
  that no `Cap` holds, checked against `T`'s type tag (or not, for a word
  checked once), for the layers that still keep handles as words. It closes
  nothing.
- `call_error::is_error_word`: a word is a failure only as a negative status
  (`-1..=-65535`), so a handle or an address with its top bit set on a 32-bit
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

- `CAP_INFO_ENDPOINT` (3), a `SYS_CAP_INFO` query: the caller's handle on the
  endpoint named `endpoint.<name>` (`a0` the name, `a2` its length, `a3` the
  rights needed and refused), told apart by the endpoint and not by its rights
  or its slot; `-ENOENT` when the caller's row grants no such right,
  `-ECAPSTALE` when it grants one the caller does not hold.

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
