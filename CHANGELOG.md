# AzOS changelog

All notable changes to AzOS are recorded here, in the format of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases are not
tagged; this file records changes on the main branch. The ABI crate keeps its own file,
[`crates/core/abi/CHANGELOG.md`](crates/core/abi/CHANGELOG.md).

## [Unreleased]

### Changed

- `basename`, `cat`, `dirname`, `false`, `pwd` and `true` come from uutils coreutils 0.13.0 (`third_party/ports/uutils`), as one
  image each or as one for all (Kconfig `UUTILS_EACH`, `UUTILS_ONE`). They take uutils' options (`cat -n`, `basename -a`, `--help`,
  `--version`), and a wrong use of `basename`, `dirname` or `pwd` ends with status 1, where it was 2. `pwd` with an operand warns
  and answers. A file `cat` cannot find in a pipeline is said as `cat: FILE: No such file or directory`. The commands `cat`, `pwd`,
  `true` and `false` typed alone are still the shell's own ([third_party/ports/README.md](third_party/ports/README.md)).
- With `USER_ASLR` the kernel picks at every boot a random place for each shared system image (`SYSIMG.ELF`, `STDIMG.ELF`), the same
  for every program of that boot, and the programs on it take a random place of their own at every launch
  ([Documentation/contracts/image-placement.md](Documentation/contracts/image-placement.md#shared-system-images)).
- A capability handle is 64 bits on the 64-bit machines: bit 63 is always 0, the type is in bits 57 to 62, and the rest is the
  kernel's, under the program's mask with a check that has to vanish. A program that kept a handle in 32 bits loses it
  ([Documentation/abi.md](Documentation/abi.md#handles)).
- A spawn lends a directory and an endpoint, and no longer takes them: the spawner's handle stays good, the child's is a child of
  it, and a revoke of it ends that launch's loan and no other's. A spawner that does not want to take the loan back closes its
  handle after the spawn, as `std` does ([Documentation/abi.md](Documentation/abi.md)).
- `SYS_STOP` takes `STOP_WITHDRAW`: the Domains it stops, and those they start meanwhile, take back all they lent when they end,
  and the call says when that is over as `SYS_CAP_REVOKE` does (`azos_libsys::domain::stop_and_withdraw`). An end nobody asked so
  is a close, as before ([Documentation/capabilities.md](Documentation/capabilities.md)).
- `SYS_CAP_REVOKE` answers 0 only when no call that had passed its check still acts: a change by a name, an open that empties a
  file, a truncate, a transfer, a send. One that never ends keeps its own revoke pending and no other
  ([Documentation/capabilities.md](Documentation/capabilities.md)).
- A server whose row says `sees_origin` is told which launch a call acts for, also when another server made it for that launch
  (`MSG_FOR`), and a request can have a number that its answer carries (`MsgDesc` 1.4). Neither gives any right
  ([Documentation/abi.md](Documentation/abi.md#the-message-descriptor)).
- A decision record says which launch its subject was, a number no other launch ever has; `why` prints it
  ([Documentation/effects.md](Documentation/effects.md)).
- What hangs under a capability its holder closed stays the holder's loan, so an ordered end takes it back too.
- A chain of capabilities at its limit answers `TooDeep`; it was `TableFull`.
- The shell keeps the folder `jail` lends a job, and `take %JOB` takes it back while the job runs.
- `DOMAIN_LABEL` and the per-task page give the launch id: no other program gets it, nor one of a later boot while the device keeps
  count of its boots. The count now goes up at every boot, also when nothing asks for it.

- An open file is a child of the directory handle it was opened through, a socket of the network capability that made it, and an
  accepted connection of its listener. A revoke of that capability, or of one above it, closes them, unmaps what was mapped from
  the files, and `SYS_CAP_REVOKE` answers 0 only once that is done; a close of it takes nothing back. They keep its deadline and
  its caveats. `OpenFlags::DETACHED`, which needs the right to lend, opens a file that does not fall with the handle. A chain of
  capabilities is 12 links long by default (Kconfig `WARRANT_DEPTH_MAX`; 8 before)
  ([Documentation/capabilities.md](Documentation/capabilities.md)).

- A directory handle minted with `NODE_SUBDIR` stands for the folder and not for its path. It follows a rename of the folder or
  of one above it, and answers `CapStale` once the folder is removed or its volume taken out, also when another folder has the
  name. A system holds 1024 such folders and a program 64 handles by default (Kconfig `FS_SUBDIR_CAP_SLOTS`,
  `FS_SUBDIR_CAPS_PER_DOMAIN`; 32 and 8 before), each charged to the program that minted it, and a path may be as long as any
  ([Documentation/storage.md](Documentation/storage.md#the-capability)).

- A directory capability gives a class for each thing done there: list, read, append, create, change, delete and
  lend (`cap::DirRights`). `perm` on a directory in `CAPS.TOML` spells them (`lracwdt`; format minor 31), and a file of
  an older minor that grants a directory is refused: `rw` there becomes `lracwd`, `r` becomes `lr`. `NODE_SUBDIR`, a
  `Role::Dir` entry of a spawn and `fs::subdir` take the same word. A program lends a directory on, or a file opened
  through it, only if it was lent with `LEND`: the shell and `std` lend the working directory so, and `jail` does not; each built-in row has the classes its program uses. A handle opened to
  append maps nothing writable
  ([Documentation/storage.md](Documentation/storage.md#directory-capabilities-and-capdir-namespaces)).

- A directory minted with `NODE_SUBDIR` or lent at a spawn is judged by its own rights. A program that
  needs to change files there has to be given it with the class for that; without it the change answers `Denied`,
  and an open for writing `CapPerms`. A mint may take a class from another tree of the caller's row,
  and the shell's `jail -w` works on `/fat` and on its scratch
  ([Documentation/storage.md](Documentation/storage.md#directory-capabilities-and-capdir-namespaces)).
- The child of a fork holds each grant of its row with the limits its parent's has, at every depth.
- `Net::resolve` is held to the calling process's `egress` envelope and to containment, as a
  datagram to the name server is; a refusal answers `DENIED`
  ([Documentation/network.md](Documentation/network.md#dns)).

- A GUID on the boot disk and on a copy of it names the boot disk's partition, for volume and swap rows
  and for capabilities (it named neither). A boot that does not open the package volume of the last confirmed
  one, or finds fewer there with no removal in the journal, says so on record; a slot on trial is not confirmed
  without the packages the last confirmed boot ran with
  ([Documentation/update.md](Documentation/update.md)).

- A package row is of a class its signer may use: `classes = [...]` in `[signer.NAME]`
  (`CAPS.TOML` 1.35), `best_effort` alone without it, and names no principal but its class's.
  The kernel sets its `trust_class` and `time_protection`; a `partition_id` in use, a `cpu_weight` above 100
  and a `kmem_kib` past the signer's frames are refused
  ([Documentation/design/static-topology.md](Documentation/design/static-topology.md)).

- A capability that comes back after a failed `SYS_IPC_CALL`, `SYS_IPC_REPLY` or `SYS_SPAWN_EX`
  has a new handle, which the kernel writes over its entry in the caller's descriptor or request; one it
  cannot write there is closed and the call answers `Fault`. `SYS_IPC_REPLY` takes a writable
  descriptor (`ipc::reply_msg(call, &mut msg)`, `azos_srv::Kernel::reply`), and `ipc::call_moving`
  hands back the handle the capability has now
  ([Documentation/ipc.md](Documentation/ipc.md)).

- ABI surfaces are versioned from 1.0. One marked `frozen` grows only by adding; a `provisional`
  one may still change, and nothing is promised as stable before a release for users.
  Every surface started at 1.0, `CAPS.TOML` included (was 9.1; its parser
  reads only 1.0 and refuses an older format with one error), though
  `CAPS.TOML` is tracked and not yet frozen (the security log is 1.0, was 6; the
  `CONFIG.SIG` sidecar 1.0, was 2); an unknown syscall number, op, query,
  futex operation or io_ring opcode answers `Unsupported`; each addition to a frozen surface raises its minor
  ([Documentation/abi.md](Documentation/abi.md#the-v1-freeze)). The node RPC
  frame is 1 (was 5), the extension contract's `API_LEVEL` 1 (was 6), the
  decision records' full and compact forms 1.0 (2.0). The loader refuses an
  image of another major, of a newer minor or built before the freeze, by
  name; `SYS_SPAWN_EX` answers `AbiVersion`. `tools/lint/abi_snapshot.py`
  refuses any change to a frozen surface that is not an addition with its
  minor raised; `libsys`'s signatures and the Kconfig names are reported, not
  frozen.

- While no person's stick flies a drone (a landing, a lost link, the companion), its corrections
  neither add lift nor take it: the mean of the motors is the asked throttle up to three quarters
  of full, and roll and pitch are flown before yaw. A stale attitude is no longer steered by. The
  loop takes the IMU's axes as x to the nose, y to the left and z up, a positive pitch target leans
  forward on every airframe, and `DRONE_COMPANION_THROTTLE_PCT` starts at 20
  ([Documentation/effects.md](Documentation/effects.md)).

### Added

- The first user a device made may have one SSH key, set or removed after the passphrase (`keys.ssh_key`) and listed in
  `inspect.logins`. It is set, shown and removed at the console (`?` at the login prompt), logs the user in, and once removed
  does not come back with an old copy of the disk where a TPM counts the changes. The SSH server waits with its port closed
  until there is a key, and ends the connections of one that is removed
  ([Documentation/security.md](Documentation/security.md)).
- On a Hardened machine a USB device no `[usb.NAME]` row names waits, not configured, until an administrator answers for it
  (Kconfig `USB_APPROVE`, `keys.device_answer`, `admin = true` in `[login.NAME]`). The prompt of Ctrl+Alt+Del says what the
  device can do and what it says it is, and takes the answer
  ([Documentation/security.md](Documentation/security.md#usb-device-admission)).
- The package volume (Kconfig `PKG_VOLUME`, on by default in the desktop and server presets): the built-in
  topology mounts it at `/pkg` and lets the installer alone write it, and the disk `make build` makes carries
  its partition, `PKG_VOLUME_MIB` large. Where it is on, the installer's `SOURCE.CFG` is on that volume
  (`make build PKG_SOURCE=FILE`)
  ([Documentation/update.md](Documentation/update.md#application-packages)).
- The CAPS.TOML version under the ABI scheme: `format` is the major of the `topology` surface
  (`CAPS_FORMAT_MAX`), `format_minor` its minor (`CAPS_FORMAT_MINOR`, written by the emitter).
  A later major is refused by name (`ParseError::FormatTooNew`, the major also in the
  flight-recorder word). A minor adds keys only. Under a later minor an unknown key is refused
  unless it carries the reserved prefix `opt_` (`OPT_PREFIX`) and one plain scalar value, which
  is skipped (`ParseError::OptNotScalar` for any other value); the reader's own version is read
  exactly, top-level keys included.

- The auditor contract (Kconfig `AUDIT`, `userspace/lib/audit`, contract version 1): the
  sealed security log's ring alone (`MemObj klog.sec`) for rows of the auditor role,
  certified by the topology's signer (`auditor = true` on a row and on a `[signer.NAME]`,
  CAPS.TOML), read with a cursor of the reader's own; seclog 1 only, another major
  refused by name; records of a later minor kept (`Other`, `Opaque`), an unknown trust claim
  refused. The reference auditor `AUDREF.ELF`
  (Kconfig `USERSPACE_AUDREF`) keeps the security records in `SECn.TXT` files of its own, in
  `logd`'s line format (`userspace/lib/logstore`, shared with `logd`).

- The sealed security log, format 1.0 (`crates/core/seclog`, `userspace/services/logd`): 32
  fixed class slots, an event's lineage (the subject task's creator and Domain), the image
  kind (Kconfig `SEC_LOG_IMAGE`);
  records chained per boot and sealed, with a TPM counter and extend anchor where
  a TPM exists and the OTA floor as the advisory fallback, and `make seclog-verify`
  to check an export offline (`tools/forensic/seclog_verify`).

- `make fetch`, `make fetch-check` and `make fetch-update`: the one target that
  downloads (pinned source trees, toolchain, host tools; `make build` never does),
  its read-only report, and a pin mover. Pins: Limine v11.4.1,
  Linux v7.2.9, LVGL v9.6.1, U-Boot v2026.10. `make ports` builds the ported rg, fd and kibi.

- The shared kernel call task (`kernel/src/call_task.rs`) carries the calls the ext4
  mount and the power monitor make to their ring-3 servers: one call in flight, a
  bounded reply wait, the caller's priority lent to the call task while it waits (the
  ring-3 server keeps its own).

- Stat, listing and statfs on a directory handle keep to that directory like an open
  (`stat_beneath`, `readdir_beneath`, `statfs_beneath`; the `Dir` operations carry a
  `floor`), and `EXT4D.ELF` refuses a symlink among the components of the directory
  a caller is rooted at.

- An instruction fetch from a mapped page that is not executable is the task's
  fault on every ISA (`azos_abi::fault::Access`: `Read`, `Write`, `Fetch`); a fault
  that lost a race to another install is still retried.

- The camera frame pool lends its buffers at the first `Frame::next` as well as at
  attach, and a `dma-coherent` property inherited from a bus above a device-tree
  node no longer makes the node a bus master (`azos_hwbus`).

- The ring-3 behaviour engine (`COMPCLI.ELF`) asks the inference service for
  L1's verdict every cycle, within Kconfig `ML_REPLY_TIMEOUT_US`, and holds a
  stop on any missing one (no reply in time, a refusal, an unsigned or
  unknown model, a reply that is not a class); the rangefinders stay the floor
  under the model. `MLSRV.ELF` starts by its own row again; the engine's
  seccomp row gains `SYS_THREAD_CREATE`, the futex calls, `SYS_MO_UNMAP` and
  the `frame` and `infer` interfaces, and the autorun row a badged `WRITE`
  grant on `endpoint.infer`, withheld from every other image. The engine sends
  the camera's frames on its companion link (`PKT_CAMERA`, Kconfig
  `COMPANION_CAMERA_PERIOD_MS`, renamed from `CAMERA_TX_CAPTURE_PERIOD_MS`), and
  the companion's `PKT_PREDICT` biases L1 towards turning away earlier, never
  faster than the layers chose.

- The flight recorder keeps its durable records (the e-stop latch and release,
  the release nonce floor and key pin, the write-ahead effect and stop records,
  every other safety record) in one single-producer queue per CPU instead of one
  overwrite ring (Kconfig `LOG_QUEUES`, `LOG_QUEUE_ENTRIES`,
  `LOG_QUEUE_SAFETY_RESERVE`, which replace `LOG_RING_ENTRIES` and
  `LOG_RING_SAFETY_RESERVE`). Nothing is evicted: a full queue refuses the new
  record (an effect with `Why::RingFull`, anything else counted in
  `events_dropped`), where the ring evicted the oldest; the effect pin and the
  latch pin are gone. A writer handle another CPU holds is waited for (a
  bounded time) rather than reported as a full queue, and an effect refused
  for it gets `Why::RecorderBusy`; a safety record or a stop whose queue is full
  goes to another queue; every push that reaches the flush watermark wakes the
  flusher. The flusher writes the records in push order across CPUs and keeps
  a batch in RAM until an `Ok` fsync of a file that holds it (the rotation's
  fsync result included, and never on the rotation's word after the batch's own
  fsync failed), writing it again otherwise; a latch or release carried into a
  newer file is written as history (record flag 2), which the replay does not
  take the latch from
  ([Documentation/effects.md](Documentation/effects.md#durability-invariants-of-the-recorder)).
- An ext4 volume, read-only, parsed and served in ring 3 (Kconfig
  `FS_EXT4_RING3`, on for the desktop and server presets): `EXT4D.ELF` reads its
  partition through its block capability with a native parser
  (`userspace/lib/ext4`: extents and the block map, htree directories read as
  linear, symlinks, `64bit`, `metadata_csum` checked; `inline_data`,
  `encrypt`, `casefold`, `meta_bg`, `mmp`, `bigalloc`, blocks over 4 KiB and a
  journal that needs recovery refused at mount with the reason) and serves the
  file protocol on `endpoint.ext4`; the kernel mounts it from a `[volume.NAME]`
  row with `format = "ext4"` through `azos_fs::endpoint::EndpointFs`, so a
  program reading the mount cannot tell it from FAT32. The server's row holds
  `READ` on its partition, its endpoint and the shared region `MemObj
  fs.share`, nothing else; a short read the server does not call the end is
  refused ([Documentation/storage.md](Documentation/storage.md)).
- Extension contract level 4: an extension registers its hard-deadline loops
  over an effect as `ext_api::EffectLoop` descriptors (`BootHook::EffectLoop`:
  name, body, priority), and the base creates each one at the task phase on the
  effect loops' CPU (Kconfig `TASK_CONTROL_PLACE`), exempt from the real-time
  band's budget and registered as a safety task. The robot registers `rt-motor`
  and `flight-ctrl`; the kernel's task list no longer names them
  ([Documentation/effects.md](Documentation/effects.md)).

- Extension contract level 6: the console hooks `BootHook::ConfigChanged`,
  `BootHook::SecurityReport` and `BootHook::RecoveryCommand`
  (`ext_api::RecoveryCommand`), walked by the provider table on each event.
  The recovery console names no extension crate: the robot's configuration
  re-apply, its RT watchdog line in `security` and its `bench` command are its
  manifest's hooks, and the Flight and Behavior bodies are the robot's
  (`azos_safety_core::console`).

- Extension contract level 5: `ext_api::Enforcer` checks (name, period,
  tick), run by one kernel enforcement task (`enforce`, a safety task on the
  watchdog's CPU). The robot's enforcer judges the sensor bus with the safety
  layer (L0) and the drivetrain loop applies the verdict as a cap on every
  command whoever chose it; it also retires the payload pulse, latches the
  e-stop on an RC link loss or kill switch, and arms and latches the geofence.

- The robot's sensor producers (imu, odom, sensor-slow, sensor-ahrs) are
  created by the robot manifest's task hook with the priorities it declares;
  `azos_sched` keeps the generic `HARD_RT_PRIORITY` band in place of the
  robot-named control and sensing priorities.

- The `Authority` interface (`endpoint.authority`): a ring-3 engine stages a
  protocol frame (`put`, 48 bytes a piece) and submits it (`frame`); the
  extension that owns the protocol answers it in the kernel. The robot answers
  the companion link protocol's authority frames there (e-stop, degraded mode,
  semantic level, the operator's e-stop and device-hold release, payload and
  configuration effects, an actuator command's confidence, unknown types
  recorded): one handler, which the ring-3 engine (through `Authority`) and the kernel's
  UART e-stop reader share.

- `Motor::command(left, right)`: the drivetrain's command published to its
  effect loop, both wheels' effects through the gate, `(0, 0)` always carried
  out, motion refused while halted, and a dead commander's command stopped:
  the ring-3 behaviour engine's output path.

- The robot's behaviour engine runs in ring 3. `COMPCLI.ELF`, the robot disk
  image's autorun, is the engine and the one companion link: it chooses among L1
  (avoid an obstacle the rangefinders see), L2 (the companion's command for 2 s)
  and L3 (explore while a session is up), as the kernel's layer switches allow
  (`Behavior::status`), publishes with `Motor::command`, and hands the companion's
  authority frames to the kernel (`endpoint.authority`). It runs without a
  companion when the image has no link key. The kernel keeps the enforcement: the
  safety layer's cap (L0), the e-stop latch and the operator's release, the RC
  override (which outranks the engine and survives its death), the geofence,
  the envelope and the effect loops. Every motor write is capped by the
  safety layer's fresh verdict (a stale one stops); relaxing a restriction
  needs the operator's signed warrant; the UART bridge carries only the
  e-stop, straight to the kernel (the robot's install initialises the line
  whether or not the network is built). 

### Removed

- The interface `Acpi` (`0x4143_5049`, calls 1 to 5) and `endpoint.acpi`: no
  program called them. `ACPID.ELF` starts the firmware's devices, answers the
  kernel and serves the general-purpose events, and is called by nobody. The
  number is not used again.

- The kernel's behaviour, brain-tx and camera-tx tasks
  (`kernel/src/tasks/{behavior,brain_link,camera}.rs`, `kernel/src/behavior_*.rs`),
  the arbiter, layers, remote, brain-tx, camera-tx, offline, skill, habit,
  balance and ML-link modules of `azos_behavior`, the multi-stream framing
  (`crates/net/multi-stream`, `multi_stream=`), the brain-tx Kconfig
  (`config/subsys/Kconfig.brain`), `NO_ML`, `TASK_BEHAVIOR_PLACE`,
  the `ml_enabled` and `behavior_camera_port` keys, and
  the robot-named priorities of `azos_sched` (the manifest declares each task's),
  the kernel-side brain link (`encrypt_link`), the frame handler's
  `PKT_PREDICT` arm, and the UART bridge's brain role.
  The camera's frames reach ring 3 through the `Frame` interface only.

- kibi, the ported terminal editor, is back as `KIBI.ELF` (Kconfig
  `USERSPACE_KIBI`, on for the desktop and server presets): the shell lends the
  first stage of a foreground job a terminal of its own (`Terminal::lend_job`,
  interface level 2: a call right badged with the job, offered in the spawn's
  move list as fd 0), the terminal server answers that badge only while the job
  has the focus and only for size, mode, echo and input, and revokes it and puts
  the shell's mode back when the focus returns. The std runtime reads fd 0
  through it and `std::os::azos::terminal` (feature `azos_ext`) gives raw mode,
  echo and the size ([Documentation/design/user-shell.md](Documentation/design/user-shell.md)).

- `SYS_SPAWN_EX` hands an endpoint call capability to the child (`Move::kind =
  MOVE_KIND_ENDPOINT`, `SpawnReq` 3.0): a badged call right the caller holds
  with `TRANSFER`, moved with the call right alone, its badge and its place in
  the warrant tree kept, so the server that minted the badge revokes it where
  it sits. Only into a row that names the endpoint in the CAPS.TOML
  task key `receives = ["term"]` (which grants nothing); a required
  entry the row does not receive is `-EACCES`, an offered one (`MOVE_F_OFFER`)
  is skipped. A badge the kernel stamped at seeding (a warrant-tree root) is
  never handed on, the endpoints move after every other entry, and a spawn
  refused after the moves (the startup block included) undoes them, destroying
  a handed endpoint copy. A badge the kernel stamped at seeding
  (`Warrant::STAMPED`, kept by every copy) is never handed on. Lending console
  input on the owner's behalf takes an unbadged call right (a job's badged
  copy is not one). The terminal server finds its rights by the endpoint they
  name (`SYS_CAP_INFO` `CAP_INFO_ENDPOINT`), and a login right its row grants
  and it does not hold keeps the console locked; admission refuses `transfer`
  on a call right on `endpoint.login`. Admission refuses a
  received name no row serves or one the row also imports ([Documentation/abi.md](Documentation/abi.md)).

- The native basic utilities (`userspace/lib/coreutils`, run by `COREUTIL.ELF`, an image whose row holds the root directory and the shell's write trees and nothing else):
  `cp mv rm mkdir rmdir touch stat du df find head tail grep sort uniq tr cut tee
  date env pwd basename dirname seq printf` with the common flags, over a `Host`
  trait so they are tested on the host; `chmod chown chgrp umask ln kill mkfifo`
  answer with what the system has instead. `mkdir` and `rm` are applets, no
  longer shell builtins.

- The sensor class (`azos_drv_base::sensors`): every sensor is an instance with
  channels (quantity, unit, width, range, rate), served by the `Sensor`
  interface and published as a stream (`azos_rings::Log`: one writer, readers
  with their own cursor and an overrun count). The board's ten sensors keep the
  topology's `sensor.<n>` numbers; the IMU, odometry, encoders, rangefinders,
  battery, GPS and digital lines are streams their tasks publish into and the
  robot enforcer's sensor bus reads whole; the thermal zones read their
  temperature from instances (`sfctemp`, the K1's channels, the Pi's firmware,
  the x86 package sensor). A reading that is not there is not published (the
  battery and rangefinder no longer answer an invented value), the GPS record is
  14 bytes, and the rates and digital-line pins are Kconfig
  ([Documentation/drivers.md](Documentation/drivers.md)).
- The io_ring carries IDL calls: one entry kind, `OP_CALL`, names a
  kernel-hosted endpoint and a message window in the ring's data buffer, and is
  decided with the checks of `SYS_IPC_CALL` (the owner's profile, the handle in
  the owner's table, the capability's op mask, the op's class) through the
  interface's own dispatch. The seven device opcodes are deleted; `companion_client`
  reads its sensors with one submit and sends its ring motor command as one
  `speed` entry per wheel ([Documentation/ipc.md](Documentation/ipc.md)).
- Updates and advisories on the device: `pkg outdated` asks the configured
  package source for its signed index (`INDEX.AZX`, verified like a package) and
  prints, per staged package, the installed and the available version and whether
  it is behind or below a security floor; `pkg upgrade [NAME | --all]` installs
  the newer build the index pins through the normal signed path, never a
  downgrade and never below the floor. With Kconfig `PKG_SEC_FLOOR_ENFORCE`
  (defaults to off in General development builds and on elsewhere when
  `USERSPACE_PKGD` is enabled) the kernel refuses to launch a program of a
  package installed below its floor, with a `Rule::ExecGrant` record. The
  `Packages` interface is at level 2
  ([Documentation/services.md](Documentation/services.md)).
  Installing a package needs the package volume (Kconfig `PKG_VOLUME`).
- The compositor (Kconfig `COMPOSITOR`, `COMPSRV.ELF`, the `Compositor`
  interface): the sole holder of the kernel's `Display` interface. Clients attach
  windows (a memory object with a damage ring in its first page; the attach lends
  a call right bound to the window); it composes them with the pixel engine into
  one surface of contiguous bands and presents only the damage. It is the
  trusted surface of the Secure Attention Key: the input server now refuses
  `take_focus` to every caller but the compositor, whose row holds a call right
  on `endpoint.input` with a kernel-stamped badge, until the compositor has drawn
  the trusted-path banner (and the "why was this refused" panel, read from the
  decision server) and taken the focus itself. This closes the accepted limit of
  the input server. The toolbox's `window` is a client.
  ([Documentation/services.md](Documentation/services.md))
- virtio-sound (Kconfig `DRV_VIRTIO_SND`): the virtio 1.2 sound device on
  virtio-mmio and PCI (jack, PCM and channel-map queries, SET_PARAMS, prepare,
  start, stop, release; transmit and receive queues over a pinned arena;
  completions by interrupt), served by the kernel's `Sound` interface on
  `sound.0`. A client opens a stream on two period queues and an arena, posts
  periods and drains; a capture stream also needs the `mic` effect. The toolbox's
  `beep [MS]` plays a tone through it. `SYS_MO_CREATE` accepts the kind
  `SHM_KIND_CONTIG` from ring 3. ([Documentation/drivers.md](Documentation/drivers.md))
- Console login (`CONSOLE_LOGIN`, on by default for the native shell outside
  `DEV_RELAXED_ACCESS`). The terminal server's secure-attention
  key (Ctrl+Alt+Del, or `^]` on a serial line) ends the session and runs a login prompt that
  no other program can read; the credential is checked by the kernel's new `login` op of
  `keys` against the user's `[login.NAME]` row (a verifier made from the board's root, not a
  password hash); success arms a one-shot grant that the login service (`LOGIND.ELF`) spends
  with `SPAWN_F_USER` to start the shell in a Domain subtree owned by the user
  (`owner_root`, inherited down the subtree).
  Every attempt is a `login` decision record, durable whatever the verdict.
  With nobody enrolled, `CONSOLE_FIRST_USER` keeps the console locked and
  allows first-user enrollment with the device's code. It defaults to on
  above General when console login is enabled.
- SpacemiT K1 GPIO and PWM: the `k1` build no longer refuses to compile for
  them. `spacemit,k1-gpio` (four banks of 32 pins, a level write is one store
  to a set or clear register) and `spacemit,k1-pwm` (one controller per channel,
  the channel being the hardware PWM number) bind from the device tree. The
  K1's PDMA is not driven (nothing takes a DMA channel). A K1 development
  type-check takes `k1.config` plus `CONFIG_BUILD_TYPE_DEV=y`
  ([Documentation/drivers.md](Documentation/drivers.md)).
- The input server (Kconfig `INPUTD`, `INPUTD.ELF`, the `Input` interface): the
  input drivers' events are delivered only to the task that holds the focus.
  Focus is a warrant: `take_focus` lends a capability on the server's endpoint
  (call right only, badge only the server names) and a ring of the holder's own
  events; the next grant revokes the warrant and closes the ring. Ctrl+Alt+Delete
  is never delivered: it takes the focus away and is counted on a read-only
  trusted-path page. The terminal server keeps the console. `input watch`,
  `input status` and `input sak` (toolbox) are its first clients.
- Whole-system update over the network: `pkg fetch-update`
  (`Packages::fetch_update`) has the installer get an AZUM bundle from the
  source `/fat/PKG/SOURCE.CFG` names (HTTPS, or TFTP in a development build)
  and stage it into the inactive slot as `pkg update FILE` does. The signed
  manifest and the part hashes decide, never the connection.
- FAT32 files in subdirectories: create, write, unlink, truncate and rename
  work below the root (a FAT32 key is the canonical path; a file renames across
  directories in one journal record). `/fat/PKG/SYS_B/KERN.BIN`, the installer's
  journal and the shell's `echo > /fat/D1/A.TXT` used to fail. The installer no
  longer takes `.` and `..` of a listing for entries, and `pkg` can hold a file
  up to `PKG_MAX_KB` (its frame budget refused anything past ~30 KiB).
- Development package source: in a development build (Kconfig `PKG_FETCH_TFTP`,
  `BUILD_TYPE_DEV` only) `pkg fetch` can read a signed package from the
  development host's TFTP server instead of a pinned HTTPS one
  ([Documentation/services.md](Documentation/services.md)). The installer
  verifies it exactly as a package on the disk. The kernel's own boot-time
  TFTP smoke is gone: the client now runs in `pkgd`, in ring 3.
  Installing a package needs the package volume (Kconfig `PKG_VOLUME`).
- Kernel image randomization on aarch64, riscv64 and x86_64 (Kconfig `KASLR`
  n/probe/require; [Documentation/security.md](Documentation/security.md)),
  with allocator hardening (`SLAB_HARDENED`, `ALLOC_RANDOM`), set-once hooks in
  `.data.ro_after_init` sealed read-only after boot, a holder-table reference
  count for memory objects, nospec on io_ring ids, and stricter ARP, IGMP,
  DHCP, DNS, NTP and Neighbour Discovery parsers.
- aarch64: the EL2 trampoline writes `HCRX_EL2` whole on every core with
  FEAT_HCX (0, plus `TCR2En` on a core with FEAT_TCR2, but under the
  hypervisor stub), not only in `A64_POE` builds, so `GCSEn` is 0 and no guarded control stack is on at EL1
  or EL0. `A64_GCS` now defaults to `n`; it is still probed and reported only,
  because a kernel GCS needs the kernel's mappings on FEAT_S1PIE first
  ([Documentation/security.md](Documentation/security.md), "Control-flow
  integrity").
- aarch64 stage-1 indirect permissions (Kconfig `A64_S1PIE` n/probe/require,
  default `n`, not with `HV` or `HYP_MONITOR`): a writable leaf also carries
  DBM, so its UXN/PXN/DBM/AP[1] index alone says what it grants; `PIR_EL1` and
  `PIRE0_EL1` give the eight indices the page-table code produces their direct
  meaning (overlays applied) and nothing to the rest but the kernel GCS page
  (`vmm::map_gcs`, `Mmu::pte_make_gcs_leaf`), the step a kernel guarded control
  stack waits for. `TCR2_EL1` is one composed value (POE and PIE) on every CPU
  path, and the EL2 trampoline grants it and both registers
  ([Documentation/security.md](Documentation/security.md), "Control-flow
  integrity").
- aarch64: `TCR2_EL1` is zeroed before the MMU comes up on every entry path
  (the boot CPU, each secondary and each resumed PE) wherever FEAT_TCR2 is
  implemented, in every build but the split monitor's and the hypervisor
  stub's, as Linux's `__cpu_setup` does: its UNKNOWN reset PIE or POE bits no
  longer apply to the boot identity map, which closes that exposure for
  `A64_POE` too when the kernel enters at EL1.
- Initial import of the tree.
  - **Kernel:** `kernel/` (boot sequence, trap entry and boot hooks for
    riscv64, aarch64 and x86_64, kernel tasks, panic handler) over the core
    crates in `crates/core/`: the ABI (`abi`), the architecture API and one
    implementation per ISA (`arch/api`, `arch/riscv`, `arch/aarch64`,
    `arch/x86_64`), the scheduler (`sched`), memory management (`mm`), IPC and
    capabilities (`ipc`), the system-call layer (`syscall`), the capability
    topology (`topology`), signed packages (`pkg`), the interface definition
    language (`idl`, `idl-macros`, `devif`), the introspection tree
    (`inspect`), the actuation authority (`actuation`), decision records
    (`decision`), the tracer (`trace`), the in-kernel test registry (`ktest`),
    OTA and secure boot (`ota`, `crypto`) and the hypervisor core (`hv`).
  - **Drivers, storage and network:** one crate per driver class under
    `crates/drivers/`; `crates/fs` (VFS, FAT32, tmpfs, azvol, page cache,
    crash log); `crates/net/` (the TCP/IP stack, an EtherCAT master, a TFTP
    client).
  - **User space:** ring-3 services, drivers, libraries and test programs under
    `userspace/`; the native `std` SDK (`sdk/`); the optional Linux personality
    (`crates/core/linux-abi`, `crates/core/syscall/src/linux.rs`,
    `userspace/lib/linux_rt`); Linux driver glue (`crates/drivers/lx/`).
  - **Other kernels and domains:** AzOS-micro for parts without an MMU
    (`micro/`); the robot domain (`crates/domains/robot/`).
  - **Build and tests:** the Kconfig tree, presets and defconfigs (`Kconfig`,
    `config/`), the Makefile split under `mk/`, build, check and signing tools
    (`tools/`), host test crates (`tests/host/`), fuzz targets (`tests/fuzz/`)
    and TLA+ models (`formal/`).
