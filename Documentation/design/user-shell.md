# The user shell

The interactive shell of AzOS is an ordinary ring-3 program. It holds almost
no authority of its own: **a command runs with the authority of the topology
row of the image that executes it**, never with the shell's. This note
describes how the shell is built, what the kernel provides to make it
possible, and what happens when it is not there.

Source: `userspace/services/sh/src/main.rs`, `crates/core/abi/src/ushell.rs`,
`crates/core/syscall/src/ushell.rs`.

## 1. What runs

A shell session is a handful of cooperating images. None of them is the
kernel, and each one's row is its whole authority.

| Image | Role | Authority (default topology) |
|---|---|---|
| `TERMD.ELF` | The terminal server. Owns console input, runs the line discipline (editing, echo, history, type-ahead) and serves the `Terminal` object. It is the *console program*. | Serves `endpoint.term`; claims console input; maps the kernel's input event ring (`input.events`, with a keyboard or mouse driver) and console screen (`console.screen`, with `FB_CONSOLE`); with the login service, the call right on `endpoint.login`. |
| `NAMESD.ELF` | The name server. Lends the shell an attenuated capability on `endpoint.term`. | Serves `endpoint.names`; may lend `endpoint.term`. |
| `SH.ELF` | The shell: parses a line, starts programs, owns the job table and builtins. | The right to start a fixed list of images, the `/fat` tree and its scratch `/tmp/SH`, a read-only root directory. No hardware. |
| `COREUTIL.ELF` | One multicall image for the basic utilities (section 8): the file and text tools. | `/fat` and its own scratch `/tmp/COREUTIL` read-write (the scratch alone under the lockdown; never the USB stick) and the read-only root directory they are opened beneath. No endpoint, no region, no task view. |
| `TOOLBOX.ELF` | One multicall image for the system and device tools. | Read-only root directory (no write tree), the task view, the introspection regions (Kconfig `INSPECT`), `READ` on `net` and `clock`, the audio server's endpoint or `sound.0`, the call rights on the input server and the compositor where their rows exist, and `imports = ["vmctl"]` where the monitor's row exists. |
| `POWER.ELF`, `FLIGHT.ELF`, `BEHAVIOR.ELF`, `CONFIG.ELF`, `OTA.ELF` | One image per privileged family. | Their own family endpoint with read and write rights (`POWER.ELF` also reads one sensor endpoint and calls the `DevicePower` endpoints of the devices it manages). |
| `LOGIND.ELF` (Kconfig `CONSOLE_LOGIN`) | The login service (section 13). | Serves `endpoint.login`; the `login` op of `keys`; the right to start `SH.ELF`; the `inspect.logins` view. |
| `TRACECTL.ELF`, `WHY.ELF`, optional `AZPKG.ELF` | Tracer reader, decision query, package tool. | Their own rows. |

Beside the session sits the **recovery console**: a small kernel task that
takes the UART only when no user shell can (section 9).

The shell does not read the console. It is a client of the `Terminal`
interface: it asks the terminal server for a line, or for typed events while a
job runs. The kernel hands the owner of console input raw bytes and never
echoes, edits or interprets them.

Source: `crates/core/topology/src/builder.rs` (`SH_CAPS`, `TERMD_CAPS`,
`NAMESD_CAPS`, `POWER_CAPS`, `FAMILY_PERMS`, `TASK_SH_IMAGE`,
`TASK_TERMD_IMAGE`), `userspace/services/termd/src/main.rs`,
`userspace/lib/term/src/lib.rs`.

## 2. Principles

1. **The shell holds no hardware authority.** A command's capabilities are
   those its own row names. The shell cannot lend what it does not hold, so it
   cannot be a confused deputy for a tool.
2. **The kernel stays raw.** It provides bytes, a way to start a program, a
   wait, a byte ring in shared memory and a stop request. Line editing,
   history, quoting, redirection and job tracking are user code.
3. **Authority follows the bytes.** `SYS_SPAWN_EX` binds a program to its
   seccomp profile and its row by the SHA-256 of the file, not by the path that
   was typed. A renamed or copied binary gains nothing.
4. **No inherited authority.** A child gets its row's capabilities, the
   handles in the caller's move list, a counted argument tail and a
   working directory. Not the parent's filter, its capabilities or its
   descriptors.
5. **One mechanism per need.** For a native program, duplicating descriptors,
   the shell’s directory selection and terminal size are user-space
   state; the kernel has no `dup`, no per-task path and no process groups. (A
   child under the in-kernel Linux personality has its descriptors and working
   directory kept by that personality instead.)

Source: `crates/core/syscall/src/ushell.rs` (`sys_spawn_ex`),
`crates/core/libsys/src/pure.rs` (`stream_of`: what a lent role leads to),
`userspace/services/sh/src/main.rs`.

## 3. Starting a program: `SYS_SPAWN_EX`

`SYS_SPAWN_EX` (syscall number 5) takes a launch grant's handle (`a0`), an
optional request block (`a1`) and the path of the bytes (`a2`). With no block
it starts the image with its row's capabilities, class, priority and memory
budget. A caller needs three things: its seccomp profile lists the call, the
file's digest resolves to an image profile, and the handle names a launch
grant (section 4) on that image. The path only says where the bytes are. The image also needs a topology row;
without one the call is refused with `Denied`.

### 3.1 The request block

`SpawnReq` 3.1 is a 64-byte little-endian `repr(C)` prefix, followed by
`nmoves` consecutive 32-byte `Move` entries, the NUL-separated argument bytes,
and opaque personality bytes. The header's `size` covers all three tails.

| Field | Meaning |
|---|---|
| `version` | `SPAWN_REQ_VERSION` with the total request size |
| `flags` | `SPAWN_F_DIE_WITH_PARENT` (1), `SPAWN_F_CONSOLE_IN` (4), `SPAWN_F_USER` (8), `SPAWN_F_DOMAIN_CAP` (16), `SPAWN_F_DOMAIN_LEND` (32, with 16: section 4) |
| `domain_cap` | Zero on entry, the caller's child Domain handle on success when requested |
| `argc`, `argv_bytes` | Count and byte length of NUL-separated arguments |
| `pers_bytes` | Length of personality data (zero for a native command) |
| `nmoves` | Count of move entries, bounded by `SPAWN_MOVES_MAX` |

The kernel bounds the header and copies one contiguous request, then checks
its shape and capabilities. `SPAWN_ARGS_MAX` bounds the combined byte tails.

### 3.2 The lend list

The lend list is what replaces `dup2` for a child: nothing in it is a
descriptor number. An entry names the **role** the child reads the handle by
(`Role`: `In`, `Out`, `Log`, `Console`, `Dir`, `Grant(n)` for n below 32), the
`shape` of what flows through it (`Bytes`, or `Records` for a record ring),
a `handle` the caller holds, the `perms` the child gets, an expiry ceiling and,
for a file, the byte `at` where the child begins (where the spawner stood).
The kernel checks that only a file has one, moves the open file there before the
child runs, and tells the child in its `RoleEntry`. One file lent as two roles
has one offset. It grants nothing: the handle reaches every byte anyway. `MOVE_F_SAME_RIGHTS`
keeps the caller’s rights. Three kinds of entry are accepted:

- A **file descriptor** (`Cap<File>`, not a directory tree). It is **moved**:
  the caller needs `TRANSFER` on it, the caller's handle goes stale, and the
  descriptor's owner is re-stamped to the child, whose exit closes it.
- A **pipe region** (`Cap<Shm>`, section 5). It is **shared**: the child gets a
  derived copy, the caller keeps its handle and mapping, and the caller needs
  `DUP` and `TRANSFER`. Lent as `In` it is the child's read end; as any other
  role, its write end (`Role::reads`): the kernel counts the ends by that rule
  and `libsys` adopts the region by it.
- The **console** (`Role::Console`, `Move::console()`): no handle, no rights.
  The child's `Out` and `Log` go to the console where no handle took the role;
  a spawner withholds the console by leaving the entry out.

A **directory** (`Role::Dir`, Kconfig `FS_SUBDIR_CAPS`) is a `Cap<Dir>` the
spawner minted with `NODE_SUBDIR` for a strict subdirectory of one it holds,
or for `/` itself (the name `.`), which only a spawner whose row grants `/`
mints, to look in and lend, and lends to look in only: the root goes to one
child, which can neither change a file through it nor lend it on.
It is **lent** by the kernel (a directory is
never sent in a message, only lent here): the child gets a child of the spawner's handle, with the classes
the entry names (`Move::with_dir_rights`), each of which the handle has. The spawner keeps
its handle. A revoke of it takes this loan back, with the files opened through it, and no
other launch's; a close leaves the loan, under what the handle was made from. The handle was
minted with `LEND`, which the spawner's own directory has to have; the child may lend it on only
if `LEND` is among the classes it is given. A directory a topology row granted is
not lent (`CapPerms`): the spawner mints a directory from it first. The mint
takes a right the named directory lacks from another tree of the spawner's row
that covers the name, so a child can be given a whole tree of its spawner, and
never more than its spawner holds. A Domain names at
most `FS_SUBDIR_CAPS_PER_DOMAIN` handles on minted directories at once; the next mint is
`TableFull` until it closes one. It goes only into a
row that says `receives_dir = true` (CAPS.TOML; any other row, or no
row, is `Denied`). The child reads it from its startup block
(`fs::startup_dir`), and `fs::root()` is that directory: the child's absolute
names are beneath it. A child lent none holds none and keeps its row's root.
The shell's `jail [-w] DIR command` mints `DIR` with `READ` (and `WRITE` with
`-w`) and lends it. A selected non-root directory becomes the command’s
root, so operands are named relative to that directory. A program whose
row does not accept a directory must be launched from the shell root. `azpkg` is
lent no folder: the shell opens the file that `admit`, `install` or `update` names,
relative to its own folder, and lends it that file, so it starts from anywhere and
reads nothing else outside `/fat`. The shell
lends write on `/fat` and on its scratch only. It keeps its own handle while the
job runs, and `take %JOB` revokes it: the job goes on without the folder and
without the files it opened there.

`limit --mem SIZE command` (SIZE in bytes, or with `K`, `M` or `G`) holds the
command's Domain to SIZE of memory, rounded up to whole pages: the spawn request
carries it (`SpawnReq::page_limit`), the kernel holds the command's Domain to it
before its first instruction, and a request past the limit is refused. The
kernel refuses a limit above the one the command's row already has, and the
command does not start. It comes before `jail`: `limit --mem 1M jail DIR command`.

A lent directory limits what the names a program is given can reach. The program
keeps the trees its own row grants and can look for them, so what limits a
program that does not keep to its root is its row.

An endpoint entry (`MOVE_KIND_ENDPOINT`) hands a badged call right under a
role (the shell lends a job its terminal as `In`), moved only into a row that
receives the endpoint, or skipped when offered (`MOVE_F_OFFER`).

Anything else is `CapKind`. Rights may be kept or lowered, never raised
(`CapPerms`). One handle lent as two roles (`> f 2>&1`: `Out` and `Log`) is
moved once. A role named twice, a console entry with a handle, or any other
role without one is `Invalid`. A stale handle is `CapStale`. All entries
are validated before the first one moves. If a later step fails, what already
moved is returned to the caller and the child is not released.

### 3.3 The startup block

Before the child runs, the kernel writes a startup region and passes its
address in the **second argument register** (`a1` on riscv64, `x1` on aarch64,
`rsi` on x86_64). The 64-byte `StartupBlock` 3.0 prefix has magic `KSB3`,
counted roles, argument and personality tails and the vDSO address. The
roles are 24-byte `RoleEntry` values indexed by role word. A console role
carries no handle. `azos_libsys::startup_init` reads the complete region
before adopting pipe ends, and ends the program with `EXIT_STARTUP_REFUSED`
when it cannot. `argc`/`arg` and `roles::role` read that state;
`fs::here` starts at the designated directory root.

### 3.4 Roles in user space

A native program asks `azos_libsys::roles::role(Role)` for what it was lent:
the console, a pipe end (`PipeEnd`, mapped before `main`) or a handle, with its shape.
Nothing is numbered. The Linux personality alone turns roles into
descriptors (`azos_linux_abi::startup::fd_of`: `In` 0, `Out` 1, `Log` 2, `Grant(n)` 3 + n;
`azos_linux_abi::startup::fds_from_roles` gives 1 and 2 the console where it
was lent and no handle took the role, and 0 the console when input was
lent), in the in-kernel personality and the ring-3 runtime.
`libsys` keeps no descriptor table. Without a
startup block (a program the kernel starts with no request) the console alone
is lent: `roles::write` takes `Out` and `Log` to it in `libsys` and in `stdrt`
(`start::role`) alike.

### 3.5 Flags

- `SPAWN_F_DIE_WITH_PARENT`: when the spawner exits, the kernel force-stops the
  child (`PARENT_ENDED`) by the path `SYS_STOP` takes. The shell sets it on every
  job, so a shell that dies leaves no orphan writing under the next prompt.
- `SPAWN_F_CONSOLE_IN`: for a Linux-personality child only. The console's input
  owner (or a client of the owner, over a call capability on an endpoint the
  owner serves) lends console input to the child for the child's life; the
  owner reads none of it meanwhile, and `^C` becomes `SIGINT` for the child. A
  native child has no console read and the flag changes nothing for it.

- `SPAWN_F_USER`: the child is the session of the user the caller just logged
  in (console login, section 13). The caller must hold the one-shot login grant
  that the `keys` interface's `login` op armed for it when it admitted a
  credential; the spawn spends it, and the child's Domain (and every Domain
  beneath it) is owned by the user's root (`owner_root`, the opaque account id of
  the user's `[login.NAME]` row). Without a live grant
  the spawn is refused with `Denied` and nothing starts.

Source: `crates/core/abi/src/ushell.rs` (`SpawnReq`, `Move`, `Role`, `Shape`,
`StartupBlock`, `RoleEntry`, `role_entry`, `layout_startup`, `SPAWN_F_*`),
`crates/core/linux-abi/src/startup.rs`, `crates/core/abi/src/syscall_nr.rs`
(`SYS_SPAWN_EX`), `crates/core/syscall/src/ushell.rs`
(`sys_spawn_ex`, `console_lender`), `crates/core/libsys/src/lib.rs`
(`startup_init`, `argc`, `arg`), `crates/core/libsys/src/roles.rs`,
`crates/core/libsys-macros/src/lib.rs`,
`crates/core/sched/src/scheduler/lifecycle.rs` (`set_die_with_parent`,
`stop_die_with_parent_children`).

## 4. Launch grants

A launch grant is a `Cap<Launch>` (`ty::LAUNCH`, a class of the `Node` kind):
the right, with `EXEC`, to start one image or every image of one signed
package. It is seeded from a `node` row whose permission is `x` (`EXEC`) and
whose target is an image name or `pkg.` and the 64 lower-case hex digits of a
package id (`azos_pkg`'s `Package::id`); the parser refuses any other target
and any other permission:

```toml
caps = [ { kind = "node", target = "TOOLBOX.ELF", perm = "x" },
         { kind = "node", target = "pkg.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", perm = "x" } ]
```

With `transfer = true` the grant also carries `DUP`: its holder may lend the Domain
handle of the child it starts. It never carries `TRANSFER`, so the grant itself
stays with the task the topology gave it to. The handle a
spawn returns is `READ | WRITE`. `SPAWN_F_DOMAIN_LEND` asks for one that can be lent;
for a child of another row than the caller's the spawn is `Denied` unless the grant
it names carries `DUP`, because that child may hold more than its parent.

A spawn names the grant it exercises: `SYS_SPAWN_EX` takes its handle, which
a program finds with `SYS_CAP_INFO` `CAP_INFO_LAUNCH` by the target's name
(`libsys::caps::launch`, or `domain::launch_for` with the file's name; the file of
a program that shares another's row in a package finds the grant on that row); a word
that is no `Cap<Launch>` with `EXEC` is refused with its typed status
(`CapStale`, `CapKind`, `CapPerms`) before anything is read. The kernel then
resolves the file's digest to an image name, and for an image of an applied
package to the package's id, and checks the grant the handle names is on the
image or on the package (`exec_grant::decide`); a grant on another image is
`Denied`, whatever else the caller holds. The Linux `execve`, whose ABI has
no handle, names the grant its task holds on the image (`held_grant`) and
takes the same decision; the ring-3 runtime's goes through `SYS_SPAWN_EX`. The check is against
what the bytes are, not what the path says. A refusal is `Denied` and is logged as a refused spawn
with a distinct action code. Admitted or refused, the exec is one `exec-grant`
decision record (a refusal is no `cap-denial` record as well): the digest prefix, the basis (an image grant, a package
grant, the caller's own row; no grant, bytes bound to no image, a native row,
no topology row) and the site. A shell that starts many programs of one
package (a multi-call set) holds one grant, not one per program. The packages
the grants held at once can name are `LAUNCH_PACKAGES_MAX`, apart from the
image names (`LAUNCH_NAMES_MAX`). When the last grant on a target ends, the
next target can take its place; a grant that finds no place is not made and
leaves a `cap-denial` record.

The grant is the lockdown mechanism (section 9). The default row of the shell
lists the tool images; a production topology can omit the privileged ones, so
typing `/fat/POWER.ELF` is refused at the call, not merely absent from the
search path.

Source: `crates/core/ipc/src/launch_cap.rs` (`launch_resource`,
`launch_resource_of`), `crates/core/abi/src/cap.rs` (`ty::LAUNCH`),
`crates/core/syscall/src/ushell.rs` (`SPAWN_REFUSED_ACTION_NO_LAUNCH`),
`crates/core/syscall/src/exec_grant.rs`,
`crates/core/topology/src/parser.rs` (the `node` row), `crates/core/topology/src/builder.rs`.

## 5. Pipes

A pipe is **a byte ring inside a `Cap<Shm>` region**, not a kernel object. The
ring is a single-producer single-consumer stream with a header of end counts
and sleep events, and the futex is the doorbell. Reading and writing is a
memory copy; the kernel is entered only to create and map the region, to sleep
and wake, and to give an end up.

- The reader and writer **end counts belong to the kernel**. A creation holds
  both; a spawn move list counts the child's ends in the same step that shares
  the region; a process gives an end up with `MEMOBJ_END_DROP`; a process that
  dies has whatever it still holds given up. Programs only read the counts, so
  a program killed at any instruction cannot leave a count behind.
- In a move list the **read end goes to child fd 0 and the write end to any
  other fd**. A received region carries no role; its position says which end it
  is.
- End of file is "no writer left and the ring is empty". A write with no reader
  left reports the broken pipe: a native program sees `BrokenPipe`, and the Linux
  runtime raises `SIGPIPE` itself.
- A write of at most `PIPE_BUF` bytes goes in whole or not at all; a larger
  write may interleave with other writers.
- The writers take a lock word around the head and the readers one around the
  tail, so several holders of one end are safe. The lock word records the
  owner's Domain so the kernel can open a lock a dying holder owned.
- A process holds at most eight pipe regions (`MAX_PIPES`). A program names an end
  by a `PipeEnd`, a type of its own that is no handle and no integer. The Linux runtime,
  which keeps every descriptor as an integer, keeps its word, whose
  kind field is zero so it is never a capability; `file_read_typed`, `file_write_typed`
  and `close_typed` of `azos_posix_compat` tell the two apart.

A pipeline of up to four stages makes one region between each pair, shares the
write end with the producer at one of its fds and the read end with the
consumer at fd 0, and closes its own ends once the stages are running, so a
writer end kept by the shell cannot hold the next stage's input open.

Source: `crates/core/bytepipe/src/lib.rs`, `crates/core/libsys/src/pipe.rs`
(`MAX_PIPES`), `crates/core/abi/src/invoke.rs` (`MEMOBJ_END_DROP`,
`SHM_END_READ`, `SHM_END_WRITE`), `crates/core/mm/src/memobj.rs`,
`userspace/services/sh/src/main.rs` (`run_pipeline`).

## 6. The console and the terminal server

**One reader at a time.** The UART fills one receive ring, and two readers of
one ring steal bytes from each other, so input has exactly one owner. The first
console wait with a non-empty buffer claims it; a second claimant gets `Busy`;
the owner's exit releases it. The recovery console claims the same owner slot
as a kernel marker before its first read. The terminal server claims input at
start with a zero-timeout wait, so bytes typed early are kept, not lost.

**The console wait** is an op of the console capability (`LOG_CONSOLE_WAIT`),
which every task is seeded with and which an image's profile includes or not.
Only `TERMD.ELF` lists it. It returns the bytes read, 0 on timeout, `Interrupted` on
a stop request or a child's exit notice, and `Busy` when another task owns
input. It parks on the receive interrupt where one is wired and otherwise polls
every 20 ms inside the call, so ring 3 never polls.

**The `Terminal` object** is an IDL interface served over `endpoint.term`. The
shell is its one client. State is set by typed operations (size, raw or cooked
mode, echo, prompt, foreground job); input is a stream of typed events:

| Event | Meaning |
|---|---|
| `Line` | A completed line (up to 255 bytes; the first 48 inline, the rest by `line_chunk`). |
| `Bytes` | Raw bytes, in raw mode. |
| `Interrupt` | The interrupt key, tagged with the foreground job it was addressed to. |
| `Eof` | `^D` on an empty line. |
| `Timeout` | Nothing arrived within the timeout. |

The line discipline lives in the server: printable insert, backspace and
Delete (`^D` on a non-empty line), `^A`/`^E` and Home/End, left and right (and
`^B`/`^F`), `^U`, `^W`, `^K` (kill to the end), up and down (and `^P`/`^N`)
through a 32-line history, `^L` redraw. A focus rule keeps a running job's typing out of
the shell: while a job holds the focus the server delivers only interrupts and
holds other bytes (256 of them) as type-ahead for the next line. The key `^C`
is an event, in both modes for the client and in cooked mode for a job (in raw
mode a job gets the byte); **nothing is signalled**, the client decides what an
interrupt means. A client's output does not pass through the server. Console
output has many writers (the kernel, the tools the shell starts and the shell),
so each writes the console directly with the console's write op, at most 4096
bytes per call.

**Getting the capability.** The shell's row holds no grant on `endpoint.term`.
It lists the name in `imports`, the kernel gives the row the call right on
`endpoint.names` stamped with the row's identity, and the name server lends a
derived call-only capability when asked. A name is never authority: the row
lists what it may ask for. The lend is a lease with a deadline; the shell's
transport asks again when a call is refused for a lapsed capability.

**A job's own terminal.** The first stage of a foreground job with no input
redirection is offered a terminal of its own as fd 0. The shell asks the server
to lend one (`lend_job`): the server derives a call right badged with the job's
id from a call right of its own on `endpoint.term` (its serving right is not
transferable) and lends the shell a copy with the call right and `TRANSFER`. The shell gives the job the focus and passes the copy
in the spawn's move list as an offered endpoint entry (`MOVE_KIND_ENDPOINT |
MOVE_F_OFFER`); the kernel moves it, with the call right alone and the badge kept,
only into a row that says `receives = ["term"]`, and starts any other program with
fd 0 closed, as before. While the job has the focus the server answers that badge
for `size`, `set_mode`, `set_echo`, `read_event` and `line_chunk`, and nothing
else: the job reads what is typed (lines in cooked mode, bytes in raw mode; its
lines stay out of the shell's history, its line editing recalls none of it, and
it reads nothing the shell read before the lend) and the interrupt key remains
the shell's while the terminal is cooked; once the job sets raw mode, `^C` is the
byte 3 of its input (kibi binds it) and the way back from a stuck raw job is the
secure attention key. One `read_event` of a job waits at most 50 ms in the server
(`JOB_WAIT_MAX_MS`), whatever it asks, so a job never holds the server's one
accept loop.
When the shell takes the focus back (`set_foreground(0)` when the job ends, or a
`^C` that stops it) the server revokes the badge wherever it sits and puts back the
shell's mode and echo, so a program that dies in raw mode leaves a cooked terminal.
The std runtime reads fd 0 through this capability (`azos_stdrt::terminal`), and
`std::os::azos::terminal` gives a program raw mode and the size (kibi uses both).

**Terminal size** comes from the server (`size`, default 80 by 24), queried
by programs holding the terminal call right.

**Keys and the mouse.** Keys with no console byte (arrows, Home/End, Page
Up/Down, Insert/Delete, F1-F12, with their modifiers) and mouse events arrive
from the PS/2 and virtio-input drivers on the kernel's input event ring, which
the server maps (`MemObj input.events`). It turns keys into the xterm CSI/SS3
sequences the editor and a raw-mode client read. With a framebuffer console it
also maps the screen region (`MemObj console.screen`) and, as gpm does on a
Linux console, gives the mouse a pointer cell, selection (drag, double click
for a word, triple click for a row), paste with the middle button and
scrollback with the wheel; a program that asked for mouse reporting
(`ESC [ ? 1000 h`, `1002 h`, `1003 h`) gets X10 or SGR reports instead. The
console wait serves both the typed bytes and the ring; no timer polls it.

The Linux personality's terminal (`/dev/ptmx`, termios) is not mapped onto this
object. A foreground Linux job reads the console through the kernel's own
discipline while the owner lends it input (section 3.5).

Source: `crates/drivers/console/src/console_rx.rs` (`RxOwner`),
`crates/core/syscall/src/ushell.rs` (`sys_console_wait`),
`crates/core/abi/src/invoke.rs` (`LOG_CONSOLE_WRITE`, `LOG_CONSOLE_WAIT`),
`userspace/lib/term/src/lib.rs`, `userspace/services/termd/src/disc.rs`,
`userspace/services/termd/src/edit.rs`, `userspace/services/termd/src/{input,keys,mouse}.rs`,
`userspace/lib/names/src/lib.rs`,
`userspace/services/namesd`, `crates/core/topology/src/builder.rs` (`SH_IMPORTS`).

## 7. Stopping a job: `SYS_STOP`

`SYS_STOP` (syscall number 9) takes the job's Domain handle (`ty::DOMAIN`, with
`WRITE`, the one its spawn returned), a *how* (`KILL_REQUEST` or `KILL_FORCE`), a
reason (`StopReason`: the shell's is `OPERATOR`) and a flags word (`KILL_SUBTREE`).

- **Authority is the handle.** Holding it with `WRITE` is the whole right to stop
  the Domain; no ancestry is asked. A word that is no handle answers
  `CapStale`, and a reason outside the native table `Invalid`. A task the shell
  did not start is out of its reach because the shell holds no handle to it.
- **The reason is recorded** in each target's stop record, and a forced stop
  ends the target with it.
- **A request** sets a stop flag in the task and wakes any interruptible wait,
  which returns `Interrupted`. A program that blocks in a read, wait or sleep sees it
  with no setup; one that computes without ever blocking does not, and relies on
  force after a grace period.
- **Force** marks the task to terminate and also wakes every wait it has. The
  end happens at the target's next return to user mode, or at that wake, by the
  same path a user-mode fault takes, with the forced stop's exit. It is never
  applied inside a syscall: console output holds a line lock, and a task ended
  while holding it would leave the console wedged.
- `KILL_SUBTREE` applies to the target and to every Domain started beneath it,
  whatever parent each hangs under now, also once the target ended: the same
  line of ancestors `WAIT_SUBTREE` looks at, which keeps a bounded number.
  The call returns how many tasks were signalled.

The shell uses it for `^C`: it asks, remembers the time, forces after a grace of
300 ms or a second `^C`. Together with
`SPAWN_F_DIE_WITH_PARENT` this means a crashed shell leaves no runaway job.

The shell waits on each stage by the stage's `Cap<Domain>` (`DOMAIN_WAIT` on
the handle), without blocking, and on nothing else. It is no subreaper: a job is
the Domains its spawns handed over, and it ends when each of them has. `DOMAIN_WAIT`
as the shell calls it tells the end of the Domain it names, not of the Domains
beneath it (`WAIT_SUBTREE` does, for a caller that wants all of a job over), so a process
that outlives its stage is no longer the shell's child: `kill` still reaches it
through the stage's handle (`KILL_SUBTREE`), and only a `WAIT_SUBTREE` wait hears its end. A blocked call to the terminal server does not wake when a
child exits either, so the shell asks the server for events with a timeout that
starts at 1 ms and doubles to 32 ms while a foreground job runs, and looks at its
jobs between calls.

Source: `crates/core/abi/src/syscall_nr.rs` (`SYS_STOP`),
`crates/core/abi/src/ushell.rs` (`KILL_*`, `StopReason`), `crates/core/syscall/src/domain_cap.rs`
(`sys_stop`), `crates/core/abi/src/invoke.rs` (`DOMAIN_WAIT`),
`userspace/services/sh/src/main.rs` (`wait_job_inline`),
`userspace/services/sh/src/jobs.rs` (`Job`).

## 8. Names, syntax and builtins

**Grammar.** One pipeline per line:

```text
line     := pipeline [ '&' ] [ '#' comment ]
pipeline := command { '|' command }
command  := { word | redirect }
redirect := '<' word | '>' word | '>>' word | '2>' word | '2>>' word | '2>&1'
```

Single quotes quote everything; inside double quotes `\"`, `\\` and `\$` escape
and `$?` expands to the previous status. Other variable names expand to nothing.
`;`, `&&`, `||`, `$(` and backquotes are refused, not guessed at. The limits are four
stages per pipeline, sixteen words per command and 1024 bytes of expanded words
per line.

**Resolution order.** A builtin (a name in the shell); then an *applet* (a name
compiled into the shell's tables: it runs in `TOOLBOX.ELF`, `COREUTIL.ELF` or the images from uutils); then each
fixed image directory `/fat` as `<DIR>/<NAME>.ELF`. A builtin that is
not also an applet cannot run in a pipeline or in the background; a name that
is both (`echo`, `cat`, `ls`) is a builtin as a single foreground command and
the applet in a pipeline.

**8.3 names.** The volume is FAT32 with 8.3 names, upper-cased: a command name
of more than eight characters before `.ELF` is refused with a message that
names the limit. Lookup is by file name; the child runs under the profile and
row of the file's *bytes*, so a copied binary does not gain authority. Inside
the multicall image an applet is chosen by `argv[0]`; the authority is the
image's row whatever `argv[0]` says.

**Builtins:** `help echo cd pwd exit jobs wait kill take history
true false ls cat uptime type`.

**Applets of `TOOLBOX.ELF`:** `args beep clock echo fsck hold host input inspect log ls
ntp ps sleep spin sensors swapoff swapon vm wc window yes`. **Applets of `COREUTIL.ELF`:** the basic
utilities below. **From uutils:** `basename cat dirname false pwd true`, an image each or
`UUTILS.ELF` for all (Kconfig `UUTILS_EACH`, `UUTILS_ONE`). Only `cat` is lent the folder;
`pwd` in a pipeline is answered by the shell, the one who knows where the folder is. The authority to change files is not the authority to look at the
system, so they are two images with two rows. `mkdir` and `rm` are applets, not
builtins, so `-p` and `-r` work in a single command as in a pipeline.

### Basic utilities

The familiar file and text tools, written once in Rust over a
`Host` trait (`userspace/lib/coreutils`; `COREUTIL.ELF` implements it on handles
beneath its root `Cap<Dir>`, the host tests on an in-memory tree). Names are the
familiar ones and only the common flags exist; any other flag is a usage error
(status 2). One argument parser serves them all: bundled short flags (`-rf`),
`-n5` or `-n 5`, `-NUM` for `head` and `tail`, operands in any position, `--`.
The shell does no globbing and takes 16 words per command: name files with
`find -name`, or list them.

| Tool | Flags and behaviour |
|---|---|
| `cp [-rn] SRC... DEST` | copies files; `-r` copies trees; `-n` keeps an existing target. A directory `DEST` receives the sources. Refuses a tree into itself. |
| `mv SRC... DEST` | renames; replaces an existing file; across two volumes it copies, then removes. |
| `rm [-rf] FILE...` | removes files; a directory needs `-r` and is removed bottom-up; `-f` ignores what is missing; the root is refused. |
| `mkdir [-p] DIR...`, `rmdir DIR...` | `-p` makes the parents and accepts a directory that exists. `rmdir` takes empty directories only. |
| `touch FILE...` | creates what is missing. A file that exists is left as it is: the filesystem stamps a file when it is written, and there is no call to set a time. |
| `stat FILE...` | type, size and, where the filesystem keeps one, the modification time (UTC). No mode, owner or links: files have none. |
| `du [-shb] [PATH...]` | space used, in KiB rounded up to the filesystem's block (from `statfs`); `-s` the total only, `-h` units, `-b` the sizes in bytes. |
| `df [-h] [PATH...]` | type, size, used, available and use of the filesystem the path is on (KiB). There is no mount table to list: name the paths. |
| `find [PATH...] [-name GLOB] [-iname GLOB] [-type f\|d] [-mindepth N] [-maxdepth N]` | prints paths as given. `-name` folds case where the filesystem does (FAT32 stores names upper-cased). No `-exec`: there is no spawn from a tool. |
| `head`, `tail [-n N \| -N] [FILE...]` | 10 lines by default; a header per file when there are several. `tail` holds a window of 16 KiB: when the last N lines are longer than that, the oldest are lost. `tail -f` is refused: files have no change notification. |
| `grep [-ivcnlqFrhH] [-e PATTERN] PATTERN [FILE...]` | a line is selected when it matches; status 0 if any did, 1 if none, 2 on an error. `-F` is a literal string. Otherwise the pattern is a regular expression of: a literal byte, `.`, a class `[abc]` `[a-z]` `[^a-z]`, `\d \w \s`, `\` before a byte to take it literally, `*` `+` `?` after one of those, and `^` `$` at the ends. Groups, alternation, counted repeats and back-references are refused when the pattern compiles (ripgrep takes the full syntax). It runs as an NFA over the line, one pass, no backtracking. Lines longer than 4 KiB are examined in pieces. `-r` walks directories (8 levels deep). |
| `sort [-rnu] [FILE...]` | bytewise; `-n` by the leading number (then bytewise); `-u` drops equal lines. The input is held in 16 KiB (a line and its 8-byte index entry each): more is refused, nothing half-sorted is printed. |
| `uniq [-cdu] [FILE]` | adjacent lines only; `-c` counts, `-d` repeated only, `-u` unique only. |
| `tr [-ds] SET1 [SET2]` | ranges (`a-z`), escapes (`\n \t \r \\`), classes (`[:upper:] [:lower:] [:digit:] [:alpha:] [:alnum:] [:space:]`). A short `SET2` repeats its last byte. |
| `cut -f LIST [-d DELIM] [-s]`, `cut -c LIST` | positions `N`, `N-M`, `N-`, `-M`, comma-separated; `-c` and `-b` count bytes. |
| `tee [-a] [FILE...]` | standard input to standard output and up to four files. |
| `date [-u] [+FORMAT]` | the wall clock in UTC (the only zone): `%Y %m %d %H %M %S %s %F %T %a %b %j %Z %%`. Before a time source has set the clock it says so and fails. It does not set the clock. |
| `seq [-s SEP] [FIRST [STEP]] LAST`, `printf FORMAT [ARG...]` | `printf` takes `%s %d %i %u %x %X %o %c %%` with `-` `0` and a width, and the escapes `\n \t \r \\ \a \0`, and reuses the format while arguments remain. |

Missing on purpose: `xargs` (a tool holds no launch grant and no spawn call; adding
them would make every applet a spawner), `tail -f`, `find -exec`.

**Commands with no native meaning** are applets that answer with what the system
has instead and the status 126, not a pretence:

| Command | Answer |
|---|---|
| `chmod`, `chown`, `chgrp`, `umask` | Files have no mode bits, owner or group. What may be written is the write trees of the task's row in the signed topology. |
| `ln` | The filesystem has no links; copy with `cp`, or hand the other task a file handle. |
| `kill` | There are no signals. The shell's own `kill JOB` (a builtin) asks a job to stop. |
| `mkfifo` | Pipes are made by `\|` in the shell; a device or service is an endpoint of the signed topology. |

A tool changes the tree only where `COREUTIL.ELF`'s row holds a write tree covering the path
(`/fat` and its scratch `/tmp/COREUTIL`; the scratch alone under `CONSOLE_LOCKDOWN`), and answers
`denied` otherwise. Status: 0 done, 1 failed, 2 wrong command line, 126 refused,
130 stopped. Source: `userspace/lib/coreutils`, `userspace/services/coreutil/src/native.rs`,
host tests in `tests/host/coreutils-tests`.

**Privileged tools**, each its own image and row: `power`, `flight`,
`behavior`, `config`, `ota`, plus `tracectl` and `why`. They run only if the
shell's row holds a launch grant for them, and each calls its family's typed
interface, where the kernel checks the *calling image's* capability on every
call.

**State kept by the shell:** the selected directory for path resolution, a table of eight jobs
and the status for `$?`. Redirections open beneath the root directory
capability the row grants (`NODE_OPENAT`; there is no open by absolute path),
and a change to the tree additionally needs a writable tree that covers the
file.

**Exit.** `exit` tells the terminal server the status and exits with it.
Status 0 ends the session cleanly and the console passes to the recovery
console; a non-zero status is a failed session, and the supervisor restarts it.

Source: `userspace/services/sh/src/parse.rs`, `userspace/services/sh/src/path.rs`
(`APPLETS`, `elf_name`), `userspace/services/sh/src/main.rs` (`BUILTINS`,
`open_redirect`, `quit`), `userspace/services/toolbox/src/main.rs`,
`userspace/services/famtools`, `userspace/services/power`,
`crates/core/abi/src/invoke.rs` (`NODE_OPENAT`).

## 9. Authority: rows and profiles

**The shell's row.** Class `session` (the interactive class: fair-share at the latency QoS tier, reported as `interactive`), priority 26, a 64-page frame budget
and no heap. It imports `term`. Outside lockdown it holds a launch grant for
each tool image, read and write on `/fat` and its scratch `/tmp/SH`, the read-only root
directory the redirections open beneath, and the full task view (`"tasks"`).
It holds no `Power`, motor, GPIO, PWM, I2C, socket or disk authority. Tools run
at priority 27, so a CPU-bound tool does not out-rank the shell on its hart.

**A policy row binds the shell's jobs.** The row `shjobs` is a subtree policy
on the shell's domain: every program the shell starts, and the shell, may not
create an endpoint or a port, whatever its own row grants. A program typed at a
prompt joins services other rows start; it does not become one.

**The shell's seccomp profile** lists exactly the calls its source issues:
`SYS_EXIT`, `SYS_INVOKE`, `SYS_SLEEP_UNTIL`, `SYS_CAP_CLOSE`, `SYS_CAP_INFO`,
`SYS_SPAWN_EX`, `SYS_STOP`, `SYS_IPC_CALL`, `SYS_MO_CREATE`, `SYS_MO_MAP`,
`SYS_MO_UNMAP`, and the `SYS_INVOKE` ops for console write,
stat, open beneath a directory, file read and write, wait, and
`MEMOBJ_END_DROP`. It has no fork, no hardware or network call, and no console
wait. `tests/host/seccomp-tests` derives each image's set from its sources and
requires the row to equal it. A call outside an image's row ends the task with
the exit note `Breach` (a profile marked *audit* allows and records instead; only two
probe images are).

**Each image is its own sandbox.** `TERMD.ELF` is the only profile in
`IMAGE_PROFILES` that lists the console wait. `NAMESD.ELF` can look up handles
and serve; it has no spawn, kill, device, network or input call. `POWER.ELF` is
the only profile that lists the `power` interface, and each family tool lists
its own family's interface.

**Priority for the terminal side.** `TERMD.ELF` and `NAMESD.ELF` run at the
shell's priority, so the interrupt key is read as promptly as the shell can act
on it.

**Lockdown.** With `CONSOLE_LOCKDOWN` the built-in rows shrink. The shell may
start only `TOOLBOX.ELF`, `COREUTIL.ELF` and the images from uutils, may write its scratch and holds the read-only root
directory (and so does `TOOLBOX.ELF`, which can also look a name up: its `net` grant carries the
`resolve` operation alone). The shell and the utilities cannot change `/fat` and have no task view.
Behind a login (`CONSOLE_LOGIN`) the shell may also start `POWER.ELF`, which takes `power shutdown`
and `power reboot` from a locked console and refuses its other orders. There is no launch grant on
the other privileged tools, so they are refused at `SYS_SPAWN_EX` and recorded.
With Kconfig `CONSOLE_LOGIN_SOUND` a `TOOLBOX.ELF` started in the session of a person who logged in may play
sound (`beep`); started any other way it gets no sound.
The kernel console task is not created at all (section 10). A privileged
service shell exists only if the *signed topology* gives an image's row those
capabilities; nothing on the console can grant them.

Source: `crates/core/topology/src/builder.rs` (`SH_CAPS`, `SH_CAPS_LOCKDOWN`,
`TOOLBOX_CAPS_LOCKDOWN`, `SH_PRIORITY`, `TOOL_PRIORITY`, `TASK_VIEW_CAP`, the
`shjobs` policy), `crates/core/caps/src/seccomp.rs` (`IMAGE_PROFILES`),
`crates/core/syscall/src/handlers.rs` (`breach_exit`),
`config/axes/Kconfig.security` (`CONSOLE_LOCKDOWN`).

## 10. Boot handoff and the recovery console

**Choosing the console program.** The Kconfig choice `CONSOLE_PROGRAM` names
what the kernel starts on the console: the native shell session (the default
on the edge and fleet profiles), an
enabled image whose program metadata declares it as a console program, or none.
For example, in `make config` enable `HELLO.ELF` under **Userspace programs → tests**,
then choose it under **Console program (started on the console at boot)**.
The component manager starts it, and after it exits the recovery console takes
over on builds with recovery enabled. The console login (`CONSOLE_LOGIN`) is a layer
over the native shell: with another console program the build stops
(`azos_limits`) instead of leaving a login nothing asks for. With secure boot off and
`KERNEL_CMDLINE_INIT` (default `y`), `init=/fat/NAME.ELF` on the kernel command
line replaces it for one boot, provided the image has a row that says
`start = true`; with secure boot on (`SECURE_BOOT_ENFORCED`) or
`KERNEL_CMDLINE_INIT=n`, `init=` is ignored and the boot log says so.

**Order.** The launcher starts every other `start = true` row first, then the
console program, then the shell as the session's follower. The shell is started
after the terminal server so that its first call finds a server that already
holds the endpoint and console input. With the component manager enabled, that
manager starts the rows from the same plan.

**Console modes.** One kernel module keeps four states: `Pending` (no user
program has taken input yet), `UserUp`, `Restarting` (the owner of input died
and the supervisor is restarting it) and `Recovery`. The mode follows the
*owner of console input*, which in the native session is the terminal server:
its exit releases input, and the kernel learns from the supervisor whether a
successor is coming.

The recovery console takes the console at boot, without waiting, when:

- the build has no console program,
- the machine is in safe mode,
- the topology does not start the console program, or
- the volume does not carry its image.

An image the volume cannot read is not one it does not carry. The recovery
console does not open then, at boot or after the timeout: the console program
counts as a required component that is missing, with a `boot-chain` record
(stage 8), and the boot is not confirmed. The boots that follow end as any run
of unconfirmed boots does.

It takes the console later when:

- no user program has taken input within `SH_START_TIMEOUT_S` (default 10)
  seconds of boot or of its last death, which covers a missing actuation gate or
  a respawn that keeps failing before it reads,
- the supervisor gave up on the console program, or
- the session ended with status 0: `exit` hangs the terminal up with the
  shell's status, the server exits with it, and the rows of both programs
  restart only on failure, so a clean `exit` does not respawn them.

Whenever the console program is the reason (not in the topology, not on the
volume, no input taken in time, ended and not restarted), the console prints one
line, `[CONSOLE] console program /fat/NAME.ELF gave up: recovery console (why)`.
Safe mode and a build without a console program print their own line and no
"gave up".

While a user program owns input, the recovery console cannot read the UART.
There is no physical-console takeover from a wedged but live shell.

**What the recovery console keeps.** What a machine without a working ring 3
needs to be diagnosed and repaired: status (`help`, `mem`, `uptime`,
`security`, `estop`), file and diagnosis commands (`ls`, `cat`, `crash`, `why`),
repair (`ota`, `config`, `ifconfig`, `dhcp`), the live update of a supervised
server (`swap`, with `DRIVER_SWAP`), measurement (`wcet`, `bench`), and the two exits `reboot` and `shutdown`, which are checked
against the `power` endpoint's write right. Its prompt differs from the user
shell's, so the two are never confused.

**Configuration.** `RECOVERY_CONSOLE=n` creates no kernel console at all
(allowed in a release image, at the cost of a board that cannot be repaired from
the console if ring 3 fails). `CONSOLE_LOCKDOWN` forces it off, in safe mode
too. Neither is asked in a start that is held without a seed: whoever opens it at
the machine gets a console with fewer orders (`ENTROPY_HOLD_CONSOLE`). The per-command authority table that the recovery console and the typed
calls of the privileged tools share is `AUTHORITY_TABLE`.

Source: `kernel/src/console_mode.rs`, `kernel/src/boot/launch.rs`
(`boot_launch_task`, `for_each_launch_row`), `kernel/src/tasks/system.rs`
(`recovery_task`), `kernel/src/tasks/create.rs`, `crates/core/recovery/src/lib.rs`,
`crates/core/caps/src/authority_policy.rs` (`AUTHORITY_TABLE`),
`tools/build/gen_userspace_kconfig.py` (`CONSOLE_PROGRAM`),
`crates/drivers/console/Kconfig.console` (`SH_START_TIMEOUT_S`, `RECOVERY_CONSOLE`,
`KERNEL_CMDLINE_INIT`).

## 11. Failure behaviour

| Event | Result |
|---|---|
| The shell exits non-zero (`exit 1`) | The shell hangs the terminal server up with its status and the server ends with it, so both fail together. The component manager reaps both ends before it starts anything, then restarts the server and the shell behind it (the shell's `imports` make the server and the name server its dependencies: the manager's plan spells them `endpoint.term`, `endpoint.names`), each within its own restart burst; the server's named endpoint is kept for its successor, so the name server's right to lend `term` stays valid. The shell's jobs die with it (`SPAWN_F_DIE_WITH_PARENT`); descriptors and pipe ends are released by the normal exit path. |
| The shell faults | The manager restarts the shell within the burst; the terminal server stays up, and the new shell puts the terminal back into cooked mode with echo and the shell in focus. |
| The terminal server is gone | Console input is released. The manager restarts the server and stops and restarts the shell behind it (a forced stop spends none of the shell's burst). |
| The restart burst is exhausted | When the shell and the terminal server fail together, the manager gives up on the terminal server (the console program) and the shell is given up on or blocked behind it, whichever end it reaps first. The server's death released console input; nothing takes it within `SH_START_TIMEOUT_S`, and the recovery console takes over (not under lockdown). A shell that alone exhausts its burst while the server lives leaves the server holding console input: the manager does not tell the kernel, so the recovery console does not take over. |
| The shell image is replaced by one whose digest is unbound | `Denied`, recorded; the recovery console takes over. |
| A job blocked in a pipe read | A stop request wakes it with `Interrupted`; force also wakes it and ends it at the wake. |
| A job that never blocks | Only force stops it, after the grace. |
| The console receive ring overflows with no reader | Bytes are dropped. |

Source: `userspace/services/sh/src/main.rs` (`terminal_gone`, `quit`),
`userspace/services/compmgr/src/tree.rs`, `kernel/src/console_mode.rs`
(`user_shell_exited`, `manager_restarts`).

## 12. Limitations

- **No process groups, sessions or job stop.** There is no `^Z`, `fg` or `bg`;
  jobs run in the foreground or with `&`. A stop request reaches a program only
  as `Interrupted` on a wait; a computing loop is ended by force.
- **No stop word in the task page.** The spawn flag bit that was to map it is
  retired and refused with `Invalid`.
- **Kill reaches descendants only.** Stopping anything the shell did not start
  is not possible from the shell.
- **No `;`, `&&`, `||` or command substitution.**
- **8.3 command names.** A command name is at most eight characters.
- **One client per terminal server.** The Linux personality's pseudo-terminal is
  not mapped onto the `Terminal` object. A job lent the terminal shares the
  server's one accept loop with the shell: while the job waits in `read_event`
  (at most 50 ms a call) the shell's poll waits behind it, so a job's exit is
  noticed within one such wait. A job's terminal cannot be handed
  on (the copy carries no `TRANSFER`).
- **For native programs the kernel has no working directory, `dup` or
  environment**, by design. A child receives a designated directory capability
  and arguments.
- **Privileged operations other than the five families** have no ring-3 form
  and remain in the recovery console.

Source: `crates/core/abi/src/ushell.rs` (`SPAWN_F_KNOWN`),
`crates/core/syscall/src/ushell.rs` (`sys_task_kill`),
`userspace/services/sh/src/parse.rs`, `userspace/services/sh/src/path.rs`,
`userspace/lib/term/src/lib.rs`.

## 13. Console login

With Kconfig `CONSOLE_LOGIN`, the login service's image on the volume (`USERSPACE_LOGIND`) and a
user enrolled in the signed topology (a `[login.NAME]` row), `SH.ELF` is not started
by the component manager: `LOGIND.ELF` starts it as the session of a user after a
secure-attention login (`SPAWN_F_USER`, section 3.5). The chain, the credential and the grant
are in [security.md](../security.md#console-login). The shell receives the display name as an argument and uses the prompt `<name>@azos$ ` (the system's shell keeps `azos$ `). Exiting the
shell logs the user out and the terminal server returns to the locked console.

Source: `userspace/services/sh/src/ident.rs`, `userspace/services/logind/src/{main,daemon}.rs`,
`userspace/services/termd/src/{secure,service}.rs`.
