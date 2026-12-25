<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# AzOS SDK

How to write a program for AzOS in Rust or C: the `std` target, the `libsys`
system-call library, the relibc port, and the shape of a minimal native program
and a native driver. A ring-3 program is an ELF image started by the kernel
from a topology row; what it may do is that row's capabilities and the system-call
filter bound to its image (see [services.md](services.md)). Build commands are in
[building.md](building.md); configuration options are in [config.md](config.md).

| Way to write a program | Language | Library | Section |
|---|---|---|---|
| Rust with `std` | Rust | `std` on `*-unknown-azos`, plus `azos_libsys` for native calls | [The std target](#the-std-target) |
| Rust without `std` | Rust | `azos_libsys` | [libsys](#libsys), [A minimal native program](#a-minimal-native-program) |
| C | C | relibc on the native ABI | [relibc](#relibc) |
| Ring-3 driver | Rust, `no_std` | `azos_libsys` | [A native driver](#a-native-driver) |

## The std target

Source: `sdk/README.md`, `sdk/targets/`, `sdk/std/sys/`,
`crates/core/stdrt/src/lib.rs`, `tools/build/sdk_std.py`, `tools/build/sdk_cargo.py`.

A Rust `std` target for each ISA: `riscv64imac-unknown-azos`,
`aarch64-unknown-azos` and `x86_64-unknown-azos` (`os = "azos"`, panic strategy
`abort`). riscv64 has a second one, `riscv64gc-unknown-azos`, that passes floats in the F/D
registers (lp64d instead of lp64): Kconfig `RV_USER_LP64D` picks it for every native image and
the SDK, and needs a baseline with F and D. `std` is built with `-Zbuild-std` from the toolchain pinned in
`rust-toolchain.toml`. `make sdk` builds the SDK of the ISA `.config` selects into
`$AZOS_OUT/sdk/<isa>/` (a sysroot and a `key` over the toolchain, the port layer, the
target, the vendor pin and the Kconfig values that change its bytes), and builds nothing when the key
is the one it holds. `make build` builds it first, then the std programs the `.config`
enables: `userspace/services/why`, `userspace/services/pkgd` and
`userspace/services/rpcquic` by their `USERSPACE_` symbols, `userspace/tests/sdktest` and
`userspace/lib/tls-probe` by `SDK_TEST_PROGRAMS`. `make sdk-check` type-checks the
port layer on the three ISAs and runs its host tests.

The gate boots `userspace/tests/sdktest` on all three ISAs (`<isa>: sdktest boots`):
the SDK of the ISA built by `make sdk`, the program as the autorun image of
`disk-<isa>-sdktest.img`, `# N tests, 0 failed` read back from its TAP output. Its
canary row boots the same volume under a 64-page autorun budget and requires no
passing summary. The process rows also start a std child with a lent directory
and pipe, and verify that std and libsys see the same arguments, directory and
pipe end.

| Path | What |
|---|---|
| `sdk/targets/*.json` | One target spec per ISA for native images, and one more on riscv64 for the lp64d calling convention. It carries the codegen baseline, layout flags for static PIE, and shared linker script that sets `_azos_entry`. Kconfig supplies the selected ISA level. |
| `sdk/std/sys/**` | The files of the port, copied into `library/std/src/sys/` of the library source. Each is thin: a call into `azos_stdrt`. |
| `crates/core/rt-core` | The native runtime core (`azos_rt_core`) that `azos_libsys` and `azos_stdrt` both stand on: the trap per ISA, `invoke`, the startup block, the roles the spawner lent and the kept process id. It depends on `azos_abi` alone, so the std build graph compiles it. |
| `userspace/lib/posix-compat` | `azos_posix_compat`, the handle-as-integer file calls of the POSIX layers (relibc for AzOS, the Linux runtime), written on libsys's typed API. The word of a pipe end goes through `pipe`, any other through the file ops. Native programs do not link it, and `tools/lint/native_lx_free_lint.py` holds that. |
| `userspace/lib/lx-sys` | `azos_lx_sys`, the foreign-ABI calls (`foreign_entry`, `foreign_fork`, `foreign_resume`, `foreign_getpid`, `foreign_set_clear_tid`, `null_call`), the foreign PI words (`futex_lock_pi_foreign_addr`, `futex_unlock_pi_foreign_addr`, `futex_pi_name`) and the child-domain handle (`domain_child_cap`) of a ring-3 runtime that hosts another system-call ABI. Only the images that host one link it (the Linux runtime and the ABI test and benchmark programs); `azos_libsys`, `azos_stdrt` and `azos_rt_core` do not, and `tools/lint/native_lx_free_lint.py` holds that. |
| `crates/core/stdrt` | The port layer (`azos_stdrt`): the vDSO clock, threads, futexes, the hardened allocator, console, entropy, sockets, over the runtime core's trap and startup block. |
| `tools/build/sdk_std.py` | Assembles `$AZOS_OUT/build/sdk/rust-src/library` from the toolchain's `rust-src`, `sdk/std/sys` and the dispatch edits to `std`. |
| `tools/build/sdk_cargo.py` | Runs cargo for one ISA with the target, flags and environment taken from the expanded Kconfig; with `--sdk <dir>` it builds against that SDK. |
| `tools/build/sdk_build.py` | Builds the SDK of one ISA into `$AZOS_OUT/sdk/<isa>/`. |
| `tools/build/sysimage_link.py` | Links the images programs share and their clients (`SHARED_SYSIMAGE`). |
| `crates/core/libsys-macros` | `#[main]` and `#[test]`, re-exported by `azos_libsys`. |

`tools/build/sdk_std.py` points cargo at the assembled tree with
`__CARGO_TESTS_ONLY_SRC_ROOT`, an internal cargo hook, not a supported cargo
interface. The tool applies each edit of the library as one exact replacement and
refuses when the text has moved (`python3 tools/build/sdk_std.py --check`), so a
toolchain change is the moment to re-check them. The assembled tree is a build
product and is not committed.

### What the port maps to

There are no file descriptor numbers, no `errno`, no signals and no POSIX layer in
the port. The module list of `crates/core/stdrt/src/lib.rs` is the map.

| `std` area | Native object | Where |
|---|---|---|
| Entry and arguments | The ELF entry is `_azos_entry` (`start`); the startup block of `SYS_SPAWN_EX` gives `std::env::args` and the streams lent. A native program is given no environment: `std::env` starts empty. | `crates/core/stdrt/src/start.rs` |
| Memory | `std::alloc::System` is the engine of `azos_ualloc` (size classes, checksummed headers, quarantine, guard pages, randomized placement) over `SYS_MO_MAP`, keyed by the process generator from its startup seed or a granted `Entropy` endpoint. Its knobs are Kconfig `USER_ALLOC_*`. | `crates/core/stdrt/src/alloc.rs`, `crates/core/stdrt/src/mem.rs`, `userspace/lib/ualloc/src/lib.rs` |
| Threads | `SYS_THREAD_CREATE` on a stack the port maps with guard pages; `join` waits on the word the kernel clears at thread exit. Locks, condition variables, `Once` and the parker are futex based. Thread-local storage is keyed: the image has no `PT_TLS`, and a registry finds the running thread's block from its thread pointer (the address of its own cell; riscv64 `tp`, aarch64 `TPIDR_EL0`, x86_64 FS base where `rdfsbase` is available) or from its stack pointer. A thread the SDK did not start has no block. | `crates/core/stdrt/src/thread.rs`, `crates/core/stdrt/src/futex.rs`, `crates/core/stdrt/src/tls.rs` |
| CPUs and process id | `available_parallelism` counts the online CPUs in the vDSO page, at most half the threads a process may have. `std::process::id()` is the low 32 bits of the Domain's label: a number for a log or a file name that no call takes. A program that asks for it lists `DOMAIN_VDSO_MAP`. | `crates/core/stdrt/src/thread.rs`, `identity.rs` |
| Time | `Instant` is the vDSO clock (no trap where ring 3 may read the counter); `sleep` is `SYS_SLEEP_UNTIL`. `SystemTime::now` is the real-time clock the vDSO publishes (the monotonic clock plus the offset a time source set), so it reads the uptime since 1970 until a source has set it. | `crates/core/stdrt/src/time.rs` |
| Output | stdout and stderr are the console handle's `WRITE` op, `NODE_WRITE` on a file the spawner passed, or the byte pipe it passed. The console has no read: console input belongs to the terminal server (`termd`). | `crates/core/stdrt/src/console.rs` |
| Input | stdin is `NODE_READ` on a file the spawner passed, the read end of a byte pipe it passed, or, when fd 0 is the terminal the shell lent the program's job (an endpoint call capability, `SYS_SPAWN_EX` `MOVE_KIND_ENDPOINT`), the `Terminal` interface's `read_event` in short waits: a line with its newline in cooked mode, bytes in raw mode. Without either, stdin is at its end. | `crates/core/stdrt/src/console.rs`, `crates/core/stdrt/src/terminal.rs` |
| Randomness | `std::random` requires strong process-generator bytes. `HashMap` keys are never fixed and never come from a weak startup seed: an unseeded generator is refused at once with `ENTROPY_UNSEEDED_FAIL_CLOSED`, otherwise the first map waits up to `ENTROPY_UNSEEDED_WAIT_MS` for the pool to seed (one-time diagnostic) and is then refused. A process with no `Entropy` grant, or with no clock to bound the wait, is refused at once. | `crates/core/stdrt/src/entropy.rs` |
| Processes and pipes | See [std::process](#stdprocess). | `crates/core/stdrt/src/native.rs` |
| Errors | `io::ErrorKind` is the row of a native `Status` in one table, never an `errno`. A status without a row does not build. | `sdk/std/sys/pal/azos/mod.rs` |

### std::os::azos

The platform's extensions, behind the `azos_ext` feature (`#![feature(azos_ext)]`):
`std::os::azos::terminal::{set_raw, set_echo, size}` on the terminal the shell lent the
job (`Unsupported` when the program was lent none, `PermissionDenied` when its job does
not have the focus). The terminal server puts the shell's mode back when the job loses the
focus, whatever the program did. The ported editor (`third_party/ports/kibi`) is the user.

Source: `sdk/std/os/azos/terminal.rs`, `crates/core/stdrt/src/terminal.rs`.

### std::net

`std::net` is built on the network objects of the native ABI (kind `Net`): a
stream, a listener and a UDP port are each made by one call on the program's
`net` grant and closed by `SYS_CAP_CLOSE`. A connected `UdpSocket` keeps its peer
in the program and drops a datagram of anybody else. Reads, writes and accepts
poll with absolute sleeps; a dial waits in the kernel up to its timeout, and no
other call blocks inside it. The end of a stream is the kernel's own code (`Eof`);
a bare `-1` is a refusal. A socket is closed only once no call holds its handle,
so `shutdown(Both)` on a shared `TcpStream` cannot reach a recycled handle.

| `std::net` | Served | Notes |
|---|---|---|
| `TcpStream` over IPv4 | yes | timeouts, nonblocking mode, `shutdown` of the read side and of both |
| `UdpSocket` over IPv4 | yes | timeouts, multicast join and leave |
| `TcpListener` | yes, IPv4 | The row's `net` grant must name `listen`; the peer of an accepted stream is not reported |
| Name lookup | no | no resolver op |
| IPv6 addresses and UDP over IPv6 | no | no IPv6 `sockaddr` form in the native socket ops, and no UDP over IPv6 in the stack |
| `shutdown(Write)`, a stream's local address, `peek` | no | `Unsupported` |

A program that uses the network needs the `net` grant of its topology row (the
objects it makes: `connect`, `listen`, `dgram`; without it every call is
`PermissionDenied`) and a system-call filter row that lists the ops of the `Net` kind.

Source: `crates/core/stdrt/src/net.rs`, `crates/core/stdrt/src/netpure.rs`,
`sdk/std/sys/net/connection/azos.rs`, `sdk/std/sys/net/connection/azos/addr.rs`.

### std::process

A child is a Domain the parent holds a handle on. `Command::spawn` is `SYS_SPAWN_EX`
under the launch grant the program's file name has in the caller's topology row
(`PermissionDenied` without one). The program's name is a path: there is no search path,
and a relative one starts at the working directory. The child holds what its own row
grants and the streams lent to it, nothing else of the parent.

| `std` | Native form | Limits |
|---|---|---|
| `Stdio::piped()`, `std::io::pipe()` | a byte pipe in a shared region (`azos_bytepipe`), lent as `In`, `Out` or `Log` | a process maps eight pipes at once |
| `Stdio::inherit()` | the parent's own pipe or the console, lent again | a file the parent was itself lent is `Unsupported` (the kernel moves a file handle); the job's terminal stays with the parent, and the child reads the end of its input |
| `Stdio::null()` | the stream is not lent: input is at its end, output is dropped by `std` | `Unsupported` for one output while the other goes to the console, which is lent whole |
| `Stdio::from(File)` | the file is moved, and the child begins at its place in it | one child: a second `spawn` of the same `Command` is `InvalidInput` |
| `Command::env*` | none: the native contract has no environment | `spawn` answers `Unsupported` |
| `Command::current_dir` | the directory becomes the child's root (`Role::Dir`): its absolute names are beneath it. It is lent with what the parent may do there, or to look and read, whether or not the child's row has any, and the child may start others there. The parent's own directory has to give `t`, as every one does but that of a `jail` | the child's row must say `receives_dir` |
| `Child::wait`, `try_wait` | `DOMAIN_WAIT` on the child's handle, with no limit or no wait | a stop request to the waiting process ends the wait as `Interrupted` |
| `Child::kill` | `SYS_STOP`, by force. There are no signals | |
| `ExitStatus` | the child's exit note: `code()` is `None` when it was stopped, or ended by a fault, a refused call or a limit | |
| `Child::id` | the low half of the child's handle, local to the parent | not what the child reads as `std::process::id()` |

Dropping a `Child` closes the handle. It does not stop the child.

Source: `sdk/std/sys/process/azos.rs`, `sdk/std/sys/pipe/azos.rs`,
`crates/core/stdrt/src/native.rs`, `crates/core/stdrt/src/native/process.rs`,
`crates/core/stdrt/src/native/lend.rs`.

### Writing a std program

```toml
# Cargo.toml
[dependencies]
azos_libsys = { path = "…/crates/core/libsys" }   # only for native calls std has none for

[profile.release]
panic = "abort"      # the target has no unwinding
strip = "symbols"    # the loader reads a bounded amount of the file
```

`fn main` is the entry. `userspace/services/why/Cargo.toml` is a complete example
of a std program, and `userspace/tests/sdktest/src/main.rs` exercises the port. Build with
`tools/build/sdk_cargo.py`, against the SDK `make sdk` made:

```sh
python3 tools/build/sdk_cargo.py --isa riscv64 --kconfig <expanded .config> --sdk $AZOS_OUT/sdk/riscv64 -- build --release --manifest-path userspace/services/why/Cargo.toml
```

A strong startup seed serves local draws until the vDSO generation changes.
Rekeying requires the topology row’s `entropy` grant and permission to call the interface. `tests/host/seccomp-tests` derives the std baseline of a row
from `stdrt`.

### The shared copy of std

With Kconfig `SHARED_SYSIMAGE` the std programs of a build share one read-only
copy of `core`, `alloc`, `std`, `azos_stdrt` and what these stand on: the file
`STDIMG.ELF`. The native programs on libsys share `SYSIMG.ELF` in the same way.
There is no dynamic linker. The build links each program at a fixed address over
the image (`tools/build/sysimage_link.py`), and a note in the program carries the
image's SHA-256. The kernel hashes the file at boot against the digest compiled
into it, maps that image's frames into each program that names it, and refuses a
program that names any other.

* A program keeps its own code, the generic and inline code it instantiates, its
  heap and its own copy of the library's writable data. Two programs share no
  writable page.
* The image grants nothing: a program's capabilities are those of its topology row.
* The image calls the program for `main` and the allocator shims. A function the
  program defines over a weak one of the library is the program's, in the image's
  calls too.
* A change of the library, the SDK's flags or the configuration changes the digest:
  the image, every program on it and the kernel's table are built again and shipped
  together. A program built apart from the system is linked static.
* A program is linked static when `SYSIMAGE_STATIC` names it, when the option is
  off, or when fewer than two std programs are in the build.

The build prints one line per program with the pages it keeps of its own and those
of its static build, and writes them to `build/sysimg/<isa>/clients.tsv`.

### Tests of user code

`#[azos::test] fn name()` (or `-> Result<(), &'static str>`) registers a test in the
`azos_ktest` section, the registry the kernel's `ktest!` uses
(`crates/core/ktest/src/lib.rs`), bracketed by `__start_azos_ktest` and
`__stop_azos_ktest`, which the linker defines for a section named like a C
identifier. `azos_libsys::utest::run()` runs the tests in name order,
prints TAP on the console, and returns the number of failures, clamped to 255, which
is the program's exit status. A panic ends the process; the `# running NAME` line
printed before each test names the culprit.

Source: `crates/core/libsys/src/utest.rs`, `crates/core/libsys-macros/src/lib.rs`.

## libsys

Source: `crates/core/libsys/src/lib.rs`, `crates/core/libsys/src/dev.rs`,
`crates/core/libsys/src/ring.rs`, `crates/core/libsys/src/port.rs`,
`crates/core/libsys/src/ipc.rs`, `crates/core/libsys/src/pipe.rs`,
`crates/core/libsys/src/pure.rs`, `crates/core/abi/src/syscall_nr.rs`.

`azos_libsys` is the `#![no_std]` wrapper around the kernel's trap ABI. Every
function that traps selects the trap opcode of its ISA with `cfg(target_arch = ...)`
inside one function body (`ecall`, `svc #0`, and the x86_64 syscall opcode); the
build stops with a `compile_error!` on any other ISA. System-call numbers are
imported from `azos_abi::syscall_nr`, and the register convention is documented in
`crates/core/abi/src/syscall_nr.rs`. A negative return is an error. On x86_64 the
programs enter at `_azos_entry`, which aligns the stack and calls `_start`.

| Family | Functions (all in `azos_libsys`) |
|---|---|
| Process and thread | `exit`, `yield_now`, `thread_exit`, `futex::{wait, wake}` (`Status`) |
| Typed (`Result<_, E>` with the call family's error, `azos_abi::call_error`) | `domain::{self_id, spawn, spawn_unheld, stop, wait, reap_any, pledge, filter}` (`Spawned` holds the child's `Cap<Domain>`, which `stop` and `wait` take; a `TaskId` names a task and confers nothing, and no call takes one; the pid-numbered `waitpid` family is relibc's), `time::{sleep_until, sleep_for}`, `sched::{schedule, qos}`, `caps::{lookup, lookup_endpoint, derive, derive_with, revoke, info, close}`, `mem::{map_anon, map_anon_with, map_anon_at, unmap_anon, protect, create, create_mapped, map, acquire, release, restore}` (`map_anon_with` takes `POPULATE` and `LOCKED`, `map_anon_at` places at an address with `EXACT`; `unmap_anon` and `protect` are unsafe because they can invalidate a raw address range), `meminfo`, `taskinfo` and `vdso_task_map` (the caller's Domain, `DomainError`), `ipc::{create_endpoint, call, call_moving, call_sharing, call_msg, accept, reply, reply_accept, accept_msg, accept_msg_poll, reply_msg, reply_delegate}` (`reply_delegate` names the thread by its `CapRef<Thread>`), `thread::{create, create_with_tls}` (a thread is a `Cap<Thread>`, closed on drop; the thread runs on; `create` takes the stack for good, `create_with_tls` is unsafe because it runs on any stack), `port::{create, bind, unbind, poll, wait, destroy}` (a port is a `Cap<Port>`, destroyed on drop; the traps on it take a `CapRef`), `ring::{setup, enter, destroy}` (`Ring` closes on drop; its entry builders and `pop` trap nothing), `fs::{root, here, beneath_root, open_at, open_root, read, write, read_at, write_at, append, fsync, stat_at, read_dir, list, mkdir_at, unlink_at, rmdir_at, rename_at, truncate_at, statfs_at}` (a `Cap<Dir>` names where to look, `open_at` mints a `Cap<File>`; `FsError` for the tree, `IoError` for the bytes; `here` is the program's place, the directory it holds and a path beneath it, against which it resolves relative names: there is no working directory), `roles::{read, write, write_all}` (the standard streams by role: `In`, `Out`, `Log`; the console takes `Out` and `Log` where no handle was lent); `pledge` and `filter` are one way |
| Time | `vdso_now_ns`, `vdso_uptime_ms`, `clock_now`, `sleep` |
| vDSO and ABI | `vdso_hwcap`, `vdso_hwcap2`, `vdso_task_map` and its `TaskPage` (`counters`, `sensor`, `last_decision`), `abi_matches` |
| Startup block | `startup_init`, `argc`, `arg`, `config`, `env_at`, `roles::role`, `roles::cap::<K>` (what was lent as a role, as a `CapRef<K>`: `NotFound` when no handle was, `Cap(WrongKind)` for another type or a type the role is never lent as, `Role::admits`) |
| Memory (`MemError`) | the typed `mem` module's, `map_region` for a region the row grants, and `inspect_map` for an introspection region (`Invalid` for any other), once per program |
| Capabilities | `caps::{find, lookup, lookup_kind, lookup_endpoint, derive, derive_with, narrow, restrict, duplicate, revoke, info, describe, close}` (`TableError`); `Cap`, `CapRef`, `CapInfo`, `ty`, `targets`. A call takes a `Cap`, a `CapRef` or a bare word (`caps::Names`): the kernel checks each |
| IPC | `invoke`, `invoke_desc`; the calls through endpoints are the typed `ipc` module's |
| Files, for the POSIX layers (relibc, the Linux runtime) that hold handles as integers: crate `azos_posix_compat` (`userspace/lib/posix-compat`, linked by the Linux runtime and relibc only) | `beneath_root`, `file_read_typed`, `file_write_typed`, `file_read_at`, `file_write_at`, `file_seek_typed`, `stat_at`, `statfs_at`, `mkdir_at`, `unlink_at`, `rmdir_at`, `rename_at`, `truncate_at`, `close_typed` (the descriptor numbers are theirs; libsys has none); the console: `console_write`, `print`, `println` |
| Network grant (`NetError`) | `net::{authority, connect, listen, datagram, accept, send, recv, send_to, recv_from, join, leave, address}`; constructors and accept return owned `Cap<NetStream>`, `Cap<NetListener>` or `Cap<NetDatagram>` under the row's grant, closed on drop |
| Devices | the typed `device` module (below) |

Modules:

| Module | What |
|---|---|
| `dev` | Clients of the interfaces the kernel hosts and of driver endpoints (`azos_devif`). `dev::lookup(key, badge)` finds the endpoint capability the task's row grants. `Ep` is the v2 call and `Regs` the register form (`SYS_IPC_CALL`, four words each way) for an interface declared `words = 4`. Helpers such as `entropy_read`, `link_dh` and `sensor_read` wrap one interface. |
| `ring` | The io_ring: `setup`, `enter`, `restrict`, `restrict_to` and `destroy` are the traps (`enter_and_drain` is `enter`, every completion handed to a closure, and one more `enter` when the completion queue was full); the `Ring`'s entry builders (`nop`, `timer`, `read`, `write`, `send`, `recv`, `block`, `block_on`, `wait_word`, `wait_child`, `register`, `call`) and `pop` work on the shared page and enter nothing, so every system call a program makes is a visible `sys::ring::NAME(..)` call. A `Cqe` carries its tag, its result as `Result<u32, IoError>` and its flags. A `CallSlot` (a ring, an endpoint, a message window) is the transport of a generated `<Name>Ring` stub, so a typed IDL call is queued as one `call` entry and its reply decoded from the window. |
| `port` | Event ports: a `Cap<Port>` gathers calls, rings, timers, doorbells, a child Domain's end and memory pressure (`Source`); `wait` and `poll` answer `Option<Event>`. |
| `device` | Devices, failures as `DeviceError`: `open` (a `Device`: the view of a bus device's grant and the bus's handle) and `mmio_map`; `irq` (the view of a line's grant), `irq_bind`, `irq_unbind`, `irq_ack` on it and a port (`irq_bind` answers the handle to acknowledge with, or `None` for the line's); a device, a line and a NIC queue are topology grants held for the task's life, so their handles are `CapRef<'static, _>` views that no drop closes; `dma_map` (a `DmaMapping` that borrows the device and the region and unmaps on drop) and `dma_unmap`; `ioport_open` (an `IoPorts`, closed on drop), `ioport_enable`, `ioport_close`; `nicq` (the view of a queue's grant), `nicq_attach` (a `NicRings` over two regions, detached on drop) and `nicq_kick`. |
| `ipc` | Calls through endpoints: the register form (`call`, `accept`, `reply`, `reply_accept`) and the descriptor form (`call_msg`, `accept_msg`, `reply_msg`, `reply_delegate`), failures as `IpcError`. |
| `thread` | Threads of the calling process: `create` on a `Stack<N>` it takes for good (a static `Claim` hands one out), and the unsafe `create_with_tls` on any stack, with a word to clear at the end and a thread pointer. Both answer the new thread's `Cap<Thread>` (failures as `ThreadError`), the name `ipc::reply_delegate` hands a reply warrant to. |
| `pipe` | The process's byte pipes: a `Cap<Shm>` region with a byte ring (`azos_bytepipe`), with the futex as the doorbell. `read`/`write` wait, `try_read`/`try_write` do not (`Again`); failures are `IoError`, and the pipe keeps no mode (`O_NONBLOCK` is a C or Linux descriptor's flag). |
| `utest` | The test harness of user code (above). |
| `hwcap` | The bits of the vDSO hardware-capability word, per ISA. |
| `pure` | Helpers with no trap, tested on the host (`tests/host/libsys-tests` includes the file with `#[path]`). |

Every call goes through a `sys::name(..)` function, so `tests/host/seccomp-tests`
can derive the exact system-call profile of an image from its sources.

### Rights in the type

`Cap<T, R>` and `CapRef<'_, T, R>` say in `R` which rights their holder goes by:
`rights::Full` (the default: whatever the slot has), `ReadWrite`, `Read` or `Write`. A
call that states what it needs (`fs::write_at` takes `impl Has<Write>`) does not build
with a handle that states less, and rights stated away do not come back.
`fs::open_to_read` answers a `Cap<File, Read>`. `Cap::limit` changes the type alone;
`caps::restrict` asks the kernel for a copy with those rights alone, and
`caps::duplicate` for one with the same, both for the types whose handle the kernel
copies (`caps::Copied`: `Endpoint` and `Domain`). The kernel checks the slot on every
call, whatever the type says.

Source: `crates/core/abi/src/cap.rs` (`rights`), `crates/core/libsys/src/caps.rs`.

## relibc

Source: `userspace/lib/relibc-azos/README.md`, `config/axes/Kconfig.libc`,
`tools/build/third_party_fetch.sh`, `tools/build/relibc_build.sh`, `.gitmodules`.

relibc is Redox's C library, written in Rust (MIT). It is the porting layer for C
code. POSIX is a personality here, not the native model: native programs use the
SDK, and a C program that wants `open`, `posix_spawn` or `pthread` gets them from
this library as far as the native ABI has an object for them.

Nothing of relibc is stored in the repository except what AzOS adds to it:

| Path | What |
|---|---|
| `third_party/relibc` | A gitlink (`.gitmodules`, `update = none`): the upstream commit. |
| `tools/build/third_party_fetch.sh relibc` | Shallow-fetches that commit (and its `dlmalloc-rs` submodule) into `third_party/relibc`, in a checkout outside a file-syncing folder. |
| `userspace/lib/relibc-azos/patches/` | The changes to upstream files. |
| `userspace/lib/relibc-azos/overlay/` | AzOS's own files: the `azos` platform module, three target specs, three linker scripts. |
| `tools/build/relibc_build.sh` | Copies the checkout, applies the patches and the overlay, builds `libc.a` and C programs. |
| `config/axes/Kconfig.libc` | `CONFIG_RELIBC`, the switch, read from each ISA's configuration. |

The platform layer (`userspace/lib/relibc-azos/overlay/src/platform/azos/`) implements relibc's `Pal` over
`azos_libsys`:

| Area | Behaviour |
|---|---|
| Files | A per-process descriptor table maps small integers to handles, the console and directories. A descriptor acts on its handle or not at all: `ftruncate`, `fstat` and `fstatvfs` are refused with `ENOSYS` rather than run on the name the file was opened by. A directory has no native handle: `opendir` reads its entries once and `getdents` serves that snapshot. |
| Processes | `posix_spawn` is `SYS_SPAWN_EX`; the file actions become its move list. `waitpid` polls `DOMAIN_WAIT` on the child's `Cap<Domain>`, which relibc keeps by pid. There is no `fork` and no `exec*`. |
| Threads | `SYS_THREAD_CREATE` with a thread pointer and `SYS_FUTEX_*`. |
| Memory | Anonymous `mmap` over `SYS_MO_MAP`; the allocator is relibc's dlmalloc. |
| Time | The vDSO clocks. `CLOCK_REALTIME`, `CLOCK_TAI` and `CLOCK_BOOTTIME` are the monotonic clock plus the offset the kernel publishes. |
| Entry | `_azos_entry` (the entry the target spec names) reads the startup block and lays out the System V stack relibc expects. On x86_64 ring 3 cannot set its FS base, so the main thread installs its thread control block with `DOMAIN_SET_THREAD_POINTER`. |
| Refused with `ENOSYS` | Signals (`kill` is a stop request, `SYS_STOP`), sockets, `epoll`, `ptrace`, links, modes, owners, seek. |

Build a C program:

```sh
tools/build/third_party_fetch.sh relibc && make relibc     # for each ISA whose configuration sets CONFIG_RELIBC=y
tools/build/relibc_build.sh cc <isa> OUT.elf SRC.c...
```

`make relibc` builds `hello.elf` and `tinybox.elf` from
`userspace/tests/relibc/hello.c` and `userspace/tests/relibc/tinybox.c` under
`$AZOS_OUT/build/relibc/<isa>/`. `cc` compiles with `-D__azos__`, the relibc headers,
`-nostdlib -static`, the layout and entry script of the ISA's target spec (`tools/build/user_link_args.py
--driver`: a static executable at the same image base and entry) and
`libc.a`. It needs `zig` and
`cbindgen` (see [building.md](building.md)). To move the pin, change
the gitlink (`git update-index --cacheinfo 160000,<commit>,third_party/relibc`), run
`tools/build/third_party_fetch.sh relibc`, then `tools/build/relibc_build.sh prepare`, which fails
on a patch hunk that no longer applies.

## A minimal native program

Source: `crates/core/libsys-macros/src/lib.rs`, `userspace/tests/uhello/`,
`userspace/tests/uhello/Cargo.toml`, `userspace/.cargo/config.toml`, `sdk/targets/`.

A `no_std` program imports `azos_libsys` and writes an entry. With the macro:

```rust
#![no_std]
#![no_main]

use azos_libsys as azos;

#[azos::main(panic_exit = 70)]
fn main() -> i32 {
    azos::println(b"hello from ring 3");
    0
}
```

`#[azos::main]` generates `_start` (the image enters at `_azos_entry`, which
`azos_libsys` defines and which calls `_start`), which reads the startup block
(`azos_libsys::startup_init`), calls `main` and ends the process with its value
(`()` is 0; `-> !` never returns). With `panic_exit = N` it also generates a
`#[panic_handler]` that ends the process with `N`; without it the program supplies
its own. The macro names `::azos_libsys`, so the dependency must be declared in
`Cargo.toml` under that crate name.

`userspace/tests/uhello/src/main.rs` shows the same program with a hand-written
`_start` and `#[panic_handler]`, and is the smallest complete directory to copy:

| File | What |
|---|---|
| `Cargo.toml` | Depends on `azos_libsys`; release profile with `panic = "abort"`; an empty `[workspace]` table so the crate is standalone. |
| `src/main.rs` | The program. |

Nothing else: the target spec of each ISA (`sdk/targets`) carries the layout, and
`userspace/.cargo/config.toml` (the one cargo configuration of every image) the
default target and `build-std`. A crate with a linker script or a cargo
configuration of its own is refused by `tools/lint/user_entry_lint.py` (gate tier n0).
An image that asks for a stack other than Kconfig `USER_STACK_SIZE_KB` says so in
a `build.rs` (`cargo:rustc-link-arg-bins=-zstack-size=N`, e.g.
`userspace/services/toolbox/build.rs`).

An image gets its authority from a topology row named after the image (an upper-case
8.3 name such as `UHELLO.ELF`) and its system-call filter from the profile bound to
the image's digest (`crates/core/caps/src/seccomp.rs`). A program that is not
declared in the topology has no row to take capabilities from. A crate declares the
FAT32 images it builds, whether the built-in topology has a row for it, and when the
topology starts it, in `[package.metadata.azos]` of its `Cargo.toml`
(`tools/build/gen_userspace_kconfig.py` turns those into `make config` options).

## A native driver

Source: `userspace/drivers/buzz_drv/src/main.rs`, `userspace/drivers/ina_drv/src/main.rs`,
`userspace/drivers/gpio_drv/src/main.rs`, `crates/core/devif/src/`.

A ring-3 driver is an ordinary process that serves its class's IDL interface on the
endpoint its topology row grants (`READ` on `endpoint.<name>`, the right to serve):
`buzz_drv` serves `Buzzer`, `ina_drv` serves `PowerMon`, `gpio_drv` serves the
device-power interface. The sequence:

1. **Accept.** `ipc::accept_msg(&mut req)` blocks until a call arrives on the endpoint. It takes
   no capability; a server whose interface takes some calls `ipc::accept_msg_taking(&mut req, <Name>Idl::REQ_CAPS_MAX)`.
2. **Dispatch.** The generated `<Name>Idl::dispatch(&mut server, &req, &mut rep)` decodes
   the op, calls the driver's implementation of the interface and encodes the answer.
   A server that answers only some op classes reads them from the call's badge.
3. **Reply.** `ipc::reply_msg(call, &mut rep)` sends the answer.
4. **Power.** The driver is a device with a power state. `azos_libsys::dev::power::runtime`
   holds the runtime power core (`RuntimePm`, `PmDevice`, `PmServer`); a second thread
   made with `thread::create` accepts `DevicePower` calls on its own endpoint.

The row of the program grants only what the device needs: its endpoint, and the MMIO
window, PWM channel or I2C slave behind it. A driver that moves between kernel and
ring 3 sits behind the same interface (`<Name>Placed`); the placement options are in
[config.md](config.md). The component manager starts and restarts it.
