# API reference

The public Rust crates are documented with rustdoc. `make doc` builds that
documentation from the doc comments in the source; nothing generated is kept in
the repository. This page says what each crate is for and where to read more.

Source: `mk/host.mk` (the `doc` target), `crates/core/*/src/lib.rs`.

## Build

```sh
make doc                 # the ISA .config selects (the default ARCH)
make doc ARCH=aarch64    # the aarch64 build of the same crates
make doc ARCH=x86_64     # the x86_64 build of the same crates
```

| Item | Value |
|------|-------|
| Output | `$AZOS_OUT/doc`, replaced on every run |
| Output root | `$AZOS_OUT`, printed by `python3 tools/lib/out_dir.py` |
| Cargo target dir | `$AZOS_OUT/tgt/doc-<arch>` |
| Toolchain | the pinned nightly of `rust-toolchain.toml`, with `rust-src` |
| Target | the triple `tools/build/kconfig_to_cargo.py` derives from the `ARCH` defconfig |
| Rustdoc flags | `-D warnings`, plus the ISA's baseline codegen flags from `tools/build/kconfig_to_cargo.py --rustflags` |

`core` and `alloc` are built from source (`build-std` in `.cargo/config.toml`),
so no cross target has to be installed. Each ISA documents the items compiled
for that ISA: `azos_libsys`, for one, selects its trap instruction with
`#[cfg(target_arch = ...)]`.

The output is static HTML. All crates of one run share one search box and one
crate list. There is no top-level `index.html`; start from a crate's index:

```sh
open "$AZOS_OUT/doc/azos_abi/index.html"
```

Source: `mk/host.mk`, `tools/lib/out_dir.py`, `tools/build/kconfig_to_cargo.py`,
`rust-toolchain.toml`, `.cargo/config.toml`.

## Warnings are errors

`make doc` passes `RUSTDOCFLAGS="-D warnings"`, so a documentation warning in
one of the crates below fails the build. The usual causes:

* An intra-doc link that resolves to nothing: ``[`name`]`` where `name` is not in
  scope, `[63:60]` in running text (write `\[63:60\]`), or a module whose parent
  and file both carry documentation (the parent's `///` and the file's `//!`
  are resolved together, in the parent's scope; keep one of them).
* A link to a private item from a public item.
* An ambiguous link, such as ``[`write`]`` where a function and a macro share the
  name (write ``[`write()`]``).
* A link whose explicit target is the one rustdoc would already resolve.
* A link to an item compiled only for another configuration (the modules of
  `azos_stdrt` that exist only on `target_os = "azos"`). Name such an item in a
  plain code span instead.

## Crates

| Crate | Path | Provides |
|-------|------|----------|
| `azos_abi` | `crates/core/abi` | Syscall numbers, error codes and the `repr(C)` types that cross the user/kernel boundary |
| `azos_libsys` | `crates/core/libsys` | Syscall wrappers for ring-3 programs |
| `azos_idl` | `crates/core/idl` | The interface definition language: `#[azos_interface]` and its runtime |
| `azos_devif` | `crates/core/devif` | The interfaces of kernel-hosted services and driver endpoints |
| `azos_rings` | `crates/core/rings` | `Queue` and `Log`, in process and over a shared-memory region |
| `azos_bytepipe` | `crates/core/bytepipe` | The POSIX byte pipe over a byte ring |
| `azos_arch_api` | `arch/api` | The cross-ISA trait surface |
| `azos_stdrt` | `crates/core/stdrt` | The layer under Rust's `std` on `*-unknown-azos` |

Each package has the same name as its crate, and all eight are `no_std`.
`azos_idl` and `azos_stdrt` each carry their own `[workspace]` table; the
other six are members of the root workspace. `make doc` documents the two
standalone crates from their own directory into the same Cargo target dir,
which is why one run still yields one index and one search.

Source: `Cargo.toml`, `crates/core/*/Cargo.toml`, `mk/host.mk`.

### azos_abi

The single definition of everything that crosses the user/kernel boundary. The
kernel, `azos_libsys` and the userspace images all read these definitions. The
syscall table and the `SYS_INVOKE` op tables are described in
[abi.md](abi.md).

| Module | Contents |
|--------|----------|
| `syscall_nr` | The native syscall table |
| `invoke` | `SYS_INVOKE`: one call for every operation on an object a task holds a handle to |
| `cap` | The capability handle wire format (`CapHandle`, `CapKind`, `CapPerms`) |
| `error` | The native result codes (`Status`) |
| `types` | Frozen `#[repr(C)]` types |
| `ipc_msg` | The message descriptor of the v2 call (`MsgDesc`, `CapDesc`) |
| `io_ring` | The io_ring page as ring 3 sees it: offsets, sizes, opcodes, flags |
| `nic_queue` | The descriptor and slot format of the ring-3 packet rings on a NIC queue |
| `vdso` | The vDSO page's fixed user-space address, field offsets and layout version, the per-ISA `hwcap` bits and the per-task page offsets |
| `time` | `ClockId`, the clock offsets (`ClockWords`), and nanosecond and counter-tick conversions |
| `fault` | The kind of access that faulted (`Access`) |
| `exit_status` | The exit statuses the kernel assigns when it kills a task |
| `families` | Operation selectors of the flight, behavior, config and OTA families |
| `foreign` | The two calls that let a ring-3 runtime host another system-call ABI |
| `power` | The limits and policy words of the `Power` interface |
| `rt_levels` | The cross-level admission rule for EDF and CBS reservations |
| `sensor_sample` | The stamp of a sensor sample |
| `trace` | The kernel tracer's event classes and event ids |
| `ushell` | The spawn request block, the startup block and the console flag values |
| `prelude` | The handle, kind, permission and error types in one import |

Source: `crates/core/abi/src/lib.rs` and the module files beside it.

### azos_libsys

Safe wrappers around the kernel's trap, so that a `no_std` program issues
syscalls without writing assembly. The trap instruction is selected per ISA:
`ecall` on riscv64 (and riscv32), `svc #0` on aarch64, `syscall` on x86_64.
The result register carries an `i64`; a negative value is an error. How to
write a program against it is in [sdk.md](sdk.md#libsys).

| Module | Contents |
|--------|----------|
| crate root | The syscall wrappers, the `invoke` entry, the typed capability calls, fast IPC, the vDSO clock, `Lock` |
| `hwcap` | The bits of the vDSO hardware-capability word, per ISA |
| `ioring` | Ring-3 view of an io_ring page and a producer/consumer over it (`Ring`) |
| `pipe` | The POSIX pipe ends a process holds, over `azos_bytepipe` |
| `dev` | Clients of the `azos_devif` interfaces (`lookup`, `Ep`, `Regs`) |
| `utest` | The test harness of user code |

The helpers that issue no trap live in `crates/core/libsys/src/pure.rs`, which
`azos_stdrt` includes by path.

Source: `crates/core/libsys/src/lib.rs`, `ioring.rs`, `pipe.rs`, `dev.rs`,
`utest.rs`, `pure.rs`.

### azos_idl

An interface is a Rust trait annotated `#[azos_interface(id = N, level = L)]`.
From one op table the attribute generates the server dispatcher, an
endpoint-call stub, a direct-call stub, a ring stub (`<Name>Ring`: each call
queued as one io_ring entry, no trap) and the caller's trait that the stubs
implement. [idl.md](idl.md#generated-items) lists every generated item and the
wire form.

The attribute itself is a proc macro in `crates/core/idl-macros`
(`azos_idl_macros`, built for the host); `azos_idl` re-exports it. The crate
also holds `Transport`, `Wire`, `Cap<T>`, `IdlError` and the support the
generated stubs call.

Source: `crates/core/idl/src/lib.rs`, `crates/core/idl/src/lint.rs`,
`crates/core/idl-macros`.

### azos_devif

The interfaces of the services the kernel hosts and of the devices a driver
endpoint serves. Each is an `#[azos_interface]` trait: the kernel serves it from
the endpoint a topology row grants, a ring-3 driver serves the same trait from
its own endpoint, and the client stub does not know which. The badge of the
endpoint names the resource; the rights are the op classes the holder may use
(`READ` observes, `WRITE` acts, `EXEC` controls).

Each interface module exports the trait, `<Name>Call`, `<Name>Client`,
`<Name>Idl` and an `<NAME>_ID` constant; `time` holds only `TIME_ID`. The
registry `IFACES` maps a topology target `<iface>[.<resource>]` to an
interface and a badge (`parse_target`, `by_name`, `by_key`); its fields are
described in [idl.md](idl.md#interface-ids-and-the-registry). The interfaces
the kernel can host, which are the rows of `IFACES`:

| Interface | Module | Resource spelling |
|-----------|--------|-------------------|
| `Entropy` | `entropy` | none |
| `LinkKey` | `linkkey` | none |
| `Keys` | `keys` | none |
| `Power`, `EnergyPolicy` | `power` | none (targets `power`, `energypolicy`) |
| `PowerAssert` | `power_assert` | none (target `powerassert`) |
| `Authority` | `authority` | none |
| `Flight`, `Behavior`, `Config`, `Ota` | `families` | none |
| `Gpio` | `gpio` | `gpio.<controller>.<pin>`, `gpio.<pin>` (controller 0) |
| `I2c` | `i2c` | `i2c.<bus>.<address>` |
| `Spi` | `spi` | `spi.<bus>.<chip select>` |
| `Can` | `can` | `can.<controller>` |
| `Adc` | `adc` | `adc.<channel>` |
| `Uart` | `uart` | `uart.<port>` |
| `Pwm` | `pwm` | `pwm.<channel>` |
| `Motor` | `motor` | `motor.<wheel>` |
| `Sensor` | `sensor` | `sensor.<type>` |
| `Block` | `block` | `block.gpt.<GUID>`, `block.install_target` |
| `Clock` | `clock` | none |
| `Vm`, `Vcpu` | `vm` | `vm.<n>`, `vcpu.<n>.<k>` |
| `Net` | `net` | none |
| `Display` | `display` | `display.<connector>` |
| `MemCtl` | `memctl` | none |
| `Sound` | `sound` | `sound.<device>`; the ring-3 audio server serves it on `endpoint.audio` |
| `Volume` | `volume` | `volume.<n>` (0 the boot volume, `n` the topology's `n`-th volume row) |
| `Frame` | `frame` | `frame.<camera>` |
| `time` endpoint | `time` | none |

The interfaces only a ring-3 task serves, which have no `IFACES` row:

| Interface | Module | Served by |
|-----------|--------|-----------|
| `Buzzer` | `buzzer` | the buzzer driver, on `endpoint.buzzer` |
| `PowerMon` | `powermon` | the INA219 driver, on `endpoint.powermon` |
| `VmCtl` | `vmctl` | `VMMD.ELF`, on `endpoint.vmctl` |
| `Infer` | `infer` | the inference service, on `endpoint.infer` |
| `Input` | `input` | `INPUTD.ELF`, on `endpoint.input` |
| `Acpi` | `acpi` | reserved for the ACPI namespace service, on `endpoint.acpi`: no image serves it yet |

`fs` holds the file protocol, `Node` (an open file) and `Dir` (a directory).
The kernel serves its ops as the `SYS_INVOKE` ops of a `Cap<File>` and a
`Cap<Dir>`; a file system served from ring 3, such as `ext4d`, answers the
same interface on an endpoint.

`outcome` holds the outcome codes an op answers with (`outcome::REFUSED`,
`outcome::NOT_READY`, ...), and `call_slot` the state of a kernel call task.

Source: `crates/core/devif/src/lib.rs` and the module files beside it.

### azos_rings

Two ring shapes, as typed in-process values and as views over a shared-memory
region.

| Shape | Behaviour |
|-------|-----------|
| `Queue` | SPSC and backpressured; every item is consumed once. A full ring hands the item back or drops and counts it, chosen by `Full` |
| `Log` | One writer, sequence-numbered slots, overwrite-oldest, any number of readers each with a private cursor; a reader that falls behind is told how many items it lost |

The `region` module holds the shared-memory forms over one SPSC index
protocol: `SpscRing` (one `u64` per slot), `SpscSlots` (`W` words per slot),
`SpscBytes` (byte slots with variable-length payloads) and `SpscStream` (a
byte stream). Each is cut from a `SharedMap`, the memory a program mapped, which
checks the shape once. Beside them, `trace` holds the per-CPU trace record rings and
`record` the record substrate: one overwrite ring per record source, every
record behind the same `Envelope`, and one reader, `Merge`, that takes them
all in time order. The doorbell is a trait; the ring is pure `no_std`.

Source: `crates/core/rings/src/lib.rs`, `queue.rs`, `log.rs`,
`crates/core/rings/src/region/mod.rs`, `crates/core/rings/src/region/record.rs`.

### azos_bytepipe

The POSIX byte pipe as a `SpscStream` in a `Cap<Shm>` region, a header of end
counts and sleep events beside it, and the futex as the doorbell. It provides
EOF when the last writer closes, `BrokenPipe` when no reader is left, `O_NONBLOCK`
and `PIPE_BUF` atomic writes. `BytePipe` is the pipe, `End` names a side,
`PipeError` and `Slept` are its results, and the `Sys` trait is what the pipe
needs from the system (the futex calls).

Source: `crates/core/bytepipe/src/lib.rs`.

### azos_arch_api

What the kernel needs from an architecture, not how an architecture provides
it. Every ISA crate (`azos_arch_riscv64`, `azos_arch_aarch64`,
`azos_arch_x86_64`) implements this surface. The traits (`Cpu`, `Interrupts`,
`Mmu`, `Boot`, `Vector`, `Pmu`, `Hypervisor`, and the platform contract
`ArchPlatform` and `ArchEntry`) and most helper modules are described in
[hal.md](hal.md#the-azos_arch_api-contract). Three helper modules are not
listed there:

| Module | Contents |
|--------|----------|
| `clock_scale` | A hardware counter's rate converted to Kconfig `TIMER_FREQ` and back |
| `ioport` | Ring-3 port I/O: the ports a thread has open (`PortGrant`) and the ISA mechanism that enforces them (`IoPorts`) |
| `mmio` | Device registers: the one way the tree reads and writes MMIO, in the kernel and in a ring-3 driver |

Source: `arch/api/src/lib.rs`, `contract.rs`, `clock_scale.rs`, `ioport.rs`,
`mmio.rs`.

### azos_stdrt

The functions that `library/std/src/sys/*/azos.rs` calls: traps, handles, the
vDSO clock, threads over `SYS_THREAD_CREATE`, futexes, the hardened allocator, the
console and the startup block, with no `errno` and no POSIX. It is linked into
`std` through its `rustc-dep-of-std` feature (`tools/build/sdk_std.py`) and is
not used by a program directly. What each part of `std` maps to is in
[sdk.md](sdk.md#what-the-port-maps-to).

| Modules | Compiled | Rendered by `make doc` |
|---------|----------|------------------------|
| `pure`, `fspure`, `netpure`, `tls`, `entropy`, `terminal` | on every target | yes |
| `sys`, `start`, `time`, `mem`, `alloc`, `thread`, `futex`, `console`, `fs`, `net` | only on `target_os = "azos"` | no |

`make doc` does not build for `target_os = "azos"`, so read the second row's
module documentation in `crates/core/stdrt/src/<module>.rs`. The `std` overlay
itself is in `sdk/std`.

Source: `crates/core/stdrt/src/lib.rs`, `sdk/std`, `tools/build/sdk_std.py`.
