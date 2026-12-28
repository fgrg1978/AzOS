<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Configuration

AzOS is configured with Kconfig. The Kconfig files are the only source of what a build
contains and how it is sized; there is no second table in a Makefile, a cargo manifest or
a script. This page is the configuration guide: the layout of the Kconfig tree, the axes
and presets, the defconfig matrix, the bridge to cargo, how to add an option, and the
index of every option. Build commands are in [building.md](building.md).

## Layout

Source: `Kconfig`, `config/Kconfig`, `config/*/Kconfig.*`, `third_party/ports/Kconfig`, `tools/lint/kconfig_lint.py`.

The root `Kconfig` sources `config/Kconfig`, which declares the menus and sources one topic
file per subject. A topic file holds only its symbols (and its own sub-menus); `.config` is
generated and ignored by git.

A topic whose code lives in one directory keeps its Kconfig file there, as Linux does:
`config/Kconfig` sources it by its path inside the menu it declares, and the axes, the
defconfigs, the fragments and the limits stay under `config/`. `kconfig_lint.py` refuses a
symbol of such a file that code outside its directory reads and no file of its directory
names, unless that code reads it through what the build generates (the `azos_limits`
constants, its cargo feature, `.config` in `mk/` and `tools/build/`); and it refuses a
Kconfig file no `source` line loads.

| Directory | What its files hold |
|---|---|
| `config/axes/` | The profile axes: the preset, the hardware class, structure, real-time class, security posture (with the mitigation switches it sets), virtualization role, build type, the application domain (`USE`), and the Linux personality. |
| `config/arch/` | The ISA choice, one file per ISA for its baseline level and extensions, and the board choice with its platform addresses. |
| `config/kernel/` | The core kernel: scheduler, IPC and capabilities, synchronization, memory management, kernel tasks, energy and thermal, panic and crash dump, hardening, live patches, tracing and logging, the lock dependency checker, decision records, and AzOS-micro. |
| `config/subsys/` | Subsystems and drivers: storage, file systems, network, RPC, network services, the signed topology, secure boot, entropy and TPM, the keystore, packages, drivers, USB, display and input, console and login, audio, OTA. The application domains too, shown only for their `USE`: the robot domain (`Kconfig.robot`). |
| `config/limits/` | The resource cap table: the integers that bound a static table, with defaults per hardware class. |
| config/Kconfig.userspace | Generated at every parse by `tools/build/gen_userspace_kconfig.py` from the directories under `userspace/`; never committed. |
| `config/fragments/`, `config/defconfigs/` | The defconfig matrix (below). |

The topic files, in menu order:

| File | Topic |
|---|---|
| `config/axes/Kconfig.preset` | `PRESET`, the one choice a defconfig needs |
| `config/axes/Kconfig.hwclass` | `HWCLASS`: the hardware class, the tier the limits key on |
| `config/axes/Kconfig.structure` | `STRUCTURE`: where the drivers run |
| `config/axes/Kconfig.rt` | `RT`: the real-time class |
| `config/axes/Kconfig.security` | `SECURITY` and the mitigation switches it sets |
| `config/axes/Kconfig.virt` | `VIRT` and the hypervisor core (`HV`) |
| `config/axes/Kconfig.build` | `BUILD_TYPE` and the test machinery (ktest, canaries, chaos, census, boot bench) |
| `config/axes/Kconfig.use` | `USE`, derived from the preset |
| `crates/domains/robot/Kconfig.robot` | The robot domain: robot type, safety layer, RC input |
| `config/arch/Kconfig.isa` | ISA choice, FP state format, page size |
| `config/arch/Kconfig.isa-riscv64`, `-aarch64`, `-x86_64` | Each ISA's baseline level and extensions (n / probe / require) |
| `config/arch/Kconfig.platform` | Board, SoC frameworks, platform addresses |
| `config/limits/Kconfig.limits` | The resource cap table |
| `crates/core/sched/Kconfig.sched` | Scheduler: tick, classes, balancer, QoS, threaded IRQs |
| `crates/core/ipc/Kconfig.ipc` | IPC, the syscall entry and capabilities |
| `crates/core/sync/Kconfig.sync` | Locks, futexes, RCU and lock-wait instructions |
| `crates/core/mm/Kconfig.mm` | TLB, kernel heap, reclaim, swap, page zones |
| `kernel/src/tasks/Kconfig.tasks` | Kernel task priorities, supervised restarts, driver placement |
| `crates/core/energy/Kconfig.energy` | Energy accounting and thermal management |
| `kernel/src/trap/Kconfig.panic` | Panic policy and crash dump |
| `config/kernel/Kconfig.hardening` | User allocator, slab, KASLR, control-flow integrity notes |
| `kernel/src/boot/Kconfig.livepatch` | Kernel live patches |
| `crates/drivers/block/Kconfig.storage` | The block request layer |
| `crates/fs/Kconfig.fs` | File system write-back and deferred free |
| `crates/net/stack/Kconfig.net` | Ethernet and the TCP/IP stack |
| `userspace/services/rpcsrv/Kconfig.rpc` | The RPC link between nodes |
| `kernel/src/tasks/Kconfig.ntp` | The time client and server |
| `userspace/services/zenohd/Kconfig.zenoh` | The Zenoh gateway |
| `userspace/services/ptpd/Kconfig.ptpd` | The PTP daemon |
| `userspace/services/mcpd/Kconfig.mcp` | The MCP bridge |
| `userspace/services/sshd/Kconfig.sshd` | The SSH server |
| `crates/core/topology/Kconfig.topology` | The signed topology: source, binding, sizing |
| `kernel/src/boot/Kconfig.secure-boot` | Secure boot and link provisioning enforcement |
| `kernel/src/boot/Kconfig.entropy` | Entropy sources and the TPM |
| `kernel/src/boot/Kconfig.keystore` | The keystore |
| `crates/core/pkg/Kconfig.packages` | Signed application packages |
| `config/subsys/Kconfig.drivers` | Per-driver placement (kernel or ring 3), the safety-read list and the az modules |
| `crates/drivers/net/Kconfig.nic`, `.e1000e`, `.igc` | NIC tuning and the e1000e and igc drivers |
| `crates/drivers/wdt/Kconfig.wdt`, `.wdt-jh7110` | Watchdogs and the Raspberry Pi firmware channel |
| `crates/drivers/hwbus/Kconfig.hwbus` | Hardware bus autobind |
| `crates/drivers/console/Kconfig.uart` | UART bridge, divisor and FIFO depth |
| `crates/drivers/pci/Kconfig.pci` | The PCI bus |
| `crates/drivers/block/Kconfig.nvme-ahci` | NVMe and AHCI |
| `crates/drivers/virtio/Kconfig.virtio-input-snd` | virtio input and sound |
| `crates/drivers/input/Kconfig.ps2` | PS/2 |
| `crates/drivers/rtc/Kconfig.rtc` | Real-time clocks |
| `crates/drivers/bus/Kconfig.spi`, `.can`, `.i2c` | The SPI, CAN and I2C buses |
| `crates/drivers/sensor/Kconfig.ads1115` | The ADS1115 converter |
| `crates/drivers/gpio/Kconfig.gpio` | GPIO controllers |
| `crates/drivers/base/Kconfig.sensor` | Sensor instances and stream depth |
| `crates/domains/robot/Kconfig.sensors` | Sensor rates and digital lines |
| `crates/core/devhost/Kconfig.wakelocks`, `.frame` | Device wakelocks and the frame class |
| `kernel/src/tasks/Kconfig.camera` | The camera capture period |
| `crates/drivers/iommu/Kconfig.dma-iommu` | DMA domains and the IOMMU |
| `kernel/src/boot/Kconfig.proxy` | In-kernel calls to ring-3 drivers |
| `crates/drivers/usb/Kconfig.usb` | USB host stack and class drivers |
| `userspace/services/compositor/Kconfig.display` | Display, framebuffer, input server, compositor |
| `crates/drivers/console/Kconfig.console` | Console, user shell and login |
| `config/axes/Kconfig.personality` | Linux compatibility (ABI, runtime, driver layer) |
| `userspace/services/audiod/Kconfig.audio` | The audio server's policy |
| `crates/core/ota/Kconfig.ota` | OTA firmware updates |
| `third_party/ports/Kconfig` | The ported programs (ripgrep, fd, kibi) |
| `crates/core/trace/Kconfig.trace` | Logging, tracing, profiling, inspection |
| `crates/core/sync/Kconfig.lockdep` | The lock dependency checker |
| `crates/core/decision/Kconfig.decisions` | Decision records |
| `config/kernel/Kconfig.micro` | AzOS-micro, the MCU kernel |

`tools/lint/kconfig_lint.py` enforces the single-source rules: every `# cargo-feature:` tag
names a feature of `kernel/Cargo.toml` and sits in a `config` block of an existing symbol,
each feature has exactly one owning symbol, no `select` forces a visible symbol,
`kernel/Cargo.toml` has no `default` features, every symbol has a reader (code, the build
or another symbol), no symbol is defined twice, and no symbol's defaults all give one
value.

## Axes and presets

Source: `config/axes/`, `tools/lint/check_presets.py`.

One `PRESET` choice sets the defaults of every axis, and through them the options the axes
own. A preset works through `default ... if PRESET_*` lines and `imply`; it never `select`s,
so a value set by hand wins. A hard incompatibility is a `depends on`.

The security posture is one switch: changed by hand, it gives every option the value it has in
an image that started with that posture, except the options a person set. In `make config` they
move as soon as the posture changes. In `.config`, change the `CONFIG_SECURITY_*` line and run
`make olddefconfig` (`tools/build/kconfig_level.py`): it says how many options moved, names the
ones kept that are weaker than the new posture, and refuses one the posture does not offer. A
`.config` holds a line for every option, so what counts as set by a person is a value that is
not the default; one set by hand to the default it already had moves with the rest. `make build`
stops on a `.config` whose posture was edited and whose options have not followed.
`CONFIG_SECURITY_LEVEL_SAVED` in the file says which posture its lines were written under. An
expanded `.config` from an older tree has no such line: where its options are those of another
posture than the one it asks for, `make olddefconfig`, `make config` and `make build` stop, and
the message gives the line that lets the options follow and the one that keeps them.
`python3 tools/lint/kconfig_posture.py` checks it for every preset, posture, ISA and build type.

| Axis | Symbols | Values | What it decides |
|---|---|---|---|
| Preset | `PRESET_*` | `GENERIC`, `ROBOT`, `INDUSTRIAL`, `AUTOMOTIVE`, `FIRMWARE`, `IOT_HMI`, `WEARABLE`, `GATEWAY`, `DESKTOP`, `SERVER` | The starting value of all other axes. |
| Use | `USE_*` | one per preset that something reads | Which crates are linked (`USE_ROBOT` links the robot crates under `crates/domains/robot/`) and which menus show. Derived from the preset (`def_bool`), never asked. Every use links the shared actuation authority. |
| Hardware class | `HWCLASS_*` | `EMBEDDED`, `SBC`, `DESKTOP`, `SERVER` | The resource-limit tier: embedded the smallest tables, `SBC` and `DESKTOP` the edge tables, `SERVER` the fleet tables. |
| Structure | `STRUCTURE_*` | `HYBRID`, `RING3_DRIVERS` | Where drivers run: each as its own placement choice says, or every placeable driver in ring 3. Drivers a safety decision reads have no placement choice and stay in the kernel. |
| Real-time class | `RT_*` | `NONE`, `SOFT`, `HARD`, `MIXED` | What the image promises about time. Hard and mixed need memory committed at map time. |
| Security posture | `SECURITY_*` | `GENERAL`, `HARDENED`, `SEPARATION_STATIC`, `CONFIDENTIAL` | The threat model (it absorbed the separate threat choice), the mitigation defaults and mandatory OTA signatures. |
| Virtualization role | `VIRT_*` | `NONE`, `HOSTED`, `SPLIT`, `STATIC` | The hypervisor role (see [virtualization.md](virtualization.md)). |
| Build type | `BUILD_TYPE_*` | `DEV`, `RELEASE`, `CERTIFIABLE` | Named by the defconfig, not keyed on the board or the preset: release is the default. A release build forces off the test-only machinery (`KTEST`, `CHAOS`, `CANARY_RUNTIME`) and refuses the test signing key. |

| Preset | USE | Real-time class | Security | Notes |
|---|---|---|---|---|
| Generic | generic | none | general | General-purpose kernel. |
| Robot | robot | hard | hardened; general in a development build | Links the robot crates; write-ahead receipts for ring-3 motor ops. |
| Industrial | industrial | hard | separation, static | `VIRT` static; memory committed at map time. |
| Automotive | automotive | hard | separation, static | As industrial. |
| Firmware | (none) | soft | hardened | Hardware class embedded. |
| IoT / HMI | iot-hmi | soft | hardened | Display, touch, battery. |
| Wearable | wearable | soft | hardened | Hardware class embedded. |
| Gateway | gateway | soft | hardened | Larger network tables. |
| Desktop | desktop | soft | hardened | Hardware class desktop; native userland; demand paging; `VIRT` hosted on x86_64 and aarch64; PCI disks and NICs behind the IOMMU; the framebuffer the firmware leaves on (`FB_GENERIC`). |
| Server | server | none | hardened | Hardware class server; native userland; `VIRT` hosted on x86_64 and aarch64; PCI disks and NICs behind the IOMMU. |
| IA | desktop | soft | hardened | The desktop plus the accelerator contract (`ACCEL`); `make check-presets` names every option it sets apart from the desktop. |

In the desktop, server and ia presets a PCI driver binds only behind an IOMMU unit
(`DMA_MASTER_NEEDS_IOMMU`). `make qemu QEMU_DISK=nvme` or `QEMU_DISK=sata` boots the system
volume from that bus with the machine's IOMMU (q35 with AMD-Vi on x86_64); `QEMU_IOMMU=off`
leaves the unit out, and the drivers are then refused. On a PC the IOMMU can be off in the firmware
setup (Intel: VT-d; AMD: IOMMU or AMD-Vi): the console then says how many disks and network cards were
left out and how to turn it on, and so does the screen when the system volume is not found.

`make check-presets` expands every preset on every ISA and hands the result to
`tools/build/kconfig_to_cargo.py`; it fails when an expansion warns, the preset is not the one
that came out, or a small board enables a Linux adapter layer or a driver its topology
does not name.

### Limits

Source: `config/limits/Kconfig.limits`.

The cap table holds only integers that bound something: a table size, a pool, a ring, a
stack, a queue depth. Its defaults key on `HWCLASS` directly (`HWCLASS_EMBEDDED`,
`HWCLASS_SBC || HWCLASS_DESKTOP`, `HWCLASS_SERVER`). Switches and tunables (priorities,
intervals, watermarks) live in the topic file of their subsystem. Two kinds of bound sit in
the table, and they are changed differently:

- **Determinism-critical**: a bound a worst-case time, a table walk, admission or an ABI is
  reasoned over (`MAX_TASKS`, `MAX_CAPS_PER_TASK`, the IPC endpoint and message bounds,
  `PI_MAX_DEPTH`, `WARRANT_DEPTH_MAX`, `WCET_MAX_POINTS`, the log ring, the futex and
  kernel-mutex hash buckets, `PMM_MAX_ORDER`, `NR_CPUS`, every stack size, the slab classes,
  `KERNEL_CMDLINE_MAX`, `VFS_MAX_MOUNTS`, ...). Raising one moves a bound the scheduler's
  admission or the topology compiler checks against.
- **Capacity**: pure size, safe to scale with RAM (`TCP_MAX_CONNS`, `MAX_SOCKETS`, the file
  descriptor and capability pools, `KERNEL_HEAP_SIZE`, the slab magazines, the swap and
  zpool sizes, the block cache, NIC and NVMe ring sizes, `TMPFS_MAX_*`, ...).

### Hardware support model

Source: `config/arch/`, `tools/build/kconfig_to_cargo.py`, `crates/core/limits/build.rs`.

Every ISA is configured the same way. Each ISA has a baseline level (`RISCV64_LEVEL`,
`AARCH64_LEVEL`, `X86_64_LEVEL`) that is the only thing codegen assumes for the whole kernel
and its user images, and is checked at boot. Each optional extension is a three-way choice:

| Value | Meaning |
|---|---|
| `n` (never) | Not used even when the CPU has it; its path is compiled out and the vDSO hwcap hides it. |
| `probe` | Compiled in, used only when the boot probe finds it, with a fallback. |
| `require` | Part of the baseline: codegen may assume it and the boot refuses a CPU without it. |

`crates/core/limits/build.rs` refuses a `.config` whose level and extensions disagree (an
extension the level includes must be `require`), and checks the kernel's target features
against the ones `tools/build/kconfig_to_cargo.py --target-features` derives.

## Defconfigs

Source: `config/fragments/`, `config/defconfigs/`, `tools/build/gen_defconfigs.py`.

A defconfig is assembled from fragments, and its name says which:

```
<preset>-<hwclass>-<arch>[-<build>][+<overlay>...]
```

| Part | Fragment | Content |
|---|---|---|
| preset | `config/fragments/presets/<preset>.frag` | `PRESET_<PRESET>=y` |
| hwclass | `config/fragments/hwclass/<hwclass>.frag` | `HWCLASS_<HWCLASS>=y`; embedded and server also name the RAM the class is built for |
| arch | `config/fragments/arch/<arch>.frag` | `ARCH_<ARCH>=y` (the level and extensions keep their Kconfig defaults) |
| build | `config/fragments/build/<build>.frag` | `BUILD_TYPE_<BUILD>=y`; no build part is the default, release |
| overlay | `config/fragments/overlays/<overlay>.frag` and `<overlay>-<arch>.frag` | what the cell needs beyond its axes (below) |

Fragments merge in that order and a later one wins. Two axis fragments that set one symbol
to different values are refused, and so are two overlays: an overlay is the only thing that
overrides an axis, and the assembled file says so in a comment where it does.

| Overlay | What it adds |
|---|---|
| `qemu` | The QEMU development and test images: the kernel log at debug. |
| `linux` | The Linux personality (`PERSONALITY_LINUX`, with `USERLAND_BOTH`), on so the gate tests it. |
| `gui` | The input server and the compositor: on QEMU's ramfb on riscv64, on a virtio-gpu device on aarch64 and x86_64; on x86_64 also the USB keyboard. |
| `hv-host`, `hv-example-guest` | The hypervisor host role (hosted) and its built-in example guest. |
| `hv-guest` | The guest kernel of `make azos-guest`: the RAM the host gives it. |
| `board-generic` | A board with no `BOARD_*` entry: what it has comes from its device tree. |
| `vf2`, `k1`, `rpi5` | A board: its `BOARD_*` entry and the lines its board defaults do not already give. |
| `limine`, `pci` | x86_64 variants: booted by Limine with a framebuffer console; the PCI storage and NIC drivers the PCI rows bind. |
| `micro` | AzOS-micro, the MCU kernel (`make micro`). |

A board overlay holds only what the firmware tables cannot give the kernel yet; the lines
that wait for the device tree or ACPI (a RAM size, a PCI configuration window, a board's
driver set) say so in their fragment.

`config/defconfigs/` holds the assembled files of the cells something builds, and nothing
else. `python3 tools/build/gen_defconfigs.py` (`make defconfigs`) rewrites them;
`python3 tools/build/gen_defconfigs.py --check`, run by `make check0`, fails when one is not what
its fragments assemble or does not keep the axes its name gives once Kconfig has expanded
it. `make defconfig` asks two questions, the ISA (the host's by default) and the domain (a preset),
and loads the QEMU development image of that pair, with the native userland
(`make defconfig ARCH=aarch64 PRESET=robot`
answers them); the pairs `tools/gate/preset_boot_green.tsv` does not list as green are marked
without a gate row (a green pair has one, `preset boot: <preset> <isa>`, that runs the three commands
and needs the selected shell to answer on a clean console; the file says why each other pair fails). `make defconfig-<name>` loads a committed defconfig into `.config` and runs
`olddefconfig`; any other name is assembled on the fly
(`make defconfig-industrial-embedded-aarch64+board-generic`).

| Defconfig | Used by |
|---|---|
| `desktop-desktop-<arch>-dev+qemu+gui`, `server-server-<arch>-dev+qemu` | Native desktop and server preset boot rows (all three ISAs) |
| `generic-sbc-<arch>-dev+qemu+linux+gui` | `make check` (all three ISAs), the gate's Linux-personality rows |
| `robot-sbc-<arch>-dev+qemu+linux+gui` | `make check CHECK_PRESET=robot`, the control kernel of `make native-not-unix` |
| `generic-sbc-<arch>-dev+qemu+native+gui` | the gate's generic image and the sealed system image row, without the Linux personality |
| `robot-sbc-<arch>-dev+qemu+native+gui` | the gate's robot rows, vsbench, the size budget (riscv64) and the KASLR images |
| `generic-sbc-riscv64-dev` | `make defconfig-generic-sbc-riscv64-dev`, the fallback when there is no `.config` |
| `generic-embedded-riscv64+board-generic`, `generic-server-riscv64+board-generic` | the embedded and fleet profiles (`make build-fleet`) |
| `robot-embedded-riscv64+board-generic`, `robot-server-riscv64+board-generic` | the gate's embedded and fleet rows |
| `generic-embedded-riscv64-dev+board-generic+micro` | `make micro` |
| `generic-sbc-<arch>-dev+qemu+hv-guest`, `robot-sbc-<arch>-dev+qemu+linux+hv-host+hv-example-guest` | `make azos-guest` (riscv64, aarch64) |
| `robot-sbc-x86_64-dev+qemu+linux+limine`, `robot-sbc-x86_64-dev+qemu+linux+pci` | `make x86_64-limine`, `make x86_64-pci` and their gate rows |
| `robot-sbc-riscv64+vf2`, `robot-sbc-riscv64+k1`, `robot-sbc-aarch64+rpi5` | `make vf2`, `make k1`, `make rpi5` |

`make savedefconfig` writes the minimal form of `.config` to
`$AZOS_OUT/build/last_saved.config`.

## From Kconfig to the build

Source: `tools/build/kconfig_to_cargo.py`, `crates/core/azos-config/src/lib.rs`,
`crates/core/azos-config/src/limits.rs`, `tools/build/limits_split.py`,
`crates/core/limits/build.rs`, `crates/core/limits/src/lib.rs`,
`tools/build/gen_userspace_kconfig.py`, `tools/lib/out_dir.py`.

A Kconfig symbol reaches the build in one of two ways.

**As a constant.** `crates/core/limits/build.rs` reads `.config` (the path in
`KCONFIG_CONFIG`, else `.config` at the workspace root), validates it, and writes
`generated.rs` into the crate's output directory. Every integer, bool and string option
becomes a `pub const` of the crate `azos_limits`, named after the symbol with `CONFIG_`
stripped. Code reads it as `azos_limits::NAME`.

| `.config` value | Rust constant |
|---|---|
| `y` / `n` | `bool` |
| `0x...` | `usize` |
| decimal integer | by the symbol's suffix: `_ATTEMPTS`, `_PROBES`, `_MULT`, `_FREQ`, `_CPUS`, `_HZ`, `_MM` give `u32`; `_TICKS`, `_MS`, `_US` give `u64`; `_BYTES`, `_SIZE`, `_COUNT`, `_KB`, `_MB` and anything else give `usize` |
| anything else | `&str` |

A few keys also get an extra `_BYTES` constant (`KERNEL_HEAP_SIZE`, the `*_STACK_SIZE_KB`
keys, `OTA_MAX_IMAGE_SIZE_MB`). A bool that a valid `.config` leaves out because its menu
is hidden is filled in as `n`, so code compiled into every image can read it
(`tools/build/limits_split.py resolve`). The build
fails with the option names when a combination is invalid, for example an ISA
level that disagrees with its extensions, or a console program path that is not an 8.3 image
directly under `/fat`.

**By group.** The same constants, with the same names and values, also come split into
groups (core, sys, net, netdev, storage, drivers, robot), one crate each under
`crates/core/limits/<group>`, each over the groups below it. A crate that reads only some
groups takes `azos_limits` from one of them (`azos_limits = { package = "azos_limits_net",
path = ... }`) and keeps reading `azos_limits::NAME`. A symbol goes to the highest group
that every crate naming it reaches (`tools/build/limits_split.py`), so a new symbol needs no
entry anywhere; one that crates of two groups read goes down to the group both reach, and
`tools/lint/limits_presence_lint.py` prints it. `kconfig_to_cargo.py --select --out PATH`
(every `make` kernel build) writes `PATH.limits/<group>.config`, each file rewritten only
when its bytes change, and a group crate built with that configuration watches its own file
alone: a change to a net option rebuilds the net group and the crates above it, not the
scheduler. Without that directory every constant is in core, which every group crate
reaches, and core watches the whole configuration. `azos_limits` still reads the whole
configuration, and fails the build (after rewriting the files) when they no longer match it.

**As a cargo feature.** A symbol that owns a kernel cargo feature says so inside its own
block with a tag (below). `tools/build/kconfig_to_cargo.py` reads the tags from the Kconfig files
and turns a `.config` into cargo arguments:

| Invocation | Output |
|---|---|
| `python3 tools/build/kconfig_to_cargo.py [.config]` | `--target <triple>` and `--features a,b,...` for the kernel build |
| `--select TOKENS --out PATH [.config]` | a build selection applied to a copy of the configuration at `PATH` (the build then reads `KCONFIG_CONFIG=PATH`), and that copy's cargo arguments; see below |
| `--rustflags` / `--user-rustflags` | the ISA baseline codegen flags of the kernel / of the ring-3 images; add `--toml` for the inside of a TOML array |
| `--target-features` | the feature lists `crates/core/limits/build.rs` checks the kernel build against |
| `--sdk-env` | the environment variables of the std port layer, one per line |

The target comes from the `ARCH_*` choice: `riscv64imac-unknown-none-elf`,
`aarch64-unknown-none-softfloat` (the kernel is soft-float; ring-3 images are hard-float)
and `x86_64-unknown-none`. A `.config` whose driver placement puts a safety-read driver in
ring 3 is refused.

**A build selection.** What a gate row or a make target builds beyond its configuration
(a smoke, a canary, a driver its cell leaves off) is a selection, never a hand-written
`--features`: `CONFIG_<SYM>=<value>` tokens are Kconfig lines, a feature a symbol owns
is that symbol set to `y`, and a test hook (a feature named as a smoke, canary, probe,
... that no symbol owns) is added to the features. The copy is expanded by olddefconfig,
so a dependency that is not met is an error, not a kernel built against a configuration
that says otherwise. Any other name is refused. `make build-pci`, `make x86_64
X86_64_SELECT=...`, `make check CHECK_SELECT=...` and the gate (`tools/gate/ci_cargo.py
--select`) work this way; `tools/lint/feature_source_lint.py` fails on a kernel build that
names `--features` itself, and `tools/lint/areas/*/compile_time_hooks.tsv` lists the test hooks that
are still compile-time and why (the rest are runtime `canary=` names,
`kernel/src/canary_rt.rs`).

**Demo grants, test keys and scenarios.** Three symbols, each needing `BUILD_TYPE_DEV` and
`BOARD_QEMU`, carry what only a development QEMU image holds: `QEMU_DEMO_GRANTS` (the `pwm.0` and
`gpio.0` grants, the `endpoint.demo` and `endpoint.bench` rows), `QEMU_DEV_KEYS` (the TEST topology
and module keys) and `QEMU_DEV_SCENARIOS` (the drivetrain, the ring-3 driver starts, the simulated
GPS fix). A release or certifiable QEMU or VM image has none: it builds only with
`TOPOLOGY_PUBKEY_PATH` naming the fleet's key, and admits a native module only under a fleet module
key. `kernel/build.rs` refuses their features and every `*-canary` outside `BUILD_TYPE_DEV`;
`tools/lint/kconfig_lint.py` fails on a kernel feature that turns on a canary, a test key or a
simulated sensor without being refused there, and on a `qemu` board feature that carries any of
them; `tools/build/test_kconfig_to_cargo.py` follows the features of every shipped defconfig, as
shipped and as a release image. A gate row that boots those scenarios builds from a development
configuration.

Kconfig gives a build its defaults. A device may override a few of them at run time from
the signed key-value file the boot reads (`CONFIG.INI`, `crates/core/config`); a symbol's
help says when it is one of them.

The IPv4 address is one of them: `net_ip`, `net_mask` and `net_gateway`, or a lease with `dhcp=1`. The
built-in `net_ip` is 10.0.2.15, and the `CONFIG.INI` of a built image repeats it. With `dhcp=1` that value only
stands in until the lease ([network](network.md)), so a machine whose fixed address is 10.0.2.15 needs `dhcp=0`.

**Keys nothing reads.** The boot warns about each key of an accepted `CONFIG.INI` that no build and no program reads, with
its line and, when one is alike, the known key closest to it (`line 4: nothing reads the key motor_max_sped; the closest one
is motor_max_speed`). The line has no effect and the boot goes on. The value is never shown, and neither is a key that is
not lower-case letters, digits and `_`, since it may be part of a password. A line without `=` is not a setting and is not
reported. `config set` warns in the same way on the kernel's console and stores the key, and
`tools/sign/gen_config_sig.py --config-sidecar` warns and signs: a newer kernel or program may read it. A new key goes into the list of `crates/core/config/src/known.rs`.

**Keys that protect.** A person's stop and its watchers depend on seven keys of `CONFIG.INI`:

| Key | Takes | Absent |
|---|---|---|
| `estop_gpio_pin` | 0 to 63, or 255 for no button | 255 |
| `watchdog_ms` | 100 to 60000 | 500 |
| `net_ip`, `net_gateway` | a dotted address | the value in force |
| `net_mask` | a dotted mask, ones then zeros | the value in force |
| `dhcp` | 0 or 1 | 0 |
| `sched_hz` | a number; one outside `SCHED_HZ_FLOOR` to `SCHED_HZ` runs at `SCHED_HZ` | the rate in force |

A value may have blanks around it and a `#` comment after it. Anything else in one of these keys (no value, a word, a
number out of range or cut, a line past the size of the table) is not taken for an absent key. The value in force
stays. `config set` answers `Invalid`. A boot that finds one in the signed file names the key on the console, starts with
the e-stop latched and records it (`SAFETY_ESTOP`, action 27). For `net_ip`, `net_mask`, `net_gateway` and `dhcp` it latches only in a build
whose stop comes in by the network (`ESTOP_INGRESS_ETH`, `ESTOP_INGRESS_UDP`). The boot latches in the same way when the
file is refused for a repeated key and names one of them, when no kill switch reads the `estop_gpio_pin` that is set, and when the signed
topology (the fence's position sources, the battery rows, the safe states) is refused on a device that accepted one before.
The operator's signed release lifts the latch, which outlives a restart: correcting the file alone does not. With no `[operator]`
key in force, because the topology has none or was refused, nobody can release it. The boot says so, and it takes a signed
topology with that key. The thresholds of the fence, of the receiver's link and kill
channel and of the battery's cell voltage are Kconfig options, which the build checks.

## Adding an option

Source: `tools/build/kconfig_to_cargo.py`, `tools/lint/kconfig_lint.py`, `crates/core/limits/build.rs`.

1. **Declare it** in the topic file that owns its subject (a table bound in
   `config/limits/Kconfig.limits`, a switch or tunable next to its subsystem), with a type,
   a prompt (or none for a derived symbol), a `default` per hardware class where the value
   is a size, and a `help` text that says what it costs:
   ```
   config MY_TABLE_ENTRIES
       int "Entries in my table"
       range 8 4096
       default 16   if HWCLASS_EMBEDDED
       default 1024 if HWCLASS_SERVER
       default 64
       help
         What the table holds, and the cost in RAM per entry.
   ```
   Presets and axes set defaults through `default ... if` and `imply`. Do not `select` a
   symbol that has a prompt (`tools/lint/kconfig_lint.py` refuses it); use `depends on`. A new
   subject gets its own topic file, sourced from `config/Kconfig` inside its menu.
2. **Use it.** For a size or a switch, import it: `azos_limits::MY_TABLE_ENTRIES`. A new
   symbol needs a real consumer (`tools/lint/kconfig_lint.py` refuses a symbol nothing reads,
   a symbol defined twice, and a symbol whose defaults all give one value).
3. **If it selects code**, give the symbol a cargo feature: add `# cargo-feature: my-feature`
   as the first line of its block, and declare `my-feature` in `kernel/Cargo.toml`. One
   symbol owns one feature, and the tag must sit inside a `config` block. A kernel
   feature that no symbol owns must be a test hook by name (`tools/lint/kconfig_lint.py`).
4. **If it is a program under `userspace/`,** do not write Kconfig by hand: add
   `[package.metadata.azos]` to the crate's `Cargo.toml` (`images`, `topology`, `default`,
   `start`); `tools/build/gen_userspace_kconfig.py` generates the options.
5. **If a defconfig needs a non-default value**, set it in the fragment that owns the
   reason (an overlay for a board or a test image, never a generated defconfig), then run
   `python3 tools/build/gen_defconfigs.py`.
6. **Refresh and check.**
   ```sh
   make olddefconfig         # update .config with the new symbol's default
   make check-presets        # every preset still expands on every ISA
   python3 tools/lint/kconfig_lint.py
   python3 tools/build/gen_feature_matrix.py   # regenerate Documentation/os-feature-matrix.md
   python3 tools/build/gen_domain_matrix.py    # regenerate Documentation/domain-matrix.md
   python3 tools/build/gen_config_index.py     # regenerate the option index below
   make check0               # type-check the three ISAs and run the host suites the diff reaches
   ```

[os-feature-matrix.md](os-feature-matrix.md) lists every switch and choice with its value in
each defconfig. It is generated by `tools/build/gen_feature_matrix.py`, and `make check0` fails
when it, the defconfigs or the index below are stale.

[domain-matrix.md](domain-matrix.md) answers the other question: for each domain (a preset and the
hardware class it yields), which options can be enabled and which are on by default. It is generated by
`tools/build/gen_domain_matrix.py` (regenerate it when a dependency or a preset default changes;
`make check0` fails when it is stale). `tools/lint/domain_scope_lint.py` checks the families that must
exist in one domain only, listed in `tools/lint/domain_scope.tsv`.

A value is changed with `make config` (menuconfig), `make nconfig`, `make oldconfig`
(ask for new symbols) or `make olddefconfig` (take defaults).

## Option index

Generated by `python3 tools/build/gen_config_index.py` from the Kconfig tree: one row per declared
symbol, the topic file that declares it, and its prompt.
The index lists every declared option: 2136.

| Option | File | Description |
|--------|------|-------------|
| `A64_AES_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_AES_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_AES_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_BTI_ENFORCE` | `config/arch/Kconfig.isa-aarch64` | Enforce BTI on the kernel's text (guarded pages) |
| `A64_BTI_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_BTI_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_BTI_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_CONTIG_HINT` | `config/arch/Kconfig.isa-aarch64` | Contiguous hint: 64 KiB runs of 16 pages (4 KiB granule) |
| `A64_CRC32_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_CRC32_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_CRC32_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_DIRTY_FAULT` | `config/arch/Kconfig.isa-aarch64` | Dirty state by page fault where TCR_EL1.HD is off |
| `A64_E0PD_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_E0PD_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_E0PD_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_EFI_ENTRY` | `config/arch/Kconfig.isa-aarch64` | UEFI application (BOOTAA64.EFI) beside the Image |
| `A64_ERRATUM_835769` | `config/arch/Kconfig.isa-aarch64` | Compile the kernel around Cortex-A53 erratum 835769 |
| `A64_GCS_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_GCS_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_GCS_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_HAFDBS_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_HAFDBS_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_HAFDBS_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_HW_DIRTY` | `config/arch/Kconfig.isa-aarch64` | Hardware dirty state (TCR_EL1.HD, DBM leaves) |
| `A64_LSE_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_LSE_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_LSE_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_MIT_BHB_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `A64_MIT_BHB_PROBE` | `config/axes/Kconfig.security` | probe: mitigate an affected core; the firmware call, else the largest loop count, for a core on no list |
| `A64_MIT_BHB_REQUIRE` | `config/axes/Kconfig.security` | require: refuse a core left vulnerable or on a guessed loop count |
| `A64_MIT_BHB_SAFE_MIDR` | `config/axes/Kconfig.security` | Spectre-BHB: one core the deployment declares not affected (MIDR_EL1 bits 31:24 and 15:4; 0: none) |
| `A64_MIT_MELTDOWN_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `A64_MIT_MELTDOWN_PROBE` | `config/axes/Kconfig.security` | probe: say so when the core is affected or unknown |
| `A64_MIT_MELTDOWN_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on a core affected or unknown |
| `A64_MIT_SPECTRE_V2_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `A64_MIT_SPECTRE_V2_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the core is affected, say so when the tree cannot |
| `A64_MIT_SPECTRE_V2_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected core the tree cannot mitigate |
| `A64_MIT_SSB_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `A64_MIT_SSB_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the core is affected, say so when the tree cannot |
| `A64_MIT_SSB_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected core the tree cannot mitigate |
| `A64_MPAM_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_MPAM_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_MPAM_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_MTE_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_MTE_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_MTE_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_PAN_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_PAN_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_PAN_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_PAUTH_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_PAUTH_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_PAUTH_PROC_KEYS` | `config/arch/Kconfig.isa-aarch64` | Per-process pointer-authentication keys (APIA, APIB, APDA, APDB, APGA) |
| `A64_PAUTH_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_PMULL_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_PMULL_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_PMULL_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_PMU_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_PMU_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_PMU_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_POE_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_POE_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_POE_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_RNG_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_RNG_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_RNG_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_S1PIE_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_S1PIE_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_S1PIE_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_SHA2_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_SHA2_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_SHA2_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_SPECRES_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_SPECRES_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_SPECRES_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_SVE_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_SVE_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_SVE_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_TLBIRANGE_MIN_PAGES` | `crates/core/sync/Kconfig.sync` | aarch64: smallest shootdown that uses a TLB range invalidation (pages) |
| `A64_TLBIRANGE_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_TLBIRANGE_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_TLBIRANGE_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `A64_VA_39` | `config/arch/Kconfig.isa` | 39 bits: 256 GiB of RAM, devices below 512 GiB |
| `A64_VA_48` | `config/arch/Kconfig.isa` | 48 bits: 128 TiB of RAM, devices below 256 TiB |
| `A64_WFET_TICKS` | `crates/core/sync/Kconfig.sync` | aarch64: WFET deadline (generic counter ticks) |
| `A64_WFXT_NEVER` | `config/arch/Kconfig.isa-aarch64` | n: never use it |
| `A64_WFXT_PROBE` | `config/arch/Kconfig.isa-aarch64` | probe: use it when the boot finds it, fall back otherwise |
| `A64_WFXT_REQUIRE` | `config/arch/Kconfig.isa-aarch64` | require: baseline; refuse to boot without it |
| `AARCH64_LEVEL_8_0` | `config/arch/Kconfig.isa-aarch64` | Armv8.0 (Cortex-A53/A72, QEMU virt; the default) |
| `AARCH64_LEVEL_8_1` | `config/arch/Kconfig.isa-aarch64` | Armv8.1 (+ LSE atomics, CRC32, RDM, PAN, VHE) |
| `AARCH64_LEVEL_8_2` | `config/arch/Kconfig.isa-aarch64` | Armv8.2 (+ PAN2, DC CVAP, UAO: Cortex-A55/A76, Raspberry Pi 5) |
| `AARCH64_LEVEL_8_3` | `config/arch/Kconfig.isa-aarch64` | Armv8.3 (+ PAuth, RCpc, JSCVT, FCMA) |
| `AARCH64_LEVEL_8_4` | `config/arch/Kconfig.isa-aarch64` | Armv8.4 (+ DIT, FlagM, RCpc2, DotProd) |
| `AARCH64_LEVEL_8_5` | `config/arch/Kconfig.isa-aarch64` | Armv8.5 (+ BTI, SB, FlagM2, FRINTTS) |
| `AARCH64_PAGE_16K` | `config/arch/Kconfig.isa` | 16 KiB |
| `AARCH64_PAGE_4K` | `config/arch/Kconfig.isa` | 4 KiB |
| `AARCH64_PAGE_64K` | `config/arch/Kconfig.isa` | 64 KiB (48-bit VA, 3 levels) |
| `ACCEL` | `config/subsys/Kconfig.accel` | Accelerator contract |
| `ACCEL_BACKEND_SOFT` | `config/subsys/Kconfig.accel` | Software backend (CPU) |
| `ACCEL_CONTEXTS` | `config/subsys/Kconfig.accel` | Accelerator contexts: client Domains attached at once |
| `ACCEL_DEVICE_KIB` | `config/subsys/Kconfig.accel` | Accelerator memory the software backend offers (KiB) |
| `ACCEL_DOMAIN_KIB` | `config/subsys/Kconfig.accel` | Accelerator memory one Domain may reserve (KiB) |
| `ACCEL_DOMAIN_SLICE_US` | `config/subsys/Kconfig.accel` | Accelerator time one Domain may reserve per period (microseconds) |
| `ACCEL_EXAMPLE` | `config/subsys/Kconfig.accel` | Start the accelerator example at boot |
| `ACCEL_JOB_MAX_DIM` | `config/subsys/Kconfig.accel` | Accelerator job: largest dimension |
| `ACCEL_PERIOD_US` | `config/subsys/Kconfig.accel` | Accelerator accounting period (microseconds) |
| `ACPID_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | ACPID.ELF namespace and values (4 KiB working pages) |
| `ADS1115_CONVERSION_POLL_ITERS` | `crates/drivers/sensor/Kconfig.ads1115` | ADS1115 ADC: most config-register polls of one blocking read |
| `ADS1115_PIPELINE` | `crates/drivers/sensor/Kconfig.ads1115` | ADS1115 ADC: pipelined battery reading (no conversion polling) |
| `AHCI_LINK_SLEEP` | `crates/drivers/block/Kconfig.storage` | SATA: the link sleeps while the disk is idle |
| `AHCI_NCQ_DEPTH` | `config/limits/Kconfig.limits` | AHCI command slots (native command queuing depth; 1: one at a time) |
| `AHCI_XFER_KB` | `config/limits/Kconfig.limits` | AHCI bounce buffer (KiB; one command's largest transfer) |
| `ALLOC_RANDOM` | `config/kernel/Kconfig.hardening` | Randomize allocation order (slab carve order, buddy list order) |
| `ARCH_AARCH64` | `config/arch/Kconfig.isa` | AArch64 (Armv8.0-A and later) |
| `ARCH_HAS_HYP_MONITOR` | `config/axes/Kconfig.virt` | (no prompt — internal/derived) |
| `ARCH_RISCV64` | `config/arch/Kconfig.isa` | RISC-V 64-bit (rv64imac / rv64gc) |
| `ARCH_X86_64` | `config/arch/Kconfig.isa` | x86_64 |
| `ARP_CACHE_SIZE` | `crates/net/stack/Kconfig.net` | ARP cache entries |
| `ARP_PENDING_SIZE` | `crates/net/stack/Kconfig.net` | Outstanding ARP requests remembered |
| `ASID_BITS` | `crates/core/mm/Kconfig.mm` | Address-space ID width the allocator uses (bits) |
| `ASYNC_LEND_EDGES` | `config/limits/Kconfig.limits` | Asynchronous priority lends alive at once |
| `AUDIOD` | `userspace/services/audiod/Kconfig.audio` | Audio server (AUDIOD.ELF): mixes the clients' streams into the one device stream |
| `AUDIOD_PUMP_LEVEL` | `userspace/services/audiod/Kconfig.audio` | Audio server: the mixer's real-time band level |
| `AUDIOD_PUMP_PERIOD_US` | `userspace/services/audiod/Kconfig.audio` | Audio server: the mixer's reservation, period (us) |
| `AUDIOD_PUMP_RUNTIME_US` | `userspace/services/audiod/Kconfig.audio` | Audio server: the mixer's reservation, run time per period (us) |
| `AUDIOD_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | AUDIOD.ELF mappings for stream queues and arenas (4 KiB working pages) |
| `AUDIO_ARENA_KB_MAX` | `userspace/services/audiod/Kconfig.audio` | Audio server: largest arena of one stream (KiB) |
| `AUDIO_CAPTURE` | `userspace/services/audiod/Kconfig.audio` | Audio server: capture streams (the microphone) |
| `AUDIO_MAX_PERIODS` | `userspace/services/audiod/Kconfig.audio` | Audio server: most periods in one stream's arena |
| `AUDIO_MAX_STREAMS` | `userspace/services/audiod/Kconfig.audio` | Audio server: streams open at once |
| `AUDIT` | `userspace/services/audref/Kconfig.audit` | Auditor contract: rows with the auditor role read the sealed security log |
| `AUDREF_FILES_KEEP` | `userspace/services/audref/Kconfig.audit` | Reference auditor: SECn.TXT files kept (retention) |
| `AUDREF_FILE_KB` | `userspace/services/audref/Kconfig.audit` | Reference auditor: size at which a SECn.TXT file rotates (KiB) |
| `AUDREF_PERIOD_MS` | `userspace/services/audref/Kconfig.audit` | Reference auditor: how often it reads the ring and writes its files (ms) |
| `AUTORUN` | `kernel/src/tasks/Kconfig.tasks` | autorun: load and become CONFIG.INI's 'autorun' image at boot |
| `AUTORUN_MEM_PAGES` | `config/limits/Kconfig.limits` | Frame budget of the default topology's autorun row (pages) |
| `AZ_KMOD_POOL_KIB` | `config/subsys/Kconfig.drivers` | Ring-0 module pool (KiB) |
| `AZ_MODULES` | `config/subsys/Kconfig.drivers` | Native driver modules (.az) |
| `AZ_MODULES_KERNEL` | `config/subsys/Kconfig.drivers` | Native driver modules loaded into the kernel (ring 0) |
| `AZ_MODULE_FLOOR_STRICT` | `config/subsys/Kconfig.drivers` | Stop a native module whose rollback floor could not be kept |
| `AZ_MODULE_WINDOW_BASE` | `config/subsys/Kconfig.drivers` | Native module window: base address |
| `AZ_MODULE_WINDOW_SIZE` | `config/subsys/Kconfig.drivers` | Native module window: size in bytes |
| `B2_HOLD_MIN_MS` | `crates/core/actuation/Kconfig.effects` | Minimum hold of a device after the kernel drove it to its safe state (ms) |
| `BENCH_MINIMAL` | `config/axes/Kconfig.build` | Benchmark kernel: boot only the idle and autorun tasks (vsbench) |
| `BLK_CMD_BUDGET_MS` | `crates/drivers/block/Kconfig.storage` | Longest an NVMe or SATA read or write may take in the device (ms) |
| `BLK_DATA_DISKS` | `crates/drivers/block/Kconfig.storage` | Disks driven beside the boot disk (0-15) |
| `BLK_DEVICE_PRIORITY` | `crates/drivers/block/Kconfig.storage` | Tell the disk which request is urgent |
| `BLK_DISCARD_BATCHED` | `crates/drivers/block/Kconfig.storage` | batched: gather what one flush frees, adjacent runs merged, and discard it together |
| `BLK_DISCARD_OFF` | `crates/drivers/block/Kconfig.storage` | off: never discard |
| `BLK_DISCARD_ONLINE` | `crates/drivers/block/Kconfig.storage` | online: discard each freed chain on its own, before it is freed |
| `BLK_ERASE_DEVICE` | `crates/drivers/block/Kconfig.storage` | An installer's erase uses the disk's own erase command |
| `BLK_ERASE_QUIET_MIN` | `crates/drivers/block/Kconfig.storage` | A disk's own erase that shows no step forward is given up (minutes, 1-1440) |
| `BLK_FLUSH_BUDGET_MS` | `crates/drivers/block/Kconfig.storage` | Longest an NVMe or SATA cache flush may take in the device (ms) |
| `BLK_FUA` | `crates/drivers/block/Kconfig.storage` | fsync commits with a force-unit-access write where the device has one |
| `BLK_INSTALL_ASK_S` | `crates/drivers/block/Kconfig.storage` | Seconds to answer for the installer's disk (10-600) |
| `BLK_INSTALL_TARGET` | `crates/drivers/block/Kconfig.storage` | An installer may ask for a blank disk |
| `BLK_INSTALL_USED_NEVER` | `crates/drivers/block/Kconfig.storage` | Empty disks only |
| `BLK_INSTALL_USED_ONE_YES` | `crates/drivers/block/Kconfig.storage` | One confirmation erases and installs |
| `BLK_INSTALL_USED_SEPARATE` | `crates/drivers/block/Kconfig.storage` | Refused until a separate erase is confirmed |
| `BLK_INSTALL_USED_WEAKER` | `crates/drivers/block/Kconfig.storage` | (no prompt — internal/derived) |
| `BLK_IOSCHED_MQ_DEADLINE` | `crates/drivers/block/Kconfig.storage` | mq-deadline: earliest deadline first |
| `BLK_IOSCHED_NONE` | `crates/drivers/block/Kconfig.storage` | none: arrival order |
| `BLK_IOSCHED_RT_DEADLINE` | `crates/drivers/block/Kconfig.storage` | rt-deadline: mq-deadline plus a reserved real-time request slot |
| `BLK_LATCH_RESETS_IN_ROW` | `crates/drivers/block/Kconfig.storage` | Resets in a row, with nothing completed, before a disk is given up (1-10) |
| `BLK_LATCH_RESETS_SPENT` | `crates/drivers/block/Kconfig.storage` | Give a disk up for good once its resets of the window are spent |
| `BLK_MERGE_MAX` | `crates/drivers/block/Kconfig.storage` | Requests merged into one device command (1-16) |
| `BLK_QUEUE_DEPTH` | `crates/drivers/block/Kconfig.storage` | Block requests queued per hart (2-64) |
| `BLK_REPAIR_TARGET` | `crates/drivers/block/Kconfig.storage` | A recovery medium may repair the system of the machine's own disk |
| `BLK_RETRIES` | `crates/drivers/block/Kconfig.storage` | Times a failed block request is started again (0-10) |
| `BLK_RT_WRITEBACK_KB` | `crates/drivers/block/Kconfig.storage` | Bytes a write-back pass may send ahead of the rest for a waiting record (KiB, 0-65536) |
| `BOARD_GENERIC` | `config/arch/Kconfig.platform` | Generic / custom (manually specify all addresses) |
| `BOARD_IMAGE` | `config/arch/Kconfig.platform` | Board volume image table (the board's own seccomp image hashes) |
| `BOARD_IO` | `config/subsys/Kconfig.drivers` | Board I/O: sensors, PWM, motor PID loop, buzzer |
| `BOARD_K1` | `config/arch/Kconfig.platform` | SpacemiT K1 / BananaPi BPI-F3 (RISC-V + RVV 1.0) |
| `BOARD_QEMU` | `config/arch/Kconfig.platform` | QEMU virt (riscv64/aarch64/x86_64 simulation) |
| `BOARD_RPI5` | `config/arch/Kconfig.platform` | Raspberry Pi 5 (BCM2712, aarch64) |
| `BOARD_VF2` | `config/arch/Kconfig.platform` | StarFive VisionFive 2 (JH7110, RISC-V) |
| `BOOT_BENCH_ITERS` | `config/axes/Kconfig.build` | Boot \[BENCH-RES\] sweep: iterations per microbenchmark |
| `BOOT_BENCH_PRIORITY` | `config/axes/Kconfig.build` | Boot \[BENCH-RES\] sweep: task priority |
| `BOOT_INI_MAX_KB` | `crates/core/topology/Kconfig.topology` | Largest CONFIG.INI the boot reads (KiB) |
| `BOOT_MIN_RAM_MIB` | `crates/core/mm/Kconfig.mm` | Minimum managed RAM to admit the boot (MiB, 0 = none) |
| `BOOT_RAM_FALLBACK` | `config/arch/Kconfig.platform` | Boot on RAM_SIZE when the firmware names no RAM |
| `BOOT_SELFTESTS` | `config/axes/Kconfig.build` | Boot self-tests: start the demo, stress and probe work at boot |
| `BOOT_SLOTS` | `crates/core/ota/Kconfig.ota` | A/B boot slots: slot validation, boot counter, recovery mode, boot confirmation |
| `BUILD_TYPE_CERTIFIABLE` | `config/axes/Kconfig.build` | Certifiable: release, with secure boot and signed OTA forced on |
| `BUILD_TYPE_DEV` | `config/axes/Kconfig.build` | Development: test machinery and the TEST key allowed |
| `BUILD_TYPE_RELEASE` | `config/axes/Kconfig.build` | Release: test machinery forced off, TEST key refused |
| `BUILTIN_EFFECTS_FULL` | `crates/core/topology/Kconfig.topology` | Development: the built-in rows may do every gated effect, camera and microphone included |
| `CAMERA_PIPELINE` | `crates/core/devhost/Kconfig.frame` | Camera pipeline: the frame pool and the Frame interface for a camera |
| `CANARY_RUNTIME` | `config/axes/Kconfig.build` | Runtime gate canaries: canary=&lt;name&gt;\[,&lt;name&gt;\] on the kernel command line |
| `CANARY_RUNTIME_MAX` | `config/limits/Kconfig.limits` | Runtime gate canaries: most names the armed set holds |
| `CAN_LOOPBACK` | `crates/drivers/bus/Kconfig.can` | CAN: loopback controller (no wire) |
| `CAN_MCP2515` | `crates/drivers/bus/Kconfig.can` | CAN: Microchip MCP2515 on SPI |
| `CAN_MCP2515_BITRATE` | `crates/drivers/bus/Kconfig.can` | CAN: MCP2515 bitrate at boot (bit/s) |
| `CAN_MCP2515_POLL_US` | `crates/drivers/bus/Kconfig.can` | CAN: MCP2515 service period (us) |
| `CAN_MCP2515_PRIORITY` | `crates/drivers/bus/Kconfig.can` | CAN: priority of the can-svc task |
| `CAN_MCP2515_SPI_BUS` | `crates/drivers/bus/Kconfig.can` | CAN: SPI bus the MCP2515 sits on |
| `CAPTEST_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | CAPTEST.ELF capability test mappings (4 KiB working pages) |
| `CAP_CHUNK_SLOTS` | `config/limits/Kconfig.limits` | Slots of a capability table made at a time |
| `CAP_DENIAL_RECORDS_PER_WINDOW` | `crates/core/decision/Kconfig.decisions` | Capability denial records per task, class and one-second window |
| `CAP_HANDLE_MASK` | `config/kernel/Kconfig.hardening` | Mask capability handles per Domain |
| `CAP_HANDLE_MASK_SEED` | `config/kernel/Kconfig.hardening` | Fixed handle-mask boot seed (0: draw from entropy) |
| `CAP_LOOKUP_CACHE` | `config/limits/Kconfig.limits` | Capability lookup cache: entries per task table (0 = none, a power of two) |
| `CAP_REVOKE_CHAIN_CANARY` | `config/axes/Kconfig.build` | Canary: skip the revoked-ancestor check on a capability's use |
| `CAP_SLOT_EXT` | `crates/core/ipc/Kconfig.ipc` | Capability slots are 128 bits: badge and rights width |
| `CAP_SWEEP_BUDGET` | `config/limits/Kconfig.limits` | Slots a revoke looks at before it leaves the rest |
| `CHAOS` | `config/axes/Kconfig.build` | Fault injection (chaos=&lt;point&gt;:&lt;rate&gt; on the kernel command line) |
| `CHAOS_SEED` | `config/axes/Kconfig.build` | Fault injection: default seed |
| `CHAOS_TIMER_DELAY_US` | `config/axes/Kconfig.build` | Fault injection: how late an injected timer-wake fault wakes (us) |
| `CLOCK_DELAY_FLOOR_NS` | `crates/drivers/rtc/Kconfig.rtc` | Clock: shortest round trip a reference sample may report, nanoseconds |
| `CLOCK_FIRST_STEP_MAX_S` | `crates/drivers/rtc/Kconfig.rtc` | Clock: seconds a source the topology does not trust may step the wall clock per window |
| `CLOCK_STEP_WINDOW_S` | `crates/drivers/rtc/Kconfig.rtc` | Clock: length of the window CLOCK_FIRST_STEP_MAX_S is counted in, seconds |
| `COMPANION_CAMERA_PERIOD_MS` | `kernel/src/tasks/Kconfig.camera` | Frame class: capture period while a reader is attached (ms) |
| `COMPMGR_MAX_COMPONENTS` | `crates/core/topology/Kconfig.topology` | Components the component manager keeps |
| `COMPMGR_POLL_CANARY` | `config/axes/Kconfig.build` | Canary: poll the component manager's event port every 20 ms |
| `COMPMGR_SETTLED_LIE_CANARY` | `config/axes/Kconfig.build` | Canary: report one blocked component in a settled plan |
| `COMPMGR_SPAWN_FRAMES` | `crates/core/topology/Kconfig.topology` | Frame budget for starting the component manager |
| `COMPOSITOR` | `userspace/services/compositor/Kconfig.display` | Compositor (COMPSRV.ELF): the sole holder of the Display interface, the trusted path's banner |
| `COMPOSITOR_BANNER_MS` | `userspace/services/compositor/Kconfig.display` | Compositor: milliseconds the trusted-path banner holds the focus gate after the Secure Attention Key |
| `COMPOSITOR_FRAME_MS` | `userspace/services/compositor/Kconfig.display` | Compositor: milliseconds between two looks at the clients' damage and the trusted page |
| `COMPOSITOR_SURFACE_PAGES` | `userspace/services/compositor/Kconfig.display` | Compositor: 4 KiB pages of the screen's surface the server's row may hold |
| `CONSOLE_ARGS` | `tools/build/gen_userspace_kconfig.py` | (no prompt — internal/derived) |
| `CONSOLE_DEFER_BYTES` | `crates/drivers/console/Kconfig.console` | Console deferred-line buffer (bytes) |
| `CONSOLE_FIRST_USER` | `crates/drivers/console/Kconfig.console` | Console login with no user: only the first user can be made, with the device's code |
| `CONSOLE_LOCKDOWN` | `config/axes/Kconfig.security` | Production console lockdown: no kernel console, unprivileged user shell |
| `CONSOLE_LOGIN` | `crates/drivers/console/Kconfig.console` | Console login: the native shell starts only after a secure-attention login |
| `CONSOLE_LOGIN_SOUND` | `userspace/services/audiod/Kconfig.audio` | Console login: a person who logged in may play sound |
| `CONSOLE_PATH` | `tools/build/gen_userspace_kconfig.py` | (no prompt — internal/derived) |
| `CONSOLE_PROGRAM_HELLO` | `tools/build/gen_userspace_kconfig.py` | HELLO.ELF |
| `CONSOLE_PROGRAM_NONE` | `tools/build/gen_userspace_kconfig.py` | None (the in-kernel shell has the console) |
| `CONSOLE_PROGRAM_SH` | `tools/build/gen_userspace_kconfig.py` | Native shell (SH.ELF, served by TERMD.ELF, named by NAMESD.ELF) |
| `CONSOLE_RT_APPEND_ONLY` | `crates/core/trace/Kconfig.trace` | Real-time callers of the kernel log only append to the console |
| `CONSOLE_TX_IRQ_BUDGET` | `crates/drivers/console/Kconfig.console` | Console: most bytes one TX interrupt moves to the UART |
| `CONSOLE_TX_RING_BYTES` | `crates/drivers/console/Kconfig.console` | Console UART transmit ring (bytes) |
| `CONTROL_DOMAIN` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `CONTROL_TXN_TICKS` | `crates/core/sched/Kconfig.sched` | Control plane: transactional ticks (rollback recoverable faults) |
| `CONTROL_UNFINISHED_ACCEPTED` | `crates/core/actuation/Kconfig.effects` | Accept an unfinished control machine that moves real actuators |
| `COREUTIL_INSTANCES` | `config/limits/Kconfig.limits` | Live COREUTIL.ELF processes the shell can run at once |
| `CPU_HOTPLUG` | `config/arch/Kconfig.platform` | CPU hotplug: take a CPU offline and bring it back at run time |
| `CPU_IDLE_POWERDOWN` | `config/arch/Kconfig.platform` | Non-retentive CPU idle states (power-down) with a resume entry |
| `CRASHDUMP` | `kernel/src/trap/Kconfig.panic` | Crash dump: a minidump of every ring-3 task a fault kills |
| `CRASHDUMP_CORE_KB` | `kernel/src/trap/Kconfig.panic` | Core file: byte budget (KiB) |
| `CRASHDUMP_CORE_KTEST` | `kernel/src/trap/Kconfig.panic` | In ktest kernels |
| `CRASHDUMP_CORE_N` | `kernel/src/trap/Kconfig.panic` | Off |
| `CRASHDUMP_CORE_Y` | `kernel/src/trap/Kconfig.panic` | In every development kernel |
| `CRASHDUMP_DECISIONS` | `kernel/src/trap/Kconfig.panic` | Crash dump: decision records kept |
| `CRASHDUMP_FILES` | `kernel/src/trap/Kconfig.panic` | Crash dump: file slots per Domain directory |
| `CRASHDUMP_MAPS` | `kernel/src/trap/Kconfig.panic` | Crash dump: map runs kept |
| `CRASHDUMP_RING` | `kernel/src/trap/Kconfig.panic` | Crash dump: crash ring depth (dumps kept in RAM) |
| `CRASHDUMP_STACK_BYTES` | `kernel/src/trap/Kconfig.panic` | Crash dump: stack window (bytes, from the stack pointer up) |
| `DECISD_SEAL_MARK` | `crates/core/trace/Kconfig.trace` | Sealed security log: why says whether a decision is sealed |
| `DECISION_DENY_DURABLE_BURST` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: durable caller-paced records, burst |
| `DECISION_DENY_DURABLE_PER_SEC` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: durable caller-paced records per second, per Domain and rule |
| `DECISION_JOURNAL_ENTRIES` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: durable journal depth |
| `DECISION_OWN_IDS` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: a refusal hands back its Domain's own id |
| `DECISION_RECORDS_CONSOLE` | `crates/core/decision/Kconfig.decisions` | Print every decision record on the console |
| `DECISION_RECORDS_DEV` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: the ring, every rule |
| `DECISION_RECORDS_ENTRIES` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: ring depth |
| `DECISION_REFUSALS_DURABLE` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: durable receipt of every refusal |
| `DECISION_SLACK` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: the slack of a refusal |
| `DECISION_VIEW_ROWS` | `crates/core/decision/Kconfig.decisions` | Explainable decision records: records the admin view publishes |
| `DEVICE_FAIL_CLOSED` | `crates/drivers/iommu/Kconfig.dma-iommu` | Refuse a device that cannot be confined instead of passing it through |
| `DEVICE_TIMEOUT_RESETS` | `config/limits/Kconfig.limits` | Resets a network or USB host controller gets after a timeout (0-3) |
| `DEVICE_TIMEOUT_WINDOW_S` | `config/limits/Kconfig.limits` | Seconds the resets of a network or USB host controller are counted in (0: the boot) |
| `DEVICE_WAKELOCKS` | `crates/core/devhost/Kconfig.wakelocks` | Device runtime PM: wakelocks live at once, per device |
| `DEVICE_WAKELOCK_TTL_MAX_MS` | `crates/core/devhost/Kconfig.wakelocks` | Device runtime PM: longest wakelock (milliseconds) |
| `DEVIF_PUMP_POLL_US` | `crates/drivers/bus/Kconfig.i2c` | device pump: look again at a source with no interrupt after (us) |
| `DEV_RELAXED_ACCESS` | `config/axes/Kconfig.security` | Development access: no console lockdown, no console login, the MCP operator warrant on the console |
| `DISPLAY_BEAT_MS` | `userspace/services/compositor/Kconfig.display` | Display: milliseconds a still picture may go before the display is asked whether it is alive (0: never) |
| `DMA_DOMAIN_IDENTITY` | `crates/drivers/iommu/Kconfig.dma-iommu` | identity: the device is handed physical addresses, unchecked |
| `DMA_DOMAIN_SOFT` | `crates/drivers/iommu/Kconfig.dma-iommu` | software-checked: each mapping must lie in RAM and in the device's reach |
| `DMA_MAP_ENTRIES` | `crates/drivers/iommu/Kconfig.dma-iommu` | Live DMA mappings per domain |
| `DMA_MASTER_NEEDS_IOMMU` | `crates/drivers/iommu/Kconfig.dma-iommu` | No PCI bus master without an IOMMU unit |
| `DMA_NONCOHERENT` | `crates/drivers/iommu/Kconfig.dma-iommu` | Devices are NOT cache-coherent with the CPU (cache maintenance around every DMA transfer) |
| `DMA_POOL_FLOOR_KB` | `config/limits/Kconfig.limits` | Minimum DMA pool reserved at boot (KiB) |
| `DMA_RING3_WITHOUT_IOMMU` | `crates/drivers/iommu/Kconfig.dma-iommu` | Let ring 3 master the bus without an IOMMU (kernel-trust) |
| `DNS_CACHE_MAX_TTL` | `crates/net/stack/Kconfig.net` | Longest a DNS answer is cached (seconds) |
| `DNS_CACHE_SIZE` | `crates/net/stack/Kconfig.net` | DNS cache entries |
| `DOMAIN_CAP` | `crates/core/ipc/Kconfig.ipc` | A Cap&lt;Domain&gt; also describes and narrows the child (DOMAIN_INFO, DOMAIN_NARROW) |
| `DOMAIN_DEATH_NOTICE` | `crates/core/ipc/Kconfig.ipc` | A Domain's end is a port source (PORT_SRC_DOMAIN) |
| `DOMAIN_ENTRY_COUNTERS` | `crates/core/trace/Kconfig.trace` | Count kernel entries per Domain by foundational case |
| `DRIVER_MAX_RESTARTS` | `kernel/src/tasks/Kconfig.tasks` | Ring-3 driver table: auto-restart attempts before giving up |
| `DRIVER_RESTART_PER_BOOT` | `kernel/src/tasks/Kconfig.tasks` | Driver registry: limit restarts per boot |
| `DRIVER_SWAP` | `crates/drivers/console/Kconfig.console` | Live update of a supervised server: the recovery console's swap command |
| `DRONE_COMPANION_THROTTLE_PCT` | `crates/domains/robot/Kconfig.robot` | Drone: least throttle a companion flies with in the air (percent) |
| `DRONE_STICK_LEAN_DEG` | `crates/domains/robot/Kconfig.robot` | Drone: roll and pitch at full stick (degrees) |
| `DRONE_TILT_LAND_DEG` | `crates/domains/robot/Kconfig.robot` | Drone: tilt that lands it (degrees) |
| `DRV_AHCI` | `crates/drivers/block/Kconfig.nvme-ahci` | SATA disk over PCIe (native AHCI 1.3 host) |
| `DRV_BUZZER_CALL_BUDGET_US` | `config/subsys/Kconfig.drivers` | Piezo buzzer: call budget (microseconds, 0: none) |
| `DRV_BUZZER_PLACEMENT_KERNEL` | `config/subsys/Kconfig.drivers` | kernel |
| `DRV_BUZZER_PLACEMENT_RING3` | `config/subsys/Kconfig.drivers` | ring3 |
| `DRV_DISPLAY_HDMI` | `userspace/services/compositor/Kconfig.display` | HDMI framebuffer (VF2 DC8200 + HDMI TX) |
| `DRV_DISPLAY_RAMFB` | `userspace/services/compositor/Kconfig.display` | QEMU ramfb framebuffer |
| `DRV_E1000E` | `crates/drivers/net/Kconfig.e1000e` | Intel e1000e Ethernet (82574L) over PCIe |
| `DRV_IGC` | `crates/drivers/net/Kconfig.igc` | Intel I225/I226 2.5 GbE Ethernet (igc) over PCIe |
| `DRV_INA219_PLACEMENT_KERNEL` | `config/subsys/Kconfig.drivers` | kernel |
| `DRV_INA219_PLACEMENT_KMODULE` | `config/subsys/Kconfig.drivers` | kmodule (INA219.AZ in ring 0) |
| `DRV_INA219_PLACEMENT_MODULE` | `config/subsys/Kconfig.drivers` | module (INA219.AZ in ring 3) |
| `DRV_INA219_PLACEMENT_RING3` | `config/subsys/Kconfig.drivers` | ring3 |
| `DRV_NVME` | `crates/drivers/block/Kconfig.nvme-ahci` | NVMe SSD over PCIe (native driver, admin + an I/O queue pair per CPU) |
| `DRV_PCI` | `crates/drivers/pci/Kconfig.pci` | PCI bus: ECAM enumeration, MSI-X, virtio-pci transport |
| `DRV_PS2` | `crates/drivers/input/Kconfig.ps2` | PS/2 keyboard and mouse (i8042 controller, PC) |
| `DRV_RING3_DEFAULT` | `config/subsys/Kconfig.drivers` | Place drivers that support it in ring 3 by default |
| `DRV_RTC` | `crates/drivers/rtc/Kconfig.rtc` | Real-time clock (seeds the wall clock at boot, written back by a reference) |
| `DRV_RTC_PCF8563` | `crates/drivers/rtc/Kconfig.rtc` | RTC: NXP PCF8563 on I2C (boards) |
| `DRV_RTC_PLACEMENT_KERNEL` | `crates/drivers/rtc/Kconfig.rtc` | kernel |
| `DRV_RTC_PLACEMENT_RING3` | `crates/drivers/rtc/Kconfig.rtc` | ring3 |
| `DRV_USB_HID_PLACEMENT_KERNEL` | `crates/drivers/usb/Kconfig.usb` | kernel |
| `DRV_USB_HID_PLACEMENT_RING3` | `crates/drivers/usb/Kconfig.usb` | ring3 |
| `DRV_VIRTIO_INPUT` | `crates/drivers/virtio/Kconfig.virtio-input-snd` | virtio-input keyboards and mice (QEMU) |
| `DRV_VIRTIO_RNG_FEED_S` | `kernel/src/boot/Kconfig.entropy` | virtio-rng ring-3 driver: seconds between feeds of the pool |
| `DRV_VIRTIO_RNG_PLACEMENT_KERNEL` | `kernel/src/boot/Kconfig.entropy` | kernel |
| `DRV_VIRTIO_RNG_PLACEMENT_RING3` | `kernel/src/boot/Kconfig.entropy` | ring3 |
| `DRV_VIRTIO_SND` | `crates/drivers/virtio/Kconfig.virtio-input-snd` | virtio-sound audio device (QEMU) |
| `DTB_FIRMWARE_TRUST_TOLD` | `config/arch/Kconfig.platform` | (no prompt — internal/derived) |
| `DTB_FROM_FIRMWARE` | `config/arch/Kconfig.platform` | The firmware's |
| `DTB_FROM_IMAGE` | `config/arch/Kconfig.platform` | The image's |
| `DTB_IMAGE_FILE` | `config/arch/Kconfig.platform` | Device tree carried in the kernel image (path of a .dtb in the tree) |
| `DTB_IMAGE_REQUIRED` | `config/arch/Kconfig.platform` | Refuse to boot on the firmware's device tree |
| `DWMAC_RX_DESCS` | `config/limits/Kconfig.limits` | Synopsys DesignWare MAC receive ring entries |
| `DWMAC_TX_DESCS` | `config/limits/Kconfig.limits` | Synopsys DesignWare MAC transmit ring entries |
| `E1000E_EXT_DESC` | `crates/drivers/net/Kconfig.nic` | e1000e extended descriptors (RFCTL.EXTEN receive, DEXT transmit) |
| `E1000E_ITR_US` | `crates/drivers/net/Kconfig.nic` | e1000e: least microseconds between two interrupts (0 = no throttle) |
| `E1000E_RX_DESCS` | `config/limits/Kconfig.limits` | e1000e receive ring entries (a multiple of 8) |
| `E1000E_TX_DESCS` | `config/limits/Kconfig.limits` | e1000e transmit ring entries (a multiple of 8) |
| `EFFECT_FRESHNESS` | `crates/core/actuation/Kconfig.effects` | Freshness at actuation: refuse an effect that cites a stale or reset sensor's sample |
| `EFFECT_IRREVERSIBLE_DURABLE` | `crates/core/actuation/Kconfig.effects` | Durable record before an irreversible effect (unlink, truncate, replace, snapshot drop, OTA switch) |
| `EFFECT_LEASES` | `crates/core/actuation/Kconfig.effects` | Effect leases: a non-Safe effect falls back to a Safe op when its holder stops renewing |
| `EFFECT_LEASE_MAX` | `crates/core/actuation/Kconfig.effects` | Effect leases the table holds |
| `EFFECT_SPECULATION` | `crates/core/actuation/Kconfig.effects` | Speculative effects: ask the gate first, hold a chain, commit or abort |
| `EFFECT_SPEC_DOMAINS` | `crates/core/actuation/Kconfig.effects` | Domains that may hold a chain at once |
| `EFFECT_SPEC_HELD` | `crates/core/actuation/Kconfig.effects` | Held effects per Domain |
| `EFFECT_SPEC_WINDOW_MS` | `crates/core/actuation/Kconfig.effects` | Longest a chain may stay held (ms) |
| `EFFECT_WATCH_SLOTS` | `crates/core/actuation/Kconfig.effects` | In-flight effects the deadline watch holds |
| `EFFECT_WRITE_AHEAD` | `crates/core/actuation/Kconfig.effects` | Write-ahead receipts: record a ring-3 motor op before it reaches the wheel |
| `ELF_REFUSE_BAD_PROPERTIES` | `config/axes/Kconfig.security` | ELF loader: refuse an image whose GNU properties do not read |
| `ELF_REFUSE_EXEC_HEADERS` | `config/axes/Kconfig.security` | ELF loader: refuse an executable segment that maps the ELF headers |
| `ENERGY` | `crates/core/energy/Kconfig.energy` | Energy-aware scheduling: utilisation tracking and the energy model |
| `ENERGY_APPLY_DEADLINE_MS` | `crates/core/sched/Kconfig.sched` | Governor: longest wait for a choice to reach the clock (ms) |
| `ENERGY_BATTERY_REPORT_TIMEOUT_MS` | `crates/core/energy/Kconfig.energy` | Battery report timeout (ms) |
| `ENERGY_BATTERY_RESERVE_PCT` | `crates/core/energy/Kconfig.energy` | Battery reserve (percent of charge) |
| `ENERGY_MAX_DOMAINS` | `crates/core/energy/Kconfig.energy` | Performance domains of the energy model |
| `ENERGY_MAX_OPPS` | `crates/core/energy/Kconfig.energy` | Operating points of a performance domain |
| `ENERGY_MODE_BALANCED` | `crates/core/energy/Kconfig.energy` | Balanced: the clock follows the demand, idle CPUs sleep |
| `ENERGY_MODE_ENDURANCE` | `crates/core/energy/Kconfig.energy` | Endurance: as balanced, and the power service caps every domain |
| `ENERGY_MODE_PERFORMANCE` | `crates/core/energy/Kconfig.energy` | Performance: the boot clock, wfi, load placement |
| `ENERGY_PELT_PERIOD_US` | `crates/core/energy/Kconfig.energy` | Utilisation period (us, PELT-like tracker) |
| `ENERGY_UTIL_PELT` | `crates/core/energy/Kconfig.energy` | PELT-like geometric decay, half-life 32 periods |
| `ENERGY_UTIL_WINDOW` | `crates/core/energy/Kconfig.energy` | Window (WALT-like): max(last window, mean of the last four) |
| `ENERGY_UTIL_WINDOW_US` | `crates/core/energy/Kconfig.energy` | Utilisation window (us, window tracker) |
| `ENERGY_WCET_UNSTATED_NONE` | `crates/core/energy/Kconfig.energy` | No floor of its own |
| `ENERGY_WCET_UNSTATED_TOP` | `crates/core/energy/Kconfig.energy` | The fastest clock |
| `ENTROPY_CPU_RETRIES` | `kernel/src/boot/Kconfig.entropy` | CPU entropy instruction: retries per word |
| `ENTROPY_CPU_SOURCE_CREDIT` | `kernel/src/boot/Kconfig.entropy` | credit: mix and credit (trust the CPU) |
| `ENTROPY_CPU_SOURCE_MIX` | `kernel/src/boot/Kconfig.entropy` | mix-only: mix, never credit |
| `ENTROPY_CPU_SOURCE_OFF` | `kernel/src/boot/Kconfig.entropy` | off: never read the CPU's entropy instruction |
| `ENTROPY_CPU_TEST_LATE_AFTER` | `kernel/src/boot/Kconfig.entropy` | only from the third wait: after the start has given up on the seed |
| `ENTROPY_CPU_TEST_LATE_FLOOR` | `kernel/src/boot/Kconfig.entropy` | only from the second wait for a seed: the minute a TPM floor waits |
| `ENTROPY_CPU_TEST_LATE_NO` | `kernel/src/boot/Kconfig.entropy` | at boot, as always |
| `ENTROPY_CREDITED` | `kernel/src/boot/Kconfig.entropy` | (no prompt — internal/derived) |
| `ENTROPY_CREDITED_AT_BOOT` | `kernel/src/boot/Kconfig.entropy` | (no prompt — internal/derived) |
| `ENTROPY_DT_SEED_CREDIT` | `kernel/src/boot/Kconfig.entropy` | Mix and credit the boot loader's seed |
| `ENTROPY_DT_SEED_MIX` | `kernel/src/boot/Kconfig.entropy` | Mix without credit |
| `ENTROPY_DT_SEED_OFF` | `kernel/src/boot/Kconfig.entropy` | Wipe without mixing |
| `ENTROPY_EFI_SEED_CREDIT` | `kernel/src/boot/Kconfig.entropy` | Mix and credit the loader's seed |
| `ENTROPY_EFI_SEED_MIX` | `kernel/src/boot/Kconfig.entropy` | Mix without credit |
| `ENTROPY_EFI_SEED_OFF` | `kernel/src/boot/Kconfig.entropy` | Wipe without mixing |
| `ENTROPY_HOLD_CONSOLE` | `kernel/src/boot/Kconfig.entropy` | Whoever opens a held start gets the recovery console |
| `ENTROPY_HOLD_SCREEN` | `kernel/src/boot/Kconfig.entropy` | The console of a held start is on the screen too |
| `ENTROPY_JITTER_ASSESSED` | `kernel/src/boot/Kconfig.entropy` | Board has an SP 800-90B assessment for execution-time jitter |
| `ENTROPY_JITTER_SOURCE_CREDIT` | `kernel/src/boot/Kconfig.entropy` | Mix and credit healthy batches |
| `ENTROPY_JITTER_SOURCE_MIX` | `kernel/src/boot/Kconfig.entropy` | Mix without credit |
| `ENTROPY_JITTER_SOURCE_OFF` | `kernel/src/boot/Kconfig.entropy` | Skip jitter sampling |
| `ENTROPY_OUTSIDE_CREDIT` | `kernel/src/boot/Kconfig.entropy` | Credit entropy that something outside the processor hands over |
| `ENTROPY_RING3_FEED_CREDIT` | `kernel/src/boot/Kconfig.entropy` | credit: counted in full (trust the ring-3 driver as the kernel's) |
| `ENTROPY_RING3_FEED_MIX` | `kernel/src/boot/Kconfig.entropy` | mix-only: mixed, never credited |
| `ENTROPY_SEED_SOURCE_CREDIT` | `kernel/src/boot/Kconfig.entropy` | credit: a provisioned seed may seed the pool after durable rotation |
| `ENTROPY_SEED_SOURCE_MIX` | `kernel/src/boot/Kconfig.entropy` | mix-only: mix the persisted seed, never credit |
| `ENTROPY_SEED_SOURCE_OFF` | `kernel/src/boot/Kconfig.entropy` | off: leave the seed sector untouched |
| `ENTROPY_TPM_SOURCE_CREDIT` | `kernel/src/boot/Kconfig.entropy` | credit: mix and credit (trust the TPM) |
| `ENTROPY_TPM_SOURCE_MIX` | `kernel/src/boot/Kconfig.entropy` | mix-only: mix, never credit |
| `ENTROPY_TPM_SOURCE_OFF` | `kernel/src/boot/Kconfig.entropy` | off: never ask the TPM for random bytes |
| `ENTROPY_UNSEEDED_FAIL_CLOSED` | `kernel/src/boot/Kconfig.entropy` | Require seeded entropy for boot networking and Linux processes (default on for robot and static separation) |
| `ENTROPY_UNSEEDED_HOLD` | `kernel/src/boot/Kconfig.entropy` | A start without a seed waits for one or for a person (default on for static separation) |
| `ENTROPY_UNSEEDED_WAIT_MS` | `kernel/src/boot/Kconfig.entropy` | Deadline for an unseeded boot (ms) |
| `ESTOP_DEADMAN_CHALLENGE_MS` | `crates/domains/robot/Kconfig.estop` | Challenge rotation (ms) |
| `ESTOP_DEADMAN_CONTAIN` | `crates/domains/robot/Kconfig.estop` | Arm the robot type's containment |
| `ESTOP_DEADMAN_LATCH` | `crates/domains/robot/Kconfig.estop` | Latch the e-stop |
| `ESTOP_DEADMAN_OFF` | `crates/domains/robot/Kconfig.estop` | Off: silence does nothing |
| `ESTOP_DEADMAN_TIMEOUT_MS` | `crates/domains/robot/Kconfig.estop` | Dead-man timeout (ms) |
| `ESTOP_DEV_RELEASE` | `crates/domains/robot/Kconfig.estop` | Development: release the emergency stop without a signed key, a device record or a recorder |
| `ESTOP_HELD_DEAD_MS` | `kernel/src/tasks/Kconfig.tasks` | E-stop: a held source no longer evaluated after (ms) |
| `ESTOP_INGRESS` | `crates/domains/robot/Kconfig.estop` | Remote e-stop ingress: authenticated AZES stop frames, not through TCP |
| `ESTOP_INGRESS_ETH` | `crates/domains/robot/Kconfig.estop` | Transport: raw Ethernet frames (EtherType 0x88B5) |
| `ESTOP_INGRESS_PASS_FRAMES` | `crates/domains/robot/Kconfig.estop` | Receive slots per transport |
| `ESTOP_INGRESS_POLL_MS` | `crates/domains/robot/Kconfig.estop` | Ingress period (ms) |
| `ESTOP_INGRESS_RELEASE` | `crates/domains/robot/Kconfig.estop` | Release over AZES: the operator's signed warrant in a RELEASE frame |
| `ESTOP_INGRESS_RELEASE_GAP_MS` | `crates/domains/robot/Kconfig.estop` | Least time between two release verifications (ms) |
| `ESTOP_INGRESS_STATUS_HZ` | `crates/domains/robot/Kconfig.estop` | STATUS frames per second |
| `ESTOP_INGRESS_UART` | `crates/domains/robot/Kconfig.estop` | Transport: the UART e-stop line |
| `ESTOP_INGRESS_UDP` | `crates/domains/robot/Kconfig.estop` | Transport: UDP datagrams to ESTOP_INGRESS_UDP_PORT |
| `ESTOP_INGRESS_UDP_PORT` | `crates/domains/robot/Kconfig.estop` | UDP port of the e-stop ingress |
| `ESTOP_LAND_CALM_MS` | `crates/domains/robot/Kconfig.estop` | Calm time before a pilot may cancel a landing (ms) |
| `ESTOP_LEGACY_UART` | `crates/domains/robot/Kconfig.estop` | UART e-stop line: the CRC8 PKT_ESTOP frame stops the robot |
| `ESTOP_STALL_FLIGHT_CUT` | `crates/domains/robot/Kconfig.estop` | A stalled flight loop latches and cuts the ESCs |
| `ESTOP_STALL_FLIGHT_MS` | `crates/domains/robot/Kconfig.estop` | Flight loop stall bound (ms) |
| `ESTOP_STALL_GROUND_MS` | `crates/domains/robot/Kconfig.estop` | Wheel or enforcement loop stall bound (ms) |
| `EXEC_BOUNCE_KB` | `config/limits/Kconfig.limits` | Exec image read buffer (KiB) |
| `EXEC_BOUNCE_SLOTS` | `config/limits/Kconfig.limits` | Exec image read buffers (cold execs that read at once) |
| `EXEC_DIGEST_SLOTS` | `config/limits/Kconfig.limits` | Verified exec digests to remember |
| `EXEC_FRAME_SLOTS` | `config/limits/Kconfig.limits` | Verified exec images to retain in frames |
| `EXEC_IMAGE_CACHE_KB` | `config/limits/Kconfig.limits` | Verified exec image cache (KiB of frames; 0 = off) |
| `EXEC_REMOVABLE_REHASH` | `config/limits/Kconfig.limits` | Hash every image spawned from a removable volume (no digest or kept-frame cache) |
| `EXEC_STREAM_MAX_MB` | `config/limits/Kconfig.limits` | Largest streamed exec image (MiB) |
| `EXT_ROBOT` | `config/extensions/Kconfig` | Robot: motors, sensors, safety envelope and enforcer |
| `FAIR_SLICE_BACKGROUND_US` | `crates/core/sched/Kconfig.sched` | Fair class: slice of a task that hinted QOS_BACKGROUND (us) |
| `FAIR_SLICE_LATENCY_US` | `crates/core/sched/Kconfig.sched` | Fair class: slice of a task that hinted QOS_LATENCY (us) |
| `FAIR_SLICE_THROUGHPUT_US` | `crates/core/sched/Kconfig.sched` | Fair class: slice of a task that hinted QOS_THROUGHPUT (us) |
| `FAIR_SLICE_US` | `crates/core/sched/Kconfig.sched` | Fair class: slice (us) |
| `FAN` | `crates/core/energy/Kconfig.energy` | Thermal framework: fans as cooling devices (pwm-fan) |
| `FAN_STALL_MS` | `crates/core/energy/Kconfig.energy` | Fans: stall time (ms) |
| `FAN_TACH` | `crates/core/energy/Kconfig.energy` | Fans: tachometer speed and stall detection |
| `FAT32_SECTOR_CLAIM_SLOTS` | `config/limits/Kconfig.limits` | FAT32 FAT-sector claim slots (1-64; concurrent FAT updates) |
| `FAT32_WRITE_RUN_KB` | `crates/fs/Kconfig.fs` | FAT32: bytes one write gathers before it makes room for them (KiB) |
| `FAT_PI_IO_SITES` | `config/limits/Kconfig.limits` | FAT32 F1 probe: distinct (task, lock) sites recorded (diagnostics) |
| `FB_CONSOLE` | `userspace/services/compositor/Kconfig.display` | Framebuffer text console (mirrors the UART console) |
| `FB_CONSOLE_COLS_MAX` | `crates/drivers/console/Kconfig.console` | Framebuffer console: text columns the grid can hold |
| `FB_CONSOLE_ROWS_MAX` | `crates/drivers/console/Kconfig.console` | Framebuffer console: text rows the grid can hold |
| `FB_CONSOLE_SCROLLBACK` | `config/limits/Kconfig.limits` | Framebuffer console: lines of scrollback kept for the terminal server |
| `FB_GENERIC` | `userspace/services/compositor/Kconfig.display` | Generic framebuffer (virtio-gpu, ramfb, Limine, device-tree simple-framebuffer) |
| `FB_PANIC_SCREEN` | `userspace/services/compositor/Kconfig.display` | Framebuffer panic screen |
| `FD_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | FD.ELF search heap and worker buffers (4 KiB working pages) |
| `FILE_CENSUS_EVERY` | `config/axes/Kconfig.build` | Backend operations per file-census line |
| `FILE_LEASE_DOMAIN_GROUPS` | `config/limits/Kconfig.limits` | File mappings: lease groups one Domain may have |
| `FILE_LEASE_GROUPS` | `config/limits/Kconfig.limits` | File mappings: lease groups of the machine |
| `FILE_LEASE_RESERVE_PCT` | `config/limits/Kconfig.limits` | File mappings: part of the lease groups kept for Domains with few (%) |
| `FIREWALL_CONNTRACK_MAX` | `crates/net/stack/Kconfig.net` | Firewall: tracked TCP/UDP flows |
| `FIREWALL_INBOUND_DROP` | `crates/net/stack/Kconfig.net` | Firewall: drop inbound packets no rule accepts |
| `FIREWALL_TCP_TIMEOUT_S` | `crates/net/stack/Kconfig.net` | Firewall: idle timeout of an established TCP flow (s) |
| `FIREWALL_UDP_TIMEOUT_S` | `crates/net/stack/Kconfig.net` | Firewall: idle timeout of a tracked UDP flow (s) |
| `FLIGHT_CONTROL_UNPROVEN` | `crates/domains/robot/Kconfig.robot` | Build a drone for a real board with a flight control that is not proven |
| `FLIGHT_TOOL_DRIVETRAIN` | `config/axes/Kconfig.build` | Gate kernel: the drivetrain belongs to FLIGHT.ELF |
| `FP_HARDFLOAT_D` | `config/arch/Kconfig.isa` | RISC-V D extension (32 × f64 = 256 B, default rv64) |
| `FP_NEON` | `config/arch/Kconfig.isa` | Aarch64 NEON (32 × 128-bit q-regs = 512 B) |
| `FP_RVV` | `config/arch/Kconfig.isa` | RISC-V V extension (32 × vlen-bit + control regs) |
| `FP_SVE` | `config/arch/Kconfig.isa` | Aarch64 SVE (variable-length, up to 2048-bit per reg) |
| `FRAME_BYTES` | `crates/core/devhost/Kconfig.frame` | Frame class: bytes of a frame buffer |
| `FRAME_POOL_BACKPRESSURE` | `crates/core/devhost/Kconfig.frame` | Back-pressure (capture waits for the in-order reader) |
| `FRAME_POOL_OVERWRITE_OLDEST` | `crates/core/devhost/Kconfig.frame` | Overwrite the oldest frame (the latest frame wins) |
| `FRAME_POOL_SLOTS` | `crates/core/devhost/Kconfig.frame` | Frame class: buffers in the pool |
| `FRAME_READERS` | `crates/core/devhost/Kconfig.frame` | Frame class: most ring-3 readers at once |
| `FS_BLOCK_CACHE_KB` | `config/limits/Kconfig.limits` | FAT32 block cache (KiB; 0 = the 4 KiB, 8-sector cache) |
| `FS_CHECK_FAILED_READ_ONLY` | `crates/drivers/block/Kconfig.storage` | read-only: serve the volume, refuse every write |
| `FS_CHECK_FAILED_REFUSE` | `crates/drivers/block/Kconfig.storage` | refuse: do not mount the volume |
| `FS_DEFERRED_FREE` | `crates/fs/Kconfig.fs` | FAT32 write-back: free a truncated or replaced chain once its unlinking entry is durable |
| `FS_DEFERRED_FREE_SLOTS` | `config/limits/Kconfig.limits` | FAT32 write-back: chains held until their unlinking entry is durable |
| `FS_DISCARD_RUNS` | `crates/drivers/block/Kconfig.storage` | Free runs gathered before FAT32 issues a discard (2-64) |
| `FS_EXT4_RING3` | `crates/fs/Kconfig.fs` | ext4 volumes, read-only, parsed and served in ring 3 (EXT4D.ELF) |
| `FS_EXT4_RING3_MEM_PAGES` | `crates/fs/Kconfig.fs` | Working memory of EXT4D.ELF (4 KiB pages) |
| `FS_EXT4_RING3_MOUNT` | `crates/fs/Kconfig.fs` | Mount point of the ext4 volume |
| `FS_EXT4_RING3_PARTITION` | `crates/fs/Kconfig.fs` | GPT GUID of the partition the ext4 volume is on |
| `FS_EXT4_RING3_REPLAY_SLOTS` | `crates/fs/Kconfig.fs` | ext4 in ring 3: blocks a journal may have changed |
| `FS_EXT4_RING3_REPLY_MS` | `crates/fs/Kconfig.fs` | ext4 in ring 3: longest wait for one answer of the server (ms) |
| `FS_MAX_HOLE_KB` | `crates/drivers/block/Kconfig.storage` | Largest hole a FAT32 write zero-fills (KiB; 0 = none) |
| `FS_PKG_DIR_RESERVED` | `crates/core/pkg/Kconfig.packages` | Only the package installer's own tree may change /fat/PKG |
| `FS_SUBDIR_CAPS` | `crates/fs/Kconfig.fs` | A task mints a Cap&lt;Dir&gt; for a subdirectory it holds and lends it to a child |
| `FS_SUBDIR_CAPS_PER_DOMAIN` | `crates/fs/Kconfig.fs` | Minted directory handles one Domain can hold at once |
| `FS_SUBDIR_CAP_SLOTS` | `crates/fs/Kconfig.fs` | Folders tasks can hold a minted Cap&lt;Dir&gt; on, across the system |
| `FS_WRITEBACK` | `crates/fs/Kconfig.fs` | FAT32 write-back block cache (writes queue in RAM; fsync/sync make them durable) |
| `FS_WRITEBACK_MAX_AGE_MS` | `crates/fs/Kconfig.fs` | FAT32 write-back: oldest unsynced write before the fs-wb task writes it (ms) |
| `FS_WRITEBACK_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | FAT32 write-back task priority (outside the RT band: 12..30) |
| `FS_WRITEBACK_RUN_KB` | `config/limits/Kconfig.limits` | FAT32 write-back: largest single device write of a coalesced run (KiB) |
| `FS_WRITEBACK_WATERMARK_PCT` | `crates/fs/Kconfig.fs` | FAT32 write-back: dirty share of the cache that wakes the fs-wb task (%) |
| `FUTEX_DOMAIN_BANKS` | `config/limits/Kconfig.limits` | Futex hash banks (one per process, modulo collisions) |
| `FUTEX_PI` | `crates/core/sync/Kconfig.sync` | PI futexes: FUTEX_LOCK_PI/UNLOCK_PI/TRYLOCK_PI and requeue-PI |
| `FUTEX_PI_EXIT_RETRY_US` | `crates/core/sync/Kconfig.sync` | PI futex: back-off (us) before a locker retries a word whose owner is exiting |
| `FUTEX_PRIVATE_BUCKETS` | `config/limits/Kconfig.limits` | Futex hash buckets per domain bank (private keys) |
| `FUTEX_REQUEUE` | `crates/core/sync/Kconfig.sync` | FUTEX_REQUEUE and FUTEX_CMP_REQUEUE |
| `FUTEX_SHARED` | `crates/core/sync/Kconfig.sync` | Linux shared futexes on shm words keyed by (region, offset) |
| `FUTEX_SHARED_BUCKETS` | `config/limits/Kconfig.limits` | Futex hash buckets for shared keys (shm words, notify) |
| `FW_DEVICE_TREE` | `config/arch/Kconfig.platform` | (no prompt — internal/derived) |
| `FW_MEM_CEILING_MIB` | `crates/core/mm/Kconfig.mm` | Ceiling on the RAM the firmware may claim (MiB, 0 = none) |
| `FW_MEM_VET` | `crates/core/mm/Kconfig.mm` | Refuse firmware RAM that overlaps device windows or lacks the kernel image |
| `GEOFENCE` | `crates/domains/robot/Kconfig.robot` | On-board geofence armed at the home fix |
| `GEOFENCE_BREACH_LAND` | `crates/domains/robot/Kconfig.robot` | Land |
| `GEOFENCE_BREACH_LATCH` | `crates/domains/robot/Kconfig.robot` | Latch the e-stop |
| `GEOFENCE_FIX_MAX_AGE_MS` | `crates/domains/robot/Kconfig.robot` | Geofence: oldest fix it acts on (ms) |
| `GEOFENCE_MIN_SATELLITES` | `crates/domains/robot/Kconfig.robot` | Geofence: minimum satellites for a trusted fix |
| `GEOFENCE_POSITION_SOURCES` | `crates/domains/robot/Kconfig.robot` | Geofence: position sources it may trust (bit i: source i) |
| `GEOFENCE_RADIUS_M` | `crates/domains/robot/Kconfig.robot` | Geofence radius (m) |
| `GPIO_CONTROLLERS` | `crates/drivers/gpio/Kconfig.gpio` | GPIO: most controllers the Gpio interface serves |
| `GPIO_PL061` | `crates/drivers/gpio/Kconfig.gpio` | GPIO: ARM PrimeCell PL061 controllers (QEMU aarch64 virt) |
| `GPIO_POWER_KEY` | `crates/drivers/gpio/Kconfig.gpio` | GPIO: the machine's power key |
| `GPIO_SOFT_EXPANDER` | `crates/drivers/gpio/Kconfig.gpio` | GPIO: a soft 16-line expander as a second controller (test) |
| `GROUPS_MAX` | `config/limits/Kconfig.limits` | Most processes with more than one thread |
| `GROUP_THREADS_MAX` | `config/limits/Kconfig.limits` | Most threads of one process |
| `HAS_RVV` | `config/arch/Kconfig.isa-riscv64` | (no prompt — internal/derived) |
| `HDMI_HEIGHT` | `config/arch/Kconfig.platform` | HDMI framebuffer height (pixels) |
| `HDMI_WIDTH` | `config/arch/Kconfig.platform` | HDMI framebuffer width (pixels) |
| `HMI_TRUSTED_PLANE` | `userspace/services/compositor/Kconfig.display` | Trusted plane: the kernel shows a code over whoever owns the screen |
| `HMI_TRUSTED_SERIAL` | `userspace/services/compositor/Kconfig.display` | Trusted codes go to the board's UART also when a screen shows them |
| `HUNG_ACTION_NONE` | `kernel/src/tasks/Kconfig.tasks` | None (warning and record only) |
| `HUNG_ACTION_RESTART` | `kernel/src/tasks/Kconfig.tasks` | Restart the server (stop the task a hung caller waits on) |
| `HUNG_ACTION_SAFE_STOP` | `kernel/src/tasks/Kconfig.tasks` | Safe stop (latch the e-stop: actuators to their safe state) |
| `HUNG_CPU_TIMEOUT_MS` | `kernel/src/tasks/Kconfig.tasks` | Stuck CPU: in the kernel with no progress for this long (ms) |
| `HUNG_DETECT` | `kernel/src/tasks/Kconfig.tasks` | Hung task and stuck CPU detector (a step of the sys-wdt pass) |
| `HUNG_TASK_TIMEOUT_MS` | `kernel/src/tasks/Kconfig.tasks` | Hung task: blocked with no switch for this long (ms) |
| `HV` | `config/axes/Kconfig.virt` | (no prompt — internal/derived) |
| `HV_EXAMPLE_GUEST` | `config/axes/Kconfig.virt` | Declare an example guest in the built-in topology |
| `HV_EXAMPLE_GUEST_MEM_MIB` | `config/axes/Kconfig.virt` | RAM of the example guest (MiB) |
| `HV_MAX_VCPUS` | `config/axes/Kconfig.virt` | vCPUs over all guests |
| `HV_REQUIRE` | `config/axes/Kconfig.virt` | Refuse to boot when the CPU cannot host the guests |
| `HWBUS_AUTOBIND_AUTO` | `crates/drivers/hwbus/Kconfig.hwbus` | Auto: bind every device a driver table matches |
| `HWBUS_AUTOBIND_TOPOLOGY` | `crates/drivers/hwbus/Kconfig.hwbus` | Topology only: bind what the signed topology admits |
| `HWBUS_HOLDERS` | `config/limits/Kconfig.limits` | Hardware bus: processes that can hold one device's registers at once |
| `HWBUS_LINKS` | `config/limits/Kconfig.limits` | Hardware bus: links between devices the boot keeps |
| `HWBUS_MAX_DEVICES` | `config/limits/Kconfig.limits` | Hardware bus: device objects |
| `HWBUS_PROTECTED_RANGES` | `config/limits/Kconfig.limits` | Hardware bus: ranges of memory no device window may show |
| `HWCLASS_DESKTOP` | `config/axes/Kconfig.hwclass` | Desktop / workstation |
| `HWCLASS_EMBEDDED` | `config/axes/Kconfig.hwclass` | Embedded (small boards, 16-64 MiB of RAM) |
| `HWCLASS_SBC` | `config/axes/Kconfig.hwclass` | Single-board computer (VF2, K1, Raspberry Pi 5, RK3588) |
| `HWCLASS_SERVER` | `config/axes/Kconfig.hwclass` | Server / gateway machine |
| `HYP_ACCEPT_DMA_HOLE` | `config/axes/Kconfig.virt` | Boot a split image on a board with DMA masters outside any IOMMU |
| `HYP_ALLOW_DEGRADED` | `config/axes/Kconfig.virt` | Boot a split image whose monitor locks were refused (development only) |
| `HYP_MONITOR` | `config/axes/Kconfig.virt` | (no prompt — internal/derived) |
| `HYP_MON_DEVICE_GIBS` | `config/axes/Kconfig.virt` | Gigabytes of the monitor's EL2 map that are Device (bit i: gigabyte i) |
| `I2C_DESIGNWARE` | `crates/drivers/bus/Kconfig.i2c` | I2C: Synopsys DesignWare controllers (VisionFive 2, Raspberry Pi 5 RP1, Intel LPSS) |
| `I2C_DW_RX_FIFO_DEPTH` | `crates/drivers/bus/Kconfig.i2c` | I2C: DesignWare controller RX FIFO depth (entries) |
| `I2C_K1_FAST_MODE` | `crates/drivers/bus/Kconfig.i2c` | I2C: SpacemiT K1 controllers in fast mode (400 kHz) |
| `I2C_SERVICE_POLL_US` | `crates/drivers/bus/Kconfig.i2c` | I2C: service step period while a transaction is on the wire (us) |
| `I2C_SERVICE_PRIORITY` | `crates/drivers/bus/Kconfig.i2c` | I2C: priority of the i2c-svc task |
| `I2C_SIM` | `crates/drivers/bus/Kconfig.i2c` | I2C: simulated IMU, barometer and power monitor (QEMU robot images) |
| `I2C_TRANSFER_BYTES` | `crates/drivers/bus/Kconfig.i2c` | I2C: bytes of one long transfer (I2c::transfer) |
| `I2C_TXN_QUEUE_DEPTH` | `crates/drivers/bus/Kconfig.i2c` | I2C: queued transactions per bus |
| `I2C_XFER_TIMEOUT_US` | `crates/drivers/bus/Kconfig.i2c` | I2C: queued transaction timeout (us) |
| `IDL_UNSTABLE_OPS` | `crates/core/ipc/Kconfig.ipc` | IDL: serve the ops an interface marks #\[unstable\] |
| `IGC_EITR_US` | `crates/drivers/net/Kconfig.nic` | igc: least microseconds between two interrupts (0 = no throttle) |
| `IGC_RX_DESCS` | `config/limits/Kconfig.limits` | igc receive ring entries (a multiple of 8) |
| `IGC_RX_QUEUES` | `crates/drivers/net/Kconfig.nic` | igc: receive queues of a controller, a CPU each (1-4) |
| `IGC_TX_DESCS` | `config/limits/Kconfig.limits` | igc transmit ring entries (a multiple of 8) |
| `IMAGE_TRUST_LOADER` | `crates/core/ota/Kconfig.ota` | The loader vouches for the kernel image (no slot image check) |
| `IMU_SAMPLE_POLLED` | `crates/drivers/bus/Kconfig.i2c` | Synchronous read in the task |
| `IMU_SAMPLE_QUEUED` | `crates/drivers/bus/Kconfig.i2c` | Queued read, re-armed from the task's tick (no wait) |
| `INFSRV_BLOB_KIB` | `config/limits/Kconfig.limits` | Inference service: blob arena (KiB) |
| `INFSRV_CONTEXTS` | `config/limits/Kconfig.limits` | Inference service: client contexts accounted |
| `INFSRV_CONTEXT_IDLE_MS` | `config/limits/Kconfig.limits` | Inference service: time an unused context is kept (ms) |
| `INFSRV_ENERGY_QUOTA_UJ` | `crates/core/energy/Kconfig.energy` | Inference service: energy quota of a context per window (uJ) |
| `INFSRV_ENERGY_WINDOW_MS` | `crates/core/energy/Kconfig.energy` | Inference service: energy quota window (ms) |
| `INFSRV_MODELS` | `config/limits/Kconfig.limits` | Inference service: model bundles held |
| `INFSRV_WORK_KIB` | `config/limits/Kconfig.limits` | Inference service: working memory for a run (KiB) |
| `INPUTD` | `userspace/services/compositor/Kconfig.display` | Input server (INPUTD.ELF): the focus is a warrant, the Secure Attention Key is a trusted path |
| `INPUTD_FOCUS_HOLD_MS` | `userspace/services/compositor/Kconfig.display` | Input server: milliseconds a holder keeps the focus against a plain caller that asks for it |
| `INSPECT` | `crates/core/trace/Kconfig.trace` | Introspection tree: kernel state as read-only memory (no /proc, no system call) |
| `INSPECT_ADMIN_PAGES` | `crates/core/trace/Kconfig.trace` | Introspection tree: pages of the admin region (0 = none) |
| `INSPECT_PUBLIC_PAGES` | `crates/core/trace/Kconfig.trace` | Introspection tree: pages of the public region |
| `INSPECT_REFRESH_MS` | `crates/core/trace/Kconfig.trace` | Introspection tree: refresh period (ms) |
| `INSTALL_IMAGE_PARTITION` | `crates/drivers/block/Kconfig.storage` | GPT GUID of the system's image on the installation medium |
| `INSTALL_SWAP_MIB` | `crates/drivers/block/Kconfig.storage` | Swap on an installed disk (MiB, 1-65536) |
| `INSTANCE_UNBIND_WAIT_US` | `crates/drivers/gpio/Kconfig.gpio` | Controllers: how long an unbind waits for the ops inside one (us) |
| `INTERRUPT_STACK_SIZE_KB` | `config/limits/Kconfig.limits` | Per-hart interrupt stack (KiB) |
| `IOMMU_AMDVI` | `crates/drivers/iommu/Kconfig.dma-iommu` | AMD-Vi: confine PCI DMA |
| `IOMMU_BYPASS` | `crates/drivers/iommu/Kconfig.dma-iommu` | IOMMU in pass-through: do NOT confine any device's DMA |
| `IOMMU_DOMAINS` | `crates/drivers/iommu/Kconfig.dma-iommu` | Translating PCI functions at once (with an IOMMU_\* unit) |
| `IOMMU_FAULT_POLL_MS` | `crates/drivers/iommu/Kconfig.dma-iommu` | IOMMU fault log poll interval (ms; with an IOMMU_\* unit) |
| `IOMMU_IOVA_ALLOC` | `crates/drivers/iommu/Kconfig.dma-iommu` | Give each device bus addresses of its domain's own, not physical ones |
| `IOMMU_LAZY_BATCH` | `crates/drivers/iommu/Kconfig.dma-iommu` | Unmaps a lazy IOMMU domain batches into one flush |
| `IOMMU_LAZY_FLUSH_MS` | `crates/drivers/iommu/Kconfig.dma-iommu` | Longest a lazy IOMMU domain owes a flush (ms) |
| `IOMMU_LAZY_INVALIDATION` | `crates/drivers/iommu/Kconfig.dma-iommu` | Batch the IOMMU flush of unmaps (the device keeps reaching unmapped pages until the flush) |
| `IOMMU_MSI_HELD_ONLY` | `crates/drivers/iommu/Kconfig.dma-iommu` | Poll a kernel driver's device the IOMMU cannot hold to its own interrupts |
| `IOMMU_RISCV` | `crates/drivers/iommu/Kconfig.dma-iommu` | RISC-V IOMMU (riscv-iommu-pci): confine PCI DMA |
| `IOMMU_SMMUV3` | `crates/drivers/iommu/Kconfig.dma-iommu` | Arm SMMUv3 (QEMU virt iommu=smmuv3): confine PCI DMA |
| `IOMMU_STORAGE_TRANSLATE` | `crates/drivers/iommu/Kconfig.dma-iommu` | Translate NVMe and AHCI DMA through the IOMMU (the controller reaches only the pages its driver mapped) |
| `IOMMU_VIRTIO` | `crates/drivers/iommu/Kconfig.dma-iommu` | virtio-iommu (a hypervisor's unit): confine PCI DMA |
| `IOMMU_VTD` | `crates/drivers/iommu/Kconfig.dma-iommu` | Intel VT-d (QEMU q35 intel-iommu): confine PCI DMA |
| `IORING_ASYNC` | `crates/drivers/block/Kconfig.storage` | io_ring data entries are queued: no file or block work in a submit |
| `IORING_BLOCK_OWN_DEADLINE` | `crates/core/ipc/Kconfig.ipc` | io_ring: a ring's own deadline orders its block requests |
| `IORING_MAX_PARKED` | `config/limits/Kconfig.limits` | io_ring: entries one ring holds parked (timers, waits, fsyncs) |
| `IORING_MAX_REGBUFS` | `config/limits/Kconfig.limits` | io_ring: registered buffers one ring holds (OP_BUF_REGISTER) |
| `IORING_MAX_SLOTS` | `config/limits/Kconfig.limits` | io_ring: handles a restricted ring's list holds |
| `IORING_REGBUFS` | `crates/core/ipc/Kconfig.ipc` | io_ring: buffers registered once and named by index |
| `IORING_RESERVED_SLOTS` | `config/limits/Kconfig.limits` | io_ring: places kept for a program that owns none |
| `IORING_SQPOLL` | `crates/core/ipc/Kconfig.ipc` | io_ring: a kernel task may poll the submission queue |
| `IORING_SQ_MAX` | `config/limits/Kconfig.limits` | io_ring: most submission entries one ring may ask for |
| `IORING_WORKER` | `crates/drivers/block/Kconfig.storage` | io_ring worker: runs a real-time submitter's file entries outside the RT band |
| `IORING_WORKER_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | io_ring worker task priority (outside the RT band: 12..30) |
| `IO_CALL_MAX_KIB` | `config/limits/Kconfig.limits` | File read/write: bytes one call moves at most (KiB) |
| `IPC_CALL_BUDGET_ENFORCE` | `crates/core/ipc/Kconfig.ipc` | IPC: a server's budget per call bounds the reservation it runs on |
| `IPC_CALL_WAKE_RETRIES` | `config/limits/Kconfig.limits` | Wake-ups a blocked fast call or accept tolerates before giving up |
| `IPC_DEADLINE_CHAIN` | `crates/core/ipc/Kconfig.ipc` | IPC: a call made while serving a call with a deadline is held to that deadline |
| `IPC_ENDPOINTS` | `config/limits/Kconfig.limits` | Fast-call endpoints the machine may have live at once |
| `IPC_ENDPOINTS_PER_TASK` | `config/limits/Kconfig.limits` | Endpoints one Domain may own at once |
| `IPC_FASTPATH` | `crates/core/ipc/Kconfig.ipc` | IPC fast path: a call or reply to a parked peer skips the dispatch |
| `IPC_FASTPATH_RESUME` | `crates/core/ipc/Kconfig.ipc` | IPC fast path: finish a parked peer's syscall and start it at its exit |
| `IPC_GROUP_MAX` | `config/limits/Kconfig.limits` | Server tasks one endpoint may have at once |
| `IPC_LABELS` | `crates/core/ipc/Kconfig.ipc` | IPC: provenance labels, and the effect gate's meet over them |
| `IPC_LABELS_PER_THREAD` | `crates/core/ipc/Kconfig.ipc` | IPC: a label marks only the thread that read the data, not its program |
| `IPC_MSG_INLINE_WORDS` | `config/limits/Kconfig.limits` | Inline 64-bit words of a v2 call message (message descriptor) |
| `IPC_MSG_MAX_CAPS` | `config/limits/Kconfig.limits` | Capabilities one IPC message may carry (all or nothing) |
| `IPC_PORT_NOTICES` | `crates/core/ipc/Kconfig.ipc` | Endpoint no-senders and source-gone notices on event ports |
| `IPC_RESOLVE_CACHE` | `crates/core/ipc/Kconfig.ipc` | IPC: per-task cache of the last endpoint a fast call resolved |
| `IRQ_DESC_MAX` | `crates/core/sched/Kconfig.sched` | Interrupt descriptors (hardware interrupt numbers the kernel dispatches) |
| `IRQ_INLINE_REFUSES_RT` | `crates/core/sched/Kconfig.sched` | IRQ thread refused: refuse the boot beside real-time rows |
| `IRQ_INTX_BUDGET` | `crates/core/sched/Kconfig.sched` | Deliveries per sharer between two replenishments |
| `IRQ_INTX_LINES` | `crates/core/sched/Kconfig.sched` | Shared legacy lines at once |
| `IRQ_INTX_SHARE` | `crates/core/sched/Kconfig.sched` | Shared legacy interrupt lines for ring-3 drivers (kernel-mediated) |
| `IRQ_INTX_SHARERS` | `crates/core/sched/Kconfig.sched` | Sharers per shared line |
| `IRQ_INTX_UNCLAIMED` | `crates/core/sched/Kconfig.sched` | Interrupts in a row that no sharer raised before the line is masked |
| `IRQ_INTX_WINDOW_MS` | `crates/core/sched/Kconfig.sched` | Budget window of a shared line (ms) |
| `IRQ_LINES_MAX` | `crates/core/sched/Kconfig.sched` | Wired interrupt lines the kernel tracks for ring 3 (ceiling) |
| `IRQ_MANAGED_VECTORS` | `crates/core/sched/Kconfig.sched` | Queue vectors kept on their queue's CPU |
| `IRQ_MODERATION` | `crates/core/sched/Kconfig.sched` | Adaptive interrupt moderation |
| `IRQ_MODERATION_US` | `crates/core/sched/Kconfig.sched` | Longest an event waits for its interrupt (us) |
| `IRQ_MSI_IDS_MAX` | `crates/core/sched/Kconfig.sched` | IMSIC identities the kernel tracks per hart (ceiling) |
| `IRQ_MSI_PER_SLOT` | `crates/core/sched/Kconfig.sched` | MSI vectors one msi.&lt;k&gt; slot may hold at once |
| `IRQ_MSI_SLOTS` | `crates/core/sched/Kconfig.sched` | msi.&lt;k&gt; slots a topology may name |
| `IRQ_THREADED` | `crates/core/sched/Kconfig.sched` | Interrupts as scheduled objects: the handler runs on a hard reservation |
| `IRQ_THREADS_MAX` | `crates/core/sched/Kconfig.sched` | Kernel interrupt threads |
| `IRQ_THREAD_BUDGET_PCT` | `crates/core/sched/Kconfig.sched` | IRQ thread: budget (% of a CPU) |
| `IRQ_THREAD_PERIOD_US` | `crates/core/sched/Kconfig.sched` | IRQ thread: period (us) |
| `IRQ_THREAD_PRIORITY` | `crates/core/sched/Kconfig.sched` | IRQ thread: priority |
| `IRQ_TIME_CHARGE` | `crates/core/sched/Kconfig.sched` | Interrupt time is paid by the task that serves the line |
| `KASAN` | `crates/core/mm/Kconfig.mm` | Kernel address sanitizer: a shadow byte per 8 bytes of RAM, every load and store checked |
| `KASLR_AVAILABLE` | `config/kernel/Kconfig.hardening` | (no prompt — internal/derived) |
| `KASLR_KSTACK` | `config/kernel/Kconfig.hardening` | Randomize where the kernel stacks lie |
| `KASLR_MODULE` | `config/kernel/Kconfig.hardening` | Randomize where the ring-0 module pool lies |
| `KASLR_NEVER` | `config/kernel/Kconfig.hardening` | n: link address = run address |
| `KASLR_PHYSICAL` | `config/kernel/Kconfig.hardening` | Randomize the frames the kernel image is loaded into (UEFI application) |
| `KASLR_PRINT_SLIDE` | `config/kernel/Kconfig.hardening` | KASLR: print the address the image was slid to |
| `KASLR_PROBE` | `config/kernel/Kconfig.hardening` | probe: slide when the boot finds a seed, else run at the link address |
| `KASLR_REQUIRE` | `config/kernel/Kconfig.hardening` | require: refuse to boot without a seed |
| `KERNEL_CMDLINE_INIT` | `crates/drivers/console/Kconfig.console` | Honour init=/fat/NAME.ELF on the kernel command line (development, secure boot off) |
| `KERNEL_CMDLINE_MAX` | `config/limits/Kconfig.limits` | Kernel command line: bytes read from /chosen/bootargs |
| `KERNEL_HEAP_SIZE` | `config/limits/Kconfig.limits` | Kernel heap size (KiB) |
| `KERNEL_LTO_FAT` | `config/axes/Kconfig.build` | Fat: one merged module (a measurement, not a release) |
| `KERNEL_LTO_OFF` | `config/axes/Kconfig.build` | Off: per-crate optimisation |
| `KERNEL_LTO_THIN` | `config/axes/Kconfig.build` | Thin: cross-crate inlining, one codegen unit per crate |
| `KERNEL_STACK_SIZE_KB` | `config/limits/Kconfig.limits` | Per-task kernel stack (KiB) |
| `KEYSTORE_KEYS` | `kernel/src/boot/Kconfig.keystore` | Keystore: key handles the kernel holds |
| `KEYSTORE_KEYS_PER_OWNER` | `kernel/src/boot/Kconfig.keystore` | Keystore: handles one owner may hold |
| `KEYSTORE_TPM_BOOT_CODE` | `kernel/src/boot/Kconfig.keystore` | Require every PCR 4 digest of the firmware log in the release's signed loader list |
| `KEYSTORE_TPM_CHAIN` | `kernel/src/boot/Kconfig.keystore` | A measured boot chain covers the kernel in PCR 4 |
| `KEYSTORE_TPM_EK_NAME` | `kernel/src/boot/Kconfig.keystore` | Pinned endorsement key of the TPM (SHA-256 of its public area, 64 hex digits) |
| `KEYSTORE_TPM_NV` | `kernel/src/boot/Kconfig.keystore` | Keystore: a secret in a TPM NV index as a root (backend tpm_nv) |
| `KEYSTORE_TPM_NV_AUTHORIZE` | `kernel/src/boot/Kconfig.keystore` | Require a signed kernel release approval for the TPM root |
| `KEYSTORE_TPM_NV_PCRS` | `kernel/src/boot/Kconfig.keystore` | Board PCR mask for the TPM root (bit n selects PCR n) |
| `KEYSTORE_TPM_NV_VACUOUS_REFUSE` | `kernel/src/boot/Kconfig.keystore` | Refuse a TPM root without an external firmware measurement |
| `KEYSTORE_TPM_POLICY_KEY` | `kernel/src/boot/Kconfig.keystore` | Release approval verification key (128 hex digits, P-256 x \|\| y) |
| `KEYSTORE_VOLUME_ROOT_PATH` | `kernel/src/boot/Kconfig.keystore` | Keystore: file holding the secret of the volume backend |
| `KEY_RETIRE_JUDGED_EACH_BOOT` | `crates/core/ota/Kconfig.ota` | Judge at each boot again whether an update key may stay retired |
| `KEY_RETIRE_NEEDS_RECOVERY` | `crates/core/ota/Kconfig.ota` | Retire no update key while the recovery system does not start |
| `KEY_ROTATION` | `crates/core/ota/Kconfig.ota` | Update key rotation and revocation (a key set with a key epoch) |
| `KEY_SET_MAX` | `crates/core/ota/Kconfig.ota` | Keys the update key set holds (live and revoked) |
| `KHEAP_GUARD_KTEST` | `crates/core/mm/Kconfig.mm` | In ktest kernels |
| `KHEAP_GUARD_N` | `crates/core/mm/Kconfig.mm` | Off |
| `KHEAP_GUARD_QUARANTINE_KB` | `config/limits/Kconfig.limits` | Heap guard: KiB of freed blocks held before reuse |
| `KHEAP_GUARD_QUARANTINE_SLOTS` | `config/limits/Kconfig.limits` | Heap guard: freed blocks held before reuse, at most |
| `KHEAP_GUARD_REDZONE` | `config/limits/Kconfig.limits` | Heap guard: bytes of red zone on each side |
| `KHEAP_GUARD_Y` | `crates/core/mm/Kconfig.mm` | In every development kernel |
| `KHEAP_LEAKS` | `crates/core/mm/Kconfig.mm` | Kernel heap leak tracking: the live blocks, and where each was allocated |
| `KHEAP_LEAKS_FRAMES` | `config/limits/Kconfig.limits` | Heap leak tracking: return addresses kept per block |
| `KHEAP_MTE_ASYNC` | `crates/core/mm/Kconfig.mm` | Asynchronous |
| `KHEAP_MTE_OFF` | `crates/core/mm/Kconfig.mm` | Off |
| `KHEAP_MTE_SYNC` | `crates/core/mm/Kconfig.mm` | Synchronous |
| `KHEAP_SLAB_BYTES` | `config/limits/Kconfig.limits` | Smallest slab (bytes, a power of two) |
| `KHEAP_SLAB_CLASSES` | `config/limits/Kconfig.limits` | Size classes (bytes, ascending, multiples of 8, at most 16) |
| `KHEAP_SLAB_CPU_CACHE_KB` | `config/limits/Kconfig.limits` | Most memory one CPU caches in magazines (KiB) |
| `KHEAP_SLAB_DEBUG` | `crates/core/mm/Kconfig.mm` | Poison freed objects and check red zones |
| `KHEAP_SLAB_DEPOT_MAGS` | `config/limits/Kconfig.limits` | Full magazines kept per class in the depot |
| `KHEAP_SLAB_KEEP_EMPTY` | `config/limits/Kconfig.limits` | Empty slabs a class keeps |
| `KHEAP_SLAB_MAG_DEPTH` | `config/limits/Kconfig.limits` | Magazine depth (objects) |
| `KHEAP_SLAB_MAX_CLASS` | `config/limits/Kconfig.limits` | Largest request served by the cache (bytes) |
| `KHEAP_SLAB_MIN_OBJS` | `config/limits/Kconfig.limits` | Fewest objects in a slab |
| `KIBI_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | KIBI.ELF editor rows and heap (4 KiB working pages) |
| `KILL_SWITCH` | `kernel/src/tasks/Kconfig.tasks` | Physical kill switch: a GPIO line whose press latches the e-stop |
| `KILL_SWITCH_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | Kill-switch task priority (real-time band: 1..11) |
| `KILL_SWITCH_RECHECK_MS` | `kernel/src/tasks/Kconfig.tasks` | Kill-switch re-check period (ms) |
| `KLOG` | `crates/core/trace/Kconfig.trace` | Structured kernel log: every log line as a record in a ring ring 3 reads |
| `KLOG_EARLY_ENTRIES` | `crates/core/trace/Kconfig.trace` | Structured kernel log: records kept before the ring exists (power of two) |
| `KLOG_ENTRIES` | `crates/core/trace/Kconfig.trace` | Structured kernel log: records the ring holds (power of two) |
| `KMEM_DEFAULT_KIB` | `config/limits/Kconfig.limits` | Kernel-memory ledger of a row that declares none: base (KiB) |
| `KMEM_DEFAULT_PAGES_DIV` | `config/limits/Kconfig.limits` | Kernel-memory default: one KiB of page tables per this many mem_pages |
| `KMUTEX_ADAPTIVE_SPIN` | `crates/core/sync/Kconfig.sync` | Kernel mutex: spin-hint iterations while the owner runs, before sleeping |
| `KMUTEX_PARK_BUCKETS` | `config/limits/Kconfig.limits` | Kernel mutex: hashed sleep queues shared by every Mutex |
| `KMUTEX_STEAL_RULE` | `crates/core/sync/Kconfig.sync` | Kernel mutex: after a release only a more urgent task may overtake the top waiter |
| `KTEST` | `config/axes/Kconfig.build` | In-kernel tests (ktest): run every registered test at boot, then power off |
| `KTEST_BENCH` | `config/axes/Kconfig.build` | In-kernel microbenchmarks in ktest (spin lock, decision record, IPC across CPUs, ports, wakes) |
| `KTEST_LATE_PRIORITY` | `config/axes/Kconfig.build` | Priority of the late ktest runner task |
| `KTEST_LATE_TIMEOUT_MS` | `config/axes/Kconfig.build` | Longest a late ktest waits for its probe task (ms) |
| `KTEST_SEMIHOSTING_EXIT` | `config/axes/Kconfig.build` | ktest runner leaves QEMU through semihosting SYS_EXIT (aarch64) |
| `KTRACE` | `crates/core/trace/Kconfig.trace` | Kernel event tracer, read live from ring 3 |
| `KTRACE_BOOT_MASK` | `crates/core/trace/Kconfig.trace` | Trace classes recording from boot (runtime mask) |
| `KTRACE_CLASS_FAULT` | `crates/core/trace/Kconfig.trace` | Trace class: page faults |
| `KTRACE_CLASS_IPC` | `crates/core/trace/Kconfig.trace` | Trace class: fast IPC (call, reply) |
| `KTRACE_CLASS_IRQ` | `crates/core/trace/Kconfig.trace` | Trace class: interrupts (entry, exit) |
| `KTRACE_CLASS_LAT` | `crates/core/trace/Kconfig.trace` | Trace class: masked-window maxima (LAT_TRACE) |
| `KTRACE_CLASS_PROC` | `crates/core/trace/Kconfig.trace` | Trace class: process life cycle (spawn, exit, signal) |
| `KTRACE_CLASS_SCHED` | `crates/core/trace/Kconfig.trace` | Trace class: scheduler (switch, wakeup) |
| `KTRACE_CLASS_SYSCALL` | `crates/core/trace/Kconfig.trace` | Trace class: system calls (entry, exit, seccomp denial) |
| `KTRACE_KEY_BATCH` | `crates/core/trace/Kconfig.trace` | Static-key sites rewritten per lock hold |
| `KTRACE_POLICY_DROP` | `crates/core/trace/Kconfig.trace` | Drop the newest record and count it |
| `KTRACE_POLICY_OVERWRITE` | `crates/core/trace/Kconfig.trace` | Overwrite the oldest record (flight recorder) |
| `KTRACE_RING_ENTRIES` | `crates/core/trace/Kconfig.trace` | Trace records per CPU ring (power of two) |
| `KTRACE_STATIC_KEYS` | `crates/core/trace/Kconfig.trace` | Tracepoints as patched branches (static keys) |
| `KTRACE_TS_CYCLES` | `crates/core/trace/Kconfig.trace` | The CPU cycle counter |
| `KTRACE_TS_TIMEBASE` | `crates/core/trace/Kconfig.trace` | The monotonic timebase (the clock vDSO's) |
| `LAT_FAT_SMOKE` | `config/axes/Kconfig.build` | Gate kernel: the latency smoke with its disk load through FAT32 |
| `LAT_TRACE` | `crates/core/trace/Kconfig.trace` | Interrupts-masked / preemption-disabled window tracer |
| `LAUNCH_NAMES_MAX` | `config/limits/Kconfig.limits` | Images the launch grants held at once can name |
| `LAUNCH_PACKAGES_MAX` | `config/limits/Kconfig.limits` | Packages the launch grants held at once can name |
| `LAZY_START` | `crates/core/ipc/Kconfig.ipc` | Lazy start: a row with start = "lazy" is started by its first call |
| `LAZY_START_WAITERS` | `crates/core/ipc/Kconfig.ipc` | Lazy start: calls that may wait for a dormant row's server at once |
| `LINK_PROVISIONING_ENFORCED` | `kernel/src/boot/Kconfig.secure-boot` | Companion link provisioning: no boot without a link key |
| `LINUX_CWD_MAX` | `config/axes/Kconfig.personality` | Linux personality: longest working directory |
| `LINUX_DIRS` | `config/axes/Kconfig.personality` | Linux personality: open directories per Linux process |
| `LINUX_EXE_MAX` | `config/axes/Kconfig.personality` | Linux personality: longest image path /proc/self/exe names |
| `LINUX_FDS` | `config/axes/Kconfig.personality` | Linux personality: descriptors per Linux process |
| `LINUX_IO_MAX` | `config/axes/Kconfig.personality` | Linux personality: bytes one read/write/readv/writev moves at most |
| `LINUX_KEPT_PATH_MAX` | `config/axes/Kconfig.personality` | Linux personality: longest path kept for an open directory or file |
| `LINUX_PROCS` | `config/axes/Kconfig.personality` | Linux personality: Linux processes alive at once (in-kernel table) |
| `LINUX_ROBUST_LIST_LIMIT` | `config/axes/Kconfig.personality` | Linux personality: robust futex list entries walked at a thread's exit |
| `LINUX_RT_CHILD_HANDLES` | `config/axes/Kconfig.personality` | Linux runtime: children one process may have unreaped at once |
| `LINUX_SIGINFO_SLOTS` | `config/limits/Kconfig.limits` | Linux personality: pending signals per task that keep their sender |
| `LIVEPATCH` | `kernel/src/boot/Kconfig.livepatch` | Signed kernel livepatch of non-sleeping functions |
| `LIVEPATCH_ENTRY_NOPS` | `kernel/src/boot/Kconfig.livepatch` | Live-update entry NOPs per function (patchable-function-entry) |
| `LIVEPATCH_FP` | `kernel/src/boot/Kconfig.livepatch` | Live-update frame pointers (-C force-frame-pointers=yes) |
| `LIVEPATCH_GRACE_MS` | `kernel/src/boot/Kconfig.livepatch` | Livepatch: the bounded grace period after a redirect (ms) |
| `LIVEPATCH_MAX_BLOB_KIB` | `kernel/src/boot/Kconfig.livepatch` | Livepatch: largest patch blob (KiB) |
| `LIVEPATCH_MAX_FUNCS` | `kernel/src/boot/Kconfig.livepatch` | Livepatch: functions one patch may replace |
| `LIVEPATCH_MAX_PATCHES` | `kernel/src/boot/Kconfig.livepatch` | Livepatch: patches applied at once |
| `LIVEPATCH_POOL_KIB` | `kernel/src/boot/Kconfig.livepatch` | Live-update patch pool (KiB of RX space in the kernel image) |
| `LOCKDEP_CHAINS` | `crates/core/sync/Kconfig.lockdep` | Lockdep: lock chains cached as already checked (table size) |
| `LOCKDEP_CLASSES` | `crates/core/sync/Kconfig.lockdep` | Lockdep: lock classes tracked per class (table size) |
| `LOCKDEP_EDGES` | `crates/core/sync/Kconfig.lockdep` | Lockdep: dependency edges kept (table size) |
| `LOCKDEP_HOLD_BUCKETS` | `crates/core/sync/Kconfig.lockdep` | Lockdep: hold-time histogram buckets per class |
| `LOCKDEP_HOLD_ENFORCE` | `crates/core/sync/Kconfig.lockdep` | Lockdep: a SpinLock held past LOCK_MAX_HOLD_US fails the run |
| `LOCKDEP_HOLD_TOP` | `crates/core/sync/Kconfig.lockdep` | Lockdep: classes the summary prints by longest hold |
| `LOCKDEP_IRQ_INFERENCE` | `crates/core/sync/Kconfig.lockdep` | Lockdep: infer interrupt safety per class |
| `LOCKDEP_KTEST` | `crates/core/sync/Kconfig.lockdep` | In ktest kernels |
| `LOCKDEP_MAX_DEPTH` | `crates/core/sync/Kconfig.lockdep` | Lockdep: locks one context may hold at once |
| `LOCKDEP_N` | `crates/core/sync/Kconfig.lockdep` | Off |
| `LOCKDEP_REPORTS` | `crates/core/sync/Kconfig.lockdep` | Lockdep: violation reports queued for printing |
| `LOCKDEP_RT_CROSS_CPU` | `crates/core/sync/Kconfig.lockdep` | Lockdep: note a sleeping lock contended by RT tasks on two CPUs |
| `LOCKDEP_SCOPE_CHECKS` | `crates/core/sync/Kconfig.lockdep` | Lockdep: check lock scopes (PerCpu, CpuOwned, Object levels) |
| `LOCKDEP_Y` | `crates/core/sync/Kconfig.lockdep` | In every development kernel |
| `LOCKED_HUGE_LEAVES` | `config/arch/Kconfig.isa-riscv64` | Explicit 2 MiB leaves for big fixed regions of locked rows |
| `LOCKED_HUGE_MAX_MIB` | `config/limits/Kconfig.limits` | Largest mem_huge_mib a locked row may declare (MiB) |
| `LOCK_MAX_HOLD_US` | `crates/core/sync/Kconfig.lockdep` | Longest a SpinLock may be held (us): the IRQs-off bound |
| `LOGD_DECISIONS_ALL` | `crates/core/trace/Kconfig.trace` | logd: write every decision record to the files, not only the refusals |
| `LOGD_DECISIONS_PER_SEC` | `crates/core/trace/Kconfig.trace` | logd: decision records written per second at most |
| `LOGD_FILES_KEEP` | `crates/core/trace/Kconfig.trace` | logd: log files kept (retention) |
| `LOGD_FILE_KB` | `crates/core/trace/Kconfig.trace` | logd: size at which the log file rotates (KiB) |
| `LOGD_MAX_LEVEL` | `crates/core/trace/Kconfig.trace` | logd: highest level kept in the files (3 err, 4 warn, 6 info, 7 debug) |
| `LOGD_POLL_MS` | `crates/core/trace/Kconfig.trace` | logd: how often it drains the ring and writes the files (ms) |
| `LOGD_TELEMETRY_KEYS` | `crates/core/trace/Kconfig.trace` | logd: telemetry budgets (kinds and sources) tracked in a period |
| `LOGD_TELEMETRY_PER_SEC` | `crates/core/trace/Kconfig.trace` | logd: telemetry records written per second at most, per kind and source |
| `LOGIN_GRANT_TTL_S` | `crates/drivers/console/Kconfig.console` | Console login: seconds a verified credential may start its session |
| `LOGIN_LOCKOUT_S` | `crates/drivers/console/Kconfig.console` | Console login: seconds an account stays locked |
| `LOGIN_MAX_FAILURES` | `crates/drivers/console/Kconfig.console` | Console login: wrong credentials in a row before the account is locked |
| `LOGIN_SAK_SERIAL_BYTE` | `crates/drivers/console/Kconfig.console` | Console login: the byte that is the secure-attention key on a serial console |
| `LOG_FLUSHER_JOBS` | `config/limits/Kconfig.limits` | Deferred block-I/O job slots on the log flusher |
| `LOG_FLUSHER_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | Log flusher task priority (outside the RT band: 12..30) |
| `LOG_LEVEL` | `crates/core/trace/Kconfig.trace` | (no prompt — internal/derived) |
| `LOG_LEVEL_DEBUG` | `crates/core/trace/Kconfig.trace` | debug: every kernel line |
| `LOG_LEVEL_ERR` | `crates/core/trace/Kconfig.trace` | err: errors only |
| `LOG_LEVEL_INFO` | `crates/core/trace/Kconfig.trace` | info: also boot progress and status lines |
| `LOG_LEVEL_WARN` | `crates/core/trace/Kconfig.trace` | warn: errors, security refusals, safety warnings |
| `LOG_QUEUES` | `config/limits/Kconfig.limits` | Flight-recorder durable queues (one per CPU, up to this many) |
| `LOG_QUEUE_ENTRIES` | `config/limits/Kconfig.limits` | Flight-recorder durable queue entries per CPU (power of two) |
| `LOG_QUEUE_SAFETY_RESERVE` | `config/limits/Kconfig.limits` | Flight-recorder queue slots kept for safety records |
| `LXTHR_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | LXTHR.ELF thread stacks and libc heap (4 KiB working pages) |
| `LX_ET_DYN_BASE` | `config/axes/Kconfig.personality` | Linux personality: load address of a static-PIE program |
| `MANAGER_LOST_RESET` | `kernel/src/tasks/Kconfig.tasks` | Reset the machine |
| `MANAGER_LOST_SAFE_MODE` | `kernel/src/tasks/Kconfig.tasks` | Enter safe mode and stay up |
| `MAX_CAPS_PER_TASK` | `config/limits/Kconfig.limits` | Maximum capabilities per task |
| `MAX_CAPS_TOTAL` | `config/limits/Kconfig.limits` | Total capability pool size |
| `MAX_FDS` | `config/limits/Kconfig.limits` | File descriptors in the machine's table |
| `MAX_IO_RINGS` | `config/limits/Kconfig.limits` | Maximum io_rings system-wide |
| `MAX_MEMOBJS` | `config/limits/Kconfig.limits` | Maximum MemObjs system-wide (shared-memory regions and kernel regions) |
| `MAX_MEMOBJ_HOLDERS` | `config/limits/Kconfig.limits` | MemObj: tasks that may hold one object at once |
| `MAX_MMIO_REGIONS` | `config/limits/Kconfig.limits` | Device windows the kernel records for replay into task tables |
| `MAX_PORTS` | `config/limits/Kconfig.limits` | Maximum IPC ports (rendezvous endpoints) |
| `MAX_PORT_SOURCES` | `config/limits/Kconfig.limits` | Event sources every port carries |
| `MAX_SOCKETS` | `config/limits/Kconfig.limits` | Maximum total sockets (TCP + UDP) |
| `MAX_TASKS` | `config/limits/Kconfig.limits` | Maximum schedulable tasks |
| `MCPD_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | MCPD.ELF codec heap and proposals (4 KiB working pages) |
| `MCP_BRIDGE` | `userspace/services/mcpd/Kconfig.mcp` | MCP bridge (MCPD.ELF): the endpoints a row can call as Model Context Protocol tools |
| `MCP_CALL_RATE` | `userspace/services/mcpd/Kconfig.mcp` | Tool calls of agents judged per second, at most |
| `MCP_CALL_RATE_HUMANS` | `userspace/services/mcpd/Kconfig.mcp` | Confirmations by humans judged per second, at most |
| `MCP_CALL_RATE_OPERATOR` | `userspace/services/mcpd/Kconfig.mcp` | Grants by the operator judged per second, at most |
| `MCP_CALL_RATE_PER_AGENT` | `userspace/services/mcpd/Kconfig.mcp` | Tool calls of one agent judged per second, at most |
| `MCP_CALL_RATE_UNPROVEN` | `userspace/services/mcpd/Kconfig.mcp` | Calls with no valid warrant answered per second, at most |
| `MCP_ENROL_TTL_MS` | `userspace/services/mcpd/Kconfig.mcp` | Life of the operator's warrant printed at boot (ms) |
| `MCP_GRANT_MAX_MS` | `userspace/services/mcpd/Kconfig.mcp` | Longest life of a warrant the bridge issues (ms) |
| `MCP_OPERATOR_WARRANT_CONSOLE` | `userspace/services/mcpd/Kconfig.mcp` | MCP bridge: print the operator's warrant on the console at boot |
| `MCP_PEER_ADDR` | `userspace/services/mcpd/Kconfig.mcp` | IPv4 address the bridge connects to (dotted quad) |
| `MCP_PEER_NODE` | `userspace/services/mcpd/Kconfig.mcp` | Peer node ID in the signed topology (0 disables the link) |
| `MCP_PORT` | `userspace/services/mcpd/Kconfig.mcp` | TCP port the bridge connects to |
| `MCP_PROPOSALS_MAX` | `userspace/services/mcpd/Kconfig.mcp` | Proposals the bridge holds at once |
| `MCP_PROPOSALS_PER_AGENT` | `userspace/services/mcpd/Kconfig.mcp` | Proposals one principal may hold at once |
| `MCP_PROPOSAL_TTL_MS` | `userspace/services/mcpd/Kconfig.mcp` | How long a proposed irreversible op waits for its confirmation (ms) |
| `MCP_USES_AGENTS_MAX` | `userspace/services/mcpd/Kconfig.mcp` | Metered warrants of agents the bridge counts at once |
| `MCP_USES_PERSONS_MAX` | `userspace/services/mcpd/Kconfig.mcp` | Metered warrants of persons the bridge counts at once |
| `MCP_USES_PER_AGENT` | `userspace/services/mcpd/Kconfig.mcp` | Metered warrants of one agent the bridge counts at once |
| `MCP_WARRANT_MAX_MS` | `userspace/services/mcpd/Kconfig.mcp` | Longest life of the warrant a call gets from the kernel (ms) |
| `MEASURE_LOG_MAX` | `kernel/src/boot/Kconfig.keystore` | Measured boot: events the in-kernel log holds |
| `MEMOBJ_RESERVED_SLOTS` | `config/limits/Kconfig.limits` | MemObj: places kept for a program that owns none |
| `MEMOBJ_RESOLVE_WAYS` | `config/limits/Kconfig.limits` | MemObj: processes whose last shm-word lookup is remembered |
| `MEM_KERNEL_RESERVE_KB` | `config/limits/Kconfig.limits` | RAM memory admission keeps back for the kernel (KiB) |
| `MICRO` | `config/kernel/Kconfig.micro` | Describe an AzOS-micro build (riscv32, M-mode, PMP) |
| `MICRO_CAPS_PER_TASK` | `config/kernel/Kconfig.micro` | Capability slots per task |
| `MICRO_CLINT_BASE` | `config/kernel/Kconfig.micro` | CLINT base (mtime, mtimecmp) |
| `MICRO_CONTIG_KIB` | `config/kernel/Kconfig.micro` | Contiguous pool (KiB) |
| `MICRO_IDLE_PRIO` | `config/kernel/Kconfig.micro` | Idle priority |
| `MICRO_KSTACK_BYTES` | `config/kernel/Kconfig.micro` | Kernel stack (bytes) |
| `MICRO_MAX_ENDPOINTS` | `config/kernel/Kconfig.micro` | Named endpoints |
| `MICRO_MAX_TASKS` | `config/kernel/Kconfig.micro` | Tasks (static table) |
| `MICRO_PMP_ENTRIES` | `config/kernel/Kconfig.micro` | PMP entries the hart implements |
| `MICRO_PMP_GRAIN_LOG2` | `config/kernel/Kconfig.micro` | PMP granularity (log2 of bytes) |
| `MICRO_POOL_KIB` | `config/kernel/Kconfig.micro` | Anonymous region pool (KiB) |
| `MICRO_RAM_BASE` | `config/kernel/Kconfig.micro` | RAM base address |
| `MICRO_RAM_KIB` | `config/kernel/Kconfig.micro` | RAM the image may use (KiB) |
| `MICRO_TASK_PMP_ENTRIES` | `config/kernel/Kconfig.micro` | PMP entries one task's domain may use |
| `MICRO_TICK_HZ` | `config/kernel/Kconfig.micro` | Scheduler tick (Hz) |
| `MICRO_TIMEBASE_HZ` | `config/kernel/Kconfig.micro` | mtime frequency (Hz) |
| `MICRO_TIMESLICE_TICKS` | `config/kernel/Kconfig.micro` | Round-robin slice (ticks) |
| `MICRO_UART_BASE` | `config/kernel/Kconfig.micro` | Console UART (16550) base |
| `MITIGATION_SPECTRE_V1_INDEX` | `config/axes/Kconfig.security` | Spectre v1: mask table indices that come from ring 3 |
| `ML_REPLY_TIMEOUT_US` | `crates/domains/robot/Kconfig.robot` | Behaviour engine: inference service reply budget (us) |
| `MMIO_MAP_MAX_MB` | `crates/drivers/hwbus/Kconfig.hwbus` | Hardware bus: most device registers one ring-3 map covers (MiB) |
| `MM_AGING_CHUNKS` | `config/limits/Kconfig.limits` | Page-age table: most chunks of 64 pages the reclaimer tracks |
| `MM_AGING_INTERVAL_MS` | `crates/core/mm/Kconfig.mm` | Page-age pass interval per Domain (ms) |
| `MM_ALLOC_WAIT_MS` | `crates/core/mm/Kconfig.mm` | Longest a first touch waits for reclaim before it fails (ms) |
| `MM_ANON_RUNS` | `crates/core/mm/Kconfig.mm` | 64 KiB runs on a first touch of anonymous memory (contiguous hint, Svnapot) |
| `MM_BORROW_MIN_KIB` | `config/limits/Kconfig.limits` | Memory of other programs one may use: at least (KiB) |
| `MM_BORROW_PCT` | `config/limits/Kconfig.limits` | Memory of other programs one may use: percent of its own limit |
| `MM_COMPACT_BUDGET_PAGES` | `crates/core/mm/Kconfig.mm` | Pages one compaction pass of the reclaim task may copy (0 = never compact) |
| `MM_COMPACT_INTERVAL_MS` | `crates/core/mm/Kconfig.mm` | Shortest time between two compaction passes (ms) |
| `MM_COMPRESS_ALGO_WKDM` | `crates/core/mm/Kconfig.mm` | wkdm |
| `MM_DEMAND_PAGING` | `crates/core/mm/Kconfig.mm` | Demand-paged anonymous mmap |
| `MM_DEVICE_WINDOW_MAX_MIB` | `config/limits/Kconfig.limits` | Largest device window the kernel maps (MiB) |
| `MM_FILE_CACHE_DOMAIN_PCT` | `crates/core/mm/Kconfig.mm` | File cache: most of it one Domain may fill (percent) |
| `MM_FILE_CACHE_PCT` | `crates/core/mm/Kconfig.mm` | File cache: most of RAM it may hold (percent) |
| `MM_HW_DIRTY` | `crates/core/mm/Kconfig.mm` | Write back only the pages a store reached (hardware dirty state) |
| `MM_IMMUTABLE_MAX` | `crates/core/mm/Kconfig.mm` | Frames that may be registered as immutable |
| `MM_MEMOBJ_MAX_PAGES` | `config/limits/Kconfig.limits` | Pages of the largest memory object |
| `MM_OOM_WAIT_MS` | `crates/core/mm/Kconfig.mm` | Longest a program waits for a frame before something is ended (ms) |
| `MM_PATH_RESERVE_UNITS` | `crates/core/mm/Kconfig.mm` | Path spill units reserved per Domain |
| `MM_PRECOMMIT_RT` | `crates/core/mm/Kconfig.mm` | Pre-commit mmap for real-time-class tasks |
| `MM_PRELOAD_CACHES` | `crates/core/mm/Kconfig.mm` | (no prompt — internal/derived) |
| `MM_PRESSURE_TEST_PAGES` | `crates/core/mm/Kconfig.mm` | Working memory of the memory pressure test program (4 KiB pages) |
| `MM_READAHEAD_KIB` | `crates/core/mm/Kconfig.mm` | File readahead: largest window (KiB) |
| `MM_RECLAIM_COMPRESS` | `crates/core/mm/Kconfig.mm` | reclaim+compress: anonymous pages are compressed before anything else |
| `MM_RECLAIM_HIGH_PCT` | `crates/core/mm/Kconfig.mm` | Domain reclaim high watermark (% of its frame limit) |
| `MM_RECLAIM_LOW_PCT` | `crates/core/mm/Kconfig.mm` | Domain reclaim low watermark (% of its frame limit) |
| `MM_RECLAIM_OFF` | `crates/core/mm/Kconfig.mm` | off: no reclaim; admission instead of overcommit |
| `MM_RECLAIM_POLL_MS` | `crates/core/mm/Kconfig.mm` | Reclaim task poll interval (ms) |
| `MM_RECLAIM_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | Reclaim task priority (outside the RT band: 12..30) |
| `MM_REGIONS_PER_SPACE` | `config/limits/Kconfig.limits` | Mapping records per address space |
| `MM_RETIRE_CORRECTED` | `crates/core/mm/Kconfig.mm` | Corrected errors that wear a frame out |
| `MM_RETIRE_CORRECTED_HOURS` | `crates/core/mm/Kconfig.mm` | Hours within which they count |
| `MM_RETIRE_MAX` | `crates/core/mm/Kconfig.mm` | Most frames memory errors may retire |
| `MM_SCRUB_FRAMES` | `crates/core/mm/Kconfig.mm` | Frames the scrub reads each reclaim poll |
| `MM_SLOTS_INLINE` | `config/limits/Kconfig.limits` | Page slots held inside an anonymous object |
| `MM_STACK_ON_DEMAND` | `crates/core/mm/Kconfig.mm` | Demand-paged program stacks |
| `MM_STALL_AVG_MS` | `crates/core/mm/Kconfig.mm` | Time the memory stall share is averaged over (ms) |
| `MM_STALL_STEP_PERMILLE` | `crates/core/mm/Kconfig.mm` | Change of the memory stall share that is told (per mille) |
| `MM_STALL_WINDOW_MS` | `crates/core/mm/Kconfig.mm` | Window the memory stall share of a Domain is measured over (ms) |
| `MM_SWAP_BACKEND` | `crates/core/mm/Kconfig.mm` | (no prompt — internal/derived) |
| `MM_SWAP_BACKEND_EXTENTS` | `crates/core/mm/Kconfig.mm` | extents: fixed extents of an azvol volume, by capability (desktop, iot-hmi) |
| `MM_SWAP_BACKEND_FILE` | `crates/core/mm/Kconfig.mm` | file: a swap file on FAT32 or azvol, by path (board option) |
| `MM_SWAP_BACKEND_OFF` | `crates/core/mm/Kconfig.mm` | off: no swap |
| `MM_SWAP_BACKEND_PARTITION` | `crates/core/mm/Kconfig.mm` | partition: a swap partition (server) |
| `MM_SWAP_DETACH_WAIT_MS` | `crates/core/mm/Kconfig.mm` | Longest a swap off waits for steps on the medium (ms) |
| `MM_SWAP_DOMAIN_KIB` | `config/limits/Kconfig.limits` | Default swap quota per Domain (KiB; 0 = none) |
| `MM_SWAP_ENCRYPT` | `crates/core/mm/Kconfig.mm` | (no prompt — internal/derived) |
| `MM_SWAP_EXTENT_RUNS` | `crates/core/mm/Kconfig.mm` | Runs a swap extents object may be scattered in (1-128) |
| `MM_SWAP_FILE_GROW_SEGMENTS` | `config/limits/Kconfig.limits` | Swap file growth step (segments) |
| `MM_SWAP_FILE_PATH` | `crates/core/mm/Kconfig.mm` | Swap file path (MM_SWAP_BACKEND_FILE) |
| `MM_SWAP_FILE_RUNS` | `config/limits/Kconfig.limits` | Sector runs a swap file may be scattered in (4-128) |
| `MM_SWAP_FILE_SHRINK_POLLS` | `crates/core/mm/Kconfig.mm` | Idle reclaim passes before the swap file shrinks |
| `MM_SWAP_FULL_PCT` | `crates/core/mm/Kconfig.mm` | Live share of a segment before it is written out (%) |
| `MM_SWAP_PARTITION` | `crates/core/mm/Kconfig.mm` | Swap partition (MM_SWAP_BACKEND_PARTITION): its GPT GUID |
| `MM_SWAP_SEGMENTS` | `config/limits/Kconfig.limits` | Segments that can be swapped out at once (swap slots) |
| `MM_THP_RESV` | `crates/core/mm/Kconfig.mm` | Superpage reservations: a 2 MiB run per aligned anonymous region, promoted when full |
| `MM_VA_EARLY_REUSE` | `crates/core/mm/Kconfig.mm` | Addresses given back serve early when a program has no others left |
| `MM_VA_QUARANTINE_MIB` | `crates/core/mm/Kconfig.mm` | Quarantine of the addresses a program gives back (MiB, 0: none) |
| `MM_VA_QUARANTINE_RANGES` | `crates/core/mm/Kconfig.mm` | Quarantine of the addresses a program gives back: ranges |
| `MM_WRITE_REVOKE_NOTICE_MS` | `crates/core/mm/Kconfig.mm` | Time a program has to unmap a write mapping whose capability is revoked (ms) |
| `MM_ZPOOL_DOMAIN_KIB` | `config/limits/Kconfig.limits` | Default compressed-pool quota per Domain (KiB; 0 = none) |
| `MM_ZPOOL_ENTRIES` | `config/limits/Kconfig.limits` | Compressed-pool index entries (pages it can hold) |
| `MM_ZPOOL_MAX_RATIO_PCT` | `crates/core/mm/Kconfig.mm` | Largest compressed size worth storing (% of a page) |
| `MM_ZPOOL_SEGMENTS` | `config/limits/Kconfig.limits` | Compressed-pool segments (ceiling on its memory) |
| `MM_ZPOOL_SEGMENT_PAGES` | `config/limits/Kconfig.limits` | Frames per compressed-pool segment |
| `MODULE_TOKENS` | `config/subsys/Kconfig.drivers` | Module verification tokens live at once |
| `MOTOR_COMMANDER_EXIT_STOP` | `crates/domains/robot/Kconfig.robot` | A dead motor commander's wheels go to a safe stop |
| `NAMES_LEND_TTL_MS` | `crates/core/ipc/Kconfig.ipc` | Lifetime of a capability the name server lends (ms, 0 = the server's own) |
| `NAT_ICMP_TIMEOUT_S` | `crates/net/stack/Kconfig.net` | NAT: idle timeout of an ICMP echo mapping (s) |
| `NAT_PORT_MAX` | `crates/net/stack/Kconfig.net` | NAT: highest translated port |
| `NAT_PORT_MIN` | `crates/net/stack/Kconfig.net` | NAT: lowest translated port |
| `NAT_TABLE_MAX` | `crates/net/stack/Kconfig.net` | NAT: tracked mappings |
| `NAT_TCP_TIMEOUT_S` | `crates/net/stack/Kconfig.net` | NAT: idle timeout of an established TCP mapping (s) |
| `NAT_TCP_TRANSIENT_S` | `crates/net/stack/Kconfig.net` | NAT: timeout of an unanswered or closing TCP mapping (s) |
| `NAT_UDP_TIMEOUT_S` | `crates/net/stack/Kconfig.net` | NAT: idle timeout of a UDP mapping (s) |
| `NET` | `crates/net/stack/Kconfig.net` | TCP/IP stack: bring-up, the net-poll task and the network clients |
| `NET_CAP_REQUIRED` | `config/kernel/Kconfig.hardening` | Programs reach the network only through a grant of their topology row |
| `NET_DHCP_DEFAULT` | `crates/net/stack/Kconfig.net` | Ask the network for an address when CONFIG.INI does not say |
| `NET_DNS_TIMEOUT_MS` | `crates/net/stack/Kconfig.net` | How long one DNS query waits for its answer (ms) |
| `NET_HW_TIMESTAMP` | `crates/drivers/net/Kconfig.nic` | NICs stamp PTP frames themselves |
| `NET_IP_FORWARD` | `crates/net/stack/Kconfig.net` | Forward IPv4 packets between interfaces |
| `NET_IRQ_IDLE_CEILING_MS` | `crates/net/stack/Kconfig.net` | net poll task longest sleep with an RX interrupt (ms) |
| `NET_MAC_DEVICE` | `crates/drivers/net/Kconfig.nic` | A NIC without a station address gets the same one at every boot |
| `NET_MAX_INTERFACES` | `crates/net/stack/Kconfig.net` | Network interfaces the stack can hold |
| `NET_MAX_NICS` | `crates/drivers/net/Kconfig.nic` | Network controllers driven at once (1-8) |
| `NET_NAT` | `crates/net/stack/Kconfig.net` | NAPT: masquerade forwarded traffic behind the uplink |
| `NET_NICQ_ETH_NAMES` | `crates/net/stack/Kconfig.net` | A grant may name a NIC queue by eth&lt;N&gt; |
| `NET_NICQ_GROUPS` | `crates/net/stack/Kconfig.net` | Multicast groups a ring-3 program may name on its NIC queue |
| `NET_NICQ_NEED_WAKEUP` | `crates/net/stack/Kconfig.net` | The network poller drains ring-3 transmit rings under load (nic_queue::ATTACH_NEED_WAKEUP) |
| `NET_NIC_QUEUES` | `crates/net/stack/Kconfig.net` | Ring-3 packet rings on a NIC queue (Cap&lt;NicQueue&gt;, QUEUE_NICQ_\*) |
| `NET_PACKET_RX_SLOTS` | `crates/net/stack/Kconfig.net` | Frames queued per AF_PACKET socket |
| `NET_PACKET_SOCKETS` | `crates/net/stack/Kconfig.net` | Raw layer-2 (AF_PACKET) sockets open at once |
| `NET_POLL_PERIOD_US` | `crates/net/stack/Kconfig.net` | net poll task period while the NIC is polled (us) |
| `NET_RX_BATCH_MAX` | `crates/net/stack/Kconfig.net` | virtio-net RX frames popped per lock and handed up by reference |
| `NET_RX_DRAIN_PER_POLL` | `crates/net/stack/Kconfig.net` | Frames drained from the NIC per net_poll pass |
| `NET_RX_IRQ` | `crates/net/stack/Kconfig.net` | NIC RX interrupt instead of timer polling |
| `NET_SCOPES_MAX` | `config/limits/Kconfig.limits` | Distinct network scopes the topology may declare |
| `NET_TXRING_GE_16` | `crates/net/stack/Kconfig.net` | (no prompt — internal/derived) |
| `NET_TXRING_GE_2` | `crates/net/stack/Kconfig.net` | (no prompt — internal/derived) |
| `NET_TXRING_GE_32` | `crates/net/stack/Kconfig.net` | (no prompt — internal/derived) |
| `NET_TXRING_GE_4` | `crates/net/stack/Kconfig.net` | (no prompt — internal/derived) |
| `NET_TXRING_GE_64` | `crates/net/stack/Kconfig.net` | (no prompt — internal/derived) |
| `NET_TXRING_GE_8` | `crates/net/stack/Kconfig.net` | (no prompt — internal/derived) |
| `NET_TX_BATCH_MAX` | `crates/net/stack/Kconfig.net` | NIC TX frames posted per doorbell inside a batch |
| `NET_TX_BATCH_SELFCHECK` | `crates/net/stack/Kconfig.net` | Boot self-check of virtio-net TX doorbell batching |
| `NET_TX_TIMEOUT_MS` | `crates/net/stack/Kconfig.net` | NIC transmit ring budget before the device is reset (ms) |
| `NET_UDP_ZERO_CSUM_V4` | `crates/net/stack/Kconfig.net` | Accept IPv4 UDP datagrams whose checksum field is zero |
| `NET_VIRTIO_EVENT_IDX` | `crates/net/stack/Kconfig.net` | virtio-net: negotiate VIRTIO_F_EVENT_IDX on modern transports |
| `NET_VIRTIO_RXQ_SIZE` | `crates/net/stack/Kconfig.net` | virtio-net RX ring entries (= posted RX buffers) |
| `NET_VIRTIO_TXQ_SIZE` | `crates/net/stack/Kconfig.net` | virtio-net TX ring entries (2 per frame in flight) |
| `NET_WAIT_SLOTS` | `crates/net/stack/Kconfig.net` | Tasks that can wait on one kind of network event at once |
| `NOHZ_FULL` | `crates/core/sched/Kconfig.sched` | Tickless busy CPUs: an isolated CPU running one real-time task stops its tick |
| `NOHZ_FULL_RESIDUAL_MS` | `crates/core/sched/Kconfig.sched` | NOHZ_FULL: longest a stopped tick sleeps (ms) |
| `NR_CPUS` | `config/limits/Kconfig.limits` | Maximum number of CPUs (ceiling, like Linux CONFIG_NR_CPUS) |
| `NTPD` | `userspace/services/ntpd/Kconfig.ntpd` | NTP daemon (NTPD.ELF): several servers, RFC 5905 selection, steering the wall clock |
| `NTPD_INTERVAL_S` | `userspace/services/ntpd/Kconfig.ntpd` | Seconds between rounds once a round gave a measurement |
| `NTPD_MIN_SOURCES` | `userspace/services/ntpd/Kconfig.ntpd` | Configured servers that must agree before a measurement is offered |
| `NTPD_SERVERS` | `userspace/services/ntpd/Kconfig.ntpd` | Time servers: dotted-quad IPv4 addresses separated by commas (empty: the daemon does not run) |
| `NTP_CLIENT` | `kernel/src/tasks/Kconfig.ntp` | SNTP client task: keep the wall clock steered from a time server |
| `NTP_INTERVAL_S` | `kernel/src/tasks/Kconfig.ntp` | Seconds between time exchanges once synchronised |
| `NTP_SERVER` | `kernel/src/tasks/Kconfig.ntp` | Time server: a name or a dotted-quad IPv4 address (empty: only a lease names one) |
| `NVME_CONTROLLERS` | `config/limits/Kconfig.limits` | NVMe controllers driven at once (1-8) |
| `NVME_INFLIGHT` | `config/limits/Kconfig.limits` | NVMe commands in flight at once (1-32) |
| `NVME_QUEUES` | `config/limits/Kconfig.limits` | NVMe I/O queue pairs (1-8, at most one per CPU) |
| `NVME_QUEUE_DEPTH` | `config/limits/Kconfig.limits` | NVMe I/O queue depth (entries per submission/completion queue) |
| `NVME_SLEEP_CEILING_US` | `crates/drivers/block/Kconfig.storage` | NVMe: longest wait for a controller that sleeps (us, 0-1000000) |
| `NVME_SLOT_KB` | `config/limits/Kconfig.limits` | NVMe bounce buffer per in-flight slot (KiB; one command's largest transfer) |
| `OTA_BLANK_BOOT_RECORD` | `crates/core/ota/Kconfig.ota` | Development: a volume with no boot record is a new one |
| `OTA_BOOT_GOOD_DELAY_S` | `crates/core/ota/Kconfig.ota` | Seconds of uptime before a new image is confirmed good |
| `OTA_BOOT_GOOD_STEADY_S` | `crates/core/ota/Kconfig.ota` | Seconds a required component runs without a restart before the boot is confirmed |
| `OTA_FLOOR_BOOTMETA` | `crates/core/ota/Kconfig.ota` | BOOTMETA: the FAT volume's boot record only |
| `OTA_FLOOR_TPM_NV` | `crates/core/ota/Kconfig.ota` | TPM NV: BOOTMETA and a TPM NV index, the higher wins |
| `OTA_FLOOR_UNREADABLE_HALT` | `crates/core/ota/Kconfig.ota` | do not start: only the recovery system does |
| `OTA_FLOOR_UNREADABLE_REFUSE` | `crates/core/ota/Kconfig.ota` | start, and take no update until a person at the machine says yes |
| `OTA_FLOOR_UNREADABLE_VOLUME` | `crates/core/ota/Kconfig.ota` | start, and go by BOOTMETA's floor alone |
| `OTA_LOADER_ATTESTS_SLOT` | `crates/core/ota/Kconfig.ota` | The loader always names the slot it loaded (azos.slot=) |
| `OTA_MAX_IMAGE_SIZE_MB` | `crates/core/ota/Kconfig.ota` | Maximum OTA image size (MiB) |
| `OTA_PLATFORM` | `crates/core/ota/Kconfig.ota` | OTA: the platform ID an update for this image carries |
| `OTA_SIG_MANDATORY` | `crates/core/ota/Kconfig.ota` | OTA images must be signed (refuse unsigned updates) |
| `PAGE_SHIFT` | `config/arch/Kconfig.isa` | (no prompt — internal/derived) |
| `PANIC_POLICY_CONTAIN` | `kernel/src/trap/Kconfig.panic` | Contain (park the culprit task; the control loop keeps running) |
| `PANIC_POLICY_RESET` | `kernel/src/trap/Kconfig.panic` | Reset (every panic: safe state, then halt or reboot) |
| `PANIC_QUIESCE` | `kernel/src/trap/Kconfig.panic` | Panic: stop the other CPUs and own the console before the report |
| `PANIC_STOP_WAIT_US` | `kernel/src/trap/Kconfig.panic` | Panic: how long to wait for the other CPUs to park (us) |
| `PCIE_ERRORS` | `crates/drivers/pci/Kconfig.pci` | PCI Express: watch what functions report as errors (AER) |
| `PCIE_ERRORS_FIRMWARE_WAIT_MS` | `crates/drivers/pci/Kconfig.pci` | PCI Express: longest wait for the firmware to say whose the errors are (milliseconds; with PCIE_ERRORS) |
| `PCIE_ERRORS_POLL_MS` | `crates/drivers/pci/Kconfig.pci` | PCI Express: how often the error reports are read (milliseconds; with PCIE_ERRORS) |
| `PCI_ACS_OVERRIDE` | `crates/drivers/pci/Kconfig.pci` | Take every PCIe port and multi-function device as isolating (ACS override) |
| `PCI_MAX_FUNCTIONS` | `crates/drivers/pci/Kconfig.pci` | Most PCI functions the boot enumeration keeps |
| `PCI_SOC_HOST` | `crates/drivers/pci/Kconfig.pci` | SoC PCIe host controllers: JH7110 (PLDA) and BCM2712 (brcmstb) |
| `PCI_STOP_WAIT_MS` | `crates/drivers/pci/Kconfig.pci` | PCI: longest wait for a dead driver's device to finish its transactions (milliseconds) |
| `PERSONALITY_FOREIGN` | `config/axes/Kconfig.personality` | Foreign-ABI family: a ring-3 runtime hosts another system's calls (provisional) |
| `PERSONALITY_LINUX` | `config/axes/Kconfig.personality` | Linux syscall personality (static Linux binaries) |
| `PERSONALITY_LINUX_RUNTIME` | `config/axes/Kconfig.personality` | Host the Linux personality in a ring-3 runtime (trap reflect) |
| `PID_DT_MS` | `crates/domains/robot/Kconfig.robot` | Motor PID loop delta-T (ms) |
| `PID_MAX_DT_MS` | `crates/domains/robot/Kconfig.robot` | Motor PID: longest gap (ms) between two ticks that still gives a velocity |
| `PI_MAX_DEPTH` | `config/limits/Kconfig.limits` | Longest ownership chain a priority-inheritance walk follows |
| `PI_TRACE_DEPTH` | `config/limits/Kconfig.limits` | Mutex trace: nesting levels recorded per task (diagnostics) |
| `PKGD_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | PKGD.ELF TLS handshake heap (4 KiB working pages) |
| `PKG_BOOT_APPLY` | `crates/core/pkg/Kconfig.packages` | Apply staged packages at boot |
| `PKG_FETCH_TFTP` | `crates/core/pkg/Kconfig.packages` | Installer may fetch a package from a TFTP server (development builds) |
| `PKG_INDEX_FLOORS_PER_SIGNER` | `crates/core/pkg/Kconfig.packages` | Floors remembered per signer |
| `PKG_INDEX_MARK_SECTORS` | `crates/core/pkg/Kconfig.packages` | Reserved tail sectors per bank of the repository index marks and floors |
| `PKG_INDEX_MAX_ENTRIES` | `crates/core/pkg/Kconfig.packages` | Packages one repository index may list |
| `PKG_MAX_API` | `crates/core/pkg/Kconfig.packages` | Interface levels one package may require |
| `PKG_MAX_IMAGES` | `crates/core/pkg/Kconfig.packages` | Programs one package may carry |
| `PKG_MAX_KB` | `crates/core/pkg/Kconfig.packages` | Largest package the installer accepts (KiB) |
| `PKG_MAX_STAGED` | `crates/core/pkg/Kconfig.packages` | Packages staged at once |
| `PKG_META_MAX_KB` | `crates/core/pkg/Kconfig.packages` | Largest manifest or warrant section of a package (KiB) |
| `PKG_SEC_FLOOR_ENFORCE` | `crates/core/pkg/Kconfig.packages` | Refuse to launch a program of a package installed below its security floor |
| `PKG_SNAPSHOTS_KEPT` | `crates/core/pkg/Kconfig.packages` | Restore points of the package volume kept |
| `PKG_TLS13_ONLY` | `crates/core/pkg/Kconfig.packages` | The installer's HTTPS package source speaks TLS 1.3 only |
| `PKG_VOLUME` | `crates/core/pkg/Kconfig.packages` | Package volume: a native volume at /pkg, where packages are installed |
| `PKG_VOLUME_MIB` | `crates/core/pkg/Kconfig.packages` | Size of the package volume in the system's disk (MiB) |
| `PKG_VOLUME_PARTITION` | `crates/core/pkg/Kconfig.packages` | GPT GUID of the package volume's partition |
| `PLACEMENT_HOLDOFF_S` | `kernel/src/tasks/Kconfig.tasks` | Placement: hold-off after a fault in the kernel host (seconds) |
| `PLACEMENT_PROMOTE_MISSES` | `kernel/src/tasks/Kconfig.tasks` | Placement: calls over the budget that ask for a move into the kernel |
| `PLIC_MAX_SOURCES` | `config/arch/Kconfig.platform` | riscv64: PLIC interrupt sources the kernel tracks |
| `PMM_BAD_FREE_END_DOMAIN` | `crates/core/mm/Kconfig.mm` | End the Domain whose page a refused frame free names, without halting |
| `PMM_BAD_FREE_HALT` | `crates/core/mm/Kconfig.mm` | Halt on a refused frame free (double free, pinned, reserved or unmanaged frame) |
| `PMM_BAD_FREE_RECORD_OFFSET` | `crates/core/mm/Kconfig.mm` | Include the managed RAM offset in refused-free decision records |
| `PMM_COUNTERS` | `crates/core/mm/Kconfig.mm` | Count PMM cache refills and buddy lock spins |
| `PMM_MAX_NODES` | `crates/core/mm/Kconfig.mm` | Memory nodes the page allocator keeps free lists for |
| `PMM_MAX_ORDER` | `config/limits/Kconfig.limits` | Largest physically contiguous block the page allocator forms (order) |
| `PMM_PAGE_OWNER` | `crates/core/mm/Kconfig.mm` | Record the allocating call site and Domain of every frame |
| `PMM_PCP_BATCH` | `config/limits/Kconfig.limits` | Frames a hart moves between its page cache and the buddy lists at once |
| `PMM_PCP_HIGH` | `config/limits/Kconfig.limits` | Most single frames one hart keeps in its page cache |
| `PMM_TYPE_ZONES` | `crates/core/mm/Kconfig.mm` | Type-isolated physical frames (page tables and io_ring pages) |
| `PMM_ZONE_MAX_PAGES` | `config/limits/Kconfig.limits` | Most frames one type zone may own (0: its share of the RAM) |
| `PMM_ZONE_PAGE_TABLE_PCT` | `config/limits/Kconfig.limits` | Page-table zone: most of the RAM it may own (percent) |
| `PMM_ZONE_RING_PCT` | `config/limits/Kconfig.limits` | io_ring zone: most of the RAM it may own (percent) |
| `PMP_REGIONS_RESERVED` | `config/arch/Kconfig.isa-riscv64` | PMP regions reserved for M-mode kernel use |
| `PMU_USER` | `config/arch/Kconfig.isa` | Let ring 3 read the cycle and instruction counters |
| `PORT_DOMAIN_CHUNKS` | `config/limits/Kconfig.limits` | Chunks of port source entries one Domain may hold |
| `PORT_RESERVED_SLOTS` | `config/limits/Kconfig.limits` | Ports: places kept for a program that owns none |
| `PORT_SOURCES_MAX` | `config/limits/Kconfig.limits` | Most event sources one port holds |
| `PORT_SOURCE_CHUNKS` | `config/limits/Kconfig.limits` | Chunks of port source entries in the machine pool |
| `PORT_TIMER_MIN_INTERVAL_US` | `config/limits/Kconfig.limits` | Shortest interval of a periodic port timer, in microseconds |
| `POWER_ASSERTIONS_PER_TASK` | `config/arch/Kconfig.platform` | System power assertions: live at once, per task |
| `POWER_ASSERTION_TTL_MAX_MS` | `config/arch/Kconfig.platform` | System power assertions: longest timeout (milliseconds) |
| `POWER_DEVICES` | `crates/core/devhost/Kconfig.wakelocks` | Power service: ring-3 devices it manages |
| `POWER_DEVICE_ANSWER_MS` | `crates/core/devhost/Kconfig.wakelocks` | System suspend: longest wait for one ring-3 driver to suspend or resume its device (milliseconds) |
| `POWER_OFF_STEP_TIMEOUT_MS` | `crates/drivers/block/Kconfig.storage` | Orderly power-off: longest wait for one storage step (ms) |
| `POWER_SERVICE_START` | `crates/core/topology/Kconfig.topology` | Start the power service at boot |
| `PREDICTOR_BARRIER_ALL` | `config/kernel/Kconfig.hardening` | all: on every switch between two Domains |
| `PREDICTOR_BARRIER_NEVER` | `config/kernel/Kconfig.hardening` | never: no barrier on any switch |
| `PREDICTOR_BARRIER_OPT_IN` | `config/kernel/Kconfig.hardening` | opt-in: between two Domains whose rows set time_protection |
| `PREDICTOR_BARRIER_TRUST` | `config/kernel/Kconfig.hardening` | trust: between Domains of different trust class |
| `PRESET_AUTOMOTIVE` | `config/axes/Kconfig.preset` | Embedded control: Automotive (ECU, ADAS, telematics) |
| `PRESET_DESKTOP` | `config/axes/Kconfig.preset` | Computers: Desktop (workstation, mini-PC) |
| `PRESET_FIRMWARE` | `config/axes/Kconfig.preset` | Embedded control: Firmware (BMC, storage or power controllers) |
| `PRESET_GATEWAY` | `config/axes/Kconfig.preset` | Connected devices: Gateway (edge router, protocol bridge) |
| `PRESET_GENERIC` | `config/axes/Kconfig.preset` | General: Generic (QEMU, development, evaluation) |
| `PRESET_IA` | `config/axes/Kconfig.preset` | Computers: IA (intent environment) |
| `PRESET_INDUSTRIAL` | `config/axes/Kconfig.preset` | Embedded control: Industrial (PLC, CNC, motion control) |
| `PRESET_IOT_HMI` | `config/axes/Kconfig.preset` | Connected devices: IoT / HMI (smart panels, kiosks, appliances) |
| `PRESET_LAPTOP` | `config/axes/Kconfig.preset` | Computers: Laptop (the desktop on a battery) |
| `PRESET_MICROVM` | `config/axes/Kconfig.preset` | Computers: MicroVM (a guest of a hypervisor, virtio devices only) |
| `PRESET_ROBOT` | `config/axes/Kconfig.preset` | Embedded control: Robot (mobile robots, drones, robotic arms) |
| `PRESET_SERVER` | `config/axes/Kconfig.preset` | Computers: Server (rack server, cloud node, NAS) |
| `PRESET_WEARABLE` | `config/axes/Kconfig.preset` | Connected devices: Wearable (smartwatch, fitness band) |
| `PRESSD_ACT_PERMILLE` | `userspace/services/pressd/Kconfig.pressd` | Pressure service: stalled share at which a Warning level counts (per mille) |
| `PRESSD_PROBE_MS` | `userspace/services/pressd/Kconfig.pressd` | Pressure service: how often it looks again for a victim that is not running (ms) |
| `PRESSD_TRIM_PAGES` | `userspace/services/pressd/Kconfig.pressd` | Pressure service: pages one trim request asks a Domain to give back |
| `PRESSURE_FREEZE_TEST` | `config/axes/Kconfig.build` | Gate test: freeze the pressure service while MEMPRESS holds its limit |
| `PRESSURE_SERVICE_DEADLINE_MS` | `crates/core/mm/Kconfig.mm` | Kernel last resort: how long the pressure service may stay silent (ms) |
| `PROFILER` | `crates/core/trace/Kconfig.trace` | Sampling profiler: timer-driven PC and stack samples |
| `PROFILER_DEPTH` | `crates/core/trace/Kconfig.trace` | Profiler: frames per sample (the PC included) |
| `PROFILER_PMU` | `config/axes/Kconfig.build` | Profiler: sample on a PMU cycle-counter overflow |
| `PROFILER_PMU_PERIOD` | `config/axes/Kconfig.build` | Profiler: core cycles between PMU samples |
| `PROFILER_TICK_DIV` | `crates/core/trace/Kconfig.trace` | Profiler: sample every Nth scheduler tick |
| `PROGRAM_MEM_PAGES_MAX` | `crates/core/topology/Kconfig.topology` | Largest built-in program row (4 KiB pages, 0 uses installed RAM size) |
| `PROXY_REPLY_TIMEOUT_MS` | `kernel/src/boot/Kconfig.proxy` | In-kernel client of a ring-3 driver: reply timeout (ms) |
| `PS2_WAIT_SPINS` | `crates/drivers/input/Kconfig.ps2` | PS/2: status reads a controller wait gives up after |
| `PSTORE_SIZE_KB` | `config/arch/Kconfig.platform` | Panic record region in RAM (KiB, 0 = off) |
| `PTPD` | `userspace/services/ptpd/Kconfig.ptpd` | PTP daemon (PTPD.ELF): IEEE 1588 slave over UDP or Ethernet steering the wall clock |
| `PTPD_DOMAIN` | `userspace/services/ptpd/Kconfig.ptpd` | PTP domain of the built-in topology's \[clock\] row |
| `PTPD_MASTER_HOLD_WINDOWS` | `userspace/services/ptpd/Kconfig.ptpd` | Windows a better PTP master waits before PTPD.ELF follows it |
| `PTPD_NIC_PATH` | `userspace/services/ptpd/Kconfig.ptpd` | PCI place of the NIC whose queue PTPD.ELF runs on (empty: PTPD_NIC_QUEUE) |
| `PTPD_NIC_QUEUE` | `userspace/services/ptpd/Kconfig.ptpd` | Interface whose NIC queue PTPD.ELF runs on (0: none, IEEE 1588 over UDP) |
| `PTPD_RING_SLOTS` | `userspace/services/ptpd/Kconfig.ptpd` | Frames each of PTPD.ELF's two NIC-queue rings holds |
| `PT_POOL_MARGIN` | `config/axes/Kconfig.virt` | Pages of kernel-half page tables kept for device windows and splits |
| `PT_POOL_PAGES` | `config/axes/Kconfig.virt` | Most pages of kernel-half page tables the pool can hold |
| `PT_PROTECTION` | `config/kernel/Kconfig.hardening` | (no prompt — internal/derived) |
| `PT_PROTECTION_ASKED` | `config/kernel/Kconfig.hardening` | (no prompt — internal/derived) |
| `PT_PROTECTION_GAP` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `PT_PROTECTION_SOFT` | `config/kernel/Kconfig.hardening` | Page-table pool: software write window where the CPU has no supervisor key |
| `QEMU_DEMO_GRANTS` | `config/axes/Kconfig.build` | QEMU: demo grants the gate's scenarios refuse or call (pwm.0, gpio.0, the demo endpoints) |
| `QEMU_DEV_KEYS` | `config/axes/Kconfig.build` | QEMU: verify CONFIG.SIG and native modules under the TEST keys |
| `QEMU_DEV_SCENARIOS` | `config/axes/Kconfig.build` | QEMU: the gate's drivetrain, ring-3 driver starts and simulated GPS fix |
| `QEMU_SMP` | `config/arch/Kconfig.platform` | Virtual CPUs of 'make qemu' |
| `QOS_BW_MAX_PCT` | `config/kernel/Kconfig.hardening` | Memory-bandwidth cap of each non-default partition, percent (0: leave it) |
| `QOS_CONTROLLERS_MAX` | `config/kernel/Kconfig.hardening` | Memory-mapped cache controllers the boot programs |
| `QOS_PARTITIONS_MAX` | `config/kernel/Kconfig.hardening` | Partition ids one topology may use (the cache-partition plan) |
| `QOS_PARTITION_REFUSE` | `config/kernel/Kconfig.hardening` | Refuse a partitioned row the hardware cannot isolate |
| `QOS_SLACK_BACKGROUND_US` | `crates/core/sched/Kconfig.sched` | Timer slack of QOS_BACKGROUND (us) |
| `QOS_SLACK_DEFAULT_US` | `crates/core/sched/Kconfig.sched` | Timer slack of QOS_DEFAULT, the hint every task starts with (us) |
| `QOS_SLACK_LATENCY_US` | `crates/core/sched/Kconfig.sched` | Timer slack of QOS_LATENCY (us) |
| `QOS_SLACK_THROUGHPUT_US` | `crates/core/sched/Kconfig.sched` | Timer slack of QOS_THROUGHPUT (us) |
| `QOS_TIMER_TOLERANCE` | `crates/core/sched/Kconfig.sched` | QoS timer tolerance: a task's QoS tier lets its timers fire late and share wake-ups |
| `QOS_TIMER_TOLERANCE_ROWS_ONLY` | `crates/core/sched/Kconfig.sched` | Only tasks whose topology row says timer_slack = true get slack |
| `RAM_SIZE` | `config/arch/Kconfig.platform` | RAM size (MiB) |
| `RAS_USER_COPY` | `crates/core/mm/Kconfig.mm` | A memory error in a user page the kernel copies from fails the call |
| `RCU_CALLBACK_PRIORITY` | `crates/core/sync/Kconfig.sync` | RCU: callback task priority (outside the RT band: 12..30) |
| `RCU_GP_POLL_MS` | `crates/core/sync/Kconfig.sync` | RCU: grace-period poll interval of a waiter (ms) |
| `RCU_NOCBS_CPUS` | `crates/core/sync/Kconfig.sync` | RCU: more CPUs that never run RCU callbacks (a mask) |
| `RCU_NOCBS_FROM_CLUSTER` | `crates/core/sync/Kconfig.sync` | RCU: the real-time cluster's CPUs are RCU no-callback CPUs |
| `RCU_QSBR` | `crates/core/sync/Kconfig.sync` | Read-copy-update, quiescent-state based (QSBR) |
| `RCU_STALL_TIMEOUT_MS` | `crates/core/sync/Kconfig.sync` | RCU: a grace period older than this is a stall (ms) |
| `RC_DRIVE_CHANNEL` | `crates/domains/robot/Kconfig.robot` | RC channel of the drive (forward/back) stick (1-16) |
| `RC_FAILSAFE_ESTOP` | `crates/domains/robot/Kconfig.robot` | RC link loss latches the e-stop |
| `RC_INPUT` | `crates/domains/robot/Kconfig.robot` | RC receiver feeds the safety path |
| `RC_KILL_CHANNEL` | `crates/domains/robot/Kconfig.robot` | RC channel of the kill switch (1-16, 0 = none) |
| `RC_LINK_TIMEOUT_MS` | `crates/domains/robot/Kconfig.robot` | RC link timeout (ms) |
| `RC_MODE_CHANNEL` | `crates/domains/robot/Kconfig.robot` | RC channel of the manual-override switch (1-16, 0 = none) |
| `RC_STEER_CHANNEL` | `crates/domains/robot/Kconfig.robot` | RC channel of the steering stick (1-16) |
| `RC_STICK_DEADBAND_US` | `crates/domains/robot/Kconfig.robot` | RC stick deadband (us) |
| `RC_STICK_FULL_SCALE_PCT` | `crates/domains/robot/Kconfig.robot` | RC stick full-deflection speed (percent) |
| `RC_SWITCH_HIGH_US` | `crates/domains/robot/Kconfig.robot` | RC switch threshold (us) |
| `RECEIPT_PROVENANCE` | `crates/core/decision/Kconfig.decisions` | Decision receipts: who held the authority, which row signed, which writer |
| `RECOVERY_CONSOLE` | `crates/drivers/console/Kconfig.console` | Recovery console: a kernel console task for when ring 3 cannot start |
| `RG_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | RG.ELF regex automata and search buffers (4 KiB working pages) |
| `RING3_MEM_PAGES_DEFAULT` | `config/limits/Kconfig.limits` | Frame budget of a ring-3 topology row that declares none (pages) |
| `RISCV64_LEVEL_RV64GC` | `config/arch/Kconfig.isa-riscv64` | rv64gc (+ F, D, Zicsr, Zifencei: JH7110 / VisionFive 2) |
| `RISCV64_LEVEL_RV64GCV` | `config/arch/Kconfig.isa-riscv64` | rv64gcv (+ V 1.0: SpacemiT K1 / X60) |
| `RISCV64_LEVEL_RV64IMAC` | `config/arch/Kconfig.isa-riscv64` | rv64imac (QEMU virt, any RV64 with atomics and C) |
| `RISCV64_LEVEL_RVA22S64` | `config/arch/Kconfig.isa-riscv64` | RVA22S64 (rv64gc + Zba, Zbb, Zbs, Zicbom, Zicboz, Zfhmin, Svpbmt, Svinval) |
| `RISCV64_LEVEL_RVA23S64` | `config/arch/Kconfig.isa-riscv64` | RVA23S64 (RVA22S64 + V, Zawrs, Zicond, Zcb, Zfa, Svnapot, Sstc, Sscofpmf) |
| `RISCV_DRAM_BASE` | `config/arch/Kconfig.platform` | riscv64: physical start of RAM (the kernel links 2 MiB above it) |
| `RNGDRV_PCI` | `kernel/src/boot/Kconfig.entropy` | virtio-rng ring-3 driver: the device is a PCI function |
| `ROBOT_ACKERMANN` | `crates/domains/robot/Kconfig.robot` | Ackermann (car-like, 2-channel: throttle + steering) |
| `ROBOT_DRONE` | `crates/domains/robot/Kconfig.robot` | Drone (4-channel quadrotor PWM) |
| `ROBOT_HUMANOID` | `crates/domains/robot/Kconfig.robot` | Humanoid (N-channel joint angles) |
| `ROBOT_NONE` | `crates/domains/robot/Kconfig.robot` | None (no platform chosen at build time) |
| `ROBOT_TYPE_ID` | `crates/domains/robot/Kconfig.robot` | (no prompt — internal/derived) |
| `ROBOT_WHEELED` | `crates/domains/robot/Kconfig.robot` | Wheeled (2-channel differential drive) |
| `RPCQUIC_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | RPCQUIC.ELF QUIC streams and TLS handshake heap (4 KiB working pages) |
| `RPC_COOKIE` | `userspace/services/rpcsrv/Kconfig.rpc` | Answer Hellos with a cookie under load, not a key agreement |
| `RPC_COOKIE_LOAD` | `userspace/services/rpcsrv/Kconfig.rpc` | Key agreements per RPC_RTO_MS window after which a Hello needs a cookie |
| `RPC_COOKIE_ROTATE_S` | `userspace/services/rpcsrv/Kconfig.rpc` | Rotation period of the RPC cookie secret (s) |
| `RPC_DEDUPE_WINDOW` | `userspace/services/rpcsrv/Kconfig.rpc` | Calls per session the far node remembers the answer of |
| `RPC_HELLO_MAC1` | `userspace/services/rpcsrv/Kconfig.rpc` | Check the mac of every Hello and HelloAck before any key agreement |
| `RPC_MISS_LIMIT` | `userspace/services/rpcsrv/Kconfig.rpc` | Unanswered probes or calls in a row that break a session |
| `RPC_NODE_ID` | `userspace/services/rpcsrv/Kconfig.rpc` | This node's id on the RPC links |
| `RPC_PEER_ADDR` | `userspace/services/rpcsrv/Kconfig.rpc` | IPv4 address of the peer's RPC server (dotted quad) |
| `RPC_PEER_NODE` | `userspace/services/rpcsrv/Kconfig.rpc` | Node id of the peer node (0 = none: the RPC server is not started) |
| `RPC_PEER_NOISE_PK` | `userspace/services/rpcsrv/Kconfig.rpc` | Static Noise (X25519) public key of the peer node (64 hex digits) |
| `RPC_PING_MS` | `userspace/services/rpcsrv/Kconfig.rpc` | Silence after which a session is probed (ms) |
| `RPC_QUIC` | `userspace/services/rpcsrv/Kconfig.rpc` | Carry the RPC link over QUIC (through the rpcquic relay) |
| `RPC_QUIC_PORT` | `userspace/services/rpcsrv/Kconfig.rpc` | UDP port of the QUIC connection between the relays |
| `RPC_QUIC_RELAY_PORT` | `userspace/services/rpcsrv/Kconfig.rpc` | Local UDP port of the rpcquic relay |
| `RPC_RETRIES` | `userspace/services/rpcsrv/Kconfig.rpc` | Resends of a call before it is given up (idempotent, at-most-once) |
| `RPC_REVOKE_BOUND_MS` | `userspace/services/rpcsrv/Kconfig.rpc` | Bound on a revocation reaching a peer (ms) |
| `RPC_RTO_MS` | `userspace/services/rpcsrv/Kconfig.rpc` | Wait for an answer before a resend (ms) |
| `RPC_UDP_PORT` | `userspace/services/rpcsrv/Kconfig.rpc` | UDP port of the RPC link |
| `RPC_WARRANT_TTL_MS` | `userspace/services/rpcsrv/Kconfig.rpc` | Lifetime of a warrant minted for a peer (ms) |
| `RPI_FIRMWARE` | `crates/drivers/wdt/Kconfig.wdt` | Raspberry Pi VideoCore firmware mailbox (power domains, and thermal) |
| `RTC_FLOOR_YEAR` | `crates/drivers/rtc/Kconfig.rtc` | RTC: earliest year the kernel believes |
| `RTC_PCF8563_I2C_BUS` | `crates/drivers/rtc/Kconfig.rtc` | RTC: I2C bus the PCF8563 sits on |
| `RTC_RING3_WAIT_S` | `crates/drivers/rtc/Kconfig.rtc` | RTC in ring 3: seconds the kernel asks for the first time |
| `RTC_UIP_POLLS` | `crates/drivers/rtc/Kconfig.rtc` | RTC: status reads a CMOS update wait gives up after |
| `RTC_WRITEBACK_MIN_S` | `crates/drivers/rtc/Kconfig.rtc` | RTC: least seconds between two writes of the chip |
| `RT_BAND_CAP_PCT` | `crates/core/sched/Kconfig.sched` | RT band admission: share of one hart the band's tasks may book (%) |
| `RT_CONSOLE_WIRE_CHECK` | `crates/core/trace/Kconfig.trace` | Panic when a real-time task waits for the console wire |
| `RT_DL_CAP_PCT` | `crates/core/sched/Kconfig.sched` | EDF+CBS admission: share of one hart its reservations may sum to (%) |
| `RT_HARD` | `config/axes/Kconfig.rt` | Hard |
| `RT_MIXED` | `config/axes/Kconfig.rt` | Mixed (a hard cluster beside a general cluster) |
| `RT_SOFT` | `config/axes/Kconfig.rt` | None or soft |
| `RT_TICK_COST_US` | `crates/core/sched/Kconfig.sched` | RT admission: interference of one scheduler tick (us) |
| `RV_AIA_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_AIA_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_AIA_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_CBQRI_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_CBQRI_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_CBQRI_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_DBCN_ALWAYS` | `config/arch/Kconfig.isa-riscv64` | always: instead of the UART the device tree names (bring-up) |
| `RV_DBCN_FALLBACK` | `config/arch/Kconfig.isa-riscv64` | fallback: when the device tree names no UART this kernel drives |
| `RV_DBCN_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: with no UART, lines go to the kernel log only |
| `RV_DIRTY_FAULT` | `config/arch/Kconfig.isa-riscv64` | Dirty state by page fault where the hart does not set D (Svade) |
| `RV_EFI_ENTRY` | `config/arch/Kconfig.isa-riscv64` | UEFI application (BOOTRISCV64.EFI) beside the kernel |
| `RV_H_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_H_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_H_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_IPI_ACK_TIMEOUT_MS` | `config/arch/Kconfig.isa-riscv64` | Longest wait for a hart to answer a remote fence (ms) |
| `RV_IPI_IMSIC_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_IPI_IMSIC_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_IPI_IMSIC_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_KERNEL_GLOBAL` | `config/arch/Kconfig.isa-riscv64` | Global (G) bit on the kernel half's leaves |
| `RV_LINEAR_HIGH` | `config/arch/Kconfig.platform` | riscv64: map RAM above the user half |
| `RV_MISALIGNED_KILL` | `config/arch/Kconfig.isa-riscv64` | End a task at a misaligned load or store |
| `RV_NO_BITMANIP` | `config/arch/Kconfig.isa-riscv64` | No bit-manipulation instruction anywhere in the kernel image |
| `RV_PMU_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_PMU_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_PMU_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SATP_MAX_SV39` | `config/arch/Kconfig.isa-riscv64` | Sv39: three levels, 39-bit addresses |
| `RV_SATP_MAX_SV48` | `config/arch/Kconfig.isa-riscv64` | Sv48: four levels, 48-bit addresses |
| `RV_SATP_MAX_SV57` | `config/arch/Kconfig.isa-riscv64` | Sv57: five levels, 57-bit addresses |
| `RV_SENVCFG_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SENVCFG_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SENVCFG_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SSCOFPMF_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SSCOFPMF_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SSCOFPMF_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SSQOSID_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SSQOSID_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SSQOSID_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SSTC_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SSTC_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SSTC_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SVADU_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SVADU_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SVADU_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SVINVAL_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SVINVAL_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SVINVAL_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SVNAPOT_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SVNAPOT_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SVNAPOT_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_SVPBMT_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_SVPBMT_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_SVPBMT_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_TIMEBASE_HZ` | `config/arch/Kconfig.platform` | riscv64: counter rate when the firmware gives none (Hz) |
| `RV_USER_LP64` | `config/arch/Kconfig.isa-riscv64` | lp64: rv64imac, floats in integer registers |
| `RV_USER_LP64D` | `config/arch/Kconfig.isa-riscv64` | lp64d: rv64gc, floats in F/D registers |
| `RV_V_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_V_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_V_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZACAS_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZACAS_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZACAS_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZAWRS_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZAWRS_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZAWRS_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZBA_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZBA_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZBA_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZBB_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZBB_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZBB_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZBS_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZBS_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZBS_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZICBOM_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZICBOM_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZICBOM_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZICBOZ_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZICBOZ_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZICBOZ_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZICFILP_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZICFILP_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: the boot reports it; the kernel does not turn it on |
| `RV_ZICFILP_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZICFISS_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZICFISS_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: the boot reports it; the kernel does not turn it on |
| `RV_ZICFISS_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZIHINTPAUSE_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZIHINTPAUSE_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZIHINTPAUSE_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `RV_ZKR_NEVER` | `config/arch/Kconfig.isa-riscv64` | n: never use it |
| `RV_ZKR_PROBE` | `config/arch/Kconfig.isa-riscv64` | probe: use it when the boot finds it, fall back otherwise |
| `RV_ZKR_REQUIRE` | `config/arch/Kconfig.isa-riscv64` | require: baseline; refuse to boot without it |
| `SAFETY_COMMS_TIMEOUT_S` | `crates/domains/robot/Kconfig.robot` | Safety comms timeout (seconds) |
| `SAFE_MODE_SET_NONE` | `crates/core/topology/Kconfig.topology` | None (no ring-3 program runs in safe mode) |
| `SAFE_MODE_SET_SIGNED_MINIMAL` | `crates/core/topology/Kconfig.topology` | Signed minimal (the rows the signed topology marks 'safe') |
| `SCHED_ALL_RT_REFUSE` | `crates/core/sched/Kconfig.sched` | refuse: keep one CPU for the system |
| `SCHED_ALL_RT_WARN` | `crates/core/sched/Kconfig.sched` | warn and go on |
| `SCHED_ALL_RT_WATCH` | `crates/core/sched/Kconfig.sched` | watch: the thermal task in the real-time band with a small budget |
| `SCHED_ALL_RT_WATCH_BUDGET_US` | `crates/core/sched/Kconfig.sched` | Every CPU real-time, watch: the thermal task's budget per period (us) |
| `SCHED_ALL_RT_WATCH_PERIOD_MS` | `crates/core/sched/Kconfig.sched` | Every CPU real-time, watch: the thermal task's period (ms) |
| `SCHED_ASYM_CPUS` | `crates/core/sched/Kconfig.sched` | Asymmetric CPUs: capacity-aware scheduling and real-time admission |
| `SCHED_BALANCE` | `crates/core/sched/Kconfig.sched` | Fair class: balance load between CPUs |
| `SCHED_BALANCE_INTERVAL_MS` | `crates/core/sched/Kconfig.sched` | Load balancing: push interval (ms) |
| `SCHED_BALANCE_MOVES` | `crates/core/sched/Kconfig.sched` | Load balancing: moves per pass |
| `SCHED_BALANCE_SCAN` | `crates/core/sched/Kconfig.sched` | Load balancing: queue entries examined per pass |
| `SCHED_CLASS_DL` | `crates/core/sched/Kconfig.sched` | Dispatch class: deadline (EDF + CBS reservations) |
| `SCHED_CLASS_FAIR` | `crates/core/sched/Kconfig.sched` | (no prompt — internal/derived) |
| `SCHED_CLASS_IDLE` | `crates/core/sched/Kconfig.sched` | (no prompt — internal/derived) |
| `SCHED_CLASS_RT` | `crates/core/sched/Kconfig.sched` | Dispatch class: real-time band (fixed priority) |
| `SCHED_CLASS_STOP` | `crates/core/sched/Kconfig.sched` | (no prompt — internal/derived) |
| `SCHED_CORE` | `crates/core/sched/Kconfig.sched` | Core scheduling: SMT siblings run one Domain at a time |
| `SCHED_CORE_PATIENCE_US` | `crates/core/sched/Kconfig.sched` | Core scheduling: wait before a fair task displaces its siblings (us) |
| `SCHED_CORE_SCAN` | `crates/core/sched/Kconfig.sched` | Core scheduling: queued tasks looked at per pick |
| `SCHED_DEFAULT_FAIR` | `crates/core/sched/Kconfig.sched` | Fair, unless the priority is the band or idle |
| `SCHED_DEFAULT_LEGACY` | `crates/core/sched/Kconfig.sched` | By priority (band -&gt; RT, idle -&gt; idle, else fair) |
| `SCHED_DEFAULT_RT` | `crates/core/sched/Kconfig.sched` | RT for every non-idle task (static RT appliances only) |
| `SCHED_DOMAIN_CAP_SLICE_US` | `crates/core/sched/Kconfig.sched` | Fair class: CPU time a CPU draws from a Domain's ceiling at once (us) |
| `SCHED_DOMAIN_SHARE` | `crates/core/sched/Kconfig.sched` | Fair class: CPU shares by Domain |
| `SCHED_DOMAIN_SHARE_MAX` | `crates/core/sched/Kconfig.sched` | Fair class: Domains that may declare a CPU share at once |
| `SCHED_EAS` | `crates/core/sched/Kconfig.sched` | Energy-aware wake placement on asymmetric CPUs |
| `SCHED_FAIR_SLICE_TIMER` | `crates/core/sched/Kconfig.sched` | Fair class: a one-shot timer at the end of the slice |
| `SCHED_FAIR_WAKE_PREEMPT` | `crates/core/sched/Kconfig.sched` | Fair class: a woken task may take the CPU from the running one |
| `SCHED_HZ` | `crates/core/sched/Kconfig.sched` | Scheduler tick frequency (Hz) |
| `SCHED_HZ_FLOOR` | `crates/core/sched/Kconfig.sched` | (no prompt — internal/derived) |
| `SCHED_IDLE_MONITOR_WAIT` | `crates/core/sched/Kconfig.sched` | Idle CPUs wait on a word, so a wake is a store and not an interrupt |
| `SCHED_IDLE_POLL_US` | `crates/core/sched/Kconfig.sched` | Idle CPUs poll for a wake this long before they sleep (us) |
| `SCHED_IPC_AFFINITY` | `crates/core/sched/Kconfig.sched` | Fast-IPC hand-off wakes co-locate on the waker's hart |
| `SCHED_MISFIT_TICKS` | `crates/core/sched/Kconfig.sched` | Ticks a fair task holds a small CPU before it counts as misfit |
| `SCHED_O1_PLACEMENT` | `crates/core/sched/Kconfig.sched` | O(priorities) wake placement (a per-priority load histogram) |
| `SCHED_PSI` | `crates/core/sched/Kconfig.sched` | CPU pressure per Domain |
| `SCHED_PSI_CRIT_PERMILLE` | `crates/core/sched/Kconfig.sched` | CPU pressure critical mark (per mille of the window) |
| `SCHED_PSI_HYST_PERMILLE` | `crates/core/sched/Kconfig.sched` | CPU pressure hysteresis (per mille) |
| `SCHED_PSI_POLL_MS` | `crates/core/sched/Kconfig.sched` | CPU pressure window (ms) |
| `SCHED_PSI_WARN_PERMILLE` | `crates/core/sched/Kconfig.sched` | CPU pressure warning mark (per mille of the window) |
| `SCHED_REAP_EVENT` | `crates/core/sched/Kconfig.sched` | Event-driven reaper: visit only the slots a waker stamped |
| `SCHED_REMOTE_WAKE_DEFER` | `crates/core/sched/Kconfig.sched` | Defer a contended wake onto another CPU to that CPU |
| `SCHED_RT_UTIL_SMOKE` | `config/axes/Kconfig.build` | Gate kernel: the RT utilisation smoke (sched-rt-util rows) |
| `SCHED_SAVING_GATE_CLOCK_EVERY` | `crates/core/sched/Kconfig.sched` | Spins between clock reads in the context-saving gate |
| `SCHED_SAVING_GATE_REDRAWS` | `crates/core/sched/Kconfig.sched` | Candidates tried after one that outlasts the context-saving gate |
| `SCHED_SAVING_GATE_US` | `crates/core/sched/Kconfig.sched` | Longest wait for a picked task's context save (us) |
| `SCHED_SWITCH_COUNTERS` | `crates/core/sched/Kconfig.sched` | Count each task's context switches (voluntary / preempted) |
| `SCHED_TIMER_HEAP_PER_CPU` | `crates/core/sched/Kconfig.sched` | One timer-sleeper heap per CPU |
| `SCHED_TIMER_WAKES_PER_IRQ` | `crates/core/sched/Kconfig.sched` | Timer sleepers woken per timer interrupt |
| `SCHED_TIMER_WAKE_BATCH` | `crates/core/sched/Kconfig.sched` | Timer sleepers popped per heap lock hold |
| `SCHED_WAKE_PREEMPT_CANARY` | `config/axes/Kconfig.build` | Canary: a wake-up does not ask the waking CPU to reschedule for a better class |
| `SCHED_WAKE_SCAN` | `crates/core/sched/Kconfig.sched` | Fair wake placement: CPUs looked at |
| `SDK_TEST_PROGRAMS` | `config/limits/Kconfig.limits` | Native SDK: build the SDK's own test and the TLS probe with the system |
| `SDK_THREAD_STACK_KB` | `config/limits/Kconfig.limits` | Native SDK: default stack of a std thread, KiB |
| `SECONDARY_STACK_SIZE_KB` | `config/limits/Kconfig.limits` | Boot stack of each secondary CPU (KiB) |
| `SECURE_BOOT_ENFORCED` | `kernel/src/boot/Kconfig.secure-boot` | Enforce Ed25519 signature verification at boot |
| `SECURITY_CONFIDENTIAL` | `config/axes/Kconfig.security` | Confidential |
| `SECURITY_GENERAL` | `config/axes/Kconfig.security` | General |
| `SECURITY_HARDENED` | `config/axes/Kconfig.security` | Hardened |
| `SECURITY_LEVEL_SAVED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_PRESET_HARDENED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_PRESET_STATIC` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_SEPARATION_STATIC` | `config/axes/Kconfig.security` | Separation, static |
| `SECURITY_WEAKER_A64_BTI_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_E0PD_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_MIT_BHB_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_MIT_MELTDOWN_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_MIT_MELTDOWN_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_MIT_SPECTRE_V2_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_MIT_SSB_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_MTE_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_PAN_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_PAUTH_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_A64_POE_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ALLOC_RANDOM` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_AUDIT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_AZ_MODULE_FLOOR_STRICT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_BLK_INSTALL_USED_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_BLK_INSTALL_USED_ONE_YES` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_BOOT_RAM_FALLBACK` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_BOOT_SLOTS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_BUILTIN_EFFECTS_FULL` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_CLOCK_FIRST_STEP_MAX_S` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_CONSOLE_FIRST_USER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_CONSOLE_LOCKDOWN` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_CONSOLE_LOGIN` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_CONSOLE_LOGIN_SOUND` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_CRASHDUMP` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_DECISION_REFUSALS_DURABLE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_DEVICE_FAIL_CLOSED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_DMA_MASTER_NEEDS_IOMMU` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_DRIVER_RESTART_PER_BOOT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_DTB_FROM_IMAGE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_DTB_IMAGE_REQUIRED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_EFFECT_IRREVERSIBLE_DURABLE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ELF_REFUSE_BAD_PROPERTIES` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ELF_REFUSE_EXEC_HEADERS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ENTROPY_OUTSIDE_CREDIT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ENTROPY_UNSEEDED_FAIL_CLOSED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ENTROPY_UNSEEDED_HOLD` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_ESTOP_DEV_RELEASE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_EXEC_REMOVABLE_REHASH` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_FIREWALL_INBOUND_DROP` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_FS_PKG_DIR_RESERVED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_FW_MEM_VET` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_HWBUS_AUTOBIND_TOPOLOGY` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_IOMMU_IOVA_ALLOC` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_IOMMU_MSI_HELD_ONLY` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_IORING_BLOCK_OWN_DEADLINE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_IRQ_INTX_SHARE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KASLR_KSTACK` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KASLR_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KASLR_PHYSICAL` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KASLR_PRINT_SLIDE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KASLR_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KERNEL_CMDLINE_INIT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEYSTORE_TPM_BOOT_CODE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEYSTORE_TPM_NV` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEYSTORE_TPM_NV_AUTHORIZE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEYSTORE_TPM_NV_VACUOUS_REFUSE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEY_RETIRE_JUDGED_EACH_BOOT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEY_RETIRE_NEEDS_RECOVERY` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KEY_ROTATION` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KHEAP_MTE_SYNC` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_KLOG` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_LINK_PROVISIONING_ENFORCED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_MITIGATION_SPECTRE_V1_INDEX` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_MM_BORROW_MIN_KIB` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_MM_VA_EARLY_REUSE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_MM_VA_QUARANTINE_MIB` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_MM_VA_QUARANTINE_RANGES` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_MM_WRITE_REVOKE_NOTICE_MS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_NET_NICQ_ETH_NAMES` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_NTPD_MIN_SOURCES` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_OTA_BLANK_BOOT_RECORD` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_OTA_FLOOR_TPM_NV` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_OTA_FLOOR_UNREADABLE_HALT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_OTA_FLOOR_UNREADABLE_VOLUME` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_OTA_SIG_MANDATORY` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PERSONALITY_LINUX` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PKG_FETCH_TFTP` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PKG_SEC_FLOOR_ENFORCE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PKG_TLS13_ONLY` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PMM_BAD_FREE_END_DOMAIN` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PMM_BAD_FREE_HALT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PMM_TYPE_ZONES` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PMU_USER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_PRESET_LEVEL` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_QEMU_DEMO_GRANTS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_QEMU_DEV_SCENARIOS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_QOS_PARTITION_REFUSE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_RECEIPT_PROVENANCE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_RPC_HELLO_MAC1` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_RV_DBCN_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_RV_MISALIGNED_KILL` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_RV_ZICFILP_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_RV_ZICFISS_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SCHED_CORE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SECURE_BOOT_ENFORCED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SEC_LOG` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SEC_LOG_IMAGE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SSHD_ADMIN_PASSPHRASE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SSHD_ADMIN_PKG_ADMIT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SSHD_ADMIN_TOOLS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SSHD_REQUIRE_STRICT_KEX` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SSHD_SEALED_REFUSALS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_STOP_STATE_TPM` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SYSCALL_VDSO_ONLY` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SYSIMAGE_CRYPTO` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_SYSIMAGE_PLACE_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_DEFERRED_ROWS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_DEVICE_ALLOW` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_EARLY_FLOOR` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_FIRMWARE_DTB` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_FLOOR_REFUSE_UNREADABLE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_MISSING_IMAGE_SAFE_MODE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TOPOLOGY_SOURCE_SIGNED_REQUIRED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TPM` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TPM_ABSENT_GO_ON` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_TPM_ABSENT_REFUSE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_ADMIT_WITHOUT_ROWS` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_APPROVE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_FAULT_BAN` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_HID_ADMIT` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_HID_CONFIRM` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_HID_REFUSE_COMPOSITE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_HID_TRUST_NAMED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USB_MSC_MEDIUM_CHANGE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USER_ALLOC_POISON_FREED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USER_ALLOC_QUARANTINE_KB` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USER_ALLOC_RANDOMIZE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USER_ASLR_2MIB` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_USER_ASLR_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_ACPI_PCI_CONFIG` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_AP_PROTECTION_REQUIRED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_CET_IBT_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_CET_SHSTK_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_INTR_REMAP_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_IOMMU_REQUIRED` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_ISOLATE_KERNEL_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_BHI_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_GDS_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_L1TF_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_MDS_TAA_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_MELTDOWN_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_MELTDOWN_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_RETBLEED_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_RFDS_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_SPECTRE_V2_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_SRSO_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_MIT_ZENBLEED_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_PKS_NEVER` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_SMAP_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_SMEP_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_UCODE_LOAD` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SECURITY_WEAKER_X86_UMIP_REQUIRE` | `config/axes/Kconfig.security` | (no prompt — internal/derived) |
| `SEC_LOG` | `crates/core/trace/Kconfig.trace` | Sealed security log: security records hash-chained and sealed |
| `SEC_LOG_DECLARATION_SEALS_PER_DAY` | `crates/core/trace/Kconfig.trace` | Sealed security log: seals a day that cover a declared loss |
| `SEC_LOG_ENTRIES` | `crates/core/trace/Kconfig.trace` | Sealed security log: records the security ring holds (power of two) |
| `SEC_LOG_IMAGE` | `crates/core/trace/Kconfig.trace` | Sealed security log: the full digest of each image a boot admits |
| `SEC_LOG_IMAGE_SEEN` | `crates/core/trace/Kconfig.trace` | Sealed security log: digests a boot remembers as recorded |
| `SEC_LOG_PER_S` | `crates/core/trace/Kconfig.trace` | Sealed security log: records a second the producers may copy |
| `SEC_LOG_SEAL_FORWARD` | `crates/core/trace/Kconfig.trace` | forward-only: print each seal on the console, local seal advisory |
| `SEC_LOG_SEAL_S` | `crates/core/trace/Kconfig.trace` | Sealed security log: seconds between seals |
| `SEC_LOG_SEAL_TPM_NV` | `crates/core/trace/Kconfig.trace` | tpm-nv: a TPM 2.0 extend index and counter index |
| `SEC_LOG_SEAL_URGENT_S` | `crates/core/trace/Kconfig.trace` | Sealed security log: seconds before a high-value record is sealed |
| `SEC_LOG_SEAL_WAITING_S` | `crates/core/trace/Kconfig.trace` | Sealed security log: seconds a high-value record waits at most |
| `SEC_LOG_URGENT_PER_DAY` | `crates/core/trace/Kconfig.trace` | Sealed security log: urgent seals a day at most |
| `SENSOR_ADS1115_ADDR` | `crates/core/topology/Kconfig.topology` | ADS1115 (converter): address (0: the board has none) |
| `SENSOR_ADS1115_BUS` | `crates/core/topology/Kconfig.topology` | ADS1115 (converter): I2C bus |
| `SENSOR_BMP280_ADDR` | `crates/core/topology/Kconfig.topology` | BMP280 (barometer): address (0: the board has none) |
| `SENSOR_BMP280_BUS` | `crates/core/topology/Kconfig.topology` | BMP280 (barometer): I2C bus |
| `SENSOR_GNSS_BAUD` | `crates/core/topology/Kconfig.topology` | Satellite receiver (NMEA): line rate (0: the board has none) |
| `SENSOR_GNSS_PPS_GPIO` | `crates/core/topology/Kconfig.topology` | Satellite receiver: GPIO line of its pulse per second (0: not wired) |
| `SENSOR_GNSS_UART` | `crates/core/topology/Kconfig.topology` | Satellite receiver (NMEA): serial port |
| `SENSOR_IMU_HZ` | `crates/domains/robot/Kconfig.sensors` | Sensors: IMU sample rate (Hz) |
| `SENSOR_INA219_ADDR` | `crates/core/topology/Kconfig.topology` | INA219 (power monitor): address |
| `SENSOR_INA219_BUS` | `crates/core/topology/Kconfig.topology` | INA219 (power monitor): I2C bus |
| `SENSOR_INA219_MAX_CURRENT_MA` | `crates/core/topology/Kconfig.topology` | INA219 (power monitor): largest current the board draws (mA) |
| `SENSOR_INA219_SHUNT_UOHM` | `crates/core/topology/Kconfig.topology` | INA219 (power monitor): shunt resistor in micro-ohms (0: not declared) |
| `SENSOR_INSTANCES` | `crates/drivers/base/Kconfig.sensor` | Sensors: most instances the Sensor interface serves |
| `SENSOR_IR_GPIO` | `crates/domains/robot/Kconfig.sensors` | Sensors: GPIO pin of the IR sensor |
| `SENSOR_MPU6050_ADDR` | `crates/core/topology/Kconfig.topology` | MPU-6050 (IMU): address (0: the board has none) |
| `SENSOR_MPU6050_BUS` | `crates/core/topology/Kconfig.topology` | MPU-6050 (IMU): I2C bus |
| `SENSOR_ODOM_HZ` | `crates/domains/robot/Kconfig.sensors` | Sensors: odometry and encoder sample rate (Hz) |
| `SENSOR_PIR_GPIO` | `crates/domains/robot/Kconfig.sensors` | Sensors: GPIO pin of the PIR motion sensor |
| `SENSOR_SLOW_HZ` | `crates/domains/robot/Kconfig.sensors` | Sensors: rangefinder, battery and digital-line sample rate (Hz) |
| `SENSOR_SOUND_GPIO` | `crates/domains/robot/Kconfig.sensors` | Sensors: GPIO pin of the sound sensor |
| `SENSOR_STREAM_DEPTH` | `crates/drivers/base/Kconfig.sensor` | Sensors: samples a stream keeps |
| `SHARED_SYSIMAGE` | `config/limits/Kconfig.limits` | Sealed shared system image: one read-only copy of the leaf crates |
| `SHARED_TMP` | `crates/fs/Kconfig.fs` | The rows that need scratch share /tmp instead of each holding a private directory |
| `SH_START_TIMEOUT_S` | `crates/drivers/console/Kconfig.console` | User shell: seconds to take the console before the recovery console does |
| `SMBUS_I801` | `crates/drivers/bus/Kconfig.i2c` | SMBus: Intel chipset controller (memory modules, board monitors) |
| `SOC_FRAMEWORKS` | `config/arch/Kconfig.platform` | SoC resource frameworks: clocks, resets, regulators, power domains from the device tree |
| `SOC_JH7110` | `config/arch/Kconfig.platform` | StarFive JH7110 providers: clock and reset controllers, power management unit, pad controllers |
| `SOC_K1` | `config/arch/Kconfig.platform` | SpacemiT K1 providers: CPU cluster clocks with their PLL tree |
| `SOC_SPACEMIT` | `config/arch/Kconfig.platform` | SpacemiT SoC drivers (K1) |
| `SOC_STARFIVE` | `config/arch/Kconfig.platform` | StarFive SoC drivers (JH7110) |
| `SPAWN_ARGS_MAX` | `config/limits/Kconfig.limits` | Maximum combined spawn argument and personality bytes |
| `SPAWN_LOG` | `config/axes/Kconfig.build` | Debug output: a line per spawn and per vDSO mapping |
| `SPAWN_MOVES_MAX` | `config/limits/Kconfig.limits` | Maximum capability moves and startup roles per spawn |
| `SPINLOCK_IMPL_MCS` | `crates/core/sync/Kconfig.sync` | mcs: queued (qspinlock), FIFO |
| `SPINLOCK_IMPL_TTAS` | `crates/core/sync/Kconfig.sync` | ttas: test-and-test-and-set |
| `SPINLOCK_MCS_NODES` | `crates/core/sync/Kconfig.sync` | Queued SpinLock: nesting levels per CPU |
| `SPINLOCK_MCS_PENDING` | `crates/core/sync/Kconfig.sync` | Queued SpinLock: pending bit |
| `SPIN_WAIT_RELAX_SPINS` | `crates/core/sync/Kconfig.sync` | Spin-wait: relax polls before the wait hint |
| `SPI_BUS_WAIT` | `crates/drivers/bus/Kconfig.spi` | SPI: a bounded wait, with priority inheritance, for a bus another transfer owns |
| `SPI_BUS_WAIT_US` | `crates/drivers/bus/Kconfig.spi` | SPI: the longest a caller waits for a bus another transfer owns (us) |
| `SPI_CLOCK_FLOOR` | `crates/drivers/bus/Kconfig.spi` | SPI: a clock floor, and the controller lock held in bounded steps |
| `SPI_CONTROLLER_DRIVEN` | `crates/drivers/bus/Kconfig.spi` | (no prompt — internal/derived) |
| `SPI_DESIGNWARE` | `crates/drivers/bus/Kconfig.spi` | SPI: Synopsys DesignWare APB SSI masters (Raspberry Pi 5 RP1) |
| `SPI_MAX_HOLD_US` | `crates/drivers/bus/Kconfig.spi` | SPI: the longest one step holds the controller's lock (us) |
| `SPI_MIN_SCLK_HZ` | `crates/drivers/bus/Kconfig.spi` | SPI: the slowest clock a setup may run at (Hz) |
| `SPI_PL022` | `crates/drivers/bus/Kconfig.spi` | SPI: ARM PL022 masters (VisionFive 2) |
| `SRV_CALL_BATCH` | `crates/core/ipc/Kconfig.ipc` | Ring-3 server runtime: calls taken in one turn |
| `SSHD` | `userspace/services/sshd/Kconfig.sshd` | SSH server (SSHD.ELF): remote commands over SSH-2, public-key login only |
| `SSHD_ADMIN_PASSPHRASE` | `userspace/services/sshd/Kconfig.sshd` | SSH server: an order that changes what the machine runs asks for the administrator's passphrase besides the key |
| `SSHD_ADMIN_PKG_ADMIT` | `userspace/services/sshd/Kconfig.sshd` | SSH server: an administrator also asks the installer to admit a package |
| `SSHD_ADMIN_PKG_REMOVE` | `userspace/services/sshd/Kconfig.sshd` | SSH server: an administrator also removes packages |
| `SSHD_ADMIN_TOOLS` | `userspace/services/sshd/Kconfig.sshd` | SSH server: an administrator who came in with their key turns the machine off, restarts it, updates it and installs packages |
| `SSHD_COREUTIL_EXEC` | `userspace/services/sshd/Kconfig.sshd` | SSH server: a login may run COREUTIL.ELF (cp mv rm mkdir ...) |
| `SSHD_LOG_RETRY` | `userspace/services/sshd/Kconfig.sshd` | SSH server: try the decision log again at the next connection after a failed write |
| `SSHD_PORT` | `userspace/services/sshd/Kconfig.sshd` | TCP port the SSH server listens on |
| `SSHD_PROBE_WINDOW_MS` | `userspace/services/sshd/Kconfig.sshd` | SSH server: window over which unsigned key queries are counted into one record (ms, 0: one record each) |
| `SSHD_REQUIRE_STRICT_KEX` | `userspace/services/sshd/Kconfig.sshd` | SSH server: refuse a client that does not offer strict key exchange |
| `SSHD_SEALED_REFUSALS` | `userspace/services/sshd/Kconfig.sshd` | SSH server: key exchange and session refusals go to the kernel's sealed log |
| `SSHD_USB_APPROVE` | `userspace/services/sshd/Kconfig.sshd` | SSH server: an administrator who came in with their key answers about a USB device that waits |
| `SSHD_USER_SESSION` | `userspace/services/sshd/Kconfig.sshd` | SSH server: a command runs as the user who logged in (a session of that user's Domain) |
| `SSHD_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | SSHD.ELF session heap, packet buffers, thread stacks and pipe mappings (4 KiB working pages) |
| `STOP_STATE_TPM` | `kernel/src/boot/Kconfig.keystore` | A TPM index vouches for the stop state on the boot medium |
| `STRESS_PHASES` | `crates/core/topology/Kconfig.topology` | Phases of a stress run (bit mask) |
| `STRESS_RUN` | `crates/core/topology/Kconfig.topology` | Start the stress program at boot |
| `STRESS_SECONDS` | `crates/core/topology/Kconfig.topology` | Length of a stress run (seconds) |
| `STRESS_SEED` | `crates/core/topology/Kconfig.topology` | Seed of a stress run |
| `STRESS_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | STRESS.ELF working memory (4 KiB pages) |
| `STRUCTURE_HYBRID` | `config/axes/Kconfig.structure` | Hybrid (each driver in the kernel or ring 3, as its own choice says) |
| `STRUCTURE_RING3_DRIVERS` | `config/axes/Kconfig.structure` | Drivers as ring-3 servers |
| `SUP_RESTART_BURST` | `kernel/src/tasks/Kconfig.tasks` | Supervised driver: restarts allowed within the interval |
| `SUP_RESTART_INTERVAL_S` | `kernel/src/tasks/Kconfig.tasks` | Supervised driver: restart-limit interval (seconds) |
| `SUSPEND_FREEZER` | `config/arch/Kconfig.platform` | System suspend: the freezer |
| `SUSPEND_FREEZE_MS` | `config/arch/Kconfig.platform` | System suspend: longest wait for the user tasks to stop (ms) |
| `SUSPEND_TO_IDLE` | `config/arch/Kconfig.platform` | System suspend: suspend to idle |
| `SUSPEND_WAKE_CLOSURE` | `config/arch/Kconfig.platform` | System suspend: rows one wake set may list |
| `SUSPEND_WAKE_SOURCES` | `config/arch/Kconfig.platform` | System suspend: wake sources one topology may name |
| `SWITCH_CENSUS` | `config/axes/Kconfig.build` | Census of the yield-and-switch path, phase by phase |
| `SWITCH_CENSUS_DUMP_MIN` | `config/axes/Kconfig.build` | Fewest switches that make a census dump worth printing |
| `SYSCALL_FILTER_MAX` | `config/limits/Kconfig.limits` | Syscall filter entries per image profile |
| `SYSCALL_LEAN_ENTRY` | `crates/core/ipc/Kconfig.ipc` | Native syscalls save only what the native ABI preserves |
| `SYSCALL_VDSO_ONLY` | `config/kernel/Kconfig.hardening` | Native syscalls only from their vDSO entry (call-site check) |
| `SYSIMAGE_CRYPTO` | `config/limits/Kconfig.limits` | Crypto crates in the system image |
| `SYSIMAGE_PLACE_REQUIRE` | `config/limits/Kconfig.limits` | Refuse a system image no random place was drawn for |
| `SYSIMAGE_STATIC` | `config/limits/Kconfig.limits` | Programs that stay static (comma-separated FAT names) |
| `SYSIMAGE_WINDOW_KIB` | `config/limits/Kconfig.limits` | System image window (KiB) |
| `SYSTEM_SUSPEND` | `config/arch/Kconfig.platform` | System suspend to RAM |
| `TASK_AUTORUN_PLACE` | `kernel/src/tasks/Kconfig.tasks` | autorun loader: placement class |
| `TASK_AUTORUN_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | autorun loader: priority (12 .. 30) |
| `TASK_CONTROL_PLACE` | `kernel/src/tasks/Kconfig.tasks` | Effect loops a driver registers (rt-motor, flight-ctrl): placement class |
| `TASK_IOMMU_FAULTS_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | iommu-faults: priority (12 .. 30) |
| `TASK_NET_POLL_PLACE` | `kernel/src/tasks/Kconfig.tasks` | net-poll: placement class |
| `TASK_NET_POLL_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | net-poll: priority (0 most urgent .. 31) |
| `TASK_OTA_RECV_PLACE` | `kernel/src/tasks/Kconfig.tasks` | ota-recv: placement class |
| `TASK_RECOVERY_PRIORITY` | `kernel/src/tasks/Kconfig.tasks` | recovery console: priority (12 .. 30) |
| `TASK_RT_CLUSTER_CPUS` | `kernel/src/tasks/Kconfig.tasks` | Real-time cluster: CPUs, from the boot CPU up |
| `TASK_SENSING_PLACE` | `kernel/src/tasks/Kconfig.tasks` | Robot sensor loops (imu, sensor-ahrs): placement class |
| `TASK_SYS_WDT_PLACE` | `kernel/src/tasks/Kconfig.tasks` | sys-wdt: placement class |
| `TCP_ACCEPT_BACKLOG` | `crates/net/stack/Kconfig.net` | Connections a listener holds that the application has not accepted, by default |
| `TCP_BUF_SIZE` | `crates/net/stack/Kconfig.net` | TCP per-connection receive and send ring (bytes) |
| `TCP_DELACK_MS` | `crates/net/stack/Kconfig.net` | TCP delayed-ACK bound (ms); 0 = acknowledge every segment at once |
| `TCP_DELACK_PASS_FLUSH` | `crates/net/stack/Kconfig.net` | Flush held ACKs at the end of each network poll pass |
| `TCP_DELACK_SEGS` | `crates/net/stack/Kconfig.net` | Full-sized segments received before an immediate ACK |
| `TCP_ECN` | `crates/net/stack/Kconfig.net` | TCP Explicit Congestion Notification (RFC 3168) |
| `TCP_EPHEMERAL_PORT_MAX` | `crates/net/stack/Kconfig.net` | Highest local port a TCP connect may pick |
| `TCP_EPHEMERAL_PORT_MIN` | `crates/net/stack/Kconfig.net` | Lowest local port a TCP connect may pick |
| `TCP_HEAP_SHARE_PCT` | `crates/net/stack/Kconfig.net` | Share of the kernel heap the TCP table may take (percent) |
| `TCP_LISTEN_BACKLOG_MAX` | `crates/net/stack/Kconfig.net` | Ceiling of the backlog an application may ask of a listener |
| `TCP_MAX_CONNS` | `config/limits/Kconfig.limits` | Maximum simultaneous TCP connections |
| `TCP_OUTBOUND_RESERVE` | `crates/net/stack/Kconfig.net` | Connection slots kept for connections this node opens |
| `TCP_RECV_MAX_PER_CALL` | `crates/net/stack/Kconfig.net` | Most bytes one TCP recv() copies out |
| `TCP_SIZING` | `config/limits/Kconfig.limits` | Size the TCP table from the detected RAM |
| `TCP_SIZING_PER_ISQRT` | `config/limits/Kconfig.limits` | TCP entries per square root of RAM in MiB |
| `TCP_SIZING_RAM_SHARE` | `config/limits/Kconfig.limits` | TCP table share of RAM, as 1/N |
| `TCP_SYNCOOKIES` | `crates/net/stack/Kconfig.net` | TCP SYN cookies under a SYN flood (RFC 4987) |
| `TCP_TIMESTAMPS` | `crates/net/stack/Kconfig.net` | TCP timestamps (RFC 7323): RTT measurement and PAWS |
| `TCP_WINDOW_UPDATE_SHIFT` | `crates/net/stack/Kconfig.net` | Window update sent at once when the edge moves by ring &gt;&gt; N |
| `TELEMETRY_RING_ENTRIES` | `crates/core/trace/Kconfig.trace` | Actuation telemetry: records the ring holds (power of two) |
| `THERMAL` | `crates/core/energy/Kconfig.energy` | Thermal framework: zones, trips and cooling by OPP capping |
| `THERMAL_POLL_MAX_MS` | `crates/core/energy/Kconfig.energy` | Longest time between two temperature reads (ms) |
| `THERMAL_TASK_PRIORITY` | `crates/core/energy/Kconfig.energy` | Thermal task priority (outside the RT band: 12..30) |
| `THERMAL_X86_CRITICAL_C` | `crates/core/energy/Kconfig.energy` | x86_64 package: critical trip (degrees Celsius) |
| `THERMAL_X86_HOT_C` | `crates/core/energy/Kconfig.energy` | x86_64 package: hot trip (degrees Celsius) |
| `THERMAL_X86_PASSIVE_C` | `crates/core/energy/Kconfig.energy` | x86_64 package: passive trip (degrees Celsius) |
| `THERMAL_X86_POLL_MS` | `crates/core/energy/Kconfig.energy` | x86_64 package: polling delay (ms) |
| `TIMER_FREQ` | `config/arch/Kconfig.platform` | Kernel clock rate (Hz) |
| `TIMER_SBI_ONLY` | `config/axes/Kconfig.build` | Gate kernel: program the timer through SBI even with Sstc (riscv64) |
| `TIME_PROTECTION` | `config/kernel/Kconfig.hardening` | Time protection between opted-in Domains |
| `TIME_PROTECTION_PAD_NS` | `config/kernel/Kconfig.hardening` | Pad a protected switch to this many nanoseconds (0: no pad) |
| `TLB_ASID_SCOPED` | `crates/core/mm/Kconfig.mm` | ASID-scoped shootdowns: invalidate only the target address space's ASID |
| `TLB_FLUSH_CEILING_PAGES` | `crates/core/mm/Kconfig.mm` | Pages above which a ranged TLB flush drops the whole address space |
| `TLB_LOCAL_ONLY` | `config/axes/Kconfig.build` | Gate canary: no remote half in a TLB shootdown |
| `TLB_RETAIN` | `crates/core/mm/Kconfig.mm` | Keep TLB entries across user address-space switches (ASID/PCID tags) |
| `TLB_SPACE_MASK` | `crates/core/mm/Kconfig.mm` | Per-address-space hart mask: a shootdown marks stale only the harts that ran the space |
| `TLB_SPACE_PROBE` | `crates/core/mm/Kconfig.mm` | Per-address-space hart mask: probes before the table counts as full |
| `TLB_SPACE_SLOTS_BITS` | `crates/core/mm/Kconfig.mm` | Per-address-space hart mask: table size (log2 slots) |
| `TMPFS_MAX_FILES` | `config/limits/Kconfig.limits` | Maximum entries in each tmpfs mount |
| `TMPFS_MAX_KB` | `config/limits/Kconfig.limits` | tmpfs data capacity per mount (KiB) |
| `TMPFS_TOTAL_KB` | `config/limits/Kconfig.limits` | tmpfs data of all instances together (KiB) |
| `TOOLBOX_INSTANCES` | `config/limits/Kconfig.limits` | Live TOOLBOX.ELF processes the shell can run at once |
| `TOPOLOGY_CAPS_MAX_KB` | `crates/core/topology/Kconfig.topology` | Largest CAPS.TOM the boot reads (KiB) |
| `TOPOLOGY_DEFERRED_ROWS` | `crates/core/topology/Kconfig.topology` | Accept rows whose image arrives later (install = "deferred") |
| `TOPOLOGY_DEVICE_ALLOW` | `crates/core/topology/Kconfig.topology` | Accept rows that let a PCI function master the bus unconfined (\[device_allow.NAME\]) |
| `TOPOLOGY_DRIVETRAIN` | `crates/core/topology/Kconfig.topology` | The built-in topology may declare the drivetrain |
| `TOPOLOGY_EARLY_FLOOR` | `crates/core/topology/Kconfig.topology` | Honour a signed early-floor mark (floor_now) |
| `TOPOLOGY_EXPORTS_TOTAL` | `crates/core/topology/Kconfig.topology` | Export entries across the RPC server's row |
| `TOPOLOGY_FILLS_MAX` | `crates/core/topology/Kconfig.topology` | Deferred rows packages may fill in one boot |
| `TOPOLOGY_FIRMWARE_DTB` | `crates/core/topology/Kconfig.topology` | Accept a topology that takes the device tree from the firmware (dtb = firmware) |
| `TOPOLOGY_FLOOR_REFUSE_UNREADABLE` | `crates/core/topology/Kconfig.topology` | Refuse a signed topology when the device's counter floor cannot be read |
| `TOPOLOGY_FLOOR_SECTOR` | `crates/core/topology/Kconfig.topology` | Reserved tail sector of the topology counter floor |
| `TOPOLOGY_GUEST_DEVICES` | `crates/core/topology/Kconfig.topology` | Device backends one guest row may list |
| `TOPOLOGY_GUEST_PASSTHROUGH` | `crates/core/topology/Kconfig.topology` | Devices one \[guest.NAME\] row may pass through |
| `TOPOLOGY_IMAGE_PATH_MAX` | `crates/core/topology/Kconfig.topology` | Longest image path of a task row (bytes) |
| `TOPOLOGY_IMPORTS_TOTAL` | `crates/core/topology/Kconfig.topology` | Imports declared across all rows of a topology |
| `TOPOLOGY_INLINE_FIELDS_MAX` | `crates/core/topology/Kconfig.topology` | Fields in one grant's inline table |
| `TOPOLOGY_INVALID_FALLBACK` | `crates/core/topology/Kconfig.topology` | Fall back to the built-in topology |
| `TOPOLOGY_INVALID_HALT` | `crates/core/topology/Kconfig.topology` | Halt |
| `TOPOLOGY_ISLAND_WAKE` | `crates/core/topology/Kconfig.topology` | Wake events one \[island.NAME\] row may list |
| `TOPOLOGY_LEAP_ENTRIES` | `crates/core/topology/Kconfig.topology` | Leap-second entries the \[clock\] row of a topology may declare |
| `TOPOLOGY_LOGIN_KEYS` | `crates/core/topology/Kconfig.topology` | ssh_key entries one \[login.NAME\] row may list |
| `TOPOLOGY_MAX_ACTIVITIES` | `crates/core/topology/Kconfig.topology` | \[activity.NAME\] rows (deferred work) a topology may declare |
| `TOPOLOGY_MAX_AUDIO` | `crates/core/topology/Kconfig.topology` | \[audio.NAME\] rows (audio streams) a topology may declare |
| `TOPOLOGY_MAX_BOOT_STAGES` | `crates/core/topology/Kconfig.topology` | \[boot_chain.NAME\] rows (boot stages) a topology may declare |
| `TOPOLOGY_MAX_CLASSES` | `crates/core/topology/Kconfig.topology` | Scheduler classes a topology may declare |
| `TOPOLOGY_MAX_DEVICE_ALLOW` | `crates/core/topology/Kconfig.topology` | \[device_allow.NAME\] rows (PCI functions let through unconfined) a topology may declare |
| `TOPOLOGY_MAX_DEVICE_ROWS` | `crates/core/topology/Kconfig.topology` | \[device.NAME\] rows a topology may declare |
| `TOPOLOGY_MAX_DISPLAYS` | `crates/core/topology/Kconfig.topology` | \[display.NAME\] rows (panels) a topology may declare |
| `TOPOLOGY_MAX_ENVELOPES` | `crates/core/topology/Kconfig.topology` | \[envelope.NAME\] rows (effect ceilings) a topology may declare |
| `TOPOLOGY_MAX_FIELDBUS` | `crates/core/topology/Kconfig.topology` | \[fieldbus.NAME\] rows (fieldbus masters) a topology may declare |
| `TOPOLOGY_MAX_FIREWALL_ROWS` | `crates/core/topology/Kconfig.topology` | \[firewall.NAME\] rows (packet filter rules) a topology may declare |
| `TOPOLOGY_MAX_GUESTS` | `crates/core/topology/Kconfig.topology` | \[guest.NAME\] rows (virtual machines the device may run) a topology may declare |
| `TOPOLOGY_MAX_IMPORTS` | `crates/core/topology/Kconfig.topology` | Names one task row may import from the name server |
| `TOPOLOGY_MAX_ISLANDS` | `crates/core/topology/Kconfig.topology` | \[island.NAME\] rows (low-power islands) a topology may declare |
| `TOPOLOGY_MAX_KEYS` | `crates/core/topology/Kconfig.topology` | \[key.NAME\] rows (named keys) a topology may declare |
| `TOPOLOGY_MAX_LIVEPATCHES` | `crates/core/topology/Kconfig.topology` | \[livepatch.NAME\] rows (signed kernel patches the device admits) a topology may declare |
| `TOPOLOGY_MAX_LOGINS` | `crates/core/topology/Kconfig.topology` | \[login.NAME\] rows (SSH logins) a topology may declare |
| `TOPOLOGY_MAX_MODELS` | `crates/core/topology/Kconfig.topology` | \[model.NAME\] rows (model bundles) a topology may declare |
| `TOPOLOGY_MAX_NICS` | `crates/core/topology/Kconfig.topology` | \[nic.NAME\] rows (network interfaces) a topology may declare |
| `TOPOLOGY_MAX_NUMA` | `crates/core/topology/Kconfig.topology` | \[numa.NAME\] rows (memory nodes) a topology may declare |
| `TOPOLOGY_MAX_PEERS` | `crates/core/topology/Kconfig.topology` | \[peer.NAME\] sections (classes of remote nodes) a topology may declare |
| `TOPOLOGY_MAX_PIPELINES` | `crates/core/topology/Kconfig.topology` | \[pipeline.NAME\] sections a topology may declare |
| `TOPOLOGY_MAX_POLICIES` | `crates/core/topology/Kconfig.topology` | \[policy.NAME\] rows (limits on a Domain and its subtree) a topology may declare |
| `TOPOLOGY_MAX_ROUTES` | `crates/core/topology/Kconfig.topology` | \[route.NAME\] rows (static routes) a topology may declare |
| `TOPOLOGY_MAX_SENSORS` | `crates/core/topology/Kconfig.topology` | \[sensor.NAME\] rows (sensor chips) a topology may declare |
| `TOPOLOGY_MAX_SIGNERS` | `crates/core/topology/Kconfig.topology` | Package signers one topology may admit |
| `TOPOLOGY_MAX_SWAPS` | `crates/core/topology/Kconfig.topology` | \[swap.NAME\] rows (swap areas on a partition) a topology may declare |
| `TOPOLOGY_MAX_TSN` | `crates/core/topology/Kconfig.topology` | \[tsn.NAME\] rows (TSN admissions) a topology may declare |
| `TOPOLOGY_MAX_USB_RULES` | `crates/core/topology/Kconfig.topology` | \[usb.NAME\] rows (USB authorization rules) a topology may declare |
| `TOPOLOGY_MAX_USERS` | `crates/core/topology/Kconfig.topology` | \[user.NAME\] rows (human users) a topology may declare |
| `TOPOLOGY_MAX_VOLUMES` | `crates/core/topology/Kconfig.topology` | \[volume.NAME\] rows (native volumes to mount) a topology may declare |
| `TOPOLOGY_MISSING_IMAGE_SAFE_MODE` | `crates/core/topology/Kconfig.topology` | A required row without its image: enter safe mode |
| `TOPOLOGY_NAME_MAX` | `crates/core/topology/Kconfig.topology` | Longest task, class or pipeline name in a topology (bytes) |
| `TOPOLOGY_PEER_NODES` | `crates/core/topology/Kconfig.topology` | Nodes one peer class may list |
| `TOPOLOGY_SCHED_MAX_KB` | `crates/core/topology/Kconfig.topology` | Largest SCHED.TOM the boot reads (KiB) |
| `TOPOLOGY_SIGNER_WARRANTS_TOTAL` | `crates/core/topology/Kconfig.topology` | Warrant ceilings declared across all signers |
| `TOPOLOGY_SOURCE_BUILTIN` | `crates/core/topology/Kconfig.topology` | Built-in only (never read the volume) |
| `TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN` | `crates/core/topology/Kconfig.topology` | Signed if present and valid, else built-in |
| `TOPOLOGY_SOURCE_SIGNED_REQUIRED` | `crates/core/topology/Kconfig.topology` | Signed required (halt without it) |
| `TOPOLOGY_TARGET_MAX` | `crates/core/topology/Kconfig.topology` | Longest grant target in a topology (bytes) |
| `TPM` | `kernel/src/boot/Kconfig.entropy` | TPM 2.0 (entropy, measured boot, OTA rollback floor) |
| `TPM_ABSENT_GO_ON` | `kernel/src/boot/Kconfig.entropy` | go on |
| `TPM_ABSENT_RECORD` | `kernel/src/boot/Kconfig.entropy` | record it: a hardening-fallback record, subject 24 |
| `TPM_ABSENT_REFUSE` | `kernel/src/boot/Kconfig.entropy` | record it, and take no update in that boot |
| `TPM_BUS_TRUSTED` | `kernel/src/boot/Kconfig.entropy` | Credit random bytes from a TPM on a board bus |
| `TPM_PCR_BASE` | `kernel/src/boot/Kconfig.entropy` | First PCR of the boot measurements |
| `TPM_SPI_BUS` | `kernel/src/boot/Kconfig.entropy` | SPI bus the device-tree TPM sits on |
| `TPM_TIS_MMIO_DT` | `kernel/src/boot/Kconfig.entropy` | Device-tree TPM over memory-mapped TIS (tcg,tpm-tis-mmio) |
| `UACCESS_HOLD_BYTES` | `crates/core/mm/Kconfig.mm` | User memory copy: bytes copied with interrupts off at most |
| `UART_16550_TX_FIFO_DEPTH` | `crates/drivers/console/Kconfig.uart` | Console: 16550 transmit FIFO depth (bytes per THR-empty) |
| `UART_BRIDGE_BASE` | `crates/drivers/console/Kconfig.uart` | UART bridge: window of the UART wired to the companion's ESP32 (0: none) |
| `UART_CONSOLE_DIVISOR` | `crates/drivers/console/Kconfig.uart` | Console: 16550 baud-rate divisor the boot programs (0: keep the firmware's) |
| `UART_CONSOLE_WIRED` | `crates/drivers/console/Kconfig.uart` | Console: the board wires the console's UART to another device |
| `UDP_MAX_SOCKETS` | `crates/net/stack/Kconfig.net` | UDP sockets (bound ports) the stack holds |
| `UDP_RX_SLOTS` | `crates/net/stack/Kconfig.net` | Datagrams queued per UDP socket |
| `USB_ADMIT_WITHOUT_ROWS` | `crates/drivers/usb/Kconfig.usb` | USB: devices bind class drivers when the topology has no \[usb.\*\] row |
| `USB_APPROVE` | `crates/drivers/usb/Kconfig.usb` | USB: a device no signed row names waits for an administrator's answer |
| `USB_AUTOSUSPEND_MS` | `crates/drivers/usb/Kconfig.usb` | USB: milliseconds a keyboard is silent before its port is suspended (0: never) |
| `USB_BIND_MAX_TIER` | `config/limits/Kconfig.limits` | USB: hub tiers below the root whose devices may bind a driver |
| `USB_CDC` | `crates/drivers/usb/Kconfig.usb` | USB CDC devices: network adapters (ECM, NCM) as NICs, serial devices (ACM) as Uart ports |
| `USB_CDC_BUFS` | `config/limits/Kconfig.limits` | USB CDC: transfers in flight per direction (bulk buffers) |
| `USB_CDC_CONSOLE` | `crates/drivers/usb/Kconfig.usb` | USB serial console: the console on the first CDC-ACM device that comes up |
| `USB_CDC_CONSOLE_BAUD` | `crates/drivers/usb/Kconfig.usb` | USB serial console: line rate asked of the device (baud) |
| `USB_CDC_CONSOLE_BYTES` | `config/limits/Kconfig.limits` | USB serial console: bytes of output queued for the device |
| `USB_CDC_NTB_KB` | `config/limits/Kconfig.limits` | USB CDC-NCM: network transfer block size (KiB, a multiple of 4) |
| `USB_DWC2` | `crates/drivers/usb/Kconfig.usb` | DesignWare USB 2.0 OTG core as a host (Raspberry Pi; device tree) |
| `USB_FAULT_BAN` | `crates/drivers/usb/Kconfig.usb` | USB: a port whose device keeps breaking its class driver is ignored for a while |
| `USB_FAULT_BAN_S` | `crates/drivers/usb/Kconfig.usb` | USB: seconds a banned port is ignored |
| `USB_FAULT_STRIKES` | `crates/drivers/usb/Kconfig.usb` | USB: strikes against a port that ban it |
| `USB_FAULT_WINDOW_S` | `crates/drivers/usb/Kconfig.usb` | USB: seconds a strike against a port is remembered |
| `USB_HC` | `crates/drivers/usb/Kconfig.usb` | (no prompt — internal/derived) |
| `USB_HC_MAX` | `config/limits/Kconfig.limits` | USB controllers driven at once |
| `USB_HID` | `crates/drivers/usb/Kconfig.usb` | USB HID class driver (keyboards and mice) |
| `USB_HID_ADMIT` | `crates/drivers/usb/Kconfig.usb` | USB HID: devices may bind without a signed row |
| `USB_HID_BOOT_MS` | `crates/drivers/usb/Kconfig.usb` | USB keyboard: milliseconds after the USB host starts that count as boot |
| `USB_HID_CONFIRM` | `crates/drivers/usb/Kconfig.usb` | USB: a keyboard or serial console plugged in after boot must type a code |
| `USB_HID_CONFIRM_S` | `crates/drivers/usb/Kconfig.usb` | USB keyboard: seconds to type the code |
| `USB_HID_KEPT_PLACES` | `config/limits/Kconfig.limits` | USB HID interface places kept for the other root ports |
| `USB_HID_MAX_IFACES` | `config/limits/Kconfig.limits` | USB HID interfaces served at once |
| `USB_HID_REFUSE_COMPOSITE` | `crates/drivers/usb/Kconfig.usb` | USB HID: refuse a keyboard that is also storage or a serial/network port |
| `USB_HID_REPEAT_DELAY_MS` | `crates/drivers/usb/Kconfig.usb` | USB keyboard: milliseconds a key is held before it repeats |
| `USB_HID_REPEAT_PERIOD_MS` | `crates/drivers/usb/Kconfig.usb` | USB keyboard: milliseconds between repeats of a held key |
| `USB_HID_RING3_WINDOW_KB` | `crates/drivers/usb/Kconfig.usb` | USB HID driver in ring 3: DMA window of each controller (KiB) |
| `USB_HID_TRUST_NAMED` | `crates/drivers/usb/Kconfig.usb` | USB: a device a signed row names types without a code after boot too |
| `USB_HOST` | `crates/drivers/usb/Kconfig.usb` | USB host stack (core, hubs, class-driver interface) |
| `USB_MAX_DEVICES` | `config/limits/Kconfig.limits` | USB devices tracked at once (hubs included) |
| `USB_MAX_PIPES` | `config/limits/Kconfig.limits` | USB pipes open at once (bulk and interrupt, all devices) |
| `USB_MSC_FLUSH_TIMEOUT_MS` | `crates/drivers/usb/Kconfig.usb` | USB mass storage: milliseconds a cache flush may take |
| `USB_MSC_MAX` | `config/limits/Kconfig.limits` | USB mass storage: disks driven at once |
| `USB_MSC_MEDIUM_CHANGE` | `crates/drivers/usb/Kconfig.usb` | USB mass storage: a medium change retires the mount and re-identifies the unit |
| `USB_MSC_POWEROFF_MS` | `crates/drivers/usb/Kconfig.usb` | USB mass storage: milliseconds an orderly power-off gives all the disks |
| `USB_MSC_TIMEOUT_MS` | `crates/drivers/usb/Kconfig.usb` | USB mass storage: milliseconds a command may take |
| `USB_MSC_XFER_KB` | `config/limits/Kconfig.limits` | USB mass storage: data staging buffer per command (KiB, a multiple of 4) |
| `USB_NET` | `crates/drivers/usb/Kconfig.usb` | (no prompt — internal/derived) |
| `USB_PIPE_DEPTH` | `config/limits/Kconfig.limits` | USB pipe ring entries (transfers in flight per pipe; a power of two) |
| `USB_POLL_MS` | `crates/drivers/usb/Kconfig.usb` | USB service period (ms): how often the usb task looks at a controller nobody announces |
| `USB_RING3` | `crates/drivers/usb/Kconfig.usb` | (no prompt — internal/derived) |
| `USB_SMSC95XX` | `crates/drivers/usb/Kconfig.usb` | USB Ethernet: SMSC LAN95xx (the Raspberry Pi 3 B's on-board Ethernet) as a NIC |
| `USB_STORAGE` | `crates/drivers/usb/Kconfig.usb` | USB mass storage (bulk-only sticks and disks) as a block device |
| `USB_STORAGE_UAS` | `crates/drivers/usb/Kconfig.usb` | USB mass storage: USB Attached SCSI where the drive has it |
| `USB_STORAGE_UAS_TAGS` | `crates/drivers/usb/Kconfig.usb` | USB Attached SCSI: commands a drive is given at once |
| `USB_STORAGE_VOLUME` | `crates/drivers/usb/Kconfig.usb` | Mount the FAT32 volume of a USB stick beside /fat |
| `USB_UVC` | `crates/drivers/usb/Kconfig.usb` | USB video class (UVC webcams) as the perception camera |
| `USB_VOLUME_CACHE_KB` | `crates/drivers/usb/Kconfig.usb` | USB stick volume: sector cache (KiB, 0 or a power of two from 4) |
| `USB_VOLUME_REPAIR` | `crates/drivers/usb/Kconfig.usb` | USB volume: repair a dirty stick at plug |
| `USB_WATCHDOG_MS` | `crates/drivers/usb/Kconfig.usb` | USB: longest sleep of the usb task while nothing is under way (ms) |
| `USB_XHCI` | `crates/drivers/usb/Kconfig.usb` | xHCI host controller (USB 3.x/2.0/1.1, PCI class 0C0330 and device tree) |
| `USB_XHCI_DBC` | `crates/drivers/usb/Kconfig.usb` | xHCI Debug Capability: the console over a USB 3 debug cable |
| `USB_XHCI_DBC_BYTES` | `crates/drivers/usb/Kconfig.usb` | xHCI Debug Capability: bytes of console output kept for the reader |
| `USB_XHCI_DBC_INPUT` | `crates/drivers/usb/Kconfig.usb` | xHCI Debug Capability: take input from the other machine |
| `USB_XHCI_IMOD_NS` | `crates/drivers/usb/Kconfig.usb` | xHCI: nanoseconds between two interrupts at least (interrupt moderation) |
| `USERLAND_BOTH` | `config/axes/Kconfig.personality` | Both: native userland plus the Linux personality |
| `USERLAND_NATIVE` | `config/axes/Kconfig.personality` | Native: our shell and tools, no Linux personality |
| `USERSPACE_ABICHILD` | `tools/build/gen_userspace_kconfig.py` | ABICHILD.ELF (userspace/tests/abichild) |
| `USERSPACE_ABITEST` | `tools/build/gen_userspace_kconfig.py` | ABITEST.ELF (userspace/tests/abitest) |
| `USERSPACE_ACCEL` | `tools/build/gen_userspace_kconfig.py` | ACCEL.ELF (userspace/tests/accel) |
| `USERSPACE_ACPID` | `tools/build/gen_userspace_kconfig.py` | ACPID.ELF (userspace/services/acpid) |
| `USERSPACE_AUDIOD` | `tools/build/gen_userspace_kconfig.py` | AUDIOD.ELF (userspace/services/audiod) |
| `USERSPACE_AUDREF` | `tools/build/gen_userspace_kconfig.py` | AUDREF.ELF (userspace/services/audref) |
| `USERSPACE_AZPKG` | `tools/build/gen_userspace_kconfig.py` | AZPKG.ELF (userspace/services/azpkg) |
| `USERSPACE_BASENAME` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_BEHAVIOR` | `tools/build/gen_userspace_kconfig.py` | BEHAVIOR.ELF (userspace/services/famtools) |
| `USERSPACE_BUZZDRV` | `tools/build/gen_userspace_kconfig.py` | BUZZDRV.ELF (userspace/drivers/buzz_drv) |
| `USERSPACE_CAPTEST` | `tools/build/gen_userspace_kconfig.py` | CAPTEST.ELF (userspace/tests/captest) |
| `USERSPACE_CAT` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_COMPCLI` | `tools/build/gen_userspace_kconfig.py` | COMPCLI.ELF (userspace/services/companion_client) |
| `USERSPACE_COMPMGR` | `tools/build/gen_userspace_kconfig.py` | COMPMGR.ELF (userspace/services/compmgr) |
| `USERSPACE_COMPSRV` | `tools/build/gen_userspace_kconfig.py` | COMPSRV.ELF (userspace/services/compositor) |
| `USERSPACE_CONFIG` | `tools/build/gen_userspace_kconfig.py` | CONFIG.ELF (userspace/services/famtools) |
| `USERSPACE_COREUTIL` | `tools/build/gen_userspace_kconfig.py` | COREUTIL.ELF (userspace/services/coreutil) |
| `USERSPACE_DECISD` | `tools/build/gen_userspace_kconfig.py` | DECISD.ELF (userspace/services/decisd) |
| `USERSPACE_DIRNAME` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_EPSRV` | `tools/build/gen_userspace_kconfig.py` | EPSRV.ELF (userspace/tests/epsrv) |
| `USERSPACE_EXT4D` | `tools/build/gen_userspace_kconfig.py` | EXT4D.ELF (userspace/services/ext4d) |
| `USERSPACE_FALSE` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_FD` | `third_party/ports/Kconfig` | FD.ELF: fd 10.5.2 (third_party/ports/fd-find) |
| `USERSPACE_FLIGHT` | `tools/build/gen_userspace_kconfig.py` | FLIGHT.ELF (userspace/services/famtools) |
| `USERSPACE_GPIODRV` | `tools/build/gen_userspace_kconfig.py` | GPIODRV.ELF (userspace/drivers/gpio_drv) |
| `USERSPACE_HELLO` | `tools/build/gen_userspace_kconfig.py` | HELLO.ELF (userspace/tests/hello) |
| `USERSPACE_HIDDRV` | `tools/build/gen_userspace_kconfig.py` | HIDDRV.ELF (userspace/drivers/hid_drv) |
| `USERSPACE_INADRV` | `tools/build/gen_userspace_kconfig.py` | INADRV.ELF (userspace/drivers/ina_drv) |
| `USERSPACE_INPUTD` | `tools/build/gen_userspace_kconfig.py` | INPUTD.ELF (userspace/services/inputd) |
| `USERSPACE_INSTALL` | `tools/build/gen_userspace_kconfig.py` | INSTALL.ELF (userspace/services/install) |
| `USERSPACE_IPCTEST` | `tools/build/gen_userspace_kconfig.py` | IPCTEST.ELF (userspace/tests/ipctest) |
| `USERSPACE_KIBI` | `third_party/ports/Kconfig` | KIBI.ELF: kibi 0.3.3 (third_party/ports/kibi) |
| `USERSPACE_LATBENCH` | `tools/build/gen_userspace_kconfig.py` | LATBENCH.ELF (userspace/bench/latbench) |
| `USERSPACE_LOGD` | `tools/build/gen_userspace_kconfig.py` | LOGD.ELF (userspace/services/logd) |
| `USERSPACE_LOGIND` | `tools/build/gen_userspace_kconfig.py` | LOGIND.ELF (userspace/services/logind) |
| `USERSPACE_LXHELLO` | `tools/build/gen_userspace_kconfig.py` | LXHELLO.ELF (userspace/tests/lxhello) |
| `USERSPACE_LXTHR` | `tools/build/gen_userspace_kconfig.py` | LXTHR.ELF (userspace/tests/lxthreads) |
| `USERSPACE_MALLOCBE` | `tools/build/gen_userspace_kconfig.py` | MALLOCBE.ELF (userspace/bench/mallocbench) |
| `USERSPACE_MCPD` | `tools/build/gen_userspace_kconfig.py` | MCPD.ELF (userspace/services/mcpd) |
| `USERSPACE_MEMPRESS` | `tools/build/gen_userspace_kconfig.py` | MEMPRESS.ELF (userspace/tests/mempress) |
| `USERSPACE_MLSRV` | `tools/build/gen_userspace_kconfig.py` | MLSRV.ELF (userspace/services/infsrv) |
| `USERSPACE_NAMESD` | `tools/build/gen_userspace_kconfig.py` | NAMESD.ELF (userspace/services/namesd) |
| `USERSPACE_NTEST` | `tools/build/gen_userspace_kconfig.py` | NTEST.ELF (userspace/tests/ntest) |
| `USERSPACE_NTFILES` | `tools/build/gen_userspace_kconfig.py` | NTFILES.ELF (userspace/tests/ntest) |
| `USERSPACE_NTPD` | `tools/build/gen_userspace_kconfig.py` | NTPD.ELF (userspace/services/ntpd) |
| `USERSPACE_OTA` | `tools/build/gen_userspace_kconfig.py` | OTA.ELF (userspace/services/famtools) |
| `USERSPACE_PKGD` | `tools/build/gen_userspace_kconfig.py` | PKGD.ELF (userspace/services/pkgd) |
| `USERSPACE_POWER` | `tools/build/gen_userspace_kconfig.py` | POWER.ELF (userspace/services/power) |
| `USERSPACE_PRESSD` | `tools/build/gen_userspace_kconfig.py` | PRESSD.ELF (userspace/services/pressd) |
| `USERSPACE_PTPD` | `tools/build/gen_userspace_kconfig.py` | PTPD.ELF (userspace/services/ptpd) |
| `USERSPACE_PWD` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_REFLEX` | `tools/build/gen_userspace_kconfig.py` | REFLEX.ELF (userspace/services/reflex) |
| `USERSPACE_RG` | `third_party/ports/Kconfig` | RG.ELF: ripgrep 15.2.0 (third_party/ports/ripgrep) |
| `USERSPACE_RNGDRV` | `tools/build/gen_userspace_kconfig.py` | RNGDRV.ELF (userspace/drivers/rng_drv) |
| `USERSPACE_RPCQUIC` | `tools/build/gen_userspace_kconfig.py` | RPCQUIC.ELF (userspace/services/rpcquic) |
| `USERSPACE_RPCSRV` | `tools/build/gen_userspace_kconfig.py` | RPCSRV.ELF (userspace/services/rpcsrv) |
| `USERSPACE_RTCDRV` | `tools/build/gen_userspace_kconfig.py` | RTCDRV.ELF (userspace/drivers/rtc_drv) |
| `USERSPACE_SDKDIR` | `tools/build/gen_userspace_kconfig.py` | (no prompt — internal/derived) |
| `USERSPACE_SDKTEST` | `tools/build/gen_userspace_kconfig.py` | SDKTEST.ELF (userspace/tests/sdktest) |
| `USERSPACE_SH` | `tools/build/gen_userspace_kconfig.py` | SH.ELF (userspace/services/sh) |
| `USERSPACE_SSHD` | `tools/build/gen_userspace_kconfig.py` | SSHD.ELF (userspace/services/sshd) |
| `USERSPACE_STRESS` | `tools/build/gen_userspace_kconfig.py` | STRESS.ELF (userspace/tests/stress) |
| `USERSPACE_SYSTEST` | `tools/build/gen_userspace_kconfig.py` | SYSTEST.ELF (userspace/tests/syscall_test) |
| `USERSPACE_TERMD` | `tools/build/gen_userspace_kconfig.py` | TERMD.ELF (userspace/services/termd) |
| `USERSPACE_TOOLBOX` | `tools/build/gen_userspace_kconfig.py` | TOOLBOX.ELF (userspace/services/toolbox) |
| `USERSPACE_TRACECTL` | `tools/build/gen_userspace_kconfig.py` | TRACECTL.ELF (userspace/services/tracectl) |
| `USERSPACE_TRUE` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_UHELLO` | `tools/build/gen_userspace_kconfig.py` | UHELLO.ELF (userspace/tests/uhello) |
| `USERSPACE_UUTILS` | `third_party/ports/Kconfig` | (no prompt — internal/derived) |
| `USERSPACE_VMMD` | `tools/build/gen_userspace_kconfig.py` | VMMD.ELF (userspace/services/vmmd) |
| `USERSPACE_VSBENCH` | `tools/build/gen_userspace_kconfig.py` | VSBENCH.ELF (userspace/bench/vsbench) |
| `USERSPACE_VSSRV` | `tools/build/gen_userspace_kconfig.py` | VSSRV.ELF (userspace/bench/vssrv) |
| `USERSPACE_WHY` | `tools/build/gen_userspace_kconfig.py` | WHY.ELF (userspace/services/why) |
| `USERSPACE_ZENOHD` | `tools/build/gen_userspace_kconfig.py` | ZENOHD.ELF (userspace/services/zenohd) |
| `USER_ALLOC_BLOCK_KB` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: size-class block, KiB |
| `USER_ALLOC_MAX_MAPS` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: live mappings (blocks + large allocations) |
| `USER_ALLOC_POISON_FREED` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: poison freed chunks and check the poison |
| `USER_ALLOC_QUARANTINE_KB` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: quarantine of freed small chunks, KiB (0 = off) |
| `USER_ALLOC_QUARANTINE_SLOTS` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: quarantine entries |
| `USER_ALLOC_RANDOMIZE` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: randomize chunk placement |
| `USER_ALLOC_SEED_REQUIRED` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: fault when no kernel entropy is available |
| `USER_ALLOC_THREAD_CACHE_KB` | `config/kernel/Kconfig.hardening` | Ring-3 allocator: per-thread cache ceiling, KiB (0 = off) |
| `USER_ASLR_2MIB` | `config/kernel/Kconfig.hardening` | 2mib: a random number of 2 MiB steps |
| `USER_ASLR_NEVER` | `config/kernel/Kconfig.hardening` | n: images run at their linked address |
| `USER_ASLR_PAGE` | `config/kernel/Kconfig.hardening` | page: a random number of pages |
| `USER_LTO_DRIVERS_HOT_OFF` | `config/axes/Kconfig.build` | Hot drivers: off |
| `USER_LTO_DRIVERS_HOT_THIN` | `config/axes/Kconfig.build` | Hot drivers: thin |
| `USER_LTO_HMI_OFF` | `config/axes/Kconfig.build` | HMI: off |
| `USER_LTO_HMI_THIN` | `config/axes/Kconfig.build` | HMI: thin |
| `USER_LTO_NET_STACK_OFF` | `config/axes/Kconfig.build` | Network stack: off |
| `USER_LTO_NET_STACK_THIN` | `config/axes/Kconfig.build` | Network stack: thin |
| `USER_LTO_OTHER_OFF` | `config/axes/Kconfig.build` | Other programs: off |
| `USER_LTO_OTHER_THIN` | `config/axes/Kconfig.build` | Other programs: thin |
| `USER_STACK_MAX_KB` | `config/limits/Kconfig.limits` | Largest user stack an image may ask for (KiB) |
| `USER_STACK_SIZE_KB` | `config/limits/Kconfig.limits` | Default user-task stack size (KiB) |
| `USE_ATTENDED` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_AUTOMOTIVE` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_BY_DEMAND` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_DESKTOP` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_GATEWAY` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_GENERIC` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_INDUSTRIAL` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_IOT_HMI` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_MACHINE` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_ROBOT` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_SERVER` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `USE_WEARABLE` | `config/axes/Kconfig.use` | (no prompt — internal/derived) |
| `UUTILS_EACH` | `third_party/ports/Kconfig` | One image per command |
| `UUTILS_INSTANCES` | `config/limits/Kconfig.limits` | Live CAT.ELF (or UUTILS.ELF) processes the shell can run at once |
| `UUTILS_ONE` | `third_party/ports/Kconfig` | One image for all |
| `UUTILS_TEXT_INSTANCES` | `config/limits/Kconfig.limits` | Live processes of each command from uutils that opens no file |
| `UUTILS_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | Commands from uutils: option parser and buffers (4 KiB working pages) |
| `VDSO_FORCE_SYSCALL` | `config/axes/Kconfig.build` | Gate kernel: the vDSO clock is never readable from user mode |
| `VFS_MAX_FILES` | `config/limits/Kconfig.limits` | Maximum open files (VFS inode pool) |
| `VFS_MAX_MOUNTS` | `config/limits/Kconfig.limits` | Maximum mounted filesystems |
| `VIRTIO_BLK_INFLIGHT` | `config/limits/Kconfig.limits` | virtio-blk requests in flight at once (1-32) |
| `VIRTIO_BLK_IRQ_SLICE_US` | `crates/drivers/block/Kconfig.storage` | virtio-blk: longest sleep of a waiter between completion checks (us) |
| `VIRTIO_BLK_QUEUES` | `config/limits/Kconfig.limits` | virtio-blk request queues used (1-4) |
| `VIRTIO_BLK_SLOT_KB` | `config/limits/Kconfig.limits` | virtio-blk bounce buffer per in-flight slot (KiB; one request's largest transfer) |
| `VIRTIO_QUEUE_SIZE` | `config/limits/Kconfig.limits` | Entries of a virtio queue whose driver has no size of its own |
| `VIRT_HOSTED` | `config/axes/Kconfig.virt` | Hosted (guests run beside the kernel) |
| `VIRT_NONE` | `config/axes/Kconfig.virt` | None |
| `VIRT_SPLIT` | `config/axes/Kconfig.virt` | Split (a resident monitor under the kernel) |
| `VIRT_STATIC` | `config/axes/Kconfig.virt` | Static partitioning (pinned guests, fixed at build time) |
| `WAIT_SLICE_US` | `crates/core/sched/Kconfig.sched` | Bounded sleeps: longest sleep without a wake (us) |
| `WAKE_REDARK_IDLE_MS` | `config/arch/Kconfig.platform` | System suspend: idle time before a partial wake goes back down (ms) |
| `WAKE_RING_ENTRIES` | `crates/core/trace/Kconfig.trace` | Wake attribution: wakes the last-wake ring holds (power of two, 0 = off) |
| `WAKE_RING_SAMPLE_LOG2` | `crates/core/trace/Kconfig.trace` | Wake attribution: log one wake in 2^N of those tasks make (0 = all) |
| `WARRANT_DEPTH_MAX` | `config/limits/Kconfig.limits` | Warrant tree: longest derivation chain below a root capability |
| `WCET` | `crates/core/trace/Kconfig.trace` | Per-function WCET telemetry (#\[wcet\] sites) |
| `WCET_MAX_POINTS` | `config/limits/Kconfig.limits` | Maximum WCET measurement points (fixed + per-function) |
| `WDT_BCM2835_PM` | `crates/drivers/wdt/Kconfig.wdt` | Raspberry Pi PM block: hardware watchdog, reboot and power-off (BCM2835/6/7) |
| `WDT_BCM2835_PM_ARM` | `crates/drivers/wdt/Kconfig.wdt` | Raspberry Pi PM block: arm it as the hardware watchdog |
| `WDT_I6300ESB` | `crates/drivers/wdt/Kconfig.wdt` | Intel 6300ESB watchdog (PCI), QEMU's '-device i6300esb' |
| `WDT_ITCO` | `crates/drivers/wdt/Kconfig.wdt` | Intel ICH9 iTCO watchdog (LPC bridge), QEMU q35's |
| `WDT_JH7110_CLK_HZ` | `crates/drivers/wdt/Kconfig.wdt-jh7110` | JH7110 watchdog: rate of its core clock (Hz) |
| `WDT_PASS_MS` | `kernel/src/tasks/Kconfig.tasks` | System watchdog: pass period (ms) |
| `WDT_SBSA` | `crates/drivers/wdt/Kconfig.wdt` | Arm SBSA Generic Watchdog |
| `WDT_SP5100_TCO` | `crates/drivers/wdt/Kconfig.wdt` | AMD FCH watchdog (SP5100 TCO) on Zen chipsets |
| `WHY_WORK_BLOCKS` | `crates/core/topology/Kconfig.topology` | Allocator blocks for WHY.ELF |
| `X86_64_LEVEL_V1` | `config/arch/Kconfig.isa-x86_64` | x86-64 (v1: SSE2) |
| `X86_64_LEVEL_V2` | `config/arch/Kconfig.isa-x86_64` | x86-64-v2 (SSE4.2, POPCNT, CMPXCHG16B) |
| `X86_64_LEVEL_V3` | `config/arch/Kconfig.isa-x86_64` | x86-64-v3 (AVX, AVX2, BMI1/2, F16C, FMA, LZCNT, MOVBE, XSAVE) |
| `X86_64_LEVEL_V4` | `config/arch/Kconfig.isa-x86_64` | x86-64-v4 (+ AVX-512 F, BW, CD, DQ, VL) |
| `X86_ACPI_PCI_CONFIG` | `config/arch/Kconfig.isa-x86_64` | AML reads the chipset bridges' PCI configuration |
| `X86_ACPI_SERVICE` | `config/arch/Kconfig.isa-x86_64` | AML for a ring-3 ACPI service |
| `X86_ADX_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_ADX_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_ADX_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AES_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AES_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AES_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AP_INIT_DELAY_US` | `config/arch/Kconfig.platform` | Wait after INIT before the first STARTUP IPI (us) |
| `X86_AP_PROTECTION_REQUIRED` | `config/arch/Kconfig.isa-x86_64` | Keep a CPU offline when a protection register differs from the boot CPU's |
| `X86_AP_SIPI_DELAY_US` | `config/arch/Kconfig.platform` | Wait after each STARTUP IPI (us) |
| `X86_AP_START_TIMEOUT_MS` | `config/arch/Kconfig.platform` | Wait for a secondary CPU to acknowledge its start (ms) |
| `X86_AP_TRAMPOLINE_PA` | `config/arch/Kconfig.platform` | AP real-mode trampoline page (0 = choose) |
| `X86_AVX2_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX2_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX2_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AVX512BW_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX512BW_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX512BW_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AVX512CD_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX512CD_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX512CD_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AVX512DQ_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX512DQ_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX512DQ_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AVX512F_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX512F_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX512F_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AVX512VL_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX512VL_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX512VL_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_AVX_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_AVX_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_AVX_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_BMI1_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_BMI1_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_BMI1_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_BMI2_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_BMI2_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_BMI2_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_BOOT_EFI` | `config/arch/Kconfig.platform` | UEFI x64 (AzOS EFI application) |
| `X86_BOOT_LIMINE` | `config/arch/Kconfig.platform` | Limine boot protocol (a PC: UEFI or BIOS through Limine) |
| `X86_BOOT_PVH` | `config/arch/Kconfig.platform` | PVH (QEMU microvm -kernel, Xen PVH) |
| `X86_CET_IBT_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_CET_IBT_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_CET_IBT_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_CET_SHSTK_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_CET_SHSTK_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_CET_SHSTK_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_CET_USER_IBT` | `config/arch/Kconfig.isa-x86_64` | CET indirect-branch tracking in programs |
| `X86_CET_USER_SHSTK` | `config/arch/Kconfig.isa-x86_64` | CET shadow stack in programs |
| `X86_CMDLINE_MAX` | `config/arch/Kconfig.platform` | Kernel command-line bytes kept from the PVH start_info |
| `X86_CPPC_CAPACITY` | `config/arch/Kconfig.isa-x86_64` | Core capacity from the firmware's performance levels (AMD CPPC, Intel HWP) |
| `X86_EFI_CORRUPT_MAP_CANARY` | `config/arch/Kconfig.platform` | Gate canary: truncate the EFI memory map |
| `X86_FMA_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_FMA_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_FMA_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_FSGSBASE_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_FSGSBASE_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_FSGSBASE_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_GBPAGES_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_GBPAGES_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_GBPAGES_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_HPET` | `config/arch/Kconfig.platform` | Calibrate the TSC against the HPET |
| `X86_IBPB_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_IBPB_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_IBPB_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_IMAGE_MAX_MIB` | `config/arch/Kconfig.platform` | Largest kernel image the boot maps (MiB) |
| `X86_INTR_REMAP_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_INTR_REMAP_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: warn when offered and not enabled |
| `X86_INTR_REMAP_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: refuse to boot when an IOMMU is present and remapping is not enabled |
| `X86_INVARIANT_TSC_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_INVARIANT_TSC_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_INVARIANT_TSC_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_INVLPGB_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_INVLPGB_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_INVLPGB_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_INVPCID_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_INVPCID_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_INVPCID_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_IOAPIC_FALLBACK_BASE` | `config/arch/Kconfig.platform` | IOAPIC MMIO base when there is no MADT |
| `X86_IOMMU_REQUIRED` | `config/arch/Kconfig.isa-x86_64` | Refuse to boot with no IOMMU (no DMAR unit and no AMD-Vi unit) |
| `X86_IOPORT_BITMAP_PORTS` | `config/arch/Kconfig.isa` | Ring-3 port I/O: ports the TSS I/O permission bitmap covers (0: none) |
| `X86_IOPORT_RANGES` | `config/arch/Kconfig.isa` | Ring-3 port I/O: port ranges one thread can have open |
| `X86_IRQ_VECTOR_BASE` | `config/arch/Kconfig.platform` | IDT vector of GSI 0 (IOAPIC device lines) |
| `X86_ISOLATE_KERNEL_ALWAYS` | `config/axes/Kconfig.security` | always: on every CPU |
| `X86_ISOLATE_KERNEL_AUTO` | `config/axes/Kconfig.security` | auto: on the CPUs that need it |
| `X86_ISOLATE_KERNEL_NEVER` | `config/axes/Kconfig.security` | n: the kernel stays mapped |
| `X86_IST_STACK_SIZE_KB` | `config/arch/Kconfig.isa-x86_64` | IST stack for #DF, NMI, #MC (two) and #DB, each (KiB) |
| `X86_KERNEL_GLOBAL_PAGES` | `config/arch/Kconfig.isa-x86_64` | Global (G) kernel leaves |
| `X86_L1D_FLUSH_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_L1D_FLUSH_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_L1D_FLUSH_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_LA57_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_LA57_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_LA57_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_LAPIC_TIMER_DIVIDE` | `config/arch/Kconfig.platform` | LAPIC timer divide (one-shot fallback) |
| `X86_MCA` | `config/arch/Kconfig.isa-x86_64` | Machine-check banks: correct, retire and recover from memory errors |
| `X86_MCA_CMCI` | `config/arch/Kconfig.isa-x86_64` | Corrected errors interrupt (CMCI) |
| `X86_MCA_CMCI_PER_S` | `config/arch/Kconfig.isa-x86_64` | Corrected-error interrupts one CPU takes in a second |
| `X86_MCA_MEET_US` | `config/arch/Kconfig.isa-x86_64` | How long the CPUs wait for each other in a machine check (us) |
| `X86_MCA_POLL_MS` | `config/arch/Kconfig.isa-x86_64` | Sweep of the banks for errors nobody announced (ms, 0: never) |
| `X86_MCA_RECOVERY` | `config/arch/Kconfig.isa-x86_64` | A machine check in a program ends that program only |
| `X86_MIT_BHI_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_BHI_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_BHI_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_GDS_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_GDS_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_GDS_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_L1TF_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_L1TF_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_L1TF_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_MDS_TAA_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_MDS_TAA_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_MDS_TAA_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_MELTDOWN_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_MELTDOWN_PROBE` | `config/axes/Kconfig.security` | probe: isolate the kernel when the CPU is affected (X86_ISOLATE_KERNEL) |
| `X86_MIT_MELTDOWN_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU |
| `X86_MIT_RETBLEED_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_RETBLEED_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_RETBLEED_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_RFDS_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_RFDS_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_RFDS_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_SPECTRE_V2_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_SPECTRE_V2_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_SPECTRE_V2_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_SRSO_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_SRSO_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_SRSO_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MIT_ZENBLEED_NEVER` | `config/axes/Kconfig.security` | n: do not look at it, do nothing |
| `X86_MIT_ZENBLEED_PROBE` | `config/axes/Kconfig.security` | probe: mitigate when the CPU is affected, say so when the tree cannot |
| `X86_MIT_ZENBLEED_REQUIRE` | `config/axes/Kconfig.security` | require: refuse to boot on an affected CPU the tree cannot mitigate |
| `X86_MOVBE_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_MOVBE_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_MOVBE_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_MSI_VECTORS` | `config/arch/Kconfig.platform` | IDT vectors reserved for PCI MSI and MSI-X |
| `X86_PCID_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_PCID_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_PCID_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_PCI_ECAM_BASE` | `config/arch/Kconfig.platform` | PCI ECAM base when the firmware has no MCFG (0: use ports 0xCF8/0xCFC) |
| `X86_PCI_MEM32_BASE` | `config/arch/Kconfig.platform` | PCI 32-bit memory window: first address (BAR assignment) |
| `X86_PCI_MEM32_SIZE` | `config/arch/Kconfig.platform` | PCI 32-bit memory window: size |
| `X86_PCLMULQDQ_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_PCLMULQDQ_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_PCLMULQDQ_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_PKS_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_PKS_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_PKS_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_PKU_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_PKU_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_PKU_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_PMTIMER` | `config/arch/Kconfig.platform` | Calibrate the TSC against the ACPI PM timer when there is no HPET |
| `X86_PMU_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_PMU_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_PMU_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_POPCNT_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_POPCNT_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_POPCNT_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_POWER_KEY` | `config/arch/Kconfig.isa-x86_64` | ACPI power button |
| `X86_PV_CLOCK` | `config/arch/Kconfig.platform` | Take the TSC's rate from the hypervisor's clock page (KVM, Hyper-V) |
| `X86_PV_TLB_FLUSH` | `config/arch/Kconfig.platform` | Leave a shootdown to KVM for a virtual CPU that is not running |
| `X86_QEMU_DEBUG_EXIT` | `config/axes/Kconfig.build` | Power-off and reset leave QEMU through isa-debug-exit (x86_64) |
| `X86_RDRAND_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_RDRAND_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_RDRAND_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_RDSEED_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_RDSEED_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_RDSEED_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_RDT_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_RDT_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_RDT_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SHADOW_STACK_KB` | `config/arch/Kconfig.isa-x86_64` | Shadow stack of each thread (KiB) |
| `X86_SHA_NI_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_SHA_NI_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_SHA_NI_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SMAP_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_SMAP_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_SMAP_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SMEP_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_SMEP_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_SMEP_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SPLIT_LOCK_KERNEL_PANIC` | `config/arch/Kconfig.isa-x86_64` | x86_64: a split lock in the kernel panics (development) instead of warning |
| `X86_SPLIT_LOCK_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_SPLIT_LOCK_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_SPLIT_LOCK_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SSE4_2_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_SSE4_2_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_SSE4_2_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SVM_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_SVM_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_SVM_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_SYSRET` | `config/arch/Kconfig.isa-x86_64` | Return from system calls with sysretq |
| `X86_TLB_ACK_TIMEOUT_MS` | `config/arch/Kconfig.platform` | Longest wait for a CPU to answer a TLB shootdown (ms) |
| `X86_TSC_CALIBRATE_MS` | `config/arch/Kconfig.platform` | TSC (and LAPIC timer) calibration window (ms) |
| `X86_TSC_CLOCK_ALWAYS` | `config/arch/Kconfig.platform` | always: the TSC is the clock, invariant or not (Linux) |
| `X86_TSC_CLOCK_INVARIANT` | `config/arch/Kconfig.platform` | invariant: only an invariant TSC is the clock |
| `X86_TSC_DEADLINE_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_TSC_DEADLINE_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_TSC_DEADLINE_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_TSC_FREQ_CPUID` | `config/arch/Kconfig.platform` | Trust the TSC rate CPUID reports (leaf 15H, hypervisor leaf) |
| `X86_TSC_WATCHDOG` | `config/arch/Kconfig.platform` | Watch the TSC against the HPET or the ACPI PM timer |
| `X86_TSC_WATCHDOG_MS` | `config/arch/Kconfig.platform` | TSC watchdog interval (ms) |
| `X86_TSC_WATCHDOG_PPM` | `config/arch/Kconfig.platform` | TSC watchdog bound (ppm) |
| `X86_TSC_WATCHDOG_PRIORITY` | `config/arch/Kconfig.platform` | TSC watchdog task priority (outside the RT band: 12..30) |
| `X86_UCODE_LOAD` | `config/axes/Kconfig.security` | Load CPU microcode at boot from a signed boot module |
| `X86_UMIP_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_UMIP_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_UMIP_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_UMWAIT_C02` | `crates/core/sync/Kconfig.sync` | x86_64: UMWAIT may enter C0.2 (deeper, slower wake) |
| `X86_UMWAIT_TSC_TICKS` | `crates/core/sync/Kconfig.sync` | x86_64: UMWAIT deadline (TSC ticks) |
| `X86_USER_HIGH_AREA` | `config/arch/Kconfig.isa-x86_64` | User mappings above 4 GiB |
| `X86_VIRTIO_MMIO_BASE` | `config/arch/Kconfig.platform` | First virtio-mmio transport (QEMU microvm) |
| `X86_VIRTIO_MMIO_MAX` | `config/arch/Kconfig.platform` | virtio-mmio transports kept and scanned |
| `X86_VIRTIO_MMIO_STRIDE` | `config/arch/Kconfig.platform` | virtio-mmio transport stride |
| `X86_VMX_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_VMX_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_VMX_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_WAITPKG_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_WAITPKG_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_WAITPKG_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_X2APIC_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_X2APIC_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_X2APIC_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_XSAVEOPT_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_XSAVEOPT_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_XSAVEOPT_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_XSAVES_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_XSAVES_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_XSAVES_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `X86_XSAVE_AREA_BYTES` | `config/arch/Kconfig.isa-x86_64` | Per-task FP/SIMD save area (bytes, a multiple of 64) |
| `X86_XSAVE_NEVER` | `config/arch/Kconfig.isa-x86_64` | n: never use it |
| `X86_XSAVE_PROBE` | `config/arch/Kconfig.isa-x86_64` | probe: use it when the boot finds it, fall back otherwise |
| `X86_XSAVE_REQUIRE` | `config/arch/Kconfig.isa-x86_64` | require: baseline; refuse to boot without it |
| `ZENOHD_WORK_PAGES` | `crates/core/topology/Kconfig.topology` | ZENOHD.ELF codec heap and link buffers (4 KiB working pages) |
| `ZENOH_DECISIONS_KEY` | `userspace/services/zenohd/Kconfig.zenoh` | Key expression the Decisions ops are served under as queryables (empty: none) |
| `ZENOH_DECISION_TOPIC` | `userspace/services/zenohd/Kconfig.zenoh` | Key prefix the kernel's decision records are published under (empty: none) |
| `ZENOH_GW` | `userspace/services/zenohd/Kconfig.zenoh` | Zenoh gateway (ZENOHD.ELF): the decision records as topics, the Decisions ops as queryables |
| `ZENOH_LEASE_MS` | `userspace/services/zenohd/Kconfig.zenoh` | Silence from the router after which the session is dropped (ms) |
| `ZENOH_QUERY_RATE` | `userspace/services/zenohd/Kconfig.zenoh` | Queries served per second, at most |
| `ZENOH_QUERY_TIMEOUT_MS` | `userspace/services/zenohd/Kconfig.zenoh` | Longest life of the warrant a query gets (ms) |
| `ZENOH_ROUTER_ADDR` | `userspace/services/zenohd/Kconfig.zenoh` | IPv4 address of the Zenoh router (dotted quad) |
| `ZENOH_ROUTER_NODE` | `userspace/services/zenohd/Kconfig.zenoh` | Peer node ID in the signed topology (0 disables the link) |
| `ZENOH_ROUTER_PORT` | `userspace/services/zenohd/Kconfig.zenoh` | TCP port of the Zenoh router |
