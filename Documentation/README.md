# AzOS documentation

This directory documents the code in this repository. Start with the overview,
then follow the structure page to the part you need. [../ARCHITECTURE.md](../ARCHITECTURE.md)
is a one-file map that links into the pages below.

## Start here

| Document | What it covers |
|---|---|
| [overview.md](overview.md) | What AzOS is and the design principles visible in the code. |
| [structure.md](structure.md) | Every top-level directory and crate, the per-ISA layout, the userspace layout. |
| [licensing.md](licensing.md) | The dual licence, third-party material and the admission rules for model weights. |

## Core concepts

| Document | What it covers |
|---|---|
| [capabilities.md](capabilities.md) | Handles, kinds, rights, derive, move and revoke; the warrant tree. |
| [effects.md](effects.md) | The authority over irreversible effects: e-stop, effect gate, safe state, records. |
| [abi.md](abi.md) | The native syscall table, `SYS_INVOKE`, register conventions, shared structures. |
| [ipc.md](ipc.md) | Endpoints, the fast call, message descriptors, ports, memory objects, rings. |
| [idl.md](idl.md) | The interface definition language and the stubs it generates. |

## Kernel subsystems

| Document | What it covers |
|---|---|
| [scheduler.md](scheduler.md) | Dispatch classes, EEVDF, EDF with CBS, admission, wake placement, priority donation and the wait graph, balancing, core scheduling, tickless CPUs. |
| [time.md](time.md) | The counter per ISA, timer programming, clocks, the vDSO clock, SNTP and PTP, deadlines. |
| [energy.md](energy.md) | Utilisation tracking, the energy model, governors, idle states, thermal, runtime power, hotplug, suspend, battery. |
| [memory.md](memory.md) | Frames, memory objects, the page cache and mmap, the kernel heap, W^X, reclaim, page markers, TLB invalidation. |
| [storage.md](storage.md) | The VFS, file systems, caches, block devices, the volume format. |
| [network.md](network.md) | The network stack, link layers and ring-3 protocol libraries. |

## Hardware and drivers

| Document | What it covers |
|---|---|
| [accelerators.md](accelerators.md) | The accelerator contract: classes, job rings, admission, isolation, backends. |
| [hal.md](hal.md) | The arch trait surface, the facade, the ISA extension model, the per-ISA layout and the generic trap layer. |
| [drivers.md](drivers.md) | The driver framework, the two placements, the driver crates. |
| [audio.md](audio.md) | The audio contract: the playback server, the capture lease, the kernel capture ring and its states. |
| [hmi.md](hmi.md) | What every profile shares for keys, focus, input events and screen surfaces. |
| [contracts/devhost.md](contracts/devhost.md) | The device-host contract: what the kernel side that hosts a driver provides, `DeviceHost`, and what the boundary costs. |
| [contracts/image-placement.md](contracts/image-placement.md) | Where a native image is placed: the per-spawn distance, the places an image has, how the kernel relocates it and what stays fixed. |
| [contracts/image-relro.md](contracts/image-relro.md) | Full RELRO of a native image: the header the loader accepts, the range it seals and what stays with the program. |
| [contracts/pressure-service.md](contracts/pressure-service.md) | The pressure service: its topology row, the reserve it holds, the rows it may end and the order it asks and ends in. |
| [contracts/topology.md](contracts/topology.md) | The topology contract: the order the boot admits a signed topology in and the rules no topology may break, what an exec reads and hashes by case, how components start, and what the loader refuses. |

## Compatibility, virtualization and updates

| Document | What it covers |
|---|---|
| [linux.md](linux.md) | The Linux ABI personality and the Linux driver layer. |
| [linux-syscalls.md](linux-syscalls.md) | The Linux calls the personality answers, generated from its table. |
| [lx-limits.md](lx-limits.md) | What the Linux leaf-driver layer may grow into, its ceilings and when a driver leaves it. |
| [virtualization.md](virtualization.md) | The hypervisor core and the ring-3 monitor. |
| [image-budgets.md](image-budgets.md) | What each built-in program's image takes of its memory budget, per ISA. |
| [update.md](update.md) | Whole-system updates, the package design and livepatch. |
| [packages.md](packages.md) | The package metadata format reservations: version, canonical writing and refused fields. |
| [topology.md](topology.md) | The topology format reservations: header, sections, keys and the DTB source. |
| [security.md](security.md) | Filters, signatures, memory protections and mitigations. |
| [attack-classes.md](attack-classes.md) | Every known attack class, the control that answers it, its test and its hot-path cost. |
| [observability.md](observability.md) | Tracing, introspection, decision records, crash records, in-kernel tests. |
| [privacy.md](privacy.md) | What personal data the system keeps, where, for how long, who reads it and how it is forgotten. |
| [debugging.md](debugging.md) | gdb and lldb on QEMU, the `az-*` kernel commands, panic and hang workflow. |

## Building software for AzOS

| Document | What it covers |
|---|---|
| [sdk.md](sdk.md) | The native `std` SDK and its targets. |
| [services.md](services.md) | The ring-3 services and libraries. |
| [config.md](config.md) | Kconfig, presets, defconfigs and the runtime configuration store. |
| [os-feature-matrix.md](os-feature-matrix.md) | Every Kconfig switch and choice with its value in each defconfig; generated. |
| [domain-matrix.md](domain-matrix.md) | Which Kconfig options are available, and on by default, in each domain (preset); generated. |
| [building.md](building.md) | The build system, outputs, images and checks. |
| [vsbench.md](vsbench.md) | The comparison against Linux on the same ring-3 work: its rules, columns and lanes, and the readings it refuses. |
| [api-reference.md](api-reference.md) | Where each public API is defined. |

## Design notes

Each note describes one mechanism in depth: what it is, the invariants it keeps
and its limits. Authors start from the two templates.

| Document | What it covers |
|---|---|
| [design/TEMPLATE.md](design/TEMPLATE.md) | Template for a design note. |
| [design/TEMPLATE-experiment.md](design/TEMPLATE-experiment.md) | Template for an experiment note. |
| [design/capability-model.md](design/capability-model.md) | The capability model: tables, rights, derivation and revocation. |
| [design/action-manifest.md](design/action-manifest.md) | Draft: the action manifest and its core types. |
| [design/durable-record-integrity.md](design/durable-record-integrity.md) | Proposal: chaining the flight recorder's files and the journal under the seclog anchor. |
| [design/user-shell.md](design/user-shell.md) | The ring-3 shell and how a command gets the authority of its topology row. |
| [design/actuation-freshness.md](design/actuation-freshness.md) | How a command's age is bounded before it reaches an actuator. |
| [design/static-topology.md](design/static-topology.md) | The signed declarative topology: classes, task rows, budgets and grants. |
| [design/key-rotation.md](design/key-rotation.md) | The update key set: records signed by the root key, the key epoch floor, revocation and the chain's two mirrors. |
| [design/supply-chain-tools.md](design/supply-chain-tools.md) | The local tools that answer what the build consumes and whether it repeats. |
| [design/safety-coding-standard.md](design/safety-coding-standard.md) | Rules SC-1 to SC-10 for the safety and control path. |
| [design/safety-core.md](design/safety-core.md) | The safety core: its boundary, requirement trace, fault-injection evidence and change rule. |
| [design/safety-core-matrix.md](design/safety-core-matrix.md) | Generated requirement to code to test matrix of the safety core. |
| [design/energy-aware-scheduling.md](design/energy-aware-scheduling.md) | Wake placement, frequency and idle depth under the energy model. |
| [design/turn-budget-and-placement.md](design/turn-budget-and-placement.md) | Draft: one budget per call turn, and where admission places a reservation. |
| [design/absolute-sleep.md](design/absolute-sleep.md) | `SYS_SLEEP_UNTIL` and drift-free periodic wakeups. |
| [design/time-grant.md](design/time-grant.md) | A Domain's clock as a grant: shared, offset and recorded classes, the time page, the clock handle and the evidence of a step. |
| [design/effect-leases.md](design/effect-leases.md) | Effect leases: a non-Safe effect that falls back to a Safe op when its holder stops renewing. |
| [design/proofs.md](design/proofs.md) | The machine-checked proofs of the safety path (Kani): what is proved, the bound, the assumptions. |
| [design/rederivable-decisions.md](design/rederivable-decisions.md) | Replaying the decision log on the host, and the slack of a refusal. |
| [design/trap-and-switch-cost.md](design/trap-and-switch-cost.md) | The cost of traps and address-space switches and how it is kept small. |
| [design/overhead-index.md](design/overhead-index.md) | Proposal: what the system pays for a piece of work over the least it needs, one ratio per axis. |
| [design/page-size.md](design/page-size.md) | The base page per ISA and the larger-translation mechanisms. |
| [design/memory-objects.md](design/memory-objects.md) | Draft: the page index, the growing object table, block classes, SECRET objects and the hardware dirty bit of memory objects. |
| [design/az-modules.md](design/az-modules.md) | Native driver modules (`.az`): one driver source, placed linked, loaded in ring 3 or in the kernel; the signed format, the kit contract and the lifecycle. |
| [design/lx-driver-slices.md](design/lx-driver-slices.md) | Linux driver slices in ring 3: the module sources each needs and what running the ext4 module set in a ring-3 server requires. |
| [design/arch/aarch64-trap-return-windows.md](design/arch/aarch64-trap-return-windows.md) | Masking interrupts across the aarch64 trap return. |
| [design/forward-secret-link.md](design/forward-secret-link.md) | The forward-secret encrypted companion link. |
| [design/robot/degrade-levels.md](design/robot/degrade-levels.md) | The four graded degrade levels the companion can select. |
| [design/robot/drone-axes.md](design/robot/drone-axes.md) | How a drone's IMU, motors, propellers and sticks must be set up, and how to check it on the bench. |
| [design/robot/motor-envelope.md](design/robot/motor-envelope.md) | The gate between a motor command and the PWM hardware. |
| [design/robot/transactional-control-ticks.md](design/robot/transactional-control-ticks.md) | Surviving a recoverable fault inside the control loop. |
| [design/prior-art/linux-bsd.md](design/prior-art/linux-bsd.md) | Prior art: Linux and BSD kernel mechanisms. |
| [design/prior-art/capability-rust-os.md](design/prior-art/capability-rust-os.md) | Prior art: capability, microkernel and Rust operating systems. |
| [design/prior-art/harmony-fuchsia.md](design/prior-art/harmony-fuchsia.md) | Prior art: HongMeng and Fuchsia. |

## Conventions

- Each page names the files it describes in a `Source` line per section. Paths
  are relative to the repository root.
- Pages describe what is in the tree. Where a mechanism is optional, the page
  names the Kconfig symbol or cargo feature that selects it.
- Other documents in the repository: [../ARCHITECTURE.md](../ARCHITECTURE.md),
  [../sdk/README.md](../sdk/README.md), [../CONTRIBUTING.md](../CONTRIBUTING.md),
  [../SECURITY.md](../SECURITY.md).
