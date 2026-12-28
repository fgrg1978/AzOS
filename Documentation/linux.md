# Linux integration

Two separate mechanisms connect AzOS to Linux. They do not share code, and each has its own boundary.

| Path | What runs | Where | Licence boundary |
|---|---|---|---|
| [Linux personality](#path-1-the-linux-personality) | Unmodified static Linux user programs | In the kernel (translation table) or in a ring-3 runtime inside the program's own address space | None: the personality is AzOS code that implements Linux's syscall ABI |
| [Linux as a guest](#path-2-linux-as-a-guest-under-the-hypervisor) | A guest kernel in a virtual machine | Behind the hypervisor core, with device models in a ring-3 monitor | None: the guest is data in a memory object |

Related pages: [hal.md](hal.md) for the `Hypervisor` trait and the trap layer; [drivers.md](drivers.md) for the native drivers.

Path 1 compiles out: with `PERSONALITY_LINUX` and `PERSONALITY_FOREIGN` off, `make linux-off-proof` (gate rows `linux off proof`, one per ISA) builds the native microvm system and the same configuration with both on, and fails on any trace in the native one: a marked symbol or string, a Linux-layer Kconfig value, a volume file with a Linux name, an interpreter or a marked string, and a function that nothing native reaches in the native kernel and only personality code calls in the other (an inlined function counts as called, by the kernels' debug info). A verbatim licence text is no trace; the notice files of the volume list only the components it carries. An exception is a row of `tools/lint/linux_off_proof.tsv` with its owner and reason.

## Path 1: the Linux personality

A task whose signed topology row says `abi = "linux"` traps with Linux system call numbers. The personality answers them. It is selected per task by the row, never by the image: a row says it or the task is native, so no native task ever reaches the Linux table.

Source: `crates/core/syscall/src/linux.rs`, `crates/core/linux-abi/src/lib.rs`, `crates/core/topology/src/types.rs`, `config/axes/Kconfig.personality`.

### What a Linux row may hold

A row's `abi` names a personality (`azos_abi::personality::PersonalityId::KNOWN`: `native`, `linux`); a row naming one the build leaves out parses and is refused at spawn. A non-native row may hold only capabilities of kind `CapKind::Node` (`azos_topology::foreign_row_may_hold`); any other capability refuses the whole topology (`AdmissionError::ForeignRowHoldsHardware`). A Linux program reaches the machine only through files and sockets that native tasks serve. The in-kernel table's call numbers are the asm-generic table that riscv64 and aarch64 share (`azos_linux_abi::nr`); the table covers those two ISAs. x86_64 has the personality only in the ring-3 runtime, which translates Linux's x86-64 numbers and registers (`azos_linux_abi::x86_64`).

### Two hosts for the same personality

| | In-kernel translation | Ring-3 runtime |
|---|---|---|
| Kconfig | `PERSONALITY_LINUX` | `PERSONALITY_LINUX_RUNTIME` (requires `PERSONALITY_LINUX` and `PERSONALITY_FOREIGN`; not on a 16 KiB or 64 KiB aarch64 granule, not on the embedded profile) |
| Where Linux state lives | A small pool in the kernel keyed by thread id (descriptor table, working directory, signal state, umask) | In the program's own address space, in `userspace/lib/linux_rt` |
| What the kernel knows | The Linux syscall table (`crates/core/syscall/src/linux.rs`); the filter verdict `FilterVerdict::Personality` | The Linux `getrandom` number, the foreign entry and resume calls, and a per-thread mode bit |
| Cost per Linux call | One trap | One trap, plus one resume for reflected calls |

With `PERSONALITY_LINUX_RUNTIME` the kernel reflects Linux calls other than `getrandom` and the runtime keeps the process state.

**Linux getrandom (ABI 1.0-rc).** A signed Linux row can read the kernel generator with call 278 on riscv64 and aarch64, or 318 on x86_64. The dispatcher handles this call in both personality modes so a bad destination takes the checked kernel copy path. Each call returns up to 256 bytes. A fault after a writable page returns the count copied, and a fault on the first byte returns `-EFAULT`.

Flags are a Linux `unsigned int`. Unknown bits and `GRND_RANDOM | GRND_INSECURE` return `-EINVAL` before accessing the pool. Strict reads require a seed even for zero length. Linux waits for a seed unless `GRND_NONBLOCK` is set. AzOS returns `-EAGAIN` in both cases so a source-less boot cannot park a caller indefinitely. `GRND_INSECURE` permits weak bytes only with `ENTROPY_UNSEEDED_FAIL_CLOSED` off. A missing source returns `-EAGAIN` for every valid flag combination. After readiness checks, zero length returns zero without touching the pointer.

**The Linux vDSO.** `crates/core/linux-vdso/object` builds one shared object per ISA over `crates/core/linux-vdso`: a single read-execute segment (headers, dynamic tables and code) of at most one page, position independent, with no relocation, no needed library and no writable data. It exports one symbol, under the version node the C library of the ISA looks up: `__vdso_getrandom` under `LINUX_4.15` on riscv64 and `LINUX_2.6` on x86_64, `__kernel_getrandom` under `LINUX_2.6.39` on aarch64. It issues no trap: when it cannot serve a draw it returns `-ENOSYS` and the library calls `getrandom`. It reads the generator generation from the native data page at `VDSO_USER_BASE` (`VDSO_RNG_GEN_OFFSET`, `VDSO_RNG_FLAGS_OFFSET`), a fixed address in every process, so the object needs no mapping distance of its own. `make` builds it as a prerequisite of the image tables when `PERSONALITY_LINUX` is on and `tests/host/linux-vdso-tests/test_elf.py` checks each object as it is built. Every Linux process maps one sealed copy of the object read-execute at `LINUX_VDSO_BASE` (`azos_linux_abi::vdso`, the first page after the runtime's window, below the locked rows' region) and its auxiliary vector names the address in `AT_SYSINFO_EHDR`; the native data page it reads stays read-only at `VDSO_USER_BASE`. A process whose data page or object cannot be mapped gets no tag and its C library calls the syscall. The kernel seals the object once, at boot, after it has checked the shape the library maps (`object_pages`: one read-execute `PT_LOAD` at address 0 from file offset 0, one `PT_DYNAMIC`, no writable segment, at most 16 pages); with `PERSONALITY_LINUX` off nothing of this is built.

**In-kernel translation.** `scheduler::current_syscall_verdict` returns `FilterVerdict::Personality` for a Linux task (its per-CPU filter word is 0, set at context switch from `Task::abi`) and the syscall dispatch routes the call through the personality list (`crates/core/syscall/src/personality.rs`, a `match` generated by `azos_personality::personalities!`), whose Linux arm is `linux.rs`. With `PERSONALITY_LINUX` off the arm is not compiled. A call the Domain's pledge mask refuses answers `-EACCES`, the personality's encoding of `Denied`. In the generic syscall flow ([hal.md](hal.md#generic-trap-layer)) a Linux task's number has no foundational case, so its entry is counted in slot 0.

**Ring-3 runtime.** The foreign-ABI family is defined in `crates/core/abi/src/foreign.rs`. Its calls (`foreign_entry`, `foreign_fork`, `foreign_resume`, `futex_pi_name`, `futex_lock_pi_foreign_addr`, `futex_unlock_pi_foreign_addr`, `domain_child_cap`) are the crate `azos_lx_sys`'s (`userspace/lib/lx-sys`), which the runtime image and nothing else native links.

- `SYS_FOREIGN_ENTRY` registers the runtime's trap entry. `SYS_FOREIGN_RESUME(frame)` restores a register frame and returns to the foreign program.
- A registered thread is in one of two modes, a per-thread bit published through the same per-CPU filter word the native path already loads: *runtime* (a trap is a native system call, filtered by the image profile) and *foreign* (a trap is reflected to the entry). There is no address-range test and no selector byte.
- A trap taken in foreign mode is not executed. The kernel pushes a `ForeignFrame` (every register of the trapping thread; the program counter is the instruction after the trap) on the thread's own user stack, below the stack pointer and the ABI red zone, 16-byte aligned, switches to runtime mode, and enters the registered entry with the frame address in the first argument register and in the stack pointer. The runtime writes the result into the frame and calls `SYS_FOREIGN_RESUME`.
- Only the flag bits in `FLAGS_USER_MASK` come from a resumed frame, so a frame can change neither privilege level nor interrupt mask. Floating-point and vector state and the thread pointer are not in the frame; the runtime is built soft-float and must not touch them.
- A thread created by `SYS_FOREIGN_FORK` or `SYS_THREAD_CREATE` from a registered thread starts in runtime mode with the same entry. The Linux `execve` clears the registration.
- The runtime answers `ppoll`, and x86-64's `poll` (7), which the in-kernel table does not. Files, directories and the console are always ready (a console read is end of file); a pipe end reports bytes (read end), room (write end) and a gone peer (`POLLHUP`, `POLLERR`) from the pipe's shared ring, with no system call. With nothing ready the call sleeps in 1 ms steps (`POLL_TICK_NS`) up to its timeout, so a `poll` on a pipe a peer fills later is answered within a millisecond of it, not at once.
- The runtime answers `lseek` (`NODE_SEEK`), `mprotect` (`DOMAIN_MPROTECT`, which refuses `PROT_EXEC`), `futex` wait and wake (`SYS_FUTEX_WAIT/WAKE`, plain and `_BITSET` with the match-any mask) and `kill`/`tkill`/`tgkill`. A signal a process sends itself runs its handler on a frame the runtime writes (riscv64 and aarch64; the FP state is not saved in it); a signal to a child is a stop over `SYS_STOP` (`azos_linux_abi::stop`: `SIGKILL` forces, any other signal asks, its number in the reason's tag). PI futexes are the native PI operations on foreign names: the runtime names every thread by its Linux id (`FUTEX_OP_PI_NAME`), so the kernel boosts the thread the program's word names, among the process's threads only. Requeue futexes, a handler in another process and a signal from outside the process answer `-ENOSYS` or are not delivered. x86-64 does not translate these calls yet.
- The runtime also answers threads and `execve`. `clone` with the thread flags is `SYS_THREAD_CREATE` (the new thread's first instructions, in the image, store its id at `ptid`/`ctid` and resume the creator's registers with a 0 result on the new stack; `CLONE_CHILD_CLEARTID` is the native `ctid`), `set_tid_address` is `DOMAIN_CLEAR_THREAD_ON_EXIT`, `exit` ends the calling thread (the last one ends the process) and `exit_group` the process. The signal mask and pending set are the process's: a signal sent to another thread runs its handler on the sender. `execve` starts the image with `SYS_SPAWN_EX` (strings, working directory, descriptors 0..7 that are not close-on-exec), closes what it held, waits and exits with the image's code (what may start is what the caller's row grants, by image or by signed package, on the digest of the bytes and never on the path; each answer is an `exec-grant` record): the image has its own id and its parent is the caller; ignored signals are not carried; an open non-close-on-exec descriptor at 8 or above is `-EMFILE`. Robust futex lists wait for C2-7.
- The runtime image is `userspace/services/lxrt`, linked at the runtime window (`RUNTIME_BASE`, `RUNTIME_LIMIT`) and embedded in the kernel image (`kernel/src/boot/seams.rs`), so the kernel's signature covers it. The kernel maps it into a Linux process at spawn. `userspace/lib/linux_rt` (`Runtime::dispatch`, with the `Native` trait for its native calls) holds the descriptor table, working directory, umask and signal state of the process.

### Authority is not widened

- Every call that touches a kernel object goes through the native handler a native task would use, with the task's own capability table. A file is opened by the same tree gate and minted as the same `Cap<File>`; a pipe is the same `Cap<Shm>` region with a byte ring (`azos_ipc::kpipe`, `azos_bytepipe`).
- **Seccomp runs after translation.** Before each native call the personality asks the task's filter about the native number (`reach`); a refusal kills the task as it would a native one. A Linux image's profile lists the native numbers `azos_linux_abi::TABLE` says its calls reach, and `tests/host/seccomp-tests` derives the profile from that table.
- The runtime's native calls meet the row's seccomp profile and capability tables as any native call does. A foreign program that jumps into the runtime gets the image's authority and no more.

### Syscall mapping

`azos_linux_abi::TABLE` lists every Linux number the personality answers with the native numbers its translation may reach. An empty list means the call is answered from the personality's own state or from a capability the task already holds. Anything not in the table answers `-ENOSYS` and is recorded.

| Linux calls | Native reach |
|---|---|
| `getcwd`, `dup`, `fcntl`, `ioctl`, `lseek`, `umask`, `uname`, `clock_gettime`, `getpid`, `getppid`, `getuid`, `geteuid`, `getgid`, `getegid`, `gettid`, `sched_getaffinity`, `prctl`, `set_tid_address`, `set_robust_list`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `sigaltstack`, `rt_sigreturn` | None (personality state) |
| `openat`, `chdir`, `getdents64`, `newfstatat`, `fstat`, `read`, `readv`, `write`, `writev`, `brk`, `wait4` | `SYS_INVOKE` (plus `SYS_CAP_CLOSE` for `openat`) |
| `close`, `dup3` | `SYS_CAP_CLOSE` |
| `pipe2` | `SYS_MO_CREATE`, `SYS_CAP_CLOSE` |
| `mmap`, `mprotect` | `SYS_MO_MAP` (`mprotect` changes read and write only; it never adds execute). An anonymous map with `MAP_FIXED_NOREPLACE` lies exactly at its address inside the program's mmap area: `Exists` over a mapping, `NoMemory` outside the area, `Invalid` unaligned |
| `munmap` | `SYS_MO_UNMAP` |
| `exit`, `exit_group` | `SYS_EXIT` |
| `futex` | `SYS_FUTEX_WAIT`, `SYS_FUTEX_WAKE` |
| `nanosleep`, `rt_sigsuspend` | `SYS_SLEEP_UNTIL` |
| `sched_yield` | `SYS_YIELD` |
| `kill`, `tkill`, `tgkill` | `SYS_STOP` |
| `clone` | `SYS_FOREIGN_FORK`, `SYS_CAP_CLOSE`, `SYS_THREAD_CREATE` (fork and vfork shapes, and threads with `CLONE_THREAD`) |
| `execve` | `SYS_INVOKE`, `SYS_CAP_CLOSE` (into another Linux row only with a launch grant on its image or its package) |

A static program runs as it was linked: a fixed-address image (`ET_EXEC`) at its link address, and a static PIE (`ET_DYN` with no interpreter, the default of musl's `-static-pie`, glibc's `-static-pie` and the Rust and Go toolchains) at the fixed base `LX_ET_DYN_BASE`. The loader shifts every segment, the entry and `AT_PHDR` by that base and leaves `AT_BASE` at 0; the program relocates itself. Before the first segment is mapped it checks the whole span against the null guard and the lowest of the Linux mmap area, the stack region and the vDSO, and refuses a program whose span does not fit. An image that names an interpreter is refused, and `mmap` and `mprotect` never grant execute, so a program cannot map another executable image.

Bounds that Kconfig sets: `LINUX_ROBUST_LIST_LIMIT` (robust futex list entries walked at a thread's exit; the list is untrusted memory, so the walk is bounded) and `LINUX_IO_MAX` (bytes one read, write, readv or writev moves; a call asking for more returns a short count, and `readv`/`writev` use one bounce buffer and make one transfer).

### The userland choice

The image's userland is a Kconfig choice, `USERLAND`: `native` (our shell and tools, no Linux personality: `PERSONALITY_LINUX` defaults off, so no Linux code is built) and `both` (the native console, with the personality enabled beside it). The choice acts only through the defaults of `PERSONALITY_LINUX` and of `CONSOLE_PROGRAM`, so a value set by hand wins. Every preset, including desktop and server, defaults to `native`, and a small board is offered only `native`; the in-kernel recovery console is in every choice.

The tree holds no third-party Linux program and no image carries one. The programs that exercise the personality are our own: `LXHELLO.ELF` and `LXTHR.ELF` (linked with musl), in gate volumes only. With `PERSONALITY_LINUX` off and `PERSONALITY_FOREIGN` on, as in the native presets of the gate, the kernel has no Linux symbol (gate row `foreign on: the family without Linux`).

## Path 2: Linux as a guest under the hypervisor

A guest kernel is not a separate component. It is a virtual machine the signed topology declares, hosted by the same hypervisor core as any other guest. Nothing in `crates/core/hv` or `userspace/services/vmmd` is specific to Linux; this section describes the path any unmodified guest kernel takes, and the boundary around it.

Source: `crates/core/hv`, `arch/api/src/lib.rs` (the `Hypervisor` trait), `userspace/services/vmmd`, `crates/core/devif/src/vm.rs`, `crates/core/devif/src/vmctl.rs`, `config/axes/Kconfig.virt`, `config/axes/Kconfig.preset`.

### Roles and hardware

`VIRT` (Kconfig, `config/axes/Kconfig.virt`) is the role of the image:

| Role | Meaning |
|---|---|
| `none` | The kernel hosts no guest. |
| `hosted` | Guests run beside the kernel, which keeps its own drivers. |
| `split` | A small resident monitor owns the virtualization extension and the kernel runs as its first guest (the aarch64 EL2 stub shape). |
| `static` | Guests are pinned to harts and memory fixed in the signed topology; none is created at run time. |

Anything but `none` builds the hypervisor core (`HV`, `HV_MAX_VCPUS`; `HV_REQUIRE` makes the boot halt when the CPU gives no usable extension, otherwise the role runs as `none` with the reason in the boot line). The CPU extension is probed per ISA under the n / probe / require policy (`RV_H`, `X86_SVM`, `X86_VMX`; EL2 on aarch64; see [hal.md](hal.md#extension-model)).

The ISA seam is the `Hypervisor` trait (`HvImpl` in each ISA crate's `ext/hv`):

| Item | Role |
|---|---|
| `kind`, `status` | Which extension (`HvKind`: `RiscvH`, `ArmEl2`, `X86Svm`, `X86Vmx`) and whether this boot can host a guest (`HvStatus::Usable` or `Absent(reason)`). |
| `stage2_create`, `stage2_map`, `stage2_unmap`, `stage2_translate`, `stage2_flush`, `stage2_destroy` | Guest-physical tables, over a `StageTableMem` the kernel supplies. |
| `gpa_bits` | The width of a guest-physical address. |
| `decode_exit` | Raw exit state (`RawExit`) to `Exit`. |
| `can_enter`, `enter` | Whether the ISA's entry primitive runs a guest. A vCPU is refused rather than started where `can_enter` is false. |
| `hypercall`, `remote_fence` | Serve a guest's call to its firmware interface over a `HypercallHost` (riscv64: SBI; aarch64: PSCI and SMCCC; x86_64 serves none), and carry out a fence another vCPU asked for before this one enters. |
| `guest_holder_key`, `guest_msi_ids`, `guest_msi_line` | The guest interrupt files of an ISA whose guests have them (riscv64 AIA): who holds a hart's file, and the message-signalled identities it implements. |

### The hypervisor core

`azos_hv` is what is the same on the three ISAs. It touches no hardware and no scheduler, so it runs under the host tests (`tests/host/hv-tests`, and `tests/host/vmmd-tests` for the far end of the trap ring).

| Module | Holds |
|---|---|
| `admit` | The boot admission of the guest rows: role, hardware, harts, memory, backends. |
| `vm` | `Vm` and its table: lifecycle (admitted, created, started, destroyed), stage-2 root, RAM and trap page, device windows. |
| `vcpu` | `Vcpu`: hart set, pending interrupt lines, run state. |
| `backend` | The backends a row names, and the envelope's ceiling on their reach. |
| `run` | The vCPU loop: enter, route the exit, post a trap to the device model, wait for its answer. |
| `ring`, `trapwire` | The monitor's end of the trap and completion rings, and their wire form, shared with `VMMD.ELF`. |
| `stage2` | Guest-physical mapping over the frames of a memory object. |
| `vlapic`, `vioapic` | The virtual local APIC and IOAPIC of an x86 guest, as pure models. |
| `vplic` | The virtual PLIC of a riscv64 guest, as a pure model. |

A guest is a `[guest.NAME]` row of the signed topology. It lists its backends in `devices = [...]` (the position is the device index every interface uses), its CPUs, memory, and an `envelope`. Guest RAM is memory-object frames that `VMMD.ELF` creates and charges to its own domain; the kernel pins them and holds a reference until `destroy`. The `mem_pages` of the `VMMD.ELF` row must budget its own frames plus the guests' RAM, and the boot refuses the guests when the row is short. Guests are controlled through the kernel-hosted `vm.<n>` and `vcpu.<n>.<k>` interfaces (`azos_devif::vm`).

**vCPU placement.** A vCPU may use only harts that hold no deadline reservation (`vcpu::allowed`). Admission applies the rule to the topology's placement, `Vcpu::set_affinity` to every mask a caller asks for, and `vcpu::pick_hart` to the hart a started vCPU's thread is created on. A started vCPU is a kernel thread running the `run` loop.

**The loop.** `run` is the same on all three ISAs; the kernel supplies a `RunHost` (the lock around the monitor's tables, the ring page, the event port, sleeping).

| Exit | Served as |
|---|---|
| Decoded MMIO load or store in the VM's interrupt-controller window | Answered in the kernel by the controller's model (`RunHost::intc_mmio`); the vCPUs whose line went up are kicked. |
| Decoded MMIO load or store in a registered window | A `Trap` posted on the ring; the vCPU waits for its `Completion`. |
| Decoded MMIO anywhere else | A bus that answers 0 and drops stores. |
| A store to a window of a backend the envelope forbids | Refused: dropped and recorded as `Rule::GuestEgress`. |
| `Wait` (`wfi`, `hlt`) | The thread sleeps until a virtual interrupt is raised or a stop is asked. |
| `HostInterrupt` | The thread gives up the hart and enters again. |
| `Hypercall` | Served by the ISA's `hypercall`: the answer goes back in the guest's registers, a vCPU start or stop is carried out, and a system off or reset ends the guest. An ISA that serves none faults the vCPU. |
| Anything else (CPUID, trapped system registers, port I/O, undecoded stage-2 faults) | The vCPU faults: the thread ends and `fault_code` says why. |

### The monitor and its warrants

The kernel owns what only it can: the stage-2 tables and the vCPU threads. Everything a guest does with a device is served by `VMMD.ELF`, a ring-3 program whose topology row is its whole authority. The guest holds no capability; the monitor's backends do. The disk is a file opened through the `Cap<Dir>` of the row, the console is the console the task writes, the NIC is a ring pair. What a guest can cause is what those handles can cause, through the same gate and record as any native task.

`vmmd` runs the device models, which are pure and host-tested (`tests/host/vmmd-tests`): `mmio` (the virtio-mmio transport), `virtq` (the split queue, which trusts nothing the guest wrote), `blk`, `net`, `console`, the trap protocol (`trap`), the per-VM step (`model`), the description of the machine a guest boots into (`dtb`, `pvh`, `loader`, `life`) and the control plane (`ctl`). Its loop:

1. Find `vm.0` and its vCPU endpoints and read `Vm::config` (CPUs, RAM, which backend sits at which device index, where RAM starts). A VM left created by a monitor that ended is stopped and given back first.
2. Serve the `VmCtl` interface (`azos_devif::vmctl`) on `endpoint.vmctl`: a service thread accepts each call and hands it to the loop, which runs it between two passes.
3. On a `create`: make the VM, its RAM one memory object at a time (each mapped into the monitor and attached with `Vm::ram`), the trap page and an event port (`Vm::traps`), one MMIO window per backend it has a model for (`Vm::window`), and the NIC's ring region (`Vm::net`, which the VM's envelope may refuse).
4. Load the guest kernel, an ELF64 executable of the host's ISA read beneath `/fat/VM`, and put the description of the machine next to it: a device tree on riscv64 and aarch64 (`dtb`), a PVH start_info on x86_64 (`pvh`), with the command line from `/fat/VM/CMDLINE`. When asked, start vCPU 0 at the kernel's entry with that description's address in the boot register; the other vCPUs wait for the guest to ask for them. At start-up the monitor does the same for `/fat/VM/KERNEL.ELF` if the volume has one. The disk backend is `/fat/VM/DISK.IMG`.
5. Serve: sleep on the event port, answer each trap on the completion ring, kick the vCPUs answered, and raise the interrupt lines the answers raised (`Vcpu::inject`).
6. Watch the started vCPUs; one that left ends the guest, the others are stopped and the VM is given back with everything the monitor made for it, so the row is free for the next `create`.

**The trap ring.** A guest access to a registered window is one record on the trap ring, and the vCPU waits for its completion on the completion ring. Both rings are one 4096-byte shared page (`azos_hv::trapwire`, included by both sides so the layout has one source): `vmmd` owns the consuming end of the trap ring and the producing end of the completion ring; the monitor owns the other two. Data moves through the rings; the only call is the sleep on the event port. The page is the other side's to write, so the consumer treats every index and record as untrusted, and a completion for a vCPU that waits for nothing is dropped.

### Envelope and backends

A backend is one of `Blk` (`virtio-blk`), `Net` (`virtio-net`), `Console` (`virtio-console`), `Rng` (`virtio-rng`), `Input` (`virtio-input`) or `Gpio` (`gpio`). The row's `envelope` is the ceiling on the effects the guest may cause through its backends. Each backend has a `Reach`, nearest first; the envelope names the farthest it allows, and a guest store to a backend past that is refused at the trap, before any device model sees it. Loads are never egress.

| Envelope | Farthest reach allowed | Backends within reach |
|---|---|---|
| `full` | A physical pin (`Physical`) | All |
| `cautious` | The network (`Net`) | All but `Gpio` |
| `slow` | The disk image (`Disk`) | `Rng`, `Input`, `Console`, `Blk` |
| `contained` | None | `Rng`, `Input` cause no effect outside the guest; the rest are refused |

`Rng` and `Input` have reach `Inert`, `Console` has `Console`, `Blk` has `Disk`, `Net` has `Net`, `Gpio` has `Physical`.

### Boundary summary

- A guest runs in a stage-2 address space made of memory-object frames charged to the monitor's domain.
- Its devices are the monitor's handles; the kernel enforces the envelope at the trap.
- Its vCPUs never run on a hart that holds a deadline reservation.
- The guest kernel image is data the monitor copies in; no Linux code runs in the kernel or in the monitor.

### Linux drivers

The kernel loads no Linux kernel module and links no Linux object. A device is driven by a native driver ([drivers.md](drivers.md)), or, by design, by an unmodified Linux kernel in a virtual machine of its own. That driver VM needs a device handed to a guest, which the hypervisor core does not do; the reserved names, the rules and the state are in [virtualization.md](virtualization.md#the-two-linux-guests).

`third_party/linux` pins a Linux tree by commit. The Linux kernels that the benchmarks compare against are built from it (`tools/build/lx_kbuild/run.sh vsbench`); no AzOS image carries anything built from it.
