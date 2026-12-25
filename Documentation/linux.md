# Linux integration

Three separate mechanisms connect AzOS to Linux. They do not share code, and each has its own boundary.

| Path | What runs | Where | Licence boundary |
|---|---|---|---|
| [Linux personality](#path-1-the-linux-personality) | Unmodified static Linux user programs | In the kernel (translation table) or in a ring-3 runtime inside the program's own address space | None: the personality is AzOS code that implements Linux's syscall ABI |
| [Linux kernel driver slice](#path-2-the-linux-kernel-driver-slice-cratesdriverslx) | Loader for unmodified Linux kernel modules (`.ko`); exercised with a test module, no device class enabled | Ring-3 server processes (`lxsrv`) | GPL-2.0-only code lives only in `crates/drivers/lx/glue/`, `third_party/linux` and the built `.ko` files |
| [Linux as a guest](#path-3-linux-as-a-guest-under-the-hypervisor) | A guest kernel in a virtual machine | Behind the hypervisor core, with device models in a ring-3 monitor | None: the guest is data in a memory object |

Related pages: [hal.md](hal.md) for the `Hypervisor` trait and the trap layer; [drivers.md](drivers.md) for the hardware bus that matches Linux driver ids and for DMA and interrupt handling.

Paths 1 and 2 compile out: with `PERSONALITY_LINUX`, `PERSONALITY_FOREIGN` and `FOREIGN_DRIVERS_LX` off, `make linux-off-proof` (gate rows `linux off proof`, one per ISA) builds the native microvm system and the same configuration with the three on, and fails on any trace in the native one: a marked symbol or string, a Linux-layer Kconfig value, a volume file with a Linux name, an interpreter or a marked string, and a function that nothing native reaches in the native kernel and only personality code calls in the other (an inlined function counts as called, by the kernels' debug info). A verbatim licence text is no trace; the notice files of the volume list only the components it carries. An exception is a row of `tools/lint/linux_off_proof.tsv` with its owner and reason.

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
- The runtime also answers threads and `execve`. `clone` with the thread flags is `SYS_THREAD_CREATE` (the new thread's first instructions, in the image, store its id at `ptid`/`ctid` and resume the creator's registers with a 0 result on the new stack; `CLONE_CHILD_CLEARTID` is the native `ctid`), `set_tid_address` is `DOMAIN_SET_CLEAR_TID`, `exit` ends the calling thread (the last one ends the process) and `exit_group` the process. The signal mask and pending set are the process's: a signal sent to another thread runs its handler on the sender. `execve` starts the image with `SYS_SPAWN_EX` (strings, working directory, descriptors 0..7 that are not close-on-exec), closes what it held, waits and exits with the image's code (what may start is what the caller's row grants, by image or by signed package, on the digest of the bytes and never on the path; each answer is an `exec-grant` record): the image has its own id and its parent is the caller; ignored signals are not carried; an open non-close-on-exec descriptor at 8 or above is `-EMFILE`. Robust futex lists wait for C2-7.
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

## Path 2: the Linux kernel driver slice (`crates/drivers/lx/`)

The mechanism to load unmodified Linux kernel modules into ring-3 server processes, one process per driver class, through a compatibility layer over a pinned Linux tree, exists and is exercised with a test module; no device driver class is enabled yet. A server holds no actuator capability, and no safety decision reads its output. The kernel never links a Linux object.

Source: `crates/drivers/lx/`, `crates/core/relobj`, `crates/core/syscall/src/module_ops.rs`, `userspace/services/lxsrv`, `config/axes/Kconfig.personality`, `tools/build/lx_*`, `tools/lint/lx_license_lint.py`.

### Pieces

| Piece | Path | Role |
|---|---|---|
| Pinned tree | `third_party/linux` (a shallow submodule, `update = none`; its `tag` in `.gitmodules`) | A tag of the kernel.org stable tree; the gitlink is its commit. `tools/build/third_party_fetch.sh linux` is the one way to fetch it (shallow and sparse). |
| Glue | `crates/drivers/lx/glue/lxbase.c`, `crates/drivers/lx/glue/Kbuild` | `lxbase.ko`: the base of the layer, compiled by Linux's own Kbuild against the pinned tree. It exports the Linux symbols the validated modules import and forwards them to the host ABI. GPL-2.0-only. |
| Host ABI | `crates/drivers/lx/HOST_ABI` | Every symbol `lxsrv` exports to modules: `lxh_alloc`, `lxh_free`, `lxh_hwcap`, and the C string and memory functions. Plain scalars and pointers, no Linux type. |
| Compatibility base | `crates/drivers/lx/emul` (`lx_emul`) | A `no_std` Rust crate that re-implements the behaviour of Linux core APIs drivers call (allocation, locks, timers, workqueues, RCU, `printk`, the device model, reference counts, the exported-symbol table) with fixed-capacity containers and generation-checked handles. No Linux source is copied. See [Threads in the server](#threads-in-the-server). |
| Loader | `crates/drivers/lx/loader` (`azos_lx_loader`) | Turns a relocatable `.ko` into code and data a ring-3 server can run: the Kbuild section rules, the `.modinfo` admission, the ring-3 rewrite and the `__ksymtab` exports, over the native relocatable-object loader `crates/core/relobj` (`azos_relobj`). |
| Kernel half of loading | `crates/core/syscall/src/module_ops.rs` | `DOMAIN_MODULE_VERIFY` and `DOMAIN_MODULE_MAP_X`. |
| Server | `userspace/services/lxsrv` (`LXSRV.ELF`) | Runs the `lx_emul` loop on its own stacks and clock (`src/tasks.rs`) and the whole module path; its topology row (kernels with the `lx-server` feature) grants one capability, READ on the kernel entropy pool, which keys its allocator. |
| Module build | `tools/build/lx_kbuild/`, `make lx-kbuild` | Runs Kbuild for riscv64 and aarch64 in a pinned container with no network and the tree mounted read-only; `make lx-kbuild-repro` rebuilds from scratch and requires identical `.ko` hashes. |
| Device ids | `crates/drivers/lx/DEVICE_SOURCES`, `tools/build/lx_device_table.py` | See [Leaf drivers](#leaf-drivers-and-the-hardware-bus). |
| Licence lint | `tools/lint/lx_license_lint.py` | See [Licensing of the driver layer](#licensing-of-the-driver-layer). |

### Threads in the server

`lx_emul` runs on one AzOS thread. Kernel threads, the workqueue worker and whatever they call (a probe called from a task included) are stackful cooperative tasks (`crates/drivers/lx/emul/src/sched.rs`): each has its own stack, given by the server (`Env::add_stack`), and gives the hart up only at a block point: `msleep`, `usleep_range`, `schedule`, `schedule_timeout`, `wait_event`, `wait_event_timeout`, `wait_for_completion[_timeout]`, a contended `mutex_lock`, `down`, `flush_workqueue`, `kthread_stop`. A task blocks on the address of the object it waits for, and wake-ups (`wake_up`, `complete`, `mutex_unlock`, `up`, `wake_up_process`, a timeout) run waiters in the order they started waiting; a mutex or semaphore is handed to the first waiter. Timer, RCU and interrupt callbacks run to completion in atomic context, where a sleeping call is refused and counted. The switch saves the callee-saved registers only, one file per ISA (`crates/drivers/lx/emul/src/switch/{riscv64,aarch64,x86_64}.rs`).

The server's loop needs no kernel mechanism of its own: `Env::run_once(now)` runs one pass and returns the next deadline, and the server waits until it. `lxsrv` (`userspace/services/lxsrv/src/tasks.rs`) keeps the environment in a static, so it never moves, gives it four 16 KiB stacks, each an anonymous mapping whose lowest page it unmaps again as a guard (native tasks map at the break, which only grows, so the hole is never reused), takes its time from the vDSO clock (`Clock::set_source`), and sleeps in `SYS_SLEEP_UNTIL` between passes. A server with an interrupt line waits in `SYS_PORT_WAIT` with that deadline instead and hands each interrupt notification to `Env::deliver_irq`. At start `lxsrv` runs three kernel threads and a delayed work item through a contended mutex, a sleep under it eight frames deep, a completion, a wait queue, a completion timeout and `kthread_stop`, and prints one `[LXSRV] tasks:` line with the order they ran in and the sleeps measured on the vDSO clock (gate rows `aarch64 lx: cooperative tasks` and its clock canary). Work items run in one worker task, so an item that sleeps holds up the items behind it, as on an ordered workqueue.

Interrupt lines (`crates/drivers/lx/emul/src/irq.rs`) follow the kernel's mask-until-ACK delivery. At the first `request_irq` or `request_threaded_irq` of a line the server binds it to its port with the Linux irq number as the event key (`PORT_BIND`, `PORT_SRC_IRQ`), once for the life of the server. Each `PORT_EVENT_IRQ` leaves the line masked, and the layer sends `DEVICE_IRQ_ACK` after the primary handler, or after the thread function of an `IRQF_ONESHOT` line, so a level device is not taken again before its thread has quietened it. `disable_irq` only counts a depth, as on Linux: an event that arrives while the line is disabled runs nothing and keeps the line masked, and the `enable_irq` that ends the disable ACKs a level line and replays an edge line's handler in the next pass. A thread function runs on its own task (Linux's `irq/N-name` thread), where it may sleep; `disable_irq`, `synchronize_irq` and `free_irq` wait for it. A freed line stays bound and masked until it is requested again. The layer makes no system call: the server gives it the bind and the ACK as an `IrqChip`.

To Linux the server is one CPU, number 0, with a per-CPU offset of 0 (`crates/drivers/lx/emul/src/percpu.rs`). The spinlock calls raise a preemption count, as on Linux, so a task that sleeps while it holds a spinlock is refused and counted. Each task carries a current word, the address of the `task_struct` the glue allocates for it, which the server installs at every switch into the task (`CurrentOps`). The per-ISA detail and what more than one thread would need are in [lx-driver-slices.md](design/lx-driver-slices.md#3-per-cpu-state-and-current).

### The module path

The loader is three pure steps (`azos_lx_loader` over `azos_relobj`; it allocates nothing and holds no state, and the host tests in `tests/host/lx-loader-tests` run the code the server runs):

1. `Module::parse` checks the header (ELF64, little-endian, `ET_REL`, riscv64 or aarch64) and every section header against the file length.
2. `Module::layout` places every allocated section in one of two regions: text (`SHF_EXECINSTR`) and data (everything else, `.rodata` included).
3. `Module::load` copies the bytes, resolves each undefined symbol through the caller's table, and applies relocations.

Modules are compiled with `-mcmodel=medany -mno-relax` (riscv64) or the small code model with `-mgeneral-regs-only` (aarch64), `-fno-pic -fno-common`. That rules out a GOT, a PLT, TLS, IFUNC and the dynamic-linking relocation types, and the loader refuses each by name (`Error::RefusedSection`, `RefusedSymbol`, `UnsupportedReloc`) instead of mis-applying it. A branch that does not reach its target is refused, never truncated. Sections named `.altinstructions` or `.alternative` are refused too. `admit` adds the two checks a Linux loader makes on `.modinfo`: a GPL-compatible licence tag (`license_is_gpl_compatible`) and the exact `vermagic`.

The kernel decides whether bytes may run at all, because this tree's rules forbid the obvious loader: `mmap` refuses `PROT_EXEC`, there is no `mprotect` that adds execute, and every executable is bound to a SHA-256 the build computed.

1. The server reads the module file and hands the file bytes to `DOMAIN_MODULE_VERIFY`. The kernel hashes them and looks the module name up in `MODULE_SHA256`, a table `tools/build/module_hashes.py` generates into the kernel image (the signed artefact). On a match it grants a one-shot token bound to the caller's Domain and address space and to the module's length: any thread of the server may finish the load, a server swapped into the same Domain may not, a second verify replaces an unused token, and it ends with the process, or with its image at an exec. With every slot of `MODULE_TOKENS` held by other hosts the answer is `Busy`: a live token is never evicted; otherwise the refusal is recorded (a count, `REFUSALS` in `module_ops.rs`, and a console line).
2. The server lays the module out in two anonymous regions (text, data) at the addresses its module window gives them (Kconfig `AZ_MODULE_WINDOW_BASE`, `AZ_MODULE_WINDOW_SIZE`, the range every module host has in its own address space; `azos_lx_loader::Window`: text, data from the next page, one guard page), mapped exactly there with `SYS_MO_MAP` and `MAP_FIXED_NOREPLACE`, which the kernel honours only inside the window and only while the caller holds a live token. It then resolves the module's imports (the host ABI first, then the exports, `__ksymtab`, of modules loaded earlier) and relocates it. The build checks that the window is clear of the break and the vDSO and ends within an aarch64 direct branch (128 MiB) of the lowest user address, so every relocation reaches on all three ISAs.
3. The server calls `DOMAIN_MODULE_MAP_X` with the token and the text range. The kernel consumes the token, checks the range (inside the module window, at most the verified length rounded up to a page, every page the caller's own private read-write page), and flips it read-write to read-execute one PTE update per page (`vmm::set_user_range_exec`). Data stays read-write and never executable; text is never writable and executable at once.
4. The server calls the module's init function.

The relocation engine runs in ring 3 because a kernel that relocated would parse untrusted input in supervisor mode. `MODULE_TOKENS` sizes the token table every module host shares (`LX_MODULE_TOKENS`, at most that, is the Linux servers' share and their pins); a token is dropped when its task exits. The two calls exist only with the `module-loader` feature, which the `lx-loader` feature (`FOREIGN_DRIVERS_LX` with `LX_SERVER_SKELETON`: the digest table) and `az-modules` (Kconfig `AZ_MODULES`) turn on.

`LXSRV.ELF` also probes the token rules: a forged token, a range larger than the verified module and a token used twice are each refused. Its test module `LXTEST.KO` is compiled by `make` for both ISAs from this project's own C (`userspace/tests/lxmod/lxtest.c`), with no Linux header.

### Only the build-time table admits a module

A `.ko` loads only if the signed build-time table lists it. There is no second root of trust for module code: no manifest, signing key or runtime list that the kernel consults besides `MODULE_SHA256`. Anonymous memory becomes executable only through `DOMAIN_MODULE_MAP_X`, and `exec` maps only images whose SHA-256 the build computed. The kernel looks the name up exactly (no prefix or case folding) and compares the digest with that row's only (`azos_syscall::module_tokens::verdict`), so a module outside the table is refused even when its bytes equal a listed module's. `tools/build/module_hashes.py` writes the table only from the `NAME=path` pairs the Makefile passes for the modules the build produced, refuses a name listed twice, and leaves out a module that was not produced (`--skip-missing`), so a kernel built without it refuses it too. Adding, removing or changing a module is a kernel rebuild and an update of the signed image ([update.md](update.md)).

The cost is that every new or changed `.ko` needs a kernel rebuild and an image update. The rejected alternative was a module manifest signed with the topology key and checked by the kernel, which would let a module ship without a kernel rebuild. It would make that key a second root of trust for executable code, and the manifest's parser and its rollback rules a second admission path to audit. Linux's equivalent (`CONFIG_MODULE_SIG` with keys on the builtin trusted keyring) admits any module signed by a trusted key; this layer admits only the exact bytes the build hashed.

`tests/host/syscall-tests` holds the verdict to that (`a_ko_outside_the_table_is_refused`, with the gate canary `module-unlisted-canary`, which admits an unlisted name and must turn the test red), and the gate's QEMU rows hold the kernel path: a tampered `LXTEST.KO` or `XZ_DEC.KO` is refused and recorded, and the `lx-verify-canary` kernel, which skips the digest compare for a listed name, turns the tamper row red.

### Modules follow the hardware present

With `LX_MODULE_MAP_PER_ID` a class server loads only what an admitted device justifies. The build writes a module map next to the digest table (`tools/build/lx_module_map.py`, through `module_hashes.py`): each module's class (the hardware bus's Linux match table gives it for a leaf) and its `depends=` from `.modinfo`, dependencies first; a dependency cycle, a dependency that is no module of the set, a built module with no digest row, a leaf that needs another class's leaf, and an import from another module of the set that the importer's `depends=` does not name (each leaf is built against the base's exports alone, so modpost writes no edge for it) fail the build. The bus keeps, per bound device, the leaf module its id came from (`Bus::foreign_modules_wanted`). A device that may master the bus (`Device::may_master_bus`: every PCI function and virtio transport, and a device-tree node with DMA properties or a `compatible` not known to be a peripheral) is never bound to a Linux leaf, whatever a row says: the bus refuses it as "detected, not admitted" (`DeviceAdmission` why 3), and `lx_device_table.py` refuses pci, pciclass and virtio ids as Linux leaf ids, so no such id justifies a module. The kernel works out the server's list (the admitted devices' leaves and what they need, in map order), writes it as one view string per module (`components/<n>/modules/<i>`), and the component manager passes it as the server's arguments, each module with its slot. A list is at most `LX_MODULES_PER_SERVER` modules, the one limit the kernel, the manager and the server size it by. The build refuses a map longer than the kernel's closure holds (`module_map::MAX_MODULES`) and a class whose whole list (every leaf of the class with what it needs) is longer than the limit, so no list is ever cut: dependencies come first, and a cut list would load the base and drop the leaf it is for. Should a list still not fit, the kernel hands the server nothing, counts the refusal, and takes the class's devices back from the bus, each recorded as "detected, not admitted" (`DeviceAdmission` why 5), so none is shown bound to a server that drives nothing; the server loads nothing from an overlong or malformed list.

Every module has a fixed slot in the module window, planned once over the whole set, so a module's relocated text depends only on its own slot and its dependencies' and the post-relocation digest holds for any subset. `DOMAIN_MODULE_VERIFY` refuses, with a recorded refusal, a module that no admitted device of the caller's class justifies (the caller's class is its topology row's `lx_class`) and that is no dependency of one. With `LX_SERVER_PER_DEVICE` a server also serves one device: the first leaf it verifies pins it (a pin is one of `LX_MODULE_TOKENS` slots). The topology has one server row per class, so the bus binds the first device of a Linux class and refuses every other device of that class as "detected, not admitted" (`DeviceAdmission` why 4) rather than showing it bound to a server that never drives it; when the first lets go, the next one binds. Without the option a server loads its class's whole list in map order and the kernel judges the digest and, with the post-relocation digest, the placement.

There is no unload: a module lives as long as its server, and a server's exit is the unload. A module still needs its row in the build-time table, so this narrows what a compromised class server can run; it adds no way to admit a module.

### Module set and symbol discipline

`lxbase.ko` is built first and every other module after it. The rules, in `tools/lint/lx_license_lint.py --ko DIR` over the Kbuild output:

| Rule | Checks |
|---|---|
| K1 | Every `.ko` carries a GPL-compatible `license` and `vermagic` equal to the pinned release, `SMP preempt` and the ISA. |
| K2 | `lxbase.ko` imports only the host ABI (`crates/drivers/lx/HOST_ABI`). |
| K3 | Every other module imports only the host ABI and symbols exported by modules earlier in the order. An unprovided Linux symbol fails the build, not the boot. |
| K4 | No image (kernel ELF or userspace ELF) has a symbol named like one a `.ko` defines. |
| K0 | An empty `.ko` set or image set is a failure, so a row cannot pass by finding nothing. |

The filesystem set (`<isa>/fs/*.ko`: `crc16`, `mbcache`, `jbd2`, `ext4`, built by `make lx-kbuild` from `fs/ext4`, `fs/jbd2`, `fs/mbcache.c` and `lib/crc/crc16.c`) is held to K1 and K4. Its imports are not K3-gated. `crates/drivers/lx/FS_EXT4_UNRESOLVED` lists, per ISA, the imports of that set that neither `crates/drivers/lx/HOST_ABI` nor an earlier module exports, and `tests/host/lx-loader-tests` fails when the list differs from the set the built modules compute. A symbol leaves the list in the change that provides it.

The Kconfig menu "Linux compatibility" (`config/axes/Kconfig.personality`) defines `FOREIGN_DRIVERS_LX`, the development option `LX_SERVER_SKELETON`, and the module limits (`LX_MODULE_TOKENS`, `LX_MODULES_PER_SERVER`). A sizing of the personality or of the driver servers depends on the option that uses it, so a configuration without them holds none. No driver-class option is declared yet: a class gets its option in the change that lands it, so no symbol of the menu is inert. The configuration validator in `crates/core/limits/build.rs` requires `LX_SERVER_SKELETON` with `FOREIGN_DRIVERS_LX`. `FOREIGN_DRIVERS_LX` and `LX_SERVER_SKELETON` default to `n`; `LX_MODULE_TOKENS` and `LX_MODULES_PER_SERVER` are counts (the pinned tag is the `tag` of `third_party/linux` in `.gitmodules`, not a Kconfig option). A small board (`HWCLASS_EMBEDDED`) cannot enable `FOREIGN_DRIVERS_LX` at all.

### Leaf drivers and the hardware bus

`crates/drivers/lx/DEVICE_SOURCES` lists the Linux leaf drivers whose ids the hardware bus matches, one `<lxsrv class> <path under third_party/linux>` line each. `tools/build/lx_device_table.py` reads each file's `MODULE_DEVICE_TABLE`, and `crates/drivers/lx/ids/build.rs` turns the ids into the `LINUX` match table of `azos_lx_ids`, which the kernel hands the hardware bus as its foreign table (`Rules::with_foreign`) only with `FOREIGN_DRIVERS_LX` (see [drivers.md](drivers.md#match-tables)). The build refuses an id that is also in a native `hwbus.ids`. A native build never runs the script and never reads `third_party/linux`, so its tables are the same with or without the tree (`tools/lint/native_lx_free_lint.py`). The first listed leaf is the sensor pilot, `drivers/media/i2c/imx219.c` (class `media`, selector `dt:sony,imx219`); the slices that follow, and the Linux sources each needs, are in [design/lx-driver-slices.md](design/lx-driver-slices.md). At bind time the native table is consulted first. A class server (`lxsrv-<class>`) is launched only when one of its ids matched a device the bus admitted (`Bus::foreign_class_bound`; the topology row marks the task as the server of a class, a key refused without `FOREIGN_DRIVERS_LX`). That start is a `placement` decision record naming the row and the device, which `why` reads like a native driver's move.

A leaf-driver server drives devices only through ring-3 capabilities: a mapped register window (`DEVICE_MMIO_MAP`), interrupt binding to a port (`PORT_SRC_IRQ`), and the DMA and IOMMU services described in [drivers.md](drivers.md#dma). A bus master can write any physical address on a machine with no IOMMU, so a DMA-capable class on such a board will need a recorded build-time acceptance; the class that lands first adds that option with its code.

### Licensing of the driver layer

The project is `Apache-2.0 OR GPL-2.0-only`. Code that includes a Linux kernel header is GPL-2.0-only, and the layer keeps it in one place: `crates/drivers/lx/glue/`. Every source file there carries `SPDX-License-Identifier: GPL-2.0-only`, exactly. The rule is set by directory, not by file content: a C or assembly file anywhere else may not include a Linux kernel header (`<linux/...>`, `<asm/...>`, `<asm-generic/...>`, `<uapi/...>`) at all, so a shim that needs one is glue and moves to `crates/drivers/lx/glue/`. Everything else in the layer keeps the project licence:

| Part | Licence | Why |
|---|---|---|
| `crates/drivers/lx/glue/` (`lxbase.c`, its `Kbuild`) | GPL-2.0-only | Compiled against Linux headers by Linux's Kbuild |
| `third_party/linux` and every `.ko` built from it | GPL-2.0-only | Unmodified Linux; the submodule carries no patch |
| `crates/drivers/lx/emul`, `crates/drivers/lx/loader`, `userspace/services/lxsrv` | `Apache-2.0 OR GPL-2.0-only` | Rust that includes no Linux header and copies no Linux code: it re-implements behaviour |
| `crates/drivers/lx/` data files (`HOST_ABI`, `DEVICE_SOURCES`, `FS_EXT4_UNRESOLVED`) and `tools/build/lx_*`, `tools/lint/lx_*` | `Apache-2.0 OR GPL-2.0-only` | Lists and tools of this project; they read the Linux tree as data |
| `LXTEST.KO` (`userspace/tests/lxmod/lxtest.c`) | `Apache-2.0 OR GPL-2.0-only`, module tag `Dual Apache/GPL` | This project's C, built with no Linux header |
| The kernel image | `Apache-2.0 OR GPL-2.0-only` | It never links a Linux object: no GPL code runs in ring 0 |

A server process that loads a Linux module runs GPL-2.0-only code as part of one program, and is distributed under GPL-2.0-only as a whole. The rule `tools/lint/lx_license_lint.py` enforces is: no GPL-only source, symbol or object outside `crates/drivers/lx/glue/` and `third_party/`. Its `--self-test` plants one violation per rule and requires each rule to report it.

| Rule | Checks (over `git ls-files`) |
|---|---|
| T1 | Every SPDX line under `crates/drivers/lx/glue/` says exactly `GPL-2.0-only`, and every source file there has one. |
| T2 | Outside `crates/drivers/lx/glue/` and `third_party/`, every SPDX expression offers `Apache-2.0`. |
| T3 | Outside `crates/drivers/lx/glue/` and `third_party/`, no C or assembly source includes a Linux kernel header (`<linux/...>`, `<asm/...>`, `<asm-generic/...>`). |
| T4 | No `Cargo.toml` outside `crates/drivers/lx/glue/` depends on a path inside it. |
| T5 | `third_party/linux` is named only by the files allowed to. |
| A1 | No symbol of the GPL glue appears in a kernel ELF, a userspace ELF or a module. |
| A2 | Every `build/lx/*.ko` of the output root carries the project's own licence tag (`Dual Apache/GPL`). |
| K0 to K4 | The module rules above. |
| `--pin` | Every third-party tree of `.gitmodules` (Limine, Linux, LVGL, relibc, U-Boot) is a shallow `update = none` gitlink; a checked-out tree is at its gitlink, carries its tag (peeled to the gitlink) and no local change; relibc's MIT text and notice are present. Gate row `third_party: submodule == pin`. |

An image that contains a Linux module is distributed as GPL-2.0-only as a whole; shipping it requires offering the corresponding source. The default image contains no Linux-derived object.

## Path 3: Linux as a guest under the hypervisor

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
