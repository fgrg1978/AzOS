# Debugging the kernel

How to stop a running AzOS under a debugger, read its state, and choose between
the debugger and the tools the kernel carries itself.

## Attach a debugger

`make qemu-gdb` (the same target as `make debug`) builds the configured system,
starts QEMU for the ISA the configuration selects with its gdbstub on
`127.0.0.1:$DEBUG_PORT` (1234) and the CPUs stopped at reset, and prints the
command of the debugger to run in a second terminal. The kernel ELF carries
debug info in every build profile.

| ISA | Debugger the command names (first one on `PATH`) |
|-----|--------------------------------------------------|
| riscv64 | `riscv64-elf-gdb`, `riscv64-unknown-elf-gdb`, `riscv64-linux-gnu-gdb`, `gdb-multiarch` |
| aarch64 | `aarch64-elf-gdb`, `aarch64-none-elf-gdb`, `aarch64-linux-gnu-gdb`, `gdb-multiarch`, `lldb` |
| x86_64 | `x86_64-elf-gdb`, `x86_64-linux-gnu-gdb`, `gdb-multiarch`, `lldb` |

Nothing is downloaded: with none of them installed the target says which names
it looked for. The script it writes (`$AZOS_OUT/build/debug_<isa>.gdb`, or `.py`
for lldb) loads the ELF, connects, defines `azos-slide` and loads the `az-*`
commands below.

KASLR places the image at a random base, so the ELF's addresses match the
running kernel only after `azos-slide 0x<base>`, the base in the console's
`[KASLR] image slid to 0x<base>` line. Do it before setting breakpoints or
running an `az-*` command; at reset the kernel has not printed it yet, and the
tables below are still empty.

## The `az-*` commands

They play the part of Linux's `scripts/gdb` `lx-*` commands. They only read
memory; nothing calls into the kernel. Addresses come from the ELF's symbols
and member offsets from its DWARF (`tools/dev/stall_attach.py` reads both), so a
changed structure needs no change in the helpers. They need `llvm-nm` and
`llvm-dwarfdump` (on `PATH`, or Homebrew's `llvm`).

| Command | Shows | Read from |
|---------|-------|-----------|
| `az-tasks` | Slot, tid, name, state (`+wake` when a wake is stamped), effective and base priority, class, running CPU, affinity, what a blocked task waits on | `scheduler::TASKS`, gated by `TASK_VALID` |
| `az-cpus` | The task each online CPU runs | `scheduler::PER_CPU.current_idx`, `smp::NUM_ONLINE_CPUS` |
| `az-caps TID` | The capability table of the task's domain: kind, class, resource, generation, rights, weak and expiring flags | `Task.domain`, `cap_store::CAP_TABLES` |
| `az-dmesg [N]` | The kernel log ring, the last N records | `azos_records::CURRENT` (or `EARLY` before the shared region exists) |
| `az-config [PATTERN]` | The Kconfig file the build was made with | `$azos_kconfig`, set by `make debug` |

What a command cannot give is stated rather than guessed:

- The Kconfig is not embedded in the image; `az-config` reads the file the build
  used, so it is only as current as that file.
- A task has no last-CPU field. `az-tasks` shows the CPU that runs it now, and
  its affinity.
- `az-caps` shows a slot's index, not a packed handle, and does not decode the
  slot's warrant (parent, expiry, caveats) or badge.
- Capability tables belong to domains, so threads of one process show the same
  table. The command warns when the table's owner key is not the task's.
- The commands are written for gdb and for lldb. Under lldb the debugger's own
  scripting API replaces gdb's; the structure walks are shared.

## Breakpoints that matter

| Where | Symbol |
|-------|--------|
| Kernel panic | `rust_begin_unwind` (the panic handler) |
| Trap entry, riscv64 | `riscv64_trap_handler` |
| Trap entry, aarch64 | `aarch64_trap_entry` |
| Trap entry, x86_64 | `x86_64_trap_entry` |
| Native syscall | `riscv64_native_syscall`, `aarch64_native_svc`, `x86_64_native_syscall` |
| Task switch | `azos_sched::scheduler::set_current_task` |

Set them after `azos-slide`. On a panic the registers and the stack are those of
the panicking hart. The kernel is built without frame pointers, so `bt` can stop
early; read the return addresses on the stack instead. The panic report's backtrace (Kconfig `PROFILER`) becomes function, file and line
with `python3 tools/dev/symbolize_bt.py <kernel ELF> <console log>`.

The reset path prints a panic message only when it is a literal. A kernel stack overflow (riscv64, aarch64) panics with
`kernel stack overflow` and the next line carries `pc`, `sp`, the stack slot below which `sp` fell, and the fault address;
`pc` goes to `addr2line` or gdb's `info symbol`.

After a panic no kernel line waits for the console lock, because the code that panicked may hold it. A line that finds it
busy goes straight to the device, and output still buffered at that point can be missing from the log.

## After a hang

Stop the CPUs (`Ctrl-C` in gdb, `process interrupt` in lldb), then in this order:

1. `az-cpus`: is every CPU in a task, and which?
2. `az-tasks`: who is `Blocked`, on what (`WAITING ON`), and who is `Ready` with no
   CPU running it?
3. `az-dmesg 50`: the last lines the kernel logged. The ring is in memory, so
   this works when the console is silent or a ring-3 console owner is stuck.
4. `bt` on each CPU (`thread apply all bt`).

Take two stops a few seconds apart: a task that moved is a busy kernel, one
that did not is stuck. `make stall` automates the same two dumps through the
QEMU monitor without a debugger (`tools/dev/stall_attach.py`).

## The kernel's own tools

| Tool | Use it when | See |
|------|-------------|-----|
| Console log, `az-dmesg` | You want the sequence of what the kernel said | [observability.md](observability.md) |
| `toolbox inspect`, `why` | The system is up and you need counters, or why a decision went the way it did | [observability.md](observability.md) |
| `tracectl` (trace, profile) | You need what happened in order on each CPU, or where time goes, without stopping the machine | [observability.md](observability.md) |
| Crash dumps, panic record | A task or the kernel died and you read it afterwards | [observability.md](observability.md) |
| `ktest` | You want a regression test that runs inside the kernel at boot | [building.md](building.md) |
| Canaries (`make check-fast`) | You changed a mechanism and want to know the test would notice it break | [building.md](building.md) |
| gdb or lldb | The machine is stopped or stoppable and you need arbitrary memory, registers or single steps | here |

A debugger perturbs timing: a stopped CPU delays timers, watchdogs and every
other CPU's waits. For a race, prefer the trace and the decision records, and
use the debugger on the state they point to.

## Compared with Linux

| | Linux | AzOS |
|---|-------|------|
| Attach | `qemu -s -S`, `gdb vmlinux`, `target remote :1234` | `make qemu-gdb`, the printed command |
| Randomised base | `nokaslr` on the command line | `azos-slide 0x<base>` |
| Task list | `lx-ps` | `az-tasks` |
| Log | `lx-dmesg` | `az-dmesg` |
| Config | `lx-configdump` (`CONFIG_IKCONFIG`) | `az-config` over the build's file |
| Loaded modules | `lx-symbols` | Not needed: drivers are in the image or run in ring 3, where each service is a program with its own symbols |
| Per-CPU data | `lx-cpus`, `$lx_per_cpu()` | `az-cpus` |
| Hang with no console | `kdump`, `sysrq` | `az-dmesg` plus `make stall` |
