<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# vsbench: AzOS and Linux, the same ring-3 work

vsbench runs one ring-3 program on AzOS and on Linux, under the same QEMU, and prints both sides lane by lane.
Most obvious ways to compare two kernels measure something else; this page gives the rules the harness keeps
and the readings it refuses.

Source: `userspace/bench/vsbench/src/` (`bench_core.rs`, `abi_azos.rs`, `abi_linux.rs`, `main.rs`),
`tools/bench/vsbench_compare.sh` (riscv64), `tools/bench/vsbench_aarch64.sh`, `tools/bench/vsbench_x86_64.sh`,
`tools/bench/linux_seccomp_launch/`, `tools/bench/vsbench_linux.conf`.

## One program, two backends

`bench_core.rs` holds the measured work, once. `abi_azos.rs` reaches the kernel through `libsys`;
`abi_linux.rs` through the raw system-call instruction (`ecall`, `svc 0`, `syscall`). Both builds run the same
loops, iteration counts, arithmetic and clock, and the Linux program is built for the same target spec as the
AzOS one (the ISA's spec under `sdk/targets/`, linked as a static executable). Two programs written apart would compare
two authors: a different buffer, a loop unrolled another way or one more call, and the number no longer
describes the kernel.

## The rules

1. **Same ISA, same emulator.** Both sides run on the same QEMU binary with the same machine and `-smp`. An
   emulated guest against a native host measures the emulator.
2. **No libc.** The Linux side issues its system calls itself, so each side is one instruction from its
   kernel. A C library would add a layer to one side only.
3. **The same clock, read without a system call.** The counter ring 3 can read: the `time` CSR on riscv64,
   `cntvct_el0` on aarch64, the TSC on x86_64 (scaled by a rate measured once against each kernel's own
   nanosecond clock). `clock_gettime` is a vDSO read on Linux and would put two mechanisms side by side.
4. **Ratios within a run.** QEMU TCG does not tax every instruction class alike: traps and atomics cost more
   than they would on hardware, and the two kernels use them in different proportions. Every line prints
   nanoseconds per operation and its multiple of the syscall floor measured in the same run:

   ```text
   [VSBENCH] azos syscall-floor = <ns> ns/op (1.00x floor)
   [VSBENCH] azos sched-yield = <ns> ns/op (<x.xx>x floor)
   [VSBENCH] azos syscall-floor2 = <ns> ns/op (<x.xx>x floor)
   ```

   `syscall-floor2` is the floor's batch again, at the end of the run. Its distance from `syscall-floor` is
   the run's noise: a difference smaller than that is no conclusion.
5. **A lane is compared only when both sides do the same event.** The lanes that print the same label for two
   different events stay in each side's own output and out of the comparison (below).
6. **Every AzOS lane has a Linux counterpart, or a written reason.** A lane silently dropped from one side is
   how a comparison stops covering what it claims.

## Readings that mislead

- **A ratio over a noisy floor.** The floor moves from run to run. For a lane whose cost is not large against
  that movement (`ipc-roundtrip`), the ratio is the number divided by noise: quote the absolute.
- **Wall-clock under TCG measures the host too.** `VSBENCH_ICOUNT=1` runs QEMU with
  `-icount shift=0,sleep=off`: one tick per retired instruction, so a lane's figure is an instruction count,
  blind to host load. It is not a speed (each instruction's cost disappears, and so does QEMU's translation),
  and it distorts a lane that waits on a device or sleeps.
- **`-icount` is exact only on one hart.** At `-smp 4` a lane whose cost depends on when another hart picks
  up work still varies; `VSBENCH_SMP=1 VSBENCH_ICOUNT=1` is bit-exact. One hart is another machine, though: a
  lane whose cost is a polling loop inverts, because what it waits for cannot run beside it. Use one hart to
  compare a change against itself, never for an AzOS/Linux ratio on a lane that polls.
- **Ring lanes under multi-threaded TCG.** An exchange that wakes a halted vCPU waits on a host thread, which
  scales with host load. The ring lanes (`ring-*`, `ioring-*`, `frame-stream`) are measured a second time
  under `-accel tcg,thread=single -icount shift=0,sleep=off` (`VSBENCH_RING_DET`, on by default), and that
  table is the one to read for them.
- **The tail histogram.** Its buckets are logarithmic, and a quantile is the lower edge of its bucket: two
  kernels on the same edge only share a bucket. On QEMU's riscv64 `virt` one tick is 100 ns, so `p50 == p99`
  on a short operation means below the clock's resolution. The tail lanes are for outliers.
- **A clock is the same product on both sides or not compared.** Linux's vDSO converts the counter to
  nanoseconds; the AzOS vDSO lane does the same (`libsys::vdso_now_ns`), not a value refreshed per tick.
- **A TCG ratio does not predict hardware.** Traps, `sfence.vma` and translated-block invalidation are what
  TCG taxes most; the direction of a difference holds, its size is the emulator's.
- **No thresholds.** Runs of one binary spread too far for a timing threshold to be anything but false reds.
  The run asserts what survives the instrument (below); the numbers are printed for a person to read.

## Columns (riscv64)

`tools/bench/vsbench_compare.sh` builds every kernel and program it boots into its own target directory, one
QEMU at a time:

| Column | What runs | Counted |
|---|---|---|
| `GATE:azos-min` | AzOS with `BENCH_MINIMAL` (cargo feature `bench-minimal`): only `idle` and `autorun` run, every other task is parked, as the Linux side runs one process. `VSBENCH.ELF` autoruns from `disk-vsbench.img` | yes: this column against `linux` is the comparison |
| `azos-product` | The same program on the kernel with its daemons, so what they cost is visible | printed |
| `linux` | The Linux program as `/init` of a one-file initramfs, no filter | the counterpart |
| `linux+seccomp` | The same program under a seccomp allow-list of exactly its system calls (`VSBENCH_SECCOMP=1`) | only with `VSBENCH_SECCOMP_STRICT=1` |

The gate column is refused unless its log shows the line the scheduler prints when it parks the first task,
`[BENCH] bench-minimal: only idle+autorun run; all other tasks parked`; a product log that shows it fails the
run too. The log is read rather than the image because it shows the feature reached the scheduler that booted.

What the run asserts, on the gate column (the product column's are printed):

1. each side reaches its last lane;
2. no lane reports a failure (`FAIL rc=`);
3. every AzOS lane has a Linux number or a row in `justified_azos_only`, and a row whose lane Linux does
   measure, or that the gate column did not run, fails as stale;
4. the gate kernel printed the `bench-minimal` line.

`tools/bench/vsbench_aarch64.sh` runs the same work on riscv64 and aarch64 AzOS in one invocation under
`-smp 1 -icount shift=0,sleep=off`, with a Linux/aarch64 column when its image is configured.
`tools/bench/vsbench_x86_64.sh` runs AzOS and Linux on QEMU `microvm` under `-icount`; its `net` and `tcp`
sections print `SKIPPED` (that machine has no NIC).

## The Linux + seccomp column

`tools/bench/linux_seccomp_launch` is `/init` of the column's initramfs: it sets `PR_SET_NO_NEW_PRIVS`,
installs the filter and `execve`s the unchanged vsbench program, so the program and every peer it forks run
under it. The allow-list (`src/allow.rs`) is the system calls `abi_linux.rs` issues plus the launcher's
`execve`. The filter checks the architecture first, then compares the number against the list linearly in
ascending order, the same algorithm AzOS uses for its profile, so the Linux column gets no cheaper filter than
the one beside it. Its default is `SECCOMP_RET_KILL_PROCESS`: an errno would let a missing entry time the
refusal and print a number for it. `tools/bench/linux_seccomp_launch/host-tests` keeps the list equal to
`abi_linux.rs`. `VSBENCH_SECCOMP_CANARY=1` makes the launcher call an unlisted system call after the install,
and the run passes only if the launcher dies there.

The filter sees `io_uring_setup` and `io_uring_enter`, and none of the operations the ring then runs: the
column's `ioring-*` figures pay the filter once per `io_uring_enter`, not once per operation.

## Lanes

`VSBENCH_LANES` is a comma list of section keys; unset runs every section but `scale`. The floors and the
unloaded yield run in every case. AzOS reads the list from `/fat/VSBLANES.TXT`, Linux from `/init`'s
environment.

| Key | Lanes |
|---|---|
| (always) | `syscall-floor`, `sched-yield`, `syscall-floor2`, the `yield` tail |
| `ipc` | `ipc-roundtrip`, `ipc-roundtrip-port`, the `ipc-rt` tail, `notify-wake-empty`, `notify-wait-eagain`, `ring-pingpong`, `ring-stream`, `frame-stream` |
| `mem` | `mmap+munmap`, `map+touch/pg`, `fault-anon` |
| `uaccess` | `uaccess-get-u32`: the kernel's accesses to user memory |
| `proc` | `fork+exit`, `fork+exit+wait`, `brk-grow/pg` |
| `thread` | `thread create+join`, `futex wake+wait rt`, `lock-contended` |
| `vdso` | `clock [rdtm]`, `clock [vdso]`, `clock [call]`, `getcpu [vdso]`, `getcpu [call]`, `taskinfo [call]`, `taskinfo [vdso]`, `sensor-read-call`, `sensor-read-vdso` |
| `ioring` | `ioring-nop xN`, `ioring-recv xN`, `ioring-tmr xN`, `ioring-rfix xN`, `ioring-idl xN`, `recv-call`, `sleep-until0` |
| `shell` | `spawn+wait`, `pipe-rw 64B`, `pipe+close`, `file-dup`, `file-ord 64B`, `tmp-ord 64B`, `cap-lookup` |
| `disk` | `file-write`, `file-wr+fsync` |
| `timer` | `timer-periodic 1ms`: wake-ups of a periodic timer and how late each came |
| `net` | `nic-egress`, `udp-roundtrip` |
| `tcp` | `tcp-bulk-tx`, `tcp-bulk-rx`, against a peer on the host (`tools/bench/vsbench_tcp_peer.py`), in a boot of their own (`VSBENCH_TCP`) |
| `switch` | `switch-loaded`, `ctxsw-loaded` |
| `chain` | `pipe-chain-3` |
| `scale` | system calls on several harts at once; only when named, and meaningful only at `-smp 4` |

A filtered run is for iterating on one change; it is not a comparison of the suite, and the seccomp column
refuses it. A path one kernel offers by neither route (`getcpu` on AzOS) is printed as such, not left out.

**Lanes kept out of the comparison** (`LANES_NOT_COMPARABLE`; each side still prints them):

| Lane | Why |
|---|---|
| `switch-loaded` | At `-smp 4` Linux's `sched_yield` re-elects the caller when nothing else is runnable on its CPU and AzOS switches every time; at `-smp 1` one operation holds four competitor yields on AzOS and about one on Linux. `ctxsw-loaded`, the same window divided by the context switches in it, is the lane that compares. |
| `sleep-until0`, `ioring-tmr xN` | A deadline already past: AzOS completes it inside the call, Linux arms an expired timer and completes it from the timer interrupt, so its side is interrupt-to-wake latency. |
| `ioring-rfix xN` | A registered-buffer receive, which Linux has for no socket receive; `recv-call` and `ioring-recv xN` are the pair. |

**AzOS lanes with no Linux object** (`justified_azos_only`): `sensor-read-call` (Linux has no sensor system
call), `sensor-read-vdso` and `taskinfo [vdso]` (Linux's vDSO publishes neither sensor data nor per-task
counters; `taskinfo [call]` against `getrusage` is the pair), and `ioring-idl xN` (no io_uring operation calls a
typed sensor).

## Running it

```sh
bash tools/bench/vsbench_compare.sh                     # the gate column, the product column, Linux
VSBENCH_SECCOMP=1 bash tools/bench/vsbench_compare.sh   # plus Linux under seccomp
VSBENCH_SMP=1 VSBENCH_ICOUNT=1 bash tools/bench/vsbench_compare.sh   # instruction counts, one hart
```

The gate row `bench: vsbench vs Linux` runs the second line from the robot configuration. The Linux images are
the `riscv64=`, `aarch64=` and `x86_64=` lines of `tools/bench/vsbench_linux.conf`, by default the kernels
`make fetch` builds from the pinned Linux tree ([building.md](building.md#fetching-what-the-build-needs)). The
script never downloads one.

| Variable | Effect |
|---|---|
| `QEMU` | The QEMU binary (default `qemu-system-riscv64`) |
| `VSBENCH_LINUX_IMAGE` | Another riscv64 Linux image |
| `CI_SKIP_VSBENCH_LINUX=1` | Run without the Linux half, and say so |
| `WAIT_SECS` | How long one boot may take (default 60) |
| `VSBENCH_WORK`, `VSBENCH_TARGET` | Logs (default `$AZOS_OUT/build/vsbench-compare`) and cargo target directories (default `$AZOS_OUT/target/vsbench-compare`) |
| `VSBENCH_ICOUNT=1`, `VSBENCH_SMP=<n>` | Instruction counts; the hart count (default 4) |
| `VSBENCH_RING_DET=0` | Skip the second measurement of the ring lanes |
| `VSBENCH_LAT=0` | Skip the Linux half of the gate's wake-up latency rows (`tools/bench/lat_linux/`) |
| `VSBENCH_TCP=0` | Skip the TCP boot |
| `VSBENCH_LANES=<keys>` | Run only these sections |
| `VSBENCH_GATE_ONLY=1` | Only the gate column, to compare a change of the gate kernel against itself (`tools/bench/vsbench_cost.sh`) |
| `VSBENCH_SECCOMP=1`, `VSBENCH_SECCOMP_STRICT=1`, `VSBENCH_SECCOMP_CANARY=1` | The seccomp column; count it; its canary |
| `VSBENCH_DISK_CACHE` | The QEMU cache mode of both sides' disk (default `writeback`), so the `disk` lanes compare `fsync` at the same durability |
| `VSBENCH_BLK_TRACE=1` | Trace every virtio-blk request and count the flushes per boot |
| `VSBENCH_BENCH_FEATURES` | Extra cargo features of the vsbench program on both sides, for the lane canaries |
