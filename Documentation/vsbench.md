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
- **No threshold on a time.** Runs of one binary spread too far for a timing threshold to be anything but false
  reds. The comparison asserts what survives the instrument (below) and prints its numbers for a person to read;
  the limits are on instruction counts ([The speed alarm](#the-speed-alarm)).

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
4. the gate kernel printed the `bench-minimal` line;
5. the product column measured `sensor-read-call` and `sensor-read-vdso`: the task that acquires the encoder is
   one of those the gate kernel parks, so its column says it has no reading and gives no number.

A kernel built to run the benchmark (cargo feature `vsbench-row`, which `bench-minimal` implies) declares the rows
its lanes need whatever the volume's configuration lists: `VSSRV.ELF`, the server of the `ipc` lanes; page tables
for the addresses the `mem` lanes go through; and room in `TOOLBOX.ELF` for the 100 KiB of arguments of
`spawn-100KiB-argv` and `spawn-100KiB-pers`. The riscv64 boots run on the gate's hart (`tools/gate/qemu_rv.py`),
which has Zkr: on QEMU's default one nothing credits the entropy pool and `getrandom-*` is refused.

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

`VSBENCH_LANES` is a comma list of section keys; unset runs every section but `scale`, `tp`, `cyclic`, `idle` and `domain`. The floors and the
unloaded yield run in every case. AzOS reads the list from `/fat/VSBLANES.TXT`, Linux from `/init`'s
environment.

| Key | Lanes |
|---|---|
| (always) | `syscall-floor`, `sched-yield`, `syscall-floor2`, the `yield` tail |
| `ipc` | `ipc-roundtrip`, `ipc-roundtrip-port`, the `ipc-rt` tail, `notify-wake-empty`, `notify-wait-eagain`, `ring-pingpong`, `ring-stream`, `frame-stream` |
| `mem` | `mmap+munmap`, `map+touch/pg`, `fault-anon` |
| `uaccess` | `uaccess-get-u32`, `uaccess-cstr-7`, `uaccess-cstr-256`, `uaccess-read-8`, `uaccess-read-4k`, `uaccess-read-64k`: the kernel's accesses to user memory; `file-read-1m`: 1 MiB from an open RAM file, `NODE_READ` against `pread64` |
| `proc` | `fork+exit`, `fork+exit+wait`, `brk-grow/pg` |
| `thread` | `thread create+join`, `futex wake+wait rt`, `lock-contended` |
| `vdso` | `clock [rdtm]`, `clock [vdso]`, `clock [call]`, `getcpu [vdso]`, `getcpu [call]`, `taskinfo [call]`, `taskinfo [vdso]`, `sensor-read-call`, `sensor-read-vdso` |
| `ioring` | `ioring-nop xN`, `ioring-deep xN` (the same on a ring of 1024 entries), `ring-setup xN` (a ring of N entries made and given back), `ioring-recv xN`, `ioring-tmr xN`, `ioring-rfix xN`, `ioring-idl xN`, `recv-call`, `sleep-until0` |
| `shell` | `spawn+wait`, `pipe-rw 64B`, `pipe+close`, `file-dup`, `file-ord 64B`, `tmp-ord 64B`, `cap-lookup` |
| `disk` | `file-write`, `file-wr+fsync` |
| `timer` | `timer-periodic 1ms`: wake-ups of a program-armed periodic sleep and how late each came; `periodic-1khz`: the same for a timer the kernel re-arms |
| `net` | `nic-egress`; `net-pps-64` and `net-pps-1500`, the sustained rate of 64-byte and 1518-byte frames; `udp-roundtrip` |
| `tcp` | `tcp-bulk-tx`, `tcp-bulk-rx`, against a peer on the host (`tools/bench/vsbench_tcp_peer.py`), in a boot of their own (`VSBENCH_TCP`) |
| `nicq` | `nicq-tx-pps`, `nicq-rx-pps`: 64-byte frames through a NIC queue the program holds (`Cap<NicQueue>`; `AF_XDP` in copy mode on Linux), in a boot with a second NIC (`tools/bench/vsbench_nicq.sh`) whose other end is `tools/bench/vsbench_l2_source.py`; the receive lane gives no number when the guest lost nothing, for then it measured the source; only when named |
| `switch` | `switch-loaded`, `ctxsw-loaded` |
| `chain` | `pipe-chain-3` |
| `scale` | system calls on several harts at once; only when named, and meaningful only at `-smp 4` |
| `sched` | `sched-wake p99`, `hackbench -T -p`: see [Scheduler lanes](#scheduler-lanes) |
| `cyclic` | `cyclic-load p99`, `cyclic-load max`; only when named |
| `domain` | `domain-share`, `domain-cap`; only when named (see below) |
| `idle` | `idle-wakeups/s`: timer interrupts per second of an idle system (below); only when named |

### The cost of the type zones

`PMM_TYPE_ZONES` keeps the frames of page tables and rings on lists of their
own. Two AzOS builds that differ in that option alone show what it costs:
`ring-setup x32` and `ring-setup x1024` for the ring zone, `spawn+wait` and
`fork+exit+wait` for the page tables an address space takes and gives back.

### Scheduler lanes

Each lane has the same code on both sides and prints a `[VSBENCH] … ns/op` line that `vsbench_compare.sh` pairs by label, a detail line (CPUs, spinners that ran, samples) and a `tail` line with p50, p99 and max.

- `sched-wake`: one messenger thread stamps the clock and wakes a sleeping worker through a futex; the worker records how late after the stamp it ran. Two fair spinners per CPU keep every CPU busy. The number is the p99 over 500 wakes, as in schbench, which reports the p99 wake latency rather than a mean.
- `hackbench -T -p`: 2 groups of 2 senders and 2 receivers, threads of one process, one pipe per sender and receiver pair, 64-byte messages, 500 from every sender to every receiver. The threads wait on a gate, so the window is the traffic. The number is ns per message. The group is smaller than hackbench's default 10 + 10 because AzOS holds at most 8 pipes per process and a pipe has one writer and one reader; both sides run the same shape.
- `cyclic-load`: one real-time thread per CPU (at most 4) sleeps to absolute deadlines 1 ms apart while two fair spinners per CPU run; the number is how late each wake is (p99 and max over all threads). AzOS declares the class with `SYS_SCHEDCTL` on the row's `time` endpoint, Linux with `SCHED_FIFO`; a side that is refused the class prints a `FAIL rc=` line and no number.

The CPU count is not read: a probe runs 8 threads that read the CPU they are on and counts the distinct ids. A lane refuses its number when fewer spinners ran than there are CPUs. Features `sched-no-load-canary` (no spinners) and `hackbench-lost-canary` (receivers do not count) must each make their lane refuse.

The Linux side prints `[VSBENCH] linux twin <key>=<value>` before these lanes: kernel release, command line, preemption model, cpuidle driver and governor, haltpoll, meltdown and spectre_v2 mitigation state. A value the initramfs cannot read prints `unavailable`; the tick rate is not read. A parity claim quotes those lines with its numbers. Run under TCG, the numbers have the right shape and no absolute value: a threshold is set from a run on HVF or KVM only.

### Periodic timer

`timer-periodic` sleeps to one absolute deadline after another, the program re-arming each. `periodic-1khz` arms one timer that repeats every millisecond and blocks for each wake: on AzOS a port timer (`PORT_BIND` with an interval on the monotonic clock, one `PORT_WAIT` per wake, the event's code the periods it stands for), on Linux a `timerfd` on `CLOCK_MONOTONIC` with an interval and one `read` per wake (the count it returns is the same). Both take the first expiry 1 ms after one read of the clock. The line is `[VSBENCH] <side> periodic-1khz: wakes=N late_ns mean=.. p50=.. p99=.. max=.. coalesced=..`: how late each wake came after the newest period it stands for, and how many periods shared a wake with a later one.

A lane refuses, with no number, when the timer cannot be made (the AzOS side needs a Domain that may create a port), when a wait fails, and when the wakes span less than nine tenths of the periods they stand for. Feature `periodic-no-wait-canary` makes the wait return at once, and the lane must refuse. The two Linux calls are in the launcher's allow list.

### Allocator under threads

`userspace/bench/mallocbench` is one `std` program for both sides: `std::alloc::System` is `azos_ualloc` with its per-thread cache on `*-unknown-azos` and glibc `malloc` on Linux. Build it for Linux with `cargo build --release` on a Linux host, and for AzOS with the SDK. Each thread keeps 32 live blocks and replaces one at a time, chosen by a PRNG, so a block lives for a few dozen allocations.

| Lane | Work |
|---|---|
| `malloc-st` | one thread, blocks of 16 B to 1 KiB |
| `malloc-mt` | up to 4 threads, the same sizes, each on its own blocks |
| `malloc-xfree` | one thread allocates, another frees: every chunk is freed by a thread that did not take it |
| `malloc-big` | up to 4 threads, blocks of 2 KiB to 64 KiB, which no per-thread cache serves |

The line is `[MALLOCBENCH] <side> <lane> = <ns> ns/op (threads=N ops=M)`, the wall time of the window over the pairs one thread made, so `malloc-mt` reads the same as `malloc-st` when the allocator scales and higher when threads wait for each other. Every block is checked when it is replaced; a changed block refuses the lane (`malloc-corrupt-canary` changes one on purpose and every lane must refuse). A machine with one CPU refuses the multi-thread lanes. The numbers compare across kernels only from a run on HVF or KVM, as above.

### Per-Domain share and ceiling

`domain-share` forks one hog into group A and three into group B, equal weight, and prints the share of group A
in permille (500 is equal per group, 250 equal per task) and the window divided by the context switches in it.
`domain-cap` puts four hogs and one 1 ms periodic task into a group capped at 25 percent of one CPU, and prints
the hogs' use against one hog's solo speed and the periodic task's wake lateness (`p50`, `p99`, `max`). The
groups are Domains on AzOS and cgroup v2 groups with `cpu.weight` and `cpu.max` on Linux; the harts are the
boot's (`-smp`). The Linux side prints `domain-config`: kernel version string (preemption model), `HZ`,
the cgroup v2 controllers and `cpu.max.burst` (`absent` before Linux 5.14).

A lane refuses, with no number, when a hog is missing, did not reach its group or started after the window
opened, and when the kernel reports the same group for both sides (`domain-share-one-domain-canary` builds the
lane that way, and `tools/bench/vsbench_domain_gate.py LOG --canary` requires the refusal). A kernel with no
per-Domain share or ceiling prints that and no number: the AzOS side does until the kernel has the control.

With `PMM_COUNTERS=y`, the AzOS `map+touch/pg` batch has `PMM begin` and `PMM end` lines in the serial log.
Subtract the two `[PMM-COUNTERS]` snapshots with the marker's TID between those lines. The deltas count system-wide
PCP refill attempts and buddy-lock spin iterations. The window includes concurrent work. The benchmark brackets it with queries for its own task ID
that set `TASKINFO_PMM_SNAPSHOT`; a `DOMAIN_TASKINFO` without that bit prints nothing.
Both queries run outside the timed interval. The Linux comparison uses
per-CPU refill batches and `perf lock contention`.

A filtered run is for iterating on one change; it is not a comparison of the suite, and the seccomp column
refuses it. A path one kernel offers by neither route (`getcpu` on AzOS) is printed as such, not left out.

**Lanes kept out of the comparison** (`LANES_NOT_COMPARABLE`; each side still prints them):

| Lane | Why |
|---|---|
| `switch-loaded` | At `-smp 4` Linux's `sched_yield` re-elects the caller when nothing else is runnable on its CPU and AzOS switches every time; at `-smp 1` one operation holds four competitor yields on AzOS and about one on Linux. `ctxsw-loaded`, the same window divided by the context switches in it, is the lane that compares. |
| `sleep-until0`, `ioring-tmr xN` | A deadline already past: AzOS completes it inside the call, Linux arms an expired timer and completes it from the timer interrupt, so its side is interrupt-to-wake latency. |
| `ioring-rfix xN` | A registered-buffer receive (Kconfig `IORING_REGBUFS`, enabled by default on the server preset; the lane says so and is not run without it), which Linux has for no socket receive; `recv-call` and `ioring-recv xN` are the pair. |

**AzOS lanes with no Linux object** (`justified_azos_only`): `sensor-read-call` (Linux has no sensor system
call), `sensor-read-vdso` and `taskinfo [vdso]` (Linux's vDSO publishes neither sensor data nor per-task
counters; `taskinfo [call]` against `getrusage` is the pair), and `ioring-idl xN` (no io_uring operation calls a
typed sensor).

### Idle wake-ups

`idle-wakeups/s` is the energy lane: how often the timer interrupt wakes an idle system. vsbench reads a
count of timer interrupts on every CPU, sleeps through one 30 s window with nothing else of its own running,
reads it again and prints `[VSBENCH] <side> idle-wakeups/s: irqs=N window_ms=M per_s_x100=R` (no ns/op
figure), or `unavailable` when the kernel exposes no count. AzOS counts its timer-interrupt entries on every
hart, read from the vDSO page without a trap. Linux sums the per-CPU columns of the timer row of
`/proc/interrupts` (`LOC:` on x86_64, `arch_timer` on aarch64, `riscv-timer` on riscv64), with `/proc` mounted
by vsbench when the initramfs has none; neither read causes a timer interrupt. Every timer interrupt counts,
whoever armed it: a console poller, a watchdog keepalive on hart 0 or a service's periodic timer is part of
what that kernel pays idle. The gate column parks every task but the idle task and vsbench, so it measures the
kernel itself; the product column adds what its services arm.

The window is long against the periods it measures: a periodic source lands one interrupt more or fewer
depending on its phase at the window's edges, 1/30 per second each. The sleeper's own wake-up is one
interrupt on both sides, so a count of 0 means the counter did not move.

`tools/bench/vsbench_idle_gate.py` judges it: AzOS fails above the Linux rate plus the larger of 1.0 wake-up
per second and 10 % of the Linux rate, and either side missing, `unavailable`, with a window under 30 s or a
count of 0 fails too. `vsbench_compare.sh` runs it for both AzOS columns, `vsbench_aarch64.sh` for aarch64
and `vsbench_x86_64.sh` for x86_64, whenever `idle` is named; each adds the window to its boot wait. Run it
alone (`VSBENCH_LANES=idle`) so no other section leaves anything behind.

## Charge fences at block 26

Use the same `VSBENCH.ELF` built with `charge-fence-cost` on both kernels of each ISA.
Run the `mem` section with `driver-swap` enabled, one CPU and `-icount shift=0,sleep=off`.
Keep the preset, disk and clock settings identical across the pair. Block 25 is
`35077f8944` and the tested block 26 kernel is `67027ea11d`.

The extra clock reads bracket the map and unmap of the first-touch workload.
`map-anon` and `unmap-anon` count one mapping per operation. `fault-anon` counts one page.
For each of `riscv64`, `aarch64` and `x86_64`, run
`python3 tools/bench/bench_alarm.py charge-fence <isa> <before.log> <after.log>`.
A loss over 2% on any lane calls for another design.

## The speed alarm

`tools/bench/vsbench_alarm.sh check riscv64 aarch64 x86_64` boots the gate kernel of each ISA on its pinned robot
configuration under `-smp 1 -icount shift=0,sleep=off`, where a nanosecond is an instruction, and
`tools/bench/bench_alarm.py` holds each lane to its line of `tools/bench/base/<isa>.tsv` (lane, metric, value, the
commit it was measured on, why it moved). The value is the lane's `instr/op`, or its `ns/op` when it printed no count
and does not wait. Host load does not reach either number.

| Lane | Red above the base by |
|---|---|
| up to 100,000 instructions | 1 %, at least 3 instructions |
| longer | 0.5 % |
| `cap-lookup`, `recv-call`: the use of a handle already open | 4 instructions |
| `file-read-1m` | 0.1 % |
| `file-write 4K`, `switch-loaded`, `ctxsw-loaded`, `hackbench -T -p`: the disk or the scheduler's choice moves the work | 5 % |
| context switches per operation (`ipc-roundtrip`, `pipe-pingpong`) | one more |

Also red: a lane of the base that gave no number, a lane with no base, a `FAIL rc=` line, and a lane that became
over 2 % cheaper (over its limit, where that is wider) until the gain is recorded. A smaller move is printed. Not
judged: lateness (`timer-*`, `periodic-*`, `sched-wake`, `cyclic-load`), `file-wr+fsync`, which has the host's disk in
its time and no count, and the network lanes, which `tools/bench/net_lane_gate.py` holds. What a count cannot show is
left to a board: caches, TLB, barriers, contention.

```sh
bash tools/bench/vsbench_alarm.sh boot riscv64 aarch64      # the logs, on the tree that is to be the reference
python3 tools/bench/bench_alarm.py record riscv64 --commit <sha> --reason "<why>" <log>
python3 tools/bench/bench_alarm.py diff riscv64 <log of the base> <log of the branch>
```

`record` moves only the lines `check` calls red, so a series of small losses is measured against the first value and
not the last. `diff` judges two runs without the base file: a branch against the tree it was cut from. Its red lanes
are the slower ones and those the branch lost.

`tools/bench/vsbench_alarm.sh canary <isa>` builds the kernel with `bench-slow-canary`, which turns a short loop at the
start of every system call: `syscall-floor`, `clock [call]` and `ipc-roundtrip` must be over their limit and
`clock [rdtm]` and `clock [vdso]`, which do not enter the kernel, must not. The gate runs both, per ISA.

`tools/bench/vsbench_alarm.sh time <isa>` boots the same kernel three times (`ALARM_RUNS`) without `-icount`. Each
lane's time is the median of its `ns/op` over the boots and its spread the largest less the smallest;
`bench_alarm.py time` holds them to `tools/bench/base/<isa>-time.tsv`. A median over the base's by more than the
larger of the two spreads (at least 3 ns) is red, and so is a lane one boot missed or one with no base. A gain is
printed, not red, and so is a run whose spread is over twice its base's: the limit then grew with the run's noise.
Lanes that wait are not timed. `bash tools/bench/vsbench_alarm.sh time-boot <isa>` gives the logs for
`bench_alarm.py record-time <isa> --commit <sha> --reason "<why>" <log> <log> <log>`.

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
