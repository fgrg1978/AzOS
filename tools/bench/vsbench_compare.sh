#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# vsbench: run the same ring-3 work on AzOS and on Linux/riscv64, under the
# same QEMU, and compare what was MEASURED — not how fast it was.
#
# ## Why this exists
#
# The hardware gate is conditional on "vsbench with parity against Linux or a
# justification per measurement". That condition used to be checked
# by hand, once. Nothing re-ran it, and the Linux half was not even built
# by `make userspace` — long enough for its `fork_exit` lane to accumulate a
# comment saying the reap "should be taken back in" and dead code marked "kept
# for when this lane measures the full life cycle again".
#
# ## What is asserted, and what deliberately is NOT
#
# **NOT asserted: timings, ratios or thresholds.** Five runs of the same AzOS
# binary spanned 246,450-332,975 ns/op on `fork+exit` alone —
# about 35% — and the "x floor" ratios moved 73x-184x because the floor itself
# oscillates. A threshold over that produces false reds, and a false red in a
# gate is worse than no check: it trains the reader to ignore it.
#
# `switch-loaded` was bimodal — 33,964 / 32,416 / 2,822 ns/op across three runs
# of the same binary — and the note here used to guess at the
# host being busy. **ATTRIBUTED, and it was not the host.**
#
# Linux is measured in the same runs on the same machine and stayed inside
# 3,460-4,738 while AzOS spanned 3,276-59,926. A busy host moves both.
#
# The low mode is the broken one: the lane's four "competitors" were not
# competing, so it measured an unloaded yield under a loaded label. Reproduced
# deliberately by making the peers return without yielding (3,602 against a
# 3,336 unloaded yield), and then caught in the wild 1 boot in 12 — the lane
# refused at 3,280 against a 3,418 unloaded yield.
#
# **ATTRIBUTION ATTEMPTED AND INCONCLUSIVE (11-09).** If hart placement were
# the cause — four peers, four harts, and the measurer sometimes alone on its
# own — then FEWER harts would mean more collisions and fewer refusals. Ten
# boots at `-smp 2` and ten at `-smp 4` both gave zero. Counting the earlier
# capture that is 1 in 22 at `-smp 4` and 0 in 10 at `-smp 2`: a base rate near
# 4-8% cannot be separated from zero at that sample size, so the rate
# comparison decides nothing either way. Attributing it needs ~100 boots per
# configuration or a probe printing each forked peer's hart. Not chased,
# because the guard already keeps the bad measurement out of the number, and
# the lane is out of the comparison column anyway.
#
# **THE ~33 k / ~50 k SPLIT IS PLACEMENT, AND IT IS MEASURED (13-09).** A
# different bimodality from the refusals above: both modes are healthy runs
# with 500 real switches. `DOMAIN_TASKINFO` now reports the caller's hart, and the
# lane prints where the measurer and each peer ran (`switch-loaded hart:`),
# outside every measured batch. Over 20 boots of one frozen binary the mode was
# exactly k, the number of peers on the measurer's hart: k=1 → 31,454-34,878
# ns/op (4 boots), k=2 → 47,710-52,878 (16), no overlap, no task changed hart.
# Two tasks per round against three is the 1.5x between the modes. So a
# `switch-loaded` number is only meaningful next to its k.
#
# That capture also corrected the first guess. The run that first showed the
# fast value ALSO had `ipc-roundtrip` at 998,290 ns and no `udp-roundtrip`
# line, which read like a boot with forked processes broken; the captured
# recurrence had both lanes normal. Coincidence, not signature.
#
# The lane now refuses to print a number at or below the unloaded yield and
# always reports the ratio to it — see `loaded_switch_lane`. A healthy AzOS
# run is 10-19x; Linux is legitimately ~1.4x, which is why the check is an
# impossibility and not a threshold.
#
# **AND THEN THE COUNTERS SETTLED IT (11-09).** Both sides now report real
# context switches — AzOS through `DOMAIN_TASKINFO`, Linux through `getrusage` —
# and `switch-loaded` turns out not to be comparable AT ALL:
#
#     azos:  500 voluntary + 3 preempted over 500 yields
#     linux:     0 voluntary + 0 preempted over 500 yields
#
# Linux's `sched_yield` re-elects the running task when nothing else is
# runnable on its CPU, so its 5,370 ns was the cost of LOOKING and ours was 500
# real switches. Do not read that lane as a context-switch comparison in either
# direction.
#
# `ipc-roundtrip` is the lane that compares, because both sides BLOCK there and
# both must switch — measured 1010 switches against 1000 over the same 500
# round trips:
#
#     azos:  45,059 ns per switch
#     linux:   74,056 ns per switch
#
# So on the only lane where the question is well posed, AzOS is ~1.6x FASTER
# per context switch, not 11x slower.
#
# **WAVE 15: THE 11-09 COUNTERS WERE AT `-smp 4`; AT `-smp 1` THE REASON
# CHANGED, AND THE LANE STAYS OUT FOR A DIFFERENT ONE.** At one hart Linux
# does switch (0 voluntary + 479-500 preempted over 500 yields), but the
# competitors' own stamps (see `loaded_switch_lane`) show what one op holds:
#
#     azos:  4.00 competitor yields per measurer yield (round-robin of five)
#     linux: 0.50-0.95 (CFS -- the reference kernel is 6.4-rc4, not EEVDF -- re-picks the measurer after about one)
#
# so `switch-loaded` is ~5 yields of work on AzOS and ~2 on Linux. And both
# sides had a sixth task in the window: `udp-roundtrip`'s echo, left polling
# `recv` + yield for the rest of the run (now stopped, `Net::net_stop_echo`;
# AzOS's `SWITCH_CENSUS` named its slot). The comparable number is
# `ctxsw-loaded`: the same window divided by the context switches inside
# it, on both kernels.
#
# **`switch-loaded` IS THEREFORE EXCLUDED FROM THE COMPARISON COLUMN** (see
# `LANES_NOT_COMPARABLE` below) and kept only as a AzOS-side number. It is
# still worth having: it is the one measure of what a context switch costs this
# kernel under load, and its refusal guard caught a bad boot 1 run in 12. What
# it is not is a number to put beside Linux's, and a lane that does not compare
# sitting inside a comparison table is an invitation to cite it.
#
# Asserted instead:
#   1. Both sides RUN to completion — asserted as "the last lane is present",
#      not as a marker line; see `completion_lane` for the run that showed why.
#   2. Neither side reports a lane failure (`FAIL rc=`).
#   3. Every lane AzOS measures has a Linux counterpart — "parity or a
#      justification per measurement". The
#      justification is an explicit table, `justified_azos_only` below: one
#      lane label and a one-line reason per row, for a lane Linux has no object
#      to measure. Consulted in both directions:
#        a. a AzOS (gate) lane missing on Linux and NOT in the table fails;
#        b. a table row for a lane Linux DOES report fails (stale: a number
#           now exists, and a reason saying it cannot is false);
#        c. a table row for a lane the gate column did not measure fails
#           (stale: the lane was renamed or removed, and the row justifies
#           nothing).
#      The justified lanes and their reasons are printed on every run, and the
#      table shows `justified` in their Linux cells rather than a bare `-`.
#   4. The gate AzOS column booted a `bench-minimal` kernel: its own log
#      shows the scheduler's banner (see "Two AzOS columns" below).
#
# (1)-(3) are asserted on the gate column; the product column's are reported.
#
# (3) is the one with teeth. A lane silently dropped from either side is
# exactly how "we have parity" rots into a claim about a build nobody runs. The
# direction is deliberate: Linux may measure MORE than we do (it has `getcpu`,
# which this kernel offers by neither path and says so in its own output), but
# a AzOS lane with no counterpart means the comparison stopped covering it.
# The table exists so that "no counterpart" is a decision written down per
# lane, not a gap: 27 AzOS-only lanes were added once, the gate went
# red on all of them, and 24 got a real Linux counterpart (`futex`, a
# `MAP_SHARED` SPSC ring, `getrusage`, a pipe, `clock_nanosleep`, `io_uring`;
# see `userspace/bench/vsbench/src/abi_linux.rs`). Only the three below are rows.
#
# The numbers are printed side by side for a human to read. That is what they
# are for.
#
# ## Two AzOS columns
#
# The same VSBENCH.ELF, from the same disk image, is booted on two kernels,
# each built here into its own cargo target directory:
#
#   GATE:azos-min  `--features qemu,bench-minimal`: `idle` and `autorun` run,
#                    every other task is parked. The hardware gate reads this
#                    column against Linux, which also runs a single process.
#   azos-product   `--features qemu,vsbench-row`: the full daemon set, published beside
#                    it so what the daemons cost is visible. Its findings are
#                    printed and do not change the exit status.
#
# The gate column is REFUSED unless its own log carries the banner the
# scheduler prints the first time it parks a task under `bench-minimal`
# (`task_create_affinity`, crates/core/sched/src/scheduler.rs). A product log that
# carries the banner fails the run as well: that would be a second
# bench-minimal kernel under the product label. The log rather than the image,
# because the banner in the log shows the feature reached the scheduler of the
# kernel that actually booted.
#
# ## The Linux image is an environment decision
#
# This script neither downloads nor builds a `riscv64` Linux. The image is
# the `riscv64=` line of tools/bench/vsbench_linux.conf (a host setting, not a
# kernel option), overridden by the env var `VSBENCH_LINUX_IMAGE`. The
# default is the pinned Linux tree's release (defconfig + virtio/vfat/devtmpfs/
# initramfs/TCP built in, PREEMPT_NONE, HZ=250), built by `make fetch` under
# $AZOS_OUT/build/vsbench-linux (tools/bench/vsbench_linux_in.sh). Another
# kernel stays selectable with `VSBENCH_LINUX_IMAGE=<path>`. Absent, this fails —
# unless `CI_SKIP_VSBENCH_LINUX=1`, the same shape `CI_SKIP_QEMU=1` already
# has, so a machine without the reference kernel can still run the rest of
# the gate without the skip being silent.
#
# ## The Linux + seccomp column (`VSBENCH_SECCOMP=1`)
#
# AzOS runs vsbench under its image profile, so
# Linux gets a column under an equivalent filter too, beside the unfiltered
# Linux column, which stays.
#
# The benchmark is the SAME Linux ELF, unmodified. `tools/bench/linux_seccomp_launch`
# is `/init` in its initramfs: it sets `PR_SET_NO_NEW_PRIVS`, installs a
# seccomp-bpf allow-list of exactly the syscalls vsbench's Linux side issues
# (`tools/bench/linux_seccomp_launch/src/allow.rs`, plus the launcher's own
# `execve`), default `SECCOMP_RET_KILL_PROCESS`, and execs `/vsbench`. The
# filter survives `execve` and every forked peer inherits it.
#
# A syscall missing from the list KILLS instead of returning an errno, so it
# cannot print a number. How a kill shows up in this script's output:
#   - `[VSBENCH-SECCOMP] launcher FAIL:` — the filter could not be installed or
#     `/vsbench` could not be exec'd. The launcher never execs vsbench
#     unfiltered.
#   - PID 1 killed (vsbench itself): `filter installed` with no lanes, or not
#     all of them, after it. The kernel's `Attempted to kill init!
#     exitcode=...` value is printed for the reader and not matched: which
#     value SIGSYS produces for init on this kernel is not verified.
#   - A forked peer killed: init does not panic; the parent's lane reports
#     `FAIL rc=` or has no number.
#   - Either way, a lane the unfiltered Linux column measured in the same run
#     and this column did not is reported as pointing at the filter: same
#     binary, same kernel, same QEMU.
#   - An `audit: type=1326 ... syscall=<n>` record names the call when the
#     kernel emits one. Printed if present, not relied on.
#
# Off by default. Its failures are reported and do not change the exit status
# unless `VSBENCH_SECCOMP_STRICT=1`. `VSBENCH_SECCOMP_CANARY=1` passes
# `VSBENCH_SECCOMP_CANARY=1` on the guest command line: the launcher then calls
# `getppid` (173, not listed) after installing the filter, and that run passes
# only if the launcher dies there.
set -u
if [ "${1:-}" = --idle-wakeups ]; then
    shift
    exec python3 "$(dirname "$0")/vsbench_idle.py" "$@"
fi
# Outputs live under $AZOS_OUT (tools/lib/out_dir.py), never in the checkout.
AZOS_OUT="${AZOS_OUT:-$(python3 "$(dirname "$0")/../lib/out_dir.py")}"; export AZOS_OUT

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/lib/kconfiglib.sh"
QEMU="${QEMU:-qemu-system-riscv64}"

# ── VSBENCH_ICOUNT=1: measure instructions instead of nanoseconds ───────────
#
# WHY THIS EXISTS. The wall-clock lanes cannot resolve the difference they are
# most often asked about. Five runs of the same two binaries, on
# a host at load 1.3-6.8, put `syscall-floor` anywhere from 11% BELOW Linux to
# 14% ABOVE it -- and an earlier single run of that spread had been recorded as
# a "+12% regression" and chased. The lane was measuring the host.
#
# `-icount shift=0` makes the vCPU advance virtual time by one unit per
# instruction, so a lane's "ns/op" becomes an instruction count: deterministic,
# identical across runs, and blind to whatever else the Mac is doing. The same
# two binaries then read 334 (AzOS) against 237 (Linux) every time.
#
# WHAT IT IS NOT. It is not a speed measurement: it counts instructions, not
# the cost of each one, and QEMU's own translation cost disappears from it. A
# lane that waits on a device or sleeps is distorted -- `sleep=off` keeps the
# guest running rather than idling to the next deadline, which is right for the
# syscall lanes and wrong for anything that measures waiting. Use it to compare
# code paths, and the ordinary run to compare times.
#
# A plain string, NOT an array: this file runs under `set -u`, and
# `"${arr[@]}"` on an EMPTY array is an unbound-variable error in bash 3.2 --
# which is what `#!/usr/bin/env bash` finds on this Mac. The array version
# worked when the mode was on and would have killed every default run.
VSBENCH_ICOUNT="${VSBENCH_ICOUNT:-0}"
ICOUNT_ARGS=""
# `-seed`: the guest's random bytes (KASLR, ASLR, the pool) are the same in every counted boot.
if [ "$VSBENCH_ICOUNT" = "1" ]; then ICOUNT_ARGS="-icount shift=0,sleep=off -seed 1"; fi
# The gate's riscv64 hart (Zkr): on the stock one nothing seeds the pool and the entropy lanes are refused.
qemu_rv() { QEMU="$QEMU" exec python3 "$REPO_ROOT/tools/gate/qemu_rv.py" "$@"; }

# ── VSBENCH_SMP: hart count, and why 1 is the only DETERMINISTIC setting ─────
#
# `-icount` alone is not enough. It makes a lane reproducible only when the
# lane's cost does not depend on WHEN another hart picks up work, and at the
# default `-smp 4` the process lanes do. Measured, three runs of the
# same unchanged binaries at `-smp 4`: `syscall-floor` read exactly 314/237
# every time (one hart, tight loop), while `fork+exit` on the LINUX side --
# nothing changed between runs -- produced 122,410 / 2,259,292 / 3,661,717, a
# 33x spread with no failure in any run. An 18% "improvement" measured against
# that is noise, and was.
#
# `VSBENCH_SMP=1` with `VSBENCH_ICOUNT=1` is bit-exact. The same three lanes,
# twice: fork+exit 293,982 / 293,982, fork+exit+wait 402,202 / 402,202,
# ipc-roundtrip 4,021 / 4,021. That resolves a SINGLE instruction, which is
# what an A/B on a kernel path actually needs.
#
# WHAT CHANGES WITH IT, and why it is not the default. One hart is a different
# machine, not a quieter one: absolute numbers move a long way (AzOS's
# `ipc-roundtrip` 10,428 -> 4,021), and a lane whose cost is a POLLING LOOP
# inverts, because the thing it waits for can no longer run beside it --
# Linux's `fork+exit+wait` goes 587k -> 2,112,380 and hands AzOS a 5.2x
# "win" that is an artifact of the wait, not of the fork. So: `-smp 4` stays
# the default and every recorded baseline keeps its meaning; use
# `VSBENCH_SMP=1` to A/B a change against ITSELF, and never to quote a
# AzOS-vs-Linux ratio on a lane that polls.
VSBENCH_SMP="${VSBENCH_SMP:-4}"

# ── VSBENCH_RING_DET: the ring lanes again, under one TCG thread and -icount ─
#
# `ring-pingpong` in the
# gate column read ~550,000 ns/op against ~148,000 in the product column, same
# kernels, host load ~40. Measured: under MTTCG (the default) each exchange
# wakes a HALTED vCPU of the parked gate column, and that host-thread wake
# scales with host load; under `-accel tcg,thread=single` the gap closed, and
# under `-icount` the gate column read 14,001 against the product's 218,521.
# The lane measured the host. The product column does not show it because its
# daemons keep those vCPUs running.
#
# So the gate column's ring lanes (`ring-*`, the shared-memory SPSC ring,
# `ioring-*`, the submission ring, and `frame-stream`) are measured a second time, on a second
# boot of the SAME kernel-min kernel and the SAME Linux initramfs, both under
# `-accel tcg,thread=single -icount shift=0,sleep=off` at the same `-smp`
# (`-smp 1` would put client and server on one hart and change what the lane
# measures). Their numbers are instruction counts, printed in a table of their
# own, and assertions 1-3 hold for that pass too: both sides reach the last
# lane, no lane fails, every AzOS ring lane has a Linux counterpart.
# `ioring-tmr` stays out of the comparison for the reason `LANES_NOT_COMPARABLE`
# gives. The wall-clock table keeps its ring rows; read this table for them.
# `-icount` already runs one TCG thread; `thread=single` is written out so the
# line says what it measures. `VSBENCH_RING_DET=0` skips the pass; it is
# skipped anyway when `VSBENCH_ICOUNT=1`, where every lane already runs so.
VSBENCH_RING_DET="${VSBENCH_RING_DET:-1}"
RING_DET_ARGS="-accel tcg,thread=single -icount shift=0,sleep=off"
RING_LANES_RE='^(ring-|ioring-|frame-stream)'

# ── VSBENCH_LAT: the Linux half of the gate's `lat:` and tail rows ─────────
#
# The gate's `lat: riscv64 wake-up under load` row (kernel/src/lat_smoke.rs)
# and the periodic-wake tail smoke (kernel/src/smokes/tail_smoke.rs) measure
# AzOS's wake-up latency in the kernel, under -smp 1 -icount shift=0,sleep=off.
# Their Linux counterparts are tools/bench/lat_linux/{lat,tail}.c, booted as
# /init of the same Linux image this script compares against, on a copy of
# disk-vsbench.img, by tools/bench/lat_linux/run.sh. This pass prints their
# `[LATLX]` and `[TAIL]` lines after the tables. Not counted: no assertion
# reads them, a failed or skipped pass (no clang at LX_CC) is reported and
# does not change the exit status; each boot waits at most 2 x WAIT_SECS. It
# runs with the Linux half and the full lane set only; `VSBENCH_LAT=0` skips it.
VSBENCH_LAT="${VSBENCH_LAT:-1}"

# ── VSBENCH_TCP: TCP bulk to a host peer, both kernels ───────────
#
# `tcp-bulk-tx` and `tcp-bulk-rx` move TCP_BULK_BYTES (4 MiB) one way each
# between the guest and `tools/bench/vsbench_tcp_peer.py` on the host, over QEMU
# user networking (`-netdev user`, the host is 10.0.2.2), the same QEMU line
# for both kernels. They need a NIC, which the main boots do not have (adding
# one would move `nic-egress` on both sides), so they run in a pass of their
# own: one more boot of the PRODUCT kernel and of the Linux initramfs,
# filtered to the `tcp` section, always under `-icount shift=0,sleep=off` at
# `-smp $VSBENCH_TCP_SMP` (1 by default), with the `net` section too: its
# `nic-egress` lane is the one that reaches a driver, and only a boot with a NIC
# measures it. `VSBENCH_TCP_AZOS_APPEND` is the AzOS kernel command line of that
# boot (a `canary=` for the lane gate's canary row). Linux gets `ip=` on its command
# line; AzOS's compiled default address is already 10.0.2.15/24 gw 10.0.2.2.
#
# WHY THE PRODUCT KERNEL, not the gate's `bench-minimal` one: AzOS's TCP
# needs its `net-poll` task, which `bench-minimal` parks. `connect` waits for
# the ARP reply and the SYN-ACK by sleeping, and nothing processes received
# frames while it sleeps (a ring-3 `recv` does, which is why `udp-roundtrip`
# works there): measured, both lanes `FAIL rc=-4001` (connect) on the gate
# kernel. Linux's equivalent (softirq) is part of every Linux boot, so the
# product kernel, daemons and all, is the comparable AzOS here.
#
# ITS COMPANION LINK STAYS ON. disk-vsbench.img points it at 10.0.2.2:9000, which
# on user networking is the host, which answers RST. Until SK it cut the lane:
# the behavior task closed, by index, the TCP slot its refused connect had
# had after the RST freed it for vsbench's `connect` (3 of 3 boots `FAIL
# rc=-3001`). FIXED by SK (generation-checked TcpHandle): a stale handle no
# longer closes the slot's next owner. `VSBENCH_TCP_AZOS_CONFIG=key=value`
# still overrides one CONFIG.INI line of the TCP boot (re-signed with the
# TEST key), e.g. `behavior_server_port=0` to take the companion link out.
#
# Reported per lane and side: guest ns per KiB, which under `-icount` is
# instructions per KiB of the whole guest; bytes/s on the guest clock; bytes/s
# on the host's wall clock (the peer's log); and ACKs per data segment,
# counted from a `filter-dump` pcap of the NIC by tools/bench/vsbench_tcp_pcap.py,
# the same code for both kernels. The host side runs beside the guest, so
# polls that wait on it are guest instructions too: these lanes are NOT
# bit-exact, unlike the other `-icount` lanes. Read the spread of several runs.
# Assertions 1-3 hold for the pass: both sides reach `done`, no `FAIL rc=`,
# and each AzOS TCP lane has a Linux number. `VSBENCH_TCP=0` skips the pass;
# a `VSBENCH_LANES` without `tcp` skips it as well.
. "$REPO_ROOT/tools/bench/vsbench_nicq.sh"
VSBENCH_TCP="${VSBENCH_TCP:-1}"
VSBENCH_TCP_SMP="${VSBENCH_TCP_SMP:-1}"
TCP_ICOUNT_ARGS="-icount shift=0,sleep=off"
TCP_LINUX_IP="ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off"
# The AzOS TCP boot's CONFIG.INI override (see "ITS COMPANION LINK STAYS ON");
# empty, the default, ships disk-vsbench.img's CONFIG.INI unchanged.
VSBENCH_TCP_AZOS_CONFIG="${VSBENCH_TCP_AZOS_CONFIG:-}"
# LINUX_IMAGE is resolved below (tools/bench/vsbench_linux.conf; see "The Linux
# image").
WAIT_SECS="${WAIT_SECS:-60}"
WORK="${VSBENCH_WORK:-$AZOS_OUT/build/vsbench-compare}"
CARGO="${CARGO:-cargo}"
VSBENCH_SECCOMP="${VSBENCH_SECCOMP:-0}"

# ── VSBENCH_LANES: run only some sections, on every side ──────────
#
# A comma list of section keys (see `Lanes` in
# userspace/bench/vsbench/src/bench_core.rs): ipc, mem, proc, thread, vdso,
# ioring, shell, timer, net, tcp, switch, disk, uaccess, scale, chain, sched, cyclic, domain, nicq, idle.
# `sched` (wake latency under load, hackbench) is part of an unfiltered run;
# `cyclic` (real-time threads under load) runs only when named, and so does `nicq`,
# in a pass of its own (tools/bench/vsbench_nicq.sh). `tcp` selects
# only the TCP pass (VSBENCH_TCP below); `scale` (futex calls on several harts
# at once, front memobj-multihart) and `domain` (domain-share, domain-cap: AzOS Domains against cgroup v2 `cpu.weight` and `cpu.max`) run ONLY when named; `scale` means something
# only at VSBENCH_SMP=4, the default here (see `scale_lanes` in main.rs for
# what -icount does to it); `idle` (idle-wakeups/s, judged by
# tools/bench/vsbench_idle_gate.py) runs only when named and adds its window
# to WAIT_SECS; the other keys filter the main boots. The floors and the unloaded yield always
# run. Unset (the default) changes nothing: no file is added to the AzOS disk
# and no word to the Linux command line. Set, AzOS reads it from
# /fat/VSBLANES.TXT in its own disk copy and Linux from init's environment.
# For iterating on one change only: a filtered run is not a comparison of the
# suite, and the seccomp column (whose check is "every lane the unfiltered
# column measured") is refused with it.
VSBENCH_LANES="${VSBENCH_LANES:-}"
# ── VSBENCH_GATE_ONLY=1: the gate column alone ─────────────────
# Builds and boots only the gate (bench-minimal) kernel: no product column, no
# Linux half, no TCP pass. For an A/B of the gate kernel against itself, two
# runs from two configurations (tools/bench/vsbench_cost.sh), where the other
# columns would only double the boots. Its lanes are in
# $VSBENCH_WORK/azos-bench-minimal.log; the comparison with Linux is not made.
VSBENCH_GATE_ONLY="${VSBENCH_GATE_ONLY:-0}"
# Both sides' disk, the SAME drive line: modern virtio-mmio and this
# QEMU cache mode (writeback: a guest FLUSH is a host fdatasync; the `disk`
# lanes compare fsync at the same durability only with the same mode).
VSBENCH_DISK_CACHE="${VSBENCH_DISK_CACHE:-writeback}"
# VSBENCH_BLK_TRACE=1: QEMU traces every virtio-blk request of each boot into
# `<log>.blktrace`, and the summary counts reads, writes and the rest — a
# FLUSH is a request that is neither (this QEMU has no flush event; the only
# other type, GET_ID, neither guest sends after probe). With the boot's own
# requests subtracted (a run of another section), the `disk` section's
# flushes per fsync show whether each side's fsync reached the device.
VSBENCH_BLK_TRACE="${VSBENCH_BLK_TRACE:-0}"
blk_trace_args() { # blk_trace_args <log>
    [ "$VSBENCH_BLK_TRACE" = 1 ] || return 0
    rm -f "$1.blktrace"
    printf '%s\n' -trace virtio_blk_req_complete -trace virtio_blk_handle_write \
        -trace virtio_blk_handle_read -D "$1.blktrace"
}
blk_trace_summary() { # blk_trace_summary <label> <log>
    [ "$VSBENCH_BLK_TRACE" = 1 ] && [ -f "$2.blktrace" ] || return 0
    local all w r
    all=$(grep -c '^virtio_blk_req_complete' "$2.blktrace")
    w=$(grep -c '^virtio_blk_handle_write' "$2.blktrace")
    r=$(grep -c '^virtio_blk_handle_read' "$2.blktrace")
    echo "vsbench: blk trace $1: requests=$all reads=$r writes=$w flushes=$((all - r - w))"
}
if [ "$VSBENCH_GATE_ONLY" = "1" ]; then
    [ "$VSBENCH_SECCOMP" = "1" ] && { echo "vsbench: VSBENCH_GATE_ONLY and VSBENCH_SECCOMP=1 do not mix" >&2; exit 1; }
    nicq_wanted && { echo "vsbench: VSBENCH_GATE_ONLY has no nicq pass" >&2; exit 1; }
    printf ',%s,' "$VSBENCH_LANES" | grep -q ',tcp,' && { echo "vsbench: VSBENCH_GATE_ONLY has no TCP pass (the product kernel runs it)" >&2; exit 1; }
    VSBENCH_TCP=0
fi
if [ -n "$VSBENCH_LANES" ]; then
    printf '%s' "$VSBENCH_LANES" | grep -qE '^(ipc|mem|proc|thread|vdso|ioring|shell|timer|net|tcp|switch|disk|uaccess|scale|chain|sched|cyclic|domain|nicq|idle)(,(ipc|mem|proc|thread|vdso|ioring|shell|timer|net|tcp|switch|disk|uaccess|scale|chain|sched|cyclic|domain|nicq|idle))*$' \
        || { echo "vsbench: VSBENCH_LANES=$VSBENCH_LANES: want a comma list of ipc,mem,proc,thread,vdso,ioring,shell,timer,net,tcp,switch,disk,uaccess,scale,chain,sched,cyclic,domain,nicq,idle" >&2; exit 1; }
    [ "$VSBENCH_SECCOMP" = "1" ] && { echo "vsbench: VSBENCH_LANES and VSBENCH_SECCOMP=1 do not mix" >&2; exit 1; }
    echo "vsbench: lanes filtered to: $VSBENCH_LANES" >&2
fi
# The idle lane's window (vdso.rs IDLE_WINDOW_NS).
IDLE_WINDOW_S=30
IDLE_ON=0
printf ',%s,' "$VSBENCH_LANES" | grep -q ',idle,' && { IDLE_ON=1; WAIT_SECS=$((WAIT_SECS + IDLE_WINDOW_S)); }

# ── VSBENCH_BENCH_FEATURES: extra cargo features of the vsbench binary ─────
#
# Both sides, for the lane canaries (e.g. `switch-peer-canary`); empty by
# default. The Makefile keeps the AzOS ELF's feature set in a stamp
# (build/vsbench.features), so the next default run rebuilds it.
VSBENCH_BENCH_FEATURES="${VSBENCH_BENCH_FEATURES:-}"
export VSBENCH_FEATURES="$VSBENCH_BENCH_FEATURES"
[ -n "$VSBENCH_BENCH_FEATURES" ] && echo "vsbench: CANARY/diagnostic bench features: $VSBENCH_BENCH_FEATURES" >&2
VSBENCH_SECCOMP_STRICT="${VSBENCH_SECCOMP_STRICT:-0}"
VSBENCH_SECCOMP_CANARY="${VSBENCH_SECCOMP_CANARY:-0}"
# Cargo target directories, one per artefact this script builds:
# `azos-bench-minimal`, `azos-product`, `vsbench-linux`, `seccomp-launch`.
# NOT the repository's default `target/riscv64imac-unknown-none-elf/release`,
# which other builds and scenarios share, and NOT `userspace/bench/vsbench/target`,
# where `make` builds the AzOS VSBENCH.ELF. Not under `$WORK` either, which is
# wiped on every run.
BENCH_TARGET="${VSBENCH_TARGET:-$AZOS_OUT/target/vsbench-compare}"
# The Linux-side ELFs: the riscv64 native target spec (the same codegen and the
# same image base as the AzOS side, no linker script), as a static ET_EXEC
# (Linux maps an ET_DYN wherever it likes and nothing here relocates it) that
# enters at its own `_start` (it reads the Linux stack).
LINUX_SPEC="$REPO_ROOT/sdk/targets/riscv64imac-unknown-azos.json"
LINUX_RUSTFLAGS="-C relocation-model=static -C link-arg=-e_start"

rm -rf "$WORK"; mkdir -p "$WORK"
KM_LOG="$WORK/azos-bench-minimal.log"
KP_LOG="$WORK/azos-product.log"
# Printed once by `task_create_affinity` (crates/core/sched/src/scheduler.rs) when it
# parks the first task of a `bench-minimal` boot. Matched as a fixed string.
BENCH_MINIMAL_BANNER='[BENCH] bench-minimal: only idle+autorun run; all other tasks parked'
# vdso.rs `sensor_lanes`, on a kernel with no odometry task.
NO_ENCODER_LINE='[VSBENCH] sensor-read: nothing acquires the encoder on this kernel, no number'
L_LOG="$WORK/linux.log"
S_LOG="$WORK/linux-seccomp.log"

die() { echo "vsbench: $*" >&2; exit 1; }

# ── Assertion 3's justification table: AzOS lanes with no Linux object ────
#
# `<lane label>\t<section key>\t<one-line reason>`, the label exactly as
# `lane_values` extracts it (padding before ` =` stripped, inner spaces kept),
# the section the `VSBENCH_LANES` key that runs the lane. A row is a claim
# that Linux has nothing to measure for that lane; the verdict fails a row
# whose lane Linux reports after all, and a row whose lane the gate column
# did not measure (see the header, assertion 3). `printf` rather than a
# heredoc, so the separator is a real tab without a literal one in the source.
justified_azos_only() {
    printf '%s\t%s\t%s\n' \
        'sensor-read-call' vdso 'Linux has no sensor syscall: nothing reads a typed sensor through the kernel' \
        'sensor-read-vdso' vdso "Linux's vDSO publishes no sensor data: there is no page to read a sensor from" \
        'taskinfo [vdso]' vdso "Linux's vDSO publishes no per-task counters; the call path is 'taskinfo [call]' (getrusage)" \
        'ioring-idl  x1' ioring 'Linux io_uring has no op that calls a typed sensor (IORING_OP_URING_CMD needs a driver that implements it; none reads a sensor)' \
        'ioring-idl  x2' ioring 'Linux io_uring has no op that calls a typed sensor (IORING_OP_URING_CMD needs a driver that implements it; none reads a sensor)' \
        'ioring-idl  x4' ioring 'Linux io_uring has no op that calls a typed sensor (IORING_OP_URING_CMD needs a driver that implements it; none reads a sensor)' \
        'ioring-idl  x8' ioring 'Linux io_uring has no op that calls a typed sensor (IORING_OP_URING_CMD needs a driver that implements it; none reads a sensor)' \
        'ioring-idl  x16' ioring 'Linux io_uring has no op that calls a typed sensor (IORING_OP_URING_CMD needs a driver that implements it; none reads a sensor)' \
        'ioring-idl  x32' ioring 'Linux io_uring has no op that calls a typed sensor (IORING_OP_URING_CMD needs a driver that implements it; none reads a sensor)'
}

# The rows of `justified_azos_only` that apply to this run: all of them, or,
# with `VSBENCH_LANES`, those of the sections it runs. Without this a filtered
# run failed check (c) on every row of a section it never ran ("STALE
# justification ... did not measure these lanes"), which is true and says
# nothing: the filter, not a rename, is why the lane is absent.
justified_rows() {
    if [ -n "$VSBENCH_LANES" ]; then
        justified_azos_only | awk -F '\t' -v on=",$VSBENCH_LANES," 'index(on, "," $2 ",") > 0'
    else
        justified_azos_only
    fi
}

# Has this side reached its LAST lane? Used both to stop waiting and, at the
# end, as the verdict — see the long note at the verdict for why a marker line
# is not usable here.
# Either the lane's number OR its refusal counts as "the run got to the end".
#
# The lane can legitimately decline to print a number — it refuses one at or
# below the unloaded yield, because the competitors were not competing. That
# happens about 1 boot in 12 (measured), and without this second pattern a
# refusal would be reported as "the side did not reach its last lane": a
# healthy run, failed for saying something honest. The guard and this check
# were written on the same day and the coupling is easy to miss, which is why
# it is spelled out here.
completion_lane() { # completion_lane <log> <side>
    # A filtered run without `switch` has no last lane: its end is `done`.
    # `BOOT_LANES`, when set, is the boot's own filter (the TCP pass's `tcp`).
    local lanes="${BOOT_LANES-$VSBENCH_LANES}"
    if [ -n "$lanes" ] && ! printf ',%s,' "$lanes" | grep -q ',switch,'; then
        tr -d '\r' <"$1" 2>/dev/null | grep -qF "[VSBENCH] side=$2 done"
        return
    fi
    # The lane's LAST line: `ctxsw-loaded` or its refusal follows
    # `switch-loaded =`, so stopping on the earlier line could cut it off.
    tr -d '\r' <"$1" 2>/dev/null \
        | grep -qE "\[VSBENCH\] $2 ctxsw-loaded =|\[VSBENCH\] ctxsw-loaded: |\[VSBENCH\] switch-loaded: REFUSED"
}

# ── AzOS side ───────────────────────────────────────────────────────────
# **BUILD THE KERNEL HERE.** This script used to boot whatever binary happened
# to be sitting in `target/`, while building the disk image and the whole Linux
# side itself — so the one artefact it did not produce was the one under test.
#
# It has bitten: a `--features vf2` kernel left over from an unrelated
# build was booted on `-machine virt` and died in Phase 6 with a Store/AMO
# access fault at `0x1602002f`, a JH7110 MMIO address. That reads exactly like
# a kernel regression, and it was a stale artefact. A comparison tool that does
# not own its own inputs compares something nobody chose.
#
# Two kernels, two target directories: neither build overwrites the other, and
# neither writes the repository's default `target/.../release/kernel`.
KM_KERNEL="$BENCH_TARGET/azos-bench-minimal/riscv64imac-unknown-none-elf/release/kernel"
KP_KERNEL="$BENCH_TARGET/azos-product/riscv64imac-unknown-none-elf/release/kernel"

# The kernel embeds the SHA-256 of every shipped ELF (`build/image_hashes.rs`) and
# REFUSES to run one it does not recognise: "matches no seccomp image profile".
# That table is generated by `make`, not by cargo, so a kernel built here after
# `userspace/bench/vsbench` changed carried the OLD hash and never started the
# benchmark. The symptom is "did not reach its last lane" on both kernels and
# nothing about a hash, which reads like a kernel regression (a server
# loop change, twice; earlier, N_PROC). Regenerate it first, like the gate does.
( cd "$REPO_ROOT" && make ALL_USER_IMAGES=1 $AZOS_OUT/build/image_hashes.rs >/dev/null 2>&1 ) \
    || die "could not regenerate $AZOS_OUT/build/image_hashes.rs"
# VSBENCH_AZOS_EXTRA_FEATURES: extra kernel features for the gate kernel only,
# for a diagnostic run (e.g. `spawn-census`, whose `[SPAWN-CENSUS]` lines land in
# its boot log). Empty by default: the numbers then are the gate kernel's.
# Each is a selection on the configuration (tools/build/kconfig_to_cargo.py --select).
KM_FEATURES="bench-minimal${VSBENCH_AZOS_EXTRA_FEATURES:+,$VSBENCH_AZOS_EXTRA_FEATURES}"
# VSBENCH_PRODUCT_EXTRA_FEATURES: the same, for the product kernel only
# (the product column's udp-roundtrip failed only there, so its probe had
# to be built into that kernel). Empty by default. Both kernels carry
# `vsbench-row` (`bench-minimal` implies it): the peers vsbench forks are
# instances of its row.
KP_FEATURES="vsbench-row${VSBENCH_PRODUCT_EXTRA_FEATURES:+,$VSBENCH_PRODUCT_EXTRA_FEATURES}"
[ -n "${VSBENCH_PRODUCT_EXTRA_FEATURES:-}" ] && echo "vsbench: CANARY/diagnostic product features: $KP_FEATURES" >&2
# Both AzOS kernels are release builds (owner, round 65): the caller's
# configuration (`$KCONFIG_CONFIG`, the gate's primary column; else
# config/defconfigs/robot-sbc-riscv64-dev+qemu+native+gui.config) with the kernel log level set to
# VSBENCH_LOG_LEVEL, warn by default, so the numbers are those of a kernel
# that prints only errors and refusals, not of the gate's debug console. A
# diagnostic run that reads info lines from the boot log (e.g.
# VSBENCH_AZOS_EXTRA_FEATURES=spawn-census) sets VSBENCH_LOG_LEVEL=debug.
VSBENCH_LOG_LEVEL="${VSBENCH_LOG_LEVEL:-warn}"
case "$VSBENCH_LOG_LEVEL" in
    err|warn|info|debug) ;;
    *) die "VSBENCH_LOG_LEVEL=$VSBENCH_LOG_LEVEL: want err, warn, info or debug" ;;
esac
AZ_LEVEL="CONFIG_LOG_LEVEL_$(printf '%s' "$VSBENCH_LOG_LEVEL" | tr '[:lower:]' '[:upper:]')=y"
# A `canary=` on the command line of the TCP boot does nothing in a kernel without the runtime canaries, and at this log level they are off.
AZ_CANARY=""
case "${VSBENCH_TCP_AZOS_APPEND:-}" in *canary=*) AZ_CANARY="CONFIG_CANARY_RUNTIME=y" ;; esac
AZ_CONFIG="$BENCH_TARGET/azos.config"
mkdir -p "$BENCH_TARGET"
{ grep -v 'LOG_LEVEL' "${KCONFIG_CONFIG:-$REPO_ROOT/config/defconfigs/robot-sbc-riscv64-dev+qemu+native+gui.config}" \
    && echo "$AZ_LEVEL" && echo "$AZ_CANARY"; } >"$AZ_CONFIG.new" \
    && ( cd "$REPO_ROOT" && KCONFIG_CONFIG="$AZ_CONFIG.new" python3 -m olddefconfig >/dev/null 2>&1 ) \
    && grep -q "^$AZ_LEVEL\$" "$AZ_CONFIG.new" \
    && { [ -z "$AZ_CANARY" ] || grep -q "^$AZ_CANARY\$" "$AZ_CONFIG.new"; } \
    || die "could not derive the AzOS kernel configuration ($AZ_CONFIG.new)"
# Replaced only when it changed: `azos_limits` rebuilds on the file's mtime.
if cmp -s "$AZ_CONFIG.new" "$AZ_CONFIG"; then rm -f "$AZ_CONFIG.new"; else mv "$AZ_CONFIG.new" "$AZ_CONFIG"; fi
# The vdso section reads the encoder, a robot-domain sensor. A kernel without
# `use-robot` publishes that slot as zeros with no stamp and refuses the sensor
# call, which fails two of the section's canaries for the configuration's sake.
if { [ -z "$VSBENCH_LANES" ] || printf ',%s,' "$VSBENCH_LANES" | grep -q ',vdso,'; } \
   && ! grep -q '^CONFIG_USE_ROBOT=y$' "$AZ_CONFIG"; then
    die "the vdso section needs the robot domain (CONFIG_USE_ROBOT=y), and $AZ_CONFIG has none: run it from a robot configuration or leave vdso out of VSBENCH_LANES"
fi
# The riscv64 Linux image: VSBENCH_LINUX_IMAGE, else the `riscv64=` line of
# tools/bench/vsbench_linux.conf. A leading `~/` is $HOME.
LINUX_IMAGE="${VSBENCH_LINUX_IMAGE:-$("$REPO_ROOT/tools/bench/vsbench_linux_image.sh" riscv64)}"
case "$LINUX_IMAGE" in "~/"*) LINUX_IMAGE="$HOME/${LINUX_IMAGE#\~/}" ;; esac
[ -n "$LINUX_IMAGE" ] || die "no riscv64 Linux image configured: set VSBENCH_LINUX_IMAGE \
or the riscv64= line of tools/bench/vsbench_linux.conf"
echo "vsbench: Linux column: $LINUX_IMAGE" >&2
( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select "$KM_FEATURES" --out "$AZ_CONFIG.km" "$AZ_CONFIG")" \
    && KCONFIG_CONFIG="$AZ_CONFIG.km" CARGO_TARGET_DIR="$BENCH_TARGET/azos-bench-minimal" \
    $CARGO build --release -p azos_kernel $args >/dev/null 2>&1 ) \
    || die "could not build the AzOS kernel (selection $KM_FEATURES)"
if [ "$VSBENCH_GATE_ONLY" != "1" ]; then
    ( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select "$KP_FEATURES" --out "$AZ_CONFIG.kp" "$AZ_CONFIG")" \
        && KCONFIG_CONFIG="$AZ_CONFIG.kp" CARGO_TARGET_DIR="$BENCH_TARGET/azos-product" \
        $CARGO build --release -p azos_kernel $args >/dev/null 2>&1 ) \
        || die "could not build the AzOS kernel (selection ${KP_FEATURES:-none})"
    [ -f "$KP_KERNEL" ] || die "no kernel at $KP_KERNEL"
fi
[ -f "$KM_KERNEL" ] || die "no kernel at $KM_KERNEL"

# `disk-vsbench.img` autoruns VSBENCH.ELF; the Makefile rule owns that.
( cd "$REPO_ROOT" && make $AZOS_OUT/build/disk-vsbench.img >/dev/null 2>&1 ) \
    || die "could not build $AZOS_OUT/build/disk-vsbench.img"
[ -f "$AZOS_OUT/build/disk-vsbench.img" ] || die "no $AZOS_OUT/build/disk-vsbench.img"

# One AzOS boot, with its own copy of the disk: QEMU locks the file, and the
# guest writes to the FAT32, so a second boot of one copy would start from what
# the first left behind.
# Stop one QEMU this script started. Under `-icount` QEMU can ignore SIGTERM
# (one canary boot waited 10 minutes in `wait`), so a survivor gets SIGKILL.
stop_qemu() { # stop_qemu <pid>
    kill "$1" 2>/dev/null
    sleep 2
    kill -0 "$1" 2>/dev/null && kill -9 "$1" 2>/dev/null
    wait "$1" 2>/dev/null
}

# Per-boot overrides, set as a prefix of the call (the TCP pass): BOOT_LANES
# (the filter; `VSBENCH_LANES` otherwise), BOOT_SMP, BOOT_ICOUNT (replaces
# `$ICOUNT_ARGS`, so `-icount` is never given twice), BOOT_TCP_PORT (the host
# peer: /fat/VSBTCP.TXT on AzOS, `VSBENCH_TCP_PORT=` on Linux), BOOT_MACHINE
# (`-machine`; `virt` otherwise), BOOT_EXTRA
# (more QEMU arguments), BOOT_APPEND (more Linux command-line words) and
# BOOT_CONFIG_SET (`key=value`: that key's line of the disk copy's CONFIG.INI
# replaced, and CONFIG.SIG re-signed with the TEST key for the copy's own
# device id, as the Makefile signs it).
boot_azos() { # boot_azos <kernel> <log> <disk copy>
    local lanes="${BOOT_LANES-$VSBENCH_LANES}"
    cp "$AZOS_OUT/build/disk-vsbench.img" "$3"
    if [ -n "$lanes" ]; then
        printf '%s\n' "$lanes" >"$3.lanes"
        mcopy -o -i "$3" "$3.lanes" ::VSBLANES.TXT || die "could not add VSBLANES.TXT to $3"
    fi
    if [ -n "${BOOT_TCP_PORT:-}" ]; then
        printf '%s\n' "$BOOT_TCP_PORT" >"$3.tcp"
        mcopy -o -i "$3" "$3.tcp" ::VSBTCP.TXT || die "could not add VSBTCP.TXT to $3"
    fi
    if [ -n "${BOOT_CONFIG_SET:-}" ]; then
        mtype -i "$3" ::CONFIG.INI | tr -d '\r' \
            | awk -v kv="$BOOT_CONFIG_SET" 'BEGIN { split(kv, a, "=") } $0 ~ "^" a[1] "=" { print kv; next } { print }' \
            >"$3.ini" \
            && grep -qx "$BOOT_CONFIG_SET" "$3.ini" \
            && python3 "$REPO_ROOT/tools/sign/gen_config_sig.py" "$3.ini" --config-sidecar --counter 1 \
                --image "$3" --priv "$REPO_ROOT/tools/keys/test_priv.bin" --out "$3.sig" >/dev/null \
            && mcopy -o -i "$3" "$3.ini" ::CONFIG.INI && mcopy -o -i "$3" "$3.sig" ::CONFIG.SIG \
            || die "could not set $BOOT_CONFIG_SET in $3's CONFIG.INI"
    fi
    local tr=(); while IFS= read -r a; do tr[${#tr[@]}]="$a"; done < <(blk_trace_args "$2")
    qemu_rv -machine "${BOOT_MACHINE:-virt}" -nographic -bios default -smp "${BOOT_SMP:-$VSBENCH_SMP}" ${BOOT_ICOUNT-$ICOUNT_ARGS} ${BOOT_EXTRA:-} \
        ${tr[@]+"${tr[@]}"} \
        -kernel "$1" ${BOOT_AZOS_APPEND:+-append "$BOOT_AZOS_APPEND"} \
        -global virtio-mmio.force-legacy=false \
        -drive "file=$3,if=none,format=raw,id=hd0,cache=$VSBENCH_DISK_CACHE" \
        -device virtio-blk-device,drive=hd0 >"$2" 2>&1 &
    local pid=$!
    for _ in $(seq 1 "${BOOT_WAIT:-$WAIT_SECS}"); do
        completion_lane "$2" azos && break
        sleep 1
    done
    stop_qemu "$pid"
}
boot_azos "$KM_KERNEL" "$KM_LOG" "$WORK/k-bench-minimal.img"
[ "$VSBENCH_GATE_ONLY" = "1" ] || boot_azos "$KP_KERNEL" "$KP_LOG" "$WORK/k-product.img"
blk_trace_summary azos-min "$KM_LOG"
[ "$VSBENCH_GATE_ONLY" = "1" ] || blk_trace_summary azos-product "$KP_LOG"

# ── Linux side ────────────────────────────────────────────────────────────
if [ "$VSBENCH_GATE_ONLY" = "1" ]; then
    echo "vsbench: VSBENCH_GATE_ONLY=1: the gate column alone, no Linux half" >&2
    L_LOG=""
elif [ ! -f "$LINUX_IMAGE" ]; then
    if [ "${CI_SKIP_VSBENCH_LINUX:-0}" = "1" ]; then
        echo "vsbench: SKIPPED the Linux half (CI_SKIP_VSBENCH_LINUX=1); \
AzOS half only" >&2
        L_LOG=""
    else
        die "no riscv64 Linux at $LINUX_IMAGE. Set VSBENCH_LINUX_IMAGE, or \
CI_SKIP_VSBENCH_LINUX=1 to run the AzOS half alone."
    fi
fi

# One Linux boot: its initramfs, its log, extra kernel command-line words.
# Stops at the last lane, or once PID 1 is gone: `Attempted to kill init!` is
# printed after PID 1's last write, so nothing is lost by stopping there, and a
# run that died early does not sit out the whole `WAIT_SECS`.
# Linux gets its own copy of the AzOS disk image (FAT32) on the same
# virtio-blk device, which `disk_setup` mounts `vfat` at /mnt for the `disk`
# lanes (file-write): the same file system on the same emulated disk.
boot_linux() { # boot_linux <initramfs> <log> [extra cmdline]
    local lanes="${BOOT_LANES-$VSBENCH_LANES}"
    cp "$AZOS_OUT/build/disk-vsbench.img" "$2.disk.img"
    local tr=(); while IFS= read -r a; do tr[${#tr[@]}]="$a"; done < <(blk_trace_args "$2")
    qemu_rv -machine "${BOOT_MACHINE:-virt}" -nographic -bios default -smp "${BOOT_SMP:-$VSBENCH_SMP}" ${BOOT_ICOUNT-$ICOUNT_ARGS} ${BOOT_EXTRA:-} \
        ${tr[@]+"${tr[@]}"} \
        -kernel "$LINUX_IMAGE" -initrd "$1" \
        -global virtio-mmio.force-legacy=false \
        -drive "file=$2.disk.img,if=none,format=raw,id=hd0,cache=$VSBENCH_DISK_CACHE" \
        -device virtio-blk-device,drive=hd0 \
        -append "rdinit=/init console=ttyS0${3:+ $3}${BOOT_APPEND:+ $BOOT_APPEND}${lanes:+ VSBENCH_LANES=$lanes}${BOOT_TCP_PORT:+ VSBENCH_TCP_PORT=$BOOT_TCP_PORT}" >"$2" 2>&1 &
    local pid=$!
    for _ in $(seq 1 "${BOOT_WAIT:-$WAIT_SECS}"); do
        completion_lane "$2" linux && break
        grep -q "Attempted to kill init" "$2" 2>/dev/null && break
        sleep 1
    done
    stop_qemu "$pid"
}

# An UNCOMPRESSED newc initramfs of one directory. Uncompressed on purpose: the
# reference kernel has no gzip initramfs support, and a `.cpio.gz` unpacks into
# nothing and then falls through to mounting a root device — which looks like
# the benchmark producing no output.
pack_initramfs() { # pack_initramfs <dir> <out.cpio>
    ( cd "$1" && find . | cpio -o -H newc ) >"$2" 2>/dev/null
}

L_ELF="$BENCH_TARGET/vsbench-linux/riscv64imac-unknown-azos/release/vsbench"
S_RAN=0
S_BUILD_FAILED=0

if [ -n "$L_LOG" ]; then
    # `--no-default-features` is what selects the `linux` ABI, and `main.rs` refuses to build with both or neither.
    ( cd "$REPO_ROOT/userspace/bench/vsbench" \
      && CARGO_TARGET_DIR="$BENCH_TARGET/vsbench-linux" \
         RUSTFLAGS="$LINUX_RUSTFLAGS" \
         $CARGO +"$(sh "$REPO_ROOT/tools/lib/rust_channel.sh")" build --release -Zjson-target-spec --target "$LINUX_SPEC" --no-default-features --features "linux${VSBENCH_BENCH_FEATURES:+,$VSBENCH_BENCH_FEATURES}" \
      ) >/dev/null 2>&1 || die "could not build the Linux-side vsbench ELF"

    # The ELF alone, as /init: PID 1, and when it returns Linux panics by design.
    mkdir -p "$WORK/root"
    cp "$L_ELF" "$WORK/root/init"
    chmod +x "$WORK/root/init"
    pack_initramfs "$WORK/root" "$WORK/initramfs.cpio" || die "could not build the initramfs"
    boot_linux "$WORK/initramfs.cpio" "$L_LOG"
    blk_trace_summary linux "$L_LOG"
fi

# ── Linux + seccomp side ──────────────────────────────────────────────────
# Same ELF, same kernel, same QEMU line. `/init` is the launcher and the ELF is
# `/vsbench`; see the header.
if [ -n "$L_LOG" ] && [ "$VSBENCH_SECCOMP" = "1" ]; then
    S_ELF="$BENCH_TARGET/seccomp-launch/riscv64imac-unknown-azos/release/linux_seccomp_launch"
    # Target and build-std are given here, not in a config file;
    # tools/bench/linux_seccomp_launch/Cargo.toml says why.
    if ( cd "$REPO_ROOT/tools/bench/linux_seccomp_launch" \
         && CARGO_TARGET_DIR="$BENCH_TARGET/seccomp-launch" \
            RUSTFLAGS="$LINUX_RUSTFLAGS" \
            $CARGO +"$(sh "$REPO_ROOT/tools/lib/rust_channel.sh")" build --release -Zjson-target-spec --target "$LINUX_SPEC" \
                -Z build-std=core -Z build-std-features=compiler-builtins-mem \
       ) >"$WORK/seccomp-launch-build.log" 2>&1; then
        mkdir -p "$WORK/root-seccomp"
        cp "$S_ELF" "$WORK/root-seccomp/init"
        cp "$L_ELF" "$WORK/root-seccomp/vsbench"
        chmod +x "$WORK/root-seccomp/init" "$WORK/root-seccomp/vsbench"
        pack_initramfs "$WORK/root-seccomp" "$WORK/initramfs-seccomp.cpio" \
            || die "could not build the Linux+seccomp initramfs"
        if [ "$VSBENCH_SECCOMP_CANARY" = "1" ]; then
            boot_linux "$WORK/initramfs-seccomp.cpio" "$S_LOG" "VSBENCH_SECCOMP_CANARY=1"
        else
            boot_linux "$WORK/initramfs-seccomp.cpio" "$S_LOG"
        fi
        S_RAN=1
    else
        S_BUILD_FAILED=1
    fi
fi

# ── The ring lanes' deterministic pass (see VSBENCH_RING_DET) ────────────
KD_LOG="$WORK/azos-bench-minimal-ringdet.log"
LD_LOG="$WORK/linux-ringdet.log"
RING_DET_RAN=0
# A `VSBENCH_LANES` run measures the ring lanes only with `ipc` (ring-*,
# drv-*, frame-stream) or `ioring` (ioring-*): without either, the pass had
# nothing to parse and failed "parsed NO ring lanes" (`VSBENCH_LANES=tcp`).
RING_DET_LANES_ON=1
if [ -n "$VSBENCH_LANES" ] && ! printf ',%s,' "$VSBENCH_LANES" | grep -qE ',(ipc|ioring),'; then
    RING_DET_LANES_ON=0
fi
if [ "$VSBENCH_RING_DET" = "1" ] && [ "$VSBENCH_ICOUNT" != "1" ] && [ "$RING_DET_LANES_ON" = "1" ]; then
    BOOT_EXTRA="$RING_DET_ARGS" BOOT_WAIT="${WAIT_SECS_RING_DET:-$((WAIT_SECS * 3))}" \
        boot_azos "$KM_KERNEL" "$KD_LOG" "$WORK/k-bench-minimal-ringdet.img"
    if [ -n "$L_LOG" ]; then
        BOOT_EXTRA="$RING_DET_ARGS" BOOT_WAIT="${WAIT_SECS_RING_DET:-$((WAIT_SECS * 3))}" \
            boot_linux "$WORK/initramfs.cpio" "$LD_LOG"
    fi
    RING_DET_RAN=1
fi

# ── The TCP bulk pass (see VSBENCH_TCP) ─────────────────────────────────
KT_LOG="$WORK/azos-product-tcp.log"
LT_LOG="$WORK/linux-tcp.log"
TCP_RAN=0
TCP_PEER_PID=""
# Start the host peer for one boot; sets TCP_PORT (empty if it did not start).
tcp_peer_start() { # tcp_peer_start <tag>
    rm -f "$WORK/tcp-$1.port"
    python3 "$REPO_ROOT/tools/bench/vsbench_tcp_peer.py" --port-file "$WORK/tcp-$1.port" \
        --log "$WORK/tcp-$1.peer.log" 2>"$WORK/tcp-$1.peer.err" &
    TCP_PEER_PID=$!
    for _ in $(seq 1 100); do [ -s "$WORK/tcp-$1.port" ] && break; sleep 0.1; done
    TCP_PORT="$(tr -dc '0-9' <"$WORK/tcp-$1.port" 2>/dev/null)"
}
tcp_peer_stop() {
    [ -n "$TCP_PEER_PID" ] && { kill "$TCP_PEER_PID" 2>/dev/null; wait "$TCP_PEER_PID" 2>/dev/null; }
    TCP_PEER_PID=""
}
# `die` exits from inside the pass too: the peer must not outlive the script.
trap 'tcp_peer_stop; nicq_source_stop' EXIT
# QEMU arguments of one TCP boot: the NIC on user networking, and its pcap.
tcp_net_args() { # tcp_net_args <pcap>
    printf '%s' "-netdev user,id=tn0 -device virtio-net-device,netdev=tn0 -object filter-dump,id=tf0,netdev=tn0,file=$1,maxlen=128"
}
if [ "$VSBENCH_TCP" = "1" ] && { [ -z "$VSBENCH_LANES" ] || printf ',%s,' "$VSBENCH_LANES" | grep -q ',tcp,'; }; then
    tcp_peer_start azos
    if [ -n "$TCP_PORT" ]; then
        BOOT_LANES=net,tcp BOOT_SMP="$VSBENCH_TCP_SMP" BOOT_ICOUNT="$TCP_ICOUNT_ARGS" BOOT_TCP_PORT="$TCP_PORT" \
            BOOT_CONFIG_SET="$VSBENCH_TCP_AZOS_CONFIG" BOOT_AZOS_APPEND="${VSBENCH_TCP_AZOS_APPEND:-}" \
            BOOT_EXTRA="$(tcp_net_args "$WORK/tcp-azos.pcap")" BOOT_WAIT="${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}" \
            boot_azos "$KP_KERNEL" "$KT_LOG" "$WORK/k-product-tcp.img"
    fi
    tcp_peer_stop
    if [ -n "$L_LOG" ]; then
        tcp_peer_start linux
        if [ -n "$TCP_PORT" ]; then
            BOOT_LANES=net,tcp BOOT_SMP="$VSBENCH_TCP_SMP" BOOT_ICOUNT="$TCP_ICOUNT_ARGS" BOOT_TCP_PORT="$TCP_PORT" \
                BOOT_APPEND="$TCP_LINUX_IP" BOOT_EXTRA="$(tcp_net_args "$WORK/tcp-linux.pcap")" \
                BOOT_WAIT="${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}" \
                boot_linux "$WORK/initramfs.cpio" "$LT_LOG"
        fi
        tcp_peer_stop
    fi
    TCP_RAN=1
fi

# ── The NIC queue pass (tools/bench/vsbench_nicq.sh) ─────────────────────
# With the machine's MSI controller, so the e1000e of both kernels interrupts instead of being polled.
NQ_LOG="$WORK/azos-product-nicq.log"
NQL_LOG=""
if nicq_wanted; then
    NQ_CONFIG="$BENCH_TARGET/azos-nicq.config"
    nicq_config "$AZ_CONFIG" "$NQ_CONFIG" || die "could not derive the nicq kernel configuration ($NQ_CONFIG)"
    ( cd "$REPO_ROOT" && args="$(python3 tools/build/kconfig_to_cargo.py --select "$NICQ_FEATURES" --out "$NQ_CONFIG.sel" "$NQ_CONFIG")" \
        && KCONFIG_CONFIG="$NQ_CONFIG.sel" CARGO_TARGET_DIR="$BENCH_TARGET/azos-nicq" \
        $CARGO build --release -p azos_kernel $args >"$WORK/build-nicq.log" 2>&1 ) \
        || die "could not build the AzOS kernel (selection $NICQ_FEATURES) — see $WORK/build-nicq.log"
    NQ_KERNEL="$BENCH_TARGET/azos-nicq${KP_KERNEL#"$BENCH_TARGET/azos-product"}"
    [ -f "$NQ_KERNEL" ] || die "no kernel at $NQ_KERNEL"
    nicq_source_start azos
    BOOT_LANES=nicq BOOT_SMP="$VSBENCH_TCP_SMP" BOOT_ICOUNT="$TCP_ICOUNT_ARGS" BOOT_MACHINE=virt,aia=aplic-imsic \
        BOOT_EXTRA="$(nicq_net_args)" BOOT_AZOS_APPEND="${VSBENCH_TCP_AZOS_APPEND:-}" BOOT_WAIT="${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}" \
        boot_azos "$NQ_KERNEL" "$NQ_LOG" "$WORK/k-nicq.img"
    nicq_source_stop
    if [ -n "$L_LOG" ]; then
        NQL_LOG="$WORK/linux-nicq.log"
        nicq_source_start linux
        BOOT_LANES=nicq BOOT_SMP="$VSBENCH_TCP_SMP" BOOT_ICOUNT="$TCP_ICOUNT_ARGS" BOOT_MACHINE=virt,aia=aplic-imsic \
            BOOT_EXTRA="$(nicq_net_args)" BOOT_WAIT="${WAIT_SECS_TCP:-$((WAIT_SECS * 4))}" boot_linux "$WORK/initramfs.cpio" "$NQL_LOG"
        nicq_source_stop
    fi
fi

# ── The Linux lat/tail pass (see VSBENCH_LAT) ────────────────────────────
LAT_OUT=""
if [ "$VSBENCH_LAT" = "1" ] && [ -n "$L_LOG" ] && [ -z "$VSBENCH_LANES" ]; then
    for prog in lat tail; do
        if out="$(PROG="$prog" LAT_WAIT=$((WAIT_SECS * 2)) bash "$REPO_ROOT/tools/bench/lat_linux/run.sh" rv "$LINUX_IMAGE" \
                  "$AZOS_OUT/build/disk-vsbench.img" "$WORK/lat-linux-$prog" 2>&1)"; then
            LAT_OUT="$LAT_OUT$out
"
        else
            LAT_OUT="$LAT_OUT(not counted) the Linux $prog pass gave no result: $(printf '%s\n' "$out" | sed -n '$p')
"
        fi
    done
fi

# ── Verdict ───────────────────────────────────────────────────────────────
rc=0

# COMPLETION IS THE LAST LANE, NOT A MARKER.
#
# `side=<x> done` is printed, but a correct run can mangle it: kernel output
# interleaves with the benchmark's on the same serial console. Observed
# on the Linux side, where the final line came out as
#
#   [VSBENCH] side=[    1.007980] Kernlinux del panic - not soneyncing: ...
#
# — `side=linux done` interleaved with `Kernel panic - not syncing: Attempted
# to kill init!`. That panic is EXPECTED, not a failure: this is a single-file
# initramfs run as `rdinit=/init`, so when the benchmark returns, PID 1 exits
# and Linux panics by design. The run had completed.
#
# So completion is asserted as "the last lane is present". `switch-loaded` is
# the final measurement both sides emit; if either died partway it is missing.
# That is a property of the output rather than of one fragile line, and it is
# the third time interleaving has broken this script — the other two were an
# anchored `^` pattern and a literal lookup across padded columns.
completion_lane "$KM_LOG" azos || { echo "vsbench: the azos-min (gate) side did not reach its last lane ($KM_LOG)" >&2; rc=1; }
if grep -q "FAIL rc=" "$KM_LOG"; then
    echo "vsbench: a azos-min (gate) lane failed:" >&2
    grep "FAIL rc=" "$KM_LOG" >&2
    rc=1
fi

# REFUSE the gate column unless the kernel that booted parked its daemons. See
# "Two AzOS columns" in the header for why the log is what is read.
KM_OK=1
if ! tr -d '\r' <"$KM_LOG" 2>/dev/null | grep -qF "$BENCH_MINIMAL_BANNER"; then
    echo "vsbench: REFUSED the azos-min (gate) column: its log lacks the banner" >&2
    echo "         '$BENCH_MINIMAL_BANNER'" >&2
    echo "         so the kernel that booted did not park its daemons ($KM_LOG)" >&2
    KM_OK=0
    rc=1
fi
if [ "$VSBENCH_GATE_ONLY" != "1" ]; then
    if tr -d '\r' <"$KP_LOG" 2>/dev/null | grep -qF "$BENCH_MINIMAL_BANNER"; then
        echo "vsbench: the azos-product column booted a bench-minimal kernel ($KP_LOG)" >&2
        rc=1
    fi

    # The product column: printed, not counted.
    completion_lane "$KP_LOG" azos \
        || echo "vsbench: (not counted) the azos-product side did not reach its last lane ($KP_LOG)" >&2
    if grep -q "FAIL rc=" "$KP_LOG"; then
        echo "vsbench: (not counted) a azos-product lane failed:" >&2
        grep "FAIL rc=" "$KP_LOG" >&2
    fi
fi

# Lane names: only the `<lane> = <n> ns/op` lines. The other `[VSBENCH]` lines
# are tails, counts and prose, which carry no lane to compare.
# Name AND value in ONE pass, into `<lane>\t<ns>` lines.
#
# The first version extracted names and then looked each value up with a
# second, literal grep — and the report padded lane names to a column, so
# `sched-yield   =` has three spaces where `syscall-floor =` has one. Five of
# fourteen lanes silently printed `-` on BOTH sides while the check PASSED:
# the exact "compared two empty sets and called it parity" failure this script
# was written against, reproduced inside it.
#
# Not anchored with `^`, and `\r` stripped first. Both observed, not assumed:
# the QEMU serial console emits CRLF, and kernel output interleaves with the
# benchmark's, so a line can read `[VSBENCH] side=[ML] Input: ...` with the
# marker mid-line. An anchored pattern matched nothing at all.
lane_values() { # lane_values <log> <side>  ->  "<lane>\t<ns>"
    tr -d '\r' <"$1" 2>/dev/null \
        | grep "\[VSBENCH\] $2 " \
        | grep " ns/op" \
        | sed -E "s/.*\[VSBENCH\] $2 +//; s/ +=/=/; s/= *([0-9]+) ns.*/\t\1/" \
        | sort -u
}

# The Linux + seccomp column's own verdict: returns 0 when it is green, and
# prints what it found. Whether a finding changes the exit status is the
# caller's decision (`VSBENCH_SECCOMP_STRICT`). Needs `km.lanes`, `l.lanes` and
# `LANES_NOT_COMPARABLE`; writes `s.tsv`, which the table reads.
seccomp_verdict() {
    local bad=0 code gone
    lane_values "$S_LOG" linux >"$WORK/s.tsv.all"
    grep -vE "^($LANES_NOT_COMPARABLE)\b" "$WORK/s.tsv.all" >"$WORK/s.tsv"
    cut -f1 "$WORK/s.tsv" | sort -u >"$WORK/s.lanes"
    # Printed for the reader, never matched: see the header.
    code="$(tr -d '\r' <"$S_LOG" | grep -oE 'exitcode=0x[0-9a-f]{8}' | head -1)"
    code="${code:-no exitcode line}"

    if grep -q "launcher FAIL" "$S_LOG"; then
        echo "vsbench: the seccomp launcher stopped before vsbench ran:" >&2
        tr -d '\r' <"$S_LOG" | grep "launcher FAIL" | sed 's/^/           /' >&2
        return 1
    fi

    if [ "$VSBENCH_SECCOMP_CANARY" = "1" ]; then
        # Green only if the launcher reached the denied call and died there:
        # the canary line, the kernel's report of PID 1 gone, and nothing of
        # vsbench. `launcher FAIL` above is what a returning getppid prints.
        if grep -q "canary: calling getppid" "$S_LOG" \
           && grep -q "Attempted to kill init" "$S_LOG" \
           && ! grep -q "\[VSBENCH\] linux " "$S_LOG"; then
            echo "vsbench: seccomp canary: the launcher died on getppid ($code); a denied call kills" >&2
            return 0
        fi
        echo "vsbench: seccomp canary: the launcher did NOT die on getppid ($S_LOG)" >&2
        return 1
    fi

    if grep -q "type=1326" "$S_LOG"; then
        echo "vsbench: seccomp audit records in the Linux+seccomp log (syscall= names the call):" >&2
        tr -d '\r' <"$S_LOG" | grep "type=1326" | sed 's/^/           /' >&2
        bad=1
    fi
    if ! grep -q "filter installed" "$S_LOG"; then
        echo "vsbench: the seccomp launcher never reported its filter installed ($S_LOG)" >&2
        return 1
    fi
    if ! grep -q "\[VSBENCH\] linux " "$S_LOG"; then
        echo "vsbench: filter installed, then no vsbench output ($code): killed at or right \
after execve, before vsbench's first write ($S_LOG)" >&2
        return 1
    fi
    completion_lane "$S_LOG" linux || {
        echo "vsbench: the Linux+seccomp side did not reach its last lane ($code) ($S_LOG)" >&2
        bad=1
    }
    if grep -q "FAIL rc=" "$S_LOG"; then
        echo "vsbench: a Linux+seccomp lane failed (a forked peer killed by the filter reads this way):" >&2
        grep "FAIL rc=" "$S_LOG" >&2
        bad=1
    fi
    gone="$(comm -23 "$WORK/l.lanes" "$WORK/s.lanes")"
    if [ -n "$gone" ]; then
        echo "vsbench: lanes the unfiltered Linux column measured and the Linux+seccomp column" >&2
        echo "         did not; same binary and kernel, so this points at the filter" >&2
        echo "         (tools/bench/linux_seccomp_launch/src/allow.rs):" >&2
        echo "$gone" | sed 's/^/           /' >&2
        bad=1
    fi
    # Less the justified lanes: a lane with no Linux object has none under a
    # filter either, and assertion 3 has already judged the table.
    gone="$(comm -23 "$WORK/km.lanes" "$WORK/s.lanes" | comm -23 - "$WORK/justified.lanes")"
    if [ -n "$gone" ]; then
        echo "vsbench: azos-min (gate) lanes with no Linux+seccomp counterpart:" >&2
        echo "$gone" | sed 's/^/           /' >&2
        bad=1
    fi
    return $bad
}

if [ -n "$L_LOG" ]; then
    completion_lane "$L_LOG" linux || { echo "vsbench: the Linux side did not reach its last lane ($L_LOG)" >&2; rc=1; }
    if grep -q "FAIL rc=" "$L_LOG"; then
        echo "vsbench: a Linux lane failed:" >&2
        grep "FAIL rc=" "$L_LOG" >&2
        rc=1
    fi
    if [ "$IDLE_ON" = 1 ]; then
        for k in "$KM_LOG" "$KP_LOG"; do
            python3 "$REPO_ROOT/tools/bench/vsbench_idle_gate.py" "$k" "$L_LOG" || { echo "vsbench: idle-wakeups/s judge failed for $k" >&2; rc=1; }
        done
    fi

    lane_values "$KM_LOG" azos >"$WORK/km.tsv.all"
    lane_values "$KP_LOG" azos >"$WORK/kp.tsv.all"
    lane_values "$L_LOG" linux  >"$WORK/l.tsv.all"

    # ── Lanes that are NOT comparable, and why each one is listed ─────────
    #
    # `switch-loaded`: measured (`-smp 4`) with both kernels' own
    # switch counters, AzOS switched on 500 of 500 yields and Linux on 0 of
    # 500. At `-smp 1` Linux switches, but runs ~1 competitor yield
    # per op where AzOS runs 4: one op is not the same work on the two
    # kernels. `ctxsw-loaded` (same window, per context switch) is the lane
    # that compares; this one stays in each side's own output, not in a
    # column headed "azos / linux".
    #
    # `sleep-until0` and `ioring-tmr xN`: AzOS completes a
    # deadline that has already passed inside the call; Linux arms an hrtimer
    # that has already expired and completes it from the timer interrupt, so
    # its side is interrupt-to-wake latency (17-330 us per op, not monotonic in
    # N, ordering flipping between runs). Same label, different event.
    #
    # `ioring-rfix xN` (registered-buffer receive): Linux has no registered
    # buffer for a socket receive (`IORING_RECVSEND_FIXED_BUF` is send-zc's), so
    # there is no Linux event to put beside it; `recv-call` and `ioring-recv xN`
    # are the pair, and `recv-call` against `ioring-rfix x1` is the change
    # `companion_client` made.
    #
    # A list, not a deletion, and not a silent filter: an excluded lane that
    # leaves no trace is how "we compared these" quietly becomes untrue.
    # An extended regex over lane names (some contain spaces).
    LANES_NOT_COMPARABLE='switch-loaded|sleep-until0|ioring-tmr|ioring-rfix'
    grep -vE "^($LANES_NOT_COMPARABLE)\b" "$WORK/km.tsv.all" >"$WORK/km.tsv"
    grep -vE "^($LANES_NOT_COMPARABLE)\b" "$WORK/kp.tsv.all" >"$WORK/kp.tsv"
    grep -vE "^($LANES_NOT_COMPARABLE)\b" "$WORK/l.tsv.all" >"$WORK/l.tsv"
    echo "vsbench: excluded from the comparison as not measuring the same event:" >&2
    cat "$WORK/km.tsv.all" "$WORK/l.tsv.all" | cut -f1 | grep -E "^($LANES_NOT_COMPARABLE)\b" \
        | sort -u | while IFS= read -r l; do
        printf '           %-16s azos-min %-10s azos-product %-10s linux %s\n' "$l" \
            "$(awk -F'\t' -v k="$l" '$1 == k { print $2; exit }' "$WORK/km.tsv.all")" \
            "$(awk -F'\t' -v k="$l" '$1 == k { print $2; exit }' "$WORK/kp.tsv.all")" \
            "$(awk -F'\t' -v k="$l" '$1 == k { print $2; exit }' "$WORK/l.tsv.all")" >&2
    done
    cut -f1 "$WORK/km.tsv" | sort -u >"$WORK/km.lanes"
    cut -f1 "$WORK/kp.tsv" | sort -u >"$WORK/kp.lanes"
    cut -f1 "$WORK/l.tsv" | sort -u >"$WORK/l.lanes"

    # A lane that parsed to no number is a parsing failure, not a measurement.
    # Asserted because the alternative is a table of dashes that passes.
    if [ ! -s "$WORK/km.lanes" ]; then
        echo "vsbench: parsed NO lanes from the azos-min (gate) log — the report \
format moved and this script did not ($KM_LOG)" >&2
        rc=1
    fi
    if [ ! -s "$WORK/kp.lanes" ]; then
        echo "vsbench: (not counted) parsed NO lanes from the azos-product log ($KP_LOG)" >&2
    fi

    # Every AzOS lane must have a Linux counterpart. The reverse is allowed:
    # Linux measures `getcpu`, which this kernel offers by neither path and
    # reports as such in its own output.
    #
    # A lane with no counterpart passes only through a row of
    # `justified_azos_only`, and every row must still be needed (header,
    # assertion 3, a-c). Lane names hold spaces and `[`, so every lookup is a
    # whole-field `awk` match or a `comm` of sorted files, never a regex.
    justified_rows >"$WORK/justified.tsv"
    cut -f1 "$WORK/justified.tsv" | sort -u >"$WORK/justified.lanes"
    reason() { # reason <lane>
        awk -F '\t' -v l="$1" '$1 == l { print $3; exit }' "$WORK/justified.tsv"
    }
    comm -23 "$WORK/km.lanes" "$WORK/l.lanes" >"$WORK/km.missing"
    missing="$(comm -23 "$WORK/km.missing" "$WORK/justified.lanes")"
    if [ -n "$missing" ]; then
        echo "vsbench: azos-min (gate) lanes with no Linux counterpart — step 9 requires" >&2
        echo "         parity or a justification per measurement, and these have neither:" >&2
        echo "$missing" | sed 's/^/           /' >&2
        rc=1
    fi
    justified="$(comm -12 "$WORK/km.missing" "$WORK/justified.lanes")"
    if [ -n "$justified" ]; then
        echo "vsbench: azos-min (gate) lanes with no Linux counterpart, JUSTIFIED (no Linux object to measure):" >&2
        echo "$justified" | while IFS= read -r l; do
            printf '           %-18s %s\n' "$l" "$(reason "$l")" >&2
        done
    fi
    stale="$(comm -12 "$WORK/justified.lanes" "$WORK/l.lanes")"
    if [ -n "$stale" ]; then
        echo "vsbench: STALE justification: Linux reports these lanes, so 'no Linux object' is" >&2
        echo "         false — delete the row from justified_azos_only:" >&2
        echo "$stale" | while IFS= read -r l; do
            printf '           %-18s linux %s ns/op  (row says: %s)\n' "$l" \
                "$(awk -F '\t' -v l="$l" '$1 == l { print $2; exit }' "$WORK/l.tsv")" \
                "$(reason "$l")" >&2
        done
        rc=1
    fi
    # The gate kernel parks the task that acquires the encoder and says so: there the product column is the one that
    # must have measured the sensor lanes.
    cp "$WORK/km.lanes" "$WORK/measured.lanes"
    if grep -qF "$NO_ENCODER_LINE" "$KM_LOG"; then
        grep '^sensor-read-' "$WORK/kp.lanes" | sort -u - "$WORK/km.lanes" >"$WORK/measured.lanes"
    fi
    stale="$(comm -23 "$WORK/justified.lanes" "$WORK/measured.lanes")"
    if [ -n "$stale" ]; then
        echo "vsbench: STALE justification: neither the azos-min (gate) column nor, for the sensor lanes, the" >&2
        echo "         product one measured these, so their rows justify nothing (renamed, removed, or failed):" >&2
        echo "$stale" | sed 's/^/           /' >&2
        rc=1
    fi
    missing="$(comm -23 "$WORK/kp.lanes" "$WORK/l.lanes" | comm -23 - "$WORK/justified.lanes")"
    if [ -n "$missing" ]; then
        echo "vsbench: (not counted) azos-product lanes with no Linux counterpart:" >&2
        echo "$missing" | sed 's/^/           /' >&2
    fi

    # ── Linux + seccomp verdict ──────────────────────────────────────────
    S_SHOW=0
    if [ "$VSBENCH_SECCOMP" = "1" ]; then
        s_bad=0
        if [ "$S_BUILD_FAILED" = "1" ]; then
            echo "vsbench: could not build tools/bench/linux_seccomp_launch; no Linux+seccomp \
column ($WORK/seccomp-launch-build.log)" >&2
            s_bad=1
        elif [ "$S_RAN" = "1" ]; then
            seccomp_verdict || s_bad=1
            [ "$VSBENCH_SECCOMP_CANARY" = "1" ] || S_SHOW=1
        fi
        # A AzOS column beside `linux+seccomp` compares two filtered paths
        # only if the kernel installed VSBENCH.ELF's image profile. Read from
        # each log rather than assumed. The line is the autorun loader's in
        # kernel/src/tasks/loader.rs.
        # That line is info: a warn-level kernel (VSBENCH_LOG_LEVEL, the
        # default) does not print it. There the evidence is the loader's
        # contract: an image no profile is bound to is REFUSED, not run, and
        # a profile that could not be installed or runs in audit mode prints
        # a warn line. So VSBENCH.ELF reaching its last lane with none of
        # those lines ran under the profile bound to its bytes.
        for kl in "$KM_LOG" "$KP_LOG"; do
            if tr -d '\r' <"$kl" | grep -qE '\[AUTORUN\] seccomp: [^ ]*VSBENCH\.ELF runs under the VSBENCH\.ELF profile'; then
                echo "vsbench: VSBENCH.ELF ran under its image profile ($kl)" >&2
            elif [ "$VSBENCH_LOG_LEVEL" = warn ] && completion_lane "$kl" azos \
                 && ! tr -d '\r' <"$kl" | grep -qE '\[AUTORUN\] (REFUSED|seccomp: )'; then
                echo "vsbench: VSBENCH.ELF ran to its last lane, no refusal or seccomp \
warning (warn-level kernel): under its image profile ($kl)" >&2
            else
                echo "vsbench: the log does not show VSBENCH.ELF under its image profile \
(expected '[AUTORUN] seccomp: ...VSBENCH.ELF runs under the VSBENCH.ELF profile') ($kl)" >&2
                tr -d '\r' <"$kl" | grep '\[AUTORUN\] REFUSED' | sed 's/^/           /' >&2
                s_bad=1
            fi
        done
        if [ "$s_bad" = "1" ]; then
            if [ "$VSBENCH_SECCOMP_STRICT" = "1" ]; then
                rc=1
            else
                echo "vsbench: the seccomp findings above do not change the exit status \
(VSBENCH_SECCOMP_STRICT=0)" >&2
            fi
        fi
    fi

    # One value per (column, lane). An exact match on the lane field: a
    # substring match would let `yield` pick up `sched-yield`.
    cell() { # cell <tsv> <lane>
        awk -F '\t' -v l="$2" '$1 == l { print $2; exit }' "$WORK/$1" 2>/dev/null
    }
    sort -u "$WORK/km.lanes" "$WORK/kp.lanes" >"$WORK/rows"

    echo ""
    echo "  vsbench, same work on each side (absolutes; the ratios are unstable)."
    echo "  GATE:azos-min (qemu,bench-minimal) against linux is the hardware-gate comparison;"
    echo "  azos-product (qemu, vsbench-row, full daemon set) is published for its cost and does not gate."
    printf "    %-16s %16s %16s %14s" "lane" "GATE:azos-min" "azos-product" "linux"
    [ "$S_SHOW" = "1" ] && printf " %14s" "linux+seccomp"
    printf "\n"
    while read -r lane; do
        if [ "$KM_OK" = "1" ]; then m="$(cell km.tsv "$lane")"; else m="refused"; fi
        p="$(cell kp.tsv "$lane")"
        l="$(cell l.tsv "$lane")"
        # A justified lane's empty Linux cell says so; any other empty cell
        # stays `-`, which assertion 3 has already failed.
        none="-"
        [ -n "$(reason "$lane")" ] && none="justified"
        printf "    %-16s %16s %16s %14s" "$lane" "${m:--}" "${p:--}" "${l:-$none}"
        if [ "$S_SHOW" = "1" ]; then
            sv="$(cell s.tsv "$lane")"
            printf " %14s" "${sv:-$none}"
        fi
        printf "\n"
    done <"$WORK/rows"
    echo ""
fi

# ── Ring lanes, deterministic pass: its own assertions and table ─────────
if [ "$RING_DET_RAN" = "1" ]; then
    completion_lane "$KD_LOG" azos || { echo "vsbench: the azos-min ring pass ($RING_DET_ARGS) did not reach its last lane ($KD_LOG)" >&2; rc=1; }
    if grep -q "FAIL rc=" "$KD_LOG"; then
        echo "vsbench: a azos-min lane failed in the ring pass:" >&2
        grep "FAIL rc=" "$KD_LOG" >&2
        rc=1
    fi
    if ! tr -d '\r' <"$KD_LOG" 2>/dev/null | grep -qF "$BENCH_MINIMAL_BANNER"; then
        echo "vsbench: REFUSED the azos-min ring pass: its log lacks the bench-minimal banner ($KD_LOG)" >&2
        rc=1
    fi
    # Set by the comparison block above; without a Linux half it is not,
    # and of its lanes only `ioring-tmr` can match a ring lane.
    LANES_NOT_COMPARABLE="${LANES_NOT_COMPARABLE:-ioring-tmr|ioring-rfix}"
    lane_values "$KD_LOG" azos | grep -E "$RING_LANES_RE" >"$WORK/kd.tsv.all"
    grep -vE "^($LANES_NOT_COMPARABLE)\b" "$WORK/kd.tsv.all" >"$WORK/kd.tsv"
    cut -f1 "$WORK/kd.tsv" | sort -u >"$WORK/kd.lanes"
    if [ ! -s "$WORK/kd.lanes" ]; then
        echo "vsbench: parsed NO ring lanes from the azos-min ring pass ($KD_LOG)" >&2
        rc=1
    fi
    : >"$WORK/ld.tsv.all"
    if [ -n "$L_LOG" ]; then
        completion_lane "$LD_LOG" linux || { echo "vsbench: the Linux ring pass ($RING_DET_ARGS) did not reach its last lane ($LD_LOG)" >&2; rc=1; }
        if grep -q "FAIL rc=" "$LD_LOG"; then
            echo "vsbench: a Linux lane failed in the ring pass:" >&2
            grep "FAIL rc=" "$LD_LOG" >&2
            rc=1
        fi
        lane_values "$LD_LOG" linux | grep -E "$RING_LANES_RE" >"$WORK/ld.tsv.all"
        grep -vE "^($LANES_NOT_COMPARABLE)\b" "$WORK/ld.tsv.all" >"$WORK/ld.tsv"
        cut -f1 "$WORK/ld.tsv" | sort -u >"$WORK/ld.lanes"
        # Assertion 3 for this pass: no ring lane is on the justified list,
        # so every AzOS ring lane needs a Linux number here.
        missing="$(comm -23 "$WORK/kd.lanes" "$WORK/ld.lanes")"
        if [ -n "$missing" ]; then
            echo "vsbench: azos-min ring lanes with no Linux counterpart in the ring pass:" >&2
            echo "$missing" | sed 's/^/           /' >&2
            rc=1
        fi
    fi
    rcell() { # rcell <tsv> <lane>
        awk -F '\t' -v l="$2" '$1 == l { print $2; exit }' "$WORK/$1" 2>/dev/null
    }
    echo "  vsbench ring lanes, second boot under $RING_DET_ARGS, -smp $VSBENCH_SMP:"
    echo "  instructions per op (reproducible), not ns; the wall-clock ring rows above are host-bound."
    printf "    %-16s %16s %14s\n" "lane" "GATE:azos-min" "linux"
    cut -f1 "$WORK/kd.tsv.all" "$WORK/ld.tsv.all" | sort -u | while IFS= read -r lane; do
        [ -n "$lane" ] || continue
        note=""
        printf '%s\n' "$lane" | grep -qE "^($LANES_NOT_COMPARABLE)\b" && note="  (not compared)"
        printf "    %-16s %16s %14s%s\n" "$lane" "$(rcell kd.tsv.all "$lane")" "$(rcell ld.tsv.all "$lane")" "$note"
    done
    echo ""
fi

# ── TCP bulk pass: its own assertions and table ──────────────────────────
if [ "$TCP_RAN" = "1" ]; then
    # One cell of the pass's numbers: `tcp_field <file> <lane> <key>` from
    # `key=value` words on the line that starts with <lane>.
    tcp_field() {
        awk -v l="$2" -v k="$3" '$1 == l { for (i = 2; i <= NF; i++) { split($i, kv, "="); if (kv[1] == k) { print kv[2]; exit } } }' "$1" 2>/dev/null
    }
    # Guest bytes/s from the lane's prose line.
    tcp_guest_bps() { # tcp_guest_bps <log> <lane>
        tr -d '\r' <"$1" 2>/dev/null | grep -oE "\[VSBENCH\] $2: [0-9]+ bytes, [0-9]+ bytes/s" \
            | sed -E 's/.* bytes, ([0-9]+) bytes\/s/\1/' | sed -n 1p
    }
    tcp_side() { # tcp_side <side> <log> <tag>  -> $WORK/tcp-<tag>.rows
        local lane
        : >"$WORK/tcp-$3.rows"
        [ -f "$WORK/tcp-$3.pcap" ] && python3 "$REPO_ROOT/tools/bench/vsbench_tcp_pcap.py" "$WORK/tcp-$3.pcap" \
            >"$WORK/tcp-$3.acks" 2>/dev/null
        # Kept only on request (VSBENCH_TCP_KEEP_PCAP=1): ~10 MiB per boot.
        [ "${VSBENCH_TCP_KEEP_PCAP:-0}" = "1" ] || rm -f "$WORK/tcp-$3.pcap"
        lane_values "$2" "$1" | grep -E '^tcp-bulk-' >"$WORK/tcp-$3.tsv"
        for lane in tcp-bulk-tx tcp-bulk-rx; do
            local dir="${lane#tcp-bulk-}"
            printf '%s side=%s instr_per_kib=%s guest_Bps=%s host_Bps=%s data_segs=%s payload_per_seg=%s acks_per_seg=%s retx=%s rst=%s\n' \
                "$lane" "$1" \
                "$(awk -F '\t' -v l="$lane" '$1 == l { print $2; exit }' "$WORK/tcp-$3.tsv")" \
                "$(tcp_guest_bps "$2" "$lane")" \
                "$(sed -nE "s/^dir=$dir bytes=.* bytes_per_s=([0-9]+)\$/\1/p" "$WORK/tcp-$3.peer.log" 2>/dev/null | sed -n 1p)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" data_segs)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" payload_per_seg)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" acks_per_seg)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" retx)" \
                "$(tcp_field "$WORK/tcp-$3.acks" "$lane" rst)" >>"$WORK/tcp-$3.rows"
        done
    }
    BOOT_LANES=net,tcp completion_lane "$KT_LOG" azos \
        || { echo "vsbench: the azos-product TCP pass did not reach its end ($KT_LOG)" >&2; rc=1; }
    if grep -q "FAIL rc=" "$KT_LOG" 2>/dev/null; then
        echo "vsbench: a azos-product TCP lane failed:" >&2
        grep "FAIL rc=" "$KT_LOG" >&2
        rc=1
    fi
    if tr -d '\r' <"$KT_LOG" 2>/dev/null | grep -qF "$BENCH_MINIMAL_BANNER"; then
        echo "vsbench: the azos-product TCP pass booted a bench-minimal kernel ($KT_LOG)" >&2
        rc=1
    fi
    tcp_side azos "$KT_LOG" azos
    if [ ! -s "$WORK/tcp-azos.tsv" ]; then
        echo "vsbench: parsed NO TCP lanes from the azos-product TCP pass ($KT_LOG)" >&2
        rc=1
    fi
    : >"$WORK/tcp-linux.rows"
    if [ -n "$L_LOG" ]; then
        BOOT_LANES=net,tcp completion_lane "$LT_LOG" linux \
            || { echo "vsbench: the Linux TCP pass did not reach its end ($LT_LOG)" >&2; rc=1; }
        if grep -q "FAIL rc=" "$LT_LOG" 2>/dev/null; then
            echo "vsbench: a Linux TCP lane failed:" >&2
            grep "FAIL rc=" "$LT_LOG" >&2
            rc=1
        fi
        tcp_side linux "$LT_LOG" linux
        missing="$(cut -f1 "$WORK/tcp-azos.tsv" | sort -u | comm -23 - <(cut -f1 "$WORK/tcp-linux.tsv" | sort -u))"
        if [ -n "$missing" ]; then
            echo "vsbench: azos-product TCP lanes with no Linux counterpart in the TCP pass:" >&2
            echo "$missing" | sed 's/^/           /' >&2
            rc=1
        fi
    fi
    echo "  vsbench TCP bulk, $((4 * 1024)) KiB each way to a host peer over -netdev user,"
    echo "  azos = the product kernel with vsbench-row and the full daemon set,"
    echo "  under $TCP_ICOUNT_ARGS, -smp $VSBENCH_TCP_SMP. instr/KiB is the whole guest;"
    echo "  host B/s is the peer's wall clock; acks/seg from the NIC's pcap. Not bit-exact."
    printf "    %-12s %-6s %10s %12s %12s %7s %6s %8s %6s %5s\n" lane side instr/KiB "guest B/s" "host B/s" segs "B/seg" acks/seg retx rst
    cat "$WORK/tcp-azos.rows" "$WORK/tcp-linux.rows" | sort -s -k1,1 | while read -r lane side rest; do
        f() { printf '%s\n' "$rest" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
        v() { local x; x="$(f "$1")"; printf '%s' "${x:--}"; }
        printf "    %-12s %-6s %10s %12s %12s %7s %6s %8s %6s %5s\n" "$lane" "${side#side=}" \
            "$(v instr_per_kib)" "$(v guest_Bps)" "$(v host_Bps)" "$(v data_segs)" "$(v payload_per_seg)" \
            "$(v acks_per_seg)" "$(v retx)" "$(v rst)"
    done
    # One machine-readable line per row, for scripts that collect several runs.
    sed 's/^/vsbench-tcp: /' "$WORK/tcp-azos.rows" "$WORK/tcp-linux.rows"
    echo ""
fi

if nicq_wanted; then nicq_report "$NQ_LOG" "$NQL_LOG" || rc=1; echo ""; fi

# ── Linux lat/tail pass: printed, not counted ─────────────────────────────
if [ -n "$LAT_OUT" ]; then
    echo "  Linux halves of the lat: and tail rows (tools/bench/lat_linux, -smp 1 -icount; not counted):"
    printf '%s' "$LAT_OUT" | sed 's/^/    /'
    echo ""
fi

exit $rc
