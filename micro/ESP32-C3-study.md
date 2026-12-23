<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# ESP32-C3 feasibility study (RV32IMC)

**Stage 1 — study. Chip implementation and isolation: untested.**

The first MCU target is ESP32-C3 (owner Q13). It retains M-mode AzOS-micro,
U-mode tasks, signed topology, capability grants and the shared scheduling
core. The scope of this stage is the ISA gap, chip contract, RAM inventory
and acceptance criteria. The hardware class remains static. C6 and AMP are
outside this study.

## Primary hardware evidence

The following are the HTML-rendered pages of Espressif's ESP32-C3 Technical
Reference Manual (TRM v1.4, page numbers as printed). They were read before
proposing the port.

| TRM | Verified fact and implication |
|---|---|
| [§1.1–1.2, p.31](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=31), [§3.1–3.2, p.91 (v1.3)](https://www.espressif.com/sites/default/files/documentation/esp32-c3_technical_reference_manual_en.pdf#page=91) | One RV32IMC hart, four pipeline stages, at most 160 MHz. No A extension. |
| [§1.8, p.57](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=57) | PMP exists, with 16 regions, 4-byte granularity, M/U modes and U-mode deny by default. Overlapping enabled entries combine permissions; the usual RISC-V lowest-index priority is absent. Maximum NAPOT region is 1 GiB. |
| [CSR table, p.33](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=33), [mtvec, p.37](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=37) | Only vectored `mtvec`, 256-byte alignment; interrupt cause is the CPU interrupt ID. Four PMP configuration CSRs and 16 address CSRs. |
| [mstatus, p.35](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=35), [§1.5.3.2, p.45](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=45) | MIE controls interrupt delivery in M-mode. Software can keep MIE clear throughout the ISR. Edge and level sources have different acknowledgement sequences. |
| [§8.1–8.2, p.202](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=202), [§8.3.2–8.3.3, p.207](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=207) | INTMATRIX maps 62 sources onto 31 CPU IRQs; priorities 1–15, threshold, trigger type and enable are configurable in MMIO. |
| [§10.1–10.2, p.270](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=270), [§10.3–10.4, pp.271–272](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=272) | SYSTIMER has two 52-bit counters and three comparators. Counter frequency is 16 MHz; use the update/valid snapshot and explicit comparator load and interrupt acknowledgement. |
| [§3.3.2, p.94](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=94) | 384 KiB SRAM1 has instruction/data aliases for the same physical bytes. SRAM0 contributes 16 KiB, also used for cache. RTC FAST 8 KiB is distinct. Permission Control (PMS) applies to these memories. |
| [UART status, p.585](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=585) | UART TX/RX FIFO occupancy comes from the ESP UART status register at offset 0x1c. The byte-oriented 16550 LSR/THR interface is incompatible. |

## Atomicity: proposed change and ownership

The pinned compiler (`rustc 1.95.0-nightly (0376d43d4)`) reports these cfgs
with `rustc --print cfg --target <target>` (no compilation):

| Target | `target_has_atomic_load_store` | `target_has_atomic` |
|---|---|---|
| riscv32imac-unknown-none-elf | 8, 16, 32, ptr | 8, 16, 32, ptr |
| riscv32imc-unknown-none-elf | 8, 16, 32, ptr | absent |

Aligned loads/stores of these widths remain available in `core` on IMC.
The pinned `core/src/sync/atomic.rs` gates compare-exchange methods on CAS
availability. An ordinary unguarded Rust CAS can therefore fail at type
check; lowered intrinsics or an external atomic library may also fail at
link. The acceptance gate must require both compilation and successful
linking, and its negative control must fail on the actual pinned toolchain.

Inventory of real callers on the current source tree:

| Area / source | Requirement |
|---|---|
| core-abi, `crates/core/abi/src/time.rs` | `ClockWords::update` CAS on generation, `read` uses loads and fences; split 64-bit offsets already exist on RV32. Preserve the layout, ordering and even/odd protocol. |
| topology, `crates/core/topology/src/state.rs` | `claim` uses `AtomicU8::compare_exchange`; the slot's EMPTY / INITIALISING / READY protocol includes rollback and release publication. Micro currently fills its own static `Topology` through `load_signed`, but this module is still compiled. |
| sched, `crates/core/sched-core/src/sc.rs` | SC fields use 8/16/32/pointer atomics for loads and stores in micro; keep those operations. `micro/src/sched.rs` and `kernel.rs` use the shared SC. |
| sched, `micro/src/captable.rs` | Slots are two `u64` words accessed under exclusive kernel ownership. No CAS or `AtomicU64`; the one-hart, non-reentrant kernel is essential to that correctness. Preserve generation and rights checks. |
| core-abi, `crates/core/abi/src/io_ring.rs` | 64-bit-atomic ring structures already conditional. RV32 libsys uses `rv32.rs`; its `lock`, `pi`, `ring`, `rand` and other 64-bit modules are excluded. Audit its enabled modules and transitive dependencies in the actual IMC build. |

`azos_sched_core`, `azos_topology`, `azos_abi`, `azos_limits` and RV32
`azos_libsys` are the direct micro dependencies. Main-kernel `azos_caps`
is outside this graph. The additional topology CAS means later work needs
explicit topology-owner coordination beyond the brief's ABI/captable wording.
No change is required to the micro captable's 16-byte slot for this gap.

Propose the owner's `ATOMICS` Kconfig choice (`ATOMICS_NATIVE`,
`ATOMICS_EMULATED`), with native as the default. The `MICRO_CHIP` choice
(`MICRO_CHIP_VIRT`, `MICRO_CHIP_ESP32C3`) selects a compatible atomic mode,
with virt still the default. C3 selects emulated, one hart, M-mode and
non-nested traps. The target selection in `mk/kernel.mk` must drive all of
Cargo, config generation and the output path consistently (IMAC vs IMC).
Check the selected configuration against actual target cfg; conflicting
choices are build errors. `MICRO_PMP_ENTRIES=16`, `MICRO_PMP_GRAIN_LOG2=2`
and `MICRO_TIMEBASE_HZ=16000000` follow the chip. Main-kernel RV64, AArch64
and x86_64 continue using their existing native atomics.

Implement a small M-mode critical-section primitive in a shared existing
crate (ABI is a candidate, also used by topology). Use it for the concrete
CAS callers; keep `core` load/store and fencing operations. Same native API,
no generic emulation of every atomic width. The owner previously named
`critical-section`; no such crate is in the micro lockfile or vendor tree.
`portable-atomic` is vendored but absent from micro's lockfile. With the
no-new-crates rule, use a small in-tree primitive only after confirming the
owner's dependency preference.

The primitive saves and clears the old MIE bit atomically with a CSR
instruction, performs bounded RAM load/compare/store, and restores exactly
the saved MIE bit. Preserve compiler barriers at entry/exit and the required
memory order (conservative full ordering acceptable initially). No busy
wait, allocation, MMIO polling, arbitrary callback or syscall in that
window. The outer trap already runs with interrupts masked; a nested
critical section must keep them masked on inner exit. Boot must explicitly
establish that invariant even if entered from a loader. `ClockWords`
writers must keep interrupts masked across the **whole odd generation**
window; a preempting seqlock reader could otherwise spin forever. The writer
claim cannot be an unbounded retry in a masked window. Call the privileged
API only from M-mode. Because the code window is shared with U-mode, even
a direct user jump to the CSR instruction must cause an illegal-instruction
fault. User-mode atomics would require their own design. Shared writable
RAM with DMA or a second agent also requires separate synchronization and
ownership.

Linux RISC-V uses instruction-level exchange and CAS (AMO, LR/SC, optional
Zacas/Zabha alternatives). AzOS deliberately chooses a bounded one-hart
interrupt exclusion path for the IMC subset. See Linux's
[Linux's arch/riscv cmpxchg.h](https://raw.githubusercontent.com/torvalds/linux/master/arch/riscv/include/asm/cmpxchg.h).

## Chip boundary and fail-closed boot

TRM tables [3.3-1, pp.93–94](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=93)
and [3.3-3, pp.98–99](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf#page=98)
give the SRAM1 IRAM window `0x4038_0000..0x403e_0000` and its DRAM alias
`0x3fc8_0000..0x3fce_0000` (half-open), UART0 `0x6000_0000`, SYSTIMER
`0x6002_3000`, INTMATRIX `0x600c_2000` and PMS `0x600c_1000` (each
peripheral's span is 4 KiB). These are chip facts, with usable SRAM bounds
still dependent on the boot handoff.

* Keep the `Hw` contract and shared scheduling/IPC logic. `hw.rs` needs
  chip-specific timer read, arm, acknowledge and UART methods; `chip.rs`
  supplies the chip-specific MMIO allowlist. Keep UART kernel-owned for
  initial boot and expose the existing console capability. Do not retain
  the virt test-finisher or allow user access to global control, PMP/PMS,
  interrupt routing or watchdog registers.
* `trap.rs` is a necessary addition to the later implementation scope:
  the current four-byte-aligned direct `mtvec`, `mie.MTIE` and `mcause=7`
  assumptions are virt-specific. Use a 256-byte-aligned vectored jump table
  with fixed four-byte slots and common frame restore. Route a dedicated
  SYSTIMER source; acknowledge the source per the TRM before rearming.
  Keep global interrupt nesting disabled and preserve the existing U ecall,
  tick accounting and task-fault paths. Use latched 52-bit counter reads
  and account for wrap; avoid treating a delayed interrupt as a clock reset.
* `link.ld` also needs a chip layout: text in IRAM, read-only data, writable
  data and stack in DRAM, accounting for both aliases with one physical SRAM
  allocator/layout. `BootInfo.code` currently combines text and rodata;
  split the shared PMP regions and recalculate `CODE_PMP_ENTRIES`.
  A simple replacement of `MICRO_RAM_BASE` cannot achieve that. Account for
  ROM/loader reservations, clocks, watchdogs and startup handoff.
* Before first `mret` and on each switch, disable entries, program the
  complete PMP table, read back address/configuration and refuse boot or
  halt on mismatch or a locked entry that prevents the required map. Validate
  PMP entries against the detected chip and skip unsupported CSRs. Ensure
  physically disjoint enabled ranges (including aliases), executable code
  without user write aliases, user data without execute aliases, kernel grants
  and stack outside user coverage. `Domain::add` currently checks encoding
  and entry budget only; it needs the chip's overlap constraint, including
  shared code and the physical alias map. Treat PMS/DMA restrictions as
  part of the proof. A successful CSR write alone cannot establish isolation.
  A boot unable to establish the required U-mode confinement must halt.

## RAM inventory

### Existing ELF measurement (reference, RV32IMAC)

Reused the existing AzOS output `azos-out/azos-30270cad/build/micro/azos-micro.elf`
from the local build store, SHA-256
`08790deab5358d11935a5b5e6bcf194f158bd784d698859092f25203dd2d6f1d`.
It is an earlier virt build, not a current IMC or one-task link. Its companion
`micro.config` specifies 512 KiB, 128 KiB anonymous pool, 16 KiB contiguous
pool, 16 KiB kernel stack, eight task slots, eight endpoint slots and 16
caps/task. The source fixture declares five task rows. Inspecting the
reference ELF with `llvm-size -A`, `llvm-readelf -l` and `llvm-nm -S`
produces these byte counts (debug sections excluded):

| Allocation | Bytes |
|---|---:|
| .text | 200,816 |
| .rodata (includes the in-image topology) | 31,036 |
| .data | 24,024 |
| .bss | 0 |
| .kstack | 16,384 |
| .pool (includes all task stacks/grants) | 131,072 |
| .contig | 16,384 |
| Alignment gaps | 2,172 |
| Total physical footprint (`__image_end - __code_start`) | 421,888 |

`.text + .data + .bss` = 224,840 B. Adding `.rodata` gives 255,876 B.
`TOPOLOGY` occupies 18,472 B and `KERNEL` 5,552 B in `.data` (non-zero
initializers), so they must not be added again. Both are fixed-capacity
structures, even for one admitted row, and the shared topology limit
profile reserves 32 task slots and 256 capability declarations. Lowering
only the number of topology rows does not free these static tables.

The raw 400 KiB chip budget is 409,600 B; with 16 KiB reserved for cache,
SRAM1 provides 393,216 B before other reservations. This virt image exceeds
those budgets by 12,288 B and 28,672 B respectively. RTC RAM is excluded
and instruction/data aliases are counted once. This reference configuration
cannot fit even in the total nominal SRAM. Report that result to the owner.

### One-task configuration projection (no recompilation)

The minimal boot topology is the existing `IDLE.ELF` row alone, one page,
no declared caps or pipelines. `Kernel::boot` requires a started idle floor;
it seeds a console capability. Keep both SCHED classes and sign the CAPS
fixture with the ordinary topology tool. The current pool/contig Kconfig
minimums are 8/4 KiB, and `MICRO_MAX_TASKS` has a minimum of 2. One page is
carved from the anonymous pool; 8 KiB allows for the alignment of that carve.
With default 16 caps/task, grants reserve `16*16 + 7` rounded to the PMP
grain = 264 B. `StartInfo` is 104 B on RV32. The initial SP is aligned down
to 16 B; available space below it is 3,728 B of that page. The kernel's
single 16,384 B stack is separate (boot also uses it for signature checking).
The minimum user stack and this available space are capacities; stack high
water marks are still unmeasured.

Apply the smaller pools to the *measured* section layout without reducing
code or static tables:

```
align_up(255888 + 16384 + 8192, 4096) + 4096 = 286720 B
393216 - 286720 = 106496 B gross headroom
```

This is a projection for one task, before C3-specific link layout, loader
reservations or atomics changes. The smaller pools fit in raw SRAM1 on that
basis. No exact IMC one-task section sizes or stack usage measurements are
available yet. The coordinator needs an authorized release link of the
one-task configuration and should record the ELF SHA, `llvm-size -A`, load
segments, map symbols, real physical extent, boot and trap-stack high-water
marks, and task-stack high water. Include `.rodata` and NOLOAD sections;
reject overlaps and footprints exceeding the declared available SRAM. Pair
that with a virt regression link and boot. If the measured image exceeds
available RAM, return the actual budget to the owner before changing scope.

### E8: in-process console action table

The current micro image has a print-only `Line` helper (`tasks/line.rs`),
whose buffer and cursor total 132 B on RV32 (decimal conversion uses another
12-byte local). In the reference ELF, `Kernel::console_write` is 154 B of
text and `hw::uart_write` is 56 B. These are existing console output paths;
the future in-process dispatcher and action table do not exist yet.

Size experiment by explicit RV32 serialization layout, six toy actions
`status`, `uptime`, `help`, `read`, `write`, `sleep`. A full candidate record
contains an ID (u32), effect flags/interface (u16 each), name offset and
length, schema offset and length (four u32), deadline (u64), budget, op,
parameter and effect references (four u32). These are hypothetical fields
for the size model; authority comes from the signed topology and the
caller's capabilities. Use static table references and no allocation.
Reproduce the row calculation with Python `struct.calcsize('<IHHIIIIQIIII')`.
This yields 48 B/row, 288 B for six, plus 30 B for the concatenated names
and 32 B for the manifest digest = 350 B of immutable data (excluding
section alignment, actual schemas and effect descriptors). The E8 threshold
of approximately 64 B/action gives 384 B for six records. Recheck total
attributable size after linking; reducing the table may be needed even if
its headers fit, depending on string/schema bytes.

A proposed bounded dispatcher uses a 128 B line, up to six argument spans
(two RV32 words each), four-word request and reply (16 B each) and a
selected row index (4 B): 212 B of explicit scratch on the console task's
stack, no persistent mutable table. Code size, call frames, schema checking,
handler cost and peak stack are pending. With the table in SRAM, the lower
budget estimate for this candidate is 350 B static plus 212 B scratch,
excluding that unmeasured code and stack overhead. A link with/without this
six-action table and dispatcher (same topology and optimized build flags)
will quantify `.text + .rodata + .data + .bss` delta and stack high water;
verify manifest digest binding, per-action capability checks and refusal of
unknown actions. This is a byte-layout calculation, not an E8 linked result.

## Validation and release boundary

Espressif's [tool manifest](https://github.com/espressif/esp-idf/blob/master/tools/tools.json)
identifies `esp_develop_9.2.2_20260417` for `esp32c3`.
The [official support matrix](https://github.com/espressif/esp-toolchain-docs/blob/main/qemu/README.md)
lists UART, interrupt matrix, SysTimer and DirectBoot for C3; the
[machine implementation](https://github.com/espressif/qemu/blob/esp-develop/hw/riscv/esp32c3.c)
connects INTMATRIX output lines to the CPU and instantiates the timer and
UART. These sources establish the machine and peripheral model, but the
support matrix does not enumerate PMP and the exact C3 PMP behavior in
that release could not be verified from its CPU model source. The upstream
PMP semantics alone are insufficient evidence of isolation on C3.

Acceptance sequence for subsequent stages, under coordinator build slot:

1. IMAC/native and IMC/emulated build and release link of micro and its
   enabled shared dependencies. Add a compile/link gate row independent
   of board boot. Keep a negative CAS in a reachable shared-crate function
   to prove the IMC target rejects unavailable RMW; inspect the final ELF's
   RISC-V attributes and disassembly for absence of A instructions and
   unresolved atomic symbols. The known-bad target or link result is red.
2. Host atomic tests run the same success, failure, ordering, wrap and
   publication cases on both backends. Simulate an interrupt pending between
   comparison and store, and assert it observes the committed result only
   after restore. A mutation omitting masking must permit the interleaving
   and fail. Test old-enabled, old-disabled, nested exclusion and seqlock
   publication/rollback. No live interrupt in user mode may execute M-mode
   CSR accesses. Measure successful and unsuccessful CAS and the longest
   masked writer on actual silicon using the C3 performance counter or
   external timing; check assembly for fixed paths and account for memory
   waits, clock and interrupt latency. Emulator instruction counts alone
   do not establish hardware WCET; no bound has been measured here.
3. Board or pinned emulator: probe PMP entry count, grain, readbacks and
   lock behavior in M-mode; then U-mode positive and negative probes of its
   actual access permissions, including overlapping entries and both RAM
   aliases, kernel stack/grants, MMIO and instruction/read/write faults.
   Verify the vectored timer IRQ, acknowledgement and a concurrent pending
   IRQ, regular sleep/wake, timebase and UART, fault recovery and signed
   topology rejection. A missing PMP programming mutation must never boot
   a task. If the emulator differs from silicon on these probes, require a
   physical board to validate that property before declaring the port done.

No new code, Kconfig, canary or gate row is introduced in this study. No
C3 board or emulator was executed. This stage establishes the feasibility
and open evidence, and requires review by sched, platform, dom-micro and
(topology CAS) topology before implementation.

Handoff lints on this documentation-only tree: `test_names.py` failed on
seven inherited names in libsys-tests and two in sync-tests;
`unsafe_budget.py` failed on three additional unsafe blocks each in libsys
and stdrt. No Rust files or baselines were modified by this study.
