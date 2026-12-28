# Native ABI

This document describes the native user/kernel interface: how a ring-3
program enters the kernel, the syscall table, the generic `SYS_INVOKE` call,
the message descriptor, the error model, and the pages the kernel publishes
to every process (the vDSO). It describes what is in the tree; the
definitions are in the `azos_abi` crate (`crates/core/abi`), which is the one
source for every number and layout below. Kernel and user space both import
it and neither keeps a copy.

Related documents: [ipc.md](ipc.md) (endpoints, rings, memory objects,
ports, futex, pipes) and [idl.md](idl.md) (the interface definition language
that sits on top of the message descriptor).

Contents:

- [Entering the kernel](#entering-the-kernel)
- [The syscall table](#the-syscall-table)
- [Cases, entry counters and the pledge](#cases-entry-counters-and-the-pledge)
- [Handles](#handles)
- [SYS_INVOKE](#sys_invoke)
- [The message descriptor](#the-message-descriptor)
- [Error model](#error-model)
- [Clocks](#clocks)
- [The vDSO](#the-vdso)
- [The version header](#the-version-header)
- [ABI version](#abi-version)
- [The v1 freeze](#the-v1-freeze)
- [Other shared definitions](#other-shared-definitions)

## Entering the kernel

The syscall numbers are the same on every ISA. Which registers carry the
number, the arguments and the results is a per-ISA convention.

| Role | riscv64 | aarch64 | x86_64 |
|---|---|---|---|
| Trap instruction | `ecall` | `svc #0` (immediate not read) | `syscall` |
| Syscall number | `a7` | `x8` | `rax` |
| Arguments (up to 6) | `a0`..`a5` | `x0`..`x5` | `rdi, rsi, rdx, r10, r8, r9` |
| Primary result (`isize`, negative is an error) | `a0` | `x0` | `rax` |
| Extra outputs of the fast-IPC family and of the register form of `SYS_INVOKE` (up to 6) | `a1`..`a6` | `x1`..`x6` | `rdx, rsi, rdi, r8, r9, r10` |

No call takes more than six arguments. The same constants are exported as
`REG_NR_RISCV64`, `REG_ARGS_RISCV64`, `REG_RESULT_RISCV64`,
`REG_FAST_IPC_OUT_RISCV64` and their `AARCH64` twins.

### Unnamed arguments

A call refuses (`Invalid`, before it does anything) a register it does not
name that is not zero, so a later kernel can give it a meaning. The registers
each call names, by form where a call has several, are
`azos_abi::syscall_nr::args_named`; the words each `SYS_INVOKE` op names are
`azos_abi::invoke::op_words` (an op that is not there answers `Unsupported`; `op_shape` says what each word is: a value, a
length or the address of what), and the rule covers the words the count of a
descriptor names (at most eight; the ones past it are
[no part of the call](#the-message-descriptor)). A register or word a call reserves counts as named: the call
judges it. `SYS_EXIT` and `SYS_THREAD_EXIT` always end their caller, whatever
the registers hold, and a number no kernel serves answers `Unsupported`. The
register form of the fast calls names every register except `a1`, which is
zero there. The rule does not bind the Linux personality's calls.

### Register contract

For every native syscall, on return ring 3 may rely on these holding what it
left in them:

- the callee-saved registers of the platform calling convention (riscv64
  `s0`..`s11`; aarch64 `x19`..`x29`, `v8`..`v15` and `x18`; x86_64
  `rbx, rbp, r12`..`r15`);
- the floating-point control state (riscv64 `frm`; aarch64 `FPCR`; x86_64 the
  control bits of `MXCSR` and the x87 control word);
- the stack and thread pointers (riscv64 `sp, gp, tp`; aarch64 `sp` and
  `TPIDR_EL0`; x86_64 `rsp` and the FS/GS bases). On x86_64 the thread pointer
  is the FS base: user mode sets it with `DOMAIN_SET_THREAD_POINTER`, and its GS
  base is 0. A kernel that sets `HWCAP_X86_FSGSBASE` lets user mode write both
  and keeps both per thread;
- the link register (riscv64 `ra`, aarch64 `x30`);
- the call's documented outputs. An extra output register the call does not
  write comes back as the caller passed it.

Everything else is clobbered, and a ring-3 stub declares it:

| | General | Floating point and vector |
|---|---|---|
| riscv64 | `t0`..`t6`, `a7` | every `f` and `v` register |
| aarch64 | `x7`..`x17` | `v0`..`v7`, `v16`..`v31`, the predicates, `FFR`, and the bits of `z0`..`z31` past the first 128 |
| x86_64 | `rcx`, `r11` (the return address and the flags, by `syscall`) | every x87, MMX, XMM, YMM, ZMM, mask and tile register |

The floating-point exception flags are clobbered too. A clobbered
floating-point or vector register comes back as it was or zero, never with a
value of another task or of the kernel. `azos_abi::syscall_asm!` is the `asm!`
that declares the second column, and every stub in the tree is written with it.
A task that registered a foreign entry (`SYS_FOREIGN_ENTRY`) keeps its whole
floating-point and vector state across every call, because its runtime makes
native calls on behalf of a program whose own ABI preserves it.

With Kconfig `SYSCALL_LEAN_ENTRY` (default `y`) a native syscall takes a trap
path that does not store the clobbered registers and returns them zeroed,
never with a kernel value in them: riscv64 `t0`..`t6` and `a7`, aarch64
`x10`..`x17` (`x7`..`x9` are stored with the registers they pair with and come
back as they were), and x86_64 `rcx` and `r11` as `sysret` defines them (the
return address and the flags). A trap that is not a syscall, and every syscall
of a Linux-personality task, saves and restores everything. A call that writes extra outputs must write all of them
on every path, success and failure, because a caller that declares them
write-only may assume the trap overwrites them.

A successful exec does not return; the new image starts with every
general-purpose register zero except its stack pointer, the two words of
[Native process start](#native-process-start) and, on x86_64, `rcx` and `r11` as
`sysret` defines them.

Source: `crates/core/abi/src/syscall_nr.rs` (module documentation, `REG_*`
constants), `crates/core/ipc/Kconfig.ipc` (`SYSCALL_LEAN_ENTRY`).

### Task ids

A task id (`SYS_GETPID`, a spawn's answer, `DOMAIN_WAIT`, `DOMAIN_TASKINFO`,
decision records) is a non-zero number that differs from the id of every other
live task. It has no order and no other meaning: a program may compare two for
equality and print one, and learns nothing else from it. A kernel may hand ids
out in any order, a later id may be smaller than an earlier one, and the
difference between two is not a count of anything.

### 64-bit values on a 32-bit ISA

riscv32 runs the AzOS-micro kernel with the numbers, registers and results of
riscv64 and registers of 32 bits:

- a 64-bit scalar (a time, a budget), argument or result, takes two consecutive
  registers, the low half first. It starts at the next free register: no
  register is skipped to reach an even one;
- a handle, a pointer, a length, a count and a flags word take one register,
  and so does each word of a register-form message or `SYS_INVOKE`;
- a value that needs its high half and has no register left for it is not cut:
  the call takes the descriptor form, whose words are 64 bits everywhere, or
  answers `Unsupported`.

`SYS_SLEEP_UNTIL` takes the deadline in `a0` and `a1` and the flags in `a2`
(`azos_abi::syscall_nr::sleep_args`); `DOMAIN_UPTIME` answers in `a1` and `a2`.

The riscv32 binding is provisional: version 1.0 of the ABI covers riscv64,
aarch64 and x86_64, and a riscv32 program is built with the kernel it runs on.

Source: `crates/core/abi/src/invoke.rs` (`split_words`, `join_words`),
`micro/src/kernel.rs`, `crates/core/libsys/src/rv32.rs`.

## The syscall table

There are 30 native calls, numbered densely from 1. Everything else is an op
of `SYS_INVOKE`. A number at or above `SYS_NR_RESERVED_UPPER` (31) is
unassigned and answers `Unsupported`. A call added to the table takes the next number
and raises that constant. The Linux personality and the ring-3 Linux runtime
use the Linux numbers, which are translated; they are not in this table.

Case: **A** is authority/protection (the handle table, the page tables and
protection domains are kernel state), **B** is block/wake (the call hands the
hart to another task). See [Cases](#cases-entry-counters-and-the-pledge).

| Nr | Name | Family | Case | Summary |
|---:|---|---|:-:|---|
| 1 | `SYS_CAP_INFO` | handles | A | Query what the caller holds without using it: `CAP_INFO_LOOKUP` (find a handle by type and resource; the resource of a `ty::IRQ` capability is its line number, and nothing about the other bits of the word the kernel keeps for that capability is promised), `CAP_INFO_QUERY` (type, rights, badge, expiry of a handle), `CAP_INFO_ENDPOINT` (the handle on the kernel-hosted interface called `<name>`, as `i2c`, or on the endpoint named `endpoint.<name>` holding the rights asked for and none of those refused; `NotFound` no such grant in the caller's row, `CapStale` granted and not held), `CAP_INFO_LAUNCH` (the caller's `Cap<Launch>` on a target named by its image name or `pkg.` and a package id; `NotFound` none held), `CAP_INFO_VICTIM` (the pressure service's `Cap<Domain>` with `READ` and `WRITE` on the live Domain of its `a2`th row to end, most expendable first; `Invalid` past the list, `NotFound` for any other caller, a row without a grant or a row not running; with `a3 = 1` the row's `trim_wait_ms` as the result), `CAP_INFO_SWAP` (the caller's `Cap<Swap>` on the `[swap.NAME]` row named; `NotFound` none held). |
| 2 | `SYS_CAP_CLOSE` | handles | A | Delete a handle and release what it names, by type. Only the caller's own slot goes: copies made from it stay alive (`SYS_CAP_REVOKE` takes them back). A memory object the caller also holds by another handle stays mapped; with the last handle the access ends, and a loan reads as zeros until it is unmapped. A second close is `CapStale`. |
| 3 | `SYS_CAP_DERIVE` | handles | A | From a handle with `DUP`: mint a child with a subset of the rights (`a1`), a badge (`a2`: non-zero for an endpoint, 0 for any other kind), an expiry (`a3`) and only the op classes of the mask `a4` (0: the source's). Never wider: `CapPerms`. Served for endpoints a task hosts and for Domains; `CapKind` for a kind whose close ends the object, which is shared by message. |
| 4 | `SYS_CAP_REVOKE` | handles | A | Revoke everything derived from a handle and keep it; returns the replacement handle (the old value is stale). It returns after the sweep that frees the subtree has run every hook it owes. A call that had passed its check is over by then too. When some of it has not ended the revoke stands and the second result, `a1`, is `CAP_REVOKE_PENDING` (1) instead of 0; libsys installs the replacement either way and reports `Revoked::Pending`. |
| 5 | `SYS_SPAWN_EX` | domain | A | Start the bytes at a path (`a2`) under the profile and topology row bound to their digest, by the `Cap<Launch>` handle in `a0` (`EXEC`; found with `CAP_INFO_LAUNCH`): a word that is no such handle is `CapStale`, `CapKind` or `CapPerms`, and the grant must be on the image or on the signed package that carries it; the answer is one `exec-grant` decision record. AzOS-micro starts the row the grant names (`a1 = a2 = 0`). Optional contiguous `SpawnReq` 3.2 block (`crates/core/abi/src/ushell.rs`), with counted moves, NUL-separated argv, opaque personality bytes and a page limit (`page_limit`: the child's Domain is held to it before its first instruction; `Denied` above the limit in force). The flags include `SPAWN_F_DIE_WITH_PARENT`, `SPAWN_F_CONSOLE_IN` (lend console input to a Linux child), `SPAWN_F_USER` (spend the caller's login grant), `SPAWN_F_DOMAIN_CAP` (return a Domain handle) and `SPAWN_F_DOMAIN_LEND` (with it: the handle also carries `DUP \| TRANSFER`; `Denied` for a child of another topology row unless the row of the launch grant says `transfer = true`). With `SPAWN_F_DOMAIN_CAP`, the kernel writes the 64-bit `ty::DOMAIN` handle (`READ \| WRITE`) to `SpawnReq::domain_cap` at offset 16 before the child runs, so that word must be writable (`Fault` otherwise, nothing created). Returns the child's TID. A row whose real-time reservation does not fit is `Busy`; `Again` when it fits but for what threads that ended ran ahead of their rate, which is over within their period. |
| 6 | `SYS_THREAD_CREATE` | domain | A | New thread of the calling process: entry, stack top, argument, clear-tid word address, thread pointer (0 starts the thread with a zero one, on every ISA). Returns its `Cap<Thread>` (no number names a thread; `TableFull` and the thread is not started when no slot is free). `Again` past the threads a process or the multi-thread processes the machine may have: sizes of the kernel (Kconfig `GROUP_THREADS_MAX`, `GROUPS_MAX`), not of the ABI. `Invalid` for a stack that is 0 or not aligned to 16 bytes, or a word not aligned to 4. After an error the word is not touched. |
| 7 | `SYS_THREAD_EXIT` | domain | A | End only the calling thread. Does not return. |
| 8 | `SYS_EXIT` | domain | A | End the whole process with the code in `a0`, masked to 16 bits: its exit note is `Exited(a0 & 0xffff)` (`exit_note`). Does not return. |
| 9 | `SYS_STOP` | domain | A | Ask every task of a Domain to stop (`KILL_REQUEST`) or force it (`KILL_FORCE`), for a reason (`a2`, a `StopReason` word: a reason of the native table `OPERATOR 1` `SUPERVISOR 2` `SHUTDOWN 3` `PARENT_ENDED 4` `DEADLINE 5` `RESOURCE 6` `TEST 7` in bits 0..16, the caller's tag in bits 16..24; any other word is `Invalid`) that goes into each target's stop record; `a0` is the `ty::DOMAIN` handle (`WRITE`) a spawn with `SPAWN_F_DOMAIN_CAP` returned, and `KILL_SUBTREE` takes the Domains beneath it too. The handle is the authority; no ancestry is asked. `STOP_WITHDRAW` (`a3`, bit 1) makes the end of each Domain stopped, and of those it starts meanwhile, a revoke of all it lent; the second result (`a1`) then answers as `SYS_CAP_REVOKE`'s does, `CAP_REVOKE_PENDING` while one of them lives or something of it has not ended, 0 when all has, `STOP_LOANS_LEFT` (2) when all has but for what one had closed after lending it on from more lenders than the kernel remembers, and the same call is made again to ask. Returns how many tasks it reached, `NoTask` for none (0 when an earlier call asked the withdrawal). Every build that spawns has it. |
| 10 | `SYS_GETPID` | foreign | A | The process id of the foreign program the calling thread hosts. `Unsupported` to a thread that registered no foreign entry: a native process is `DOMAIN_SELF`, and `DOMAIN_LABEL` is its number for a log. Answered before the dispatch table. |
| 11 | `SYS_YIELD` | time, sched | B | Give the hart to another ready task of the same or higher priority. Answered before the dispatch table. |
| 12 | `SYS_SLEEP_UNTIL` | time, sched | B | Block until an absolute deadline in nanoseconds (or, with `SLEEP_RELATIVE` in `a1`, for a duration). Returns 0 after blocking, 1 if the deadline had already passed. A stop does not shorten it; a forced one ends the task. |
| 13 | `SYS_SCHEDCTL` | time, sched | A | Set the class (`a1`: `SCHEDCTL_CLASS_DL`, `_RT`, `_FAIR`), the priority (`a2`: 0 to 11 for RT and DL, 12 to 30 for Fair, 0 the most urgent; `Invalid` outside) and the reservation; or, with `SCHEDCTL_HINT_QOS`, a QoS hint (`QOS_DEFAULT`, `QOS_LATENCY`, `QOS_THROUGHPUT`, `QOS_BACKGROUND`). `a0` the target: 0 for the caller, or a `Cap<Thread>` / `Cap<Domain>` with `WRITE` (a `Cap<Domain>`, or a `Cap<Thread>` that names another task than the caller, is `Refused`; another handle kind is `CapKind`; no task id). RT declares a budget (`a3`, ns) and a period (`a4`, ns, deadline = period), each a whole number of µs and the budget the smaller, and DL a reservation the same way, whose budget may fill the period; RT and DL, and a Fair priority more favoured than the caller's base priority, need a `time` endpoint capability with `WRITE`; a needed warrant word (`a5`) past the handle layout is `Invalid`. A Fair change also gives up the real-time class the caller's row gave it, and the memory that class pinned. `Busy` for a change that leaves DL, or that leaves RT for Fair, and when no CPU the caller may use has room for the reservation (a caller whose own CPU is full is moved to one with room); `Denied` past the row's `rt_time`; `Unsupported` for a class the kernel was built without (Kconfig `SCHED_CLASS_RT`, `SCHED_CLASS_DL`). `SCHEDCTL_AFFINITY` (5: `a2` the address of a CPU mask, `a3` its length in bytes, the target a `Cap<Thread>` or `Cap<Domain>`) is reserved: `Unsupported` until served. |
| 14 | `SYS_MO_CREATE` | memory | A | Create a memory object of `a0` pages and mint a `Cap<Shm>`. `a1` is the creation word (access mode, kind, attributes, clone); `a2` is the handle a clone copies, else 0. `Quota` for the Domain's own limits (objects, page budget, kernel memory), `TableFull` for a full table (the machine's objects, the caller's handles), `NoMemory` for no free page or no contiguous run, `Denied` past a ceiling set with `DOMAIN_NARROW`. |
| 15 | `SYS_MO_MAP` | memory | A | Map a `Cap<Shm>` (or, with handle 0, anonymous memory) into the caller; or change the protection of a mapping (`SHM_MAP_OP_PROTECT`, which answers 0). Returns the address, or `Quota` for anonymous memory past the Domain's page budget and for another program's object past what the Domain may borrow (`MEMORY_BORROWED`) or own. A process maps an object once (`Busy`). Anonymous memory is never executable, is committed as it is touched unless `MapFlags::POPULATE` or `LOCKED` asks for it at once, and `Prot::NONE` holds the range with nothing in it. `SHM_MAP_LOAN` (bit 10) maps an object its lender can take back: the mapping then reads as zeros instead of ending the task. `SHM_MAP_TAGGED` (bit 9, a map with memory tags) is reserved: `Invalid` until served, `Unsupported` where the ISA has no tags. |
| 16 | `SYS_MO_UNMAP` | memory | A | Unmap a region and give back the caller's references (the capability is revoked), or unmap an anonymous range or a loan, held or lost, by its address. |
| 17 | `SYS_IPC_REPLY_ACCEPT` | IPC | B | Reply (register form) to the exchange in hand and accept the next request in one trap. |
| 18 | `SYS_FOREIGN_ENTRY` | foreign ABI | A | Register (or with 0 withdraw) the ring-3 runtime's trap entry for reflected traps. |
| 19 | `SYS_FOREIGN_RESUME` | foreign ABI | A | Restore a full register frame (`ForeignFrame`) and return to user mode in foreign mode. |
| 20 | `SYS_INVOKE` | generic | A | Any operation on a handle: [SYS_INVOKE](#sys_invoke). |
| 21 | `SYS_IPC_CALL` | IPC | B | Call on a `Cap<Endpoint>`: four words in registers (`a1 = 0`), or a `MsgDesc` with inline words, capability entries, deadline and label. |
| 22 | `SYS_IPC_ACCEPT` | IPC | B | A server takes the next request on an endpoint it serves, into registers (`a0 = 0`) or a `MsgDesc`. |
| 23 | `SYS_IPC_REPLY` | IPC | B | Answer an exchange in hand, with four words in registers (`a1 = 0`) or a `MsgDesc`. |
| 24 | `SYS_IPC_REPLY_DELEGATE` | IPC | B | Move the reply warrant of an accepted call to another thread of the same process, named by its `Cap<Thread>`. |
| 25 | `SYS_RING_SETUP` | IPC | A | Allocate an io_ring of `a2` submission entries (0: 32; `a1` is 0) and mint a `Cap<IoRing>`; its address is written to `*a0`. |
| 26 | `SYS_RING_ENTER` | IPC | B | Process the pending submission entries of an io_ring. |
| 27 | `SYS_PORT_WAIT` | IPC | B | Wait on an event port with an absolute deadline; writes up to the requested number of 24-byte events. |
| 28 | `SYS_FUTEX_WAIT` | futex | B | Block while a 32-bit word holds an expected value, for at most a relative timeout (0 does not wait, `WAIT_FOREVER` has no limit); take a priority-inheriting word whose owner name the kernel looks up in the caller's process, or wait on a condition word to wake owning one ([ipc.md](ipc.md#priority-inheriting-words)). |
| 29 | `SYS_FUTEX_WAKE` | futex | B | Wake at most `n` waiters on a word; move the rest to another word; let a priority-inheriting word go, signal a condition word onto one, or name the calling thread for foreign PI words. |
| 30 | `SYS_FOREIGN_FORK` | foreign ABI | A | Copy-on-write copy of the calling process for a ring-3 runtime hosting a foreign program's `fork`. Refused with `Refused` unless a foreign entry is registered. |

Arguments and results of the IPC calls (17 to 24) are in [ipc.md](ipc.md);
the foreign-ABI frame is defined in `crates/core/abi/src/foreign.rs`.

The three foreign-ABI calls answer `Unsupported` in a kernel built without
Kconfig `PERSONALITY_FOREIGN`. The family is outside the syscall surface's
rule: its numbers, frame layout and flags word may change or go without a new
major.

`CAP_TYPED_SYSCALLS` lists the calls that take a handle in `a0` (or `a5` for
`SYS_SCHEDCTL`) or mint one, so that a policy can treat them as a set. The
image profiles (`crates/core/caps/src/seccomp.rs`) grant calls by number
through a bitmap and grant `SYS_INVOKE` ops by class: each filter carries a
per-kind mask of op classes (`ops` in `crates/core/sched/src/filter.rs`).

Source: `crates/core/abi/src/syscall_nr.rs`, `crates/core/syscall/src/dispatch.rs`
(`SYSCALL_TABLE`), `crates/core/caps/src/seccomp.rs`.

## Cases, entry counters and the pledge

A call is a syscall because one of two things cannot be done in ring 3:
change authority or protection, or block and wake. The `SYSCALL_CASE` table
in `syscall_nr.rs` records that for each number (`CASE_AUTHORITY` = 1,
`CASE_BLOCK_WAKE` = 2, `CASES` = 2); `syscall_case(nr)` reads it and returns 0
for an unassigned number. A call with ops of both kinds, such as `SYS_INVOKE`,
is listed under the case that makes it a syscall at all (authority). Device
access and copies between address spaces are ops of `SYS_INVOKE`, so they are
counted under its case.

The trap prologue (`crates/core/syscall/src/trap/syscall.rs`) calls
`azos_sched::domain::count_entry` for each native entry, passing the case
(0 for a Linux-personality call). Each Domain keeps `ENTRY_SLOTS` (`CASES + 1`)
relaxed counters, slot 0 for the calls with no case; `entries()` reads them.
The counters exist with Kconfig `DOMAIN_ENTRY_COUNTERS`.

The same prologue judges the call against the Domain's pledge mask, which a
program narrows, one way, with `DOMAIN_PLEDGE`. The mask has one bit per case
(bits 0..=`CASES`, bit 0 for a call with no case and for every call of a Linux
task), one bit per op class of `SYS_INVOKE` (bits 8..24, `pledge_class`), and
`PLEDGE_ALWAYS` (bit 24) for `SYS_EXIT` and `SYS_THREAD_EXIT`, which no mask
loses. `SYS_INVOKE` is judged by its op's class bit, every other call by its
case bit (`pledge_bit`). A call outside the mask does not run: it returns
`Denied` and leaves a `pledge` decision record. A Domain created by a member
(spawn, fork) starts with its creator's mask, and exec keeps it. The pledge is
the second filter: the task's seccomp filter judges the call first. An io_ring
entry is judged by the ring owner's mask for the call it stands for, after the
owner's seccomp profile.

`tools/lint/trap_lint.py` fails when a `SYS_*` number has no row in `SYSCALL_CASE`.

Source: `crates/core/abi/src/syscall_nr.rs`, `crates/core/abi/src/invoke.rs`
(`pledge_bit`, `PLEDGE_*`), `crates/core/sched/src/domain.rs`,
`crates/core/syscall/src/trap/syscall.rs`, `crates/core/ipc/src/io_ring.rs`,
`tools/lint/trap_lint.py`.

## Handles

A capability crosses the boundary as an opaque register-wide `HandleWord = usize` (`CapHandle`). It is 64 bits on the three 64-bit ISAs and 32 on rv32 (`micro32`, below). Promised are the width, the bit that is always 0 and the place of the type; the rest is the kernel's and can change with no version. Only the type tag is readable by user code. Return words use `CapHandle::ret_word` and are non-negative.

<!-- abi-gen: handle-word -->
| Bits | Field |
|---|---|
| 63 | always 0 |
| 62..57 | type tag (`CapType`: kind in 4 bits, class in 2) |
| 56..40 | check (17 bits): 0 under the Domain's mask |
| 39..24 | generation (16 bits, per slot; restarts after a sweep past `MAX_GENERATION`) |
| 23..0 | slot in the task's capability table (24 bits) |
<!-- /abi-gen -->

The rights are the slot's, not the handle's: `CAP_INFO_QUERY` reads them. Handle 0 is `CAP_NULL`. The kernel resolves a handle in the caller's own
table and refuses a generation that does not match (`CapStale`). The fixed
`DOMAIN_SELF` invocation token retains its literal encoding.

Kinds (`CapKind`): `Endpoint` 1, `MemObj` 2, `Queue` 3, `Port` 4, `Domain` 5,
`Node` 6, `Device` 7, `Log` 8, `Thread` 9, `Net` 11. Named types (`ty::*`): `ENDPOINT`, `PORT`,
`SHM`, `FILE_MAP`, `IORING`, `TASK`, `DOMAIN`, `FILE`, `LAUNCH`, `SOCKET`, `IRQ`, `MMIO`,
`IOPORT`, `NIC_QUEUE`, `TRACE`, `CONSOLE`, `THREAD`, `NET`, `NET_LISTENER`, `NET_STREAM`, `NET_DATAGRAM`.

Permissions (`CapPerms`): `READ` 0x01, `WRITE` 0x02, `EXEC` 0x04, `DUP` 0x08
(make a copy), `TRANSFER` 0x10 (move or send the capability to another
Domain), `MAP` 0x20 (map a memory object). `DELEGATE` is `DUP | TRANSFER`.

Source: `crates/core/abi/src/cap.rs`.

## Allocation table

Every number of the capability model has one home in `crates/core/abi/src/cap.rs`; the kernel,
the micro kernel and the rpc wire import it, none declares its own. A new number is asked from the
area that owns its family (types and caveat kinds: capabilities; rights and the layouts: the ABI),
and `tools/lint/abi_snapshot.py` refuses a collision, an overlap or a gap when the change lands.

**Handle word layouts** (`registry::word32`, `word64`, `micro32`; the fields of each tile the word,
and none reaches bit 63, so a returned handle is never negative):

<!-- abi-gen: handle-words -->
| Layout | Bits, high to low |
|---|---|
| `word32`, in no kernel | type 26..31, generation 10..25, slot 0..9 |
| `word64` (64-bit kernels) | 63 always 0, type 57..62 (in the clear), check 40..56, generation 24..39, slot 0..23; the Domain's mask covers bits 0..56 |
| `micro32` (rv32 micro kernel) | 31 always 0, type 25..30, generation 9..24, slot 0..8 (512 slots, no mask, no check) |
<!-- /abi-gen -->

The type selects the handler and the filter row; the slot authorises (`slot_word` compares the whole
type). A word with bit 63 set, a type of `Null` with any other bit, or a check that does not
vanish under the mask names no handle.

A kernel handler opens a register word in one place (the syscall crate's
`caps::open_handle`). `caps::seal_handle` seals a word for its receiving Domain. A word whose check does not vanish is `CapStale`, as a
forged handle is, and is never cut down to the handle in its other bits, which
stays held and is served. Where a handle is an operand beside other arguments whose
shape is checked first (the second handle of a port-to-line bind, a `SYS_SCHEDCTL` warrant, the
queue handles of a NIC attach), the refusal is `Invalid`. A type field forged to another family's,
over a slot the caller holds, is `CapKind` or `CapStale` in every handler.

**Types.** 16 kinds of 4 bits, 4 classes each (6 bits). A new object takes a free class of a kind
whose operations it shares before it takes a kind; a kind is taken only for its own operation space
and filter row. Classes marked reserved decode and no table holds one.

| Kind | Class 0 | Class 1 | Class 2 | Class 3 |
|---|---|---|---|---|
| 0 `Null` | `NULL` | | | |
| 1 `Endpoint` | `ENDPOINT` | | | |
| 2 `MemObj` | `SHM` | `FILE_MAP` | sealed (reserved) | |
| 3 `Queue` | `IORING` | `NIC_QUEUE` | | |
| 4 `Port` | `PORT` | | | |
| 5 `Domain` | `TASK` | `DOMAIN_SELF` | `DOMAIN` | spare (reserved) |
| 6 `Node` | `FILE` | `LAUNCH` | `SOCKET` (provisional) | |
| 7 `Device` | `IRQ` | `MMIO` | retired | `IOPORT` |
| 8 `Log` | `TRACE` | `CONSOLE` | | |
| 9 `Thread` | `THREAD` | | | |
| 10 | free | | | |
| 11 `Net` | `NET` (the authority) | `NET_LISTENER` | `NET_STREAM` | `NET_DATAGRAM` |
| 12 accelerator, 13 node (reserved) | | | | |
| 14 | free | | | |
| 15 escape (reserved) | | | | |

A kind names a protocol, its operations, rights and caveats, and not who serves it: the kernel may
forward an operation to the task that hosts the object, with the same op word, and the handle a
program holds does not change. Kind 15 is the escape past sixteen kinds: the type of such a handle is
read from its slot, and its word says only that. No kernel holds one.

`Net` has one class per role (`azos_abi::cap::net_class`) and one right per constructor of the
authority (`registry::op_class::net`: `CONNECT` 10, `LISTEN` 11, `DGRAM` 12, `RAW` 13), with
`SERVE` 14 for the task that serves the stack and `ESCAPE` 15. No kernel serves an op of `RAW`, `SERVE` or `ESCAPE`. The role and the address family of an object never change. `SOCKET`, `DOMAIN_SOCKET`, `DOMAIN_NET_GETIP` and the
socket ops of `Node` are provisional: the roles replace them, and `Node` class 2 is then retired.

**Rights** (`CapPerms`): a bit means the same on every kind and is lowered by mask when a capability
is derived. A right of one kind is an operation class of that kind (classes 10..15 are per kind),
restricted by the `OP_MASK` caveat; a capability with no mask reaches none of
them. The names of the per-kind classes are in [capabilities.md](capabilities.md#per-kind-op-classes)
(`registry::op_class`); a class has one name per kind.

**Handle fields.** A field that carries a handle is a `u64` (wide enough for the 64-bit word) or
the index of a slot of a ring's table; a `u32` cut from a handle is not a handle field. The fields
that carry one: the `handle` argument of `SYS_INVOKE`, `CapDesc.handle`, `SpawnReq.domain_cap`,
`Move.handle`, `RoleEntry.handle`, the object word of `DEVICE_DMA_MAP` and `DEVICE_DMA_UNMAP`
(`w0`), the source of `PORT_BIND` (`w1`), the memory-object
handle of a mapping, and `BlockRequest.mem` of `azos_devif`. The ones that are `u32` today move to
`u64` with the 64-bit word. `BlockRequest.owner` is sealed by the host, never written by the
caller. An io_ring entry names a capability by its whole handle word, in two halves (`param0` low, `param3` high:
`SqEntry::handle`), and a completion that gives one puts the word in its slot of `CQ_HANDLES`.

**Caveat kinds** (`azos_abi::cap::caveat`, `u8`; the rpc wire and the kernel share it):

| n | Kind | n | Kind |
|---|---|---|---|
| 1 | `EXPIRY` | 7 | `CONFIRM` (refused) |
| 2 | `QUOTA` | 8 | `RANGE` (refused) |
| 3 | `NODE` (refused) | 9 | `CEILING` (refused) |
| 4 | `OP_MASK` | 10 | `PLAN` (refused) |
| 5 | `RECEIPT` | 11 | `WINDOW` (never in a token) |
| 6 | `DECLASSIFY` | 12 | `NET` |
| 13 | `METHOD_MASK` (refused) | | |

A kind a kernel or the wire does not list is refused where a caveat is built and where a token is
read; one listed and not evaluated is carried and resolves nothing. At most `CAVEATS_MAX` caveats
travel along a capability and `CAVEATS_PER_DERIVE_MAX` are added by one derive; the metadata word of
a stored list holds the count (`COUNT_BITS`) and `KIND_BITS` per kind, and a build refuses a maximum
that word cannot hold.

**The network caveat.** The argument of `NET` is the number of a network scope of the running
topology (bits 0..31, the rest 0; `caveat::net_scope`). The signed row says the protocols, the local
ports and the peers, IPv4 and IPv6 alternatives included. Every caveat of a chain holds, so naming a
second scope only narrows. The number means nothing on another node, and a token that carries one is
refused there.

**What a created object inherits.** An object created through a capability (a stream by a network
authority, a connection by a listener) keeps the deadline and every caveat of that capability but
four, which speak of the creating call: `QUOTA` counted it, `OP_MASK` and `METHOD_MASK` name the
operations of the creator's kind, and `DECLASSIFY` was one message's (`caveat::inherited`).
A stream also drops `NET`: its one peer was held to the scope when it was made.

**Layout minors.** Each published minor of a versioned layout has a constant
`<LAYOUT>_MINOR_<WHAT IT ADDED>` (`VDSO_LAYOUT_MINOR_`, `VDSO_TASK_MINOR_`, `IO_RING_MINOR_`,
`MSG_MINOR_`, `SPAWN_REQ_MINOR_`, `STARTUP_MINOR_`); the layout's version takes the last. The values
are unique and run from 1 with no gap, so two changes cannot claim one minor. A step whose offsets
are fixed before its card lands has a `<LAYOUT>_RESERVED_<WHAT>` constant holding the minor it will
take; it becomes the `_MINOR_` constant when the kernel writes the words.

## SYS_INVOKE

```text
SYS_INVOKE(handle, op, w0, w1, w2, w3)
  a0 = the handle (a CapHandle, or DOMAIN_SELF)
  a1 = the op word: bits 0..16 the op, bit 16 INVOKE_REGS
  a2..a5 = four words        (register form, INVOKE_REGS set)
  a2 = pointer to a MsgDesc  (descriptor form, INVOKE_REGS clear)
result a0: >= 0 the op's value, < 0 a Status
replies a1..a4 (register form) / MsgDesc.words (descriptor form)
```

The op is read in the namespace of the handle's type. A handle is the only
address: there is no path, task id or integer descriptor in the call. The
kernel resolves the handle in the caller's table, checks the right the op
needs, then runs the op. An op of the handle's kind that this kernel does not
have (one a newer minor of the ABI adds, a retired one, or none at all) is
`Unsupported`; a handle of a type with no ops is `CapKind`, and an op whose
kind field is not the handle's kind is `Invalid`. A bit of the op word other than the op and `INVOKE_REGS`
(`INVOKE_FLAGS_KNOWN`) is `Invalid`. An op whose class the image profile does
not grant is handled like an unlisted syscall number: the task is killed, or
the use is recorded in audit mode.

**Register form.** The op's words travel in `a2..a5` (`INVOKE_REG_WORDS` = 4)
and its replies come back in `a1..a4`; the kernel reads no user memory for the
call itself. A pointer is a scalar. **Descriptor form.** `a2` points at a
[`MsgDesc`](#the-message-descriptor): the words are `words[..n_words]` and the
replies are written back into `words` and `n_words`. In this form `a3`..`a5`
must be 0 and the descriptor carries words only: `n_caps` other than 0 is
`Invalid`, and so is a `label` when Kconfig `IPC_LABELS` is off. An op that
needs more than four words is descriptor-only.

**Self handle.** `DOMAIN_SELF` names the calling domain (kind `Domain`, class
1, every right, generation 0). It is always valid, never stored and not
transferable. `is_domain_self(h)` tests for it.

### The op number

An op is a 16-bit number built by `op(kind, class, index)`:

| Bits | Field |
|---|---|
| 15..12 | kind of the handle it is invoked on (`CapKind`); `op_kind()` |
| 11..8 | class, the unit an image profile grants; `op_class()` |
| 7..0 | index within the class |

An op read out of source therefore says which kind it needs and which class a
profile must list for it. Up to `OP_KINDS` (16) kinds and `CLASSES` (16)
classes can be named.

| Class | Name | Meaning |
|---:|---|---|
| 0 | `CLASS_READ` | observes (stat, readdir, info queries, tracer reads) |
| 1 | `CLASS_WRITE` | moves data or changes what the object holds |
| 2 | `CLASS_WAIT` | blocks for an event |
| 3 | `CLASS_CTL` | makes or ends an object, or steers its life |
| 4 | `CLASS_ADMIN` | acts on others or on the system |
| 5 | `CLASS_FS_OPEN` | (`Node`) opens a file beneath a directory the caller holds, making it when asked, or makes a directory there; removes and renames nothing |
| 6 | `CLASS_FS_MUTATE` | (`Node`) removes, renames or changes an entry beneath a directory the caller holds; needs the directory's right for the change |
| 7 | `CLASS_MODULE` | (`Domain`) loads code |
| 8 | `CLASS_NET` | the network |
| 9 | `CLASS_DRIVER` | (`Domain`, `Device`) serves a device from ring 3 |

### Op tables

Value is the full 16-bit op number. "Needs" lists the rights the op checks
where the source states them.

**Log** (kind 8; console class `CONSOLE`, tracer class `TRACE`)

| Op | Value | Class | Summary |
|---|---|---|---|
| `LOG_CONSOLE_WRITE` | 0x8101 | WRITE | Write `w1` bytes at address `w0` (at most `LOG_CONSOLE_WRITE_MAX` = 4096); returns bytes taken. |
| `LOG_CONSOLE_WAIT` | 0x8202 | WAIT | Wait for console input or a child's exit notice; `w0` buffer, `w1` length, `w2` timeout ns (`LOG_CONSOLE_WAIT_FOREVER`). Needs `READ`. |
| `LOG_TRACE_INFO` | 0x8003 | READ | Mask of the classes compiled into the tracer (`Unsupported` when compiled out). |
| `LOG_TRACE_GET_MASK` | 0x8004 | READ | The runtime class mask. |
| `LOG_TRACE_REGION_BYTES` | 0x8005 | READ | Size of the trace region. |
| `LOG_TRACE_MAP` | 0x8306 | CTL | Map the trace region read-write; returns its address. Needs `READ` and `WRITE`. |
| `LOG_TRACE_SET_MASK` | 0x8407 | ADMIN | Set the runtime class mask; returns the previous one. Needs `WRITE`. |

**Domain** (kind 5): the caller's own process through `DOMAIN_SELF`, or the Domain a handle names where the row says so
(no op takes a path)

| Op | Value | Class | Summary |
|---|---|---|---|
| `DOMAIN_CREATE_PORT` | 0x5304 | CTL | Make an event port; returns its handle. `w0` its mobility class, `w1` its flags: `PORT_CREATE_F_ACK_ON_WAIT` (a thread's next wait on the port acknowledges the interrupt lines it took from it), any other bit `Invalid`. |
| `DOMAIN_CREATE_ENDPOINT` | 0x5305 | CTL | Make an endpoint the caller serves; returns its handle. |
| `DOMAIN_ADOPT_ORPHANS` | 0x5407 | ADMIN | Child-subreaper mark: `ADOPT_ORPHANS_GET`, `_SET`, `_CLEAR`. Of the foreign family: `Unsupported` to a thread that registered no foreign entry. |
| `DOMAIN_SET_FILTER` | 0x5408 | ADMIN | Confine the caller to a role profile, one way. |
| `DOMAIN_PLEDGE` | 0x5409 | ADMIN | Narrow the pledge mask of the caller's Domain (cases and op classes the trap prologue and the io_ring still admit); it never widens. |
| `DOMAIN_TASKINFO` | 0x5011 | READ | Task facts into a buffer of at least `TASKINFO_BYTES` (48); returns the bytes written. `w2` bit `TASKINFO_PMM_SNAPSHOT` also prints the allocator counters on a `PMM_COUNTERS` kernel; any other bit is `Invalid`. |
| `DOMAIN_NET_GETIP` | 0x5012 | READ | The interface's IPv4 address. |
| `DOMAIN_SOCKET` | 0x581C | NET | Create a socket; returns a `ty::SOCKET` handle with `READ\|WRITE\|DUP\|TRANSFER`. |
| `DOMAIN_UPTIME` | 0x501E | READ | Nanoseconds since boot on the monotonic clock, the scale the vDSO clock reads. `a0` is 0 and the value is the first reply word; on a 32-bit ISA the first two, low half first. |
| `DOMAIN_WAIT` | 0x521F | WAIT | Reap a finished child: on a child's `ty::DOMAIN` handle (`READ`) that child only, also after its Domain ended; on `DOMAIN_SELF` whichever child ended first (an adopted orphan included). `w0` the time to wait (0: do not block; `WAIT_FOREVER`), `w1` 0 or, on a child's handle, `WAIT_SUBTREE` (1), `w2..w3` 0. With `WAIT_SUBTREE` the wait ends when every Domain ever started beneath the child has ended too, those that outlived the one that started them included, and only then is the child reaped; `TooDeep`, with nothing reaped, when a Domain lives that has more ended ones above it than the kernel remembers. `CapStale` when the handle goes while the caller waits. Returns the child's task id (a name only) with its exit note (`exit_note::ExitNote`, the 32-bit word) in the first reply word; `TimedOut` when no child ended within `w0` (at once for 0); `Interrupted` when the waiter is asked to stop; `NotChild` when the handle's Domain holds no child of the caller or it was reaped, or, on `DOMAIN_SELF`, when the caller has no child left; `Invalid` for any other word. No task id names a child. |
| `DOMAIN_VDSO_MAP` | 0x5321 | CTL | Map the per-task vDSO page read-only; returns its address. |
| `DOMAIN_MODULE_VERIFY` | 0x5722 | MODULE | Verify a signed module (at most `MODULE_MAX_BYTES` = 4 MiB) under its 8.3 name (at most `MODULE_NAME_MAX` = 12 bytes); returns an opaque token, good once, bound to the caller's Domain and address space. A process has one at a time: a second verify replaces an unused token, and an exec drops it. `Busy` when `MODULE_TOKENS` other hosts hold one. On `DOMAIN_SELF` only. |
| `DOMAIN_MODULE_MAP_X` | 0x5723 | MODULE | Map a verified module executable. |
| `DOMAIN_MODULE_STARTED` | 0x5724 | MODULE | The native module made executable at `w0` started: its rollback floor rises. 0 kept; 1 not kept and the posture lets it run; `Refused` not kept and it must be unloaded; `Invalid` when none waits. |
| `DOMAIN_SUP_GIVE_UP` | 0x5433 | ADMIN | The component manager will not restart the row whose task ran in the Domain `w0` names (its spawn's `Cap<Domain>`, `WRITE`, valid after the child ended): the kernel releases the endpoints it held for it and records the give-up; `NotFound` when that Domain's task is not a held child of the caller. |
| `DOMAIN_MPROTECT` | 0x5331 | CTL | Change the protection of the caller's own anonymous pages (`w0` address, `w1` length, `w2` a `Prot`). `Prot::NONE` gives the pages back: what they held is gone, and a later change to readable finds zeros. `Prot` has no execute bit, and a word with a bit it does not name is `Invalid`, as is a range that holds a mapping of a file or an object (those keep the permission of their map). `Denied` for making executable pages, a page of the kernel or a range the loader sealed (an image's RELRO) writable; `NoMemory` for a range outside the caller's area or past its limit. |
| `DOMAIN_CLEAR_THREAD_ON_EXIT` | 0x5332 | CTL | Name the 32-bit word (`w0`, 4-aligned, 0: none) the calling thread's end clears and futex-wakes, as `SYS_THREAD_CREATE`'s `ctid` does for a new thread. `Unsupported` to a thread that registered no foreign entry. |
| `DOMAIN_LABEL` | 0x5039 | READ | The number that names a Domain in a log or a file name, in the first reply word: on a child's handle (`READ`), alive or ended, while the handle is held; on `DOMAIN_SELF` the caller's, the word its per-task page carries. It is the launch id, which records and `MsgDesc::origin` carry too: 64 opaque bits, compared for equality only, never given to another Domain, nor after a restart while the device keeps count of its boots (24 bits of the count are in it; they are drawn at random when it keeps none, so one can come again after a restart, sooner on a machine without a random source). The kernel reads it in one place, `azos_sched::domain::launch_id`. No call takes it. |
| `DOMAIN_SET_THREAD_POINTER` | 0x5338 | CTL | Set the calling thread's thread pointer to `w0`, as `SYS_THREAD_CREATE`'s thread pointer does for a new thread. x86_64 (the FS base): `Invalid` past 47 bits. `Unsupported` on riscv64 and aarch64, whose user mode writes `tp` and `TPIDR_EL0` itself. |
| `DOMAIN_INFO` | 0x5034 | READ | Describe a child Domain held as `ty::DOMAIN`: members and depth, pages used and limit, flags (`DOMAIN_INFO_F_SECURITY_BOUNDARY`) and partition, user root. Needs `READ`; `CapStale` once the Domain ended; `Unsupported` without Kconfig `DOMAIN_CAP`. On `DOMAIN_SELF`, in every build, the caller's own members, pages used and limit; the other fields are 0. |
| `DOMAIN_MEMORY` | 0x503B | READ | Write a `DomainMemory` at `w0` (`w1` bytes, at least 8; as much as fits, and the bytes written are returned): a mask of the words told, then committed, resident, pinned, kernel and borrowed memory, each used and limit in bytes (limit 0: none). A word not told reads all ones. On `DOMAIN_SELF`, in every build, the caller's; on a child's handle (`READ`), that Domain's. |
| `DOMAIN_NARROW` | 0x5335 | CTL | Narrow a child Domain held as `ty::DOMAIN`, one way: `w0` bits to forbid (`DOMAIN_NARROW_NO_ENDPOINTS`, `_NO_PORTS`), `w1` the MemObj ceiling in pages, `w2` the frame page limit (0: leave). The creation limits bind the child and every Domain beneath it and survive an exec; the page limit holds the child and each Domain created beneath it afterwards, each on its own; a ceiling or limit above the one in force is `Denied` and changes nothing. Needs `WRITE`; `Unsupported` without Kconfig `DOMAIN_CAP`. |
| `DOMAIN_CHILD_CAP` | 0x5436 | ADMIN | On `DOMAIN_SELF`: a `ty::DOMAIN` handle (`READ \| WRITE`) to the Domain of the task `w0`, a child of the caller (its parent now: a forked child, an adopted orphan) that no `SPAWN_F_DOMAIN_CAP` spawn gave a handle for, or a child of the caller that ended and is not reaped (the handle then serves `DOMAIN_WAIT`). A live Domain's handle is minted by the relationship once: a second ask is `Denied`, held or closed, also for a subreaper that adopted the child after an earlier parent was given it. Only a caller hosting a foreign program has it (a Linux task, or a thread that registered a foreign entry); any other caller answers `Invalid`, and a build with neither Kconfig `PERSONALITY_LINUX` nor `PERSONALITY_FOREIGN` has no such op (`Unsupported`). `NoTask` for a task that is neither a live child in another Domain nor an ended one waiting to be reaped; `TableFull` for a full table. |
| `DOMAIN_HANDOVER` | 0x5437 | ADMIN | Reserved: one step of handing a service's state to its successor. `w0` the request (1 quiesce, `w1` a deadline in ns; 2 commit, `w1` the schema id; 3 roll back, `w1` 0), the other words 0. `Unsupported` on a Domain handle until served; changes nothing. |

**Port** (kind 4); see [ipc.md](ipc.md#event-ports)

| Op | Value | Class | Summary |
|---|---|---|---|
| `PORT_POLL` | 0x4001 | READ | Dequeue one 24-byte event without blocking; `Again` when empty. Needs `READ`. |
| `PORT_BIND` | 0x4302 | CTL | Bind (or with `PORT_BIND_F_REMOVE`, remove) an event source. The answer is 0, or for an interrupt line [the binding's handle](#the-answer-of-an-interrupt-bind). A message-signalled interrupt is not one: no call tells a program the address and data that raise it, and a line that names such a slot is `Unsupported`. A remove takes the key (an interrupt line: its handle) and refuses any other word that is not 0 (`Invalid`). Needs `WRITE`. |
| `PORT_DESTROY` | 0x4303 | CTL | Free the port and revoke the handle. Needs `WRITE`. |

**MemObj** (kind 2)

| Op | Value | Class | Summary |
|---|---|---|---|
| `MEMOBJ_ACQUIRE` | 0x2301 | CTL | Take a reference and read the geometry (`page_count` u32, `perms` u8) into an 8-byte buffer. Needs `READ`. `Quota` as `SYS_MO_MAP` answers it. |
| `MEMOBJ_END_DROP` | 0x2304 | CTL | Give up the read and/or write end (`SHM_END_READ`, `SHM_END_WRITE`) the caller holds on a pipe region. |
| `MEMOBJ_RESTORE` | 0x2305 | CTL | Take a reference, as `MEMOBJ_ACQUIRE` does, and bring every page of a swappable object that is out back into memory. A setup-phase call (it may wait on the swap device): a real-time process makes it before it maps such an object, never in its loop. Needs `READ` and `MAP`; `Invalid`, with nothing done, for a caller whose process does not pin memory. `NoMemory`/`Busy` (`pin-restore`, site 5) when a page cannot come back. See [memory.md](memory.md#swappable-objects). |
| `MEMOBJ_DESCRIBE` | 0x2006 | READ | Describe the region and take nothing: its pages, whether it is read-write (bit 0 of the second word), and the pages that using it adds to what the caller borrows (0 when it pays for the region or uses it already). Needs `READ`. |

**Node** (kind 6): files and sockets the caller holds

| Op | Value | Class | Summary |
|---|---|---|---|
| `NODE_READ` | 0x6001 | READ | Read up to `IO_CALL_MAX_KIB` KiB in one call from the place `w2` (0 for a nonempty request means EOF). A place (`fs::Place`) is an offset up to `i64::MAX`, which moves no cursor, `FILE_END` (writes only) or `FILE_CURSOR` (all ones: foreign ABI, see `NODE_SEEK`; `Unsupported` to a native thread); any other word, and `FILE_END`, is `Invalid`. The kernel prepares the capped destination before reading. A fault or interruption returns the bytes already delivered, or `Fault` on a first copy fault. A device error after some bytes returns those bytes, and the call that starts there answers the error, never 0. |
| `NODE_WRITE` | 0x6102 | WRITE | Write up to `IO_CALL_MAX_KIB` KiB at the place `w2`, at `FILE_END` and the cursor under one hold of the description. An offset through a handle opened `APPEND` is `Invalid`. A short count is normal. Containment before a write returns `Contained`. A later fault, stop or containment returns the bytes already written. |
| `NODE_FSYNC` | 0x6103 | WRITE | Flush the file to its device. Any permission. |
| `NODE_BIND` | 0x6804 | NET | Bind a socket to a local sockaddr. |
| `NODE_CONNECT` | 0x6805 | NET | Connect a socket. |
| `NODE_SEND` | 0x6806 | NET | Send on a connected socket without blocking: a stream answers the bytes taken (0: no room now), a datagram `Again` when the NIC has no room. |
| `NODE_RECV` | 0x6807 | NET | Receive, non-blocking; a closed TCP stream answers `Eof`. |
| `NODE_SENDTO` | 0x6808 | NET | Send to a sockaddr. |
| `NODE_RECVFROM` | 0x6809 | NET | Receive with the sender's sockaddr, non-blocking. |
| `NODE_MCAST_JOIN` | 0x680A | NET | Join an IPv4 multicast group on a UDP socket. |
| `NODE_MCAST_LEAVE` | 0x680B | NET | Leave a multicast group. Needs a live handle, no permission. |
| `NODE_LISTEN` | 0x680E | NET | Listen on a TCP socket at the port a `NODE_BIND` gave it. `w0` is the backlog of connections held unaccepted: 0 is `TCP_ACCEPT_BACKLOG`, and more than `TCP_LISTEN_BACKLOG_MAX` is lowered to it. `Contained` while containment is armed. Needs `WRITE`. |
| `NODE_ACCEPT` | 0x680F | NET | Take one established connection as a new `ty::SOCKET` handle (`READ\|WRITE\|DUP\|TRANSFER`); `Again` when none waits, `TableFull` when the capability table is full or the caller can hold no more sockets. Non-blocking. Needs `READ`. |
| `NODE_OPENAT` | 0x650C | FS_OPEN | Open a name beneath a held directory handle; absolute names and `..` above the directory are refused. A write-mode open also needs a held tree with `WRITE` that covers the result. A failure names its cause (`NotFound`, `IsDir`, `ReadOnly`, ...): `Quota` when the caller holds its share of descriptors (`FDS_PER_TASK`), `TableFull` when the machine's descriptor table or the caller's handle table has no room. |
| `NODE_MMAP` | 0x630D | CTL | Map a file (shared or private) from the page cache; `Prot` has no execute bit, so a file mapping is never executable. |
| `DOMAIN_TRIM` | 0x543A | ADMIN | Ask the Domain to give memory back and keep running; needs `WRITE`. `w0` pages wanted, `w1` wait in ms (at most `TRIM_WAIT_MS_MAX`). Posts `PORT_EVENT_TRIM` on its pressure port; `NotFound` when it has none. |
| `NODE_SEEK` | 0x6010 | READ | Foreign ABI: move the place that the programs of a Linux layer share in one open file through `dup`, `fork` and `execve` (`w0` offset, `w1` whence 0/1/2); returns the new offset. `NODE_READ` and `NODE_WRITE` use it with `FILE_CURSOR`. Kept by the Linux layer (`syscall::linux_place`) and served to a thread that registered a foreign entry; `Unsupported` to any other. |
| `NODE_STATAT` | 0x6011 | READ | The record of a name beneath a directory handle into a `STAT_BYTES` (64) buffer (`azos_abi::fs::Stat`: size, kind, the rights the caller's trees allow on it, times; no owner or mode bits). Provisional: the record carries its times in seconds and no length; it will carry nanoseconds and its length ([the v1 freeze](#the-v1-freeze)). |
| `NODE_READDIR` | 0x6012 | READ | Entries of the directory named `w0` from the cookie `w1` on (0: the first), as whole records into the buffer `w2` of `w3` bytes (at least `fs::DIR_BUF_MIN`, 280). Returns how many, 0 past the last; reply words: the bytes they take, and 1 when the directory ended with them. A failure after the first entry answers the entries before it. `NameTooLong`: the next name does not fit any record. A record (`fs::DirItem`, 8-byte aligned): `next` u64 at 0, `size` u64 at 8, kind u32 at 16, name length u16 at 20, the name at 24. `next` continues after the entry and stays good while other entries come and go. |
| `NODE_STATFS` | 0x6013 | READ | Filesystem facts of the volume a name is on into a buffer of at least `STATFS_BYTES` (48); returns the bytes written. |
| `NODE_MKDIRAT` | 0x6514 | FS_OPEN | Make a directory beneath a directory handle; needs the directory's `CREATE`, as an open that makes a file. |
| `NODE_UNLINKAT` | 0x6615 | FS_MUTATE | Remove a file; with `UNLINK_DIR`, an empty directory (`NotEmpty`). |
| `NODE_RENAMEAT` | 0x6616 | FS_MUTATE | Rename, both names beneath one directory handle, within one filesystem (`CrossDevice` across two). `w2` is the `fs::RenameMode`: 0 replaces a file, 1 refuses a taken name (`Exists`), 2 swaps two entries that both exist; any other word is `Invalid`. Each is one step, or `Unsupported` from a filesystem that cannot make it one, and nothing changed. |
| `NODE_TRUNCATEAT` | 0x6617 | FS_MUTATE | Truncate or extend a file. |
| `NODE_SETTIMESAT` | 0x6619 | FS_MUTATE | Set a file's last use (`w1`) and last change (`w2`), nanoseconds since the Unix epoch, `TIME_KEEP` to leave one. A time the filesystem does not keep is not an error. |
| `NODE_SYMLINKAT`, `NODE_READLINKAT`, `NODE_LINKAT` | 0x661A, 0x601B, 0x661C | FS_MUTATE, READ, FS_MUTATE | Reserved: any call is `Unsupported` until a filesystem that makes links serves them. |
| `NODE_STAT` | 0x601D | READ | The record of the open file, whatever name it has now, into a `STAT_BYTES` buffer; its rights are the handle's. Any permission. Answers `FILE_ADDS` (1) for a handle opened `APPEND`, else 0. |
| `NODE_TRUNCATE` | 0x611E | WRITE | Set the size of the open file. `Invalid` through a handle opened `APPEND`. |
| `NODE_SWAP_ON` | 0x6420 | ADMIN | On a `Cap<Swap>` (`WRITE`): swap on the fixed extents of the `[swap.NAME]` row the capability names; returns the slots the area holds. No word. `Busy` while another call runs or an area is attached, `NotFound`, `Refused`, `Unsupported` without swap on extents. |
| `NODE_SWAP_OFF` | 0x6421 | ADMIN | On a `Cap<Swap>` (`WRITE`): give the area of that row back. `Invalid` when the row has none attached, `Again` while a page still lives on it (nothing changed). |
| `NODE_SUBDIR` | 0x6518 | FS_OPEN | Mint a `Cap<Dir>` for a strict subdirectory of the directory handle (`w0` the NUL-terminated name, `w1` the `cap::DirRights` asked: `READ` 0x01, `MODIFY` 0x02, `LEND` 0x10, `LIST` 0x0400, `APPEND` 0x0800, `CREATE` 0x1000, `DELETE` 0x2000, a subset of the handle's): a child of the handle in the warrant tree (its caveats, deadline and revocation), without `DUP`; it leaves its holder only as a child's `Role::Dir`, and only with `LEND`. `Invalid` for a name that is not strictly beneath the directory, no right, or a bit that names none, `NotDir`, `NotFound`, `CapPerms` for rights the handle lacks or one that changes files at or beneath `/fat/PKG` (`FS_PKG_DIR_RESERVED`), `TableFull`, `NoMemory`, `Unsupported` without Kconfig `FS_SUBDIR_CAPS`. The handle is the folder's: it goes along with a rename of the folder or of one above it, and is `CapStale` once the folder is removed or its volume taken out ([storage.md](storage.md#the-capability)). |

**File entries of a ring.** An entry has no room for a 64-bit offset beside its handle. `addr` of `OP_FILE_READ` and
`OP_FILE_WRITE` is the offset in the ring's data buffer, a multiple of 8, of a word that says the place as `w2` of
`NODE_READ` does: an offset up to `OFFSET_MAX`, or `FILE_END`. A word outside the buffer, or one that names no place, is
`Invalid`. The word belongs to the entry until it completes.

Every name of an `*at` op (and of `NODE_OPENAT`) is relative to the directory
handle and stays beneath it (`RESOLVE_BENEATH`): an absolute name, or a `..`
that climbs above the directory, is `Invalid` before any filesystem is asked,
and so is an entry to create, remove, rename or truncate whose last component
is `.` or `..`.
A name is copied once, with its NUL, into `PATH_MAX_BYTES` (4096) at most, and the path it joins to is as long at
most. Each of the two sits in a 256-byte buffer on the kernel stack while it fits; the first that does not leases a 4 KiB unit of
the Domain's path reserve (`Documentation/memory.md`) for every path of the call in one step, so a call with a path
over 255 bytes may sleep until units are free, never for a file system: a call holds none while one works (`Interrupted` when a signal, a kill or the deadline ends the wait,
`NoMemory` when the Domain cannot be given them). A name with no NUL in `PATH_MAX_BYTES` bytes, or a longer join, is
`NameTooLong`, never cut. The path of `SYS_SPAWN_EX` and the names of a Linux task follow the same rule. `PATH_MAX_BYTES`
is the kernel's ceiling: a file system may hold shorter names only.
There is no op by absolute path; a POSIX layer resolves its paths against the
directories it holds in ring 3 (`libsys::fs::beneath_root`). The `*at` ops that
change the tree also need a held tree with `WRITE` that covers the entry and
whose caveats (an op mask, a quota) admit the op; a minted or lent directory has to be that tree itself. The retired domain path ops
(`DOMAIN_STAT` ... `DOMAIN_TRUNCATE`) are in `RETIRED_OPS` and answer
`Unsupported`, as every retired op does. The
same op numbers are the `Node` and `Dir` IDL interfaces
(`azos_devif::fs`), the protocol a ring-3 file system would serve.

`ROOT_DIR_RESOURCE` is the `ty::FILE` resource of the directory on `/`, which
`SYS_CAP_INFO` looks up to find the task's root directory handle.

**Net** (kind 11): the network authority (`ty::NET`, the `net` grant of a topology row) and the objects it makes

| Op | Value | Class | On | Summary |
|---|---|---|---|---|
| `NET_CONNECT` | 0xBA01 | CONNECT | `NET` | Dial the sockaddr `w0`, `w1` by the deadline `w2` (absolute ns, `u64::MAX`: the stack's budget); returns a `NET_STREAM`. Needs `WRITE`. `Refused`, `TimedOut`, `Deadline`; a failed dial leaves nothing. |
| `NET_LISTEN` | 0xBB02 | LISTEN | `NET` | Bind the sockaddr `w0`, `w1` (a port that is not 0) and listen with backlog `w2`, as `NODE_LISTEN`; returns a `NET_LISTENER`. `Refused`: the port is taken. |
| `NET_DGRAM` | 0xBC03 | DGRAM | `NET` | A UDP port at the sockaddr `w0`, `w1`; port 0 of the unspecified address takes one at its first send. Returns a `NET_DATAGRAM`. |
| `NET_GETIP` | 0xB004 | READ | `NET` | The node's IPv4 address as a big-endian word. |
| `NET_ACCEPT` | 0xB805 | NET | `NET_LISTENER` | `NODE_ACCEPT`, whose answer is a `NET_STREAM`; replies a tag of the peer's network (`a1`), equal for one network, for one program, until the next boot, not its address. |
| `NET_SEND` | 0xB806 | NET | `NET_STREAM` | `NODE_SEND`. |
| `NET_RECV` | 0xB807 | NET | `NET_STREAM` | `NODE_RECV`. |
| `NET_SENDTO` | 0xB808 | NET | `NET_DATAGRAM` | `NODE_SENDTO`; the sockaddr is required. |
| `NET_RECVFROM` | 0xB809 | NET | `NET_DATAGRAM` | `NODE_RECVFROM`. |
| `NET_MCAST_JOIN` | 0xB80A | NET | `NET_DATAGRAM` | `NODE_MCAST_JOIN`. |
| `NET_MCAST_LEAVE` | 0xB80B | NET | `NET_DATAGRAM` | `NODE_MCAST_LEAVE`. |

An op on another type of the kind is `CapKind`. The objects carry `READ|WRITE|DUP|TRANSFER` and close with
`SYS_CAP_CLOSE`. With Kconfig `NET_CAP_REQUIRED`, `DOMAIN_SOCKET` and `DOMAIN_NET_GETIP` answer `Topology`.

**Queue** (kind 3): a NIC queue (`ty::NIC_QUEUE`), an io_ring (`ty::IORING`)

| Op | Value | Class | Summary |
|---|---|---|---|
| `QUEUE_NICQ_ATTACH` | 0x3903 | DRIVER | Take the NIC queue a `NicQueue` handle names from the stack and run it on two rings the caller made (`a2` receive, `a3` transmit); replies the MAC, the slot geometry (`nic_queue::geometry_word` in `a2`: the longest frame in bits 0 to 31, the slot stride in bits 32 to 63), the stamps its descriptors may carry (`STAMP_SW`, and `STAMP_HW` on a NIC that stamps itself; both in monotonic nanoseconds) and the flags granted of those asked for in `w2` (`nic_queue::ATTACH_NEED_WAKEUP`). The attachment is the process's: any thread of it that holds the queue kicks and detaches, and it ends when the capability is revoked, closed or moved away. See [network.md](network.md#nic-queues-in-ring-3). |
| `QUEUE_NICQ_KICK` | 0x3804 | NET | Send what the caller pushed on the transmit ring; returns the frames the NIC took. The slots a full NIC did not take stay on the ring. |
| `QUEUE_NICQ_DETACH` | 0x3905 | DRIVER | Give the queue back to the stack. |
| `QUEUE_NICQ_FILTER` | 0x3A07 | FILTER_STEER | Join (`w1` 1) or leave (0) the multicast group `w0` (`nic_queue::mac_word`) on the attached queue; from the first join on it receives only the groups joined. |
| `QUEUE_RING_RESTRICT` | 0x3306 | CTL | On a ring's handle (`WRITE`), by the process that made it: narrow for good what its entries may do. `w0` is the mask of opcodes left; `w1` bit 0 gives the only handles they may name, `w3` words at `w2`, by index. `Refused` for a second list, `Busy` while a pass runs, an entry is parked or, for a list, a buffer is registered. See [ipc.md](ipc.md#io_ring). |

**Device** (kind 7)

| Op | Value | Class | Summary |
|---|---|---|---|
| `DEVICE_IRQ_ACK` | 0x7902 | DRIVER | Unmask the line after the device was quietened, on the handle its `PORT_BIND` answered (`READ`). Returns 0, 1 if the handler's budget is spent, or `CapStale` for the line's own handle and for a binding that ended. 0x7901, the line's old bind, is retired. |
| `DEVICE_DMA_MAP` | 0x7903 | DRIVER | On a `ty::MMIO` device no kernel driver owns, with `WRITE`: let the device reach the memory object `w0` (a read-write `SHM_KIND_CONTIG` region, `READ\|WRITE`), the data moving `w1` (`DMA_TO_DEVICE` 0, `DMA_FROM_DEVICE` 1, `DMA_BIDIRECTIONAL` 2). Replies the bus address in `a1`, the length in `a2` and, in `a3`, 1 when the device is coherent with the caches. The binding is the process's: any thread of it that holds the device ends it. See [drivers.md](drivers.md#ring-3-dma-memory). |
| `DEVICE_DMA_UNMAP` | 0x7904 | DRIVER | End that binding of `w0` once the device is stopped: out of the device's domain, then the kernel's reference. `Io`: the unmap failed and the frames are kept. |
| `DEVICE_MMIO_MAP` | 0x7907 | DRIVER | On a `ty::MMIO` device no kernel driver owns: map registers into the caller, with the access `w0` (`READ`, or `READ\|WRITE`) the capability carries, of window `w1` (a BAR's number on PCI, an entry of `reg` on a platform device), from byte `w2` (0, or one that starts a page), `w3` bytes (0: all there are). Replies the address of the first register in `a1` and the bytes mapped in `a2`: fewer than asked with `w3` 0 when the kernel's limit or a page of interrupt messages ends the map. On a PCI function `w1` 7 (`DEVICE_WINDOW_CONFIG`) is a read-only copy of its configuration space, 256 bytes without the MSI message (`w0` `READ`, `w2` and `w3` 0). |
| `DEVICE_IOPORT_ENABLE` | 0x7906 | DRIVER | Open the I/O ports of a `ty::IOPORT` capability to the calling thread (x86_64); needs `READ\|WRITE`, every word 0. `NoDevice` on an ISA without a port space. |

#### The answer of an interrupt bind

`PORT_BIND` of an interrupt line answers a handle of the binding, a child of the line's handle with its
rights and limits. It is the only one `DEVICE_IRQ_ACK` takes: the line's own handle is `CapStale` there, and so is the
handle of a binding that was removed or made again, so nobody acknowledges for a binding that is not theirs. A
program keeps it while it serves the line, may hand it to who acknowledges, and binds and removes with the
line's handle (`CapStale` for the binding's). The CPU the line is routed to is in each event
(`PORT_EVENT_CPU_OFFSET`). A program built when this answer was 0 runs too, if it acknowledges through the answer whenever
it is not 0.

**Endpoint** (kind 1). Class 11 (`SERVE`) is for the tasks that serve one endpoint together
([ipc.md](ipc.md#server-groups)); a capability has it only through an `OP_MASK` that names it. The rest of the class, and class 10
of a Domain (`DEBUG`) whole, are reserved (`azos_abi::invoke::reserved_op`): each op answers `Unsupported`, whatever the
image's profile lists.

| Op | Value | Class | Summary |
|---|---|---|---|
| `ENDPOINT_DERIVE` | 0x1301 | CTL | Derive a narrowed, badged copy with up to four additional caveats and eight total, including inherited caveats. Descriptor form, seven words, decoded by `EndpointDerive::decode`. Needs `DUP` on the source. |
| `ENDPOINT_JOIN` | 0x1B01 | SERVE | Provisional. Become one of the tasks that serve the endpoint. Needs `READ` and the class in the handle's mask. Returns how many serve it. `Refused` when no task serves it, `Denied` for a task of another Domain than the owner's, `Exists` for one that serves it already, the owner included, `Busy` while its server is being updated, `Quota` past Kconfig `IPC_GROUP_MAX`. |
| `ENDPOINT_LEAVE` | 0x1B02 | SERVE | Provisional. Stop being one. As above; `NotFound` for a task that is not a member, `Refused` for the owner, `Busy` with a call in service. |

Source: `crates/core/abi/src/invoke.rs`, `crates/core/abi/src/syscall_nr.rs`
(sizes and offsets of the stat, statfs and task-info buffers),
`crates/core/libsys/src/lib.rs` (`invoke`), `crates/core/rt-core/src/checked.rs` (`invoke_desc_values`).

## The message descriptor

`MsgDesc` is one `repr(C)` layout used by the v2 IPC calls, by their replies
and by the descriptor form of `SYS_INVOKE`. The kernel reads the header, then
as many bytes as it declares (never more than its own struct, zero past them),
and takes the header it read first as the one it judges. Size 328 bytes,
alignment 8, asserted at compile time. The fixed fields come first, then the two
arrays, then what a later minor added.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 8 | `version` | The [version header](#the-version-header): `MSG_VERSION`, major `MSG_MAJOR` (1), minor `MSG_MINOR` (4), size 328. A writer of minor 3 (320 bytes) is served and reads no `request`; one of an earlier minor is refused. |
| 8 | 1 | `n_words` | Inline words used, at most `MSG_WORDS_MAX` (8) and the kernel's Kconfig `IPC_MSG_INLINE_WORDS` (4 to 8, default 8 on every ISA). |
| 9 | 1 | `n_caps` | Capability entries used, at most `MSG_CAPS_MAX` (8) and Kconfig `IPC_MSG_MAX_CAPS` (default 4, 2 with `HWCLASS_EMBEDDED`). |
| 10 | 1 | `reply_caps` | In a call: the most capabilities the caller takes with the reply, at most `MSG_CAPS_MAX`; a reply that moves more is refused to the server (`MsgForm`) and the call stays open. It is the consent to pay for them: a memory object is charged to the caller as the reply moves it, and one the caller may not borrow or own refuses the reply to the server (`Quota`; the call stays open). Zero in a reply. |
| 11 | 1 | `_pad` | Zero; a descriptor that sets it is refused. |
| 12 | 4 | `flags` | `MSG_KEEP` (bit 0) and `MSG_FOR` (bit 2, on a call) on send; `MSG_BADGED` (bit 31) set by the kernel on receive; `MSG_MORE` (bit 30) set by an accept when another call is queued for the server; `MSG_LATE` (bit 29) set on the answer of a call that carried a deadline when the answer came after it. `MSG_HANDOVER` (bit 1) is reserved for a message that hands state over, `words[0]` the schema id: a send that sets it is `Invalid`, as are the bits of [Places kept](#places-kept). |
| 16 | 8 | `badge` | Set by the kernel on receive: the badge of the endpoint capability the call came through. Not written by a caller. |
| 24 | 8 | `deadline` | Absolute nanoseconds on the clock `clock_id` names; 0 means none. |
| 32 | 4 | `clock_id` | A `ClockId` raw value; 0 is `MONO`. Any other clock is refused. |
| 36 | 4 | `label` | Provenance label, see below. Bits outside `LABEL_KNOWN` must be 0. |
| 40 | 8 | `origin` | Set by the kernel on an accept: the number of the launch the message acts for (`DOMAIN_LABEL`). 0 is "not told": the server's row has no `sees_origin`, or the caller is the kernel. On a call 0, or with `MSG_FOR` the handle of the call it is made for. |
| 48 | 8 | `label_wide` | Integrity/channel and secrecy ranges (below). Zero today; a descriptor that sets it is refused. |
| 56 | 8 | `endpoint` | Set by the kernel on an accept: the endpoint the call came through (`endpoint_word`: its resource number in bits 0 to 31, its generation above). 0 in an answer. Not written by a caller. |
| 64 | 64 | `words` | Eight inline `u64` words. |
| 128 | 192 | `caps` | Eight `CapDesc` entries. |
| 320 | 8 | `request` | The caller's number for all that is done for one request, 0 for none. The server reads it and the answer has it. In a reply 0 or the call's own. |

**What the counts leave out means nothing.** The words past `n_words` and the
entries past `n_caps` of a descriptor a program sends, in a call, a reply or a
`SYS_INVOKE`, are not looked at: they are not refused, they do not reach the
receiver, and they carry no meaning in this version or any later one. A sender
may leave anything there. The receiver of a message reads zeros past the counts.
What a sender can ask for grows only by a bit of `flags`: the kernel refuses
(`Invalid`) every bit it does not serve, so a program never runs without what it
asked for. A later `minor` is not such a sign, because the kernel serves a later
minor whose added fields are zero. Another `major`, a minor before
`MSG_MIN_MINOR` and a set `_pad` are refused too.

`CapDesc` is 24 bytes: `handle` u64 at 0 (the sender's handle word, widened
to 64 bits so a larger handle never needs a new layout; the receiver's on
receive; a word with a bit past a handle's width names no handle and the entry
is refused as stale, never cut down to one), `mode` u8 at 8 (`CAP_MODE_MOVE` = 1,
`CAP_MODE_DUP` = 2, optionally ORed with `CAP_MODE_SAME_RIGHTS` = 4 and no
other bit), `_pad` u8 at 9, `rights` u16 at 10 (the rights the receiver gets, a
subset of the sender's; with `CAP_MODE_SAME_RIGHTS` the receiver gets exactly
the sender's and `rights` is 0; without the bit, 0, a bit outside
`CapPerms::ALL` and any value with the bit set are refused with nothing moved,
so no rights value ever means "same"), `_pad2` u32 at 12, `expiry_ns` u64 at 16 (a deadline for the receiver's
copy on the MONO clock; never later than the sender's; 0 means the sender's
own). Both pads are zero. `CapDesc::decode` is the one reading of an entry.
A MOVE needs `TRANSFER` on the capability and makes the sender's handle stale;
a DUP needs `TRANSFER` and `DUP`, derives an attenuated child and leaves the
sender's handle in place. All entries move to the receiver or none does.
With `MSG_KEEP`, a refused transfer leaves the sender's MOVE entries in place;
without it they are consumed. `MsgDesc::well_formed()` checks the header,
the reserved half-word, counts, the pads of the used entries and label bits.
An open file (`ty::FILE`, not a directory tree) moves with its descriptor's owner label, and no
DUP entry carries it (`SYS_CAP_DERIVE` makes a copy to move). A call carries one only through an endpoint capability its server stamped as taking files
(`ENDPOINT_DERIVE_FILES`, bit 16 of the first word of `ENDPOINT_DERIVE`; a topology grant with `files = true`).
`TRANSFER` is the holder's right to lend the capability and says nothing of files, so a client's plain
capability sends none. The word is not a right a transfer entry can narrow: every copy and every moved
capability keeps it, and only the endpoint's own unbadged capability may add it. A
reply carries one only inside the count its caller declared in `reply_caps`, and a file that finds the
receiver's descriptor quota full is refused with `TableFull`, the sender's handle and descriptor unchanged.

**Deadline.** A call whose `deadline` is at or before the kernel's clock is
refused with `Deadline` before it is queued and nothing moves. The server
reads the same `deadline` and `clock_id` in the descriptor it accepts, so it
can bound its own work by the caller's deadline. Before the call is queued the
server's scheduling context admits the time left: a server with its own
reservation must serve within the time left (its relative deadline), a passive
server (no reservation, its row's `call_budget_us`) must fit its per-call budget
in the time left and in the budget the caller's reservation lends it. A server with
neither promises nothing and is never refused. A refusal
is `Admission` with a counter-offer written back: `words[0]` the receipt (the
caller's Domain's own number for the `call-admission` decision record, see
[Receipts](#receipts)), `words[1]` 1 (deadline) or 2 (budget),
`words[2]` the offered deadline (ns) or budget (us), and `deadline` the offered
deadline. Every call lends the caller to its server, with a deadline or without
one: a passive
server runs on the caller's reservation, in its deadline order and on its
budget (seL4 MCS style) when it is placed on the caller's hart and the edge
is an IPC call (a mutex or PI-futex edge boosts the owner's priority
instead), and gets a `PORT_EVENT_CALL_NOTICE` when that budget
runs out (`TimedOut`), when the call used up the server's own budget per call (`Quota`) or when the
caller withdraws (`Canceled`). A register-form call carries no deadline of its
own. With `IPC_DEADLINE_CHAIN` enabled, a call it makes while serving a timed
request is held to the chain's ceiling.

**Capability caveats.** A derive preserves its source’s caveats and appends
at most four, including an issued declassification warrant. The descriptor
uses three header words and one argument word per added caveat. A request
for five is `Invalid`. A derive that would take the chain past eight returns
`TableFull` and creates no child.

The ABI assigns caveat numbers in `azos_abi::cap::caveat`. The kernel evaluates
EXPIRY (1), QUOTA (2), OP_MASK (4), RECEIPT (5), DECLASSIFY (6) and, on a
capability of kind `Net`, NET (12): an op that names an address is held to the
scope, and a use of any other kind of capability that carries one is refused. A local
capability carrying NODE (3), CONFIRM (7), RANGE (8), CEILING (9), PLAN (10)
or METHOD_MASK (13) refuses use. WINDOW (11) is evaluated: see
[capabilities.md](capabilities.md#caveats). Asking `ENDPOINT_DERIVE` for
one of kinds 8, 9, 10, 12 and 13 returns `Invalid`, and for WINDOW with an
argument other than 0, or from a task with no reservation, too.

An RPC token encodes up to eight nine-byte caveats (114 bytes for a full
token). Construction and decoding reject WINDOW and unassigned kinds.
RPC checks NODE against the receiver. It refuses DECLASSIFY, RANGE, CEILING,
PLAN, NET and METHOD_MASK at remint. A token whose remaining local restrictions require
more than one four-caveat endpoint derive is refused whole.

On the 64-bit host the slot plus extension occupies 16 bytes with either
bound. Increasing the chain bound from four to eight grows the pooled caveat
block from 48 to 80 bytes and the in-memory RPC token from 112 to 176 bytes.
The encoded maximum grows from 78 to 114 bytes. Shorter tokens still carry
exactly their declared number of entries.

**Label.** `label` records the principal kinds the data has passed through,
one bit per kind: `LABEL_SYSTEM` 1, `LABEL_SERVICE` 2, `LABEL_USER` 4,
`LABEL_AGENT` 8. `LABEL_REMOTE` 16 (bit 4) alone denotes external data (a
node crossing); it adds no principal kind. `LABEL_KNOWN` is the union of all
five bits. The kernel ORs the sender's principal into the label of every
message it sends or replies with
(`send_label`); labels only grow along a path. Only a one-shot `DECLASSIFY`
caveat lowers one (see [ipc.md](ipc.md#derived-capabilities-and-caveats)). The
actuation gate holds a physical effect to the most restrictive envelope among
the kinds in the label of the request that caused it.

**Origin, request and authority.** `origin` is the number of the launch whose work the message is: 64
opaque bits, never given to two launches, which a server may compare for equality and
hand back, and nothing else. The kernel writes it, so nobody can name another launch.
It is a number of this machine and this boot: outside, it means something only beside its node and
boot, and who takes a call from another machine gives it a number of its own. The request number is read the same way.
It is told only to a server whose signed row says `sees_origin`, and it grants nothing.

A server that calls another one for a client says so with `MSG_FOR`: `origin` is then the
handle of the client's call, which it has in service (`NotOwner` otherwise). The next
server is told the client's launch and not the one in between, however many there are.
The call is still the sender's, made through the sender's capability and checked as its
own; the label of the client's call goes along, which only restricts. `request` is carried
on too: 0 takes the client's number, and another number is `Invalid`. A number is of its
origin, so two launches may use the same one, and it names nothing after a restart. A call
with a request number is not delivered to a register-form accept (`MsgForm`), whose answer
could not carry it. The kernel's own work is told as 0.

The authority limit belongs to the request's warrant, as the `CEILING`
caveat (caps-syscall-06). Labels are supplementary restrictions on effects.

**Wide label ranges.** The 64-bit `label_wide` is partitioned as follows.

| Bits | Mask | Meaning |
|---|---|---|
| 0–31 | `LABEL_WIDE_INTEGRITY_MASK` | Integrity and channel provenance, retaining the range of the narrow label |
| 32–63 | `LABEL_WIDE_SECRECY_MASK` | Secrecy class set |

Neither wide range has a producer or policy reader today. `well_formed`
refuses every nonzero `label_wide`, including bits named in the narrow label.
It also refuses bits 5–31 of `label`. A future `LABEL_*` addition in its
range, with the corresponding known mask extended and `MSG_MINOR` raised,
is an additive minor. The existing values, field offsets and meanings stay
fixed. RPC carries the narrow label of a request and of its answer, and the receiver adds `LABEL_REMOTE`; a node built
without labels refuses the request of an agent, and the other kinds end there. A message with a wide label, an origin or a flag
the frame has no mark for is refused, never sent without it. A socket receive adds the ingress label to the receiving task’s scope, where it stays until the task ends, and to that of every other thread of its program, unless its row says `threads_apart = true`. Only for a task whose row says `requests_apart = true`, and outside an IPC request, does an unconnected datagram receive or an accept call replace the scope; an io_ring entry never does. The ring owner is the receiving task for io_ring receives, and with that row their labels stay until it has read past their completions. Data that came over a wire has `LABEL_REMOTE`, and so has every IPv6 datagram. A delivery to an IPv4 address of the node itself adds no label of its own and keeps `LABEL_REMOTE` and `LABEL_AGENT` of the sending thread’s scope and principal: a datagram those of its send, a stream every one its sending connection has sent with, and both when that connection is gone. The other labels stop at the socket. A send, a connect or a call of an io_ring entry has the label its owner had when it published the entry, whoever runs the pass: what the owner, or a thread of its process, has shed since the queue last ran empty counts too.

Source: `crates/core/abi/src/ipc_msg.rs`, `config/limits/Kconfig.limits`.

### Typed shared views (`Blob<S>`)

The shell and the IA profile's views use the same userspace type vocabulary
as action parameters and confirmation fields (core-abi-16). A `Blob<S>`
describes a byte range of a memory object containing data of schema `S`.
Its IPC representation takes one `CapDesc` for a `Cap<Shm>` and four
consecutive `u64` inline words in this order (positions assigned by the IDL).

| Word | Meaning |
|---|---|
| 0 | Byte offset of the generation word in the object, 8-byte aligned |
| 1 | Byte length of the payload following that word |
| 2 | Schema ID from the common signed vocabulary |
| 3 | Published generation (epoch or even sequence number) |

The object contains an aligned `u64` generation word at the offset, followed
immediately by the payload. On both forms, the consumer checks the schema,
alignment and bounds of `off + 8 + len` with checked arithmetic before
reading. A ring carries only references to blobs already installed in the
receiver's capability side table via IPC.

- **Sealed epoch.** Publish an immutable object (for example a read-only
  CoW clone of an anonymous object once the writer has finished that epoch),
  with its generation fixed for the epoch.
  The recipient has `READ | MAP` and checks that the object's generation
  equals the advertised generation. A new epoch publishes a new object.
- **Live.** The owner alone can write the RW object. Readers get attenuated
  `READ | MAP` capabilities. The generation word in shared memory is a
  seqlock sequence: the writer publishes an odd sequence before modifying
  data and the next even sequence after publishing the data. A reader copies
  the bounded bytes with race-safe shared-memory accesses and seqlock memory
  ordering, then accepts the copy only if both sequence reads agree, are
  even and are at least the advertised generation. Bound retries on a
  concurrent write; replace the object before sequence wrap. Parse the
  private copy with full schema validation even if the sequence agrees.

`MemPerms` in `crates/core/mm/src/memobj.rs` is the object's maximum access
mode (`MemObj::perms`). Each holder has `map_write` and `map_max_write`;
`memobj_resolve_map` and `SYS_MO_MAP` use the capability's rights to permit a
read-only mapping of a RW object and constrain later protection changes.
This supports both forms without a new memory syscall. The schema ID lives
in the userspace blob descriptor, outside `Move`, `RoleEntry` and the spawn
ABI. The IPC representation fits the existing message layout; construction
and seqlock helpers are deferred to L2 (I2-07).

## Error model

A failing call returns `-(status)` as an `isize`; success is `>= 0`. `Status` is
defined in `crates/core/abi/src/error.rs` (`#[repr(i64)]`, non-exhaustive).
`Status::to_syscall_ret()` and `Status::from_syscall_ret()` convert; the latter
returns `None` for a non-negative value or a number it does not know.

The numbering is the native ABI's own. `Refused` is 1, the generic refusal
(`-1`); every other status follows it densely up to `Status::LAST` (61), in
groups, small enough for the shortest immediate of each ISA. Statuses live in
`1..=Status::RESERVED_MAX` (4095): a number past `LAST` in that range is
reserved for a status not named yet, and a negative word outside it is never a
status. A number is never renumbered or reused; a new status takes `LAST + 1`,
so `LAST` tells which statuses a kernel names. The numbers overlap Linux's
errnos and mean other things.

The errors surface is versioned by `error::STATUS_VERSION` alone (1.9); `ABI`
versions the syscall surface. An added status, family member or fault kind raises
the minor, and a renumbering or a removal is not allowed. The enum, `Status::ALL`
and the text come from one list in `error.rs`, and `tests/host/abi-tests` holds
every (name, number) pair written out.

| Group | Codes |
|---|---|
| Generic | `Refused` 1 |
| Call shape and waits | `Invalid` 2, `Fault` 3, `Unsupported` 4, `NoMemory` 5, `Again` 6, `Busy` 7, `Interrupted` 8, `TimedOut` 9, `Canceled` 10, `Deadline` 11, `Deadlock` 12, `Quota` 13, `AbiVersion` 14, `IsaFeature` 53, `NotRecoverable` 61 |
| Handles and authority | `BadHandle` 15, `CapKind` 16, `CapPerms` 17, `CapStale` 18, `Revoked` 19, `TableFull` 20, `Denied` 21, `NotOwner` 22, `TooDeep` 60 |
| Names and storage | `NotFound` 23, `Exists` 24, `NotDir` 25, `IsDir` 26, `NotEmpty` 27, `NameTooLong` 28, `NoSpace` 29, `ReadOnly` 30, `Io` 31, `NoDevice` 32 |
| Streams and memory objects | `BrokenPipe` 33, `Eof` 34, `Purged` 35, `PeerReset` 58, `PeerLost` 62 |
| Tasks and IPC | `NoTask` 36, `NotChild` 37, `PeerDied` 38, `NoSenders` 39, `Over` 40, `MsgForm` 41, `RtProxy` 42, `Admission` 43 |
| Policy and integrity | `Topology` 44, `Safety` 45, `Auth` 46, `Replay` 47, `Signature` 48, `Rollback` 49 |
| Messages | `MessageTooLong` 50 |
| Reserved for later call paths | `Medium` 51, `DataCheck` 52, `CrossDevice` 55, `FileTooLarge` 56, `LinkLoop` 57, `Unreachable` 59 |
| Containment | `Contained` 54 |

A call that reads or writes the caller's memory answers `Fault` only when the
address is wrong. A good address whose page cannot be brought in answers
`NoMemory` or `Io` ([Copies of user memory](memory.md#copies-of-user-memory)),
so any such call can answer them. The bytes before the page that failed may have
been written.

A removed device answers `CapStale` (18) on calls through its stale
capability. The removal notice carries `NoDevice` (32).

The Linux personality (`azos_linux_abi::errno_of_status`) translates every status into a Linux errno
through one table, `azos_linux_abi::STATUS_ERRNO`, with a row per status; a negative word that names no status becomes `Io`, never the same
number.

A read the storage fails answers `Io` (the transport), `Medium` (the sector) or
`DataCheck` (a checksum or a tag). One that already delivered bytes answers their
count, and the call that starts at the bad place answers the error. A failed read
never answers 0 and never returns data that was not read, and the position never
moves past the bytes delivered. So a short count says nothing about the end: only
0 bytes or `Eof` does.

`Again` means that nothing is ready yet: an empty port, no connection waiting,
a full or empty pipe, a futex word that differs. A write-class use refused
while containment is armed answers `Contained`, on every path (typed, untyped,
io_ring completion): no retry ends a containment, so a loop that waits on
`Again` never waits for one. A capability whose budget for the current window
is spent answers `Quota`. The Linux personality reads `Contained` as `EPERM`.
`TimedOut` is returned by the futex wait (see [ipc.md](ipc.md#futex)).

**Bare codes.** `-1` is the generic refusal (`Refused`); the contract of each
call says which refusals it folds into it.

| Call | Codes |
|---|---|
| `SYS_IPC_CALL` | `-1`: capability does not resolve, lacks `WRITE`, names an endpoint nobody serves (a descriptor call to a dormant lazy row waits for it instead), or the call was given up after the wakes that brought no answer (a call with no deadline has no timeout). Also `PeerDied`, `Revoked`, `Deadlock` when the server waits on the caller, `Deadline` when the call's own deadline passed, `Admission` ([above](#the-message-descriptor)). Descriptor form: `Invalid` for a field, `MsgForm` for more capabilities than the server takes, and for an entry the error of its capability (`CapStale`, `CapPerms`, `TableFull` when the receiver has no room). |
| `SYS_IPC_REPLY` | register form: 0 delivered, `Over` stale handle, `-1` any other refusal; descriptor form: `NotOwner` the caller holds no warrant of an unanswered call, `Over` the call ended meanwhile, `MsgForm` more capabilities than the caller takes, `Quota` a memory object the caller may not borrow or own (the call stays open for both, and nothing moved), and for an entry the error of its capability, as in a call |
| `SYS_IPC_ACCEPT` | `-1` when nothing arrived; `Revoked` when the caller lost the capability it served with; descriptor form: `Again` with `IPC_ACCEPT_F_POLL` and nothing queued, `Invalid` for a flag bit other than it or a descriptor field an accept does not take, `Fault` |
| `SYS_IPC_REPLY_ACCEPT` | `Over` stale handle, `NotOwner` any other refusal of the reply (nothing accepted); then as accept |
| `SYS_IPC_REPLY_DELEGATE` | `Over` call over, `NotOwner` no warrant, `CapStale` no live Thread handle of the caller (a task id is not one), `CapKind` another type, `CapPerms` no `WRITE`, `PeerDied` the thread ended during the move |

An unassigned syscall number answers `Unsupported`.

### Receipts

A refusal is written as a decision record. A record's id is one sequence over
every Domain, so it never reaches ring 3 but through the record-read authority:
the call right on `endpoint.decisions` (the `Decisions` interface,
`userspace/lib/decisions/src/lib.rs`, served by `userspace/services/decisd`),
which the always-on neverallow rule `decision-records-readers` grants only to
the server, the named readers and the rows of the auditor role, and the admin
introspection region.

A refusal that answers its caller with a receipt answers with the next number of
the caller's Domain, from 1, never with the record's id: the `Admission`
counter-offer of `SYS_IPC_CALL` and of an `OP_CALL` window (`words[0]`), a
`Motor` `hold_drive` refused by the effect gate (its value) and `spec_end` (its
second word); a pledge refusal returns `Denied` and has the receipt too. The
same number is written to the caller's per-task page (`VTP_LAST_DECISION`)
when the task mapped it. It tells a task nothing of another Domain. A holder of
the record-read authority resolves it, with the task id it was handed to, to
the record (`Decisions::resolve`, `why own TID RECEIPT`); the kernel keeps the
newest `DECISION_VIEW_ROWS / 2` receipts for that. A receipt of 0 is none: decision
records are off, the record was stored nowhere, or Kconfig `DECISION_OWN_IDS`
is off. The single `-1` of a capability denial carries no receipt and writes
none, so it still does not tell which of its causes it was.
The inverse direction also exists: a `RECEIPT` caveat on a capability makes a
use valid only while the recorder holds a recent enough receipt of a given
kind for a device ([ipc.md](ipc.md#derived-capabilities-and-caveats)).

Source: `crates/core/abi/src/error.rs`, `crates/core/abi/src/syscall_nr.rs`,
`crates/core/actuation/src/effect_gate.rs`, `crates/core/decision/src/lib.rs`,
`crates/core/decision/src/owned.rs`, `crates/core/sched/src/domain.rs`
(`hand_out`), `crates/core/topology/src/neverallow.rs`.

## Clocks

A `ClockId` is a `u32`: kind in bits 31..24, index in bits 23..0
(`ClockId::new`, `kind()`, `index()`, `raw()`).

| Kind | Constant | Served | Meaning |
|---:|---|:-:|---|
| 0 | `ClockId::MONO` | yes | monotonic boot clock (raw value 0, so a zeroed field names it) |
| 1 | `ClockId::REAL` | yes | wall clock (UTC, Unix epoch) |
| 2 | `ClockId::TSC_RAW` | no | raw hardware counter |
| 3 | `KIND_RETIRED` | no | retired: a NIC's hardware clock is the device's, reached by a capability |
| 4 | `KIND_TSN_DOMAIN` (`ClockId::tsn_domain(n)`) | no | time-sensitive-networking domain `n` |
| 5 | `KIND_VCPU` (`ClockId::vcpu(n)`) | no | virtual time of vCPU `n` |
| 6 | `ClockId::TAI` | yes | International Atomic Time, Unix epoch, no leap seconds |
| 7 | `ClockId::BOOT` | yes | monotonic clock plus time spent suspended |

Reserved kinds are numbers a caller can name and be refused
(`ClockError::Unsupported`) instead of being read on the wrong clock. `REAL`
and `TAI` are `MONO` plus an offset the kernel publishes in the vDSO; until a
time source sets them they read like `MONO`. All times are nanoseconds
(`NS_PER_SEC`); `ns_to_ticks_ceil` and `ticks_to_ns` convert to and from the
counter frequency the platform publishes, and kernel and user space use the same two
functions. `SYS_IPC_CALL` serves only `MONO`.

Source: `crates/core/abi/src/time.rs`.

## The vDSO

One read-only physical page is mapped into every user process. Its address is
the process's own. The system-call entries follow at `VDSO_CODE_OFFSET` from it.
A program reads the base with `azos_abi::vdso::user_base`, from a word that only
the kernel writes. The word stands behind a mark (`BASE_MARK`) in the image's
RELRO pages, one for each copy of `azos_abi` in the program, a system image's
included. The loader finds the marks, writes the base and then seals the pages
([`contracts/image-relro.md`](contracts/image-relro.md)), so no store, `mprotect`, thread or fork child moves
a program's calls. A call costs the load and the branch it always did; a launch
reads the sealed pages once.

An image that carries the ABI note and no such word does not start: the launch
answers `AbiVersion`, and the console names the program as built for an older AzOS.
The build of an image stops at such a program first (`userspace/image_hashes.py`).
It stops too at a program with an `AZOS` note and none of the ABI note's type.
An older kernel refuses an image that needs the word by its minor. The kernel
could leave it the trap instruction instead, but it refuses a trap from outside the
vDSO (Kconfig `SYSCALL_VDSO_ONLY`), and a program that kept the base where it can
write it would lose the rule without a word. An image with no ABI note, such as a
hand-written one, takes the base from the `vdso_base` word of its startup block,
and one started with no block has the page at `VDSO_USER_BASE`.

The ring-3 Linux runtime (`LXRT.ELF`) is mapped beside the program it serves
with the permissions of its segments (`azos_sched::foreign::attach_runtime`) and
has no sealed page, so its word stays in writable data. Its vDSO is always at
`VDSO_USER_BASE`, the value the word is built with. No boundary rests on that
word: the runtime and its Linux program share one address space and one
authority, and the kernel checks a call by the place it traps from and by the
caller's filter and handles, never by the word.

Where the kernel maps it: with Kconfig `USER_ASLR` on and a seeded boot, a
native child spawned with a startup block gets a 2 MiB slot of a fixed window
(`VDSO_WINDOW_BASE`, `VDSO_WINDOW_SLOTS`) drawn by a key of this boot, apart
from the image's own displacement. A slot any kernel device window touches is
never drawn, and once a vDSO sits in a slot the kernel refuses to map a device
window over it (`VdsoSlots`). Each placement is a `vdso-place` decision
record. An exec'd image, a foreign one, and every image when the option is off,
the boot has no seed or no slot is free, has it at `VDSO_USER_BASE`. A fork
keeps its parent's base. A native trap is taken only from its number's entry
in the caller's own vDSO, and the caller's code page cannot be unmapped.
The kernel writes the page; ring 3 reads it with
ordinary loads and issues no syscall for time. `VdsoData`
(`crates/core/mm/src/vdso.rs`) is the layout, and `azos_abi::vdso` holds the
offsets both sides read; a field moved in one fails the build of the other.

| Offset | Type | Field | Notes |
|---:|---|---|---|
| 0 | u32 | `magic` | `VDSO_MAGIC` (`"VDSO"`) |
| 4 | u32 | `kernel_version` | major<<16 \| minor<<8 \| patch |
| 8 | u32 | `seq` | seqlock; odd while the kernel writes |
| 12 | u32 | `flags` | bit 0 `VDSO_FLAG_RDTIME_NATIVE`: the time counter is the clock's and is read from user mode without a trap; the kernel may clear it while programs run. Bit 1 `VDSO_FLAG_SYSCALL_VDSO_ONLY`: a native trap that is not its number's vDSO entry is refused |
| 16 | u64 | `uptime_ticks` | timer-interrupt tick count (under `seq`) |
| 24 | u64 | `uptime_ms` | milliseconds since boot (under `seq`) |
| 32 | u64 | `timebase_hz` | rate of the kernel's clock in Hz; 0 means not published |
| 40 | u64 | `hwcap` | `VDSO_HWCAP_OFFSET`, see below |
| 48 | u64 | `counter_base` | `VDSO_COUNTER_BASE_OFFSET`; this and the two below are `CounterWords`, under the generation of `clock` |
| 56 | u64 | `ticks_base` | `VDSO_TICKS_BASE_OFFSET` |
| 64 | u64 | `counter_mult` | `VDSO_COUNTER_MULT_OFFSET`, 32.32 fixed point; 0: ask the kernel |
| 72 | u64 | `hwcap2` | `VDSO_HWCAP2_OFFSET`, overflow word; no bit defined |
| 80 | u32 | `layout_version` | `VDSO_LAYOUT_VERSION` (1.4 as its word, major in bits 0..16, minor in 16..32) |
| 84 | u32 | `abi_version` | `ABI_VERSION` (`ABI`, 1.9, as its word) |
| 88 | 32 B | `clock` | `ClockWords`: generation u32, pad u32, `real`, `tai`, `boot` (u64 each) |
| 120 | u64 | `rng_gen` | Kernel generator generation. A reseed or VM clone notice advances it. |
| 128 | u32 | `rng_flags` | Bit 0 (`VDSO_RNG_READY`) indicates a seeded pool. Reserved bits read zero. |
| 132 | u32 | `page_size` | The kernel's page size in bytes (`VDSO_PAGE_SIZE_OFFSET`). |
| 136 | 48 B | `clock2` | `ClockRateWords`: generation u32, pad u32, `mono_base` u64, `real_base` u64, `rate_ppb` i64, `step_gen` u64, 8 B reserved |
| 184 | u32 | `ncpu` | CPUs of the machine, online or not (`VDSO_NCPU_OFFSET`) |
| 188 | u32 | `online_mask_at` | byte offset of the online mask in the page (under `seq`) |
| 192 | u32 | `online_mask_len` | its bytes, whole u64 words, at most 128 (under `seq`) |
| 200 | u64s | `online_mask` | CPU `i` is bit `i % 64` of word `i / 64` (under `seq`); read it through the two words above |

**Layout series.** Each page grows by whole words appended behind what is
published, one minor per step, and never by growing or moving a word; a minor
may be skipped. The offsets of the steps ahead are fixed; no kernel writes them
until the step lands.

| Step | Page | Minor | Words |
|---|---|---|---|
| page size | data | 1.2 (`VDSO_LAYOUT_MINOR_PAGE_SIZE`) | `u32` at 132 |
| second clock block | data | 1.3 (`VDSO_LAYOUT_MINOR_CLOCK`) | 48 B at 136 (`ClockRateWords`): generation `u32` (+0, odd while written), `mono_base` (+8), `real_base` (+16), `rate_ppb` `i64` (+24), `step_gen` (+32), 8 B reserved. Its generation covers the clock words at 88 too. |
| CPU count and online mask | data | 1.4 (`VDSO_LAYOUT_MINOR_NCPU`) | `ncpu` `u32` at 184, mask offset `u32` at 188, mask length `u32` at 192, the mask at 200, at most 128 B |
| skipped | per-task | 1.1 (`VDSO_TASK_RESERVED_UNUSED`) | no assigned words |
| run time | per-task | 1.2 (`VDSO_TASK_RESERVED_RUNTIME`) | `VTP_RUNTIME_NS` 720, `VTP_ON_CPU_SINCE` 728 |
| system calls | per-task | 1.3 (`VDSO_TASK_MINOR_SYSCALLS`) | `VTP_SYSCALLS` `u64` 736: the calls the task has entered, refused ones included, since it started; as current as the last timer interrupt; 0 without entry counters (`DOMAIN_ENTRY_COUNTERS`) |
| Domain label | per-task | 1.4 (`VDSO_TASK_MINOR_DOMAIN_LABEL`) | `VTP_DOMAIN_LABEL` `u64` at 744: a number for the task's Domain, 0 for none; not authority |
| sensor slots | per-task | 1.6 (`VDSO_TASK_MINOR_VA_TOP`) | `VTP_SENSOR_COUNT` `u32` at 712: one past the last slot bound (0: none); slots past the first 10 from `VTP_SENSORS_EXT` (768), at most `VTP_SENSOR_COUNT_MAX`; per slot `VTP_SENSOR_FLAGS` (+56) and `VTP_SENSOR_INSTANCE` (+60) |
| address space | per-task | 1.6 (`VDSO_TASK_MINOR_VA_TOP`) | `VTP_USER_VA_TOP` `u64` at 752: one past the highest address the kernel maps for the task's Domain |

**Counter scale.** On every ISA the clock's ticks are
`ticks_base + ((counter - counter_base) * counter_mult) >> 32` of the counter
ring 3 reads (`rdtime`, `cntvct_el0`, `rdtsc`); a counter that is the clock has
the multiplier 2^32. `DOMAIN_UPTIME` is the clock where the multiplier is 0. Bit 0 of `flags` is then
clear too, so a program may look at either, before each read: x86_64 drops both, in one generation,
when it finds that the TSC does not keep time. The kernel may
change the scale while programs run, with the generation of the clock words odd,
so a reader takes the three words and the counter inside one generation
(`azos_abi::time::counter_ticks`, the one reader).

The RNG words sit outside the timer seqlock. The kernel publishes
the generation before the ready flag. Acquire-load the flags first, then the
generation. A reader that sees ready observes at least the first credited
generation. A process must rekey if its saved generation differs. Both words
are zero before the first generator update.

Layout 1.2 adds `page_size` in the padding after `rng_flags`; the page is
136 bytes there, 184 in 1.3 and 328 in 1.4 (`VDSO_DATA_END`). A program has no page size of its own: both native
runtimes read the word once at start (`azos_rt_core::page`, `libsys::page_size`)
and every length or address a program rounds uses it. A program stops at start
on a kernel whose layout is older than 1.2 or whose word is not a power of two
from 4 KiB to 64 KiB (`page_word_ok`).

`timebase_hz`, `hwcap2`, `layout_version` and `abi_version` are written once
during boot before the first user task. They, `flags`, `hwcap` and the counter scale
sit outside the seqlock. A bit of `hwcap` goes away when a CPU without the
extension comes online, and none is added. `uptime_ticks` and `uptime_ms` are refreshed by the
timer interrupt, so their granularity is the tick period.

**Seqlock.** A reader loops: load `seq`; if odd, retry; read the fields; load
`seq` again; if it changed, retry. The kernel increments `seq` to odd, stores
the fields, then increments it to even. Several harts may update; a writer
claims the right to write with a compare-and-exchange on `seq`.

**Exact time without a trap.** A program reads the hardware counter itself
(riscv64 `rdtime`, aarch64 `cntvct_el0`, x86_64 `rdtsc`), turns it into the
clock's ticks, `ticks_base + ((counter - counter_base) * mult) >> 32` (128-bit
product), and those into time with `timebase_hz`. `mult` is 2^32 where the
counter is the clock, and 0 where ring 3 has no counter and asks the kernel.
`azos_libsys::vdso_now_ns()` returns monotonic nanoseconds this way, and through the syscall where the page
says so (on aarch64 it looks at the multiplier alone); `azos_libsys::clock_now(ClockId)` adds the offset of `REAL`,
`TAI` or `BOOT`.

**Clock words.** `ClockWords` has its own seqlock generation, separate from
`seq` so that a rare time-source update never makes the per-tick update lose a
tick. The second block has another, which the kernel claims around every write of
either, so a reader of the rate reads both inside one generation of it. At
monotonic time `m`, `REAL = m + real + drift`, `TAI = m + tai + drift` and
`BOOT = m + boot` (saturating), where
`drift = floor((m - mono_base) * rate_ppb / 10^9)` and `rate_ppb` is clamped to
`CLOCK_RATE_PPB_MAX` (10000000) by the writer and by every reader. A time source
slews by publishing a new rate from the current instant, so REAL and TAI never
run backwards; only an explicit step moves them back, and it (or a change of
TAI-UTC) advances `step_gen`, so a program that holds a REAL deadline re-reads
it. A reader takes the counter before the words and never uses one older than
`mono_base`. A program that knows only the first block reads REAL as of
`mono_base`: off by the drift since, never by a step. All zero until a time source
sets them. On a target without 64-bit atomics (AzOS-micro, riscv32) each 64-bit
word is two `u32` halves, the low half first; the layout and the offsets are the
same.

**Hardware capabilities (`hwcap`).** The analogue of `AT_HWCAP`: what the CPU
implements and ring 3 may execute, detected at boot, never from build flags.
A bit is set only if the extension's Kconfig policy allows it, the CPU has it,
and, for an extension the OS must switch on for ring 3, the kernel did. Each
ISA numbers its own bits from 0 and the word means what the running ISA's
table says; a reader ignores bits it does not know. A reserved bit has its number
and its meaning, and always reads 0.

| Bit | aarch64 (`HWCAP_A64_*`) | riscv64 (`HWCAP_RV_*`) | x86_64 (`HWCAP_X86_*`) |
|---:|---|---|---|
| 0 | `CRC32` | `ZBB` | `SSE4_2` |
| 1 | `AES` | `ZBC` | `POPCNT` |
| 2 | `PMULL` | `V` | `AVX2` |
| 3 | `SHA2` | `ZKNH` | `BMI1` |
| 4 | `ATOMICS` | `PMU_CYCLES` | `BMI2` |
| 5 | `PAUTH` | `PMU_INSTR` | `FMA` |
| 6 | `BTI` | `FD` | `MOVBE` |
| 7 | `MTE` | `ZBA` | `AES` |
| 8 | `MTE_SYNC` | `ZBS` | `PCLMULQDQ` |
| 9 | `SVE` | `ZICOND` | `SHA_NI` |
| 10 | `PMU_CYCLES` | `ZFA` | `RDRAND` |
| 11 | `PMU_INSTR` | `ZFH` | `RDSEED` |
| 12 | | `ZCB` | `ADX` |
| 13 | | | `FSGSBASE` |
| 14 | | | `PKU` |
| 15 | | | `CET_IBT` |
| 16 | | | `CET_SHSTK` |
| 17 | | | `INVARIANT_TSC` |
| 18 | | `ZICBOZ` (reserved) | `PMU_CYCLES` |
| 19 | | `ZICBOM` (reserved) | `PMU_INSTR` |
| 20 | | `ZAWRS` | `PMU_FIXED` |
| 21 | | `ZACAS` | |
| 22 | | `ZTSO` | |

The `PMU_*` bits publish the cycle and retired-instruction counters to ring 3
(riscv64 `rdcycle`/`rdinstret` through `scounteren`, aarch64
`PMCCNTR_EL0`/`PMEVCNTR0_EL0` through `PMUSERENR_EL0.CR/ER`, read only, x86_64 `rdpmc` through
`CR4.PCE`): set only for a counter the boot probe found moving AND Kconfig
`PMU_USER` opened, so a program that checks the bit never traps. x86_64's
`PMU_FIXED` says which `rdpmc` index: set, Intel's fixed counters (`1 << 30`
instructions, `(1 << 30) | 1` cycles); clear, core counters 0 (cycles) and 1
(instructions). aarch64 instruction counters are 32 bits wide before PMUv3p5.

`HWCAP_A64_ALL`, `HWCAP_RV_ALL` and `HWCAP_X86_ALL` are the unions; compile-time
assertions check that every bit is a single bit and none repeats within an ISA.
`azos_libsys::vdso_hwcap()` and `vdso_hwcap2()` read the words.

### The per-task page

`DOMAIN_VDSO_MAP` maps a second page, per task, read-only, and returns its
address. Its layout is also ABI (`VTP_*` offsets in `azos_abi::vdso`; the kernel
asserts its struct against them with `offset_of!`):

| Offset | Type | Field |
|---:|---|---|
| 0 | u32 | `magic` (`VDSO_TASK_MAGIC`, `"VTSK"`) |
| 4 | u32 | layout version (`VDSO_TASK_VERSION`, 1.5) |
| 8 | u32 | seqlock (`VTP_SEQ`), odd while the kernel writes |
| 12 | u32 | owner TID |
| 16 | u64 | CPU time charged to the task, timebase ticks |
| 24 | u64 | voluntary context switches |
| 32 | u64 | preemptions by the timer |
| 40 | u32 | `ready_site` tag of the last dispatch |
| 44 | u32 | sensor mask: bit `i` set while slot `i` is bound |
| 48 | u64 | publications of the page |
| 56 | u64 | timebase counter at the last publication |
| 64 | 10 slots of 64 B | sensor slots (`VTP_SENSORS`, stride `VTP_SENSOR_STRIDE`) |
| 704 | u64 | `VTP_LAST_DECISION`: the receipt of the owner's last refusal answered with one ([Receipts](#receipts)), its Domain's own number (0: none); outside the seqlock |
| 712 | u32 | `VTP_SENSOR_COUNT`: one past the last slot bound (0: none); outside the seqlock |
| 744 | u64 | `VTP_DOMAIN_LABEL`: the label of the owner's Domain (0: none); outside the seqlock |
| 752 | u64 | `VTP_USER_VA_TOP`: one past the highest address the kernel maps for the owner's Domain, fixed for its life; outside the seqlock |

The words between, of minors 1.2 and 1.3, read 0 until their steps land.

**Identity.** The label tells one process from another in a log or a file name: every
thread of a process reads the same one, an exec keeps it, and none is given twice before
a reboot. It is not authority: no call and no op takes it, and a Domain is named
only by a handle. The owner TID is the key of a decision receipt, is reused, and is
not authority either. `std::process::id()` is the low 32 bits of the label.

**CPUs.** `azos_libsys::cpu_count()` and `online_cpus()` read the data page with no
system call. The kernel publishes the mask after every CPU that comes online or goes,
so a program that caches it is behind the next hotplug. It is the machine's, not
the `cpus` of the program's row. `std::thread::available_parallelism()` is the online
count, at most half of `GROUP_THREADS_MAX`.

A sensor slot: `seq` u32 (samples published), `len` u32, `stamp` u64 (timebase counter at
publication), `data` up to `VTP_SENSOR_DATA_MAX` (32) bytes at offset 16, and
`acq_ns` u64 at offset 48 (when the value was acquired on the vDSO clock; 0
unknown), `flags` u32 at 56 (the sample's `SENSOR_SAMPLE_FLAG_*`) and the sensor
instance u32 at 60. There are `VTP_SENSOR_SLOTS` (10) slots, for instances 0 to 9;
an instance past them is read by `Sensor::read` only. The timer interrupt copies the
newest sample of a bound sensor's stream. A slot lasts as long as the capability it was
bound with: the first publication after that capability is closed or revoked clears the
bit and the slot, and one with a deadline or a caveat binds nothing. A tick that finds
the sample the slot holds leaves it alone: `acq_ns` alone says how fresh a value is. A
revocation made while another is being swept reaches a slot at most one tick after its
own sweep. The
page's layout version (`VDSO_TASK`, 1.6) is the `u32` at `VTP_VERSION` (4); a
reader takes any minor of its major.

The page belongs to a thread: the kernel unmaps it when that thread ends, and a
forked child has none until it maps its own. `azos_libsys::vdso_task_map()` answers
the calling thread's `TaskPage`, whose `counters()`, `sensor()`, `last_decision()` and
`domain_label()` read it; the type stays in the thread that mapped it.

Source: `crates/core/abi/src/vdso.rs`, `crates/core/mm/src/vdso.rs`,
`crates/core/abi/src/time.rs` (`ClockWords`), `crates/core/libsys/src/lib.rs`.

## The version header

`SpawnReq`, `StartupBlock`, `MsgDesc` and the io_ring page start with one
8-byte header (`crates/core/abi/src/version.rs`): `major` u16 at 0, `minor`
u16 at 2, `size` u32 at 4 (the bytes the writer laid out, header included).
One function, `version::check(header, MAJOR, MIN_MINOR, MIN_SIZE)`, is every
reader's check:

- another `major` is refused (`VersionError::Major`): a field moved, changed
  meaning or went away;
- a `minor` below the reader's oldest (`*_MIN_MINOR`) is refused (`Minor`);
  fields are only ever added at the end, and each addition is a minor;
- a `size` below the fields of that oldest minor (`*_MIN_SIZE`) is refused
  (`Short`). For a fixed-size descriptor, a reader never copies more than
  its own struct. The kernel serves a `MsgDesc` of a later minor only when every
  byte past its own struct is zero, and answers `Invalid` otherwise: a call
  never runs without a field its writer set. A `MsgDesc` declares at most
  `MSG_MAX_SIZE` (1024) bytes. Spawn validates its counted tails against the
  declared size.

A writer fills the size of what it wrote. The constants of each surface sit
next to its struct:

<!-- abi-gen-slots: version-header -->
| Surface | Major | Minor | Size | Written by | Read by |
|---|---:|---:|---:|---|---|
| `SpawnReq` (`SPAWN_REQ_*`) | 3 | 2 | 72 + tails | the spawner | the kernel (`check_shape`) |
| `StartupBlock` (`STARTUP_*`) | 3 | 0 | 64 + tails | the kernel | `libsys`, `stdrt` (`StartupBlock::read`) |
| `MsgDesc` (`MSG_*`) | 1 | 4 | 320 | both | the kernel (`version_ok`), servers |
| io_ring page (`IO_RING_*`) | 1 | 9 | 3952 | the kernel, as one word at offset 0 | `libsys` (`Ring::adopt`) |

Spawn 3.2 sizes include the counted tails in `Header.size`. The
72-byte request prefix (64 bytes in minors 0 and 1, which have no `page_limit`) is followed by `nmoves * 32` bytes of `Move`,
`argv_bytes` of NUL-terminated arguments, and `pers_bytes` of opaque
compatibility data. The declared size must equal that sum. The native
caller sets `pers_bytes` to zero. The kernel applies its configured
`SPAWN_MOVES_MAX` and `SPAWN_ARGS_MAX` limits to moves and the sum of
argument and personality bytes respectively. The argument count is bounded
by `SPAWN_ARGS_MAX / 8`. A Linux startup counts both argv and envp pointers
against that bound. The caller's Domain pays for temporary request and layout
buffers until they are released. The kernel refuses another major.

Each `Move` has a 64-bit handle word, a role, shape, kind, 16-bit rights
mask, flags, zero pad, 64-bit absolute expiry ceiling and the 64-bit offset `at`
of a lent file where the child begins (`Invalid` for anything but a file). An explicit
rights mask must be nonzero and a subset of the held rights.
`MOVE_F_SAME_RIGHTS` preserves held rights regardless of the nonzero
mask; zero expiry inherits the parent's expiry. Otherwise the earlier
expiry wins.
The console entry carries no handle, rights or expiry. Endpoint entries
carry only `WRITE`, with `MOVE_F_OFFER` in `mflags` for optional delivery.
A directory and an endpoint are lent: the caller keeps its handle, and the child's
is a child of it, so a revoke of that handle ends this launch's loan alone. A file
moves, and stays the child of the directory it was opened through.
The words `ROLE_SCREEN` (6) and `ROLE_SOUND` (7) are reserved, and a spawn that
lends one is refused. `Role::Dir` carries a directory capability to the command's jail;
with `MOVE_F_DIR_CLASSES` in `mflags`, `perms` of its entry is the `DirRights` word, within the caller's grant.
Without the flag the entry is one of minor 0 and keeps its meaning: `READ` is to list and read, `WRITE` every change,
and the child cannot lend the directory on. A kernel of minor 0 refuses the flag, so it never takes a class for a wider right.

The 64-byte `StartupBlock` 3.0 (`KSB3`) names the vDSO base and three
counted tails in its own region. The roles come first (24 bytes each,
with a 64-bit handle, a flag byte, zero padding and, for a file, the byte `at`
where the child begins), then argv and the opaque
personality bytes. An empty tail has a null pointer. Startup roles use
the same configured move bound and are looked up by role word. A
nonempty role tail has no unused entries. Native startup carries no
ambient configuration.

A program reads the block of any later minor of major 3. It finds each tail by
its pointer, inside the size the header declares, so a longer prefix or a
further tail moves nothing it reads. What it does not know it skips or
refuses, as the writer marked it:

- a flag of bits 16 to 31 (`STARTUP_F_REQUIRED`) refuses the block, one of bits
  0 to 15 is ignored. Of the spawn flags the child sees `SPAWN_F_CONSOLE_IN`
  alone;
- a role entry with an unknown role, shape, flag or padding byte refuses the
  block when its flag byte (offset 11) has `ROLE_F_REQUIRED` (1), and is
  skipped otherwise.

A program that cannot read its block does not run: it ends with the exit code
`EXIT_STARTUP_REFUSED` (0x017a, `exit_note`). A zero address is no block, and
the program runs with no arguments and the console alone.

The oldest minor a reader takes is 0 for `SpawnReq`, `StartupBlock` and the
io_ring page, so each of those checks is two compares against constants (the
minor's is `>= 0` and folds away); for `MsgDesc` it is `MSG_MIN_MINOR` (3).

When the kernel writes a descriptor back (the answer of a call, an accepted
call, the reply words of `SYS_INVOKE`'s descriptor form), it writes no more
than the size its writer declared in the header, and never more than its own
struct (`MsgDesc::write_back_len`). An accept reads the server's header first:
a buffer of another major, or shorter than the descriptor, is `Invalid` and
nothing is written.

**What an accept takes.** The header and `n_caps`, the most capabilities the
server takes with the message. Every other byte is 0, those of a later minor
included, or the accept is `Invalid` and takes no call: a server that wrote a
deadline or an endpoint there would otherwise run without it. The input of an
accept grows only by a flag of `a1`, never by a field of the descriptor.
`libsys::ipc::accept_msg` clears the descriptor before each accept.

## ABI version

`ABI` (`crates/core/abi/src/lib.rs`) is the version of the native ABI: the
syscall table, the `SYS_INVOKE` ops, the handle format and the shared
definitions without a version of their own. The current version is 1.9.
`ABI_VERSION` encodes it as 0x90001, with the major in bits 0..16 and the
minor in bits 16..32. The statuses have their own `STATUS_VERSION`, and each of the four
structs its header. A program and a kernel compare it at two places, by one
rule (`Version::serves`): the kernel serves a program of its own major and a
minor no newer than its own.

- **The loader.** `libsys` and `stdrt` embed an ELF note `.note.azos.abi`
  (name `AZOS`, type `ABI_NOTE_TYPE` = 2, `ABI_VERSION` as a 4-byte
  descriptor). The kernel's ELF loader refuses, by name
  (`elf_bounds::AbiRefusal`, logged with the kernel's version): an image of
  another major (`Major`), of a newer minor (`Newer`), one built before the
  freeze, whose note has type `ABI_NOTE_TYPE_PRE_V1` = 1 whatever number it
  names (`PreFreeze`), and an `AZOS` note of either type whose descriptor is
  not 4 bytes (`Malformed`). `SYS_SPAWN_EX` answers `AbiVersion` (14,
  `SpawnError::Abi`), and so does an exec. An image with no
  note (a Linux program, a hand-assembled test) is not refused.
  The image's `e_flags` are checked first (`elf_bounds::isa_served`): a bit
  outside the ones the machine gives ring 3 (`ArchPlatform::user_elf_flags`)
  refuses it, with `IsaFeature` (53, `SpawnError::Isa`). On riscv64 those are
  compressed code, the double-float calling convention where every hart has F
  and D, and TSO where every hart has Ztso; single and quad float, RVE and
  undefined bits are refused. The aarch64 and x86_64 psABIs define none. Linux
  images take the same check.
- **The vDSO.** The kernel writes `ABI_VERSION` at `VDSO_ABI_VERSION_OFFSET`
  (84); `azos_libsys::abi_matches()` asks it to serve the version the program
  was built against.

A package's `abi` (`crates/core/pkg`) is the same word, admitted by the same
rule.

The vDSO page has its own layout version (`VDSO_LAYOUT`, 1.4), separate from
`ABI`.

Source: `crates/core/abi/src/lib.rs`, `crates/core/abi/src/version.rs`,
`crates/core/abi/src/vdso.rs`, `crates/core/image/src/elf_bounds.rs`.

## The v1 freeze

Every ABI surface carries a `major.minor` version (the table below;
`version::ABI_V1` is 1.0) and a status in `tools/lint/abi_snapshot.tsv`:
`frozen`, `provisional` or `report`. The errors, `SpawnReq` and `StartupBlock`,
`MsgDesc`, the shared types and the record region are
frozen, and so are the numbers of `cap` they hold: the rights, the caveat kinds, the
capability kinds and the assigned and retired types. A `provisional` surface is one whose shape
is not final (the syscall table, the ops, handles, the vDSO pages, the I/O ring, the node RPC frame): the lint
prints its differences like `report` and it freezes after them. The version of a
surface that is not `frozen` is what a reader checks before it reads, and no promise that the shape
stays: until the status says `frozen`, any of it may change. A frozen surface only grows by adding: a new
number, op, field at the end, variant, record kind or key, with the surface's
minor raised in the same change. Nothing that is there is renumbered, moved,
changes meaning or goes away; such a change is a new major, which a reader
refuses. A frozen surface takes a new major only for a security fix, and the
table keeps its reason (`@break`). The node RPC frame, frozen at 2.2, was opened again once before any
release for users, by a decision of the project owner: `tools/lint/abi_thaws.tsv` records each such
reopening in one line, with both versions, the date and the reason, and the lint refuses any other. The frame stays
provisional until it carries the owner's epoch, the instance number, the schema and the machine's security level, and a
test across two machines of different processors has refused every stale order. The smallest size a reader takes
(`SPAWN_REQ_MIN_SIZE`, `STARTUP_MIN_SIZE`, `MSG_MIN_SIZE`) is that of the oldest
minor it takes and stays when a field is added at the end. `SpawnReq` and
`StartupBlock` have tails after their fields: a reader takes the fields of the
minor the header declares and reads a later field as zero. An element of an
array (`CapDesc`, `Move`, `RoleEntry`) never grows. No layout holds an inline array sized by a policy limit: the length
travels in the layout and the limit is policy. The snapshot lint refuses a new
such field; the existing ones are listed in `ARRAY_BOUNDS` until their layouts
carry the length.

The riscv32 register binding ([64-bit values on a 32-bit
ISA](#64-bit-values-on-a-32-bit-isa)) is outside version 1.0.

Some facts of a surface that freezes stay provisional: the methods `Node.read`, `Node.write`,
`Node.seek` and `Dir.readdir` of a file system served in ring 3 (with `IO_MAX_BYTES` and
`READDIR_NAME_BYTES`), which still go by a cursor and one name at a time where the ops `NODE_READ`,
`NODE_WRITE` and `NODE_READDIR` do not, the form in which a spawn carries its arguments
(`argc`, `argv_bytes` and `argv` of `SpawnReq` and `StartupBlock`), and the extent of
the vDSO page (`VDSO_DATA_END`), which each step of the layout series moves. `NODE_SEEK` and the
place `FILE_CURSOR` serve a Linux layer and are no part of the native promise. A native
program that names the cursor, as one built when no other place was served
does, is refused (`Unsupported`) and never reads or writes somewhere else. The arguments may
move to a read-only memory object. The lint prints a change to these facts and
refuses none; a fact freezes when `PROVISIONAL_FACTS` in
`tools/lint/abi_snapshot.py` drops it. The type `SOCKET` and its ops are
provisional too, until the role classes of `Net` replace them, and so are the class `SERVE` of an
endpoint and its ops `ENDPOINT_JOIN` and `ENDPOINT_LEAVE`: a group of tasks that serve one endpoint is
off unless Kconfig `IPC_GROUP_MAX` is above 1.

The record of a file (`azos_abi::fs::Stat`, `STAT_BYTES` and the `STAT_OFF_*`
offsets) is provisional with the op that writes it (`NODE_STATAT`, IDL
`Dir.statat`). It gives its times in seconds, which cannot tell two writes of the
same second apart, and it has no length, so nothing can be added to it. It will
give them in nanoseconds and carry its length, so that it grows at the end. A
program built for the record in seconds must be rebuilt then. A filesystem that
keeps no time of last access may answer the time of the last change in its place.

One scheme serves every surface: `major` and `minor` (`version::Version`, or
the first four bytes of `version::Header`). A data reader takes any minor of
its major and skips what it does not know (`Version::reads`, `version::check`
with the struct's size); a provider serves a consumer of its major and a
minor no newer than its own (`Version::serves`). A format whose wire carries
the major alone keeps a `*_MINOR` constant beside it: the additions since the
major.

<!-- abi-gen-slots: freeze -->
| Surface | Version | Where |
|---|---|---|
| syscall table, `SYS_INVOKE` ops | `ABI` 1.9, provisional | `abi::syscall_nr`, `abi::invoke` |
| shared types | `ABI` 1.9, frozen | `abi::{time, trace, rt_levels, version, fs, mem, mobility, budget, keys_ops, permit}` |
| `cap` (register-wide handle word, non-negative return) | `ABI` 1.9, provisional; its rights, caveat kinds, kinds and types frozen | `abi::cap` |
| errors | `STATUS_VERSION` 1.9, frozen | `abi::error`, `abi::exit_note` |
| `SpawnReq`, `StartupBlock` | 3.2, 3.0, frozen | `abi::ushell` |
| `SpawnReq` and `StartupBlock` arguments (`argc`, `argv_bytes`, `argv`) | provisional | `abi::ushell` |
| the ring-3 file system methods `Node.read`, `Node.write`, `Node.seek`, `Dir.readdir` | provisional | `azos_devif::fs` |
| `NODE_SEEK`, `fs::FILE_CURSOR` | foreign ABI, no promise | `abi::invoke`, `abi::fs` |
| `ENDPOINT_JOIN`, `ENDPOINT_LEAVE`, `CLASS_SERVE` | provisional | `abi::invoke` |
| `SOCKET`, `DOMAIN_SOCKET`, `DOMAIN_NET_GETIP`, the socket ops of `Node` | provisional | `abi::cap`, `abi::invoke` |
| file record `Stat`, `NODE_STATAT` | provisional | `abi::fs`, `abi::invoke`, `abi::syscall_nr` |
| io_ring page | 1.9, provisional | `abi::io_ring` |
| `MsgDesc` | 1.4, frozen | `abi::ipc_msg` |
| vDSO page, per-task page | `VDSO_LAYOUT` 1.4, `VDSO_TASK` 1.6, provisional | `abi::vdso` |
| ELF note | type 2, the `ABI` word | `abi` |
| IDL interfaces | each its `level` (the minor of its methods) | `#[azos_interface]` |
| record region | 2.1, frozen | `azos_rings::region::record` (which rings an image has, and their sizes, are its configuration: a reader takes them from the region's header) |
| security log | 1.0 (the `v1` line tag and the hash-chain tag carry it) | `azos_seclog` |
| decision records, full and compact | 1.1, 1.1 | `azos_decision::prov` |
| node RPC frame | 2.3, provisional | `userspace/lib/rpc` |
| e-stop frame | 1.0 | `azos_actuation::estop_ingress` |
| package syscall and invoke ceiling | `ABI` 1.9, provisional | `abi::package` |
| package metadata canonical grammar | 1.5 | `azos_pkg::meta` |
| package container, index, index body | 1.1, 1.0, 1.0 | `azos_pkg` |
| OTA header, delta | 1.0, 1.0 | `azos_ota` |
| `CAPS.TOML` | 1.38 (`format = "major.minor"`) | `azos_topology::parser` |
| `CONFIG.SIG` sidecar | 1.0 | `azos_topology::verify` |
| extension contract | `API_LEVEL` 1, `API_MINOR` 1 | `azos_ext_api` |
| monitor ABI | 1.0 | `azos_hyp_api` |
| audit contract | 1.0 | `userspace/lib/audit` |

The version, size and layout numbers of this table, of the handle word layouts and of the version header
table, and every constant this document quotes with its value, are checked against the sources by
`tools/build/gen_abi_tables.py`; `--write` rewrites them.

Topology (S26) and package (S27) key and section names are reservations on
`report` surfaces. Their canonical form is versioned and unknown declarations
are refused. See [topology](topology.md) and [packages](packages.md) for the
reserved vocabulary, device-tree posture and package authority rules. Their
freeze follows the landing of the last consumer.

`tools/lint/abi_snapshot.py` holds the rule. It reads every surface's facts
from the sources (numbers, op words, struct fields and their order, sizes,
tags, interface methods) and compares them with `tools/lint/abi_snapshot.tsv`.
It compares them with the table of the merge base too, so a frozen fact
changed in the sources and in the table together is refused.
On a frozen surface it refuses a removal, a change, another major, a lower
minor and an addition with no minor raised, and asks for `--write` on an
addition with its minor raised.

The same lint checks the number spaces on every run, frozen or not. A space
is the numbers one field holds: capability kinds and types, memobj kinds and
attribute bits, port event types, caveat kinds (one table, declared once and
imported by the kernel and the wire), the vDSO flag and capability words, the
io_ring and message flag words, and the named minors of each versioned layout.
No two names share a number, no two flags share a bit, every number fits its
field, the word of a creation call and the fields of a handle word have no
overlap (a handle word no gap either), the named minors of a layout run from
1 and the version says the last, and a space that is nine tenths full is reported. Every struct of a versioned page
(the vDSO data and per-task pages, the clock words, the io_ring page and
its entries) asserts the offset of each field and its size, and the fields
must not overlap in order, so a field grown in place fails the lint.

The records of `DOMAIN_TASKINFO` and `NODE_STATFS` carry no version: they grow
at the end only. A kernel with a longer record accepts every buffer from the
1.0 size (48 bytes) up, writes what fits and returns how much, so a program
never has to know the kernel's size.

A value a kernel does not have answers `Unsupported` in every selector space:
an unassigned syscall number, a `SYS_INVOKE` op of the handle's kind, a
`SYS_CAP_INFO` query, a futex operation, an io_ring opcode, a `SYS_SCHEDCTL`
class, a `PORT_BIND` source. A program built
against a newer minor tells it from a malformed call (`Invalid`).

The definitions a device class or a foreign program needs are surfaces of their
own (`abi_power`, `abi_sensor`, `abi_net`, `nicq`), so that `abi_types` freezes
without them, and each freezes after the last program that uses it. How the
kernel packs a slot of its capability table (`cap::slot_word`, `cap_internal`
here) is no part of the ABI: a program sees the handle word alone. What serves
the Linux personality alone (`abi_foreign`, and the facts of the syscall and
invoke surfaces that `FOREIGN_FACTS` in `tools/lint/abi_snapshot.py` lists) is no
part of the native promise and never freezes.

Two tracked surfaces are never frozen. `libsys`'s Rust signatures are the
source library a program links; its binary contract with the kernel is the
syscall, vDSO and note surfaces. The Kconfig symbol names choose what
a build contains; a running program sees a build's choices only through the
ABI surfaces (an op that answers `Unsupported`, the vDSO's capability
words, what `SYS_CAP_INFO` finds), never a symbol's name. Both are reported,
not refused.

## User addresses

No address the kernel gives a native program has a bit at or above
`USER_VA_BITS` (47) set, on any ISA, so a program may keep its own data in the
top bits of a pointer it holds. An image that takes wider addresses says so with
an ELF note (name `AZOS`, type `WIDE_VA_NOTE_TYPE`, no descriptor). The note is
optional: the image gets addresses past bit 46 only when its topology row says
`wide_va = true` too and the machine and the build have them (Kconfig
`X86_USER_HIGH_AREA`, five-level paging); otherwise it runs with 47 bits. A program
reads its own ceiling at `VTP_USER_VA_TOP` of its per-task page
(`azos_libsys::task_page::TaskPage::user_va_top`).

## Native process start

The seeded entry contract for a fresh native image uses two register words.

| RISC-V | AArch64 | x86-64 | Value |
|---|---|---|---|
| `a1` | `x1` | `rsi` | User address of the `StartupBlock`, or zero when absent. |
| `a2` | `x2` | `rdx` | Tagged user address of the per-process seed slot, or zero when absent. |

The slot holds `START_SEED_BYTES` (16) writable bytes at the top of the
initial stack, on a 16-byte boundary at or above the entry stack pointer.
Bit 0 (`START_SEED_STRONG`) is set only if the kernel pool was seeded at
the draw. A weak draw is unsuitable for secrets. The process clears bit 0
to recover the address, copies the bytes, and wipes the slot. Receiving
these bytes requires no Entropy capability.

The native libsys entry saves the seed with the vDSO generation it observed.
`rand::fill` requires strong bytes, while `rand::fill_any` reports whether
its draw was strong. A changed generation invalidates even an unused startup
seed. A rekey looks up the process's held Entropy endpoint and requests a
fresh key only when the ready bit is set. A steady generation needs no IPC.
If the generation changes during expansion, libsys clears the output and
returns `Busy` for the caller to retry.

Native spawn and exec each draw a fresh seed before publishing the image.
A failed copy refuses the image. Native thread creation has its own register
contract. Linux images receive their 16 startup bytes through the
`AT_RANDOM` auxiliary vector entry. Each Linux spawn or exec draws those
bytes from the kernel RNG. A missing source refuses the image under every
posture. An unseeded draw refuses it when `ENTROPY_UNSEEDED_FAIL_CLOSED`
is enabled. In either case the in-kernel Linux `execve` returns `EAGAIN`
and the caller keeps its current image.

## Once-only effect permit and the rooms kept for the agent line

A permit lets one approved physical or external effect run exactly once
([effects.md](effects.md)). It is room only: no kernel mints or consumes one, and
every reader refuses what it does not serve.

| Word | Width and place | Rule |
|---|---|---|
| permit id | `u32`, little-endian, bytes 16..20 of an effect record's 20-byte payload (`azos_abi::permit::PERMIT_RECORD_OFFSET`) | 0 is no permit and the only value written or accepted; any other value is refused by `permit_check`, never skipped |
| intent hash | 32 bytes, SHA-256 (`INTENT_HASH_BYTES`), held by the permit | a second flight-recorder record of kind `INTENT_RECORD_KIND` (0x09, no writer) carries the id and the first 16 bytes, so the two pair by the id |
| version | the flight-recorder file version, 2 today | an effect record that carries an id belongs to version `EFFECT_RECORD_RESERVED_PERMIT` (3) or later; it takes a `_MINOR_` name when a kernel writes one |

A reader of a newer file that does not serve permits therefore refuses the record
instead of reading the effect as one nothing approved. A permit is bound to the
intent, so a second use of the id, or a use for another intent, is the refusal
the feature will define; this reservation fixes only the words above.

**IDL per-parameter label policy.** The name `#[label(..)]` on a parameter of an
`azos_interface` method is reserved for it. The macro refuses every parameter
attribute now, so a policy written on a parameter is never silently dropped
before labels are evaluated; a policy can only tighten what the interface already
refuses.

**Not reserved, because adding them later breaks nothing.**

- *The sealed read-only mapping right and the device-map right* are rights of one
  kind, so each is an operation class of its kind (see the rights rule in the
  allocation table). A class takes the next unassigned number of its kind, and a
  capability with no `OP_MASK` reaches none of the per-kind classes, so no
  capability that exists gains it.
- *The accelerator fields* (a non-preemptible quantum, a read-only IOMMU mapping,
  a cost hook, a scrub) have no frozen layout to enter. The job slot refuses a
  non-zero `flags` word, a non-zero eighth word and a completion word past the
  fourth, and the contract of `azos_accel` is not an ABI layout. A field takes a
  flag bit or an added word, and an older reader refuses it.

## Places kept

What follows has its place on a surface that is frozen or about to be, and no kernel serves it. The places are the same in
every build. A program that sets one is refused, so it never runs without what it asked for; an answer that carries one is 0,
which means "not told" and never "no". The constants are in `azos_abi::reserved` until they are served; then each moves to its
surface, whose minor rises.

| For | Place | Today |
|---|---|---|
| how far an effect got | bits 3 to 5 of `flags` in a reply (`MSG_OUTCOME_MASK`): 0 uncertain, 1 authorised, 2 sent, 3 confirmed, 4 held for a person, 5 held and let go, 6 held and dropped | `Invalid`; a reply without it is uncertain |
| which action an effect belongs to, and what became of it | flight-recorder record kinds 0x0A and 0x0B, below | no writer; the permit id that names them is refused |
| data that does not leave this machine | `LABEL_WIDE_STAYS`, bit 32 of `label_wide` | `Invalid` |
| a launch that can receive no new way out | `SPAWN_F_CLOSED` (64); topology key `closed` | `Invalid`; the file is refused (`Reserved`) |
| a launch whose writes and effects are held | `SPAWN_F_REHEARSE` (128); topology key `rehearse`; IDL attribute `#[dry(..)]` | `Invalid`; the file is refused; the interface does not build |
| how long a revoke waits, and its receipt | `a1` of `SYS_CAP_REVOKE`, a `MONO` deadline; its result register `a2` | `Invalid`; 0 |
| a revoke that another machine has not confirmed | `CAP_REVOKE_REMOTE`, bit 1 of the result register `a1` | 0; a reader takes any value but 0 as not ended |
| why a shared ring was closed | the ring's closed word: 2 the link was cut, 3 taken back, 4 its time ran out | 0 open, 1 closed; a reader takes any value but 0 as closed |
| the longest a row takes to stop | topology key `stop_bound_ms` | the file is refused |
| where a server lives | bits 25 to 27 of the answer of `CAP_INFO_QUERY`: 1 inside the kernel, 2 in a program, 3 in another machine (a proxy endpoint, never 2), 4 in a virtual machine; key `place` of a grant to demand it. A handle that is no endpoint (a file, a socket) answers 0 there, which never means "here" | 0; the file is refused |
| the runtime library's own port sources | bit 63 of a port key (`PORT_KEY_LIBRARY`) | the kernel takes any key; libsys answers `Denied` to a program's bind or unbind of one |
| budgets of storage traffic and of bytes that leave | budget kinds 8 and 9 | no kind |
| a budget that is an amount for each second | bit 7 of the kind byte (`BUDGET_RATE`); the kind has the seven below it. Without the bit the amount is a total | no kind |
| secrets of one user and one signed program | ops 21 to 23 of `keys` (`secret_op`): save, use, forget; an inode kind of [azvol](storage.md) | `BadOp`; the volume is refused |
| a copy of a volume its holder cannot read; undoing what one program did | classes `SEND_SEALED` (13) and `UNDO` (14) of `Node` | no op has them: `Unsupported` |

The two record kinds carry a 20-byte payload, little-endian, and start with the permit id of the effect. That id must be zero in
an effect record, so nothing refers to one of them.

| Kind | Bytes | Field |
|---|---|---|
| 0x0A (`ACTION_RECORD_KIND`) | 4..20 | the action's id: 16 bytes drawn at random where the action starts, so that two machines never give the same one |
| 0x0B (`STEP_RECORD_KIND`) | 4..8 | the permit whose effect must have happened first, 0 none |
| | 8 | who allowed it (`approver`): 1 a person at the trusted surface, 2 a witness device, 3 a standing rule, 4 a second owner |
| | 9 | the kind of service it left by (`counter_kind`): 1 message, 2 fetch, 3 pay, 4 put, 5 log in |
| | 10 | what the action is (`action_kind`): 1 update, 2 driver, 3 helper, 4 agent |
| | 11 | the outcome, as in `flags`, in the low three bits; the rest 0 |
| | 12..20 | energy charged to the action, in millijoules; 0 not measured |

In each list 0 is "not told".

A revoke answers that the capability is withdrawn, and in `a1` whether every access under it has ended: only 0 says so. It says nothing of memory
another program still holds: a memory query tells that to who pays for it.

**No place is kept, because adding them later breaks nothing**, for a new op, a status, a caveat kind, a decision rule or a field at
the end of `MsgDesc` or `SpawnReq`: an older kernel refuses each by its number or its size. A new part of a compact decision record is refused by its number too, when it is 8 or above. That covers a right to move that
lapses, a forgotten file (its record has a number, `reserved_rule::FORGOTTEN`) and a lent folder that is a branch (an op that
answers a folder handle).

## Other shared definitions

A Domain's owner (`owner_root`, what `keys.login` answers) is an **opaque, stable account id**, a `u64` compared for equality only:
0 for the system. It is never a row position, never reused, and carries no meaning a program
may compute. A program compares it for equality and nothing else.

The rest of `azos_abi` holds layouts and selectors that one subsystem and its
ring-3 users share:

| Module | What it defines |
|---|---|
| `ushell` | The `SYS_SPAWN_EX` request (`SpawnReq` 3.2, 72-byte prefix and counted tails), the `StartupBlock` 3.0 (64-byte prefix, `KSB3` and counted tails) received in `a1`, and the flag values of `LOG_CONSOLE_WAIT` and `SYS_STOP` (`KILL_*`, `StopReason`). |
| `io_ring` | The io_ring page as ring 3 sees it: the version header at 0, offsets, ring sizes, opcodes and flags; the kernel's `IoRing` asserts its layout against them. |
| `version` | The version header of the four structs that cross the boundary whole, and `check`. |
| `foreign` | `ForeignFrame`, its alignment and red zone, the user flags mask, and the window the ring-3 runtime is mapped in (`RUNTIME_BASE`..`RUNTIME_LIMIT`, above the vDSO). |
| `exit_note` | How a task ended (`ExitNote`, one 32-bit word: `Exited(code)` · `Stopped { forced, reason }` · `Faulted(kind)` · `Breach { kind, what }` · `Limit(what)`), the word `DOMAIN_WAIT`'s status, the death notice's `source_id` and the exit record carry; `Exited(0)` is 0. The Linux faces of a note (`128 + n`, the `wait4` status) are `azos_linux_abi::exit_status`'s. |
| `trace` | The tracer's event classes and event ids, used with the `LOG_TRACE_*` ops. |
| `families` | The operation selectors of the kernel-served `flight`, `behavior`, `config` and `ota` interfaces. |
| `power` | The limits and policy words of the `Power` interface. |
| `rt_levels` | The cross-level admission rule for EDF + CBS reservations, shared by the topology's boot check and the scheduler. |
| `sensor_sample` | The acquisition stamp and flags of a sensor sample, and the numbers of the quantities a channel measures. |

Source: `crates/core/abi/src/lib.rs` and the module files beside it.

### Fault details

`ExitNote::Faulted` carries kind 2 in bits 28..32 and a `FaultKind` detail
in bits 16..27. The forced bit and the low 16 bits are zero. The detail
fits in a byte. `FaultKind` is a flat `repr(u8)` enum with `Access` (1),
`Instruction` (2), `Debug` (3), `Alignment` (4), `Kernel` (5) and the kinds
of this table.

| Raw detail | `fault_class(detail)` | Kinds |
|---|---|---|
| 1..63 | `Program` | the five above, `Arithmetic` 6 |
| 64..127 | `Integrity` | `LandingPad` 64, `ShadowStack` 65, `PointerAuth` 66, `TagCheck` 67 |
| 128..191 | `Hardware` | `HardwareError` 128 |
| 0, 192..255 | `Reserved` | Rejected for emission |

A kind means the same on every ISA; a CPU without the check never reports it
(`PointerAuth` and `TagCheck` are aarch64's, `Arithmetic` is x86_64's). An
unnamed detail decodes as `ExitNote::Other(word)`, preserving the entire
word. A reader can inspect the class of a raw detail byte without recognizing
its kind. Linux signal numbers are translated at the compatibility boundary.
