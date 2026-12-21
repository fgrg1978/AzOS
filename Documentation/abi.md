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

### Register contract

For every native syscall, on return ring 3 may rely on these holding what it
left in them:

- the callee-saved registers of the platform calling convention (riscv64
  `s0`..`s11`; aarch64 `x19`..`x29`, the low halves of `v8`..`v15` and `x18`;
  x86_64 `rbx, rbp, r12`..`r15`);
- the stack and thread pointers (riscv64 `sp, gp, tp`; aarch64 `sp` and
  `TPIDR_EL0`; x86_64 `rsp` and the FS/GS bases);
- the link register (riscv64 `ra`, aarch64 `x30`);
- the call's documented outputs. An extra output register the call does not
  write comes back as the caller passed it.

Everything else is clobbered: riscv64 `t0`..`t6` and `a7`; aarch64
`x7`..`x17`; x86_64 `rcx` and `r11` (which `syscall` itself defines as the
return address and the flags). A ring-3 stub declares them clobbered.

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
general-purpose register zero except its stack pointer (and, on x86_64,
`rcx` and `r11` as `sysret` defines them).

Source: `crates/core/abi/src/syscall_nr.rs` (module documentation, `REG_*`
constants), `crates/core/ipc/Kconfig.ipc` (`SYSCALL_LEAN_ENTRY`).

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
| 1 | `SYS_CAP_INFO` | handles | A | Query what the caller holds without using it: `CAP_INFO_LOOKUP` (find a handle by type and resource), `CAP_INFO_QUERY` (type, rights, badge, expiry of a handle), `CAP_INFO_ENDPOINT` (the handle on the endpoint named `endpoint.<name>` holding the rights asked for and none of those refused; `NotFound` no such grant in the caller's row, `CapStale` granted and not held), `CAP_INFO_LAUNCH` (the caller's `Cap<Launch>` on a target named by its image name or `pkg.` and a package id; `NotFound` none held). |
| 2 | `SYS_CAP_CLOSE` | handles | A | Delete a handle and release what it names, by type. Only the caller's own slot goes: copies made from it stay alive (`SYS_CAP_REVOKE` takes them back). A second close is `CapStale`. |
| 3 | `SYS_CAP_DERIVE` | handles | A | From an endpoint handle with `DUP`: mint a child with a subset of the rights, a non-zero badge and an expiry. A kernel-hosted endpoint refuses. |
| 4 | `SYS_CAP_REVOKE` | handles | A | Revoke everything derived from a handle and keep it; returns the replacement handle (the old value is stale). It returns after the sweep that frees the subtree has run every hook it owes. When another hart's sweep has not finished them the revoke stands and the answer is the replacement handle with `CAP_REVOKE_PENDING` (bit 32) set; libsys installs the replacement either way and reports `Revoked::Pending`. |
| 5 | `SYS_SPAWN_EX` | domain | A | Start the bytes at a path (`a2`) under the profile and topology row bound to their digest, by the `Cap<Launch>` handle in `a0` (`EXEC`; found with `CAP_INFO_LAUNCH`): a word that is no such handle is `CapStale`, `CapKind` or `CapPerms`, and the grant must be on the image or on the signed package that carries it; the answer is one `exec-grant` decision record. AzOS-micro starts the row the grant names (`a1 = a2 = 0`). Optional `SpawnReq` block (`crates/core/abi/src/ushell.rs`): argv, environment, working directory, a move list of up to 8 entries (file handles, a pipe's region, the console, or a badged endpoint call capability moved with the call right alone into a row whose `receives` names the endpoint: `Move::kind`: `MOVE_KIND_HANDLE` 0, `MOVE_KIND_ENDPOINT` 1), and the flags `SPAWN_F_DIE_WITH_PARENT`, `SPAWN_F_CONSOLE_IN` (lend console input to a Linux child) and `SPAWN_F_USER` (the child is a logged-in user's session; spends the caller's login grant). The block is in/out (`SpawnReq` 1.0): the kernel writes a `ty::DOMAIN` handle to the child's Domain (`READ \| WRITE`) into `SpawnReq::domain_cap` before the child runs, so the block must be writable memory (`Fault` otherwise, nothing created). Returns the child's TID. |
| 6 | `SYS_THREAD_CREATE` | domain | A | New thread of the calling process: entry, stack top, argument, clear-tid word address, thread pointer (0 starts the thread with a zero one, on every ISA). Returns its `Cap<Thread>` (no number names a thread; `TableFull` and the thread is not started when no slot is free). At most `GROUP_THREADS_MAX` (16) threads per process and `GROUPS_MAX` (8) multi-thread processes. |
| 7 | `SYS_THREAD_EXIT` | domain | A | End only the calling thread. Does not return. |
| 8 | `SYS_EXIT` | domain | A | End the whole process with the code in `a0`, masked to 16 bits: its exit note is `Exited(a0 & 0xffff)` (`exit_note`). Does not return. |
| 9 | `SYS_STOP` | domain | A | Ask every task of a Domain to stop (`KILL_REQUEST`) or force it (`KILL_FORCE`), for a reason (`a2`, a `StopReason` word: a reason of the native table `OPERATOR 1` `SUPERVISOR 2` `SHUTDOWN 3` `PARENT_ENDED 4` `DEADLINE 5` `RESOURCE 6` `TEST 7` in bits 0..16, the caller's tag in bits 16..24; any other word is `Invalid`) that goes into each target's stop record; `a0` is the `ty::DOMAIN` handle (`WRITE`) a spawn with `SPAWN_F_DOMAIN_CAP` returned, and `KILL_SUBTREE` takes the Domains beneath it too. The handle is the authority; no ancestry is asked. Every build that spawns has it. |
| 10 | `SYS_GETPID` | domain | A | The caller's process id. Answered before the dispatch table. |
| 11 | `SYS_YIELD` | time, sched | B | Give the hart to another ready task of the same or higher priority. Answered before the dispatch table. |
| 12 | `SYS_SLEEP_UNTIL` | time, sched | B | Block until an absolute deadline in nanoseconds (or, with `SLEEP_RELATIVE` in `a1`, for a duration). Returns 0 after blocking, 1 if the deadline had already passed. |
| 13 | `SYS_SCHEDCTL` | time, sched | A | Set class (`SCHEDCTL_CLASS_DL`, `_RT`, `_FAIR`), priority and deadline reservation; or, with `SCHEDCTL_HINT_QOS`, a QoS hint (`QOS_DEFAULT`, `QOS_LATENCY`, `QOS_THROUGHPUT`, `QOS_BACKGROUND`). `a0` the target: 0 for the caller, or a `Cap<Thread>` / `Cap<Domain>` with `WRITE` (a `Cap<Domain>`, or a `Cap<Thread>` that names another task than the caller, is `Refused`; another handle kind is `CapKind`; no task id). RT declares a budget (`a3`, µs) and a period (`a4`, µs, deadline = period) and DL a reservation the same way; RT and DL, and a Fair priority more favoured than the caller's base priority, need a `time` endpoint capability with `WRITE`; a needed warrant word wider than 32 bits is `Invalid`. |
| 14 | `SYS_MO_CREATE` | memory | A | Create a memory object of `a0` pages and mint a `Cap<Shm>`. `a1` is the creation word (access mode, kind, attributes, clone). |
| 15 | `SYS_MO_MAP` | memory | A | Map a `Cap<Shm>` (or, with handle 0, anonymous memory) into the caller; or change the protection of a mapping (`SHM_MAP_OP_PROTECT`). Returns the address. |
| 16 | `SYS_MO_UNMAP` | memory | A | Unmap a region and give back the caller's references (the capability is revoked), or unmap an anonymous range. |
| 17 | `SYS_IPC_REPLY_ACCEPT` | IPC | B | Reply (register form) to the exchange in hand and accept the next request in one trap. |
| 18 | `SYS_FOREIGN_ENTRY` | foreign ABI | A | Register (or with 0 withdraw) the ring-3 runtime's trap entry for reflected traps. |
| 19 | `SYS_FOREIGN_RESUME` | foreign ABI | A | Restore a full register frame (`ForeignFrame`) and return to user mode in foreign mode. |
| 20 | `SYS_INVOKE` | generic | A | Any operation on a handle: [SYS_INVOKE](#sys_invoke). |
| 21 | `SYS_IPC_CALL` | IPC | B | Call on a `Cap<Endpoint>`: four words in registers (`a1 = 0`), or a `MsgDesc` with inline words, capability entries, deadline and label. |
| 22 | `SYS_IPC_ACCEPT` | IPC | B | A server takes the next request on an endpoint it serves, into registers (`a0 = 0`) or a `MsgDesc`. |
| 23 | `SYS_IPC_REPLY` | IPC | B | Answer an exchange in hand, with four words in registers (`a1 = 0`) or a `MsgDesc`. |
| 24 | `SYS_IPC_REPLY_DELEGATE` | IPC | B | Move the reply warrant of an accepted call to another thread of the same process, named by its `Cap<Thread>`. |
| 25 | `SYS_RING_SETUP` | IPC | A | Allocate an io_ring page and mint a `Cap<IoRing>`; the page address is written to `*a0`. |
| 26 | `SYS_RING_ENTER` | IPC | B | Process the pending submission entries of an io_ring. |
| 27 | `SYS_PORT_WAIT` | IPC | B | Wait on an event port with an absolute deadline; writes a 16-byte event. |
| 28 | `SYS_FUTEX_WAIT` | futex | B | Block while a 32-bit word holds an expected value, with an optional relative timeout; or take a priority-inheriting word whose owner name the kernel looks up in the caller's process ([ipc.md](ipc.md#priority-inheriting-words)). |
| 29 | `SYS_FUTEX_WAKE` | futex | B | Wake at most `n` waiters on a word; or let a priority-inheriting word go, or name the calling thread for foreign PI words. |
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

A capability crosses the boundary as a `u32` (`CapHandle`):

| Bits | Field |
|---|---|
| 31..26 | type tag (`CapType`: kind in 4 bits, class in 2) |
| 25..10 | generation (16 bits, per slot; restarts after a sweep past `MAX_GENERATION`) |
| 9..0 | slot in the task's capability table (10 bits) |

The rights are the slot's, not the handle's: `CAP_INFO_QUERY` reads them. Handle 0 is `CAP_NULL`. The kernel resolves a handle in the caller's own
table and refuses a generation that does not match (`CapStale`).

Kinds (`CapKind`): `Endpoint` 1, `MemObj` 2, `Queue` 3, `Port` 4, `Domain` 5,
`Node` 6, `Device` 7, `Log` 8, `Thread` 9. Named types (`ty::*`): `ENDPOINT`, `PORT`,
`SHM`, `IORING`, `TASK`, `FILE`, `LAUNCH`, `SOCKET`, `IRQ`, `MMIO`,
`IOPORT`, `NIC_QUEUE`, `TRACE`, `CONSOLE`, `THREAD`.

Permissions (`CapPerms`): `READ` 0x01, `WRITE` 0x02, `EXEC` 0x04, `DUP` 0x08
(make a copy), `TRANSFER` 0x10 (move or send the capability to another
Domain), `MAP` 0x20 (map a memory object). `DELEGATE` is `DUP | TRANSFER`.

Source: `crates/core/abi/src/cap.rs`.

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
| 5 | `CLASS_FS_OPEN` | (`Node`) opens a file beneath a directory the caller holds |
| 6 | `CLASS_FS_MUTATE` | (`Node`) changes the namespace beneath a directory the caller holds; needs a held tree with `WRITE` covering the entry |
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

**Domain**, on `DOMAIN_SELF` (kind 5): the caller's own process (no op takes a path)

| Op | Value | Class | Summary |
|---|---|---|---|
| `DOMAIN_EXIT_STATS` | 0x5001 | READ | Read one exit-path counter (`EXIT_STAT_*` selector in `w0`). |
| `DOMAIN_CREATE_PORT` | 0x5304 | CTL | Make an event port; returns its handle. |
| `DOMAIN_CREATE_ENDPOINT` | 0x5305 | CTL | Make an endpoint the caller serves; returns its handle. |
| `DOMAIN_SUBREAPER` | 0x5407 | ADMIN | Child-subreaper mark: `SUBREAPER_GET`, `_SET`, `_CLEAR`. |
| `DOMAIN_SET_FILTER` | 0x5408 | ADMIN | Confine the caller to a role profile, one way. |
| `DOMAIN_PLEDGE` | 0x5409 | ADMIN | Narrow the pledge mask of the caller's Domain (cases and op classes the trap prologue and the io_ring still admit); it never widens. |
| `DOMAIN_MEMINFO` | 0x5010 | READ | Free pages of memory. |
| `DOMAIN_TASKINFO` | 0x5011 | READ | Task facts into a `TASKINFO_BYTES` (40) buffer. |
| `DOMAIN_NET_GETIP` | 0x5012 | READ | The interface's IPv4 address. |
| `DOMAIN_SOCKET` | 0x581C | NET | Create a socket; returns a `ty::SOCKET` handle with `READ\|WRITE\|DUP\|TRANSFER`. |
| `DOMAIN_UPTIME` | 0x501E | READ | Milliseconds since boot. |
| `DOMAIN_WAIT` | 0x521F | WAIT | Reap a finished child: on a child's `ty::DOMAIN` handle (`READ`) that child only, also after its Domain ended; on `DOMAIN_SELF` whichever child ended first (an adopted orphan included). `w0` the time to wait (0: do not block; `WAIT_FOREVER`), `w1..w3` 0. Returns the child's task id (a name only) with its exit note (`exit_note::ExitNote`, the 32-bit word) in the first reply word; `TimedOut` when no child ended within `w0` (at once for 0); `Interrupted` when the waiter is asked to stop; `NotChild` when the handle's Domain holds no child of the caller or it was reaped, or, on `DOMAIN_SELF`, when the caller has no child left; `Invalid` when `w1..w3` are not 0. No task id names a child. |
| `DOMAIN_VDSO_MAP` | 0x5321 | CTL | Map the per-task vDSO page read-only; returns its address. |
| `DOMAIN_MODULE_VERIFY` | 0x5722 | MODULE | Verify a signed module (at most `MODULE_MAX_BYTES` = 4 MiB); returns a token. |
| `DOMAIN_MODULE_MAP_X` | 0x5723 | MODULE | Map a verified module executable. |
| `DOMAIN_SUP_GIVE_UP` | 0x5433 | ADMIN | The component manager will not restart the row whose task ran in the Domain `w0` names (its spawn's `Cap<Domain>`, `WRITE`, valid after the child ended): the kernel releases the endpoints it held for it and records the give-up; `NotFound` when that Domain's task is not a held child of the caller. |
| `DOMAIN_MMIO_MAP` | 0x5930 | DRIVER | Map a device's register window; needs the `Device` (`ty::MMIO`) capability. |
| `DOMAIN_MPROTECT` | 0x5331 | CTL | Change the protection of the caller's own pages (`w0` address, `w1` length, `w2` read/write bits); `PROT_EXEC` is refused with `Denied`. |

**Port** (kind 4); see [ipc.md](ipc.md#event-ports)

| Op | Value | Class | Summary |
|---|---|---|---|
| `PORT_POLL` | 0x4001 | READ | Dequeue one 16-byte event without blocking; `Again` when empty. Needs `READ`. |
| `PORT_BIND` | 0x4302 | CTL | Bind (or with `PORT_BIND_F_REMOVE`, remove) an event source. Needs `WRITE`. |
| `PORT_DESTROY` | 0x4303 | CTL | Free the port and revoke the handle. Needs `WRITE`. |

**MemObj** (kind 2)

| Op | Value | Class | Summary |
|---|---|---|---|
| `MEMOBJ_ACQUIRE` | 0x2301 | CTL | Take a reference and read the geometry (`page_count` u32, `perms` u8) into an 8-byte buffer. Needs `READ`. |
| `MEMOBJ_END_DROP` | 0x2304 | CTL | Give up the read and/or write end (`SHM_END_READ`, `SHM_END_WRITE`) the caller holds on a pipe region. |
| `MEMOBJ_RESTORE` | 0x2305 | CTL | Take a reference, as `MEMOBJ_ACQUIRE` does, and bring every page of a swappable object that is out back into memory. A setup-phase call (it may wait on the swap device): a real-time process makes it before it maps such an object, never in its loop. Needs `READ` and `MAP`; `Invalid`, with nothing done, for a caller whose process does not pin memory. `NoMemory`/`Busy` (`pin-restore`, site 5) when a page cannot come back. See [memory.md](memory.md#swappable-objects). |

**Node** (kind 6): files and sockets the caller holds

| Op | Value | Class | Summary |
|---|---|---|---|
| `NODE_READ` | 0x6001 | READ | Read up to 4096 bytes. |
| `NODE_WRITE` | 0x6102 | WRITE | Write; `Again` while containment is armed. |
| `NODE_FSYNC` | 0x6103 | WRITE | Flush the file to its device. |
| `NODE_BIND` | 0x6804 | NET | Bind a socket to a local sockaddr. |
| `NODE_CONNECT` | 0x6805 | NET | Connect a socket. |
| `NODE_SEND` | 0x6806 | NET | Send on a connected socket. |
| `NODE_RECV` | 0x6807 | NET | Receive, non-blocking; a closed TCP stream answers `Eof`. |
| `NODE_SENDTO` | 0x6808 | NET | Send to a sockaddr. |
| `NODE_RECVFROM` | 0x6809 | NET | Receive with the sender's sockaddr, non-blocking. |
| `NODE_MCAST_JOIN` | 0x680A | NET | Join an IPv4 multicast group on a UDP socket. |
| `NODE_MCAST_LEAVE` | 0x680B | NET | Leave a multicast group. |
| `NODE_LISTEN` | 0x680E | NET | Listen on a TCP socket at the port a `NODE_BIND` gave it; `Again` while containment is armed. Needs `WRITE`. |
| `NODE_ACCEPT` | 0x680F | NET | Take one established connection as a new `ty::SOCKET` handle (`READ\|WRITE`); `Again` when none waits. Non-blocking. Needs `READ`. |
| `NODE_OPENAT` | 0x650C | FS_OPEN | Open a name beneath a held directory handle; absolute names and `..` above the directory are refused. A write-mode open also needs a held tree with `WRITE` that covers the result. |
| `NODE_MMAP` | 0x630D | CTL | Map a file (shared or private) from the page cache; `Prot` has no execute bit, so a file mapping is never executable. |
| `DOMAIN_SET_CLEAR_TID` | 0x5332 | CTL | Name the 32-bit word (`w0`, 4-aligned, 0: none) the calling thread's end clears and futex-wakes, as `SYS_THREAD_CREATE`'s `ctid` does for a new thread. |
| `DOMAIN_INFO` | 0x5034 | READ | Describe a child Domain held as `ty::DOMAIN`: members and depth, pages used and limit, flags (`DOMAIN_INFO_F_SECURITY_BOUNDARY`) and partition, user root. Needs `READ`; `CapStale` once the Domain ended; `Unsupported` without Kconfig `DOMAIN_CAP`. |
| `DOMAIN_NARROW` | 0x5335 | CTL | Narrow a child Domain held as `ty::DOMAIN`, one way: `w0` bits to forbid (`DOMAIN_NARROW_NO_ENDPOINTS`, `_NO_PORTS`), `w1` the MemObj ceiling in pages, `w2` the frame page limit (0: leave). The creation limits bind the child and every Domain beneath it and survive an exec; the page limit holds the child and each Domain created beneath it afterwards, each on its own; a ceiling or limit above the one in force is `Denied` and changes nothing. Needs `WRITE`; `Unsupported` without Kconfig `DOMAIN_CAP`. |
| `DOMAIN_CHILD_CAP` | 0x5436 | ADMIN | On `DOMAIN_SELF`: a `ty::DOMAIN` handle (`READ \| WRITE`) to the Domain of the task `w0`, a child of the caller (its parent now: a forked child, an adopted orphan) that no `SPAWN_F_DOMAIN_CAP` spawn gave a handle for, or a child of the caller that ended and is not reaped (the handle then serves `DOMAIN_WAIT`). A live Domain's handle is minted by the relationship once: a second ask is `Denied`, held or closed, also for a subreaper that adopted the child after an earlier parent was given it. Only a caller hosting a foreign program has it (a Linux task, or a thread that registered a foreign entry); any other caller, and a build without Kconfig `PERSONALITY_LINUX`, answers `Invalid`. `NoTask` for a task that is neither a live child in another Domain nor an ended one waiting to be reaped; `TableFull` for a full table. |
| `NODE_SEEK` | 0x6010 | READ | Reposition the file's open description (`w0` offset, `w1` whence 0/1/2); returns the new offset. Any permission. |
| `NODE_STATAT` | 0x6011 | READ | The record of a name beneath a directory handle into a `STAT_BYTES` (64) buffer (`azos_abi::fs::Stat`: size, kind, the rights the caller's trees allow on it, times; no owner or mode bits). |
| `NODE_READDIR` | 0x6012 | READ | Entry `w1` of the directory named `w0`: the name into a `READDIR_NAME_BYTES` (256) buffer, the size, is-directory flag and name-cut flag as reply words; 1 an entry, 0 past the last. |
| `NODE_STATFS` | 0x6013 | READ | Filesystem facts of the volume a name is on into a `STATFS_BYTES` (48) buffer. |
| `NODE_MKDIRAT` | 0x6614 | FS_MUTATE | Make a directory beneath a directory handle. |
| `NODE_UNLINKAT` | 0x6615 | FS_MUTATE | Remove a file; with `UNLINK_DIR`, an empty directory (`NotEmpty`). |
| `NODE_RENAMEAT` | 0x6616 | FS_MUTATE | Rename, both names beneath one directory handle, within one filesystem. |
| `NODE_TRUNCATEAT` | 0x6617 | FS_MUTATE | Truncate or extend a file. |
| `NODE_SUBDIR` | 0x6518 | FS_OPEN | Mint a `Cap<Dir>` for a strict subdirectory of the directory handle (`w0` the NUL-terminated name, `w1` the rights, `READ` and/or `WRITE`, a subset of the handle's): a child of the handle in the warrant tree (its caveats, deadline and revocation), with neither `DUP` nor `TRANSFER`; it leaves its holder only as a child's `Role::Dir`. `Invalid` for a name that is not strictly beneath the directory or rights outside `READ \| WRITE`, `NotDir`, `NotFound`, `CapPerms` for rights the handle lacks or a `WRITE` tree at or beneath `/fat/PKG` (`FS_PKG_DIR_RESERVED`), `TableFull`, `Unsupported` without Kconfig `FS_SUBDIR_CAPS`. |

Every name of an `*at` op (and of `NODE_OPENAT`) is relative to the directory
handle and stays beneath it (`RESOLVE_BENEATH`): an absolute name, or a `..`
that climbs above the directory, is `Invalid` before any filesystem is asked,
and so is an entry to create, remove, rename or truncate whose last component
is `.` or `..`.
There is no op by absolute path; a POSIX layer resolves its paths against the
directories it holds in ring 3 (`libsys::fs::beneath_root`). The `*at` ops that
change the tree also need a held tree with `WRITE` that covers the entry and
whose caveats (an op mask, a quota) admit the op. The retired domain path ops
(`DOMAIN_STAT` ... `DOMAIN_TRUNCATE`) are in `RETIRED_OPS` and answer
`Invalid`. The
same op numbers are the `Node` and `Dir` IDL interfaces
(`azos_devif::fs`), the protocol a ring-3 file system would serve.

`ROOT_DIR_RESOURCE` is the `ty::FILE` resource of the directory on `/`, which
`SYS_CAP_INFO` looks up to find the task's root directory handle.

**Queue** (kind 3): a NIC queue (`ty::NIC_QUEUE`)

| Op | Value | Class | Summary |
|---|---|---|---|
| `QUEUE_NICQ_ATTACH` | 0x3903 | DRIVER | Take the NIC queue a `NicQueue` handle names from the stack and run it on two rings the caller made (`a2` receive, `a3` transmit); replies the MAC, the longest frame and the stamp kind. See [network.md](network.md#nic-queues-in-ring-3). |
| `QUEUE_NICQ_KICK` | 0x3804 | NET | Send what the caller pushed on the transmit ring; returns the frames sent. |
| `QUEUE_NICQ_DETACH` | 0x3905 | DRIVER | Give the queue back to the stack. |

**Device** (kind 7)

| Op | Value | Class | Summary |
|---|---|---|---|
| `DEVICE_IRQ_ACK` | 0x7902 | DRIVER | Unmask the line after the device was quietened; returns 0, or 1 if the handler's budget is spent. A line is bound to a port by the port's `PORT_BIND` (`PORT_SRC_IRQ`); 0x7901, the line's old bind, is retired. |
| `DEVICE_DMA_MAP` | 0x7903 | DRIVER | On a `ty::MMIO` device no kernel driver owns, with `WRITE`: let the device reach the memory object `w0` (a read-write `SHM_KIND_CONTIG` region, `READ\|WRITE`), the data moving `w1` (`DMA_TO_DEVICE` 0, `DMA_FROM_DEVICE` 1, `DMA_BIDIRECTIONAL` 2). Replies the bus address in `a1` and the length in `a2`. See [drivers.md](drivers.md#ring-3-dma-memory). |
| `DEVICE_DMA_UNMAP` | 0x7904 | DRIVER | End that binding of `w0` once the device is stopped: out of the device's domain, then the kernel's reference. `Io`: the unmap failed and the frames are kept. |
| `DEVICE_IOPORT_ENABLE` | 0x7906 | DRIVER | Open the I/O ports of a `ty::IOPORT` capability to the calling thread (x86_64); needs `READ\|WRITE`, every word 0. `NoDevice` on an ISA without a port space. |

**Endpoint** (kind 1)

| Op | Value | Class | Summary |
|---|---|---|---|
| `ENDPOINT_DERIVE` | 0x1301 | CTL | Derive a narrowed, badged copy with up to `ENDPOINT_DERIVE_CAVEATS_MAX` (4) caveats. Descriptor form, seven words, decoded by `EndpointDerive::decode`. Needs `DUP` on the source. |

Source: `crates/core/abi/src/invoke.rs`, `crates/core/abi/src/syscall_nr.rs`
(sizes and offsets of the stat, statfs and task-info buffers),
`crates/core/libsys/src/lib.rs` (`invoke`, `invoke_desc`).

## The message descriptor

`MsgDesc` is one `repr(C)` layout used by the v2 IPC calls, by their replies
and by the descriptor form of `SYS_INVOKE`. The kernel copies the whole
struct as it knows it. Size 232 bytes, alignment 8, asserted at compile time.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 8 | `version` | The [version header](#the-version-header): `MSG_VERSION`, major `MSG_MAJOR` (2), minor `MSG_MINOR` (0), size 232. |
| 8 | 1 | `n_words` | Inline words used, at most `MSG_WORDS_MAX` (8) and the kernel's Kconfig `IPC_MSG_INLINE_WORDS` (4 to 8, default 8 on every ISA). |
| 9 | 1 | `n_caps` | Capability entries used, at most `MSG_CAPS_MAX` (8) and Kconfig `IPC_MSG_MAX_CAPS` (default 4, 2 with `PROFILE_EMBEDDED`). |
| 10 | 2 | `reserved` | Zero; a descriptor that sets it is refused. |
| 12 | 4 | `flags` | `MSG_KEEP` (bit 0) on send; `MSG_BADGED` (bit 31) set by the kernel on receive; `MSG_MORE` (bit 30) set by an accept when another call is queued for the server; `MSG_LATE` (bit 29) set on the answer of a call that carried a deadline when the answer came after it. |
| 16 | 8 | `badge` | Set by the kernel on receive: the badge of the endpoint capability the call came through. Not written by a caller. |
| 24 | 64 | `words` | Eight inline `u64` words. |
| 88 | 128 | `caps` | Eight `CapDesc` entries. |
| 216 | 8 | `deadline` | Absolute nanoseconds on the clock `clock_id` names; 0 means none. |
| 224 | 4 | `clock_id` | A `ClockId` raw value; 0 is `MONO`. Any other clock is refused. |
| 228 | 4 | `label` | Provenance label, see below. Bits outside `LABEL_KNOWN` must be 0. |

`CapDesc` is 16 bytes: `handle` u32 at 0 (the sender's handle; the
receiver's on receive), `mode` u8 at 4 (`CAP_MODE_MOVE` = 1, `CAP_MODE_DUP` =
2), `_pad` u8 at 5, `rights` u16 at 6 (the rights the receiver gets; 0 means
the sender's own), `expiry_ns` u64 at 8 (a deadline for the receiver's copy on
the MONO clock; never later than the sender's; 0 means the sender's own).
A MOVE needs `TRANSFER` on the capability and makes the sender's handle stale;
a DUP needs `TRANSFER` and `DUP`, derives an attenuated child and leaves the
sender's handle in place. All entries move to the receiver or none does.
With `MSG_KEEP`, a refused transfer leaves the sender's MOVE entries in place;
without it they are consumed. `MsgDesc::well_formed()` checks the header,
the reserved half-word, counts and label bits.

**Deadline.** A call whose `deadline` is at or before the kernel's clock is
refused with `Deadline` before it is queued and nothing moves. The server
reads the same `deadline` and `clock_id` in the descriptor it accepts, so it
can bound its own work by the caller's deadline. Before the call is queued the
server's scheduling context admits the time left: a server with its own
reservation must serve within the time left (its relative deadline), a passive
server (no reservation, its row's `call_budget_us`) must fit its per-call budget
in the time left and in the budget the caller's reservation lends it. A refusal
is `Admission` with a counter-offer written back: `words[0]` the receipt (the
caller's Domain's own number for the `call-admission` decision record, see
[Receipts](#receipts)), `words[1]` 1 (deadline) or 2 (budget),
`words[2]` the offered deadline (ns) or budget (us), and `deadline` the offered
deadline. A call with a deadline lends the caller to its server: a passive
server runs on the caller's reservation, in its deadline order and on its
budget (seL4 MCS style) when it is placed on the caller's hart and the edge
is an IPC call (a mutex or PI-futex edge boosts the owner's priority
instead), and gets a `PORT_EVENT_CALL_NOTICE` when that budget
runs out (`TimedOut`) or the caller withdraws (`Canceled`). The register-only
fast path carries no deadline and pays for none of this.

**Label.** `label` is a set of principal kinds the data has passed through,
one bit per kind: `LABEL_SYSTEM` 1, `LABEL_SERVICE` 2, `LABEL_USER` 4,
`LABEL_AGENT` 8 (`LABEL_KNOWN` is their union). The kernel ORs the sender's
principal into the label of every message it sends or replies with
(`send_label`); labels only grow along a path. Only a one-shot `DECLASSIFY`
caveat lowers one (see [ipc.md](ipc.md#derived-capabilities-and-caveats)). The
actuation gate holds a physical effect to the most restrictive envelope among
the kinds in the label of the request that caused it.

Source: `crates/core/abi/src/ipc_msg.rs`, `config/limits/Kconfig.limits`.

## Error model

A failing call returns `-(status)` as an `isize`; success is `>= 0`. `Status` is
defined in `crates/core/abi/src/error.rs` (`#[repr(i64)]`, non-exhaustive).
`Status::to_syscall_ret()` and `Status::from_syscall_ret()` convert; the latter
returns `None` for a non-negative value or a number it does not know.

The numbering is the native ABI's own. `Refused` is 1, the generic refusal
(`-1`); every other status follows it densely up to `Status::LAST` (49), in
groups, small enough for the shortest immediate of each ISA. Statuses live in
`1..=Status::RESERVED_MAX` (4095): a number past `LAST` in that range is
reserved for a status not named yet, and a negative word outside it is never a
status. A number is never renumbered or reused; a new status takes `LAST + 1`,
so `LAST` tells which statuses a kernel names. The numbers overlap Linux's
errnos and mean other things.

The errors surface is versioned by `error::STATUS_VERSION` alone (1.0); `ABI`
versions the syscall surface. An added status raises the minor, and a
renumbering or a removal is not allowed. The enum, `Status::ALL`
and the text come from one list in `error.rs`, and `tests/host/abi-tests` holds
every (name, number) pair written out.

| Group | Codes |
|---|---|
| Generic | `Refused` 1 |
| Call shape and waits | `Invalid` 2, `Fault` 3, `Unsupported` 4, `NoMemory` 5, `Again` 6, `Busy` 7, `Interrupted` 8, `TimedOut` 9, `Canceled` 10, `Deadline` 11, `Deadlock` 12, `Quota` 13, `AbiVersion` 14 |
| Handles and authority | `BadHandle` 15, `CapKind` 16, `CapPerms` 17, `CapStale` 18, `Revoked` 19, `TableFull` 20, `Denied` 21, `NotOwner` 22 |
| Names and storage | `NotFound` 23, `Exists` 24, `NotDir` 25, `IsDir` 26, `NotEmpty` 27, `NameTooLong` 28, `NoSpace` 29, `ReadOnly` 30, `Io` 31, `NoDevice` 32 |
| Streams and memory objects | `BrokenPipe` 33, `Eof` 34, `Purged` 35 |
| Tasks and IPC | `NoTask` 36, `NotChild` 37, `PeerDied` 38, `NoSenders` 39, `Over` 40, `MsgForm` 41, `RtProxy` 42, `Admission` 43 |
| Policy and integrity | `Topology` 44, `Safety` 45, `Auth` 46, `Replay` 47, `Signature` 48, `Rollback` 49 |

The Linux personality (`azos_linux_abi::STATUS_ERRNO`) and relibc (the
overlay's `pure.rs`, held equal to it by `tests/host/relibc-azos-tests`)
translate every status into a Linux errno through one table with a row per
status; a negative word that names no status becomes `Io`, never the same
number.

`Again` is also what a write-class op answers while containment is armed.
`TimedOut` is returned by the futex wait (see [ipc.md](ipc.md#futex)).

**Bare codes.** `-1` is the generic refusal (`Refused`); the contract of each
call says which refusals it folds into it.

| Call | Codes |
|---|---|
| `SYS_IPC_CALL` | `-1`: capability does not resolve, lacks `WRITE`, names an endpoint nobody serves, or the call was given up. Also `PeerDied`, `Revoked`. |
| `SYS_IPC_REPLY` | register form: 0 delivered, `Over` stale handle, `-1` any other refusal; descriptor form: `NotOwner` the caller holds no warrant of an unanswered call, `Over` the call ended meanwhile, `-1` refused transfer |
| `SYS_IPC_ACCEPT` | `-1` when nothing arrived; descriptor form: `Again` with `IPC_ACCEPT_F_POLL` and nothing queued, `Invalid` for a flag bit other than it, `Fault` |
| `SYS_IPC_REPLY_ACCEPT` | `Over` stale handle, `NotOwner` any other refusal of the reply (nothing accepted); then as accept |
| `SYS_IPC_REPLY_DELEGATE` | `Over` call over, `NotOwner` no warrant, `CapStale` no live Thread handle of the caller (a task id is not one), `CapKind` another type, `CapPerms` no `WRITE`, `PeerDied` the thread ended during the move |
| `SYS_IPC_CALL`, `SYS_IPC_ACCEPT` | `-1` for the capability, a refused transfer, an empty accept or a wait that ran out |

Unassigned syscall numbers answer `-1`.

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
second word); a pledge refusal returns `Refused` and has the receipt too. The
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
| 3 | `KIND_PTP` (`ClockId::ptp(n)`) | no | PTP hardware clock `n` |
| 4 | `KIND_TSN_DOMAIN` (`ClockId::tsn_domain(n)`) | no | time-sensitive-networking domain `n` |
| 5 | `KIND_VCPU` (`ClockId::vcpu(n)`) | no | virtual time of vCPU `n` |
| 6 | `ClockId::TAI` | yes | International Atomic Time, Unix epoch, no leap seconds |
| 7 | `ClockId::BOOT` | yes | monotonic clock plus time spent suspended |

Reserved kinds are numbers a caller can name and be refused
(`ClockError::Unsupported`) instead of being read on the wrong clock. `REAL`
and `TAI` are `MONO` plus an offset the kernel publishes in the vDSO; until a
time source sets them they read like `MONO`. `ClockId::from_posix` maps a
POSIX `clockid_t` to a served clock. All times are nanoseconds
(`NS_PER_SEC`); `ns_to_ticks_ceil` and `ticks_to_ns` convert to and from the
counter frequency the platform publishes, and kernel and user space use the same two
functions. `SYS_IPC_CALL` serves only `MONO`.

Source: `crates/core/abi/src/time.rs`.

## The vDSO

One read-only physical page is mapped into every user process at
`VDSO_USER_BASE` (`0x2000_0000`). The kernel writes it; ring 3 reads it with
ordinary loads and issues no syscall for time. `VdsoData`
(`crates/core/mm/src/vdso.rs`) is the layout, and `azos_abi::vdso` holds the
offsets both sides read; a field moved in one fails the build of the other.

| Offset | Type | Field | Notes |
|---:|---|---|---|
| 0 | u32 | `magic` | `VDSO_MAGIC` (`"VDSO"`) |
| 4 | u32 | `kernel_version` | major<<16 \| minor<<8 \| patch |
| 8 | u32 | `seq` | seqlock; odd while the kernel writes |
| 12 | u32 | `flags` | bit 0 `VDSO_FLAG_RDTIME_NATIVE`: the time counter is readable from user mode without a trap |
| 16 | u64 | `uptime_ticks` | timer-interrupt tick count (under `seq`) |
| 24 | u64 | `uptime_ms` | milliseconds since boot (under `seq`) |
| 32 | u64 | `timebase_hz` | counter frequency; 0 means not published |
| 40 | u64 | `hwcap` | `VDSO_HWCAP_OFFSET`, see below |
| 48 | u64 | `counter_base` | `VDSO_COUNTER_BASE_OFFSET` |
| 56 | u64 | `ticks_base` | `VDSO_TICKS_BASE_OFFSET` |
| 64 | u64 | `counter_mult` | `VDSO_COUNTER_MULT_OFFSET`, 32.32 fixed point |
| 72 | u64 | `hwcap2` | `VDSO_HWCAP2_OFFSET`, overflow word; no bit defined |
| 80 | u32 | `layout_version` | `VDSO_LAYOUT_VERSION` (1.1 as its word, major in bits 0..16, minor in 16..32) |
| 84 | u32 | `abi_version` | `ABI_VERSION` (`ABI`, 1.0, as its word) |
| 88 | 32 B | `clock` | `ClockWords`: generation u32, pad u32, `real`, `tai`, `boot` (u64 each) |
| 120 | u64 | `rng_gen` | Kernel generator generation. A reseed or VM clone notice advances it. |
| 128 | u32 | `rng_flags` | Bit 0 (`VDSO_RNG_READY`) indicates a seeded pool. Reserved bits read zero. |

Layout 1.1 appends the RNG words outside the timer seqlock. The kernel publishes
the generation before the ready flag. Acquire-load the flags first, then the
generation. A reader that sees ready observes at least the first credited
generation. A process must rekey if its saved generation differs. Both words
are zero before the first generator update.

`flags`, `timebase_hz`, `hwcap`, the counter scale, `hwcap2`, `layout_version`
and `abi_version` are written once during boot before the first user task and
sit outside the seqlock. `uptime_ticks` and `uptime_ms` are refreshed by the
timer interrupt, so their granularity is the tick period.

**Seqlock.** A reader loops: load `seq`; if odd, retry; read the fields; load
`seq` again; if it changed, retry. The kernel increments `seq` to odd, stores
the fields, then increments it to even. Several harts may update; a writer
claims the right to write with a compare-and-exchange on `seq`.

**Exact time without a trap.** A program reads the hardware counter itself
(riscv64 `rdtime`, aarch64 `cntvct_el0`; x86_64 `rdtsc`, converted with the
counter scale) and converts with the published frequency.
`ticks = ticks_base + ((counter - counter_base) * mult) >> 32` (128-bit
product) where the counter ring 3 reads does not run at the clock's rate; all
three words are 0 where the counter is the clock, or where ring 3 does not read
it. `azos_libsys::vdso_now_ns()` returns monotonic
nanoseconds this way; on riscv64 and x86_64 it falls back to a syscall where
`flags` bit 0 is clear (aarch64 reads `cntvct_el0` unconditionally, and the
kernel sets the bit only for the riscv64 QEMU build and for x86_64 with a
published counter scale); `azos_libsys::clock_now(ClockId)` adds the offset of `REAL`, `TAI`
or `BOOT`.

**Clock words.** `ClockWords` has its own seqlock generation, separate from
`seq` so that a rare time-source update never makes the per-tick update lose a
tick. `REAL = MONO + real`, `TAI = MONO + tai`, `BOOT = MONO + boot`
(saturating). All zero until a time source sets them.

**Hardware capabilities (`hwcap`).** The analogue of `AT_HWCAP`: what the CPU
implements and ring 3 may execute, detected at boot, never from build flags.
A bit is set only if the extension's Kconfig policy allows it, the CPU has it,
and, for an extension the OS must switch on for ring 3, the kernel did. Each
ISA numbers its own bits from 0 and the word means what the running ISA's
table says; a reader ignores bits it does not know.

| Bit | aarch64 (`HWCAP_A64_*`) | riscv64 (`HWCAP_RV_*`) | x86_64 (`HWCAP_X86_*`) |
|---:|---|---|---|
| 0 | `CRC32` | `ZBB` | `SSE4_2` |
| 1 | `AES` | `ZBC` | `POPCNT` |
| 2 | `PMULL` | `V` | `AVX2` |
| 3 | `SHA2` | `ZKNH` | `BMI1` |
| 4 | `ATOMICS` | `PMU_CYCLES` | `BMI2` |
| 5 | `PAUTH` | `PMU_INSTR` | `FMA` |
| 6 | `BTI` | | `MOVBE` |
| 7 | `MTE` | | `AES` |
| 8 | `MTE_SYNC` | | `PCLMULQDQ` |
| 9 | `SVE` | | `SHA_NI` |
| 10 | `PMU_CYCLES` | | `RDRAND` |
| 11 | `PMU_INSTR` | | `RDSEED` |
| 12 | | | `ADX` |
| 13 | | | `FSGSBASE` |
| 14 | | | `PKU` |
| 15 | | | `CET_IBT` |
| 16 | | | `CET_SHSTK` |
| 17 | | | `INVARIANT_TSC` |
| 18 | | | `PMU_CYCLES` |
| 19 | | | `PMU_INSTR` |
| 20 | | | `PMU_FIXED` |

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
| 4 | u32 | layout version (`VDSO_TASK_VERSION`, 2) |
| 8 | u32 | seqlock (`VTP_SEQ`), odd while the kernel writes |
| 12 | u32 | owner TID |
| 16 | u64 | CPU time charged to the task, timebase ticks |
| 24 | u64 | voluntary context switches |
| 32 | u64 | preemptions by the timer |
| 40 | u32 | `ready_site` tag of the last dispatch |
| 44 | u32 | sensor mask: bit `t` set when a sensor endpoint of type `t` was bound |
| 48 | u64 | publications of the page |
| 56 | u64 | timebase counter at the last publication |
| 64 | 10 slots of 64 B | sensor slots (`VTP_SENSORS`, stride `VTP_SENSOR_STRIDE`) |
| 704 | u64 | `VTP_LAST_DECISION`: the receipt of the owner's last refusal answered with one ([Receipts](#receipts)), its Domain's own number (0: none); outside the seqlock |

A sensor slot: `seq` u32, `len` u32, `stamp` u64 (timebase counter at
publication), `data` up to `VTP_SENSOR_DATA_MAX` (32) bytes at offset 16, and
`acq_ns` u64 at offset 48 (when the value was acquired on the vDSO clock; 0
unknown). There are `VTP_SENSOR_SLOTS` (10) slots, sensor types 0 to 9. The
page's layout version (`VDSO_TASK`, 1.0) is the `u32` at `VTP_VERSION` (4); a
reader takes any minor of its major. `azos_libsys::vdso_task_counters()`,
`vdso_sensor_read()` and `vdso_last_decision()` read the page.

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
  (`Short`). A reader never copies more than its own struct, so a newer
  minor's larger struct is read for the fields the reader knows.

A writer fills the size of what it wrote. The constants of each surface sit
next to its struct:

| Surface | Major | Minor | Size | Written by | Read by |
|---|---:|---:|---:|---|---|
| `SpawnReq` (`SPAWN_REQ_*`) | 1 | 0 | 192 | the spawner | the kernel (`check_shape`) |
| `StartupBlock` (`STARTUP_*`) | 1 | 0 | 128 | the kernel | `libsys`, `stdrt` (`validate`) |
| `MsgDesc` (`MSG_*`) | 1 | 1 | 248 | both | the kernel (`version_ok`), servers |
| io_ring page (`IO_RING_*`) | 1 | 1 | 3696 | the kernel, as one word at offset 0 | `libsys` (`Ring::adopt`) |

Every other minor taken today is 0, so each check is two compares against
constants (the minor's is `>= 0` and folds away).

When the kernel writes a descriptor back (the answer of a call, an accepted
call, the reply words of `SYS_INVOKE`'s descriptor form), it writes no more
than the size its writer declared in the header, and never more than its own
struct (`MsgDesc::write_back_len`). An accept reads the server's header first:
a buffer of another major, or shorter than the descriptor, is `Invalid` and
nothing is written; `libsys::ipc::accept_msg` fills the header.

## ABI version

`ABI` (`crates/core/abi/src/lib.rs`) is the version of the native ABI: the
syscall table, the `SYS_INVOKE` ops, the handle format and the shared
definitions without a version of their own. It is a `version::Version`, 1.0,
and `ABI_VERSION` is its word (major in bits 0..16, minor in 16..32: 1 for
1.0). The statuses have their own `STATUS_VERSION`, and each of the four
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
  `SpawnError::Abi`); an exec answers its usual refusal. An image with no
  note (a Linux program, a hand-assembled test) is not refused.
- **The vDSO.** The kernel writes `ABI_VERSION` at `VDSO_ABI_VERSION_OFFSET`
  (84); `azos_libsys::abi_matches()` asks it to serve the version the program
  was built against.

A package's `abi` (`crates/core/pkg`) is the same word, admitted by the same
rule.

The vDSO page has its own layout version (`VDSO_LAYOUT`, 1.1), separate from
`ABI`.

Source: `crates/core/abi/src/lib.rs`, `crates/core/abi/src/version.rs`,
`crates/core/abi/src/vdso.rs`, `crates/core/image/src/elf_bounds.rs`.

## The v1 freeze

Every ABI surface carries a `major.minor` version (the table below;
`version::ABI_V1` is 1.0) and a status in `tools/lint/abi_snapshot.tsv`:
`frozen` or `report`. A frozen surface only grows by adding: a new
number, op, field at the end, variant, record kind or key, with the surface's
minor raised in the same change. Nothing that is there is renumbered, moved,
changes meaning or goes away; such a change is a new major, which a reader
refuses.

One scheme serves every surface: `major` and `minor` (`version::Version`, or
the first four bytes of `version::Header`). A data reader takes any minor of
its major and skips what it does not know (`Version::reads`, `version::check`
with the struct's size); a provider serves a consumer of its major and a
minor no newer than its own (`Version::serves`). A format whose wire carries
the major alone keeps a `*_MINOR` constant beside it: the additions since the
major.

| Surface | Version | Where |
|---|---|---|
| syscall table, `SYS_INVOKE` ops, handles, shared types | `ABI` 1.0 | `crates/core/abi` |
| statuses | `STATUS_VERSION` 1.0 | `abi::error` |
| `SpawnReq`, `StartupBlock` | 1.0, 1.0 | `abi::ushell` |
| io_ring page | 1.0 | `abi::io_ring` |
| `MsgDesc` | 1.0 | `abi::ipc_msg` |
| vDSO page, per-task page | `VDSO_LAYOUT` 1.1, `VDSO_TASK` 1.0 | `abi::vdso` |
| ELF note | type 2, the `ABI` word | `abi` |
| IDL interfaces | each its `level` (the minor of its methods) | `#[azos_interface]` |
| record region | 1.0 | `azos_rings::region::record` |
| security log | 1.0 (the `v1` line tag and the hash-chain tag carry it) | `azos_seclog` |
| decision records, full and compact | 1.0, 1.0 | `azos_decision::prov` |
| node RPC frame | 1.0 | `userspace/lib/rpc` |
| e-stop frame | 1.0 | `azos_actuation::estop_ingress` |
| package container, index, index body | 1.0, 1.0, 1.0 | `azos_pkg` |
| OTA header, delta | 1.0, 1.0 | `azos_ota` |
| `CAPS.TOML` | 1.2 (`format`, `format_minor`) | `azos_topology::parser` |
| `CONFIG.SIG` sidecar | 1.0 | `azos_topology::verify` |
| extension contract | `API_LEVEL` 1, `API_MINOR` 0 | `azos_ext_api` |
| lx host ABI | 1.0 | `lxsrv`, `crates/drivers/lx/HOST_ABI` |
| monitor ABI | 1.0 | `azos_hyp_api` |
| audit contract | 1.0 | `userspace/lib/audit` |

`tools/lint/abi_snapshot.py` holds the rule. It reads every surface's facts
from the sources (numbers, op words, struct fields and their order, sizes,
tags, interface methods) and compares them with `tools/lint/abi_snapshot.tsv`.
On a frozen surface it refuses a removal, a change, another major, a lower
minor and an addition with no minor raised, and asks for `--write` on an
addition with its minor raised.

A value a kernel does not have answers `Unsupported` in every selector space:
an unassigned syscall number, a `SYS_INVOKE` op of the handle's kind, a
`SYS_CAP_INFO` query, a futex operation, an io_ring opcode. A program built
against a newer minor tells it from a malformed call (`Invalid`).

Two tracked surfaces are never frozen. `libsys`'s Rust signatures are the
source library a program links; its binary contract with the kernel is the
syscall, vDSO and note surfaces. The Kconfig symbol names choose what
a build contains; a running program sees a build's choices only through the
ABI surfaces (an op that answers `Unsupported`, the vDSO's capability
words, what `SYS_CAP_INFO` finds), never a symbol's name. Both are reported,
not refused.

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

## Other shared definitions

The rest of `azos_abi` holds layouts and selectors that one subsystem and its
ring-3 users share:

| Module | What it defines |
|---|---|
| `ushell` | The `SYS_SPAWN_EX` request block (`SpawnReq` 1.0, 192 bytes, `SPAWN_F_*`, the lend list: one entry per `Role` (`In`, `Out`, `Log`, `Console`, `Dir`, `Grant(n)`) with its `Shape` and its entry kind `MOVE_KIND_HANDLE`, `MOVE_KIND_ENDPOINT`, `MOVE_F_OFFER`), the `StartupBlock` (128 bytes, 1.0: the roles lent, found by word, never by slot) a spawned child receives in `a1`, and the flag values of `LOG_CONSOLE_WAIT` and `SYS_STOP` (`KILL_*`, `StopReason`). |
| `io_ring` | The io_ring page as ring 3 sees it: the version header at 0, offsets, ring sizes, opcodes and flags; the kernel's `IoRing` asserts its layout against them. |
| `version` | The version header of the four structs that cross the boundary whole, and `check`. |
| `foreign` | `ForeignFrame`, its alignment and red zone, the user flags mask, and the window the ring-3 runtime is mapped in (`RUNTIME_BASE`..`RUNTIME_LIMIT`, above the vDSO). |
| `exit_note` | How a task ended (`ExitNote`, one 32-bit word: `Exited(code)` · `Stopped { forced, reason }` · `Faulted(kind)` · `Breach { kind, what }` · `Limit(what)`), the word `DOMAIN_WAIT`'s status, the death notice's `source_id` and the exit record carry; `Exited(0)` is 0. The Linux faces of a note (`128 + n`, the `wait4` status) are `azos_linux_abi::exit_status`'s. |
| `trace` | The tracer's event classes and event ids, used with the `LOG_TRACE_*` ops. |
| `families` | The operation selectors of the kernel-served `flight`, `behavior`, `config` and `ota` interfaces. |
| `power` | The limits and policy words of the `Power` interface. |
| `rt_levels` | The cross-level admission rule for EDF + CBS reservations, shared by the topology's boot check and the scheduler. |
| `sensor_sample` | The acquisition stamp of a sensor sample. |
| `types` | The robot-facing `repr(C)` records `SensorState`, `MotorOutput`, `RobotInfo` and `SafetyProfile`, with their sizes asserted in tests. |

Source: `crates/core/abi/src/lib.rs` and the module files beside it.
