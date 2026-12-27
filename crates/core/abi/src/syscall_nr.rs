// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native syscall table.
//!
//! These are the **canonical** definitions. `crates/core/syscall`
//! (`crates/core/syscall/src/numbers.rs`) re-exports this module verbatim rather
//! than restating it, and `crates/core/libsys` imports the names it needs from
//! here directly — neither crate keeps an independent copy of a number.
//!
//! ## The table
//!
//! Thirty calls, dense from 1, in families. Nothing else is a syscall:
//! every operation on an object the caller holds a handle to — the files,
//! sockets it opened, its own domain, the console, a port, a memory
//! object — is an *op* of [`SYS_INVOKE`] (`crate::invoke`), selected by the
//! handle's type and an op word, and gated by the image's profile at the grain
//! of an op *class* (`azos_caps::seccomp`).
//!
//! | Family      | Calls |
//! |-------------|-------|
//! | handles     | [`SYS_CAP_INFO`], [`SYS_CAP_CLOSE`], [`SYS_CAP_DERIVE`], [`SYS_CAP_REVOKE`] |
//! | domain      | [`SYS_SPAWN_EX`], [`SYS_THREAD_CREATE`], [`SYS_THREAD_EXIT`], [`SYS_EXIT`], [`SYS_STOP`], [`SYS_GETPID`] |
//! | time, sched | [`SYS_YIELD`], [`SYS_SLEEP_UNTIL`], [`SYS_SCHEDCTL`] |
//! | memory      | [`SYS_MO_CREATE`], [`SYS_MO_MAP`], [`SYS_MO_UNMAP`] |
//! | IPC         | [`SYS_IPC_CALL`], [`SYS_IPC_ACCEPT`], [`SYS_IPC_REPLY`], [`SYS_IPC_REPLY_ACCEPT`], [`SYS_IPC_REPLY_DELEGATE`], [`SYS_RING_SETUP`], [`SYS_RING_ENTER`], [`SYS_PORT_WAIT`] |
//! | futex       | [`SYS_FUTEX_WAIT`], [`SYS_FUTEX_WAKE`] |
//! | foreign ABI (provisional) | [`SYS_FOREIGN_ENTRY`], [`SYS_FOREIGN_RESUME`], [`SYS_FOREIGN_FORK`] |
//! | generic     | [`SYS_INVOKE`] |
//!
//! A number keeps its meaning once assigned: a retired call or query leaves
//! its number unused rather than renumbering the table, and [`crate::ABI`]
//! (carried in every `libsys` image as an ELF note, published by the kernel in
//! the vDSO) is what a program and a kernel compare. Linux programs use the
//! Linux numbers, which the in-kernel personality or the ring-3 runtime
//! translates; they are not in this table.
//!

//! ## Register convention (per ISA)
//!
//! The numbers are ISA-independent — `SYS_GETPID` is `10` on every
//! target this ABI reaches. Which *registers* carry the number, the
//! arguments and the result is a per-ISA convention, established here so the
//! kernel side (`kernel/**`, `arch/*/**`) implements exactly this
//! rather than inventing its own mapping.
//!
//! ### RISC-V64 (established, `crates/core/libsys`)
//!
//! | Role                                   | Register(s)   |
//! |-----------------------------------------|---------------|
//! | Syscall number                           | `a7`          |
//! | Arguments (up to 6)                      | `a0..=a5`     |
//! | Primary result (`isize`, negative=error) | `a0`          |
//! | Fast-IPC extra outputs (up to 6)         | `a1..=a6`     |
//!
//! Trap instruction: `ecall`. The register form of the IPC family
//! (`SYS_IPC_CALL` and kin), and `SYS_INVOKE`'s register-form replies) is the only one that uses `a6` — every other syscall's kernel-written
//! output is `a0` alone, and a wrapper that does not declare every register
//! the kernel writes as `lateout`/`inlateout` invites the exact class of bug
//! `crates/core/libsys/src/lib.rs` documents on `trace_dump` and the fast-IPC
//! functions: an `asm!` that leaves a result register `in`-only lets rustc
//! assume it survives the trap, and the kernel overwriting it is then
//! undefined behaviour, not a wrong answer.
//!
//! ### AArch64 (`aarch64-unknown-none`, hard-float,
//! ARMv8.5 baseline)
//!
//! | Role                                   | Register(s)   |
//! |-----------------------------------------|---------------|
//! | Syscall number                           | `x8`          |
//! | Arguments (up to 6)                      | `x0..=x5`     |
//! | Primary result (`isize`, negative=error) | `x0`          |
//! | Fast-IPC extra outputs (up to 6)         | `x1..=x6`     |
//!
//! Trap instruction: `svc #0`. The immediate operand is not read by this
//! convention (`ESR_EL1.EC == 0x15`, `ISS` ignored) — the number travels in
//! `x8` exactly as on RISC-V it travels in `a7`, which is also the register
//! Linux's own aarch64 `svc` ABI reserves for the same purpose. This is a
//! direct, register-for-register analogue of the RISC-V convention:
//! `x0..=x5` mirrors `a0..=a5`, `x0` mirrors `a0`, and the fast-IPC family's
//! extra outputs `x1..=x6` mirror `a1..=a6`. Choosing anything else — e.g.
//! reusing `x8` for a return value, or spreading arguments across `x0..=x7`
//! — would make the two ISAs' wrapper code diverge for no reason the ABI
//! needs; `crates/core/libsys` relies on this symmetry to keep one function body
//! per syscall, `#[cfg(target_arch = ..)]`-selecting only the `asm!` block
//! inside it.
//!
//! `x6` and `x7` are otherwise unused by this convention (no syscall takes
//! more than 6 arguments, matching RISC-V's `a0..=a5`), so `x7` carries
//! nothing in either direction.
//!
//! ### x86_64
//!
//! | Role                                   | Register(s)                         |
//! |-----------------------------------------|-------------------------------------|
//! | Syscall number                           | `rax`                               |
//! | Arguments (up to 6)                      | `rdi, rsi, rdx, r10, r8, r9`        |
//! | Primary result (`isize`, negative=error) | `rax`                               |
//! | Fast-IPC extra outputs (up to 6)         | `rdx, rsi, rdi, r8, r9, r10`        |
//!
//! Trap instruction: `syscall`, which itself loads `rcx` with the return
//! RIP and `r11` with RFLAGS.
//!
//! ## Register contract (Chain E commit 8)
//!
//! **Every native syscall**, not only IPC: on return, ring 3 may rely on
//! exactly these holding what it left in them:
//!
//!   * the callee-saved registers of the platform calling convention:
//!     riscv64 `s0..=s11`; aarch64 `x19..=x29`, `v8..=v15` and `x18`, the
//!     platform register rustc reserves on this target (no `asm!` can
//!     declare it clobbered); x86_64 `rbx, rbp, r12..=r15`. All 128 bits of
//!     `v8..=v15`: no `asm!` can name a high half, so a stub would declare
//!     the whole register and every function around a call save and restore
//!     eight of them (4 `stp`, 4 `ldp`), what a kernel that wants them pays
//!     only when it takes them;
//!   * the floating-point control state: riscv64 `frm`; aarch64 `FPCR`;
//!     x86_64 the control bits of `MXCSR` and the x87 control word;
//!   * the stack and thread pointers: riscv64 `sp, gp, tp`; aarch64 `sp`
//!     (`SP_EL0`) and `TPIDR_EL0`; x86_64 `rsp` and the FS/GS bases;
//!   * the link register: riscv64 `ra`, aarch64 `x30`. Caller-saved in the
//!     calling convention, but kept: declared clobbered, it made every leaf
//!     around a syscall save and restore it (vsbench riscv64, fork+exit
//!     +3.3%, clock `vdso` +8%), and the kernel keeps it for one store;
//!   * the syscall's documented outputs: the result register, and the
//!     extra outputs (`a1..=a6` / `x1..=x6` / `rdx, rsi, rdi, r8..=r10`)
//!     where the call writes them; an extra output the call does not write
//!     comes back as the caller passed it.
//!
//! Everything else is **clobbered**. General: riscv64 `t0..=t6, a7`; aarch64
//! `x7..=x17` (`x8`, the number, included); x86_64 `rcx, r11`. Floating point
//! and vector, with the exception flags: riscv64 every `f` and `v` register
//! (the native ABI is `lp64`, which keeps none); aarch64 `v0..=v7`,
//! `v16..=v31`, the predicates, `FFR` and every `Z` bit past the first 128;
//! x86_64 every x87, MMX, XMM, YMM, ZMM, mask and tile register. Every
//! ring-3 stub declares them (`lateout(..) _` for the general ones,
//! [`syscall_asm`](crate::syscall_asm) for the rest), and an `asm!` that
//! issues the trap with values of its own live across it keeps them in
//! callee-saved registers. A kernel may return a floating-point register as
//! it was; if it does not, it returns zero, never another task's value. A
//! task that registered a foreign entry keeps the whole floating-point file
//! across every call: its runtime makes native calls under a program whose
//! own ABI preserves it.
//!
//! What the kernel does with that freedom (Kconfig `SYSCALL_LEAN_ENTRY`,
//! default y): a native task's syscall takes a trap-entry path that does
//! not store the clobbered registers, and returns them **zeroed**, never a
//! kernel value. aarch64 keeps `x7..=x9` (each pairs with a register it
//! stores anyway), x86_64 returns `rcx`/`r11` as `sysret`
//! defines them (the return RIP and RFLAGS). A trap that is not a syscall
//! saves and restores everything; a forked child starts with the clobbered
//! registers zero.
//!
//! **A successful exec does not return**, so none of the above applies to
//! it: the new image starts with every general-purpose register zero but
//! its stack pointer (x86_64: `rcx`/`r11` as `sysret` defines them), both
//! personalities, and a Linux image also without a thread pointer
//! (`TPIDR_EL0` / FS base zero; riscv64's `tp` is a register of the file).
//! Nothing of the old image's file reaches the new one, which may hold
//! another authority (its own filter and row).
//!
//! **A Linux-personality task keeps the Linux ABI**: every
//! register but the documented results is preserved, through the full save
//! (riscv64 and aarch64 tag a task's trap frame at its first entry to user
//! mode; the x86_64 Linux ABI clobbers `rcx`/`r11` as well).
//!
//! ### A 64-bit value on a 32-bit ISA (riscv32, provisional)
//!
//! A 64-bit scalar, argument or result, takes two consecutive registers, low
//! half first, starting at the next free one, odd or even. A handle, a
//! pointer, a length, a count, flags and a register-form message word take one.
//! Documentation/abi.md, "64-bit values on a 32-bit ISA".
//!
//! ### What the kernel must preserve
//!
//! Same rule stated for the register set that applies to it:
//!
//!   * The register contract above. `SyscallOut`-style arms (the
//!     fast-IPC family) may additionally write `x1..=x6`, and MUST write
//!     every one of them on every path — success and failure alike —
//!     because a caller that declares them `lateout` (not `inlateout`) is
//!     entitled to assume the trap clobbers them regardless of outcome; an
//!     arm that writes them only on success reproduces the `trace_dump` bug
//!     `crates/core/libsys` already found and fixed on the RISC-V side.
//!   * `SP_EL0` must be 16-byte aligned at every `_start` entry. Unlike
//!     RISC-V (no stack-alignment trap), `SCTLR_EL1.SA0` — if the kernel
//!     enables it — faults a misaligned `sp` on the very first stack access
//!     in EL0, before any user code runs. The linker starts every segment
//!     of a native image on a page of its own already (W^X); stack
//!     alignment is the loader's job (where it sets the initial `sp`), not
//!     the linker's.
//!   * This target is hard-float (ARMv8.5 baseline,
//!     NEON mandatory) — unlike RISC-V's `imac` baseline, which has no
//!     vector state to save. If any ring-3 program uses NEON, the trap
//!     entry/exit must save/restore `v0..=v31`, `fpsr` and `fpcr` around the
//!     syscall, or a user task's vector registers are silently clobbered by
//!     whatever the kernel's own trap path touches. `crates/core/libsys`'s
//!     wrappers do not use NEON themselves and declare no vector-register
//!     clobbers; that is a statement about `libsys`, not permission for the
//!     kernel to skip saving them for callers that do use NEON elsewhere in
//!     the same task.
//!   * The AArch64 analogue of `crates/core/libsys`'s `rdtime` (the RISC-V `time`
//!     CSR read from ring 3, `scounteren.TM`) is `mrs {}, cntvct_el0`, and it
//!     needs `CNTKCTL_EL1.EL0VCTEN` set for EL0 to read it without trapping.
//!     The kernel sets it at boot, and installs the same vDSO page as on the
//!     other ISAs, so `crates/core/libsys`'s aarch64 `counter` reads
//!     the counter unconditionally: the `VDSO_FLAG_RDTIME_NATIVE` flag
//!     (`vdso_rdtime_native`) tells native from must-trap on the other ISAs.

#![allow(missing_docs, reason = "the constants name registers; the module doc above explains them")]

// ── Register convention constants (documentation aid, not wire format) ──
//
// Plain string/array constants so a scanner or a future doc can name "the
// syscall-number register for ISA X" without restating the literal — see
// the module doc's "Register convention" section above for what each one
// means and why. Not part of any wire format: nothing serializes these:
// they name assembly registers, not bytes that cross the user/kernel
// boundary.

/// RISC-V64: the syscall-number register (`a7`).
pub const REG_NR_RISCV64: &str = "a7";
/// RISC-V64: the up-to-6 argument registers, in order (`a0..=a5`).
pub const REG_ARGS_RISCV64: [&str; 6] = ["a0", "a1", "a2", "a3", "a4", "a5"];
/// RISC-V64: the primary result register (`a0`).
pub const REG_RESULT_RISCV64: &str = "a0";
/// RISC-V64: the fast-IPC family's extra output registers beyond the
/// primary result (`a1..=a6`).
pub const REG_FAST_IPC_OUT_RISCV64: [&str; 6] = ["a1", "a2", "a3", "a4", "a5", "a6"];
/// AArch64: the syscall-number register (`x8`).
pub const REG_NR_AARCH64: &str = "x8";
/// AArch64: the up-to-6 argument registers, in order (`x0..=x5`).
pub const REG_ARGS_AARCH64: [&str; 6] = ["x0", "x1", "x2", "x3", "x4", "x5"];
/// AArch64: the primary result register (`x0`).
pub const REG_RESULT_AARCH64: &str = "x0";
/// AArch64: the fast-IPC family's extra output registers beyond the
/// primary result (`x1..=x6`).
pub const REG_FAST_IPC_OUT_AARCH64: [&str; 6] = ["x1", "x2", "x3", "x4", "x5", "x6"];
/// The value of the second argument register (riscv64 `a1`, aarch64 `x1`,
/// x86_64 `rsi`) on which a kernel built with the canary feature
/// `syscall-abi-canary` flips bit 0 of one callee-saved register (s3, x20,
/// rbx) on the native syscall exit. abitest's callee-saved check passes it,
/// so that check, and only that check, goes red under the canary. Not wire
/// format: no kernel without the feature looks at it.
pub const SYSCALL_ABI_CANARY_A1: u64 = 0x0CA1_1EE5;

// ── Handles ───────────────────────────────────────────────────────────

/// `SYS_CAP_INFO` — what the caller holds, without using it: `a0` a handle (the
/// query that takes none ignores it), `a1` the query, `a2` and `a3` its
/// arguments. Naming a capability is not using one: no right is needed and
/// containment does not apply.
///
///   * [`CAP_INFO_LOOKUP`]: the caller's handle for the capability of type
///     `a2` (a `CapType` raw value) that names resource `a3` (for a kernel-hosted
///     `Endpoint`: `host_key << 32 | badge`; for `ty::IRQ`: the line number, and no bit
///     of the word the kernel stores for the capability is promised); `NotFound` if it holds none,
///     `Invalid` for a type that does not exist.
///   * [`CAP_INFO_LAUNCH`]: the caller's `Cap<Launch>` on the target named at
///     `a0` (`a2` bytes, `cap::launch_name::parse`: an image name or `pkg.`
///     and a package id); `NotFound` if it holds none, `Invalid` for a
///     spelling that names no target.
///   * [`CAP_INFO_SWAP`]: the caller's `Cap<Swap>` on the `[swap.NAME]` row named
///     at `a0` (`a2` bytes); `NotFound` if it holds none, `Invalid` for a
///     spelling no row can have.
///   * [`CAP_INFO_QUERY`]: of the handle `a0`: the type raw value in bits 0..8 and
///     the rights (`CapPerms`, six bits) in bits 8..14 of the result, and in bits 16..24 the classes a
///     directory has above them (`DirRights::above`); the badge in `a1` and the
///     expiry (absolute ns on the MONO clock, 0 none) in `a2` of the reply; for an
///     endpoint the caller serves (`READ`), the word an accept names it by
///     (`ipc_msg::endpoint_word`) in `a3`, 0 for any other handle.
///     `CapStale` for a handle the caller does not hold.
///
/// Foundational case 1 (authority: the handle table is kernel state).
pub const SYS_CAP_INFO: u64 = 1;

/// `SYS_CAP_CLOSE` — `a0` a handle: delete the capability and release what it
/// names, chosen by its type (a file, a socket, an io_ring, a
/// port, a memory object, a range of I/O ports, whose ports close in every
/// thread of the holder that opened them). Only the caller's own slot goes: a copy made from
/// the handle (a DUP over IPC, a spawn's share) stays alive in its holder's
/// table and keeps its mappings; [`SYS_CAP_REVOKE`] is what takes copies back.
/// A memory object is released with the caller's last handle to it, its mapping included; a loan
/// ([`SHM_MAP_LOAN`]) then reads as zeros until it is unmapped. While the caller holds another handle that
/// covers the mapping, the mapping stays.
/// A handle of a type with nothing to release is just deleted. A second close
/// of one handle is `CapStale`. The one call that ends a handle's life.
///
/// Foundational case 1 (authority: a handle's life ends only by its holder).
pub const SYS_CAP_CLOSE: u64 = 2;

/// `SYS_CAP_DERIVE` — `a0` a held capability with `DUP`, `a1` the
/// rights of the copy (a subset of the source's), `a2` its badge (for an
/// endpoint non-zero, the source unbadged; for any other kind 0), `a3` an
/// expiry (absolute ns on the MONO clock; 0 none; the earlier of it and the
/// source's is kept), `a4` the op classes the copy keeps (bit n is class n; 0
/// all the source has). Mints the copy into the
/// caller's table as a child of the source in the warrant tree, so revoking
/// the source ([`SYS_CAP_REVOKE`]) revokes it. Returns the new handle. A
/// kernel-hosted endpoint refuses: its badge is the resource, and only the
/// kernel stamps it.
///
/// The copy is never wider: `CapPerms` for a right, or for a class of 10..=15
/// the source does not hold; `Invalid` for a bit past the classes or a badge on
/// a kind that has none. It mints copies of endpoints, Domains, memory objects,
/// sockets and open files; any other kind is `CapKind`, a directory included
/// (`NODE_SUBDIR` narrows one). A copy of a file has a descriptor of its own
/// (`TableFull` with none left) on the same open file, so it closes and moves by
/// itself. A socket and a memory object stay until the caller's last handle on them
/// is closed, and none of its handles moves while it has another (`CapPerms`): a
/// memory object is lent by a DUP entry. A copy closes past its deadline too, whatever classes it has.
///
/// Foundational case 1 (authority: a child capability enters the warrant tree).
pub const SYS_CAP_DERIVE: u64 = 3;

/// `SYS_CAP_REVOKE` — `a0` a held handle: revoke every capability derived from
/// it (here and in any task they were lent or moved to) and keep it under a new
/// handle, returned; the old value is stale. A server uses it to withdraw what it
/// lent. It returns after the sweep ran every hook the revoke owes (shares and
/// file mappings unmapped on every hart) and no call that had passed its check
/// is under way, with `a1` = 0, or with `a1` = [`CAP_REVOKE_PENDING`] while
/// something is still ending: ask again before relying on it. Only 0 says that it
/// ended: a value this ABI does not name is one more thing owed. `a1` of the call and the second extra result are kept for a
/// deadline and a receipt ([`crate::reserved`]): one is `Invalid` unless 0, the other is 0.
///
/// Foundational case 1 (authority: withdraws what was lent).
pub const SYS_CAP_REVOKE: u64 = 4;

/// [`SYS_CAP_REVOKE`]'s second result, `a1`: the revoke stands and something of what it took is still ending.
pub const CAP_REVOKE_PENDING: u64 = 1;
/// The first extra result of a [`SYS_STOP`] with `STOP_WITHDRAW`: all ended, but one of the Domains had closed what it had lent on from
/// more lenders than the kernel remembers for it, and that stays with who holds it. The lenders can still take it back.
pub const STOP_LOANS_LEFT: u64 = 2;

/// [`SYS_CAP_INFO`] query: find a held capability by type and resource.
pub const CAP_INFO_LOOKUP: u64 = 0;

// Query 1 is retired: it named a directory tree by an absolute path. It is
// never given to another query, and answers `Invalid`.

/// [`SYS_CAP_INFO`] query: read a held capability's type, rights, badge,
/// expiry and, to its server, an endpoint's word.
pub const CAP_INFO_QUERY: u64 = 2;

/// [`SYS_CAP_INFO`] query: the caller's capability on the endpoint NAMED
/// `endpoint.<name>`, `a0` the name's address, `a2` its length (1 to 24
/// bytes), `a3` the rights it must hold (bits 0..8) and must not (bits
/// 8..16). A name no endpoint of the caller's has is read as an interface the
/// kernel hosts (`i2c`): the caller's device of it, wherever the board has it.
/// Returns the lowest-slot such handle; `NotFound` when the caller's
/// topology row grants no such right; `CapStale` when the row grants one
/// and the caller holds none (it fails closed on that); `Invalid`, `Fault`.
/// Told apart by the endpoint, not by its rights or the row's order.
pub const CAP_INFO_ENDPOINT: u64 = 3;

/// [`SYS_CAP_INFO`] query: the caller's launch grant on the target NAMED at
/// `a0`, `a2` its length (1 to `launch_name::TARGET_MAX` bytes). Returns the
/// lowest-slot such handle, which [`SYS_SPAWN_EX`] takes; `NotFound` when the
/// caller holds none, `Invalid` for a name that is no target, `Fault`.
pub const CAP_INFO_LAUNCH: u64 = 4;

/// [`SYS_CAP_INFO`] query: the caller's `Cap<Domain>` with `READ|WRITE` on the live Domain of the
/// `a2`th row it may end, in the order the pressure service ranks them (the most expendable first).
/// The caller's topology row must be the `[pressure_service]` task and hold the `victim.<ROW>`
/// grant of that row. A second lookup of the same Domain answers the same handle; a row that
/// restarted is a new Domain and gets a new handle. `Invalid` when `a2` is past the list,
/// `NotFound` when the caller is not the service, holds no grant for that row or the row is not
/// running. `a3` is 0 for the handle and 1 for the row's `trim_wait_ms` (in milliseconds, as the
/// result, for the service alone; `a2` is then 0); any other `a3` is `Invalid`. `a0` is 0.
pub const CAP_INFO_VICTIM: u64 = 5;
/// [`SYS_CAP_INFO`] query: the caller's `Cap<Swap>` on the `[swap.NAME]` row
/// NAMED at `a0`, `a2` its length (1 to `swap_name::MAX` bytes). Returns the
/// lowest-slot such handle, which `NODE_SWAP_ON` and `NODE_SWAP_OFF` take;
/// `NotFound` when the caller's row grants none for that name, `Invalid` for a
/// spelling no row can have, `Fault`.
pub const CAP_INFO_SWAP: u64 = 6;


// ── Domain and threads ────────────────────────────────────────────────

/// `SYS_SPAWN_EX` — `a0` = a `Cap<Launch>` handle with `EXEC`, `a1 = *mut
/// SpawnReq` (0: no request), `a2` = the path of the image's bytes. The native
/// process creation call: it starts the bytes at the path under the seccomp
/// profile bound to their SHA-256, with the capabilities of the topology row
/// named after the image (digest-bound profile, row, class, budget), when the
/// grant `a0` names is on the image the digest resolves to or on the signed
/// package that carries it. The grant is the authority and the record names
/// its decision; the path only says where the bytes are. A caller finds its
/// grants with [`CAP_INFO_LAUNCH`]. AzOS-micro starts the row the grant names:
/// it has no path, and `a2` is 0. A request block adds: argv, environment and a working
/// directory written into the child as a `StartupBlock` whose address the
/// child receives in `a1` (`x1`) — not `a0`, which the spawn hand-off zeroes
/// as fork's does; a lend list (at most 8 entries, one per `Role`) that
/// MOVES the caller's `Cap<File>` descriptors into the child under the roles
/// it names (`In`, `Out`, `Log`, `Grant(n)`; a `Cap<Shm>`, a POSIX pipe's
/// region, is shared instead: the caller keeps its own), rights kept or
/// lowered, never raised, or lends the console (`Role::Console`, no handle);
/// an entry of kind `MOVE_KIND_ENDPOINT` MOVES a badged endpoint call
/// capability the caller holds with `TRANSFER` (and without `READ`), its
/// badge one a server derived (never one the kernel stamped at seeding),
/// into the child with the call right alone, after every other entry, the
/// badge and the place in the warrant tree kept, into a row whose
/// `receives` list names the endpoint (otherwise `Denied`, or the entry is
/// skipped when `MOVE_F_OFFER` is set); `SPAWN_F_DIE_WITH_PARENT`. The child
/// reads a role by its name; only the Linux personality numbers them
/// (`azos_linux_abi::startup::fd_of`). Returns the
/// child's TID, or `CapStale`, `CapKind`, `CapPerms` for an `a0` that is no
/// `Cap<Launch>` with `EXEC` (checked first, before anything is read),
/// `Denied` (no profile, no row, a grant on another image, a required
/// endpoint the row does not receive), `TableFull`, `Quota` (a region of the
/// list past what the child's row may borrow), `Again` (the row's reservation
/// fits but for what threads that ended ran ahead of their rate, over within
/// their period), `Busy` (it does not fit), `Invalid` (version,
/// limits, unknown flag, a role twice, an empty path or one that climbs
/// above `/`), `NameTooLong` for a path with no NUL in [`PATH_MAX_BYTES`],
/// `Interrupted` or `NoMemory` when a path over 255 bytes gets no buffer,
/// `Fault`, `-1` for an unreadable path. Nothing moves unless the child is released: a spawn refused after
/// the moves puts the descriptors and the directory back, under new handles it
/// writes over the `handle` of their entries in the request, and destroys a
/// handed endpoint copy (its server lends another). What it cannot write there
/// it closes, and answers `Fault`.
///
/// Foundational case 1 (authority: creates a protection domain).
pub const SYS_SPAWN_EX: u64 = 5;

/// `SYS_THREAD_CREATE` — a new thread of the calling
/// task's process. `a0` = user entry PC, `a1` = its stack pointer (16-byte
/// aligned top), `a2` = an argument, `a3` = the address of a 32-bit word its
/// exit clears and futex-wakes (0: none; what a join waits on), `a4` = its
/// thread pointer (`tp` / `TPIDR_EL0` / the FS base), installed before its
/// first instruction: 0 is a thread that starts with a zero thread pointer
/// on every ISA, not the creator's.
///
/// The thread shares the caller's address space, capability table and
/// descriptor table; it is created in the caller's class at its base
/// priority under its seccomp filter. It starts at `a0` with the caller's
/// registers at the call except the stack pointer, the thread pointer and
/// the first argument register, which is 0: the entry sees `(0, stack, arg,
/// ctid, tls)` in its first five argument registers. Returns a handle to the
/// new thread (`ty::THREAD`, `WRITE`, in the table the process's threads
/// share: what [`SYS_IPC_REPLY_DELEGATE`] names it by; no number names a
/// thread), `Again` (the process has as many live threads as this kernel allows
/// one, as many multi-thread processes exist as it allows, the task pool is full,
/// or the process is ending), `TableFull` (no slot for the handle: the
/// thread is not started), `-1` for a caller with no user address space
/// or a zero stack.
///
/// Foundational case 1 (authority: a new schedulable context in the caller's domain).
pub const SYS_THREAD_CREATE: u64 = 6;

/// `SYS_THREAD_EXIT` — end only the calling thread, with `a0` as
/// its code (a thread's code is reported to nobody). Its clear-tid word is
/// cleared and woken. The process's last thread ending ends the process; a
/// process's first thread (its leader) that ends while others run waits in
/// the kernel for them and then reports. `SYS_EXIT` from any thread ends the
/// whole process (every other thread is stopped). Does not return.
///
/// Foundational case 1 (protection: only the kernel can retire a context and its stack).
pub const SYS_THREAD_EXIT: u64 = 7;

/// `SYS_EXIT` — `a0` = the exit code, 16 bits (the rest is masked off). Ends
/// the whole process (every thread of it) with the exit note
/// `exit_note::ExitNote::Exited(a0 & 0xffff)`, which the parent learns from the
/// wait op of its domain. Does not return.
///
/// Foundational case 1 (protection: only the kernel can tear a domain down).
pub const SYS_EXIT: u64 = 8;

/// `SYS_STOP` — `a0 = domain` (a `ty::DOMAIN` handle with `WRITE`, the one
/// `SpawnReq::domain_cap` gives), `a1 = how` (`KILL_REQUEST` | `KILL_FORCE`),
/// `a2 = reason` (a `ushell::StopReason` word: a reason of the native table and
/// the caller's tag), `a3 = flags` (`KILL_SUBTREE`, `STOP_WITHDRAW`), `a4 = 0` (reserved for a
/// grace deadline; any other word is `Invalid`). Tell every task of that
/// Domain to stop (with `KILL_SUBTREE`, of every Domain started beneath it too,
/// whatever parent it hangs under now, and also once that Domain ended).
/// Holding the handle is the whole authority: no ancestry is looked at. A
/// reason outside the table is `Invalid`, a word that is no live handle of the
/// caller `CapStale`, a handle without `WRITE` `CapPerms`, the caller's own
/// Domain `Invalid`, a Domain with no task to stop `NoTask` (with
/// `STOP_WITHDRAW` it is 0 when an earlier call asked the same). Every
/// build that spawns has it. The reason goes into each target's
/// stop record. A request wakes the targets' interruptible waits with
/// `Interrupted`; force also ends each at its next return to user mode (or at that
/// wake) with the exit note `Stopped { forced: true, reason }`, by the path a
/// user-mode fault takes, never inside a syscall. Returns how many tasks were
/// told (at least 1).
///
/// Foundational case 1 (authority: a forced stop of another task).
pub const SYS_STOP: u64 = 9;

/// `SYS_GETPID` — of the foreign family ([`crate::foreign`]): the process id of
/// the foreign program the calling thread hosts (its group leader's task id).
/// `Unsupported` to a thread that registered no foreign entry: a native process
/// is `DOMAIN_SELF`, and has a number only to print (`invoke::DOMAIN_LABEL`).
/// Answered before the dispatch table, so either answer is the cost of a trap
/// and no more.
///
/// Foundational case 1 (the caller's identity is a kernel fact).
pub const SYS_GETPID: u64 = 10;

/// `DOMAIN_SUBREAPER` op: read the mark.
pub const SUBREAPER_GET: u64 = 0;

/// `DOMAIN_SUBREAPER` op: mark the caller.
pub const SUBREAPER_SET: u64 = 1;

/// `DOMAIN_SUBREAPER` op: clear the mark.
pub const SUBREAPER_CLEAR: u64 = 2;

/// The record of `DOMAIN_TASKINFO`. It grows at the end only: a kernel with a
/// longer one takes any buffer from this size up, writes what fits and answers
/// how much, so this size stays the least for ever. `STATFS_BYTES` follows
/// the same rule. Six `u64`s (tid, priority, voluntary
/// and preempted switches, hart, parent).
pub const TASKINFO_BYTES: usize = 6 * 8;
/// The `u64` of `DOMAIN_TASKINFO` that holds the id of the caller's
/// process's parent: the task that started or forked it, or the one that
/// adopted it when its parent ended; 0 for none. An id to print, which
/// names nothing the caller may act on.
pub const TASKINFO_PARENT: usize = 5;
/// The bit of `w2` of `DOMAIN_TASKINFO` that asks a kernel built with
/// `PMM_COUNTERS` to also print its allocator counters to the kernel console;
/// a kernel without them ignores it. Any other bit of `w2` is `Invalid`.
pub const TASKINFO_PMM_SNAPSHOT: u64 = 1;

/// Largest module `DOMAIN_MODULE_VERIFY` hashes: 4 MiB, which
/// bounds one call's kernel time.
pub const MODULE_MAX_BYTES: u64 = 4 << 20;

/// Longest name `DOMAIN_MODULE_VERIFY` takes: an 8.3 name with its dot. A
/// longer one is `Invalid`. It may only grow.
pub const MODULE_NAME_MAX: usize = 12;


// ── Time and scheduling ───────────────────────────────────────────────

/// `SYS_YIELD` — give the hart to another ready task of the same or a higher
/// priority. Returns 0. Answered before the dispatch table, like
/// [`SYS_GETPID`].
///
/// Foundational case 2 (block/wake: hands the hart to another task).
pub const SYS_YIELD: u64 = 11;

/// `SYS_SLEEP_UNTIL` — block until an absolute deadline. `a0` = nanoseconds
/// on the monotonic clock, converted to ticks rounding up
/// (`crate::time::ns_to_ticks_ceil`); `a1` = flags ([`SLEEP_RELATIVE`]), any
/// other bit `Invalid`. On a 32-bit ISA the deadline is `a0` and `a1` and the
/// flags are `a2` ([`sleep_args`]).
///
/// `0`: the caller blocked and the counter has reached the deadline. `1`: the
/// deadline had already passed at entry; the caller did not block.
///
/// Foundational case 2 (block/wake: sleeps until a deadline).
pub const SYS_SLEEP_UNTIL: u64 = 12;

/// `SYS_SCHEDCTL` (N6b) — `a0` = the target: 0 for the caller, or a handle
/// with `WRITE`, a `Cap<Thread>` of the caller's process or a child's
/// `Cap<Domain>` (a handle that names another task than the caller is refused
/// with `Refused` for now; a task id is no handle), `a1` = class ([`SCHEDCTL_CLASS_FAIR`],
/// [`SCHEDCTL_CLASS_RT`] or [`SCHEDCTL_CLASS_DL`], the `azos_sched::sc::Class`
/// numbers), `a2` = base priority (fair: `RT_PRIORITY_THRESHOLD..IDLE`;
/// RT and DL: a band level, `< RT_PRIORITY_THRESHOLD`), `a3` = the runtime
/// per period in ns (RT: the budget the task declares; DL: the reservation),
/// `a4` = the period in ns (the relative deadline is the period), each a whole
/// number of µs (a finer time is `Invalid`, never rounded), `a5` = a `time` endpoint capability (`endpoint = "time"`). RT and DL need
/// the warrant with `WRITE`, checked FIRST; a refusal is recorded
/// (`SAFETY_CAP_DENIED_TYPED`), so a task cannot promote itself. Fair needs
/// it only for a priority more favoured than the caller's base priority, and
/// cannot leave the band or a reservation (`Busy`); it gives up the real-time
/// class of the caller's row, and the memory that class pinned. Returns 0,
/// `Invalid` (a priority outside the class's range, zero
/// or malformed RT or DL times, a needed warrant word wider than 32 bits), `Refused`,
/// `CapKind` (a word that is no Thread or Domain handle), `Busy` (DL on a
/// task that already holds a reservation, or fair from RT/DL), `Unsupported`
/// (an unknown class, or one compiled out), admission's refusal (`Refusal::errno`: `Busy`
/// no CPU the caller may use has room or passes the response-time analysis, `Denied` the Domain's `rt_time` envelope row holds it), the
/// capability's `CapStale` / `CapKind` / `CapPerms`, or `Contained`
/// (`E_CONTAINED`: containment holds the warrant's `WRITE`).
///
/// Foundational case 1 (authority: priority, class and affinity of a task).
pub const SYS_SCHEDCTL: u64 = 13;

/// `SYS_SLEEP_UNTIL` flag (`a1`): `a0` is a duration in nanoseconds from now,
/// not a deadline.
pub const SLEEP_RELATIVE: u64 = 1;

/// The first three argument registers of a [`SYS_SLEEP_UNTIL`] on a `bits`-bit ISA.
pub const fn sleep_args(ns: u64, flags: u64, bits: u32) -> [u64; 3] {
    let (lo, hi) = crate::invoke::split_words(ns, bits);
    if bits < 64 {
        [lo, hi, flags]
    } else {
        [ns, flags, 0]
    }
}

/// `(ns, flags)` back from the registers of [`sleep_args`].
pub const fn sleep_words(a: &[u64; 6], bits: u32) -> (u64, u64) {
    if bits < 64 {
        (crate::invoke::join_words(a[0], a[1], bits), a[2])
    } else {
        (a[0], a[1])
    }
}

/// [`SYS_SCHEDCTL`] class: deadline (an EDF + CBS reservation).
pub const SCHEDCTL_CLASS_DL: u64 = 1;

/// [`SYS_SCHEDCTL`] class: the fixed-priority RT band.
pub const SCHEDCTL_CLASS_RT: u64 = 2;

/// [`SYS_SCHEDCTL`] class: fair.
pub const SCHEDCTL_CLASS_FAIR: u64 = 3;

/// [`SYS_SCHEDCTL`] hint (not a class): `a1` = this, `a2` = the caller's QoS
/// hint ([`QOS_DEFAULT`]..=[`QOS_BACKGROUND`], 0..=3). Caller only, no warrant
/// (a hint grants nothing; it only says what the task wants), the class and
/// priority are untouched. Returns 0, or `Invalid` for a level above 3.
/// Recorded in the task's scheduling context. The timer heap reads it: a fair
/// task's timers may fire late by its tier's slack (Kconfig
/// `QOS_TIMER_TOLERANCE`, `QOS_SLACK_*_US`) and share wake-ups; a real-time
/// or deadline task's never do, whatever it says.
pub const SCHEDCTL_HINT_QOS: u64 = 4;

/// Reserved [`SYS_SCHEDCTL`] selector: set the CPU affinity of the Thread or
/// Domain the capability in `a0` names. `a2` is the user address of a CPU mask
/// and `a3` its length in bytes; never a task id. `Unsupported` until a
/// kernel serves it.
pub const SCHEDCTL_AFFINITY: u64 = 5;

/// QoS hint: no statement (every task starts here).
pub const QOS_DEFAULT: u32 = 0;

/// QoS hint: latency matters more than throughput (interactive, a control
/// loop that is not real-time).
pub const QOS_LATENCY: u32 = 1;

/// QoS hint: throughput matters more than latency (a batch job).
pub const QOS_THROUGHPUT: u32 = 2;

/// QoS hint: may be delayed for energy (housekeeping, a sync, a poll nobody
/// waits for).
pub const QOS_BACKGROUND: u32 = 3;


// ── Memory ────────────────────────────────────────────────────────────

/// `SYS_MO_CREATE` — creates a MemObj (`azos_ipc::memobj`) of
/// `a0 = page_count` pages and mints a `Cap<Shm>` into the caller's cap-table.
///
/// `a1` is the creation word (the plain values `0` and `1` are the access mode alone):
///
/// | bits    | field                                                              |
/// |---------|--------------------------------------------------------------------|
/// | `1:0`   | access mode: 0 = ReadOnly, 1 = ReadWrite                           |
/// | `15:8`  | kind: [`SHM_KIND_ANON`], or [`SHM_KIND_CONTIG`] (one physical run, for memory a device DMAs; Paged and Phys are the kernel's) |
/// | `23:16` | attributes: [`SHM_ATTR_SWAPPABLE`], [`SHM_ATTR_NO_KERNEL_MAP`], [`SHM_ATTR_VOLATILE`] (`SHM_ATTR_KNOWN`; [`SHM_ATTR_RETAIN`] and [`SHM_ATTR_SECRET`] are reserved) |
/// | `24`    | [`SHM_CREATE_CLONE`]: make a copy-on-write snapshot of the object the capability in `a2` names (`READ`); `a0` must then be 0 or the source's page count |
/// | `27:25` | block class ([`SHM_CLASS_SHIFT`]): reserved, any value but 0 is `Invalid` |
/// | `31:28` | mobility class ([`crate::mobility`]): 0 = pinned, any other value is `Invalid` |
///
/// Any other bit set is `Invalid`. `a2` is the clone's source, a whole handle word, and 0 without bit 24.
///
/// Returns the raw `CapHandle` as `i64` (positive) on success, or
/// `-Status` on failure: `Quota` when the caller's Domain has its share of
/// memory objects, or its page budget or its kernel memory has no room for this
/// one (what the caller holds is what to give back); `TableFull` when the
/// machine's table of memory objects or the caller's handle table has no free
/// slot; `NoMemory` when the machine has no free page, or no contiguous run of
/// that length for [`SHM_KIND_CONTIG`]; `Invalid` for the words; `Denied` when a
/// policy forbids an object of that size. The Domain's share is asked first. A
/// clone also answers the refusals of its source: `CapStale`, `CapKind`,
/// `CapPerms`, `Contained`, `Busy`, `Purged`. A refusal leaves nothing behind.
/// The frames are charged to the caller's Domain.
///
/// Foundational case 1 (authority: mints a memory-object capability, frames charged to the domain).
pub const SYS_MO_CREATE: u64 = 14;

/// `SYS_MO_MAP` — map memory into the caller's address space. `a0` names what:
/// a `Cap<Shm>` handle (a region), or 0 (anonymous memory).
///
/// **A region** (`a0` a handle, `a1` 0): maps it with the region's own access
/// mode and returns the base address, or `-Status`. Requires `READ` and `MAP`; a
/// writable region also requires `WRITE`, which containment refuses (`Contained`). The
/// mapping is recorded, one per task and region, and [`SYS_MO_UNMAP`] removes
/// it before it gives back the caller's references. In order: `CapStale` /
/// `CapKind` / `CapPerms` / `Contained` for the capability; `Invalid` for a
/// kernel caller; `Busy` when the caller already maps the region; `BadHandle`
/// when the region has no room for another holder; `Quota` when another Domain
/// made the region and what the caller borrows has no room for it, or the caller
/// would own it past its share of objects; `Purged` when the region
/// was created volatile ([`SHM_ATTR_VOLATILE`]) and reclaim took its frames;
/// `NoMemory` when the pages could not be mapped (the reference is kept then,
/// until the caller exits); `Busy` also when the caller has a real-time thread
/// and a page of the swappable region is out (`invoke::MEMOBJ_RESTORE` brings it
/// back first, in the caller's setup phase).
/// With [`SHM_MAP_LOAN`] in `a1`: the map of an object its lender can take back.
/// With [`SHM_MAP_OP_PROTECT`] in `a1`: the protect form.
///
/// **Anonymous memory** (`a0` 0): `a1` the address hint (for a native task
/// read only when it is the break, which then goes before an address given
/// back; a Linux task's mmap honours it in its mmap area), `a2` the length (capped at
/// `azos_mm::pager::MAX_MAP_BYTES`), `a3` the protection
/// ([`crate::mem::Prot`]; `NONE` reserves the range and maps nothing; a bit
/// it does not name is refused with `Invalid`, so W^X holds for ring 3 by
/// construction), `a4` the flags ([`crate::mem::MapFlags::ANON`]: `POPULATE`
/// and `LOCKED` commit now; `EXACT` below; `GUARDS` leaves the first and the last
/// page of the range unmapped, `Invalid` with `EXACT` or under three pages; any
/// other bit `Invalid`). Returns
/// the address, `Quota` when the Domain's page budget has no room for the whole
/// range, `Invalid` for no length, or `NoMemory` for more than one map may take or
/// when no address or frame is left.
///
/// With `MapFlags::EXACT`: exactly at `a1`, inside the module window of the
/// caller's kind of module host (set by Kconfig), while the caller's process
/// holds a live module token; `Refused` without one, `Invalid` outside
/// the window, unaligned, `PROT_NONE` or over a page the kernel maps,
/// `Exists` over a mapped page, `Quota` as above, `NoMemory` (nothing stays mapped). The break
/// does not move (`crates/core/syscall/src/module_window.rs`).
/// A task of a foreign personality has that personality's rules instead.
///
/// A handle that is not memory is `CapKind`.
///
/// Foundational case 1 (protection: only the kernel edits the page tables).
pub const SYS_MO_MAP: u64 = 15;

/// `SYS_MO_UNMAP` — `a0` names what goes: a `Cap<Shm>` handle, or 0.
///
/// **A region** (`a0` a handle): removes the caller's mapping of it, then
/// gives back every reference the caller holds on it (the creation
/// reference, the acquire op's and [`SYS_MO_MAP`]'s); frees all backing pages
/// when no task holds one. Requires `READ`. The cap **is revoked** by the same
/// call, so the references go with it; one that a failed [`SYS_MO_MAP`] kept
/// stays until the caller exits. `BadHandle` when the caller holds no reference.
/// With another usable handle on the region the caller loses this one alone: the mapping stays while the others cover it.
///
/// **Anonymous memory** (`a0` 0): `a1` the address, `a2` the length of the
/// range to unmap (rounded up to a page, in the user half, at most
/// `azos_mm::pager::MAX_MAP_BYTES`). `Invalid` for an address that is not
/// page-aligned or another range it refuses. A loan ([`SHM_MAP_LOAN`]) ends here,
/// whole: its mapping, its page and every reference the caller holds on the object.
///
/// A handle that is not memory is `CapKind`.
///
/// Foundational case 1 (protection: only the kernel edits the page tables).
pub const SYS_MO_UNMAP: u64 = 16;

/// [`SYS_MO_CREATE`] creation word: shift of the kind field.
pub const SHM_CREATE_KIND_SHIFT: u32 = 8;

/// [`SYS_MO_CREATE`] creation word: shift of the attribute field.
pub const SHM_CREATE_ATTR_SHIFT: u32 = 16;

/// [`SYS_MO_CREATE`] creation word: clone the object `a2` names.
pub const SHM_CREATE_CLONE: u64 = 1 << 24;

/// MemObj kind: zero-filled anonymous frames.
pub const SHM_KIND_ANON: u64 = 0;

/// MemObj kind: zero-filled frames in one physically contiguous run, charged to
/// the creator's Domain like an Anon object's, and visible to a device. What a
/// stream's arena is made of (`azos_devif::sound`, `azos_devif::display`): the
/// kernel then has one bus address for it. Fails with `NoMemory` when no run of
/// that length is free, which is why a client makes its arena once, early.
/// Not with [`SHM_ATTR_VOLATILE`] or [`SHM_ATTR_SWAPPABLE`] (`Invalid`).
pub const SHM_KIND_CONTIG: u64 = 2;

/// MemObj attribute: memory pressure on the Domain that owns the object may
/// compress its pages and write them to swap; the fault of any mapper brings a
/// page back. An object with a mapper whose Domain is `mem = "locked"` or whose
/// process is real-time is never taken. The kernel does not read the object
/// through the direct map (as [`SHM_ATTR_NO_KERNEL_MAP`], except for the futex
/// word of a mapped page), and its owner cannot MOVE it nor clone it while a
/// page is out (`Busy`). Anon objects only, not with [`SHM_ATTR_VOLATILE`]
/// (`Invalid`).
pub const SHM_ATTR_SWAPPABLE: u64 = 1;

/// MemObj attribute: the kernel never reads the object through the direct map
/// (so a `notify` word cannot live in it).
pub const SHM_ATTR_NO_KERNEL_MAP: u64 = 2;

/// MemObj attribute: purgeable. The owner marks the object droppable with the
/// kernel-hosted `MemCtl` interface; under memory pressure the kernel then
/// takes its frames whole, without writing them, and a later [`SYS_MO_MAP`]
/// answers `Purged`. Anon objects only.
pub const SHM_ATTR_VOLATILE: u64 = 4;

/// Reserved MemObj attribute: a creation that carries it is `Invalid` until a
/// kernel serves it. The object will outlive its holder's exit to be taken over
/// by a successor, never leaving its Domain without the `TRANSFER` right.
pub const SHM_ATTR_RETAIN: u64 = 1 << 4;

/// Reserved MemObj attribute: the frames hold a secret. A creation that
/// carries it is `Invalid` until a kernel serves it. Once served it is never
/// combined with [`SHM_ATTR_SWAPPABLE`], [`SHM_ATTR_VOLATILE`] (together
/// [`SHM_ATTR_SECRET_EXCLUDES`]), [`SHM_KIND_CONTIG`] or [`SHM_CREATE_CLONE`]:
/// each of those is `Invalid` with it, so what a secret object does cannot
/// drift.
pub const SHM_ATTR_SECRET: u64 = 1 << 3;

/// The attributes [`SHM_ATTR_SECRET`] refuses to share a creation word with.
pub const SHM_ATTR_SECRET_EXCLUDES: u64 = SHM_ATTR_SWAPPABLE | SHM_ATTR_VOLATILE;

/// Every attribute a [`SYS_MO_CREATE`] creation word may carry; any other bit
/// of `23:16` is `Invalid`. Canaries `memobj-retain-known-canary` and
/// `memobj-secret-known-canary`: [`SHM_ATTR_RETAIN`], respectively
/// [`SHM_ATTR_SECRET`], is one.
pub const SHM_ATTR_KNOWN: u64 = SHM_ATTR_SWAPPABLE | SHM_ATTR_NO_KERNEL_MAP | SHM_ATTR_VOLATILE
    | if cfg!(feature = "memobj-retain-known-canary") { SHM_ATTR_RETAIN } else { 0 }
    | if cfg!(feature = "memobj-secret-known-canary") { SHM_ATTR_SECRET } else { 0 };

/// Shift of the block class in a [`SYS_MO_CREATE`] creation word (`27:25`).
pub const SHM_CLASS_SHIFT: u32 = 25;
/// The block class field of the creation word.
pub const SHM_CLASS_MASK: u64 = 0x7 << SHM_CLASS_SHIFT;
/// Reserved block class 0: the base page.
pub const SHM_CLASS_BASE: u64 = 0;
/// Reserved block class 1: 64 KiB blocks.
pub const SHM_CLASS_64K: u64 = 1;
/// Reserved block class 2: 2 MiB blocks.
pub const SHM_CLASS_2M: u64 = 2;
/// Reserved block class 3: 1 GiB blocks.
pub const SHM_CLASS_1G: u64 = 3;
/// The block class a creation word names, 0..=7. Values 4..=7 are `Invalid`
/// always; once a class is served, one the platform cannot serve is `Invalid`,
/// not `NoMemory`. With [`SHM_CREATE_CLONE`] the class is 0 or the source's,
/// else `Invalid`. `a0` stays a count of base pages and is a multiple of the
/// block when a class is set.
#[inline]
pub const fn shm_class(raw: u64) -> u64 {
    (raw & SHM_CLASS_MASK) >> SHM_CLASS_SHIFT
}
/// The block class bits the kernel accepts in a creation word: none until a
/// class is served. Canary `memobj-class-known-canary`: the whole field.
pub const SHM_CLASS_SERVED: u64 = if cfg!(feature = "memobj-class-known-canary") { SHM_CLASS_MASK } else { 0 };

/// [`SYS_MO_MAP`] `a1` flag: the protect form. Instead of mapping, change
/// the access of the caller's mapping of the object the capability (`READ`)
/// names: read-only, or with [`SHM_MAP_PROT_WRITE`] writable again, never past
/// what the map was allowed (`CapPerms`), nor while the object has frames a
/// clone shares (`CapPerms`, `Busy`).
/// `BadHandle` when the caller has no mapping of it. `a1 = 0` maps.
pub const SHM_MAP_OP_PROTECT: u64 = 1 << 8;

/// [`SHM_MAP_OP_PROTECT`]: the mapping is to be writable.
pub const SHM_MAP_PROT_WRITE: u64 = 1;

/// [`SYS_MO_MAP`] `a1` flag: map an object another Domain lent. When the lender takes it back (a revoke, a
/// purge, its exit), the mapping stays and reads as zeros, then as what the holder itself writes there; the
/// lender sees none of it. So does a page of a swappable object that cannot be brought back. Without the flag
/// the pages go, and a touch ends the task.
///
/// A loan ends by its address ([`SYS_MO_UNMAP`] with `a0` 0), whole, held or lost. Closing the last handle to
/// the object loses it, as the lender's revoke does. It costs its holder one page.
pub const SHM_MAP_LOAN: u64 = 1 << 10;

/// Reserved [`SYS_MO_MAP`] `a1` flag: map with memory tags (aarch64 MTE). One
/// flag bit, `Invalid` until a kernel serves it, and `Unsupported` where the
/// ISA has no tags.
pub const SHM_MAP_TAGGED: u64 = 1 << 9;

// ── IPC ───────────────────────────────────────────────────────────────

/// The call family has two forms. In the **register form** (`a1 == 0` for the
/// call and the reply, `a0 == 0` for the accept) a message is up to four words
/// in registers and carries no capability and no deadline; the fast path
/// (Kconfig `IPC_FASTPATH`) takes only this form. In the **descriptor form**
/// `a1` (`a0` for the accept) points at a `MsgDesc` in user memory: up to
/// Kconfig `IPC_MSG_INLINE_WORDS` words, `IPC_MSG_MAX_CAPS` capability
/// entries, a deadline and a label. Both forms queue on the same endpoint. A
/// register-form accept names four words and one capability (`a6`): it takes
/// a descriptor-form call that fits them (at most four words, at most one
/// capability, no deadline, no label bit of its own; the badge is not
/// reported, as for a register-form call) and refuses any other: that call
/// ends `MsgForm`, the server sees nothing and every capability it carried
/// is back in the caller's table (what the registers
/// cannot name would sit unnamed in the server's table). A descriptor-form
/// accept takes every call.

/// `SYS_IPC_CALL` — `a0 = Cap<Endpoint>` (`WRITE`), `a1` = the form.
///
/// **Register form** (`a1 == 0`): `a2..a5` = the four message words. Returns
/// 0 when answered, with the four reply words in `a1..a4`, or a negative code.
/// The status has a register of its own: a reply word may hold any value;
/// `MsgForm` when the capability is badged (only the descriptor form delivers a badge).
///
/// **Descriptor form** (`a1 = *mut MsgDesc`): the call's words and capability
/// entries, moved to the serving task all or nothing (`MSG_KEEP` keeps the
/// MOVE entries on a refusal), with the badge of the capability in `a0`
/// recorded for the server. The answer is written over `*a1` (its words, the
/// receiver's handles of the capabilities the reply moved, `n_words`,
/// `n_caps`). Returns 0 when answered. `Invalid` for a descriptor the kernel
/// refuses (version, counts above its limits, a mode other than MOVE/DUP,
/// non-zero `flags` bits other than `MSG_KEEP`, a `label` with a reserved
/// bit, or a `clock_id` other than `ClockId::MONO`, the one clock served);
/// `Deadline` when the descriptor's `deadline` (absolute ns on `MONO`, 0 =
/// none) is at or before now: refused before the call is queued, nothing
/// moved, one `deadline-expired` decision record; the server reads the same
/// `deadline` and `clock_id` in the descriptor it accepts; `Admission` when the
/// deadline is one the server's scheduling context cannot meet (its
/// reservation's relative deadline is longer than the time left, or its
/// per-call budget does not fit the time or the budget the caller's own
/// reservation has left): refused before the call is queued, nothing moved,
/// one `call-admission` record, and `*a1` holds the counter-offer
/// (`words[0]` the receipt: the caller's Domain's own id for the record, as
/// `vdso::VTP_LAST_DECISION`, 0 when none is handed out; `words[1]` 1 for a deadline, 2
/// for a budget; `words[2]` the offered deadline in ns or budget in us;
/// `deadline` the offered deadline); a call with a deadline lends the caller
/// to its server (a passive server runs on the caller's reservation);
/// `RtProxy` when the caller is a real-time task and the endpoint a proxy
/// (the topology names it `endpoint.rpc-<service>`: a service on another
/// node), refused before the call is queued, one `cap-denial` record;
/// `MsgForm` (see above); `Fault`.
///
/// A capability that left the caller's table and came back after a failed call
/// (`MsgForm`, `Deadline` with the call still queued, `Deadlock`, `Quota`, `-1`
/// for a call that was not queued) has a new handle, with the rights and
/// deadline its entry asked for: the kernel writes it over that entry's
/// `handle` in `*a1`, and the rest of `*a1` reads as sent. The word the call
/// was made with stays stale. An entry not rewritten did not come back: its
/// word is live only if it never left. `Fault` when `*a1` cannot be written:
/// the capabilities only it would name are then closed.
///
/// Both forms: `a0` is resolved through the caller's own capability table,
/// demanding `WRITE` on a `Cap<Endpoint>`; the request is queued on that
/// endpoint and the task serving it is woken. The resolution is
/// `cap_store::get`, so it is also refused while degraded mode is armed: a
/// contained task may still report on the console, but it may not open new
/// service requests. `-1` when the capability does not resolve, carries no
/// `WRITE`, names an endpoint no task serves yet (one code on purpose: which
/// of them it was tells a caller about capabilities it does not hold), the
/// call was given up without an answer, or a transfer was refused; the
/// completion codes of `error::Status` `PeerDied` (the serving task died with
/// the call queued or in service) and `Revoked` (the endpoint was destroyed
/// while the call was queued or in service); `Deadlock` when the call lends
/// the caller to its server and that wait would close a cycle of owners or
/// put the caller behind more than Kconfig `PI_MAX_DEPTH` of them: refused
/// before it is queued, one `wait-cycle` or `wait-depth` record. A proxy
/// endpoint (a service on another node) reports a lost link in the reply,
/// `azos_idl::IdlError::NoConnection`, not as a code here.
///
/// Foundational case 2 (block/wake: the caller sleeps until the server
/// replies), and 1 when the message moves capabilities.
pub const SYS_IPC_CALL: u64 = 21;

/// `SYS_IPC_ACCEPT` — a server takes the next request on an endpoint it
/// serves, blocking (up to eight wakes).
///
/// **Register form** (`a0 == 0`): `a0` = the handle of the exchange (the reply
/// warrant's name), `a1` = the endpoint the call came through
/// (`ipc_msg::endpoint_word`, never the caller), `a2..a5` = the four request
/// words, `a6` = the server's handle of the capability the call moved, or a
/// sentinel; `-1` when nothing arrived. A descriptor-form call that does not
/// fit the registers (see above) is refused (`MsgForm` to its caller) and
/// the accept goes on to the next.
///
/// **Descriptor form** (`a0 = *mut MsgDesc`): the request is written into
/// `*a0`: its words, the server's handles of the moved capabilities, the
/// endpoint it came through (`MsgDesc::endpoint`), and for a descriptor-form
/// call the badge and `MSG_BADGED`. Returns the call's
/// handle (`>= 0`), -1 when nothing arrived, `Fault` (the call stays
/// accepted, its handle is lost and the capabilities it moved are closed). Writes no
/// register but `a0`. `a1` = flags: [`IPC_ACCEPT_F_POLL`] takes a queued call
/// or answers `Again` at once, never blocking; any other bit is `Invalid`.
/// The written descriptor carries `MSG_MORE` when another call is queued for
/// this server.
///
/// `n_caps` of `*a0` is read first: the most capabilities the server takes with
/// this message, 0 to `MSG_CAPS_MAX` (more is `Invalid`). A call that moves
/// more ends `MsgForm` and keeps them, whether it waits in the queue or comes
/// while the declaration stands. A thread that never declared takes any.
/// Every other byte of `*a0` past its header is 0, or the accept is `Invalid`
/// and takes no call. What an accept asks for grows only by a flag of `a1`.
///
/// Foundational case 2 (block/wake: the server sleeps until a call arrives).
pub const SYS_IPC_ACCEPT: u64 = 22;

/// [`SYS_IPC_ACCEPT`] descriptor form, `a1`: do not block. A server that waits
/// in [`SYS_PORT_WAIT`] for its calls ([`PORT_SRC_CALLS`]) takes them with it,
/// so a call withdrawn between the event and the accept costs one `Again`,
/// not a sleep that no other source can end.
pub const IPC_ACCEPT_F_POLL: u64 = 1;

/// `SYS_IPC_REPLY` — answer, as the holder of the call's reply warrant, once.
/// `a0` = the call handle from the accept.
///
/// **Register form** (`a1 == 0`): `a2..a5` = the four reply words. Returns 0
/// delivered, `Over` for a stale handle, `-1` for any other refusal.
///
/// **Descriptor form** (`a1 = *mut MsgDesc`): the reply's words go to the
/// caller and its capability entries move to the caller's table all or
/// nothing, before the answer is published. To a register-form call only the
/// first four words travel and no capability may (`Invalid`). A reply that
/// moves more capabilities than the caller's descriptor declared
/// (`reply_caps`) is `MsgForm`, and one that moves a memory object the caller
/// may not borrow or own (`DOMAIN_MEMORY`) is `Quota`: nothing moved, and the
/// call still waits for an answer. Returns 0;
/// `NotOwner` when the caller does not hold the warrant of an unanswered call
/// (checked first, so a call already over also reads `NotOwner` here); `Over`
/// when the call ended
/// between that check and the answer; `Invalid`, `Fault`, -1 for a refused
/// transfer. The capabilities of a reply refused after they moved come back
/// under new handles, which the kernel writes over their entries in `*a1`, as
/// for a failed [`SYS_IPC_CALL`]. When it cannot, it closes them and answers
/// `Fault`.
///
/// Foundational case 2 (block/wake: wakes the caller of the exchange), and 1
/// when the reply moves capabilities.
pub const SYS_IPC_REPLY: u64 = 23;

/// `SYS_IPC_REPLY_ACCEPT` — a server's register-form reply and its next
/// register-form accept in one trap. `a0` = the handle from the previous
/// accept, `a2..a5` = the four reply words. `a1` = 0. It answers the exchange in hand
/// and then blocks for the next request on the caller's own endpoints: the
/// server side of the loop `vsbench` runs on the hot path.
///
/// Fail-fast. A reply that is not delivered
/// accepts nothing and returns at once: `Over` for a stale handle, `NotOwner`
/// for any other refusal. A delivered reply continues exactly as the register-form
/// [`SYS_IPC_ACCEPT`]: `a0` = the next handle with `a1` = its endpoint and
/// `a2..a5` = its words, or `-1` when nothing arrived within the accept's
/// eight wakes.
///
/// Foundational case 2 (block/wake: reply, then sleep for the next call).
pub const SYS_IPC_REPLY_ACCEPT: u64 = 17;

/// `SYS_IPC_REPLY_DELEGATE` — `a0` = call handle, `a1` = a Thread handle
/// (`ty::THREAD` with `WRITE`, from [`SYS_THREAD_CREATE`]) of the caller's
/// table. Move the reply warrant: from then on only that thread may answer
/// (`SYS_IPC_REPLY` or `SYS_IPC_REPLY_ACCEPT`), once. Returns 0, `Over` when
/// the call is over, `NotOwner` when the caller does not hold the warrant,
/// `CapStale` when `a1` is no live Thread handle of the caller (a task id is
/// not one; the thread ended), `CapKind` for a handle of another type,
/// `CapPerms` without `WRITE`, `PeerDied` when the thread ended during the move
/// (the call is completed with that). A Thread handle never leaves its
/// process: a warrant addressed to another process is the warrant
/// foundation's, not this call's.
///
/// Foundational case 2 (block/wake: hands the pending caller to another
/// server), and 1 (authority over the exchange).
pub const SYS_IPC_REPLY_DELEGATE: u64 = 24;

/// `SYS_RING_SETUP` — allocates an io_ring and mints a
/// `Cap<IoRing>` into the caller's cap-table.
///
/// `a0 = out_ptr` (8 bytes, `u64 LE`): ring 3 receives the user address
/// of the ring page, mapped user RW and never executable, as a physical
/// range of the task's address space, and unmapped by [`SYS_CAP_CLOSE`]; a kernel
/// caller receives the physical address. `a1` is the mobility class
/// ([`crate::mobility`], 0 = pinned) and `a2` the entries of the submission queue: 0 for the
/// default, or a power of two from [`crate::io_ring::SQ_SIZE`] to Kconfig `IORING_SQ_MAX`
/// ([`crate::io_ring::Geometry::sized`]). Another mobility class or size
/// answers `Invalid` and allocates nothing.
///
/// Returns the raw `CapHandle` as `i64` (positive) on success, or
/// `-Status` (`NoMemory`, also when the page cannot be mapped; `TableFull`,
/// also when the caller has its share of the rings or only the places kept
/// for a program with none are left; `Fault`). On cap-table exhaustion the ring is rolled back so callers
/// never observe a half-created ring.
///
/// Foundational case 1 (protection: maps the shared ring into the caller and the kernel).
pub const SYS_RING_SETUP: u64 = 25;

/// `SYS_RING_ENTER` — process SQEs on the ring referenced
/// by `a0 = cap_handle`. Returns the number of SQEs processed
/// (`u32`, sign-extended into `i64` ≥ 0) or `-Status`. Requires
/// `WRITE` on the cap. `a1` and `a2` are zero, or the call answers `Invalid`
/// and runs nothing.
///
/// Each entry is checked against the submitter's seccomp profile (the call
/// the entry stands for), the owner's capability and, for a write,
/// containment, and runs through the same function the matching op runs. A
/// refused entry completes with `IORING_CQE_F_REFUSED` set and `-Status` in
/// `result`. `Busy` when an entry is pending and the completion queue is
/// full: nothing ran, and `sq_head` still names that entry. 0 when another
/// pass holds the ring: the kernel's worker runs the entries after it (`Busy`,
/// with nothing owed, in a build without the worker).
///
/// A pass, the worker's too, stops at an entry whose completion has no room and
/// at a linked entry that waits, and the kernel does not come back to the rest:
/// after reading completions, enter again while `sq_head` is behind `sq_tail`.
///
/// Foundational case 2 (block/wake: sleeps for completions or kicks the kernel side).
pub const SYS_RING_ENTER: u64 = 26;

/// `SYS_PORT_WAIT` — wait on an event port: `a0` the port handle (`READ`), `a1`
/// a user buffer of [`PORT_WAIT_EVENT_BYTES`] for the event, `a2` the deadline, absolute
/// nanoseconds on the time counter (`u64::MAX`: none; an instant already
/// passed polls). Returns [`PORT_WAIT_EVENT_BYTES`] with the event written, 0 when the deadline passed
/// with nothing ready (the buffer is untouched), or a negative status:
/// `Invalid` (null buffer), the handle's `CapStale` (also for a word past
/// 32 bits) / `CapKind` / `CapPerms`, `Fault` (checked before anything is dequeued), `CapStale`
/// when the port is destroyed during the wait, `TableFull` when the port has its
/// maximum number of waiters, `Busy` when the scheduler refused to block.
///
/// `a3` is reserved for how many events the buffer at `a1` holds. 0 is one event,
/// the only form served; anything else is `Invalid` ([`args_named`]). The result
/// stays the bytes written, so the number of events taken is the result over
/// [`PORT_WAIT_EVENT_BYTES`] in both forms.
///
/// Foundational case 2 (block/wake: sleeps until a port event).
pub const SYS_PORT_WAIT: u64 = 27;

/// Bytes of one event as `PORT_POLL` and [`SYS_PORT_WAIT`] write it.
pub const PORT_WAIT_EVENT_BYTES: usize = 24;

/// Flag of the port creation op (`DOMAIN_CREATE_PORT`, `w1`): a thread's next
/// wait on the port acknowledges the interrupt lines the port delivered to that
/// thread, as `DEVICE_IRQ_ACK` would, so a handler's loop is one syscall per
/// interrupt. A line is acknowledged only when the thread took its event from
/// this port, and only the binding that delivered it: a line bound again since
/// is not. The handler that waits before it has served the device re-arms the
/// line too soon.
pub const PORT_CREATE_F_ACK_ON_WAIT: u64 = 1;

/// The creation flags a kernel serves: any other bit of `w1` is `Invalid`.
pub const PORT_CREATE_F_SERVED: u64 = PORT_CREATE_F_ACK_ON_WAIT;

/// `CqEntry.flags` bit: the kernel refused the entry, and `result` holds
/// `-Status`. Mirrors `azos_ipc::io_ring::CQE_F_REFUSED`.
pub const IORING_CQE_F_REFUSED: u32 = 1;

/// the port bind op (`PORT_BIND`) flag in `a1`: remove the sources of the type in
/// the low byte bound with the key in `a3`, instead of binding one.
pub const PORT_BIND_F_REMOVE: u64 = 0x100;

/// Reserved port bind flag: this binder's events of a coalescing kind are not
/// merged with another binder's. A bind that carries it is `Invalid` until a
/// kernel serves it.
pub const PORT_BIND_F_SHARE: u64 = 0x200;

/// The flags of the port bind op's source word the kernel reads; any other bit
/// above the low byte is `Invalid`. Canary `port-bind-share-known-canary`:
/// [`PORT_BIND_F_SHARE`] is one.
pub const PORT_BIND_F_KNOWN: u64 = PORT_BIND_F_REMOVE | if cfg!(feature = "port-bind-share-known-canary") { PORT_BIND_F_SHARE } else { 0 };

/// Port source: an io_ring (`Cap<IoRing>` with `READ`).
pub const PORT_SRC_RING: u64 = 1;

/// Port source: a timer. `PORT_BIND` words: `w1` the first deadline, absolute
/// nanoseconds on the clock the type word names; `w3` the interval in
/// nanoseconds, 0 for a one-shot timer. The type word carries, above its low
/// byte, the clock's kind ([`PORT_TIMER_CLOCK_SHIFT`]: `ClockId::KIND_MONO`
/// when 0, `KIND_REAL` or `KIND_BOOT`) and [`PORT_TIMER_F_CANCEL_ON_STEP`].
/// A periodic timer re-arms itself at `first + k * interval`, so it does not
/// drift, and its [`PORT_EVENT_TIMER`] event's code is the number of periods
/// that elapsed since the last event was taken (at least 1, saturating at
/// `u16::MAX`); a one-shot timer's event carries 0. An interval above 0 and
/// below the machine's `PORT_TIMER_MIN_INTERVAL_US` is `Invalid`.
pub const PORT_SRC_TIMER: u64 = 2;

/// The type word's bit position of a timer's clock kind (8 bits).
pub const PORT_TIMER_CLOCK_SHIFT: u32 = 16;

/// The type word's bits that name a timer's clock kind.
pub const PORT_TIMER_CLOCK_MASK: u64 = 0xFF << PORT_TIMER_CLOCK_SHIFT;

/// Timer flag in the type word: a step of the wall clock ends a timer on
/// `ClockId::REAL` with one [`PORT_EVENT_TIMER_CANCELLED`] event, and the timer
/// is then gone; without it the timer keeps its wall-clock deadline across the
/// step. A timer on another clock takes the flag and is not affected by it.
pub const PORT_TIMER_F_CANCEL_ON_STEP: u64 = 1 << 24;

/// Every bit of the type word that only a timer bind may carry.
pub const PORT_TIMER_BITS: u64 = PORT_TIMER_CLOCK_MASK | PORT_TIMER_F_CANCEL_ON_STEP;

/// The clock kind a timer bind's type word names.
pub const fn port_timer_clock_kind(type_word: u64) -> u8 {
    ((type_word & PORT_TIMER_CLOCK_MASK) >> PORT_TIMER_CLOCK_SHIFT) as u8
}

/// Port source: an endpoint's notices (`Cap<Endpoint>` with `READ`, held by
/// the endpoint's serving task). Reports [`PORT_EVENT_NO_SENDERS`].
pub const PORT_SRC_ENDPOINT: u64 = 3;

/// Port source: the calling Domain's own frame-budget pressure (the source
/// word is `DOMAIN_SELF`). Reports [`PORT_EVENT_PRESSURE`] on every change of
/// level, from the high watermark on, before the reclaim task compresses
/// anything of the Domain. One Port per Domain: a second bind replaces the
/// first, and removing the type unbinds it.
pub const PORT_SRC_PRESSURE: u64 = 4;

/// Port source: the calls queued on an endpoint (`Cap<Endpoint>` with `READ`,
/// held by the endpoint's serving task). Reports [`PORT_EVENT_CALLS`] when a
/// call is queued on an empty queue (and at bind when one is already
/// queued): edge-triggered and coalesced, so the server takes calls with
/// [`IPC_ACCEPT_F_POLL`] until `MSG_MORE` is clear or the accept answers
/// `Again`. One port per endpoint.
pub const PORT_SRC_CALLS: u64 = 5;

/// Port source: a doorbell word of a shared-memory region (`Cap<Shm>` with
/// `READ`; the `PORT_BIND` op's fourth word is the word's byte offset in
/// the region, 4-aligned). These wakes of that word report
/// [`PORT_EVENT_DOORBELL`]: [`SYS_FUTEX_WAKE`], the Linux personality's
/// `FUTEX_WAKE` and the wake half of its `FUTEX_REQUEUE`/`FUTEX_CMP_REQUEUE`,
/// a kernel producer's wake of a shared ring, and the wakes of a shm pipe and
/// of a kernel pipe; an exiting thread's clear-tid and robust-list wakes do
/// not (they are the scheduler's, which takes no port lock). The consumer of a
/// shared ring announces its sleep on the word as for a futex wait, then
/// waits on the port. Coalesced: one event stands for at least one wake.
pub const PORT_SRC_DOORBELL: u64 = 6;

/// Port source: a device's interrupt line (`ty::IRQ` with `READ`; the
/// `PORT_BIND` op's fourth word is the CPU the line is routed to,
/// `azos_abi::invoke::DEVICE_IRQ_CPU_ANY` to let the kernel choose). Each
/// interrupt masks the line and reports [`PORT_EVENT_IRQ`]; the line stays
/// masked until `DEVICE_IRQ_ACK` on the handle returned by the wired bind. With `PORT_BIND_F_REMOVE` the
/// caller's binding of the line the source word names is removed. The full
/// contract is `azos_abi::invoke::PORT_BIND`'s.
pub const PORT_SRC_IRQ: u64 = 7;

/// Port source: a child Domain's end (`ty::DOMAIN` with `READ` and op class `CLASS_WAIT`, the handle
/// `SpawnReq::domain_cap` gives; Kconfig `DOMAIN_DEATH_NOTICE`). When the last
/// member of the Domain ends the port reports one [`PORT_EVENT_SOURCE_GONE`]
/// event with code `PeerDied`, the bind's key, and the Domain's exit note
/// (`exit_note::ExitNote` word) as `source_id`. A thread's exit is not the Domain's end. The event rides in the
/// binding's own slot of the port's table, so it is never dropped for a full
/// queue. Revoking or closing the handle drops the binding with it.
/// `PORT_BIND_F_REMOVE` removes the bindings made with the key in `a3`.
pub const PORT_SRC_DOMAIN: u64 = 8;

/// Reserved port source: the loss of one capability the caller holds, the one
/// `PORT_BIND` names. When it is revoked, or the object behind it is gone, the
/// port reports one [`PORT_EVENT_SOURCE_GONE`] (code `Revoked` or `NoDevice`) and
/// the binding ends. It never tells of another capability of the table.
/// `PORT_BIND` answers `Unsupported` until a kernel serves it.
pub const PORT_SRC_CAPS: u64 = 9;

/// Port source: a stop request to the calling Domain itself (the source word
/// is `DOMAIN_SELF`), reported as an event carrying the stop's reason. The
/// number is taken so the source is added without a new version; `PORT_BIND`
/// answers `Unsupported` for it until it is implemented.
pub const PORT_SRC_STOP: u64 = 10;

/// Port source: the first call (or lend) that finds the endpoint of a dormant
/// lazy row unserved (Kconfig `LAZY_START`). Bound by the component manager
/// alone, with source word 0; reports [`PORT_EVENT_LAZY`], once per dormant
/// period of each endpoint.
pub const PORT_SRC_LAZY: u64 = 11;

/// Event source type: an io_ring has completions.
pub const PORT_EVENT_RING: u8 = 2;

/// Event source type: an IRQ was delivered ([`PORT_SRC_IRQ`]).
pub const PORT_EVENT_IRQ: u8 = 3;

/// Event source type: a timer fired.
pub const PORT_EVENT_TIMER: u8 = 4;

/// Event source type: no send capability to the bound endpoint is left
/// anywhere (a `Cap<Endpoint>` with `WRITE` and without `READ`); the event's
/// code is `NoSenders`. Level at bind: binding an endpoint that has no
/// sender reports one at once.
pub const PORT_EVENT_NO_SENDERS: u8 = 5;

/// Event source type: the bound source is gone (destroyed, or its owner
/// died) and its binding was removed; the event's key and `source_id` are
/// the binding's, and its code is `Revoked` (destroyed), `PeerDied` (its
/// owner died) or `NoDevice` (the device that raised it left the bus). Delivered once; the source's slot is free after it.
pub const PORT_EVENT_SOURCE_GONE: u8 = 6;

/// Event source type: the Domain's frame budget changed level
/// ([`PORT_SRC_PRESSURE`]). The event's `source_id` is the new level (0
/// normal, 1 warning: reclaim is due, 2 critical: the limit is reached), its
/// key the one the source was bound with, its code the share of the window
/// that tasks of the Domain stalled on memory ("some"), in per mille, `0..=`
/// [`PORT_PRESSURE_PERMILLE_MAX`], averaged over windows. One event per level
/// change and one each time the share moved by the configured step (the
/// `source_id` then repeats the level), never one per window; a queue that is
/// full drops the newest. Not a coalescing kind: every change is one event.
pub const PORT_EVENT_PRESSURE: u8 = 7;

/// The largest per-mille share the code of a [`PORT_EVENT_PRESSURE`] event, or
/// of [`PORT_EVENT_PRESSURE_FULL`] and [`PORT_EVENT_PRESSURE_CPU`], carries.
pub const PORT_PRESSURE_PERMILLE_MAX: u16 = 1000;

/// Event source type: a call the endpoint's serving task holds (accepted, not
/// yet answered) ended for its caller ([`PORT_SRC_ENDPOINT`]). The event's
/// `source_id` is the call's handle, its key the one the
/// endpoint was bound with, its code `Canceled` (the caller withdrew: it was
/// killed or exited, and a reply finds the call over) or `TimedOut` (the
/// budget the caller lent ran out while the server worked on it: it now runs
/// at its own priority, and the deadline is likely missed) or
/// [`CALL_NOTICE_BUDGET`] (the call used up the budget per call the server
/// declares: the caller's reservation no longer pays for it, the server runs at
/// its own priority, and the caller keeps the rest of its budget). One event
/// each time; the port's bounded queue drops one that finds it full.
pub const PORT_EVENT_CALL_NOTICE: u8 = 8;

/// The code of a [`PORT_EVENT_CALL_NOTICE`] for a call that used up its
/// server's budget per call (`call_budget_us` of its row): `Quota`. A lent
/// reservation that ran out is `TimedOut`.
pub const CALL_NOTICE_BUDGET: u16 = crate::error::Status::Quota as u16;

/// Event source type: a call is queued on the bound endpoint
/// ([`PORT_SRC_CALLS`]); `source_id` is the endpoint capability's handle.
pub const PORT_EVENT_CALLS: u8 = 9;

/// Event source type: the bound doorbell word was woken
/// ([`PORT_SRC_DOORBELL`]); `source_id` is the region capability's handle.
pub const PORT_EVENT_DOORBELL: u8 = 10;

/// Event source type: a dormant lazy row's endpoint was reached
/// ([`PORT_SRC_LAZY`]); `source_id` is the row's number in the topology.
pub const PORT_EVENT_LAZY: u8 = 11;

/// Event source type: the port's queue was full and dropped events. Delivered once the queue and the
/// sources are drained, not in order with them; its `code` is how many were dropped since the reader
/// was last told (saturating at `u16::MAX`), its key and `source_id` 0. Every kind of event can be dropped, so a reader that must not lose
/// one rereads the state its events announce when it gets this.
pub const PORT_EVENT_OVERFLOW: u8 = 15;

/// Event source type: a holder of the Domain's capability asked it to give memory back
/// (`DOMAIN_TRIM`). Posted on the port the Domain bound with [`PORT_SRC_PRESSURE`] on `DOMAIN_SELF`,
/// with the key that source was bound with; `source_id` is the pages wanted and `code` the wait in
/// milliseconds (at most `TRIM_WAIT_MS_MAX`), a wait ([`PortCode::Millis`]), not a status. Not a
/// coalescing kind: every request is one event. The Domain sends no reply; what it released shows in
/// its next [`PORT_EVENT_PRESSURE`].
pub const PORT_EVENT_TRIM: u8 = 19;

/// Port source: a memory object's own events ([`PORT_EVENT_OBJECT`]), bound with
/// a `Cap<Shm>` with `READ`. A revoke that will take the binder's writable
/// mapping of the object ends the binding first with [`PORT_EVENT_SOURCE_GONE`],
/// code `Revoked`, and waits a short time (Kconfig `MM_WRITE_REVOKE_NOTICE_MS`)
/// for the mapping to be unmapped with the capability, which still works then.
pub const PORT_SRC_OBJECT: u64 = 12;

/// Port source: a message-signalled interrupt of a PCI function (`ty::MMIO` with `WRITE`, by the process that mapped its
/// registers). The `PORT_BIND` op's fourth word is the MSI-X vector in the high half and the CPU in the low one, all ones to let
/// the kernel choose. The kernel writes the message in the function's table: no call says it, and the table is in no window.
/// Each message reports [`PORT_EVENT_IRQ`] with the binding's key (`source_id` has no meaning for the driver). The answer is the
/// binding's handle, which `DEVICE_IRQ_ACK` takes, as for a line.
pub const PORT_SRC_MSI: u64 = 13;

/// Event source type: contents of a memory object the port watches were lost to
/// a hardware error ([`PORT_SRC_OBJECT`]); `source_id` is the handle it was bound
/// with, the code how many of its pages since the last event. An access to such
/// a page ends its task with `Faulted(HardwareError)`: let the object go and make
/// another.
pub const PORT_EVENT_OBJECT: u8 = 12;

/// Event source type: like [`PORT_EVENT_PRESSURE`], with the share of the
/// window every task of the Domain stalled on memory at once ("full"), in per
/// mille. Queued together with the "some" event when either share moved.
pub const PORT_EVENT_PRESSURE_FULL: u8 = 13;

/// Like [`PORT_EVENT_PRESSURE`], for the share of the wall-clock time of the window
/// in which a task of the Domain waited for a CPU ("some"), in per mille. The
/// level changes with hysteresis; reported with Kconfig `SCHED_PSI`.
pub const PORT_EVENT_PRESSURE_CPU: u8 = 14;

/// Event source type: the vector of a bound message-signalled interrupt was
/// moved to another CPU (`cpu` names it, `source_id` the line). No program
/// receives it: such an interrupt is bound by the kernel alone. A wired line
/// that moves stays bound, and nobody is told.
pub const PORT_EVENT_IRQ_MOVED: u8 = 16;

/// Event source type: a frame was handed to the display (`Display::vsync`);
/// `source_id` is the low 32 bits of its number.
pub const PORT_EVENT_FRAME: u8 = 17;

/// Event source type: a timer bound with [`PORT_TIMER_F_CANCEL_ON_STEP`] on
/// `ClockId::REAL` ended because the wall clock stepped; `key` is its key. The
/// timer is gone and is armed again by a new bind. Its code is 0.
pub const PORT_EVENT_TIMER_CANCELLED: u8 = 18;

/// What the code of a port event holds. Each event type has one meaning, on
/// every kernel; a condition that needs another is another event type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortCode {
    /// The number of a status (`azos_abi::error::Status`): why the notice was sent.
    Status,
    /// How many posts of the source the event stands for (timer expirations,
    /// interrupts, wakes, dropped events), saturating at `u16::MAX`. 0: at least
    /// one, not counted.
    Count,
    /// A share of the window, `0..=`[`PORT_PRESSURE_PERMILLE_MAX`].
    PerMille,
    /// A wait in milliseconds.
    Millis,
}

/// The meaning of the code of events of type `source_type`; `None` for a type
/// this ABI does not name.
pub const fn port_event_code(source_type: u8) -> Option<PortCode> {
    match source_type {
        PORT_EVENT_NO_SENDERS | PORT_EVENT_SOURCE_GONE | PORT_EVENT_CALL_NOTICE => Some(PortCode::Status),
        PORT_EVENT_RING | PORT_EVENT_IRQ | PORT_EVENT_TIMER | PORT_EVENT_CALLS | PORT_EVENT_DOORBELL | PORT_EVENT_LAZY
        | PORT_EVENT_OBJECT | PORT_EVENT_OVERFLOW | PORT_EVENT_IRQ_MOVED | PORT_EVENT_FRAME | PORT_EVENT_TIMER_CANCELLED => Some(PortCode::Count),
        PORT_EVENT_PRESSURE | PORT_EVENT_PRESSURE_FULL | PORT_EVENT_PRESSURE_CPU => Some(PortCode::PerMille),
        PORT_EVENT_TRIM => Some(PortCode::Millis),
        _ => None,
    }
}

/// Byte offset of the event's code (`u16`, little-endian; its meaning is the
/// event type's, [`port_event_code`]) in the port event.
pub const PORT_EVENT_CODE_OFFSET: usize = 10;

/// Byte offset of the event's CPU (`u8`) in the port event: for a
/// [`PORT_EVENT_IRQ`] event the CPU the line is routed to (where the interrupt
/// was taken and, for a handler pinned there, where it is woken), 0 for every
/// other event.
pub const PORT_EVENT_CPU_OFFSET: usize = 9;

/// Byte offset of the event's `source_id` (`u64`): wide enough for a whole
/// handle word. The four bytes before it are 0.
pub const PORT_EVENT_SOURCE_OFFSET: usize = 16;

/// A port event, decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortEventInfo {
    /// The key the source was bound with.
    pub key: u64,
    /// `PORT_EVENT_*`.
    pub source_type: u8,
    /// A status, a count or per mille, by the event's type ([`port_event_code`]).
    pub code: u16,
    /// For an IRQ event, the CPU the line is routed to; 0 for the others.
    pub cpu: u8,
    /// The capability handle the source was bound with (the line for an IRQ).
    pub source_id: u64,
}

/// Decode a port event: key (bytes 0..8), source type (8), cpu (9), code
/// (10..12), source id (16..24), little-endian.
pub fn port_event_decode(b: &[u8; PORT_WAIT_EVENT_BYTES]) -> PortEventInfo {
    let c = PORT_EVENT_CODE_OFFSET;
    let mut source = [0u8; 8];
    source.copy_from_slice(&b[PORT_EVENT_SOURCE_OFFSET..]);
    PortEventInfo {
        key: u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        source_type: b[8],
        cpu: b[PORT_EVENT_CPU_OFFSET],
        code: u16::from_le_bytes([b[c], b[c + 1]]),
        source_id: u64::from_le_bytes(source),
    }
}


// ── Futex ─────────────────────────────────────────────────────────────

/// `SYS_FUTEX_WAIT` — `a0` an aligned 32-bit word, `a1` the value it must
/// hold, `a2` a relative timeout in ns (0: do not wait,
/// [`crate::invoke::WAIT_FOREVER`]: no limit): sleep until a wake, the timeout
/// or a stop. A timeout of 0 is `TimedOut` when the word holds `a1`. A word of a shared-memory region is keyed by region and
/// offset, any other by the calling process. Returns 0, `Again` (the word
/// differs), `TimedOut`, `Interrupted`, `Fault`, `Invalid` (misaligned).
///
/// An operation in the high half of `a1` runs the PI word protocol (ipc.md):
/// [`FUTEX_OP_PI_LOCK`], [`FUTEX_OP_PI_TRYLOCK`] (low half: flags,
/// [`FUTEX_PI_FOREIGN`]), and [`FUTEX_OP_PI_WAIT_REQUEUE`] (`a0` the condition
/// word holding the low half of `a1`, `a3` a private PI word other than `a0`;
/// 0 means it owns the PI word). Names are looked up in the caller's process
/// only. PI returns add `CapStale` (a name never issued, unless the word has
/// `FUTEX_OWNER_DIED`), `Invalid` (a shared word, an unknown operation or
/// flag), `Deadlock`, `Unsupported` (Kconfig `FUTEX_PI` off), and
/// `NotRecoverable` (a native word let go with [`FUTEX_PI_OWNER_DIED`] set).
///
/// Foundational case 2 (block/wake: sleeps on a word).
pub const SYS_FUTEX_WAIT: u64 = 28;

/// `SYS_FUTEX_WAKE` — wake at most `a1` waiters on the word at `a0`, keyed as
/// [`SYS_FUTEX_WAIT`] keys it. Returns the number woken, `Fault`, `Invalid`.
/// Operations in the high half of `a1`: [`FUTEX_OP_PI_UNLOCK`] (`NotOwner`
/// unless the caller owns it), [`FUTEX_OP_PI_NAME`], [`FUTEX_OP_REQUEUE`]
/// (wake the low half of `a1`, move up to `a3` to the word at `a2`; `Again`
/// unless `a0` holds `a4`; words keyed alike, else `Invalid`; returns woken |
/// moved << 32; `Unsupported` with Kconfig `FUTEX_REQUEUE` off) and
/// [`FUTEX_OP_PI_REQUEUE`] (`a0` the condition word, `Again` unless it holds
/// `a3`; `a2` the PI word the caller holds; `Invalid` for a plain waiter or
/// `a0` = `a2`).
///
/// Foundational case 2 (block/wake: wakes the sleepers of a word).
pub const SYS_FUTEX_WAKE: u64 = 29;

/// Where a futex call's operation sits in `a1` (the value or count below it).
pub const FUTEX_OP_SHIFT: u32 = 32;
/// [`SYS_FUTEX_WAIT`]: take a PI word, blocking.
pub const FUTEX_OP_PI_LOCK: u64 = 1;
/// [`SYS_FUTEX_WAIT`]: take a PI word if it is free.
pub const FUTEX_OP_PI_TRYLOCK: u64 = 2;
/// [`SYS_FUTEX_WAKE`]: release a PI word.
pub const FUTEX_OP_PI_UNLOCK: u64 = 1;
/// [`SYS_FUTEX_WAIT`]: wait on a condition word, to wake owning a PI word.
pub const FUTEX_OP_PI_WAIT_REQUEUE: u64 = 3;
/// [`SYS_FUTEX_WAKE`]: wake some waiters of a word and move others to another.
pub const FUTEX_OP_REQUEUE: u64 = 3;
/// [`SYS_FUTEX_WAKE`]: signal a PI condition variable.
pub const FUTEX_OP_PI_REQUEUE: u64 = 4;
/// [`SYS_FUTEX_WAKE`]: the low half of `a1` names the caller in foreign PI
/// words (at most [`FUTEX_PI_OWNER_MASK`], 0 drops it). Returns 0; `Invalid`
/// for a larger name or a nonzero `a0`.
pub const FUTEX_OP_PI_NAME: u64 = 2;
/// PI operation flag (low 32 bits of `a1`): the word holds the names the
/// process's threads gave themselves ([`FUTEX_OP_PI_NAME`]), not native ones.
pub const FUTEX_PI_FOREIGN: u32 = 1;
/// The owner's name in a PI word: the low 30 bits.
pub const FUTEX_PI_OWNER_MASK: u32 = 0x3FFF_FFFF;
/// A PI word whose last owner ended holding it. The next owner repairs what the lock guards and clears the bit in the
/// word itself; a native word it unlocks with the bit set answers `NotRecoverable` from then on.
pub const FUTEX_PI_OWNER_DIED: u32 = 0x4000_0000;
/// A thread may sleep on the PI word: the owner's release enters the kernel.
pub const FUTEX_PI_WAITERS: u32 = 0x8000_0000;

/// `a1` of a futex call: its operation and the low word (value or count).
#[inline]
pub const fn futex_op(a1: u64) -> (u64, u32) {
    (a1 >> FUTEX_OP_SHIFT, a1 as u32)
}

/// [`futex_op`]'s inverse.
#[inline]
pub const fn futex_a1(op: u64, low: u32) -> u64 {
    op << FUTEX_OP_SHIFT | low as u64
}


// ── Foreign ABI ───────────────────────────────────────────────────────

/// `SYS_FOREIGN_ENTRY` — D6 "foreign ABI" family (see `crate::foreign`).
/// `a0` = the user address of the runtime's trap entry, `a1` = flags (must be
/// 0). Registers the calling thread's entry for reflected traps and leaves it
/// in runtime mode; a later [`SYS_FOREIGN_RESUME`] puts it in foreign mode.
/// `a0` = 0 withdraws the registration. Returns 0, `Invalid` (flags not 0, or
/// an entry that is not a user address), `Unsupported` (kernel built without
/// Kconfig `PERSONALITY_FOREIGN`).
///
/// Provisional, with the whole family: not frozen with the syscall surface
/// until measurement decides whether the hosted Linux personality is the
/// default anywhere (`crate::foreign`).
///
/// Foundational case 1 (authority: registers a trap reflection for the thread).
pub const SYS_FOREIGN_ENTRY: u64 = 18;

/// `SYS_FOREIGN_RESUME` — D6 "foreign ABI" family. `a0` = the user address of a
/// `crate::foreign::ForeignFrame`. Restores every register in it (the flags
/// word only in `crate::foreign::FLAGS_USER_MASK`), puts the thread in foreign
/// mode and returns to user mode at the frame's program counter. Does not
/// return to its caller on success; `Fault` (frame unreadable) and `Invalid`
/// (no entry registered, or the frame names a program counter outside user
/// space) leave the thread in runtime mode; `Unsupported` without Kconfig
/// `PERSONALITY_FOREIGN`. Provisional, as [`SYS_FOREIGN_ENTRY`].
///
/// Foundational case 1 (protection: only the kernel installs a full register frame).
pub const SYS_FOREIGN_RESUME: u64 = 19;


// ── Generic ───────────────────────────────────────────────────────────

/// `SYS_INVOKE` — D6: every operation on an object the caller holds a handle to
/// (`a0`), selected by the op word (`a1`) in the namespace of the handle's
/// type. The wire format, the two forms and the self handles are
/// `crate::invoke`.
///
/// Foundational case 1 (authority: every op is checked against the held handle); device and cross-space ops are counted under it too.
pub const SYS_INVOKE: u64 = 20;

/// `SYS_FOREIGN_FORK` — the foreign-ABI family's process copy: a copy-on-write
/// copy of the calling process for a ring-3 runtime that hosts a foreign
/// program's `fork`. The child resumes at the instruction after this call with
/// a result of 0; the caller gets the child's task id. The child holds the
/// caller's descriptors and pipe regions at the same handles (sharing the open
/// description) and the capabilities of its own topology row, never a copy of
/// the caller's table. Refused with `Refused` unless the caller has registered
/// a foreign entry ([`SYS_FOREIGN_ENTRY`]): a native program has no fork, its
/// creation call is [`SYS_SPAWN_EX`]. Returns `Again` when the copy cannot be
/// made, `CapPerms` when a descriptor's capability carries a `QUOTA`, which no
/// fork copies, `Unsupported` in a kernel built without Kconfig `PERSONALITY_FOREIGN`.
/// Provisional, as [`SYS_FOREIGN_ENTRY`].
///
/// Foundational case 1 (protection: copies an address space).
pub const SYS_FOREIGN_FORK: u64 = 30;

/// Bytes the stat op of a directory (`NODE_STATAT`) writes to its buffer
/// ([`crate::fs::Stat`]): all little-endian, at these offsets. The caller's
/// buffer must be at least this long. Provisional: the times go to nanoseconds
/// and the record gets a length.
///
/// | off | type | field |
/// |---|---|---|
/// | 0 | u64 | size in bytes |
/// | 8 | u32 | kind ([`crate::fs::NodeKind`]: 1 file, 2 directory, 3 stream) |
/// | 12 | u32 | rights: the `CapPerms` bits (`READ`, `WRITE`) the caller's trees allow on the name |
/// | 16 | u64 | atime, seconds since the Unix epoch (0: not kept) |
/// | 24 | u64 | mtime |
/// | 32 | u64 | ctime |
/// | 40..64 | | reserved, 0 |
pub const STAT_BYTES: usize = 64;

pub const STAT_OFF_SIZE: usize = 0;

pub const STAT_OFF_KIND: usize = 8;

pub const STAT_OFF_RIGHTS: usize = 12;

pub const STAT_OFF_ATIME: usize = 16;

pub const STAT_OFF_MTIME: usize = 24;

pub const STAT_OFF_CTIME: usize = 32;

/// Legacy file I/O chunk size. A native file call moves up to Kconfig
/// `IO_CALL_MAX_KIB` KiB under one hold of its position. A later fault or
/// interruption returns the count already transferred.
pub const IO_MAX_BYTES: usize = 4096;

/// A buffer for any entry's name and a NUL: `fs::DIR_NAME_MAX` and one. What the
/// `Dir` interface's `readdir` writes, zero-padded.
pub const READDIR_NAME_BYTES: usize = 256;

/// Maximum filesystem path length the kernel copies from userspace, NUL included (Linux's `PATH_MAX`). The kernel's
/// copies, the Linux personality and the userspace layers that name paths (`azos_stdrt::fspure`) read this one number.
/// A name over 255 bytes is copied into a unit of the Domain's path reserve and the call may sleep for it
/// (`Interrupted`, `NoMemory`); one with no NUL within this many bytes is `NameTooLong`.
pub const PATH_MAX_BYTES: usize = 4096;

/// Bytes the statfs op of a directory (`NODE_STATFS`) writes: all little-endian, at these offsets. A shorter
/// buffer is refused with `Invalid` and nothing is written.
///
/// | off | type | field |
/// |---|---|---|
/// | 0 | u32 | filesystem type (`1` FAT32, `2` tmpfs, `4` azvol, `6` ext4) |
/// | 4 | u32 | block size in bytes (FAT32: the cluster) |
/// | 8 | u64 | blocks |
/// | 16 | u64 | free blocks |
/// | 24 | u64 | files (0: no inode table to count) |
/// | 32 | u64 | free files |
/// | 40 | u32 | longest name in bytes |
/// | 44 | u32 | reserved, 0 |
pub const STATFS_BYTES: usize = 48;

pub const STATFS_OFF_TYPE: usize = 0;

pub const STATFS_OFF_BSIZE: usize = 4;

pub const STATFS_OFF_BLOCKS: usize = 8;

pub const STATFS_OFF_BFREE: usize = 16;

pub const STATFS_OFF_FILES: usize = 24;

pub const STATFS_OFF_FFREE: usize = 32;

pub const STATFS_OFF_NAMEMAX: usize = 40;

// ── The Cap<T> families, as a set ────────────────────────────────────────

/// Every syscall of the table that takes a capability handle (in `a0`; in
/// `a1` for [`SYS_IPC_REPLY_DELEGATE`]'s Thread, in `a5` for
/// [`SYS_SCHEDCTL`]'s warrant) or mints one.
///
/// **Membership is the call, not a number range.** [`SYS_CAP_INFO`],
/// [`SYS_CAP_CLOSE`], [`SYS_CAP_DERIVE`] and [`SYS_CAP_REVOKE`] are the handle
/// family itself and are not listed: they are how a task finds, ends and
/// derives the handles the members take. [`SYS_INVOKE`] is not listed either:
/// what it may do is granted per op class of the handle's kind (a role
/// profile allows its console write and nothing else), not by its number.
/// [`SYS_IPC_ACCEPT`], [`SYS_IPC_REPLY`] and [`SYS_IPC_REPLY_ACCEPT`] name the
/// exchange by its reply warrant, which is no capability slot, and take or
/// mint no handle of the table.
///
/// **Members are not uniform**, and a reader deciding policy from this list
/// must know it. Most consume a handle, and are therefore *narrower* than a
/// call that names its object. Four MINT one instead of consuming one —
/// [`SYS_MO_CREATE`], [`SYS_RING_SETUP`], [`SYS_THREAD_CREATE`] (the new
/// thread's `Cap<Thread>`) and [`SYS_SPAWN_EX`] (the child's `Cap<Domain>`,
/// and the handles it lends) — and are in the set precisely so a rule cannot
/// skip them by accident: granting a minter to a sandbox profile hands it the
/// power to create authority. [`SYS_MO_MAP`] and [`SYS_MO_UNMAP`] take a
/// handle or 0 (anonymous memory).
///
/// The consumer today is `tests/host/seccomp-tests`: no role profile may grant
/// a member (image rows list what their binary issues, derived from its
/// source). Kept here rather than there because it is an ABI fact — which
/// calls take capabilities — and because syscall numbers live only in this
/// file (gate check `syscall-number literals`).
pub const CAP_TYPED_SYSCALLS: &[u64] = &[
    SYS_PORT_WAIT,
    SYS_MO_CREATE,
    SYS_MO_UNMAP,
    SYS_RING_SETUP,
    SYS_RING_ENTER,
    SYS_MO_MAP,
    SYS_IPC_CALL,
    SYS_SCHEDCTL,
    SYS_STOP,
    SYS_THREAD_CREATE,
    SYS_SPAWN_EX,
    SYS_IPC_REPLY_DELEGATE,
];

/// Reserved upper bound: the table's length. Numbers `>=` this are unassigned
/// and answer `-1`. A call added to the table is added at the end and moves
/// this.
pub const SYS_NR_RESERVED_UPPER: u64 = 31;

// ── The foundational case of each call ──────────────────────────────────────
//
// A call is a syscall only because one of two things cannot be done in ring 3:
// change authority or protection (the handle table, the page tables, a
// protection domain are kernel state), or block and wake (hand the hart to
// another task). Device access and copies between address spaces are ops of
// `SYS_INVOKE`, so they are counted under its case (authority); a finer count
// would have to decode the op in the prologue, and nothing asks for it.
//
// The case is data here, next to the number, so the trap layer
// (`kernel/src/trap`) can count entries by case per Domain without parsing a
// doc comment. It is a table by number, not bits of the number: the dispatch
// table, the filter bitmap and the lean entries' IPC range test all index by
// the number. `tools/lint/trap_lint.py` refuses a `SYS_*` number that has no row
// below.

/// Case 1: authority or protection.
pub const CASE_AUTHORITY: u8 = 1;
/// Case 2: block or wake.
pub const CASE_BLOCK_WAKE: u8 = 2;
/// Number of cases; a case is `1..=CASES`, `0` is "no case" (an unassigned
/// number, or a number of the Linux personality).
pub const CASES: usize = 2;

/// The case of each assigned number, by number; `0` is a hole (number 0 and
/// any number the table does not assign). A call with two cases (the v2 IPC
/// calls move capabilities, `SYS_INVOKE` has ops of both) is listed under the
/// first its doc names: the case that makes it a syscall at all.
pub const SYSCALL_CASE: [u8; SYS_NR_RESERVED_UPPER as usize] = {
    let mut t = [0u8; SYS_NR_RESERVED_UPPER as usize];
    t[SYS_CAP_INFO as usize] = CASE_AUTHORITY;
    t[SYS_CAP_CLOSE as usize] = CASE_AUTHORITY;
    t[SYS_CAP_DERIVE as usize] = CASE_AUTHORITY;
    t[SYS_CAP_REVOKE as usize] = CASE_AUTHORITY;
    t[SYS_SPAWN_EX as usize] = CASE_AUTHORITY;
    t[SYS_THREAD_CREATE as usize] = CASE_AUTHORITY;
    t[SYS_THREAD_EXIT as usize] = CASE_AUTHORITY;
    t[SYS_EXIT as usize] = CASE_AUTHORITY;
    t[SYS_STOP as usize] = CASE_AUTHORITY;
    t[SYS_GETPID as usize] = CASE_AUTHORITY;
    t[SYS_YIELD as usize] = CASE_BLOCK_WAKE;
    t[SYS_SLEEP_UNTIL as usize] = CASE_BLOCK_WAKE;
    t[SYS_SCHEDCTL as usize] = CASE_AUTHORITY;
    t[SYS_MO_CREATE as usize] = CASE_AUTHORITY;
    t[SYS_MO_MAP as usize] = CASE_AUTHORITY;
    t[SYS_MO_UNMAP as usize] = CASE_AUTHORITY;
    t[SYS_IPC_REPLY_ACCEPT as usize] = CASE_BLOCK_WAKE;
    t[SYS_IPC_CALL as usize] = CASE_BLOCK_WAKE;
    t[SYS_IPC_ACCEPT as usize] = CASE_BLOCK_WAKE;
    t[SYS_IPC_REPLY as usize] = CASE_BLOCK_WAKE;
    t[SYS_IPC_REPLY_DELEGATE as usize] = CASE_BLOCK_WAKE;
    t[SYS_RING_SETUP as usize] = CASE_AUTHORITY;
    t[SYS_RING_ENTER as usize] = CASE_BLOCK_WAKE;
    t[SYS_PORT_WAIT as usize] = CASE_BLOCK_WAKE;
    t[SYS_FUTEX_WAIT as usize] = CASE_BLOCK_WAKE;
    t[SYS_FUTEX_WAKE as usize] = CASE_BLOCK_WAKE;
    t[SYS_FOREIGN_ENTRY as usize] = CASE_AUTHORITY;
    t[SYS_FOREIGN_RESUME as usize] = CASE_AUTHORITY;
    t[SYS_INVOKE as usize] = CASE_AUTHORITY;
    t[SYS_FOREIGN_FORK as usize] = CASE_AUTHORITY;
    t
};

/// The foundational case (`1..=CASES`) of native number `nr`, or `0` for a
/// number the table does not assign.
#[inline(always)]
pub const fn syscall_case(nr: u64) -> u8 {
    if nr < SYS_NR_RESERVED_UPPER { SYSCALL_CASE[nr as usize] } else { 0 }
}

/// `asm!` of a native call on the ISA the first word names: the caller's template and operands (a comma after the
/// last), then every floating-point and vector register the call may change ("Register contract"). x87, MMX and
/// AMX are not named: Rust keeps nothing in them across an `asm!`.
#[macro_export]
macro_rules! syscall_asm {
    (riscv; $($call:tt)*) => {
        core::arch::asm!(
            $($call)*
            lateout("f0") _, lateout("f1") _, lateout("f2") _, lateout("f3") _, lateout("f4") _, lateout("f5") _,
            lateout("f6") _, lateout("f7") _, lateout("f8") _, lateout("f9") _, lateout("f10") _, lateout("f11") _,
            lateout("f12") _, lateout("f13") _, lateout("f14") _, lateout("f15") _, lateout("f16") _, lateout("f17") _,
            lateout("f18") _, lateout("f19") _, lateout("f20") _, lateout("f21") _, lateout("f22") _, lateout("f23") _,
            lateout("f24") _, lateout("f25") _, lateout("f26") _, lateout("f27") _, lateout("f28") _, lateout("f29") _,
            lateout("f30") _, lateout("f31") _,
            lateout("v0") _, lateout("v1") _, lateout("v2") _, lateout("v3") _, lateout("v4") _, lateout("v5") _,
            lateout("v6") _, lateout("v7") _, lateout("v8") _, lateout("v9") _, lateout("v10") _, lateout("v11") _,
            lateout("v12") _, lateout("v13") _, lateout("v14") _, lateout("v15") _, lateout("v16") _, lateout("v17") _,
            lateout("v18") _, lateout("v19") _, lateout("v20") _, lateout("v21") _, lateout("v22") _, lateout("v23") _,
            lateout("v24") _, lateout("v25") _, lateout("v26") _, lateout("v27") _, lateout("v28") _, lateout("v29") _,
            lateout("v30") _, lateout("v31") _,
            options(nostack),
        )
    };
    (aarch64; $($call:tt)*) => {
        core::arch::asm!(
            $($call)*
            lateout("v0") _, lateout("v1") _, lateout("v2") _, lateout("v3") _, lateout("v4") _, lateout("v5") _,
            lateout("v6") _, lateout("v7") _, lateout("v16") _, lateout("v17") _, lateout("v18") _, lateout("v19") _,
            lateout("v20") _, lateout("v21") _, lateout("v22") _, lateout("v23") _, lateout("v24") _, lateout("v25") _,
            lateout("v26") _, lateout("v27") _, lateout("v28") _, lateout("v29") _, lateout("v30") _, lateout("v31") _,
            lateout("p0") _, lateout("p1") _, lateout("p2") _, lateout("p3") _, lateout("p4") _, lateout("p5") _,
            lateout("p6") _, lateout("p7") _, lateout("p8") _, lateout("p9") _, lateout("p10") _, lateout("p11") _,
            lateout("p12") _, lateout("p13") _, lateout("p14") _, lateout("p15") _, lateout("ffr") _,
            options(nostack),
        )
    };
    (x86_64; $($call:tt)*) => {{
        #[cfg(not(target_feature = "avx512f"))]
        $crate::syscall_asm!(@x86 [] $($call)*);
        #[cfg(target_feature = "avx512f")]
        $crate::syscall_asm!(@x86 [
            lateout("xmm16") _, lateout("xmm17") _, lateout("xmm18") _, lateout("xmm19") _, lateout("xmm20") _, lateout("xmm21") _,
            lateout("xmm22") _, lateout("xmm23") _, lateout("xmm24") _, lateout("xmm25") _, lateout("xmm26") _, lateout("xmm27") _,
            lateout("xmm28") _, lateout("xmm29") _, lateout("xmm30") _, lateout("xmm31") _, lateout("k1") _, lateout("k2") _,
            lateout("k3") _, lateout("k4") _, lateout("k5") _, lateout("k6") _, lateout("k7") _,
        ] $($call)*);
    }};
    (@x86 [$($avx512:tt)*] $($call:tt)*) => {
        core::arch::asm!(
            $($call)*
            lateout("xmm0") _, lateout("xmm1") _, lateout("xmm2") _, lateout("xmm3") _, lateout("xmm4") _, lateout("xmm5") _,
            lateout("xmm6") _, lateout("xmm7") _, lateout("xmm8") _, lateout("xmm9") _, lateout("xmm10") _, lateout("xmm11") _,
            lateout("xmm12") _, lateout("xmm13") _, lateout("xmm14") _, lateout("xmm15") _,
            $($avx512)*
            options(nostack),
        )
    };
}

/// Every argument register of a call.
const ALL_ARGS: u8 = 0b11_1111;

/// The argument registers call `num` names, bit `n` for `a<n>`: a register it
/// reserves counts as named and is judged by the call. `a` picks the form of a
/// call that has several. A number the table does not assign, a selector no
/// kernel names and the two exits (which always end their caller) name them all.
/// `bits` is the register width: on 32 a 64-bit argument takes two registers.
pub const fn args_named(num: u64, a: &[u64; 6], bits: u32) -> u8 {
    const fn first(n: u32) -> u8 {
        (1u8 << n) - 1
    }
    match num {
        SYS_GETPID | SYS_YIELD | SYS_FOREIGN_FORK => 0,
        SYS_CAP_CLOSE | SYS_CAP_REVOKE | SYS_FOREIGN_RESUME => first(1),
        SYS_SLEEP_UNTIL => first(if bits < 64 { 3 } else { 2 }),
        SYS_IPC_REPLY_DELEGATE | SYS_FOREIGN_ENTRY => first(2),
        SYS_SPAWN_EX | SYS_MO_CREATE | SYS_RING_SETUP | SYS_RING_ENTER | SYS_PORT_WAIT => first(3),
        SYS_CAP_DERIVE | SYS_THREAD_CREATE | SYS_STOP => first(5),
        SYS_CAP_INFO => match a[1] {
            CAP_INFO_LOOKUP => first(4) & !first(1),
            CAP_INFO_QUERY => first(2),
            CAP_INFO_LAUNCH | CAP_INFO_SWAP => first(3),
            CAP_INFO_ENDPOINT => first(4),
            _ => ALL_ARGS,
        },
        SYS_SCHEDCTL => match a[1] {
            SCHEDCTL_HINT_QOS => first(3),
            SCHEDCTL_CLASS_FAIR => first(3) | 1 << 5,
            _ => ALL_ARGS,
        },
        SYS_MO_MAP => first(if a[0] == 0 { 5 } else { 2 }),
        SYS_MO_UNMAP => first(if a[0] == 0 { 3 } else { 1 }),
        SYS_IPC_CALL | SYS_IPC_REPLY if a[1] != 0 => first(2),
        SYS_IPC_ACCEPT => first(if a[0] == 0 { 1 } else { 2 }),
        SYS_IPC_REPLY_ACCEPT => ALL_ARGS & !(1 << 1),
        SYS_FUTEX_WAIT => match futex_op(a[1]).0 {
            0 | FUTEX_OP_PI_LOCK => first(3),
            FUTEX_OP_PI_TRYLOCK => first(2),
            FUTEX_OP_PI_WAIT_REQUEUE => first(4),
            _ => ALL_ARGS,
        },
        SYS_FUTEX_WAKE => match futex_op(a[1]).0 {
            0 | FUTEX_OP_PI_UNLOCK | FUTEX_OP_PI_NAME => first(2),
            FUTEX_OP_PI_REQUEUE => first(4),
            FUTEX_OP_REQUEUE => first(5),
            _ => ALL_ARGS,
        },
        _ => ALL_ARGS,
    }
}

/// Is every argument register call `num` does not name zero? The kernel answers
/// `Invalid` otherwise, so a register can be given a meaning later. The words of
/// `SYS_INVOKE` are its op's ([`crate::invoke::unused_words_zero`]).
/// Canary `unused-args-ignored-canary`: always.
pub const fn unused_args_zero(num: u64, a: &[u64; 6], bits: u32) -> bool {
    let unused = !args_named(num, a, bits);
    let mut set = 0u64;
    let mut i = 0;
    while i < a.len() {
        if unused >> i & 1 != 0 {
            set |= a[i];
        }
        i += 1;
    }
    set == 0 || cfg!(feature = "unused-args-ignored-canary")
}
