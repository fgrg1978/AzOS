// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AZOS frozen ABI.
//!
//! This crate is the **single source of truth** for everything that crosses
//! the user/kernel boundary:
//!
//! - syscall numbers
//! - error codes (Status-style)
//! - `#[repr(C)]` data structures shared user↔kernel
//! - capability handle wire format
//!
//! # How it changes
//!
//! There is no tagged release and nothing outside this tree builds against
//! the crate, so a layout or a number changes in place, with every reader in
//! the same commit. What keeps the two sides of the boundary equal:
//!
//! - [`ABI_VERSION`] (below): the loader, the vDSO and `RobotInfo` refuse a
//!   program built against another version.
//! - The structs that cross the boundary whole (`SpawnReq`, `StartupBlock`,
//!   `MsgDesc`, the io_ring page) start with one [`version::Header`] (major,
//!   minor, size), which every reader checks with [`version::check`].
//! - Sizes of `#[repr(C)]` types: `const` asserts next to the type where a
//!   layout is load-bearing (`ipc_msg`, `ushell`), and the host-side
//!   `abi-tests` crate checks the rest.
//! - Syscall numbers are not re-assigned: a new one takes the next unused
//!   number, and `SYS_NR_RESERVED_UPPER` (the table's end) grows with it.
//! - The `CapHandle` bitfield layout (6-bit kind, 16-bit
//!   generation, 10-bit slot; `cap.rs` says why each width) is the wire format
//!   every handle crosses the boundary in.
//!
//! `crates/core/abi/CHANGELOG.md` records the changes.
//!
//! # Design notes
//!
//! - Pure types only — no kernel internals, no allocator, no system call.
//!   `unsafe` only in `cap.rs`: a typed handle's unchecked constructor and
//!   the close its drop calls (`libsys` defines it).
//! - `no_std` everywhere.
//! - Constants are `u64` to match the syscall-arg width on RV64 / aarch64 /
//!   x86_64.
//! - All `repr(C)` structures must round-trip across the FFI boundary
//!   without alignment surprises (the size asserts above).

#![no_std]
#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod cap;
/// The typed errors of the native calls, one enum per call family.
pub mod call_error;
pub mod error;
pub mod foreign;
/// How a task ended: the exit note `DOMAIN_WAIT`, the death notice and the exit record carry.
pub mod exit_note;
/// The words of the file calls: open flags (and the native stat record).
pub mod fs;
pub mod invoke;
pub mod io_ring;
pub mod ipc_msg;
/// The words of the memory calls: protection and map flags.
pub mod mem;
pub mod net;
pub mod nic_queue;
pub mod personality;
pub mod power;
/// The cross-level admission rule boot and run-time admission share.
pub mod rt_levels;
/// The flight, behavior, config and OTA typed calls (615..=618).
pub mod families;
pub mod fault;
pub mod sensor_sample;
pub mod syscall_nr;
pub mod time;
/// The kernel tracer's control call (632), classes and event ids.
pub mod trace;
pub mod types;
pub mod ushell;
pub mod vdso;
/// The version header of the structs that cross the boundary whole.
pub mod version;

/// AZOS ABI version. Bumps on **major** breaking change only.
///
/// Version 2 was the native ABI of `SYS_INVOKE` and the 33-call table
/// (`syscall_nr`); version 3 is the same table with `SYS_IPC_ACCEPT`'s
/// descriptor form reading `a1` as flags (`IPC_ACCEPT_F_POLL`, any other bit
/// `Invalid`), which a version-2 program left as garbage. Version 4 is the
/// first with the native result codes, which before it shared Linux's errno
/// numbers. Version 5 makes sockets native: `DOMAIN_SOCKET` takes a kind and
/// a bind address, every socket op one `net::SockAddr`, `NODE_CONNECT` a
/// deadline. Version 6 is the typed native surface as one: `SYS_STOP` (was
/// `SYS_ALERT`) takes a `ushell::StopReason` and refuses a fifth word other
/// than 0, `DOMAIN_WAIT` answers an `exit_note::ExitNote`, `SpawnReq` 4 lends
/// by role, the file and memory calls take `fs::OpenFlags`, `mem::Prot` and
/// `mem::MapFlags` and answer an `fs::Stat`, and `SYS_THREAD_CREATE` answers
/// the `Cap<Thread>` that `SYS_IPC_REPLY_DELEGATE` takes. Version 7 refuses
/// the words no call reads (a `SYS_INVOKE` descriptor's flags, badge,
/// deadline and clock; a sent badge; a handle word past 32 bits), answers
/// `TimedOut` from `DOMAIN_WAIT` for a child not yet ended, moves
/// `DOMAIN_CHILD_CAP` and `DOMAIN_SUP_GIVE_UP` to `CLASS_ADMIN`, and decodes
/// every exit note and stat record (`Other`). Version 8 takes a handle where
/// a task id was: `DOMAIN_WAIT` on a child's `Cap<Domain>` (or `DOMAIN_SELF`
/// for any child) with the note in its reply word, `DOMAIN_SUP_GIVE_UP`'s
/// `w0` and `SYS_SCHEDCTL`'s `a0`. Version 9 starts `SpawnReq`,
/// `StartupBlock`, `MsgDesc` and the io_ring page with a
/// [`version::Header`] each. Version 10 makes the launch authority a handle:
/// `SYS_SPAWN_EX` takes the `Cap<Launch>` in `a0` and the path in `a2`, and
/// `CAP_INFO_LAUNCH` finds a grant by its target's name. It versions the
/// syscall surface; the result codes are versioned by
/// `error::STATUS_VERSION` alone. Three places read it, and a mismatch is
/// refused at each:
///
///  * **The loader.** `libsys` carries an ELF note (`.note.azos.abi`, name
///    `AZOS`, type [`ABI_NOTE_TYPE`], the version as its 4-byte descriptor); the
///    kernel's ELF loader refuses an image whose note names another version.
///    An image with no note (a hand-assembled test, a Linux program) is not
///    refused: it is not built on `libsys`.
///  * **The vDSO.** The kernel publishes the version of the ABI it implements at
///    `vdso::VDSO_ABI_VERSION_OFFSET`; `libsys::abi_matches` compares it with
///    the version the program was built against.
///  * **`RobotInfo`.** The firmware version in `types::RobotInfo`.
pub const ABI_VERSION: u32 = 10;

/// The note type of the `.note.azos.abi` ELF note (name `AZOS`).
pub const ABI_NOTE_TYPE: u32 = 1;
/// The name of that note, with its terminating NUL.
pub const ABI_NOTE_NAME: &[u8; 5] = b"AZOS\0";

/// Re-exports for the most-used items.
pub mod prelude {
    pub use crate::cap::{Cap, CapHandle, CapKind, CapPerms, CapRef, CAP_NULL};
    pub use crate::error::Status;
    pub use crate::ABI_VERSION;
}
