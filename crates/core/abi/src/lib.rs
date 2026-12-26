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
//! Surfaces started at [`version::ABI_V1`] (1.0). Once frozen, a surface only
//! grows by adding: a new number, op, field at the end or variant, with its
//! minor raised in the same commit. `tools/lint/abi_snapshot.py` distinguishes
//! frozen and provisional surfaces. What keeps the two sides
//! of the boundary equal:
//!
//! - [`ABI`] (below): the loader and the vDSO refuse a program built against
//!   another major, or a newer minor than the kernel's.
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

pub mod budget;
pub mod cap;
/// The typed errors of the native calls, one enum per call family.
pub mod call_error;
pub mod error;
mod fixed;
pub mod foreign;
/// How a task ended: the exit note `DOMAIN_WAIT`, the death notice and the exit record carry.
pub mod exit_note;
/// The words of the file calls: open flags (and the native stat record).
pub mod fs;
pub mod guid;
pub mod invoke;
pub mod io_ring;
pub mod ipc_msg;
/// The `keys` interface's op numbers and the op masks of its grants.
pub mod keys_ops;
/// The words of the memory calls: protection and map flags.
pub mod mem;
pub mod mobility;
pub mod net;
pub mod package;
pub mod nic_queue;
pub mod permit;
pub mod personality;
pub mod power;
pub mod registry;
pub mod reserved;
/// The cross-level admission rule boot and run-time admission share.
pub mod rt_levels;
/// The flight, behavior, config and OTA typed calls (615..=618).
pub mod families;
pub mod fault;
pub mod sensor_sample;
pub mod ssh_orders;
pub mod syscall_nr;
pub mod time;
/// The kernel tracer's control call (632), classes and event ids.
pub mod trace;
pub mod ushell;
pub mod vdso;
/// The version header of the structs that cross the boundary whole.
pub mod version;

/// The version of the native ABI: the syscall table, the `SYS_INVOKE` ops, the
/// handle format and the shared definitions without a version of their own.
/// It froze at [`version::ABI_V1`]; from there it only grows by adding, and
/// each addition raises the minor ([`version`] says the rule). The result
/// codes have their own [`error::STATUS_VERSION`], and each struct that
/// crosses the boundary whole its header. Two places compare it, and a
/// mismatch is refused at each:
///
///  * **The loader.** `libsys` and `stdrt` carry an ELF note
///    ([`ABI_NOTE`] in `.note.azos.abi`, name `AZOS`, type [`ABI_NOTE_TYPE`], [`ABI_VERSION`]
///    as its 4-byte descriptor). The kernel's ELF loader refuses an image of
///    another major, or of a newer minor than its own (`Version::serves`), and
///    an image built before the freeze, whose note has the type
///    [`ABI_NOTE_TYPE_PRE_V1`], by that name. An image with no note (a
///    hand-assembled test, a Linux program) is not refused: it is not built
///    on `libsys`.
///  * **The vDSO.** The kernel publishes [`ABI_VERSION`] at
///    `vdso::VDSO_ABI_VERSION_OFFSET`; `libsys::abi_matches` asks it to serve
///    the version the program was built against.
pub const ABI: version::Version = version::Version::new(1, 8);
/// [`ABI`] as the word the ELF note, the vDSO page and a
/// package's `abi` carry ([`version::Version::to_word`]).
pub const ABI_VERSION: u32 = ABI.to_word();

/// The note type of the `.note.azos.abi` ELF note (name `AZOS`).
pub const ABI_NOTE_TYPE: u32 = 2;
/// The note type an image built before the freeze carries, its descriptor a
/// plain number (2..=10). The loader refuses it by this name.
pub const ABI_NOTE_TYPE_PRE_V1: u32 = 1;
/// The name of that note, with its terminating NUL.
pub const ABI_NOTE_NAME: &[u8; 5] = b"AZOS\0";
/// The whole note, for a static in section `.note.azos.abi`.
#[repr(C, align(4))]
pub struct AbiNote {
    namesz: u32,
    descsz: u32,
    ty: u32,
    name: [u8; 8],
    desc: u32,
}
/// The note of a program built against this [`ABI`].
pub const ABI_NOTE: AbiNote =
    AbiNote { namesz: ABI_NOTE_NAME.len() as u32, descsz: 4, ty: ABI_NOTE_TYPE, name: *b"AZOS\0\0\0\0", desc: ABI_VERSION };
/// The note type that binds a native image to a sealed system image: its
/// descriptor is [`SYSIMAGE_NOTE_DESC_LEN`] bytes, `sha256 [u8; 32]`, `base
/// u64`, `len u32`, `data u32`, all little-endian. The loader runs such an
/// image only while it maps the system image of that digest, linked at
/// `[base, base + len)`; a kernel with no such image refuses it. The `data`
/// bytes after the window are the program's own copy of the image's writable
/// data and move with the window. A stored address from `base` to the end of
/// that data takes the window's displacement, every other the program's.
pub const SYSIMAGE_NOTE_TYPE: u32 = 3;
/// The length of that note's descriptor.
pub const SYSIMAGE_NOTE_DESC_LEN: usize = 48;
/// An `AZOS` note whose type has this bit clear is critical: the loader
/// refuses an image carrying one of a type it does not know. A type with the
/// bit set may be ignored.
pub const NOTE_TYPE_OPTIONAL: u32 = 1 << 31;

/// Bits of an address the kernel gives a program: bits 47..63 of every user
/// address are zero, on every ISA, unless the image carries [`WIDE_VA_NOTE_TYPE`].
pub const USER_VA_BITS: u32 = 47;
/// The note (name `AZOS`, no descriptor) of an image that takes user addresses past
/// [`USER_VA_BITS`]. It is optional ([`NOTE_TYPE_OPTIONAL`]): the image runs with 47 bits
/// where its topology row does not say `wide_va` or the machine has no more.
pub const WIDE_VA_NOTE_TYPE: u32 = NOTE_TYPE_OPTIONAL | 4;

// The v1 surfaces retain their major. Spawn remains provisional until its
// counted request and startup layouts are frozen.
const _: () = assert!(
    ABI.major == version::ABI_V1.major
        && ipc_msg::MSG_MAJOR == version::ABI_V1.major
        && io_ring::IO_RING_MAJOR == version::ABI_V1.major
        && error::STATUS_VERSION.major == version::ABI_V1.major
        && vdso::VDSO_LAYOUT.major == version::ABI_V1.major
        && vdso::VDSO_TASK.major == version::ABI_V1.major
);

/// Re-exports for the most-used items.
pub mod prelude {
    pub use crate::cap::{Cap, CapHandle, CapKind, CapPerms, CapRef, CAP_NULL};
    pub use crate::error::Status;
    pub use crate::{ABI, ABI_VERSION};
}
