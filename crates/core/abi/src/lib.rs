// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Wire types for the user/kernel boundary. A surface grows by addition. Nothing is renumbered or removed.

#![no_std]
#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod budget;
pub mod cap;
pub mod call_error;
pub mod error;
pub mod foreign;
pub mod exit_note;
pub mod fs;
pub mod invoke;
pub mod io_ring;
pub mod ipc_msg;
pub mod mem;
pub mod mobility;
pub mod net;
pub mod nic_queue;
pub mod personality;
pub mod power;
pub mod rt_levels;
pub mod families;
pub mod fault;
pub mod sensor_sample;
pub mod syscall_nr;
pub mod time;
pub mod trace;
pub mod types;
pub mod ushell;
pub mod vdso;
pub mod version;

/// Syscall table, invoke ops, and handle format. The loader and the vDSO refuse another major, or a newer minor (`Version::serves`).
pub const ABI: version::Version = version::Version::new(1, 0);
pub const ABI_VERSION: u32 = ABI.to_word();

pub const ABI_NOTE_TYPE: u32 = 2;
/// Note type of a pre-freeze image (descriptor a plain number, 2..=10). The loader refuses it.
pub const ABI_NOTE_TYPE_PRE_V1: u32 = 1;
/// Note name, including the terminating NUL.
pub const ABI_NOTE_NAME: &[u8; 5] = b"AZOS\0";
/// Binds an image to a sealed system image: `sha256 [u8; 32]`, `base u64`, `len u32`, `flags u32`, little-endian.
pub const SYSIMAGE_NOTE_TYPE: u32 = 3;
pub const SYSIMAGE_NOTE_DESC_LEN: usize = 48;
/// A note type with this bit clear is critical: an unknown type is refused. Set, it may be ignored.
pub const NOTE_TYPE_OPTIONAL: u32 = 1 << 31;

// Every struct-header surface keeps ABI_V1's major.
const _: () = assert!(
    ABI.major == version::ABI_V1.major
        && ushell::SPAWN_REQ_MAJOR == version::ABI_V1.major
        && ushell::STARTUP_MAJOR == version::ABI_V1.major
        && ipc_msg::MSG_MAJOR == version::ABI_V1.major
        && io_ring::IO_RING_MAJOR == version::ABI_V1.major
        && error::STATUS_VERSION.major == version::ABI_V1.major
        && vdso::VDSO_LAYOUT.major == version::ABI_V1.major
        && vdso::VDSO_TASK.major == version::ABI_V1.major
);

pub mod prelude {
    pub use crate::cap::{Cap, CapHandle, CapKind, CapPerms, CapRef, CAP_NULL};
    pub use crate::error::Status;
    pub use crate::{ABI, ABI_VERSION};
}
