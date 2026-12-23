// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! **Every shipped ring-3 binary runs under the profile its source says it
//! needs**.
//!
//! `crates/core/caps/src/seccomp.rs` holds one row per image (`IMAGE_PROFILES`).
//! A row written by hand is only as complete as the reading behind it, and
//! the failure of an incomplete one — a refusal on the board, in a QEMU
//! scenario nobody can run today — is exactly the silent kind. So this module
//! DERIVES each binary's syscall set from the real sources, on every run, and
//! holds the rows to it:
//!
//!  * Rust binaries: every `sys::NAME(..)` / `azos_libsys::NAME(..)` / `azos_lx_sys::NAME(..)` call,
//!    followed through libsys's own fn bodies transitively to the `SYS_*`
//!    constants they issue, plus every raw `asm!` `ecall` the binary writes
//!    out (`in("a7") <literal | SYS_* | local const | fn parameter>`).
//!  * Assembly binaries: every `li a7, N`.
//!
//! Spellings the scanner does not follow — a libsys fn imported by name, a
//! glob import, an `ecall` whose `a7` is set some other way — PANIC instead of
//! being skipped, so a blind spot is a red test rather than a missed call.
//!
//! Checked by hand against `uhello` and `ipctest`; the two
//! derived sets are pinned below so a scanner regression cannot pass as a
//! profile that shrank with it.

use crate::filter::{FilterVerdict, SYSCALL_FILTER_MAX};
use crate::row;
use crate::seccomp::*;
use std::collections::{BTreeMap, BTreeSet};

#[macro_use]
mod sources;
mod derivation;
mod image_elfs;
mod metadata;
mod scan;
mod verdict;

pub(crate) use image_elfs::shipped_elf;
use scan::*;
use sources::*;
